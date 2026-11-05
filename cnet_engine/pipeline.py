"""
CNet orchestration pipeline.

Ingests ``BGPUpdate`` records and runs the full statistical gating loop:

    BGPUpdate -> embedding -> non-conformity score -> ACI calibration
             -> conformal p-value -> Benjamini-Hochberg FDR gate

emitting an ``AlertEnvelope`` whose ``is_alert`` is set strictly by the
conformal / FDR decision. Two operating modes are supported:

* ``process(update)``       - streaming single-update gate (per-update BH with
  the update's own conformal p-value), used in a live detection loop.
* ``process_batch(updates)``- batched BH-FDR gate over a cohort of updates, the
  canonical multi-hypothesis FDR control of the proposal.
"""

from __future__ import annotations

import uuid
from typing import List, Optional

from core.schema import AlertEnvelope, AnomalyScore, BGPUpdate

from cnet_engine.conformal.adaptive_conformal import AdaptiveConformalCalibrator
from cnet_engine.embeddings.as_embedder import ASEmbedder
from cnet_engine.scoring.scorer import NonConformityScorer


class CNetPipeline:
    """End-to-end conformal BGP anomaly gating pipeline."""

    def __init__(
        self,
        embedder: Optional[ASEmbedder] = None,
        scorer: Optional[NonConformityScorer] = None,
        calibrator: Optional[AdaptiveConformalCalibrator] = None,
        fdr_alpha: float = 0.01,
        calibration: bool = True,
    ) -> None:
        self.embedder = embedder or ASEmbedder()
        self.scorer = scorer or NonConformityScorer(self.embedder)
        self.calibrator = calibrator or AdaptiveConformalCalibrator(target_alpha=fdr_alpha)
        self.fdr_alpha = float(fdr_alpha)
        # When False, updates are used only to *calibrate* (learn the window)
        # rather than be gated; useful for a cold-start calibration phase.
        self.calibration = bool(calibration)

    # ------------------------------------------------------------------ #
    # Internals
    # ------------------------------------------------------------------ #

    @staticmethod
    def _incident_id(update: BGPUpdate) -> str:
        origin = update.origin_as
        if origin is None:
            origin = update.as_path[-1] if update.as_path else update.peer_asn
        return f"inc-{uuid.uuid5(uuid.NAMESPACE_URL, f'{update.timestamp}:{update.collector}:{update.prefix}:{origin}').hex}"

    def _score_and_gate(
        self,
        update: BGPUpdate,
        incident_id: str,
    ) -> tuple[AnomalyScore, float]:
        """Score an update and advance the ACI calibrator, returning (score, p)."""
        raw = self.scorer.score_update(update)
        if self.calibration:
            diag = self.calibrator.step(raw)
            p = diag["p_t"]
        else:
            p = self.calibrator.p_value(raw)
        score = self.scorer.make_score(
            update,
            raw_distance=raw,
            incident_id=incident_id,
        )
        return score, p

    def _envelope(self, update: BGPUpdate, score: AnomalyScore, p: float, is_alert: bool) -> AlertEnvelope:
        return AlertEnvelope(
            incident_id=score.incident_id,
            timestamp=update.timestamp,
            target_prefix=update.prefix,
            announced_origin_as=score.origin_as,
            as_path=list(update.as_path),
            collector=update.collector,
            raw_anomaly_score=score.raw_distance,
            conformal_p_value=p,
            fdr_threshold=self.fdr_alpha,
            is_alert=is_alert,
        )

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #

    def process(self, update: BGPUpdate) -> AlertEnvelope:
        """
        Process a single update in the streaming loop.

        The ACI calibrator is advanced on the update's score, and an alert is
        emitted when the conformal p-value is significant. In streaming mode a
        single-hypothesis BH test reduces to ``p_t <= fdr_alpha``.
        """
        score, p = self._score_and_gate(update, self._incident_id(update))
        is_alert = p <= self.fdr_alpha
        return self._envelope(update, score, p, is_alert)

    def process_batch(self, updates: List[BGPUpdate]) -> List[AlertEnvelope]:
        """
        Process a cohort of updates with batched Benjamini-Hochberg FDR control.

        Each update is scored and calibrated first (in stream order), then the
        BH procedure is applied to the batch of conformal p-values at
        ``fdr_alpha``. ``is_alert`` is set strictly by the BH decision.
        """
        scored: list[tuple[BGPUpdate, AnomalyScore, float]] = []
        for update in updates:
            score, p = self._score_and_gate(update, self._incident_id(update))
            scored.append((update, score, p))

        if not scored:
            return []

        p_values = [p for _, _, p in scored]
        _order, reject_indices, _flags = AdaptiveConformalCalibrator.benjamini_hochberg(
            p_values, self.fdr_alpha
        )
        reject_set = set(reject_indices)
        envelopes: List[AlertEnvelope] = []
        for i, (update, score, p) in enumerate(scored):
            is_alert = i in reject_set
            envelopes.append(self._envelope(update, score, p, is_alert))
        return envelopes
