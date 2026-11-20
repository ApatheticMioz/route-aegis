"""End-to-end Stream 1 (CS 3001) CNet anomaly-gating pipeline.

Couples:
  BGPUpdate -> ASEmbedder -> NonConformityScorer -> QuarantinedAdaptiveConformalCalibrator -> BH-FDR -> AlertEnvelope

Strictly decoupled from Stream 2 (``agentic_triage``) and ground-truth labels:
``AlertEnvelope`` is the sole output boundary object crossing between streams.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Sequence

from cnet_engine.conformal.adaptive_conformal import (
    QuarantinedAdaptiveConformalCalibrator,
)
from cnet_engine.embeddings.as_embedder import ASEmbedder
from cnet_engine.scoring.scorer import NonConformityScorer
from cnet_engine.telemetry.mrt_reader import CAIDARelationships
from core.schema import AlertEnvelope, BGPUpdate


class CNetPipeline:
    """Statistically calibrated anomaly-gating pipeline emitting ``AlertEnvelope``s."""

    def __init__(
        self,
        embedder: ASEmbedder | None = None,
        scorer: NonConformityScorer | None = None,
        calibrator: QuarantinedAdaptiveConformalCalibrator | None = None,
        caida: CAIDARelationships | None = None,
        fdr_alpha: float = 0.01,
        calibration: bool = True,
        window_size: int = 1000,
    ) -> None:
        if not 0.0 < fdr_alpha < 1.0:
            raise ValueError(f"fdr_alpha must be in (0, 1), got {fdr_alpha}")
        self.caida = caida
        self.embedder = embedder if embedder is not None else ASEmbedder(caida=caida)
        if self.embedder.caida is None and caida is not None:
            self.embedder = ASEmbedder(
                dim=self.embedder.dim,
                decay=self.embedder.decay,
                caida=caida,
                tier_map=self.embedder.tier_map,
            )
        self.scorer = (
            scorer
            if scorer is not None
            else NonConformityScorer(self.embedder, caida=self.caida)
        )
        if self.scorer.caida is None and self.caida is not None:
            self.scorer.caida = self.caida
        self.calibrator = (
            calibrator
            if calibrator is not None
            else QuarantinedAdaptiveConformalCalibrator(
                target_alpha=fdr_alpha,
                window_size=window_size,
            )
        )
        self.fdr_alpha = float(fdr_alpha)
        self.calibration = bool(calibration)

    def fit_baseline(
        self,
        clean_updates: Iterable[BGPUpdate],
        *,
        warm_calibrator: bool = True,
        reset: bool = True,
    ) -> list[float]:
        """Fit baseline prefix/origin expectations and optionally warm-fill ``_clean_window``."""
        scores = self.scorer.fit_baseline(clean_updates, reset=reset)
        if warm_calibrator and scores:
            tail = scores[-self.calibrator.window_size :]
            self.calibrator.warm_fill(tail)
        return scores

    def admit_verified_benign(
        self,
        update: BGPUpdate,
        score: float | None = None,
        *,
        update_baseline: bool = True,
        update_alpha: bool = False,
    ) -> float:
        """Admit an externally verified benign update into calibration & baseline."""
        val = float(score) if score is not None else self.scorer.score_update(update)
        self.calibrator.admit_verified_benign(val, update_alpha=update_alpha)
        if update_baseline:
            self.scorer.update_baseline(update)
        return val

    def _incident_id(self, update: BGPUpdate, index: int | None = None) -> str:
        origin = (
            update.origin_as
            if update.origin_as is not None
            else (update.as_path[-1] if update.as_path else update.peer_asn)
        )
        key = f"{update.timestamp}:{update.collector}:{update.prefix}:{origin}:{index}"
        return f"inc-{uuid.uuid5(uuid.NAMESPACE_OID, key).hex[:12]}"

    def _origin_for(self, update: BGPUpdate) -> int:
        if update.origin_as is not None:
            return int(update.origin_as)
        if update.as_path:
            return int(update.as_path[-1])
        return int(update.peer_asn)

    def _make_envelope(
        self,
        incident_id: str,
        update: BGPUpdate,
        raw_score: float,
        p_val: float,
        alpha_t_step: float,
        is_alert: bool,
    ) -> AlertEnvelope:
        """Build an ``AlertEnvelope`` whose ``fdr_threshold`` governs ``is_alert``.

        ``fdr_threshold`` **strictly reports the actual threshold that produced
        ``is_alert``** — ``alpha_eff`` in single-update mode or the
        ``(k*/m) * alpha`` Benjamini-Hochberg threshold in batch mode — with
        zero silent mutation.  ``is_alert`` is therefore exactly
        ``conformal_p_value <= fdr_threshold``.
        """
        fdr_threshold = float(alpha_t_step)
        return AlertEnvelope(
            incident_id=incident_id,
            timestamp=update.timestamp,
            target_prefix=update.prefix,
            announced_origin_as=self._origin_for(update),
            as_path=list(update.as_path),
            collector=update.collector,
            raw_anomaly_score=raw_score,
            conformal_p_value=p_val,
            fdr_threshold=fdr_threshold,
            is_alert=is_alert,
            ground_truth_label=None,
        )

    def _score_and_step(self, update: BGPUpdate) -> tuple[float, float, float, bool]:
        """Score one update, advance the online calibrator, and return decision stats."""
        s_t = float(self.scorer.score_update(update))
        alpha_t = float(self.fdr_alpha)
        if update.update_type == "W":
            return s_t, 1.0, alpha_t, False
        if self.calibration:
            n_cal = len(self.calibrator)
            warm_ready = n_cal >= self.calibrator.min_samples
            diag = self.calibrator.step(s_t)
            p_t = float(diag["p_t"])
            alpha_t = float(diag["alpha_t"])
            if not warm_ready:
                return s_t, 1.0, 0.0, False
            eff_alpha = max(alpha_t, min(float(self.fdr_alpha), 1.0 / (n_cal + 1.0)))
            is_alert = bool(p_t <= eff_alpha)
            return s_t, p_t, eff_alpha, is_alert
        p_t = 1.0 if s_t <= 0.0 else max(0.0, min(1.0, 1.0 - s_t))
        return s_t, p_t, alpha_t, bool(p_t <= self.fdr_alpha)

    def process(
        self,
        update: BGPUpdate,
        incident_id: str | None = None,
    ) -> AlertEnvelope:
        """Score, calibrate, and package one ``BGPUpdate`` into an ``AlertEnvelope``."""
        iid = incident_id or self._incident_id(update)
        s_t, p_t, eff_alpha, is_alert = self._score_and_step(update)

        return self._make_envelope(
            incident_id=iid,
            update=update,
            raw_score=s_t,
            p_val=p_t,
            alpha_t_step=eff_alpha,
            is_alert=is_alert,
        )

    def process_batch(
        self,
        updates: Sequence[BGPUpdate],
        incident_ids: Sequence[str] | None = None,
    ) -> list[AlertEnvelope]:
        """Process a batch of ``BGPUpdate``s with adaptive ACI + BH-FDR control."""
        if incident_ids is not None and len(incident_ids) != len(updates):
            raise ValueError("incident_ids length must match updates length")
        if not updates:
            return []

        raw_scores: list[float] = []
        p_values: list[float] = []
        for upd in updates:
            s_t, p_t, _eff_alpha, _step_alert = self._score_and_step(upd)
            raw_scores.append(s_t)
            p_values.append(p_t)

        bh_alpha = float(self.fdr_alpha)
        _order, reject_indices, reject_flags = (
            QuarantinedAdaptiveConformalCalibrator.benjamini_hochberg(
                p_values, bh_alpha
            )
        )
        m = len(p_values)
        k_star = len(reject_indices)
        bh_threshold = float((k_star / m) * bh_alpha)

        envelopes: list[AlertEnvelope] = []
        for idx, (upd, s_t, p_t, bh_flag) in enumerate(
            zip(updates, raw_scores, p_values, reject_flags)
        ):
            iid = (
                incident_ids[idx]
                if incident_ids is not None
                else self._incident_id(upd, idx)
            )
            envelopes.append(
                self._make_envelope(
                    incident_id=iid,
                    update=upd,
                    raw_score=s_t,
                    p_val=p_t,
                    alpha_t_step=bh_threshold,
                    is_alert=bool(bh_flag),
                )
            )
        return envelopes


__all__ = ["CNetPipeline"]
