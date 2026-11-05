"""
Non-conformity scoring over AS behavioral embeddings.

Computes the raw anomaly score

    S_t = D_semantic(v_origin, sum_k w_k * v_path[k])

where ``v_origin`` is the behavioral embedding of the announced origin AS and
the second argument is the aggregated transit vector of the AS-PATH. Two
distance metrics are supported: cosine (default, in ``[0, 2]``) and Euclidean
``L2`` distance (``[0, infinity)``). The scorer emits a fully-populated
``core.schema.AnomalyScore`` instance.
"""

from __future__ import annotations

import uuid
from typing import List, Optional

import numpy as np

from core.schema import AnomalyScore, BGPUpdate

from cnet_engine.embeddings.as_embedder import ASEmbedder


def cosine_distance(a: np.ndarray, b: np.ndarray) -> float:
    """Cosine distance in ``[0, 2]``: ``1 - cos(a, b)``. Robust to zero vectors."""
    a = np.asarray(a, dtype=np.float64).ravel()
    b = np.asarray(b, dtype=np.float64).ravel()
    na = float(np.linalg.norm(a))
    nb = float(np.linalg.norm(b))
    if na == 0.0 or nb == 0.0:
        # Either side has no information content; distance is maximal
        # unless both are zero (in which case they are identical).
        return 0.0 if (na == 0.0 and nb == 0.0) else 1.0
    return float(1.0 - np.dot(a, b) / (na * nb))


def euclidean_distance(a: np.ndarray, b: np.ndarray) -> float:
    """Euclidean ``L2`` distance between two vectors."""
    a = np.asarray(a, dtype=np.float64).ravel()
    b = np.asarray(b, dtype=np.float64).ravel()
    return float(np.linalg.norm(a - b))


class NonConformityScorer:
    """Compute semantic non-conformity scores and emit ``AnomalyScore`` records."""

    def __init__(
        self,
        embedder: Optional[ASEmbedder] = None,
        metric: str = "cosine",
    ) -> None:
        if metric not in ("cosine", "euclidean"):
            raise ValueError(f"unsupported metric {metric!r}")
        self.embedder = embedder or ASEmbedder()
        self.metric = metric
        self._distance = cosine_distance if metric == "cosine" else euclidean_distance

    # ------------------------------------------------------------------ #
    # Core scoring
    # ------------------------------------------------------------------ #

    def score_vectors(self, v_origin: np.ndarray, v_path: np.ndarray) -> float:
        """``S_t = D_semantic(v_origin, v_path)`` for precomputed vectors."""
        return self._distance(v_origin, v_path)

    def score_update(self, update: BGPUpdate) -> float:
        """Compute the raw non-conformity score for a ``BGPUpdate``.

        The origin AS is embedded and compared against the aggregated transit
        vector of the AS-PATH (decaying positional weights).
        """
        origin_as = update.origin_as
        if origin_as is None:
            # Fall back to the last hop (the origin in an AS-PATH).
            origin_as = update.as_path[-1] if update.as_path else update.peer_asn
        v_origin = self.embedder.embed_as(int(origin_as))
        v_path = self.embedder.embed_path(list(update.as_path))
        return self.score_vectors(v_origin, v_path)

    # ------------------------------------------------------------------ #
    # Contract emission
    # ------------------------------------------------------------------ #

    def make_score(
        self,
        update: BGPUpdate,
        raw_distance: Optional[float] = None,
        incident_id: Optional[str] = None,
        regime_id: str = "default",
    ) -> AnomalyScore:
        """Build a valid ``AnomalyScore`` matching ``core.schema.AnomalyScore``."""
        if raw_distance is None:
            raw_distance = self.score_update(update)
        origin_as = update.origin_as
        if origin_as is None:
            origin_as = update.as_path[-1] if update.as_path else update.peer_asn
        if incident_id is None:
            incident_id = f"inc-{uuid.uuid5(uuid.NAMESPACE_URL, f'{update.timestamp}:{update.prefix}:{origin_as}').hex}"
        return AnomalyScore(
            incident_id=incident_id,
            timestamp=update.timestamp,
            prefix=update.prefix,
            origin_as=int(origin_as),
            as_path=list(update.as_path),
            raw_distance=raw_distance,
            embedding_dimension=self.embedder.dim,
            regime_id=regime_id,
        )

    # ------------------------------------------------------------------ #
    # Convenience
    # ------------------------------------------------------------------ #

    def score_batch(self, updates: List[BGPUpdate]) -> List[AnomalyScore]:
        """Score a batch of updates, returning ``AnomalyScore`` records."""
        return [self.make_score(u) for u in updates]
