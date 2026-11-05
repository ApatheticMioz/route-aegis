"""
Non-conformity scoring over AS behavioral embeddings (C7 enriched).

Computes the raw anomaly score

    S_t = D_sem(v_origin, v_path) + w_g * R_gao_rexford(update)

where ``v_origin`` is the behavioral embedding of the announced origin AS,
``v_path`` is the aggregated transit vector of the AS-PATH (decaying
positional weights), and ``D_sem`` is cosine (default, in ``[0, 2]``) or
Euclidean ``L2`` distance. The scorer emits a fully-populated
``core.schema.AnomalyScore`` instance.

**C7 enrichment.** ``R_gao_rexford`` is the hierarchical Gao-Rexford
commercial-relationship non-conformity: it penalizes (a) an *unauthorized
re-origin* (the announced origin AS differs from the RPKI-authorized origin),
(b) an **origin re-hierarchy inversion** — a ``customer``/``peer`` claiming to
originate a ``provider``'s prefix, the canonical valley-free customer-transit
**route leak** — and (c) an **AS-path valley-free violation** (more than one
valley in the path's tier sequence). The tier of each AS is inferred from
PeeringDB-style registry metadata (policy + transit position / degree).

Because the authorized origin is a *benchmark-level* context (it is not a field
of the raw ``BGPUpdate``), the scorer only adds ``R_gao_rexford`` when a
``authorized_origin_as`` is supplied (via the ``authorized`` mapping). When it
is absent — the generic streaming pipeline — ``S_t`` reduces exactly to the
base behavioral distance ``D_sem`` (``R_gao_rexford = 0``), preserving the
conformal statistics the adaptive calibrator was built on. This is what makes
``S_t`` cleanly separate route leaks (a customer re-originating a provider's
prefix) from benign traffic engineering (the authorized origin, valley-free
routine prepending / maintenance), resolving the static overlap reported in the
initial C6 run.
"""

from __future__ import annotations

import uuid
from typing import Dict, List, Optional

import numpy as np

from core.schema import AnomalyScore, BGPUpdate

from cnet_engine.embeddings.as_embedder import ASEmbedder
from cnet_engine.embeddings.gao_rexford import build_registry_tier_resolver

# Default weight on the Gao-Rexford non-conformity term added to D_sem.
DEFAULT_GAO_REXFORLD_WEIGHT = 0.8

# Lazily-built, shared tier resolver (asn -> Gao-Rexford tier) from the registry.
_tier_resolver_cache = None


def _tier_resolver():
    global _tier_resolver_cache
    if _tier_resolver_cache is None:
        _tier_resolver_cache = build_registry_tier_resolver()
    return _tier_resolver_cache


def gao_rexford_nonconformity_for(
    update: BGPUpdate,
    authorized_asn: int,
    tier_resolver=None,
) -> float:
    """
    Gao-Rexford non-conformity ``R`` in ``[0, 1]`` for ``update`` against the
    RPKI-authorized origin ``authorized_asn``.

    Blends unauthorized re-origin, the announced-origin-vs-authorized-origin
    hierarchy inversion, and the AS-path valley-free violation. Returns ``0.0``
    when the announced origin is the authorized origin and the path is
    valley-free (the benign traffic-engineering regime).
    """
    resolver = tier_resolver if tier_resolver is not None else _tier_resolver()
    origin_as = update.origin_as
    if origin_as is None:
        origin_as = update.as_path[-1] if update.as_path else update.peer_asn
    path_tiers = [str(resolver(int(a))) for a in update.as_path]
    announced_tier = path_tiers[0] if path_tiers else str(resolver(int(origin_as)))
    authorized_tier = str(resolver(int(authorized_asn)))
    return _gr_nonconformity(
        int(origin_as),
        int(authorized_asn),
        announced_tier,
        authorized_tier,
        path_tiers,
    )


def _gr_nonconformity(
    announced: int,
    authorized: int,
    announced_tier: str,
    authorized_tier: str,
    path_tiers: List[str],
) -> float:
    from cnet_engine.embeddings.gao_rexford import gao_rexford_nonconformity

    return gao_rexford_nonconformity(
        announced,
        authorized,
        announced_tier,
        authorized_tier,
        path_tiers,
    )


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
        gao_rexford_weight: float = DEFAULT_GAO_REXFORLD_WEIGHT,
        tier_resolver=None,
    ) -> None:
        if metric not in ("cosine", "euclidean"):
            raise ValueError(f"unsupported metric {metric!r}")
        self.embedder = embedder or ASEmbedder()
        self.metric = metric
        self._distance = cosine_distance if metric == "cosine" else euclidean_distance
        self.gao_rexford_weight = float(gao_rexford_weight)
        self.tier_resolver = tier_resolver

    # ------------------------------------------------------------------ #
    # Core scoring
    # ------------------------------------------------------------------ #

    def score_vectors(self, v_origin: np.ndarray, v_path: np.ndarray) -> float:
        """``S_t = D_sem(v_origin, v_path)`` for precomputed vectors."""
        return self._distance(v_origin, v_path)

    def _base_semantic(self, update: BGPUpdate) -> float:
        """The base behavioral distance ``D_sem(v_origin, v_path)``."""
        origin_as = update.origin_as
        if origin_as is None:
            origin_as = update.as_path[-1] if update.as_path else update.peer_asn
        v_origin = self.embedder.embed_as(int(origin_as))
        v_path = self.embedder.embed_path(list(update.as_path))
        return self.score_vectors(v_origin, v_path)

    def gao_rexford_term(self, update: BGPUpdate, authorized_asn: int) -> float:
        """Weighted Gao-Rexford non-conformity ``w_g * R`` for the update."""
        return self.gao_rexford_weight * gao_rexford_nonconformity_for(
            update, int(authorized_asn), self.tier_resolver
        )

    def score_update(
        self,
        update: BGPUpdate,
        authorized_asn: Optional[int] = None,
    ) -> float:
        """Compute the raw non-conformity score for a ``BGPUpdate``.

        ``S_t = D_sem(v_origin, v_path) + w_g * R_gao_rexford``. When
        ``authorized_asn`` is given (the benchmark's RPKI-authorized origin) the
        Gao-Rexford hierarchy non-conformity is added, which is what separates a
        customer-transit route leak from benign traffic engineering. When it is
        absent (generic streaming) the score reduces to the base behavioral
        distance ``D_sem`` exactly.
        """
        base = self._base_semantic(update)
        if authorized_asn is None:
            return base
        return base + self.gao_rexford_term(update, authorized_asn)

    # ------------------------------------------------------------------ #
    # Contract emission
    # ------------------------------------------------------------------ #

    def make_score(
        self,
        update: BGPUpdate,
        raw_distance: Optional[float] = None,
        incident_id: Optional[str] = None,
        regime_id: str = "default",
        authorized_asn: Optional[int] = None,
    ) -> AnomalyScore:
        """Build a valid ``AnomalyScore`` matching ``core.schema.AnomalyScore``."""
        if raw_distance is None:
            raw_distance = self.score_update(update, authorized_asn)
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

    def score_batch(
        self,
        updates: List[BGPUpdate],
        authorized_asns: Optional[Dict[int, int]] = None,
    ) -> List[AnomalyScore]:
        """
        Score a batch of updates, returning ``AnomalyScore`` records.

        ``authorized_asns`` optionally maps an ``incident`` index (0-based over
        ``updates``) to the RPKI-authorized origin AS, enabling the Gao-Rexford
        term for those entries.
        """
        out: List[AnomalyScore] = []
        for i, u in enumerate(updates):
            auth = (authorized_asns or {}).get(i)
            out.append(self.make_score(u, authorized_asn=auth))
        return out
