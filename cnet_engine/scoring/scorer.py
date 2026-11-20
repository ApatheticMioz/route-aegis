"""Scale-free behavioral non-conformity scorer for BGP updates.

Computes normalized non-conformity scores ``S_t in [0.0, 1.0]`` from pure
unlabeled routing telemetry and CAIDA AS relationships (never reading
ground-truth benchmark labels or RPKI ROAs). The composite score is the
**root-mean-square (RMS) over the unit-bounded components**::

    S_t = sqrt( (d_shift^2 + v_origin^2 + v_valley^2 + v_loop^2) / m_active )

where ``m_active`` is the number of enabled components (4 by default; the
ablation toggles ``use_embedding`` / ``use_origin`` / ``use_valley`` /
``use_loop`` disable individual components and re-normalize the RMS by the
remaining active count, so the composite stays scale-invariant in ``[0, 1]``
under any ablation). Disabling **all** components raises ``ValueError``.

Component definitions:

1. **(a) Behavioral Embedding Shift & Origin/Supernet Consistency**:
   ``d_shift`` is the **exact chordal distance on the unit sphere** between
   ``e_t = embed_update(update)`` and the unlabeled prefix (or
   longest-matching supernet) historical centroid ``e_hat``: for unit-norm
   vectors ``||e - mu||_2 in [0, 2]`` (chord length on ``S^{d-1}``), so
   ``d_shift = min(1.0, ||e - mu||_2 / 2)`` maps the chordal range onto
   ``[0, 1]`` with **zero magic scaling** — the ``1/2`` is the exact
   normalization constant (diameter of the unit sphere is 2), and the
   ``min(1.0, ...)`` clamp exists solely for floating-point safety.
   ``v_origin`` marks origin-set inconsistency across exact prefixes and
   LPM supernets (catches MOAS hijacks and unauthorized subprefix hijacks
   without peeking at RPKI ROAs or labels).
2. **(b) CAIDA Gao-Rexford Valley Violations**:
   ``v_valley = 1`` iff ``validate_valley_free(as_path, caida)`` reports a
   valley under the strict 0-valley Gao-Rexford invariant (catches
   ``route_leak`` incidents where ``as_path[-1]`` remains the legitimate
   origin).
3. **(c) Non-Contiguous AS-Path Loops & Bogon Hops**:
   ``v_loop = 1`` iff the path contains a non-contiguous topological loop
   (benign contiguous prepending ignored) or a reserved/bogon ASN.
"""

from __future__ import annotations

import ipaddress
import math
import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Literal

import numpy as np

from cnet_engine.embeddings.as_embedder import ASEmbedder
from cnet_engine.embeddings.gao_rexford import (
    validate_valley_free,
    valley_free_violation,
)
from cnet_engine.telemetry.mrt_reader import (
    CAIDARelationships,
    has_non_contiguous_loop,
)
from core.schema import AnomalyScore, BGPUpdate

MetricName = Literal["euclidean", "cosine"]

_V4_MASKS: tuple[int, ...] = tuple(
    0 if plen == 0 else ((0xFFFFFFFF << (32 - plen)) & 0xFFFFFFFF) for plen in range(33)
)
_V6_MASKS: tuple[int, ...] = tuple(
    0 if plen == 0 else (((1 << 128) - 1) << (128 - plen)) & ((1 << 128) - 1)
    for plen in range(129)
)

# RFC 7607 AS 0, RFC 6793 AS_TRANS 23456, RFC 7300 reserved 65535 / 4294967295,
# RFC 5398 documentation ASNs (64496-64511, 65536-65551)
_STRICT_BOGON_ASNS: frozenset[int] = frozenset({0, 23456, 65535, 4294967295})


def _is_bogon_asn(asn: int, *, flag_private_asns: bool = False) -> bool:
    if asn in _STRICT_BOGON_ASNS:
        return True
    if 64496 <= asn <= 64511 or 65536 <= asn <= 65551:
        return True
    return bool(
        flag_private_asns and (64512 <= asn <= 65534 or 4200000000 <= asn <= 4294967294)
    )


def _parse_prefix(prefix: str) -> tuple[bool, int, int]:
    """Parse CIDR into ``(is_v6, masked_network_int, prefix_len)`` cleanly."""
    if ":" not in prefix:
        ip_str, plen_str = prefix.split("/", 1)
        plen = int(plen_str)
        parts = ip_str.split(".")
        if len(parts) == 4 and 0 <= plen <= 32:
            addr_int = (
                (int(parts[0]) << 24)
                | (int(parts[1]) << 16)
                | (int(parts[2]) << 8)
                | int(parts[3])
            )
            return False, addr_int & _V4_MASKS[plen], plen
        net4 = ipaddress.IPv4Network(prefix, strict=False)
        return False, int(net4.network_address), net4.prefixlen
    net6 = ipaddress.IPv6Network(prefix, strict=False)
    return True, int(net6.network_address), net6.prefixlen


def cosine_distance(a: np.ndarray, b: np.ndarray) -> float:
    """Cosine distance ``1 - cos(a, b)`` clamped to ``[0.0, 2.0]``."""
    na = float(np.linalg.norm(a))
    nb = float(np.linalg.norm(b))
    if na == 0.0 or nb == 0.0:
        return 1.0
    sim = float(np.dot(a, b) / (na * nb))
    sim = max(-1.0, min(1.0, sim))
    return float(1.0 - sim)


def euclidean_distance(a: np.ndarray, b: np.ndarray) -> float:
    """Euclidean (L2) distance ``||a - b||_2``."""
    return float(np.linalg.norm(a - b))


@dataclass
class _BaselineEntry:
    sum_vec: np.ndarray
    centroid: np.ndarray
    count: int = 0
    origins: set[int] = field(default_factory=set)

    def add(self, vec: np.ndarray, origin: int | None) -> None:
        self.sum_vec += vec
        self.count += 1
        norm = float(np.linalg.norm(self.sum_vec))
        if norm > 0.0:
            self.centroid = self.sum_vec / norm
        if origin is not None:
            self.origins.add(origin)


@dataclass(frozen=True)
class ScoreBreakdown:
    """Decomposed non-conformity terms for interpretability and unit verification."""

    d_shift: float
    v_origin: float
    v_valley: float
    v_loop: float
    valley_count: int
    unknown_edges: int
    score: float


class NonConformityScorer:
    """Unlabeled, scale-free behavioral non-conformity scorer for BGP updates."""

    def __init__(
        self,
        embedder: ASEmbedder | None = None,
        caida: CAIDARelationships | None = None,
        metric: MetricName = "euclidean",
        *,
        flag_private_asns: bool = False,
        use_embedding: bool = True,
        use_origin: bool = True,
        use_valley: bool = True,
        use_loop: bool = True,
    ) -> None:
        if metric not in ("euclidean", "cosine"):
            raise ValueError(
                f"Unsupported metric {metric!r}; expected 'euclidean' or 'cosine'"
            )
        if not (use_embedding or use_origin or use_valley or use_loop):
            raise ValueError(
                "At least one non-conformity component must be enabled; "
                "received all ablation toggles as False"
            )
        self.use_embedding = bool(use_embedding)
        self.use_origin = bool(use_origin)
        self.use_valley = bool(use_valley)
        self.use_loop = bool(use_loop)
        self.caida = (
            caida
            if caida is not None
            else (embedder.caida if embedder is not None else None)
        )
        if embedder is not None:
            self.embedder = embedder
            if self.embedder.caida is None and self.caida is not None:
                self.embedder = ASEmbedder(
                    dim=embedder.dim,
                    decay=embedder.decay,
                    caida=self.caida,
                    tier_map=embedder.tier_map,
                )
        else:
            self.embedder = ASEmbedder(caida=self.caida)

        self.metric: MetricName = metric
        self.flag_private_asns = bool(flag_private_asns)
        self._v4_prefixes: dict[tuple[int, int], _BaselineEntry] = {}
        self._v6_prefixes: dict[tuple[int, int], _BaselineEntry] = {}
        self._v4_plens_desc: list[int] = []
        self._v6_plens_desc: list[int] = []
        self._origin_baselines: dict[int, _BaselineEntry] = {}
        self._fitted = False

    @property
    def is_fitted(self) -> bool:
        """Whether ``fit_baseline`` has populated historical prefix/origin baselines."""
        return self._fitted

    def _dist_normalized(self, a: np.ndarray, b: np.ndarray) -> float:
        """Normalized vector distance in ``[0.0, 1.0]`` for unit-norm embeddings."""
        if self.metric == "cosine":
            return min(1.0, 0.5 * cosine_distance(a, b))
        return min(1.0, 0.5 * euclidean_distance(a, b))

    def _lookup_prefix_or_supernet(
        self, is_v6: bool, net_int: int, plen: int
    ) -> tuple[_BaselineEntry | None, _BaselineEntry | None]:
        """Return ``(exact_entry, supernet_entry)`` via O(prefixlen) LPM bitwise lookup."""
        table = self._v6_prefixes if is_v6 else self._v4_prefixes
        exact = table.get((net_int, plen))
        masks = _V6_MASKS if is_v6 else _V4_MASKS
        plens_desc = self._v6_plens_desc if is_v6 else self._v4_plens_desc
        supernet: _BaselineEntry | None = None
        for p in plens_desc:
            if p < plen:
                cand = table.get((net_int & masks[p], p))
                if cand is not None:
                    supernet = cand
                    break
        return exact, supernet

    def _register_baseline_observation(
        self, update: BGPUpdate, vec: np.ndarray
    ) -> None:
        if update.update_type != "A":
            return
        origin = (
            update.origin_as
            if update.origin_as is not None
            else (update.as_path[-1] if update.as_path else None)
        )
        is_v6, net_int, plen = _parse_prefix(update.prefix)
        table = self._v6_prefixes if is_v6 else self._v4_prefixes
        key = (net_int, plen)
        entry = table.get(key)
        if entry is None:
            norm = float(np.linalg.norm(vec))
            centroid = vec / norm if norm > 0.0 else vec.copy()
            entry = _BaselineEntry(sum_vec=vec.copy(), centroid=centroid, count=1)
            if origin is not None:
                entry.origins.add(origin)
            table[key] = entry
            plens_desc = self._v6_plens_desc if is_v6 else self._v4_plens_desc
            if plen not in plens_desc:
                plens_desc.append(plen)
                plens_desc.sort(reverse=True)
        else:
            entry.add(vec, origin)

        if origin is not None:
            o_entry = self._origin_baselines.get(origin)
            if o_entry is None:
                norm = float(np.linalg.norm(vec))
                o_centroid = vec / norm if norm > 0.0 else vec.copy()
                self._origin_baselines[origin] = _BaselineEntry(
                    sum_vec=vec.copy(),
                    centroid=o_centroid,
                    count=1,
                    origins={origin},
                )
            else:
                o_entry.add(vec, origin)
        self._fitted = True

    def fit_baseline(
        self,
        clean_updates: Iterable[BGPUpdate],
        *,
        reset: bool = True,
    ) -> list[float]:
        """Fit per-prefix centroids, LPM supernet origins, and return prequential clean scores.

        Processes unlabeled clean ``BGPUpdate`` announcements sequentially: when a
        prefix (or supernet/origin) already has prior baseline observations, the
        new update is scored out-of-sample first before updating the baseline,
        yielding unbiased non-conformity residuals for initial calibration warmup.
        """
        if reset:
            self._v4_prefixes.clear()
            self._v6_prefixes.clear()
            self._v4_plens_desc.clear()
            self._v6_plens_desc.clear()
            self._origin_baselines.clear()
            self._fitted = False

        prequential_scores: list[float] = []
        for upd in clean_updates:
            if upd.update_type != "A":
                continue
            vec = self.embedder.embed_update(upd)
            bd = self.score_components(upd, precomputed_vec=vec)
            prequential_scores.append(bd.score)
            self._register_baseline_observation(upd, vec)

        return prequential_scores

    def update_baseline(self, update: BGPUpdate) -> None:
        """Incrementally register an unlabeled clean update into the baseline index."""
        if update.update_type != "A":
            return
        vec = self.embedder.embed_update(update)
        self._register_baseline_observation(update, vec)

    def score_components(
        self,
        update: BGPUpdate,
        *,
        precomputed_vec: np.ndarray | None = None,
    ) -> ScoreBreakdown:
        """Compute decomposed non-conformity components for *update*."""
        if update.update_type == "W":
            return ScoreBreakdown(
                d_shift=0.0,
                v_origin=0.0,
                v_valley=0.0,
                v_loop=0.0,
                valley_count=0,
                unknown_edges=0,
                score=0.0,
            )

        as_path = update.as_path
        origin = (
            update.origin_as
            if update.origin_as is not None
            else (as_path[-1] if as_path else None)
        )

        # RFC 4271 origin consistency against trailing AS_PATH element
        v_origin = 0.0
        if (
            as_path
            and update.origin_as is not None
            and int(update.origin_as) != int(as_path[-1])
        ):
            v_origin = 1.0

        # Component (a): Embedding shift & unlabeled prefix/supernet origin check
        vec = (
            precomputed_vec
            if precomputed_vec is not None
            else self.embedder.embed_update(update)
        )
        d_shift = 0.0
        if self._fitted:
            is_v6, net_int, plen = _parse_prefix(update.prefix)
            exact, supernet = self._lookup_prefix_or_supernet(is_v6, net_int, plen)
            ref = exact or supernet
            if ref is not None:
                d_shift = self._dist_normalized(vec, ref.centroid)
                if origin is not None and ref.origins and origin not in ref.origins:
                    v_origin = 1.0
            elif origin is not None and origin in self._origin_baselines:
                d_shift = self._dist_normalized(
                    vec, self._origin_baselines[origin].centroid
                )
            elif origin is not None and as_path:
                origin_vec = self.embedder.embed_as(origin)
                d_shift = self._dist_normalized(origin_vec, vec)
            else:
                d_shift = 0.0
        elif origin is not None and as_path:
            origin_vec = self.embedder.embed_as(origin)
            d_shift = self._dist_normalized(origin_vec, vec)

        # Component (b): CAIDA Gao-Rexford valley violation (0-valley invariant)
        valley_count = 0
        unknown_edges = 0
        v_valley = 0.0
        if len(as_path) >= 2:
            if self.caida is not None:
                vf_report = validate_valley_free(as_path, self.caida)
                valley_count = vf_report.valley_count
                unknown_edges = vf_report.unknown_edges
                v_valley = 1.0 if valley_count >= 1 else 0.0
            else:
                v_valley = valley_free_violation(as_path)
                valley_count = 1 if v_valley > 0.0 else 0

        # Component (c): Non-contiguous AS-path loop or bogon ASN
        v_loop = 0.0
        if as_path and (
            has_non_contiguous_loop(as_path)
            or any(
                _is_bogon_asn(int(asn), flag_private_asns=self.flag_private_asns)
                for asn in as_path
            )
        ):
            v_loop = 1.0

        # Exact scale-invariant RMS over the active (enabled) components:
        # ``m_active`` is the count of enabled unit-bounded [0, 1] terms, so
        # the composite stays in [0, 1] under any ablation with zero magic
        # scaling constants.
        active = [
            v
            for enabled, v in (
                (self.use_embedding, d_shift),
                (self.use_origin, v_origin),
                (self.use_valley, v_valley),
                (self.use_loop, v_loop),
            )
            if enabled
        ]
        score = float(math.sqrt(sum(v * v for v in active) / len(active)))
        return ScoreBreakdown(
            d_shift=float(d_shift),
            v_origin=float(v_origin),
            v_valley=float(v_valley),
            v_loop=float(v_loop),
            valley_count=valley_count,
            unknown_edges=unknown_edges,
            score=score,
        )

    def score_update(self, update: BGPUpdate) -> float:
        """Compute scalar behavioral non-conformity score ``S_t in [0.0, 1.0]``."""
        return self.score_components(update).score

    def make_score(
        self,
        update: BGPUpdate,
        incident_id: str | None = None,
        regime_id: str = "default",
    ) -> AnomalyScore:
        """Score *update* into a canonical :class:`~core.schema.AnomalyScore`."""
        raw_distance = self.score_update(update)
        origin = (
            update.origin_as
            if update.origin_as is not None
            else (update.as_path[-1] if update.as_path else update.peer_asn)
        )
        iid = (
            incident_id
            or f"inc-{uuid.uuid5(uuid.NAMESPACE_OID, f'{update.timestamp}:{update.prefix}:{origin}').hex[:12]}"
        )
        return AnomalyScore(
            incident_id=iid,
            timestamp=update.timestamp,
            prefix=update.prefix,
            origin_as=int(origin),
            as_path=list(update.as_path),
            raw_distance=raw_distance,
            embedding_dimension=self.embedder.dim,
            regime_id=regime_id,
        )

    def score_batch(self, updates: Sequence[BGPUpdate]) -> list[AnomalyScore]:
        """Score a sequence of BGP updates into :class:`~core.schema.AnomalyScore` objects."""
        return [self.make_score(upd) for upd in updates]


__all__ = [
    "MetricName",
    "NonConformityScorer",
    "ScoreBreakdown",
    "cosine_distance",
    "euclidean_distance",
]
