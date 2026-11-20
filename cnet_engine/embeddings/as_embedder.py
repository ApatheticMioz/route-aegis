"""Deterministic SplitMix64 Rademacher feature-hashing AS-path embedder.

Honest description of the representation (no learned / "semantic" claims):

- Each ASN and each CAIDA edge is mapped to a **unit-norm Rademacher vector**
  in R^d by a deterministic SplitMix64 stream (Steele et al., OOPSLA 2014) —
  the standard unparameterized feature-hashing construction. There are no
  learned weights, no neural networks, and no semantic model; distinct keys
  behave as independent unit vectors with cosine ~ N(0, 1/d) in expectation.
- **Per-ASN representation** is the **equal-energy unit-sphere combination**
  of the identity hash ``u_id`` and (when CAIDA/tier info is present) the
  structural-profile hash ``u_struct``::

      e(asn) = (u_id + u_struct) / ||u_id + u_struct||_2      (CAIDA present)
      e(asn) = u_id                                          (no CAIDA info)

  Both summands are unit vectors, so the sum has energy in [0, 2] and the
  normalization makes the result exactly unit-norm at **equal energy**
  (zero free-mixing hyperparameter).
- **Positional weighting** along the prepend-collapsed spine uses the
  **parameter-free harmonic decay** ``w_i = 1 / (1 + i)`` where ``i`` is the
  hop distance from the origin AS (origin weight 1, first transit 1/2, second
  1/3, ...), normalized so the weights sum to one. The harmonic series is the
  canonical zero-decay-constant positional prior (it is the unique decay
  family whose successive ratios ``w_{i+1}/w_i = i/(i+1) -> 1`` require no
  tuning parameter).
- **Directed CAIDA edge subspace** (when edges exist and CAIDA is attached):
  the path vector is the equal-energy unit-normalized sum of the unit-normalized
  spine-weighted path vector ``u_path`` and the unit-normalized sum of
  edge-direction hashes ``u_edge``::

      e(path) = (u_path + u_edge) / ||u_path + u_edge||_2

  (falls back to ``u_path`` alone when no directed edges are known).
"""

from __future__ import annotations

import math
import zlib
from collections.abc import Mapping, Sequence

import numpy as np

from cnet_engine.embeddings.gao_rexford import infer_tier
from cnet_engine.telemetry.mrt_reader import (
    CAIDARelationships,
    collapse_consecutive_prepends,
)
from core.schema import BGPUpdate

_MASK64 = 0xFFFFFFFFFFFFFFFF
_DIR_CODES: dict[str, int] = {"c2p": 1, "p2p": 2, "p2c": 3, "unknown": 0}
_TIER_CODES: dict[str, int] = {"stub": 1, "transit": 2, "tier1": 3}


def _splitmix64(x: int) -> int:
    """Fast 64-bit mixing function (Steele et al., OOPSLA 2014)."""
    z = (x + 0x9E3779B97F4A7C15) & _MASK64
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & _MASK64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & _MASK64
    return z ^ (z >> 31)


def _hashed_dense_vector(seed: int, dim: int) -> np.ndarray:
    """Deterministic unit-norm Rademacher feature-hashing vector in O(dim).

    Each of the ``dim`` coordinates is an independent +/-1 bit drawn from the
    SplitMix64 stream seeded by ``seed``, then the whole vector is divided by
    ``sqrt(dim)`` so the result lies exactly on the unit sphere S^{d-1}.
    """
    out = np.empty(dim, dtype=np.float64)
    state = seed & _MASK64
    idx = 0
    while idx < dim:
        state = _splitmix64(state)
        for shift in range(64):
            if idx >= dim:
                break
            out[idx] = 1.0 if ((state >> shift) & 1) else -1.0
            idx += 1
    out /= math.sqrt(dim)
    return out


def _unit_or_zero(vec: np.ndarray) -> np.ndarray:
    """Normalize *vec* to unit norm; return zero vector when it is degenerate."""
    norm = float(np.linalg.norm(vec))
    if norm > 0.0:
        vec = vec / norm
    return vec


def _equal_energy_unit(sum_vec: np.ndarray) -> np.ndarray:
    """Unit-normalize the equal-energy sum of unit-norm component vectors."""
    return _unit_or_zero(sum_vec)


class ASEmbedder:
    """Deterministic O(L) SplitMix64 Rademacher feature-hashing AS-path embedder.

    All vectors are unit-norm; all combination rules are parameter-free
    (harmonic positional decay ``1/(1+i)`` and equal-energy unit-sphere
    sums). Constructor keeps backward-compatible defaults
    (``dim=128``, ``caida``, ``tier_map``); a legacy ``decay`` kwarg is
    accepted for signature compatibility and defaults to ``None`` (harmonic
    mode) — any non-None finite value is used as an exponential-decay
    override only if explicitly requested by the caller.
    """

    def __init__(
        self,
        dim: int = 128,
        decay: float | None = None,
        caida: CAIDARelationships | None = None,
        tier_map: Mapping[int, str] | None = None,
    ) -> None:
        if dim <= 0:
            raise ValueError("Embedding dimension `dim` must be positive.")
        if decay is not None and decay < 0.0:
            raise ValueError("Optional positional decay override must be non-negative.")
        self.dim = int(dim)
        # None => parameter-free harmonic decay (default, zero hyperparameters).
        self.decay: float | None = None if decay is None else float(decay)
        self.caida = caida
        self.tier_map = dict(tier_map) if tier_map is not None else None
        self._as_cache: dict[int, np.ndarray] = {}
        self._edge_cache: dict[tuple[int, int, int], np.ndarray] = {}
        self._struct_cache: dict[tuple[int, int, int, int], np.ndarray] = {}
        self._empty_vec = _hashed_dense_vector(0x454D5054595F5041, self.dim)
        self._weights_cache: dict[int, np.ndarray] = {}

    def _structural_features(self, asn: int) -> np.ndarray:
        """Unit-norm hash of (tier, degree-bucket, provider-bucket, customer-bucket)."""
        tier = infer_tier(asn, caida=self.caida, tier_map=self.tier_map)
        tier_code = _TIER_CODES.get(tier, 1)
        if self.caida is not None and asn in self.caida.all_asns:
            deg = self.caida.degree(asn)
            deg_b = int(math.log2(deg + 1))
            prov_b = int(math.log2(len(self.caida.providers_of(asn)) + 1))
            cust_b = int(math.log2(len(self.caida.customers_of(asn)) + 1))
        else:
            deg_b = 0
            prov_b = 0
            cust_b = 0
        key = (tier_code, deg_b, prov_b, cust_b)
        cached = self._struct_cache.get(key)
        if cached is None:
            seed = (
                (tier_code * 0x9E3779B97F4A7C15)
                ^ (deg_b * 0xBF58476D1CE4E5B9)
                ^ (prov_b * 0x94D049BB133111EB)
                ^ (cust_b * 0xD6E8FEB86659FD93)
                ^ 0xA5A5A5A5A5A5A5A5
            )
            cached = _hashed_dense_vector(seed, self.dim)
            self._struct_cache[key] = cached
        return cached

    def embed_as(self, asn: int) -> np.ndarray:
        """Equal-energy unit-sphere combination of identity + structural hashes.

        ``u_id`` and ``u_struct`` are each unit-norm SplitMix64 Rademacher
        vectors; when CAIDA/tier information is available the result is
        ``(u_id + u_struct) / ||u_id + u_struct||_2`` (equal energy),
        otherwise the bare unit-norm identity hash ``u_id``.
        """
        key = int(asn)
        cached = self._as_cache.get(key)
        if cached is not None:
            return cached

        id_vec = _hashed_dense_vector((key + 1) * 0x9E3779B97F4A7C15, self.dim)
        struct_vec = self._structural_features(key)
        has_structural_info = (
            self.caida is not None and key in self.caida.all_asns
        ) or self.tier_map is not None
        if has_structural_info:
            vec = _equal_energy_unit(id_vec + struct_vec)
        else:
            vec = id_vec
        self._as_cache[key] = vec
        return vec

    def _edge_vector(
        self, sender_as: int, receiver_as: int, dir_code: int
    ) -> np.ndarray:
        key = (sender_as, receiver_as, dir_code)
        cached = self._edge_cache.get(key)
        if cached is not None:
            return cached
        seed = (
            (sender_as * 0x9E3779B97F4A7C15)
            ^ (receiver_as * 0xBF58476D1CE4E5B9)
            ^ ((dir_code + 7) * 0x94D049BB133111EB)
        )
        vec = _hashed_dense_vector(seed, self.dim)
        if len(self._edge_cache) < 250_000:
            self._edge_cache[key] = vec
        return vec

    def positional_weights(self, length: int) -> np.ndarray:
        """Origin-anchored positional weights for a spine of *length* hops.

        Default (``self.decay is None``): **parameter-free harmonic decay**
        ``w_i = 1/(1+i)`` with ``i`` = hop distance from the origin AS,
        normalized to sum to one (origin gets the largest share). If a finite
        non-negative ``decay`` was explicitly supplied, the legacy exponential
        ``exp(-decay * i)`` is used instead (backward compatibility only).
        """
        if length <= 0:
            return np.empty(0, dtype=np.float64)
        cached = self._weights_cache.get(length)
        if cached is not None:
            return cached
        if self.decay is None:
            dists = np.arange(1, length + 1, dtype=np.float64)  # 1/(1+i), i=0..L-1
            w = 1.0 / dists
        else:
            dists = np.arange(length - 1, -1, -1, dtype=np.float64)
            w = np.exp(-self.decay * dists)
        w /= float(w.sum())
        self._weights_cache[length] = w
        return w

    def embed_path(self, as_path: Sequence[int]) -> np.ndarray:
        """Encode *as_path* into a unit-norm ``(dim,)`` behavioral embedding in O(L).

        The prepend-collapsed spine is combined with origin-anchored harmonic
        weights into a unit-normalized path vector ``u_path``. When CAIDA is
        attached and the path has directed edges, the unit-normalized sum of
        edge-direction hashes ``u_edge`` is combined at **equal energy**:
        ``e = (u_path + u_edge) / ||u_path + u_edge||_2``.
        """
        collapsed = collapse_consecutive_prepends(as_path)
        if not collapsed:
            return self._empty_vec.copy()

        weights = self.positional_weights(len(collapsed))
        accum = np.zeros(self.dim, dtype=np.float64)
        for asn, w in zip(collapsed, weights):
            accum += float(w) * self.embed_as(asn)
        u_path = _unit_or_zero(accum)

        n_edges = len(collapsed) - 1
        if n_edges > 0 and self.caida is not None:
            edge_accum = np.zeros(self.dim, dtype=np.float64)
            for idx in range(n_edges, 0, -1):
                sender = collapsed[idx]
                receiver = collapsed[idx - 1]
                dir_str = self.caida.edge_direction(sender, receiver)
                edge_accum += self._edge_vector(
                    sender, receiver, _DIR_CODES[dir_str]
                )
            u_edge = _unit_or_zero(edge_accum)
            if float(np.linalg.norm(u_edge)) > 0.0:
                return _equal_energy_unit(u_path + u_edge)
        return u_path

    def embed_update(self, update: BGPUpdate) -> np.ndarray:
        """Encode a :class:`~core.schema.BGPUpdate` into its behavioral vector."""
        if update.as_path:
            return self.embed_path(update.as_path)
        if update.origin_as is not None:
            return self.embed_as(update.origin_as)
        if update.update_type == "W":
            pfx_crc = zlib.crc32(update.prefix.encode("ascii"))
            seed = (
                (pfx_crc << 32) ^ (int(update.peer_asn) * 0x9E3779B97F4A7C15)
            ) & _MASK64
            return _hashed_dense_vector(seed ^ 0x5749544844524157, self.dim)
        return self.embed_as(update.peer_asn)


__all__ = ["ASEmbedder"]
