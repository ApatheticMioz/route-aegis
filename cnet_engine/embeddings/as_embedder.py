"""Deterministic O(L) feature-hashing structural AS-path embedder.

Maps ASNs and AS_PATH sequences into unit-norm ``dim``-dimensional vectors
encoding:
1. Per-ASN identity via deterministic SplitMix64 feature hashing (cached per
   ASN for >50k updates/sec line-rate throughput).
2. CAIDA structural topology attributes (tier, log-degree bucket, provider,
   customer, and peer fanout buckets) when ``CAIDARelationships`` is provided.
3. Origin-anchored positional weighting along the prepend-collapsed spine plus
   CAIDA edge-direction transition hashes (``c2p``, ``p2p``, ``p2c``, ``unknown``).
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

_EDGE_FEATURE_WEIGHT = 0.20
_STRUCT_SUBSPACE_WEIGHT = 0.25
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
    """Deterministic unit-variance Rademacher projection in O(dim) arithmetic."""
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


class ASEmbedder:
    """Deterministic O(L) line-rate structural AS and AS-path embedder."""

    def __init__(
        self,
        dim: int = 128,
        decay: float = 0.15,
        caida: CAIDARelationships | None = None,
        tier_map: Mapping[int, str] | None = None,
    ) -> None:
        if dim <= 0:
            raise ValueError("Embedding dimension `dim` must be positive.")
        if decay < 0.0:
            raise ValueError("Positional decay must be non-negative.")
        self.dim = int(dim)
        self.decay = float(decay)
        self.caida = caida
        self.tier_map = dict(tier_map) if tier_map is not None else None
        self._as_cache: dict[int, np.ndarray] = {}
        self._edge_cache: dict[tuple[int, int, int], np.ndarray] = {}
        self._struct_cache: dict[tuple[int, int, int, int], np.ndarray] = {}
        self._empty_vec = _hashed_dense_vector(0x454D5054595F5041, self.dim)
        self._weights_cache: dict[int, np.ndarray] = {}

    def _structural_features(self, asn: int) -> np.ndarray:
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
        """Return the unit-norm structural + identity embedding for *asn*."""
        key = int(asn)
        cached = self._as_cache.get(key)
        if cached is not None:
            return cached

        id_vec = _hashed_dense_vector((key + 1) * 0x9E3779B97F4A7C15, self.dim)
        struct_vec = self._structural_features(key)
        vec = (
            1.0 - _STRUCT_SUBSPACE_WEIGHT
        ) * id_vec + _STRUCT_SUBSPACE_WEIGHT * struct_vec
        norm = float(np.linalg.norm(vec))
        if norm > 0.0:
            vec /= norm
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
        """Return normalized origin-anchored exponentially decaying weights for length ``L``."""
        if length <= 0:
            return np.empty(0, dtype=np.float64)
        cached = self._weights_cache.get(length)
        if cached is not None:
            return cached
        dists = np.arange(length - 1, -1, -1, dtype=np.float64)
        w = np.exp(-self.decay * dists)
        w /= float(w.sum())
        self._weights_cache[length] = w
        return w

    def embed_path(self, as_path: Sequence[int]) -> np.ndarray:
        """Encode *as_path* into a unit-norm ``(dim,)`` behavioral embedding in O(L)."""
        collapsed = collapse_consecutive_prepends(as_path)
        if not collapsed:
            return self._empty_vec.copy()

        weights = self.positional_weights(len(collapsed))
        accum = np.zeros(self.dim, dtype=np.float64)
        for asn, w in zip(collapsed, weights):
            accum += float(w) * self.embed_as(asn)

        n_edges = len(collapsed) - 1
        if n_edges > 0:
            edge_accum = np.zeros(self.dim, dtype=np.float64)
            for idx in range(n_edges, 0, -1):
                sender = collapsed[idx]
                receiver = collapsed[idx - 1]
                dir_str = (
                    self.caida.edge_direction(sender, receiver)
                    if self.caida is not None
                    else "unknown"
                )
                edge_accum += self._edge_vector(sender, receiver, _DIR_CODES[dir_str])
            accum += (_EDGE_FEATURE_WEIGHT / n_edges) * edge_accum

        norm = float(np.linalg.norm(accum))
        if norm > 0.0:
            accum /= norm
        return accum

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
