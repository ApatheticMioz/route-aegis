"""
Deterministic AS behavioral embedder.

Generates a ``d``-dimensional behavioral vector ``v in R^d`` (default ``d=128``)
for an Autonomous System (ASN) from semantic feature hashing of registry
metadata (PeeringDB-style fields), peering intent, AS degree, and role. The
design is fully deterministic and stateless, so it is reproducible across
processes and trivially low-latency for per-update evaluation.

Also encodes an ordered AS-PATH sequence into an *aggregated transit vector*
using decaying positional weights ``w_k = exp(-decay * k) / sum(w)``.
"""

from __future__ import annotations

import hashlib
from typing import Any, Mapping, Optional, Sequence

import numpy as np

DEFAULT_DIMENSION = 128
DEFAULT_DECAY = 0.1


class ASEmbedder:
    """Deterministic semantic feature-hashing embedder for AS behavior."""

    def __init__(self, dim: int = DEFAULT_DIMENSION, decay: float = DEFAULT_DECAY) -> None:
        if dim <= 0:
            raise ValueError(f"dim must be positive, got {dim}")
        if decay <= 0:
            raise ValueError(f"decay must be positive, got {decay}")
        self.dim = int(dim)
        self.decay = float(decay)

    # ------------------------------------------------------------------ #
    # Low-level hashing primitives
    # ------------------------------------------------------------------ #

    def _feature_vector(self, features: Sequence[tuple[str, float]]) -> np.ndarray:
        """
        Feature-hashing projection of ``((name, weight), ...)`` into R^dim.

        Each feature contributes ``weight * sign`` to bucket ``index`` where
        ``(index, sign)`` are derived from a SHA-256 digest of the feature
        name (a deterministic two-universal hash). The result is L2-normalized
        when nonzero so cosine distance is well-defined downstream.
        """
        vec = np.zeros(self.dim, dtype=np.float64)
        for name, weight in features:
            if weight == 0.0:
                continue
            digest = hashlib.sha256(name.encode("utf-8")).digest()
            index = int.from_bytes(digest[:8], "big") % self.dim
            sign = 1.0 if digest[8] % 2 == 0 else -1.0
            vec[index] += sign * weight
        norm = float(np.linalg.norm(vec))
        if norm > 0.0:
            vec = vec / norm
        return vec

    # ------------------------------------------------------------------ #
    # Feature extraction
    # ------------------------------------------------------------------ #

    def _extract_features(
        self,
        asn: int,
        metadata: Optional[Mapping[str, Any]] = None,
        degree: Optional[float] = None,
    ) -> list[tuple[str, float]]:
        """
        Build the weighted semantic feature list for an AS.

        Metadata keys (all optional, PeeringDB-style): ``name``, ``org_id``,
        ``info_type``, ``policy_general``, ``has_mutual_peering``.
        ``degree`` (optional) encodes AS degree / connectivity scale.
        """
        metadata = dict(metadata or {})
        features: list[tuple[str, float]] = []

        def add(key: str, value: Any, weight: float = 1.0) -> None:
            if value is None or value == "":
                return
            features.append((f"{key}:{value}", weight))

        # Identity features.
        add("asn", asn, 1.0)
        add("name", metadata.get("name"))
        add("org", metadata.get("org_id"))

        # PeeringDB semantic policy profile.
        add("type", metadata.get("info_type"))
        add("policy", metadata.get("policy_general"))
        if metadata.get("has_mutual_peering") is not None:
            add("mutual_peering", str(bool(metadata["has_mutual_peering"])))

        # Topological degree / role features.
        if degree is not None:
            degree = float(degree)
            if degree > 0.0:
                # Log-scale so hub and leaf ASes are both representable.
                add("degree", f"{np.log1p(degree):.4f}", 1.0)
            if degree >= 100.0:
                add("role", "hub")
            elif degree >= 10.0:
                add("role", "transit")
            else:
                add("role", "edge")

        return features

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #

    def embed_as(
        self,
        asn: int,
        metadata: Optional[Mapping[str, Any]] = None,
        degree: Optional[float] = None,
    ) -> np.ndarray:
        """Embed a single AS into a ``d``-dimensional behavioral vector."""
        features = self._extract_features(asn, metadata, degree)
        return self._feature_vector(features)

    def positional_weights(self, length: int) -> np.ndarray:
        """Decaying positional weights ``w_k = exp(-decay * k) / sum(w)``."""
        if length <= 0:
            raise ValueError(f"path length must be positive, got {length}")
        k = np.arange(length, dtype=np.float64)
        raw = np.exp(-self.decay * k)
        return raw / raw.sum()

    def embed_path(self, as_path: Sequence[int]) -> np.ndarray:
        """
        Aggregate an AS-PATH into a transit vector:

            v_path = sum_k w_k * v(as_path[k]),  w_k = exp(-0.1k)/sum(w)

        Empty paths yield the zero vector (no transit context available).
        """
        if not as_path:
            return np.zeros(self.dim, dtype=np.float64)
        weights = self.positional_weights(len(as_path))
        vec = np.zeros(self.dim, dtype=np.float64)
        for weight, asn in zip(weights, as_path):
            vec = vec + weight * self.embed_as(int(asn))
        return vec
