"""
Deterministic AS behavioral embedder with a Gao-Rexford-augmented projection.

Generates a ``d``-dimensional behavioral vector ``v in R^d`` (default ``d=128``)
for an Autonomous System (ASN) from semantic feature hashing of registry
metadata (PeeringDB-style fields), peering intent, AS degree, and role. The
design is fully deterministic and stateless, so it is reproducible across
processes and trivially low-latency for per-update evaluation.

Also encodes an ordered AS-PATH sequence into an *aggregated transit vector*
using decaying positional weights ``w_k = exp(-decay * k) / sum(w)``.

**C7 enrichment.** Beyond the base behavioral vector, the embedder exposes a
Gao-Rexford-hierarchy projection that makes the semantic distance sensitive to
the *commercial relationship* between the announced origin and the RPKI-
authorized origin:

* :meth:`embed_as_hierarchy` augments an AS vector with its inferred
  Gao-Rexford tier (``customer`` / ``peer`` / ``provider``), derived from
  PeeringDB policy (``info_type`` / ``policy_general``) and transit position /
  degree;
* :meth:`path_valley_free_indicator` / :meth:`path_tiers` compute the
  **AS-path valley-free violation** indicator from the path's tier sequence;
* :meth:`gao_rexford_nonconformity` produces the composite Gao-Rexford
  non-conformity ``R`` in ``[0, 1]`` that
  :mod:`cnet_engine.scoring.scorer` adds to ``S_t``.

Together these make ``S_t`` cleanly separate a route leak (a valley-free
customer-transit violation: a customer/peer re-originating a provider's prefix)
from benign traffic engineering (routine prepending / maintenance by the
authorized origin, which stays valley-free) — resolving the static overlap of
the base embedding identified in the initial C6 report. See
:mod:`cnet_engine.embeddings.gao_rexford` for the primitives.
"""

from __future__ import annotations

import hashlib
from typing import Any, Callable, Iterable, Mapping, Optional, Sequence

import numpy as np

from cnet_engine.embeddings.gao_rexford import (
    CUSTOMER,
    TIER_ORDER,
    gao_rexford_nonconformity,
    infer_tier,
    tier_rank,
    valley_free_violation,
)

DEFAULT_DIMENSION = 128
DEFAULT_DECAY = 0.1


class ASEmbedder:
    """Deterministic semantic feature-hashing embedder for AS behavior."""

    def __init__(
        self,
        dim: int = DEFAULT_DIMENSION,
        decay: float = DEFAULT_DECAY,
    ) -> None:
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
    # Gao-Rexford hierarchy helpers
    # ------------------------------------------------------------------ #

    def infer_asn_tier(
        self,
        metadata: Optional[Mapping[str, Any]] = None,
        degree: Optional[float] = None,
    ) -> str:
        """Infer the Gao-Rexford tier for an AS from PeeringDB-style metadata."""
        metadata = metadata or {}
        return infer_tier(
            info_type=metadata.get("info_type"),
            policy_general=metadata.get("policy_general"),
            degree=degree,
        )

    def tier_of(
        self,
        metadata: Optional[Mapping[str, Any]] = None,
        degree: Optional[float] = None,
    ) -> int:
        """Numeric rank (0=customer, 1=peer, 2=provider) for an AS's tier."""
        return tier_rank(self.infer_asn_tier(metadata, degree))

    def path_tiers(
        self,
        as_path: Sequence[int],
        tier_resolver: Optional[Callable[[int], str]] = None,
    ) -> list[str]:
        """Resolve the Gao-Rexford tier of every AS in an AS-PATH.

        ``tier_resolver`` maps an ASN to a tier string (e.g. a registry-based
        resolver); when absent every AS defaults to the conservative
        ``customer`` tier (no PeeringDB data -> lowest tier).
        """
        if tier_resolver is None:
            return [CUSTOMER] * len(as_path)
        return [str(tier_resolver(int(a))) for a in as_path]

    # ------------------------------------------------------------------ #
    # Feature extraction (base behavioral vector — unchanged, deterministic)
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

    def _extract_features_hierarchy(
        self,
        asn: int,
        metadata: Optional[Mapping[str, Any]] = None,
        degree: Optional[float] = None,
        tier: Optional[str] = None,
    ) -> list[tuple[str, float]]:
        """Base features plus the inferred Gao-Rexford tier (a stronger feature)."""
        features = self._extract_features(asn, metadata, degree)
        if tier is None:
            tier = self.infer_asn_tier(metadata, degree)
        features.append((f"gao_rexford_tier:{tier}", 2.0))
        features.append((f"gao_rexford_rank:{TIER_ORDER[tier]}", 1.0))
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

    def embed_as_hierarchy(
        self,
        asn: int,
        metadata: Optional[Mapping[str, Any]] = None,
        degree: Optional[float] = None,
        tier: Optional[str] = None,
    ) -> np.ndarray:
        """
        Gao-Rexford-augmented ``d``-dimensional behavioral vector.

        Same feature hashing as :meth:`embed_as` but with the AS's inferred
        Gao-Rexford commercial tier (``customer`` / ``peer`` / ``provider``)
        folded in as a first-class feature, so the vector space encodes the
        provider/customer hierarchy of the commercial internet.
        """
        features = self._extract_features_hierarchy(asn, metadata, degree, tier)
        return self._feature_vector(features)

    def positional_weights(self, length: int) -> np.ndarray:
        """Decaying positional weights ``w_k = exp(-decay * k) / sum(w)``."""
        if length <= 0:
            raise ValueError(f"path length must be positive, got {length}")
        k = np.arange(length, dtype=np.float64)
        raw = np.exp(-self.decay * k)
        return raw / raw.sum()

    def path_valley_free_indicator(
        self,
        as_path: Sequence[int],
        tier_resolver: Optional[Callable[[int], str]] = None,
    ) -> float:
        """Valley-free violation indicator in ``{0, 1}`` for an AS-PATH's tiers."""
        return valley_free_violation(self.path_tiers(as_path, tier_resolver))

    def gao_rexford_nonconformity(
        self,
        update_as_path: Sequence[int],
        announced_asn: int,
        authorized_asn: int,
        tier_resolver: Optional[Callable[[int], str]] = None,
        inv_weight: float = 0.35,
        valley_weight: float = 0.25,
        reorigin_weight: float = 0.4,
    ) -> float:
        """
        Composite Gao-Rexford non-conformity in ``[0, 1]`` for a BGP update.

        Blends unauthorized re-origin, the announced-origin-vs-authorized-origin
        hierarchy inversion (a customer/peer re-originating a provider's prefix —
        the valley-free customer-transit **route leak**), and the AS-path
        valley-free violation (see
        :func:`cnet_engine.embeddings.gao_rexford.gao_rexford_nonconformity`).

        A legitimate traffic-engineering update (authorized origin, valley-free)
        yields ``0.0``; a customer-transit route leak yields a large value.
        """
        path_tiers = self.path_tiers(update_as_path, tier_resolver)
        announced_tier = (
            path_tiers[0]
            if path_tiers
            else (tier_resolver(announced_asn) if tier_resolver else CUSTOMER)
        )
        authorized_tier = (
            tier_resolver(authorized_asn) if tier_resolver else CUSTOMER
        )
        return gao_rexford_nonconformity(
            announced_asn,
            authorized_asn,
            announced_tier,
            authorized_tier,
            path_tiers,
            inv_weight=inv_weight,
            valley_weight=valley_weight,
            reorigin_weight=reorigin_weight,
        )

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

    def embed_path_hierarchy(
        self,
        as_path: Sequence[int],
        tier_resolver: Optional[Callable[[int], str]] = None,
    ) -> np.ndarray:
        """Gao-Rexford-augmented transit vector (per-AS tier features weighted)."""
        if not as_path:
            return np.zeros(self.dim, dtype=np.float64)
        weights = self.positional_weights(len(as_path))
        vec = np.zeros(self.dim, dtype=np.float64)
        for weight, asn in zip(weights, as_path):
            tier = str(tier_resolver(int(asn))) if tier_resolver else None
            vec = vec + weight * self.embed_as_hierarchy(int(asn), tier=tier)
        return vec
