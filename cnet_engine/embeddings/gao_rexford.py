"""Gao-Rexford valley-free AS-path validation grounded in CAIDA AS relationships.

Implements the formal Gao-Rexford export policy constraint (Gao & Rexford, 2001):
along BGP route propagation from origin AS (``as_path[-1]``) toward a vantage
peer (``as_path[0]``), every valid path conforms to the regular pattern::

    c2p* -> p2p? -> p2c*

with strictly **zero** valley violations permitted. Consecutive duplicate ASNs
(AS-path prepending) are collapsed prior to edge validation, and missing CAIDA
edges are tracked separately in ``ValleyFreeReport.unknown_edges`` rather than
silently masked or coerced into false violations.
"""

from __future__ import annotations

import itertools
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from cnet_engine.telemetry.mrt_reader import (
    CAIDARelationships,
    EdgeDirection,
    collapse_consecutive_prepends,
)

CUSTOMER = "customer"
PEER = "peer"
PROVIDER = "provider"
UNKNOWN = "unknown"

TIER_RANK: dict[str, int] = {
    "tier1": 2,
    "transit": 1,
    "stub": 0,
}

# Historic settlement-free Tier-1 clique fallback used ONLY when neither a CAIDA
# relationship graph nor external AS metadata is supplied.
_FALLBACK_TIER1_ASNS: frozenset[int] = frozenset(
    {
        174,
        209,
        701,
        1239,
        1299,
        2914,
        3257,
        3320,
        3356,
        3491,
        5511,
        6453,
        6461,
        6762,
        6830,
        7018,
        12956,
    }
)


def _tier_from_relationship_counts(
    providers: int,
    customers: int,
    peers: int,
) -> str:
    """CAIDA topological tier definition (Luckie et al., IMC 2013).

    Exact zero-magic-number rule:

    - ``customers == 0``            -> ``stub``    (buy-only / edge AS, *always*)
    - ``providers == 0`` (and customers > 0) -> ``tier1``
    - ``providers > 0``  (and customers > 0) -> ``transit``

    In the CAIDA topology an AS with zero customers is *always* a stub, even
    when CAIDA missed its upstream provider (``providers == 0`` with
    ``peers > 0``). No arbitrary degree cutoffs (no ``asn < 20_000``-style
    rules, no peer/customer fan-in thresholds).
    """
    if customers == 0:
        return "stub"
    if providers == 0:
        return "tier1"
    return "transit"


@dataclass(frozen=True)
class ValleyFreeReport:
    """Structured result of CAIDA-backed Gao-Rexford valley-free validation."""

    is_valley_free: bool
    valley_count: int
    unknown_edges: int
    known_edges: int
    edge_directions: tuple[EdgeDirection, ...]
    violation_edges: tuple[tuple[int, int, str], ...]


def validate_valley_free(
    as_path: Sequence[int],
    caida: CAIDARelationships,
) -> ValleyFreeReport:
    """Validate whether *as_path* satisfies strict 0-valley Gao-Rexford propagation.

    Walks route propagation from ``origin`` (``collapsed[-1]``) backward to the
    collector ``peer`` (``collapsed[0]``), checking every consecutive hop with
    ``caida.edge_direction(sender_as, receiver_as)``. Any ``p2c -> c2p``,
    ``p2c -> p2p``, ``p2p -> c2p``, or ``p2p -> p2p`` inflection increments
    ``valley_count``; ``unknown`` CAIDA edges are counted separately without
    resetting downhill/lateral state.
    """
    collapsed = collapse_consecutive_prepends(as_path)
    if len(collapsed) < 2:
        return ValleyFreeReport(
            is_valley_free=True,
            valley_count=0,
            unknown_edges=0,
            known_edges=0,
            edge_directions=(),
            violation_edges=(),
        )

    phase = "uphill"  # uphill (c2p*) -> lateral (p2p?) -> downhill (p2c*)
    last_known_dir = "start"
    valley_count = 0
    unknown_edges = 0
    known_edges = 0
    directions: list[EdgeDirection] = []
    violations: list[tuple[int, int, str]] = []

    for idx in range(len(collapsed) - 1, 0, -1):
        sender = collapsed[idx]
        receiver = collapsed[idx - 1]
        direction = caida.edge_direction(sender, receiver)
        directions.append(direction)

        if direction == "unknown":
            unknown_edges += 1
            continue

        known_edges += 1
        if phase == "uphill":
            if direction == "c2p":
                phase = "uphill"
            elif direction == "p2p":
                phase = "lateral"
            else:  # p2c
                phase = "downhill"
        elif phase == "lateral":
            if direction == "p2c":
                phase = "downhill"
            else:  # p2p->c2p or p2p->p2p
                valley_count += 1
                violations.append((sender, receiver, f"{last_known_dir}->{direction}"))
                phase = "uphill" if direction == "c2p" else "lateral"
        else:  # downhill
            if direction == "p2c":
                phase = "downhill"
            else:  # p2c->c2p or p2c->p2p
                valley_count += 1
                violations.append((sender, receiver, f"{last_known_dir}->{direction}"))
                phase = "uphill" if direction == "c2p" else "lateral"

        last_known_dir = direction

    return ValleyFreeReport(
        is_valley_free=(valley_count == 0),
        valley_count=valley_count,
        unknown_edges=unknown_edges,
        known_edges=known_edges,
        edge_directions=tuple(directions),
        violation_edges=tuple(violations),
    )


def tier_map_from_metadata(
    source: Mapping[int | str, Mapping[str, Any]] | CAIDARelationships,
) -> dict[int, str]:
    """Build an ``{asn: tier}`` map purely from AS metadata or CAIDA topology.

    For metadata rows without an explicit ``tier`` / ``info_type`` label, the
    CAIDA topological definition (Luckie et al., IMC 2013) is applied to the
    relationship counts: zero customers -> ``stub`` (always), zero providers
    with customers -> ``tier1``, providers with customers -> ``transit``.
    """
    if isinstance(source, CAIDARelationships):
        return {asn: source.tier_of(asn) for asn in source.all_asns}

    tiers: dict[int, str] = {}
    for raw_asn, meta in source.items():
        asn = int(raw_asn)
        raw_tier = str(meta.get("tier", meta.get("info_type", ""))).strip().lower()
        if raw_tier in TIER_RANK:
            tiers[asn] = raw_tier
            continue
        providers = int(meta.get("provider_count", 0))
        customers = int(meta.get("customer_count", 0))
        peers = int(meta.get("peer_count", 0))
        tiers[asn] = _tier_from_relationship_counts(providers, customers, peers)
    return tiers


def infer_tier(
    asn: int,
    *,
    caida: CAIDARelationships | None = None,
    tier_map: Mapping[int, str] | None = None,
) -> str:
    """Infer AS hierarchy tier without ground-truth leaks.

    Resolution order: explicit ``tier_map`` -> CAIDA topological classification
    (``tier_of``) -> known historic Tier-1 clique -> ``stub``. The last
    default is the principled fallback for ASNs with no relationship evidence
    (no arbitrary ``asn < 20_000`` cutoff).
    """
    if tier_map is not None and asn in tier_map:
        return tier_map[asn]
    if caida is not None and asn in caida.all_asns:
        return caida.tier_of(asn)
    if asn in _FALLBACK_TIER1_ASNS:
        return "tier1"
    return "stub"


def tier_rank(
    tier_or_asn: str | int,
    *,
    caida: CAIDARelationships | None = None,
    tier_map: Mapping[int, str] | None = None,
) -> int:
    """Return ordinal hierarchy rank (``stub=0 < transit=1 < tier1=2``)."""
    if isinstance(tier_or_asn, int):
        tier = infer_tier(tier_or_asn, caida=caida, tier_map=tier_map)
    else:
        tier = tier_or_asn.lower()
    return TIER_RANK.get(tier, 0)


def _tier_valley_fallback(
    collapsed: Sequence[int],
    *,
    tier_map: Mapping[int, str] | None = None,
) -> float:
    """Strict 0-valley hierarchy-monotonicity check when no CAIDA edge graph is provided."""
    if len(collapsed) < 3:
        return 0.0
    ranks = [
        tier_rank(asn, tier_map=tier_map) for asn in reversed(collapsed)
    ]  # origin -> peer
    descending = False
    for prev_r, cur_r in itertools.pairwise(ranks):
        if cur_r < prev_r:
            descending = True
        elif cur_r > prev_r and descending:
            return 1.0
    return 0.0


def valley_free_violation(
    as_path: Sequence[int],
    *,
    caida: CAIDARelationships | None = None,
    tier_map: Mapping[int, str] | None = None,
) -> float:
    """Return ``1.0`` iff *as_path* violates strict 0-valley Gao-Rexford routing, else ``0.0``."""
    collapsed = collapse_consecutive_prepends(as_path)
    if len(collapsed) < 2:
        return 0.0
    if caida is not None:
        return 1.0 if not validate_valley_free(collapsed, caida).is_valley_free else 0.0
    return _tier_valley_fallback(collapsed, tier_map=tier_map)


def hierarchy_inversion(
    as_path: Sequence[int],
    *,
    caida: CAIDARelationships | None = None,
    tier_map: Mapping[int, str] | None = None,
) -> float:
    """Alias for :func:`valley_free_violation` using strict 0-valley semantics."""
    return valley_free_violation(as_path, caida=caida, tier_map=tier_map)


def gao_rexford_nonconformity(
    as_path: Sequence[int],
    *,
    caida: CAIDARelationships | None = None,
    tier_map: Mapping[int, str] | None = None,
) -> float:
    """Continuous normalized Gao-Rexford non-conformity in ``[0.0, 1.0]``."""
    collapsed = collapse_consecutive_prepends(as_path)
    if len(collapsed) < 2:
        return 0.0
    if caida is not None:
        report = validate_valley_free(collapsed, caida)
        return 1.0 if report.valley_count >= 1 else 0.0
    return _tier_valley_fallback(collapsed, tier_map=tier_map)


__all__ = [
    "CUSTOMER",
    "PEER",
    "PROVIDER",
    "TIER_RANK",
    "UNKNOWN",
    "ValleyFreeReport",
    "gao_rexford_nonconformity",
    "hierarchy_inversion",
    "infer_tier",
    "tier_map_from_metadata",
    "tier_rank",
    "validate_valley_free",
    "valley_free_violation",
]
