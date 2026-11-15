"""
Gao-Rexford commercial-hierarchy & valley-freeness primitives for CNet.

The BGP design philosophy (Gao & Rexford, 2000; Gao, 2001) organizes the
Internet into a *customer / peer / provider* hierarchy and prescribes
**valley-free** path topologies: along a valid AS-PATH the tier sequence
may ascend through customer-to-provider links, traverse at most one peer-to-peer
link at the top of the path, and then descend through provider-to-customer links.
A descent (provider -> customer) followed by an ascent (customer -> provider)
produces a "valley", which represents an illegal customer transit route leak
(RFC 7908). In a valley-free path, the number of valleys must be **zero**.

A **route leak** is a valley-free violation in which a lower-tier AS (a *customer*
or *peer*) re-originates or over-shares a *provider's* prefix, i.e. the announced
origin's hierarchy tier is at or below the authorized origin's tier while the
two ASes differ. Benign traffic engineering (routine prepending, planned
maintenance, IXP path changes) keeps the authorized origin as the origin and
stays valley-free, so it does not violate the hierarchy.

This module is pure and deterministic (no I/O, no numpy) so it can be folded
into the AS embedding space by :mod:`cnet_engine.embeddings.as_embedder` and
the non-conformity scorer, and reused by the multi-epoch drift evaluator.

Hierarchy levels are small integers: ``customer = 0`` (lowest) < ``peer = 1``
< ``provider = 2`` (highest). A lower tier announcing a higher tier's prefix is
a hierarchy inversion (a customer-transit leak).
"""

from __future__ import annotations

from typing import Callable, Iterable, Mapping, Optional, Sequence

# Canonical Gao-Rexford tiers, ordered low -> high.
CUSTOMER = "customer"
PEER = "peer"
PROVIDER = "provider"

TIER_ORDER = {CUSTOMER: 0, PEER: 1, PROVIDER: 2}
TIER_RANK = TIER_ORDER  # alias
HIERARCHY_ORDER = [CUSTOMER, PEER, PROVIDER]

# CAIDA AS-relationship edge types (serial-2 format: provider|customer|-1)
REL_P2C = -1  # provider-to-customer (u is provider of v)
REL_C2P = 1   # customer-to-provider (u is customer of v)
REL_P2P = 0   # peer-to-peer (u and v are mutual settlement-free peers)
REL_S2S = 2   # sibling-to-sibling (mutual transit)
REL_UNKNOWN = 99

# PeeringDB ``info_type`` values that place an AS in the provider/transit tier.
_PROVIDER_INFO_TYPES = {"nsp", "registry", "isp", "transit"}
_PEER_INFO_TYPES = {"ixp", "peering", "content"}  # content/IXP = settlement-free peers
# PeeringDB ``policy_general`` values that mark an open transit provider.
_OPEN_POLICIES = {"open"}
# Network-scale degree thresholds (informational; a coarse role prior).
HUB_DEGREE = 100.0
TRANSIT_DEGREE = 10.0


def infer_tier(
    info_type: Optional[str] = None,
    policy_general: Optional[str] = None,
    degree: Optional[float] = None,
) -> str:
    """
    Infer a Gao-Rexford tier from PeeringDB-style metadata and scale.

    Precedence: an explicit ``ixp`` / peer info-type wins (settlement-free
    peer); a transit/NSP/registry info-type or an *open* peering policy marks a
    provider; everything else (content/enterprise/hosting/unknown, or a
    non-open policy) is a customer. When no metadata is available the network
    degree supplies a weak prior (large degree -> provider/transit, tiny ->
    customer), defaulting to ``customer`` (the conservative, lowest tier).
    """
    it = (info_type or "").strip().lower()
    pol = (policy_general or "").strip().lower()
    if it in _PEER_INFO_TYPES:
        return PEER
    if it in _PROVIDER_INFO_TYPES:
        return PROVIDER
    if pol in _OPEN_POLICIES:
        return PROVIDER
    if info_type is None and policy_general is None and degree is not None:
        d = float(degree)
        if d >= HUB_DEGREE:
            return PROVIDER
        if d >= TRANSIT_DEGREE:
            return PEER
        return CUSTOMER
    return CUSTOMER


def tier_rank(tier: Optional[str]) -> int:
    """Numeric rank (0..2) for a tier string; unknown/None maps to ``customer``."""
    return TIER_RANK.get((tier or "").strip().lower(), TIER_RANK[CUSTOMER])


def hierarchy_inversion(
    announced_tier: str,
    authorized_tier: str,
    same_as: bool = False,
) -> float:
    """
    Gao-Rexford **origin re-hierarchy non-conformity** in ``[0, 1]``.

    ``0.0`` when the announced origin *is* the authorized origin (a legitimate
    re-announcement / prepend). When the two ASes differ, the score grows with
    the tier gap *from* the announced origin *up to* the authorized owner: a
    ``customer`` (or ``peer``) claiming to originate a ``provider``'s prefix is
    the canonical valley-free customer-transit leak and scores ``1.0``. An
    equal-tier foreign origin scores ``0.4`` and a higher-tier origin a
    ``provider``-owned prefix scores ``0.2``.
    """
    if same_as:
        return 0.0
    a = tier_rank(announced_tier)
    z = tier_rank(authorized_tier)
    if a < z:
        # lower tier claiming a higher tier's prefix: the leak signature.
        return 1.0
    if a == z:
        return 0.4
    return 0.2  # higher tier announcing a lower tier's prefix (anomalous but rarer)


def valley_free_violation(
    path_tiers: Iterable[str],
) -> float:
    """
    **Valley-freeness violation indicator** in ``{0, 1}``.

    In the Gao-Rexford commercial hierarchy (Gao 2001, RFC 7908), an AS path is
    **valley-free** if and only if it contains *no valleys*.
    Along a valid AS-PATH, the tier sequence may ascend (customer -> provider),
    traverse at most one peer link, and then descend (provider -> customer).
    A descent (provider -> customer) followed by an ascent (customer -> provider)
    produces a "valley" shape, representing an illegal customer transit route leak
    (e.g. ``provider -> customer -> provider``).

    Returns ``1.0`` if any valley is detected (``valleys >= 1``), or ``0.0``
    if the path is strictly valley-free (``valleys == 0``).
    """
    seq = [tier_rank(t) for t in path_tiers]
    if len(seq) < 3:
        return 0.0
    valleys = 0
    prev_dir: Optional[int] = None
    for i in range(1, len(seq)):
        if seq[i - 1] > seq[i]:
            direction = 1  # descending toward customer
        elif seq[i - 1] < seq[i]:
            direction = -1  # ascending toward provider
        else:
            direction = 0
        # a valley is a descent immediately followed by an ascent in the
        # non-zero direction subsequence (equal tiers are skipped)
        if prev_dir == 1 and direction == -1:
            valleys += 1
        if direction != 0:
            prev_dir = direction
    return 1.0 if valleys >= 1 else 0.0


def gao_rexford_nonconformity(
    announced_asn: int,
    authorized_asn: int,
    announced_tier: str,
    authorized_tier: str,
    path_tiers: Optional[Iterable[str]] = None,
    inv_weight: float = 0.35,
    valley_weight: float = 0.25,
    reorigin_weight: float = 0.4,
) -> float:
    """
    Composite **Gao-Rexford non-conformity** in ``[0, 1]`` for a BGP update.

    Blends three hierarchy signals:

    * **unauthorized re-origin** (``reorigin_weight``): the announced origin AS
      differs from the RPKI-authorized origin (a foreign AS claims the prefix);
    * **origin re-hierarchy inversion** (``inv_weight``): the announced origin's
      tier is at or below the authorized owner's tier (customer/peer claiming a
      provider's prefix);
    * **path valley-free violation** (``valley_weight``): the AS-path contains
      one or more valleys (``valleys >= 1``).

    The three weights sum to ``1.0`` by default, so the composite is bounded in
    ``[0, 1]`` and directly comparable across regimes. A legitimate
    traffic-engineering update (authorized origin, valley-free path) yields
    ``0.0``; a customer-transit route leak yields a large value.
    """
    same_as = (int(announced_asn) == int(authorized_asn))
    reorigin = 0.0 if same_as else 1.0
    inv = hierarchy_inversion(announced_tier, authorized_tier, same_as=same_as)
    valley = 0.0
    if path_tiers is not None:
        valley = valley_free_violation(path_tiers)
    return min(
        1.0,
        reorigin_weight * reorigin + inv_weight * inv + valley_weight * valley,
    )


def tier_map_from_metadata(
    metadata_by_asn: Mapping[int, Mapping[str, object]],
) -> Callable[[int], str]:
    """Build an ``asn -> tier`` resolver from a ``{asn: metadata}`` registry."""

    def _tier(asn: int) -> str:
        meta = metadata_by_asn.get(int(asn), {})
        return infer_tier(
            info_type=str(meta.get("info_type", "")) or None,
            policy_general=str(meta.get("policy_general", "")) or None,
            degree=meta.get("degree"),
        )

    return _tier


def build_registry_tier_resolver():
    """
    Build an ``asn -> tier`` resolver from the curated RouteLLM ASN metadata
    registry (PeeringDB-style ``info_type`` / ``policy_general``), lazily.

    This is the production tier source for the non-conformity scorer: it maps
    every ASN appearing in the benchmark (and the digital-twin topologies) to
    its Gao-Rexford tier without importing any agentic module (avoiding an
    ``agentic_triage <-> cnet_engine`` import cycle). Unknown / unlisted ASNs
    resolve to the conservative ``customer`` tier. Importing the registry is
    deferred until first call so this module stays importable in a bare
    environment.
    """
    from agentic_triage import ground_truth  # noqa: WPS433 (lazy, avoids cycle)

    cache: dict[int, str] = {}

    def _tier(asn: int) -> str:
        asn = int(asn)
        if asn in cache:
            return cache[asn]
        meta = ground_truth.as_metadata(asn)
        tier = infer_tier(
            info_type=str(meta.get("info_type", "")) or None,
            policy_general=str(meta.get("policy", "")) or None,
            degree=meta.get("degree"),
        )
        cache[asn] = tier
        return tier

    return _tier


class ASRelationshipGraph:
    """AS relationship graph supporting CAIDA serial-2 format and valley-free checks.

    Standard CAIDA as-rel2 format (RFC 7908 / Gao 2001):
      <provider-as>|<customer-as>|-1|<source>  (provider-to-customer)
      <peer-as>|<peer-as>|0|<source>          (peer-to-peer)
    """

    def __init__(self) -> None:
        self._relationships: dict[tuple[int, int], int] = {}

    def add_relationship(self, asn1: int, asn2: int, rel: int) -> None:
        """Add directed relationship edge between asn1 and asn2.

        If rel == -1 (p2c): asn1 is provider to asn2; asn2 is customer to asn1 (+1).
        If rel == 1 (c2p): asn1 is customer to asn2; asn2 is provider to asn1 (-1).
        If rel == 0 (p2p): asn1 and asn2 are mutual peers.
        """
        u = int(asn1)
        v = int(asn2)
        if rel == REL_P2C:
            self._relationships[(u, v)] = REL_P2C
            self._relationships[(v, u)] = REL_C2P
        elif rel == REL_C2P:
            self._relationships[(u, v)] = REL_C2P
            self._relationships[(v, u)] = REL_P2C
        elif rel == REL_P2P:
            self._relationships[(u, v)] = REL_P2P
            self._relationships[(v, u)] = REL_P2P
        elif rel == REL_S2S:
            self._relationships[(u, v)] = REL_S2S
            self._relationships[(v, u)] = REL_S2S

    def get_relationship(self, u: int, v: int) -> int:
        """Get relationship from u to v: REL_P2C (-1), REL_C2P (+1), REL_P2P (0), or REL_UNKNOWN (99)."""
        return self._relationships.get((int(u), int(v)), REL_UNKNOWN)

    def parse_caida_line(self, line: str) -> bool:
        """Parse one line of CAIDA serial-2 dataset: ``<asn1>|<asn2>|<rel>[|<source>]``."""
        line = line.strip()
        if not line or line.startswith("#"):
            return False
        parts = line.split("|")
        if len(parts) < 3:
            return False
        try:
            u, v, rel = int(parts[0]), int(parts[1]), int(parts[2])
            self.add_relationship(u, v, rel)
            return True
        except ValueError:
            return False

    def is_valley_free(self, path: Sequence[int]) -> bool:
        """Check if an AS-PATH sequence [u_1, u_2, ..., u_n] satisfies Gao (2001) valley-freeness.

        A path is valley-free iff it consists of:
          1. Zero or more customer-to-provider (c2p) or sibling links
          2. At most one peer-to-peer (p2p) link
          3. Zero or more provider-to-customer (p2c) or sibling links

        Any c2p or p2p link occurring after a p2c link, or any c2p link after a p2p link,
        or multiple p2p links constitutes an illegal route leak.
        """
        if len(path) < 3:
            return True

        # State tracking path phase:
        # Phase 0: ascending (c2p links)
        # Phase 1: peak peer-to-peer link traversed
        # Phase 2: descending (p2c links)
        phase = 0
        p2p_count = 0

        for i in range(len(path) - 1):
            u = int(path[i])
            v = int(path[i + 1])
            rel = self.get_relationship(u, v)

            if rel == REL_UNKNOWN or rel == REL_S2S:
                continue

            if rel == REL_C2P:
                if phase > 0:
                    # Ascent after peer link or descent is a valley violation!
                    return False
            elif rel == REL_P2P:
                p2p_count += 1
                if p2p_count > 1 or phase > 1:
                    # Multiple peer links or peer link after descent is a violation!
                    return False
                phase = 1
            elif rel == REL_P2C:
                phase = 2

        return True
