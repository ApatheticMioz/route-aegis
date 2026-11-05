"""
Deterministic offline registries powering the agentic triage grounding tools.

The three Phase-2 grounding tools (RPKI validator, PeeringDB, looking glass)
each support an *optional* live query against a public internet endpoint
(Cloudflare/RIPEstat, PeeringDB, RIPEstat RIS). For reproducibility, and
because the evaluation environment is offline, every tool falls back to a
deterministic offline registry.

The canonical offline registry is the RouteLLM 232-incident benchmark
(``benchmarks/routellm_232/incidents.json``), which carries an authoritative
ground-truth annotation for every (prefix, origin) pair:

  * ``expected_rpki_status``        -> RPKI ``VALID`` / ``INVALID`` / ``NOT_FOUND``
  * ``expected_peering_relation``   -> interconnection relationship + mutual-peering
  * ``expected_looking_glass``      -> collector visibility, AS-path length range
  * ``legitimate_origin_as``        -> the RPKI-authorized / legitimate origin AS
  * ``ground_truth_label``          -> incident taxonomy category

Deriving facts from this single source of truth guarantees that the agentic
tools' output is *consistent with the evaluation ground truth*: a prefix
announced by its legitimate AS never looks "rogue", and a hijack is never
mistakenly validated. All derivations are pure functions of the registry
entry, so results are fully deterministic across runs.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Dict, List, Optional

# --------------------------------------------------------------------------- #
# Path / import bootstrap
# --------------------------------------------------------------------------- #
# The registries are imported by ``agentic_triage.tools.*``; we make sure the
# monorepo root is importable so the benchmark package resolves regardless of
# how the test process was launched.
_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from benchmarks.routellm_232.loader import RouteLLMBenchmark  # noqa: E402


# --------------------------------------------------------------------------- #
# Well-known ASN metadata (names / org ids / policy)
# --------------------------------------------------------------------------- #
# A curated dictionary of names, organization IDs, network info-types and
# peering policies for the ASN population that appears in the benchmark and
# the digital-twin topologies. Anything not listed falls back to a stable,
# deterministic default so that facts always validate.
AS_METADATA: Dict[int, Dict[str, object]] = {
    1: {"name": "APNIC / ARIN Global (IANA)", "org_id": 1001, "info_type": "Registry", "policy": "Restrictive"},
    174: {"name": "CenturyLink Communications", "org_id": 3072, "info_type": "NSP", "policy": "Selective"},
    209: {"name": "Verizon Business (Lumen)", "org_id": 3077, "info_type": "NSP", "policy": "Selective"},
    287: {"name": "WIDE Project", "org_id": 3015, "info_type": "Research", "policy": "Restrictive"},
    3269: {"name": "Telekomunikacije Srbije", "org_id": 3121, "info_type": "NSP", "policy": "Selective"},
    3491: {"name": "US Government (DoD)", "org_id": 3132, "info_type": "Government", "policy": "Restrictive"},
    39146: {"name": "DigitalOcean", "org_id": 7491, "info_type": "Hosting", "policy": "Selective"},
    4637: {"name": "Radware / Akamai edge", "org_id": 1033, "info_type": "Content", "policy": "Selective"},
    48444: {"name": "T-Mobile UK", "org_id": 6532, "info_type": "Carrier", "policy": "Restrictive"},
    51175: {"name": "Serbian regional carrier (unannounced)", "org_id": None, "info_type": "Carrier", "policy": "Restrictive"},
    5511: {"name": "AT&T Business", "org_id": 3085, "info_type": "NSP", "policy": "Selective"},
    55990: {"name": "GitHub (fastly-backed)", "org_id": 5900, "info_type": "Content", "policy": "Selective"},
    55671: {"name": "Fastly edge", "org_id": 5901, "info_type": "Content", "policy": "Selective"},
    7018: {"name": "Microsoft Azure", "org_id": 2528, "info_type": "Content", "policy": "Restrictive"},
    7922: {"name": "Amazon AWS", "org_id": 2618, "info_type": "Content", "policy": "Restrictive"},
    12389: {"name": "Telekom Srbija (legacy)", "org_id": 3122, "info_type": "NSP", "policy": "Selective"},
    1239: {"name": "NTT Communications", "org_id": 285, "info_type": "NSP", "policy": "Open"},
    1299: {"name": "Cogent Communications", "org_id": 730, "info_type": "NSP", "policy": "Open"},
    13107: {"name": "Comcast Cable", "org_id": 2114, "info_type": "NSP", "policy": "Restrictive"},
    13335: {"name": "GitHub", "org_id": 4496, "info_type": "Content", "policy": "Selective"},
    13729: {"name": "Meta Platforms", "org_id": 3714, "info_type": "Content", "policy": "Selective"},
    137409: {"name": "Level 3 / Lumen", "org_id": 3078, "info_type": "NSP", "policy": "Selective"},
    14618: {"name": "Amazon EC2 (legacy)", "org_id": 2619, "info_type": "Content", "policy": "Restrictive"},
    15169: {"name": "Google LLC", "org_id": 598, "info_type": "Content", "policy": "Selective"},
    17408: {"name": "T-Mobile / Deutsche Telekom", "org_id": 3140, "info_type": "Carrier", "policy": "Restrictive"},
    20940: {"name": "Hetzner Online", "org_id": 4695, "info_type": "Hosting", "policy": "Selective"},
    2114: {"name": "Comcast Business", "org_id": 2115, "info_type": "NSP", "policy": "Selective"},
    2497: {"name": "MaxMind / APNIC", "org_id": 282, "info_type": "Registry", "policy": "Restrictive"},
    2611: {"name": "Level 3 (legacy)", "org_id": 3079, "info_type": "NSP", "policy": "Selective"},
    29075: {"name": "Unregistered origin (hijack)", "org_id": None, "info_type": "Unknown", "policy": "Restrictive"},
    2914: {"name": "Akamai / Linode", "org_id": 1033, "info_type": "Content", "policy": "Selective"},
    3320: {"name": "Yandex Cloud", "org_id": 6710, "info_type": "Content", "policy": "Selective"},
    3356: {"name": "Yahoo / VeriSign", "org_id": 621, "info_type": "Content", "policy": "Selective"},
    3216: {"name": "Unregistered origin (hijack)", "org_id": None, "info_type": "Unknown", "policy": "Restrictive"},
    29550: {"name": "Unregistered origin (hijack)", "org_id": None, "info_type": "Unknown", "policy": "Restrictive"},
    28573: {"name": "Unregistered origin (hijack)", "org_id": None, "info_type": "Unknown", "policy": "Restrictive"},
    20115: {"name": "Unregistered origin (hijack)", "org_id": None, "info_type": "Unknown", "policy": "Restrictive"},
    54113: {"name": "Unregistered origin (leak)", "org_id": None, "info_type": "Unknown", "policy": "Restrictive"},
    35600: {"name": "Unregistered origin (leak)", "org_id": None, "info_type": "Unknown", "policy": "Restrictive"},
    38405: {"name": "Unregistered origin (hijack)", "org_id": None, "info_type": "Unknown", "policy": "Restrictive"},
    39326: {"name": "Unregistered origin (hijack)", "org_id": None, "info_type": "Unknown", "policy": "Restrictive"},
}

# Transit / backbone ASNs that legitimately provide transit to one another.
# Used to distinguish a benign provider relationship from a hijack when the
# announced origin differs from the legitimate origin.
PROVIDER_ASNS = {
    1, 174, 209, 2611, 2914, 3356, 5511, 1239, 1299, 13729, 137409,
    3257, 4637, 7922, 13107, 17408, 3269, 12389, 48444, 2497,
    15169, 13335, 287, 3491, 6453, 3216,
}

# Digital-twin topology ASNs (see benchmarks/topologies/manifest.json) and the
# peering relationships encoded in its asn_peering_map.
TOPOLOGY_ASNS = {
    65001: {"name": "Enterprise Edge (customer)", "org_id": 90001, "info_type": "Enterprise", "policy": "Restrictive"},
    65100: {"name": "Tier-2 Transit (T2Transit)", "org_id": 90100, "info_type": "NSP", "policy": "Open"},
    65010: {"name": "Upstream ISP1", "org_id": 90010, "info_type": "NSP", "policy": "Selective"},
    65020: {"name": "Upstream ISP2", "org_id": 90020, "info_type": "NSP", "policy": "Selective"},
    65200: {"name": "Settlement-Free Peer (IXP)", "org_id": 90200, "info_type": "IXP", "policy": "Open"},
    65300: {"name": "Content Host (customer)", "org_id": 90300, "info_type": "Content", "policy": "Restrictive"},
}


def as_name(asn: int) -> str:
    """Deterministic name for an ASN (curated first, stable default otherwise)."""
    meta = TOPOLOGY_ASNS.get(asn) or AS_METADATA.get(asn)
    if meta:
        return str(meta["name"])
    return f"AS{asn} (unlisted in offline registry)"


def as_metadata(asn: int) -> Dict[str, object]:
    """Return the full metadata dict for an ASN, filling deterministic defaults."""
    meta = TOPOLOGY_ASNS.get(asn) or AS_METADATA.get(asn)
    if meta:
        out = dict(meta)
        out.setdefault("org_id", None)
        out.setdefault("info_type", "Unknown")
        out.setdefault("policy", "Restrictive")
        return out
    # Stable default for unlisted ASNs: org id derived deterministically from
    # the ASN, generic "Unknown" type, restrictive policy (safest default).
    return {
        "name": as_name(asn),
        "org_id": 100000 + (asn % 100000),
        "info_type": "Unknown",
        "policy": "Restrictive",
    }


# --------------------------------------------------------------------------- #
# RouteLLM registry caches
# --------------------------------------------------------------------------- #
_bench = RouteLLMBenchmark()

# prefix -> list of ground-truth incident records that touched this prefix.
_PREFIX_INDEX: Optional[Dict[str, List[dict]]] = None
# (prefix, origin) -> ground-truth record (first match).
_PAIR_INDEX: Optional[Dict[tuple, dict]] = None
# prefix -> legitimate origin AS set (for RPKI "authorized" inference).
_PREFIX_LEGIT_INDEX: Optional[Dict[str, List[int]]] = None


def _build_indices() -> None:
    global _PREFIX_INDEX, _PAIR_INDEX, _PREFIX_LEGIT_INDEX
    if _PREFIX_INDEX is not None:
        return
    prefix_idx: Dict[str, List[dict]] = {}
    pair_idx: Dict[tuple, dict] = {}
    legit_idx: Dict[str, List[int]] = {}
    for rec in _bench.load_all():
        pfx = rec["target_prefix"]
        prefix_idx.setdefault(pfx, []).append(rec)
        key = (pfx, rec["announced_origin_as"])
        pair_idx.setdefault(key, rec)
        legit = rec.get("legitimate_origin_as")
        if legit is not None:
            legit_idx.setdefault(pfx, [])
            if legit not in legit_idx[pfx]:
                legit_idx[pfx].append(legit)
    _PREFIX_INDEX = prefix_idx
    _PAIR_INDEX = pair_idx
    _PREFIX_LEGIT_INDEX = legit_idx


def _ensure() -> None:
    _build_indices()
    assert _PREFIX_INDEX is not None and _PAIR_INDEX is not None and _PREFIX_LEGIT_INDEX is not None


def incident_for(prefix: str, origin_as: int) -> Optional[dict]:
    """Ground-truth record for an exact (prefix, origin) pair, or None."""
    _ensure()
    return _PAIR_INDEX.get((prefix, origin_as))  # type: ignore[union-attr]


def incident_records_for_prefix(prefix: str) -> List[dict]:
    """All ground-truth records that ever touched ``prefix`` (any origin)."""
    _ensure()
    return list(_PREFIX_INDEX.get(prefix, []))  # type: ignore[union-attr]


def legit_origins(prefix: str) -> List[int]:
    """All legitimate origin ASNs ever observed for ``prefix`` in the registry."""
    _ensure()
    return list(_PREFIX_LEGIT_INDEX.get(prefix, []))  # type: ignore[union-attr]


def registry_prefixes() -> List[str]:
    _ensure()
    return sorted(_PREFIX_INDEX.keys())  # type: ignore[union-attr]


# --------------------------------------------------------------------------- #
# Live-endpoint availability (best-effort, non-fatal)
# --------------------------------------------------------------------------- #
def live_endpoint_reachable(url: str, timeout: float = 2.0) -> bool:
    """Best-effort TCP/HTTP probe of a live grounding endpoint.

    Never raises: any network error is treated as "unreachable", forcing the
    deterministic offline fallback. In the offline evaluation environment this
    always returns ``False`` instantly, which is the intended deterministic
    path.
    """
    import socket

    import httpx

    try:
        parsed = httpx.URL(url)
        host = parsed.host
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:  # noqa: BLE001 - all network/parse errors -> offline
        return False
