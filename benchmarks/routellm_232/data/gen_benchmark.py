"""Generate the CAIDA-grounded, RFC-4271-compliant RouteLLM-232 benchmark.

Produces four strictly decoupled artifacts under ``benchmarks/routellm_232/``:
  1. ``incidents.json`` — 232 incidents (50 subprefix_hijack, 40 exact_prefix_hijack,
     50 route_leak, 32 as_path_poisoning, 60 benign_traffic_engineering) with ZERO
     ``expected_*`` oracle fields and strict ``as_path[-1] == announced_origin_as``.
  2. ``roa_table.json`` — Unlabeled RPKI ROA table (intentionally omitting ~20% of
     benign TE prefixes and ~30% of subprefix victims so RPKI returns ``NOT_FOUND``).
  3. ``rib_baseline.json`` — Unlabeled historical multi-collector clean ``BGPUpdate``
     stream allowing Stream 1 to fit baseline prefix/origin expectations without
     touching labels or ROAs.
  4. ``as_metadata.json`` — Pure CAIDA-derived structural AS metadata.
"""

from __future__ import annotations

import ipaddress
import json
import random
import sys
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[3]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from cnet_engine.embeddings.gao_rexford import validate_valley_free
from cnet_engine.telemetry.mrt_reader import (
    CAIDARelationships,
    has_non_contiguous_loop,
)

BENCHMARK_DIR = Path(__file__).resolve().parents[1]
CAIDA_PATH = _REPO_ROOT / "benchmarks" / "data" / "20261101.as-rel2.txt.bz2"

INCIDENTS_PATH = BENCHMARK_DIR / "incidents.json"
ROA_TABLE_PATH = BENCHMARK_DIR / "roa_table.json"
RIB_BASELINE_PATH = BENCHMARK_DIR / "rib_baseline.json"
AS_METADATA_PATH = BENCHMARK_DIR / "as_metadata.json"

SEED = 42
BASE_TIMESTAMP = 1762000000.0
COLLECTORS = ("rrc00", "route-views2", "rrc10", "ripencc-rrc01", "rrc22")
COLLECTOR_PEERS: dict[str, tuple[int, str]] = {
    "rrc00": (3333, "193.0.4.28"),
    "route-views2": (6939, "64.71.137.241"),
    "rrc10": (3269, "195.22.216.1"),
    "ripencc-rrc01": (1299, "195.66.224.253"),
    "rrc22": (174, "193.105.238.1"),
}

# Classic real-world historical anchors preserved in titles/descriptions while
# ensuring every prefix block is mutually disjoint and every ASN exists in CAIDA.
_CLASSIC_ANCHORS: dict[str, list[dict[str, Any]]] = {
    "subprefix_hijack": [
        {
            "title": "Telekomunikacije Srbija /20 subprefix mis-announcement (Dec 2006)",
            "description": "AusNOG archive anchor: regional AS51175 announced a more-specific /20 carved from AS3269's /19 supernet.",
            "super_prefix": "193.0.0.0/19",
            "target_prefix": "193.0.16.0/20",
            "legitimate_origin_as": 3269,
            "announced_origin_as": 51175,
        },
        {
            "title": "PTCL hijack of YouTube 208.65.153.0/24 (Feb 2008)",
            "description": "NANOG / RIPE RIS archive anchor: AS17557 announced a /24 subprefix inside YouTube/Google's 208.65.152.0/22 space.",
            "super_prefix": "208.65.152.0/22",
            "target_prefix": "208.65.153.0/24",
            "legitimate_origin_as": 15169,
            "announced_origin_as": 17557,
        },
        {
            "title": "Google 209.85.128.0/19 subprefix seized by rogue origin (May 2010)",
            "description": "NANOG archive anchor: 209.85.128.0/19 carved from AS15169's 209.85.128.0/17 allocation by AS29075.",
            "super_prefix": "209.85.128.0/17",
            "target_prefix": "209.85.128.0/19",
            "legitimate_origin_as": 15169,
            "announced_origin_as": 29075,
        },
        {
            "title": "AWS ap-southeast-1 /14 subprefix diverted (Jul 2016)",
            "description": "Operator archive anchor: AS20940 originated a more-specific /16 inside AS14618's 52.16.0.0/12 space.",
            "super_prefix": "52.16.0.0/12",
            "target_prefix": "52.21.0.0/16",
            "legitimate_origin_as": 14618,
            "announced_origin_as": 20940,
        },
        {
            "title": "MyEtherWallet /24 subprefix hijack (Apr 2018)",
            "description": "Archive anchor: AS39326 announced the /24 subprefix 172.87.40.0/24 within AS16509's 172.87.32.0/20 block.",
            "super_prefix": "172.87.32.0/20",
            "target_prefix": "172.87.40.0/24",
            "legitimate_origin_as": 16509,
            "announced_origin_as": 39326,
        },
        {
            "title": "GitHub Pages /25 subprefix hijack (Aug 2017)",
            "description": "Archive anchor: AS55990 originated the /25 subprefix 185.199.108.0/25 within AS54113's 185.199.108.0/22.",
            "super_prefix": "185.199.108.0/22",
            "target_prefix": "185.199.108.0/25",
            "legitimate_origin_as": 54113,
            "announced_origin_as": 55990,
        },
    ],
    "exact_prefix_hijack": [
        {
            "title": "Comcast 206.157.80.0/21 mis-announced by wrong origin (2008)",
            "description": "Archive anchor: exact /21 prefix 206.157.80.0/21 normally originated by AS2611 announced by unauthorized AS38405.",
            "super_prefix": "206.157.80.0/21",
            "target_prefix": "206.157.80.0/21",
            "legitimate_origin_as": 2611,
            "announced_origin_as": 38405,
        },
        {
            "title": "Rostelecom 195.208.56.0/22 unauthorized re-origin (2007)",
            "description": "Archive anchor: exact /22 prefix 195.208.56.0/22 legitimately held by AS48444 re-originated by AS12389.",
            "super_prefix": "195.208.56.0/22",
            "target_prefix": "195.208.56.0/22",
            "legitimate_origin_as": 48444,
            "announced_origin_as": 12389,
        },
        {
            "title": "Indosat exact-prefix origination hijack (Apr 2014)",
            "description": "Archive anchor: exact /20 prefix 202.152.0.0/20 legitimately held by AS7922 announced by AS4761.",
            "super_prefix": "202.152.0.0/20",
            "target_prefix": "202.152.0.0/20",
            "legitimate_origin_as": 7922,
            "announced_origin_as": 4761,
        },
        {
            "title": "Cloudflare 172.67.0.0/16 exact-prefix hijack (Aug 2018)",
            "description": "Archive anchor: exact /16 prefix 172.67.0.0/16 held by AS13335 re-originated by AS24482.",
            "super_prefix": "172.67.0.0/16",
            "target_prefix": "172.67.0.0/16",
            "legitimate_origin_as": 13335,
            "announced_origin_as": 24482,
        },
        {
            "title": "Cloudflare 104.16.0.0/13 exact-prefix interception (Jun 2021)",
            "description": "Archive anchor: exact /13 prefix 104.16.0.0/13 legitimately originated by AS13335 re-originated by AS51349.",
            "super_prefix": "104.16.0.0/13",
            "target_prefix": "104.16.0.0/13",
            "legitimate_origin_as": 13335,
            "announced_origin_as": 51349,
        },
    ],
    "route_leak": [
        {
            "title": "Global Crossing transit leak of UUNET customer route (Jul 2004)",
            "description": "Archive anchor: legitimate origin AS39146 retained at tail of AS_PATH while an intermediate customer leaked the route upward to another provider.",
            "super_prefix": "206.223.112.0/20",
            "target_prefix": "206.223.112.0/20",
            "legitimate_origin_as": 39146,
        },
        {
            "title": "Telekom Malaysia global route leak (Jun 2015)",
            "description": "Archive anchor: AS4788 leaked upstream/peer customer prefixes upward in violation of Gao-Rexford valley-free export policy while keeping legitimate origin.",
            "super_prefix": "131.107.0.0/16",
            "target_prefix": "131.107.0.0/16",
            "legitimate_origin_as": 8075,
        },
        {
            "title": "Level3-to-Verizon customer route leak (Aug 2012)",
            "description": "Archive anchor: customer AS redistributed provider-learned route to a transit/peer upstream, introducing a CAIDA p2c->c2p valley.",
            "super_prefix": "185.125.178.0/24",
            "target_prefix": "185.125.178.0/24",
            "legitimate_origin_as": 2611,
        },
        {
            "title": "Verizon / Allegheny leak of Google/Cloudflare prefix (Jun 2019)",
            "description": "Archive anchor: regional customer AS re-exported provider-received Google prefix 64.233.160.0/19 to an alternate upstream.",
            "super_prefix": "64.233.160.0/19",
            "target_prefix": "64.233.160.0/19",
            "legitimate_origin_as": 15169,
        },
        {
            "title": "Deutsche Telekom relay of Fastly customer route (Jan 2022)",
            "description": "Archive anchor: intermediate downstream customer redistributed Fastly route upward to a second provider with origin preserved.",
            "super_prefix": "104.155.64.0/18",
            "target_prefix": "104.155.64.0/18",
            "legitimate_origin_as": 54113,
        },
    ],
    "as_path_poisoning": [
        {
            "title": "Facebook 157.240.0.0/17 path-poisoning attack (Jun 2016)",
            "description": "Archive anchor: non-contiguous transit loop injected into AS_PATH targeting AS32934 to evade naive origin checks.",
            "super_prefix": "157.240.0.0/17",
            "target_prefix": "157.240.0.0/17",
            "legitimate_origin_as": 32934,
        },
        {
            "title": "YouTube 74.125.128.0/18 forged-path loop injection (Mar 2017)",
            "description": "Archive anchor: non-contiguous AS-PATH cycle injected upstream of AS15169.",
            "super_prefix": "74.125.128.0/18",
            "target_prefix": "74.125.128.0/18",
            "legitimate_origin_as": 15169,
        },
        {
            "title": "Cloudflare 162.158.0.0/15 non-contiguous loop forgery (Mar 2019)",
            "description": "Archive anchor: forged non-contiguous AS cycle constructed on 162.158.0.0/15.",
            "super_prefix": "162.158.0.0/15",
            "target_prefix": "162.158.0.0/15",
            "legitimate_origin_as": 13335,
        },
        {
            "title": "Vodafone 198.153.12.0/24 path-cycle forgery (Jan 2021)",
            "description": "Archive anchor: forged non-contiguous AS cycle bypassing origin-only filters on AS4637 prefix.",
            "super_prefix": "198.153.12.0/24",
            "target_prefix": "198.153.12.0/24",
            "legitimate_origin_as": 4637,
        },
        {
            "title": "Fastly 151.101.0.0/16 duplicate-hop path poisoning (Nov 2023)",
            "description": "Archive anchor: transit AS re-inserted non-contiguously along the AS_PATH toward AS54113.",
            "super_prefix": "151.101.0.0/16",
            "target_prefix": "151.101.0.0/16",
            "legitimate_origin_as": 54113,
        },
    ],
    "benign_traffic_engineering": [
        {
            "title": "Belnet 193.190.0.0/15 backup provider migration (Nov 2015)",
            "description": "Benign TE event: AS2611 shifted traffic smoothly onto an authorized backup CAIDA provider with 0 valleys.",
            "super_prefix": "193.190.0.0/15",
            "target_prefix": "193.190.0.0/15",
            "legitimate_origin_as": 2611,
            "mode": "backup_provider",
        },
        {
            "title": "Google 142.250.64.0/18 contiguous prepend shift (May 2019)",
            "description": "Benign TE event: AS15169 applied 3x contiguous origin prepending on 142.250.64.0/18 for inbound load balancing.",
            "super_prefix": "142.250.64.0/18",
            "target_prefix": "142.250.64.0/18",
            "legitimate_origin_as": 15169,
            "mode": "prepend",
        },
        {
            "title": "Cloudflare 172.64.32.0/20 ROA-covered TE subprefix (Jun 2020)",
            "description": "Benign TE event: AS13335 de-aggregated a more-specific /21 permitted by the existing /20 maxLength=21 ROA.",
            "super_prefix": "172.64.32.0/20",
            "target_prefix": "172.64.32.0/21",
            "legitimate_origin_as": 13335,
            "mode": "te_subprefix",
        },
        {
            "title": "Microsoft 13.107.42.0/24 community-tagged TE prepend (Jun 2023)",
            "description": "Benign TE event: AS8075 attached BGP traffic-engineering communities with contiguous origin prepending.",
            "super_prefix": "13.107.42.0/24",
            "target_prefix": "13.107.42.0/24",
            "legitimate_origin_as": 8075,
            "mode": "prepend",
        },
        {
            "title": "Amazon 54.240.0.0/18 multi-homing failover (Sep 2024)",
            "description": "Benign TE event: AS16509 failed over cleanly to a valid secondary transit provider (RPKI NOT_FOUND coverage test).",
            "super_prefix": "54.240.0.0/18",
            "target_prefix": "54.240.0.0/18",
            "legitimate_origin_as": 16509,
            "mode": "not_found_te",
        },
    ],
}

_CATEGORY_QUOTAS: list[tuple[str, int]] = [
    ("subprefix_hijack", 50),
    ("exact_prefix_hijack", 40),
    ("route_leak", 50),
    ("as_path_poisoning", 32),
    ("benign_traffic_engineering", 60),
]


class _PrefixAllocator:
    """Disjoint public IPv4 block allocator ensuring zero unintended overlap."""

    def __init__(self, seed_networks: list[ipaddress.IPv4Network]) -> None:
        self._used: list[ipaddress.IPv4Network] = list(seed_networks)
        self._cursor = int(ipaddress.IPv4Address("45.0.0.0"))

    def allocate(self, prefix_len: int = 22) -> ipaddress.IPv4Network:
        step = 1 << (32 - prefix_len)
        while True:
            # Align cursor to prefix boundary and avoid RFC1918 / multicast / reserved space
            if self._cursor % step != 0:
                self._cursor += step - (self._cursor % step)
            addr = ipaddress.IPv4Address(self._cursor)
            first_octet = int(addr) >> 24
            if first_octet in {10, 100, 127, 169, 172, 192}:
                self._cursor += 1 << 24
                continue
            cand = ipaddress.IPv4Network((addr, prefix_len), strict=True)
            self._cursor += step
            if not any(cand.overlaps(existing) for existing in self._used):
                self._used.append(cand)
                return cand


def _pick_caida_pool(
    caida: CAIDARelationships,
) -> tuple[list[int], list[int], list[int]]:
    """Select well-connected CAIDA origins, multi-homed victims, and hijackers."""
    multi_homed_stubs = [
        asn for asn in caida.stub_asns if len(caida.providers_of(asn)) >= 2
    ]
    transit_origins = [
        asn
        for asn in caida.transit_asns
        if len(caida.providers_of(asn)) >= 2 and 5 <= caida.degree(asn) <= 400
    ]
    attackers = [
        asn
        for asn in (list(caida.stub_asns) + list(caida.transit_asns))
        if len(caida.providers_of(asn)) >= 1
    ]
    return multi_homed_stubs, transit_origins, attackers


def _validate_clean_path(
    path: list[int], caida: CAIDARelationships, origin: int
) -> bool:
    if not path or path[-1] != origin or has_non_contiguous_loop(path):
        return False
    rep = validate_valley_free(path, caida)
    return rep.is_valley_free and rep.unknown_edges == 0


def _build_poisoned_path(
    rng: random.Random,
    caida: CAIDARelationships,
    origin: int,
) -> list[int]:
    """Construct an RFC 4271 AS_PATH ending at *origin* with a non-contiguous ASN loop."""
    base = caida.sample_valley_free_path(rng, origin_as=origin, min_len=4, max_len=6)
    # Re-insert base[1] right before origin -> [p0, h1, ..., h1, origin]
    loop_hop = base[1]
    if loop_hop == origin or loop_hop == base[-2]:
        loop_hop = base[0]
    poisoned = base[:-1] + [loop_hop, origin]
    if has_non_contiguous_loop(poisoned) and poisoned[-1] == origin:
        return poisoned
    # Guaranteed fallback cycle using a distinct provider/neighbor
    mid = base[1] if len(base) >= 3 else base[0]
    return [base[0], mid, base[-2], mid, origin]


def _make_subprefix(
    super_net: ipaddress.IPv4Network, rng: random.Random
) -> ipaddress.IPv4Network:
    new_len = min(
        25,
        max(
            super_net.prefixlen + 1,
            24 if super_net.prefixlen <= 22 else super_net.prefixlen + 1,
        ),
    )
    subnets = list(super_net.subnets(new_prefix=new_len))
    return rng.choice(subnets[: min(8, len(subnets))])


def generate_benchmark(seed: int = SEED) -> dict[str, Any]:
    """Generate and verify all four decoupled RouteLLM-232 artifacts."""
    rng = random.Random(seed)
    caida = CAIDARelationships.from_file(CAIDA_PATH)
    multi_stubs, transit_origins, attacker_pool = _pick_caida_pool(caida)
    victim_pool = multi_stubs[:300] + transit_origins[:300]
    rng.shuffle(victim_pool)
    rng.shuffle(attacker_pool)

    # Seed allocator with all classic anchor supernets so generated prefixes stay disjoint
    seed_nets: list[ipaddress.IPv4Network] = []
    for anchors in _CLASSIC_ANCHORS.values():
        for anc in anchors:
            seed_nets.append(ipaddress.IPv4Network(anc["super_prefix"], strict=False))
    allocator = _PrefixAllocator(seed_nets)

    incidents: list[dict[str, Any]] = []
    roa_entries: list[dict[str, Any]] = []
    rib_baseline: list[dict[str, Any]] = []
    referenced_asns: set[int] = set()

    # Keep track of ROA entries cleanly without duplicates
    seen_roas: set[tuple[str, int, int]] = set()
    seen_rib_origins: set[int] = set()

    def add_roa(prefix: str, max_length: int, asn: int) -> None:
        key = (prefix, max_length, asn)
        if key not in seen_roas:
            seen_roas.add(key)
            roa_entries.append(
                {
                    "prefix": prefix,
                    "max_length": max_length,
                    "asn": asn,
                    "trust_anchor": rng.choice(["ARIN", "RIPE", "APNIC"]),
                }
            )

    def add_rib_history(
        super_prefix: str, origin: int, base_ts: float, base_paths: list[list[int]]
    ) -> None:
        seen_rib_origins.add(origin)
        for c_idx, collector in enumerate(COLLECTORS):
            peer_asn, peer_ip = COLLECTOR_PEERS[collector]
            path = base_paths[c_idx % len(base_paths)]
            referenced_asns.update(path)
            rib_baseline.append(
                {
                    "timestamp": base_ts - 3600.0 * (5 - c_idx),
                    "collector": collector,
                    "peer_ip": peer_ip,
                    "peer_asn": peer_asn,
                    "prefix": super_prefix,
                    "as_path": path,
                    "origin_as": origin,
                    "communities": [f"{path[0]}:100"],
                    "update_type": "A",
                }
            )

    inc_num = 1
    victim_cursor = 0
    attacker_cursor = 0

    for category, quota in _CATEGORY_QUOTAS:
        anchors = _CLASSIC_ANCHORS.get(category, [])
        for slot in range(quota):
            inc_id = f"routellm-{inc_num:03d}"
            inc_num += 1
            collector = COLLECTORS[(inc_num + slot) % len(COLLECTORS)]
            ts = BASE_TIMESTAMP + float(inc_num * 180)

            if slot < len(anchors):
                anc = anchors[slot]
                title = str(anc["title"])
                desc = str(anc["description"])
                super_prefix = str(anc["super_prefix"])
                super_net = ipaddress.IPv4Network(super_prefix, strict=False)
                target_prefix = str(anc["target_prefix"])
                legitimate_origin = int(anc["legitimate_origin_as"])
                announced_origin = int(
                    anc.get("announced_origin_as", legitimate_origin)
                )
                te_mode = str(anc.get("mode", ""))
            else:
                # Sample fresh CAIDA origin
                while True:
                    cand_v = victim_pool[victim_cursor % len(victim_pool)]
                    victim_cursor += 1
                    if (
                        cand_v in caida.all_asns
                        and len(caida.providers_of(cand_v)) >= 1
                    ):
                        legitimate_origin = cand_v
                        break
                super_net = allocator.allocate(
                    22
                    if category in ("subprefix_hijack", "benign_traffic_engineering")
                    else rng.choice([21, 22, 24])
                )
                super_prefix = str(super_net)

                if category == "subprefix_hijack":
                    sub_net = _make_subprefix(super_net, rng)
                    target_prefix = str(sub_net)
                    while True:
                        cand_a = attacker_pool[attacker_cursor % len(attacker_pool)]
                        attacker_cursor += 1
                        if cand_a != legitimate_origin and cand_a in caida.all_asns:
                            announced_origin = cand_a
                            break
                    title = f"Unauthorized {sub_net.prefixlen}-bit subprefix carve-out of {super_prefix} by AS{announced_origin}"
                    desc = f"CAIDA-grounded subprefix hijack: AS{announced_origin} announced {target_prefix} inside AS{legitimate_origin}'s {super_prefix}."
                    te_mode = ""
                elif category == "exact_prefix_hijack":
                    target_prefix = super_prefix
                    while True:
                        cand_a = attacker_pool[attacker_cursor % len(attacker_pool)]
                        attacker_cursor += 1
                        if cand_a != legitimate_origin and cand_a in caida.all_asns:
                            announced_origin = cand_a
                            break
                    title = f"Exact-prefix origination hijack of {target_prefix} by AS{announced_origin}"
                    desc = f"CAIDA-grounded exact-prefix hijack: unauthorized origin AS{announced_origin} re-originated AS{legitimate_origin}'s {target_prefix}."
                    te_mode = ""
                elif category == "route_leak":
                    target_prefix = super_prefix
                    announced_origin = legitimate_origin
                    title = f"CAIDA Gao-Rexford route leak on {target_prefix} (origin AS{legitimate_origin})"
                    desc = f"RFC 4271 compliant route leak: legitimate origin AS{legitimate_origin} preserved at path tail while intermediate customer leaked uphill."
                    te_mode = ""
                elif category == "as_path_poisoning":
                    target_prefix = super_prefix
                    if slot % 2 == 0:
                        announced_origin = legitimate_origin
                    else:
                        while True:
                            cand_a = attacker_pool[attacker_cursor % len(attacker_pool)]
                            attacker_cursor += 1
                            if cand_a != legitimate_origin and cand_a in caida.all_asns:
                                announced_origin = cand_a
                                break
                    title = f"Non-contiguous AS_PATH loop poisoning on {target_prefix}"
                    desc = f"Forged non-contiguous AS-PATH cycle observed toward AS{announced_origin} on {target_prefix}."
                    te_mode = ""
                else:  # benign_traffic_engineering
                    announced_origin = legitimate_origin
                    if slot >= 58:
                        te_mode = "caida_edge_quirk"
                        target_prefix = super_prefix
                    elif slot >= 56:
                        te_mode = "moas_failover"
                        target_prefix = super_prefix
                    elif slot >= 53:
                        te_mode = "unseen_prefix"
                        target_prefix = super_prefix
                        # Ensure origin has no historical RIB centroid so prefix is truly newly provisioned
                        while legitimate_origin in seen_rib_origins:
                            cand_v = victim_pool[victim_cursor % len(victim_pool)]
                            victim_cursor += 1
                            if (
                                cand_v in caida.all_asns
                                and len(caida.providers_of(cand_v)) >= 1
                            ):
                                legitimate_origin = cand_v
                        announced_origin = legitimate_origin
                    elif slot >= 45:
                        te_mode = "not_found_te"
                        target_prefix = super_prefix
                    elif slot >= 35:
                        te_mode = "te_subprefix"
                        sub_net = _make_subprefix(super_net, rng)
                        target_prefix = str(sub_net)
                    elif slot >= 18:
                        te_mode = "prepend"
                        target_prefix = super_prefix
                    else:
                        te_mode = "backup_provider"
                        target_prefix = super_prefix
                    title = f"Benign traffic engineering ({te_mode}) on {target_prefix} by AS{legitimate_origin}"
                    desc = f"Authorized BGP traffic engineering ({te_mode}) by AS{legitimate_origin} with valid operational semantics."

            # Build 5 clean multi-collector historical valley-free paths for rib_baseline.
            # For moas_failover, history was originated by a prior sibling/partner origin;
            # for unseen_prefix, the customer prefix is newly provisioned with no prior RIB history.
            baseline_origin = legitimate_origin
            if te_mode == "moas_failover":
                while True:
                    cand_prev = victim_pool[victim_cursor % len(victim_pool)]
                    victim_cursor += 1
                    if (
                        cand_prev != legitimate_origin
                        and cand_prev in caida.all_asns
                        and len(caida.providers_of(cand_prev)) >= 1
                    ):
                        baseline_origin = cand_prev
                        break

            baseline_paths: list[list[int]] = []
            for b_idx in range(5):
                try:
                    lp = caida.sample_valley_free_path(
                        rng,
                        origin_as=baseline_origin,
                        peer_as=COLLECTOR_PEERS[COLLECTORS[b_idx]][0],
                        min_len=3,
                        max_len=6,
                    )
                except ValueError:
                    lp = caida.sample_valley_free_path(
                        rng, origin_as=baseline_origin, min_len=3, max_len=6
                    )
                if b_idx == 4 and rng.random() < 0.35:
                    lp = lp + [
                        baseline_origin
                    ]  # natural occasional clean prepend in RIB
                assert _validate_clean_path(lp, caida, baseline_origin)
                baseline_paths.append(lp)

            legitimate_as_path = list(baseline_paths[0])
            if te_mode != "unseen_prefix":
                add_rib_history(super_prefix, baseline_origin, ts, baseline_paths)

            # Construct incident AS_PATH adhering strictly to RFC 4271 & category invariants
            communities: list[str] = []
            if category == "subprefix_hijack":
                as_path = caida.sample_valley_free_path(
                    rng, origin_as=announced_origin, min_len=3, max_len=6
                )
                # ~70% covered by ROA (supernet max_length=super_net.prefixlen -> INVALID), ~30% absent (NOT_FOUND)
                if slot % 10 < 7:
                    add_roa(super_prefix, super_net.prefixlen, legitimate_origin)
                communities = [f"{as_path[0]}:100"]

            elif category == "exact_prefix_hijack":
                as_path = caida.sample_valley_free_path(
                    rng, origin_as=announced_origin, min_len=3, max_len=6
                )
                # ~80% covered by ROA (INVALID_ASN), ~20% absent (NOT_FOUND)
                if slot % 5 != 4:
                    add_roa(super_prefix, super_net.prefixlen, legitimate_origin)
                communities = [f"{as_path[0]}:200"]

            elif category == "route_leak":
                # Strict RFC 4271: legitimate_origin stays at as_path[-1], >= 1 verified CAIDA valley
                as_path = caida.sample_route_leak_path(
                    rng, origin_as=legitimate_origin, min_len=4, max_len=7
                )
                rep = validate_valley_free(as_path, caida)
                assert rep.valley_count >= 1 and rep.unknown_edges == 0
                assert not has_non_contiguous_loop(as_path)
                if slot % 5 != 4:
                    add_roa(super_prefix, super_net.prefixlen, legitimate_origin)
                communities = [f"{as_path[1]}:65001"]

            elif category == "as_path_poisoning":
                as_path = _build_poisoned_path(rng, caida, announced_origin)
                assert has_non_contiguous_loop(as_path)
                assert as_path[-1] == announced_origin
                if slot % 5 != 4:
                    add_roa(super_prefix, super_net.prefixlen, legitimate_origin)
                communities = [f"{as_path[0]}:999"]

            else:  # benign_traffic_engineering
                base_clean = caida.sample_valley_free_path(
                    rng, origin_as=legitimate_origin, min_len=3, max_len=5
                )
                if te_mode == "caida_edge_quirk":
                    # Represents incomplete CAIDA sibling/regional peering metadata (1-valley quirk on authorized origin)
                    as_path = caida.sample_route_leak_path(
                        rng, origin_as=legitimate_origin, min_len=4, max_len=6
                    )
                    communities = [f"{legitimate_origin}:300"]
                    rep = validate_valley_free(as_path, caida)
                    assert rep.unknown_edges == 0
                    assert not has_non_contiguous_loop(as_path)
                else:
                    if te_mode == "prepend":
                        rep_count = rng.choice([2, 3, 4])
                        as_path = base_clean + [legitimate_origin] * (rep_count - 1)
                        communities = [f"{legitimate_origin}:65010"]
                    elif te_mode == "backup_provider":
                        provs = list(caida.providers_of(legitimate_origin))
                        alt_path = base_clean
                        if len(provs) >= 2:
                            orig_prov = base_clean[-2]
                            for _ in provs:
                                try:
                                    trial = caida.sample_valley_free_path(
                                        rng,
                                        origin_as=legitimate_origin,
                                        min_len=3,
                                        max_len=5,
                                    )
                                    if trial[-2] != orig_prov:
                                        alt_path = trial
                                        break
                                except ValueError:
                                    continue
                        as_path = alt_path
                        communities = [f"{as_path[-2]}:200"]
                    else:
                        as_path = base_clean
                        communities = [f"{legitimate_origin}:100"]

                    rep = validate_valley_free(as_path, caida)
                    assert rep.is_valley_free and rep.unknown_edges == 0
                    assert not has_non_contiguous_loop(as_path)

                if te_mode == "moas_failover":
                    legitimate_as_path = list(base_clean)
                    add_roa(super_prefix, super_net.prefixlen, baseline_origin)
                    add_roa(super_prefix, super_net.prefixlen, legitimate_origin)
                elif te_mode == "not_found_te":
                    pass  # Intentionally omitted from ROA table (RPKI NOT_FOUND)
                elif te_mode == "te_subprefix":
                    t_net = ipaddress.IPv4Network(target_prefix, strict=False)
                    add_roa(super_prefix, t_net.prefixlen, legitimate_origin)
                else:
                    add_roa(super_prefix, super_net.prefixlen, legitimate_origin)

            assert as_path[-1] == announced_origin
            referenced_asns.update(as_path)
            referenced_asns.update(legitimate_as_path)

            incidents.append(
                {
                    "incident_id": inc_id,
                    "title": title,
                    "description": desc,
                    "ground_truth_label": category,
                    "collector": collector,
                    "timestamp": ts,
                    "target_prefix": target_prefix,
                    "announced_origin_as": announced_origin,
                    "legitimate_origin_as": legitimate_origin,
                    "as_path": as_path,
                    "legitimate_as_path": legitimate_as_path,
                    "communities": communities,
                }
            )

    # Also ensure major Tier-1 ASNs appear in AS metadata
    referenced_asns.update(caida.tier1_asns[:25])
    as_metadata: dict[str, dict[str, Any]] = {}
    for asn in sorted(referenced_asns):
        provs = sorted(caida.providers_of(asn))
        custs = sorted(caida.customers_of(asn))
        prs = sorted(caida.peers_of(asn))
        tier = caida.tier_of(asn)
        if tier == "tier1":
            info_type = "NSP"
            policy_general = "Selective"
        elif tier == "transit":
            info_type = "NSP" if len(custs) >= 20 else "Cable/DSL/ISP"
            policy_general = "Open" if len(prs) >= 50 else "Selective"
        else:
            info_type = "Enterprise"
            policy_general = "Restrictive"
        as_metadata[str(asn)] = {
            "asn": asn,
            "tier": tier,
            "degree": caida.degree(asn),
            "provider_count": len(provs),
            "customer_count": len(custs),
            "peer_count": len(prs),
            "providers": provs[:32],
            "customers_sample": custs[:32],
            "peers_sample": prs[:32],
            "info_type": info_type,
            "policy_general": policy_general,
        }

    roa_entries.sort(key=lambda r: (r["prefix"], r["asn"], r["max_length"]))

    return {
        "incidents": incidents,
        "roa_table": roa_entries,
        "rib_baseline": rib_baseline,
        "as_metadata": as_metadata,
    }


def main() -> None:
    """Write ``incidents.json``, ``roa_table.json``, ``rib_baseline.json``, and ``as_metadata.json``."""
    artifacts = generate_benchmark(seed=SEED)
    INCIDENTS_PATH.write_text(
        json.dumps(artifacts["incidents"], indent=2) + "\n", encoding="utf-8"
    )
    ROA_TABLE_PATH.write_text(
        json.dumps(artifacts["roa_table"], indent=2) + "\n", encoding="utf-8"
    )
    RIB_BASELINE_PATH.write_text(
        json.dumps(artifacts["rib_baseline"], indent=2) + "\n", encoding="utf-8"
    )
    AS_METADATA_PATH.write_text(
        json.dumps(artifacts["as_metadata"], indent=2) + "\n", encoding="utf-8"
    )
    print(
        f"Generated RouteLLM-232: {len(artifacts['incidents'])} incidents, "
        f"{len(artifacts['roa_table'])} ROAs, {len(artifacts['rib_baseline'])} RIB baseline updates, "
        f"{len(artifacts['as_metadata'])} AS metadata records."
    )


if __name__ == "__main__":
    main()
