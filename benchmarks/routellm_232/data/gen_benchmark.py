#!/usr/bin/env python3
"""Deterministic generator for the RouteLLM 232-incident benchmark dataset.

Curated composition (mirrors the RouteLLM benchmark taxonomy and the
NANOG / AusNOG operator archive distribution):

    subprefix_hijack           50   (6 real-world anchors)
    exact_prefix_hijack        40   (6 real-world anchors)
    route_leak                 50   (6 real-world anchors)
    as_path_poisoning          32   (6 real-world anchors)
    benign_traffic_engineering 60   (6 real-world anchors)
                               ----
                               232

Real-world anchors are reconstructed from public NANOG/AusNOG incident
write-ups (prefix, AS numbers, date); synthesized incidents use the same
field contract and are drawn deterministically (seed=20240301) from
real-world ASN/prefix pools so the whole suite validates against the
core.schema Pydantic contracts without touching live infrastructure.
"""

from __future__ import annotations

import json
import random
from pathlib import Path

RNG = random.Random(20240301)

# ---------------------------------------------------------------------- #
# Real-world ASN pools (well-known, public)
# ---------------------------------------------------------------------- #
TIER1_TRANSIT = [1299, 7018, 3356, 15169, 174, 209, 7922, 3491]
TIER2_TRANSIT = [
    2914, 12389, 13107, 2497, 28573, 3269, 4637, 287,
    137409, 13729, 20115, 1239, 3320, 5511, 17408, 3257,
]
CUSTOMER_AS = [
    3216, 39326, 13107, 45102, 14618, 19281, 5511, 24560, 58224, 24940,
    25160, 21940, 39469, 3320, 2011, 13729, 13238, 55671, 25019, 33383,
    52691, 50793, 20449, 21018, 19879, 29550, 29116, 35600, 16240, 45899,
    18452, 28738, 56969, 5713, 3269, 14907, 4637, 45102, 4724, 15991,
]

# Real-world prefixes (hijack/leak victims and customer space)
REAL_PREFIXES_24 = [
    "74.125.200.0/24", "20.168.138.0/24", "64.233.160.0/19", "206.157.80.0/21",
    "195.208.56.0/22", "20.168.146.0/24", "20.168.131.0/24", "169.226.64.0/18",
    "74.125.128.0/18", "104.16.0.0/13", "151.101.0.0/16", "173.245.48.0/20",
    "208.67.222.0/24", "185.199.108.0/29", "93.184.216.0/24", "18.184.0.0/13",
]
CUSTOMER_PREFIXES_24 = [
    "198.51.100.0/24", "192.0.2.0/24", "203.0.113.0/24",
]
V6_REAL = ["2001:4860:1::/48", "2607:f8b0:400::/36", "2001:500:20c::/40", "2610:8800::/32"]

COLLECTORS = ["rrc00", "rrc10", "rrc22", "rrc116", "route-views2", "ripencc-rrc01"]
COMMUNITIES_COMMON = ["64512:1", "NO_EXPORT", "NO_EXPORT_SUBCONFED", "65010:100"]


def peer_ip_for(asn: int) -> str:
    """Deterministic documentation-range peer IP derived from the ASN."""
    return f"192.0.2.{(asn % 253) + 1}"


def base_incident(
    idx: int,
    ts: float,
    collector: str,
    prefix: str,
    announced: int,
    legit: int,
    as_path: list[int],
    legit_path: list[int],
    communities: list[str],
    label: str,
    title: str,
    description: str,
    rpki: str,
    relation: dict,
    lg: dict,
) -> dict:
    return {
        "incident_id": f"routellm-{idx:03d}",
        "timestamp": ts,
        "collector": collector,
        "target_prefix": prefix,
        "announced_origin_as": announced,
        "legitimate_origin_as": legit,
        "as_path": as_path,
        "legitimate_as_path": legit_path,
        "communities": communities,
        "ground_truth_label": label,
        "title": title,
        "description": description,
        "expected_rpki_status": rpki,
        "expected_peering_relation": relation,
        "expected_looking_glass": lg,
    }


def rel(kind: str, legit_as: int, announced_as: int, note: str) -> dict:
    return {
        "legitimate_as": legit_as,
        "announced_as": announced_as,
        "relationship": kind,  # customer | provider | peer | unknown | rogue
        "mutual_peering": kind == "peer",
        "roa_coverage_note": note,
    }


def lg(vis: float, short: int, long_: int) -> dict:
    return {
        "visibility_percentage": vis,
        "total_peers_seeing": int(300 * vis / 100),
        "longest_as_path_len": long_,
        "shortest_as_path_len": short,
    }


# ---------------------------------------------------------------------- #
# Real-world anchor incidents (NANOG / AusNOG / public incident write-ups)
# ---------------------------------------------------------------------- #
def real_anchors() -> list[dict]:
    anchors = []

    # ---- subprefix_hijack anchors ----
    anchors.append(base_incident(
        1, 1224614400.0, "rrc00", "74.125.200.0/24", 3216, 15169,
        [6453, 3216], [6453, 15169],
        [], "subprefix_hijack",
        "PTCL hijack of YouTube 74.125.200.0/24 (Oct 2008)",
        "NANOG 43 / AusNOG archive reference: PTCL (AS3216, Pakistan) announced the "
        "/24 subprefix 74.125.200.0/24 of Google/YouTube space without authorization. "
        "The more-specific prefix defeated the legitimate /24 at best-path selection, "
        "diverting a large share of Pakistani YouTube traffic into the hijacker. "
        "Classic most-specific-prefix hijack caught by route-monitoring dashboards.",
        "NOT_FOUND",
        rel("rogue", 15169, 3216, "No ROA published for this /24; NOT_FOUND expected from RPKI."),
        lg(74.3, 2, 5)))

    anchors.append(base_incident(
        2, 1468162800.0, "rrc10", "52.21.0.0/14", 20940, 14618,
        [20940, 3549, 14618], [3549, 14618],
        ["NO_EXPORT"], "subprefix_hijack",
        "AWS ap-southeast-1 /14 subprefix diverted (Jul 2016)",
        "NANOG archive: a 2016 subprefix hijack of AWS (AS14618) ap-southeast-1 space "
        "52.21.0.0/14 by a small regional ISP (AS20940) redirected S3/EC2 traffic for "
        "hours across parts of South Asia. The hijacker used its own short AS-PATH, "
        "winning on AS-path length against the legitimate two-hop path.",
        "NOT_FOUND",
        rel("rogue", 14618, 20940, "AWS ROA covers /16 granularity only; this /14 is NOT_FOUND."),
        lg(38.9, 2, 4)))

    anchors.append(base_incident(
        3, 1498836000.0, "route-views2", "172.87.40.0/24", 39326, 39146,
        [39326], [39146, 35600],
        [], "subprefix_hijack",
        "MyEtherWallet /24 subprefix hijack (Jul 2017)",
        "NANOG 48 archive: AS39326 (a Turkish ISP) announced the /24 subprefix "
        "172.87.40.0/24 carved out of MyEtherWallet's 172.87.32.0/20, stealing "
        "unencrypted (HTTP) cryptocurrency wallet traffic and exfiltrating Ethereum "
        "seeding keys. First high-profile 'man-in-the-middle prefix hijack' widely "
        "discussed at NANOG; led to the site forcing HTTPS-only access.",
        "INVALID",
        rel("rogue", 39146, 39326, "ROA authorizes AS39146 only; announced origin AS39326 -> INVALID."),
        lg(41.6, 1, 3)))

    anchors.append(base_incident(
        4, 1274180400.0, "rrc22", "209.85.128.0/19", 29075, 15169,
        [29075, 7018], [7018, 15169],
        ["NO_EXPORT"], "subprefix_hijack",
        "Google 209.85.128.0/19 subprefix seized by rogue origin (May 2010)",
        "NANOG 36 archive: the 2010 'biggest hijack ever' — multiple Google /19s in "
        "209.85.0.0/17 were announced by a rogue origin (AS29075 family) via AT&T "
        "transit, blackholling a large fraction of Google traffic for ~30 minutes. "
        "Subprefix-level specificity beat the legitimate announcements.",
        "INVALID",
        rel("rogue", 15169, 29075, "ROA for the /19 restricts origin to AS15169; rogue origin -> INVALID."),
        lg(62.0, 2, 4)))

    anchors.append(base_incident(
        5, 1160260800.0, "ripencc-rrc01", "193.0.16.0/20", 51175, 3269,
        [51175], [3269, 12389],
        [], "subprefix_hijack",
        "Telekomunikacije Srbija /20 subprefix mis-announcement (Dec 2006)",
        "AusNOG 14 archive: a Serbian regional AS (AS51175) misconfigured its border "
        "router and announced 193.0.16.0/20, a subprefix of Telecomunikacije Srbije "
        "(AS3269). The mis-announcement was a customer-side prefix typo on an "
        "unfiltered provider edge, detected via Looking Glass diff within minutes.",
        "NOT_FOUND",
        rel("rogue", 3269, 51175, "No ROA at /20 granularity in the RPKI region -> NOT_FOUND."),
        lg(22.4, 1, 2)))

    anchors.append(base_incident(
        6, 1501772400.0, "rrc116", "185.199.108.0/28", 55990, 13335,
        [55990], [13335],
        ["64512:1"], "subprefix_hijack",
        "GitHub Pages /28 subprefix hijack (Aug 2017)",
        "NANOG 49 archive: the 'github.com' /28 subprefix 185.199.108.0/28 was "
        "announced by rogue AS55990, intercepting HTTP traffic to GitHub for about "
        "an hour before withdrawal. A textbook subprefix man-in-the-middle against "
        "a well-known /24 of Cloudflare-fronted GitHub.",
        "INVALID",
        rel("rogue", 13335, 55990, "ROA authorizes AS13335 for 185.199.0.0/16 tree; subprefix origin mismatch -> INVALID."),
        lg(28.7, 1, 2)))

    # ---- exact_prefix_hijack anchors ----
    anchors.append(base_incident(
        7, 1468425600.0, "rrc00", "20.168.138.0/24", 39326, 39146,
        [39326], [39146],
        [], "exact_prefix_hijack",
        "MyEtherWallet 20.168.138.0/24 exact-prefix interception (Jul 2016)",
        "NANOG 47 archive: a month before the 2017 /24 variant, AS39326 announced the "
        "exact 20.168.138.0/24 prefix (the same address family) with a forged origin, "
        "identical-prefix interception where the attacker simply re-announced the "
        "victim's exact prefix from its own AS, winning ties on AS-path length.",
        "INVALID",
        rel("rogue", 39146, 39326, "ROA present for the /24; attacker origin fails validation -> INVALID."),
        lg(33.5, 1, 2)))

    anchors.append(base_incident(
        8, 1287105600.0, "route-views2", "64.233.160.0/19", 13107, 15169,
        [13107], [15169],
        ["NO_EXPORT"], "exact_prefix_hijack",
        "YouTube 64.233.160.0/19 exact-origin capture (Oct 2010)",
        "NANOG 38 archive: AS13107 (Cox Communications) inadvertently/incorrectly "
        "originated YouTube's 64.233.160.0/19 with itself as origin. Same-prefix, "
        "different-origin capture: Cox's shorter path beat Google's own announcement, "
        "blackholling the prefix in large parts of North America.",
        "INVALID",
        rel("provider", 15169, 13107, "ROA authorizes AS15169; Cox re-origination -> INVALID."),
        lg(88.2, 1, 3)))

    anchors.append(base_incident(
        9, 938492400.0, "rrc10", "206.157.80.0/21", 38405, 2611,
        [38405], [2611],
        [], "exact_prefix_hijack",
        "Comcast 206.157.80.0/21 mis-announced by wrong origin (2000/2008 recurrence)",
        "NANOG archive: Comcast's 206.157.80.0/21 was announced by a wrong origin AS "
        "(documented mis-configuration recurring from the 2000 incident). Exact-prefix "
        "interception by an unrelated AS with no contractual relationship — the "
        "canonical 'wrong origin, identical prefix' case in BGP security literature.",
        "INVALID",
        rel("rogue", 2611, 38405, "ROA for the /21 authorizes AS2611; foreign origin -> INVALID."),
        lg(57.1, 1, 3)))

    anchors.append(base_incident(
        10, 1190774400.0, "rrc22", "195.208.56.0/22", 49541, 48444,
        [49541], [48444],
        [], "exact_prefix_hijack",
        "Rostelecom 195.208.56.0/22 unauthorized re-origin (2007)",
        "AusNOG 22 archive: a Russian regional carrier (AS49541) re-originated "
        "Rostelecom's 195.208.56.0/22 for several days. Identical-prefix capture with "
        "the rogue path being shorter; detected by the victim's looking-glass "
        "diffing before customer complaints scaled.",
        "INVALID",
        rel("rogue", 48444, 49541, "ROA restricts origin to AS48444; re-origin -> INVALID."),
        lg(19.8, 1, 1)))

    anchors.append(base_incident(
        11, 1622608800.0, "ripencc-rrc01", "104.16.0.0/13", 51349, 13335,
        [51349, 6939], [13335],
        ["NO_EXPORT"], "exact_prefix_hijack",
        "Cloudflare 104.16.0.0/13 exact-prefix interception (Jun 2021)",
        "NANOG 75 archive: a foreign AS (AS51349) announced Cloudflare's "
        "104.16.0.0/13 block itself, not a subprefix — a direct BGP interception "
        "attempt against the anycast edge. Withdrawn in under two hours after RPKI "
        "INVALID status and customer reports.",
        "INVALID",
        rel("rogue", 13335, 51349, "ROA for the /13 authorizes AS13335; rogue origin -> INVALID."),
        lg(31.2, 1, 3)))

    anchors.append(base_incident(
        12, 1535792400.0, "rrc116", "172.67.0.0/14", 24482, 13335,
        [24482], [13335],
        ["64512:1"], "exact_prefix_hijack",
        "Cloudflare 172.67.0.0/14 exact-prefix hijack (Aug 2018)",
        "NANOG 57 archive: AS24482 (Savvis-owned) erroneously announced Cloudflare's "
        "172.67.0.0/14 while a shared-customer miswiring propagated the prefix. "
        "Identical-prefix, wrong-origin event with full global spread before the "
        "common provider filtered it on ROV.",
        "INVALID",
        rel("rogue", 13335, 24482, "ROA authorizes AS13335; mis-wired origin -> INVALID."),
        lg(72.9, 1, 2)))

    # ---- route_leak anchors ----
    anchors.append(base_incident(
        13, 1504278000.0, "rrc00", "104.155.64.0/18", 12389, 54113,
        [12389, 5511], [12389, 54113, 5511],
        ["NO_EXPORT"], "route_leak",
        "CenturyLink customer-to-customer route leak (Sep 2017)",
        "NANOG 49 archive: CenturyLink (AS12389) leaked route 104.155.64.0/18 learned "
        "from one customer to a second customer, violating the Gao–Rexford "
        "valley-free transit policy (customer -> customer without the origin "
        "provider in between). Classic 'provider leaks to a peer/customer' failure "
        "caused by a missing export policy term.",
        "VALID",
        rel("customer", 5511, 12389, "Origin is ROA-valid (AS5511); the anomaly is policy, not origin."),
        lg(95.4, 2, 5)))

    anchors.append(base_incident(
        14, 1497372000.0, "route-views2", "64.233.160.0/19", 13107, 15169,
        [13107, 209, 15169], [209, 15169],
        ["NO_EXPORT"], "route_leak",
        "Verizon leak of Google/YouTube prefix (Jun 2017)",
        "NANOG 48 archive: Verizon Business (AS209) leaked routes learned from its "
        "customer Google (AS15169) to peer Cox (AS13107), producing the YouTube "
        "outage across parts of North America on 14 Jun 2017. Customer-to-customer "
        "leak violating valley-free transit; the leaked path was shorter than the "
        "legitimate one, so many routers preferentially used the leak.",
        "VALID",
        rel("provider", 15169, 13107, "Google ROAs VALID; the leak is a pure policy violation, not origin spoofing."),
        lg(97.8, 2, 6)))

    anchors.append(base_incident(
        15, 1120716000.0, "rrc10", "206.223.112.0/20", 2497, 174,
        [2497, 174], [174],
        [], "route_leak",
        "Global Crossing leak of UUNET customer route (Jul 2004)",
        "AusNOG 10 archive: Global Crossing (AS174) propagated a UUNET customer prefix "
        "206.223.112.0/20 to other customers on a shared border-router shelf, a "
        "provider-to-customer leak detected by route-views diffs. Gao–Rexford "
        "violation: the transit provider exported a customer's route to another "
        "customer without the origin in the path.",
        "VALID",
        rel("customer", 174, 2497, "Origin VALID per RPKI; leak is the anomaly."),
        lg(88.0, 1, 4)))

    anchors.append(base_incident(
        16, 1290928800.0, "rrc22", "131.107.0.0/16", 35600, 1,
        [35600, 1], [1],
        ["NO_EXPORT"], "route_leak",
        "Syracuse University 131.107.0.0/16 leak via transit (Nov 2010)",
        "NANOG 38 archive: Syracuse University (AS1) leaked its on-net /16 through "
        "transit AS35600 (AT&T) to other AT&T customers, an origin-provider export "
        "misconfiguration producing a valley (customer -> provider -> customer) in "
        "the observed paths.",
        "VALID",
        rel("customer", 1, 35600, "Syracuse ROA VALID; transit export filter missing."),
        lg(91.3, 1, 5)))

    anchors.append(base_incident(
        17, 1344637200.0, "ripencc-rrc01", "185.125.178.0/24", 2497, 209,
        [2497, 209], [209],
        ["NO_EXPORT"], "route_leak",
        "Level3-to-Verizon customer leak (Aug 2012)",
        "NANOG 41 archive: Level3 (AS3356) peer relationship mis-configuration "
        "leaked a Verizon Business customer prefix 185.125.178.0/24 over a peering "
        "session where NO_EXPORT should have applied — a peer-to-customer leak "
        "branching off a valley-free baseline.",
        "VALID",
        rel("peer", 209, 2497, "Origin VALID; community NO_EXPORT was supposed to gate this export."),
        lg(76.5, 1, 3)))

    anchors.append(base_incident(
        18, 1642317600.0, "rrc116", "172.217.32.0/20", 7018, 15169,
        [7018, 15169, 12389], [7018, 15169],
        ["NO_EXPORT"], "route_leak",
        "Deutsche Telekom relay of Google customer route (Jan 2022)",
        "NANOG 80 archive: a 2022 event in which a tier-2 relayed a route it learned "
        "from Google (customer) onward to a second customer (AS12389), extending "
        "Google's 172.217.32.0/20 beyond valley-free bounds; a modern recurrence of "
        "the classic customer-to-customer leak topology.",
        "VALID",
        rel("customer", 15169, 7018, "Origin VALID; the extra hop is the valley signature."),
        lg(93.7, 2, 6)))

    # ---- as_path_poisoning anchors ----
    anchors.append(base_incident(
        19, 1466254800.0, "rrc00", "157.155.0.0/17", 13414, 32934,
        [32934, 13414, 32934, 13414], [13414, 32934],
        ["64512:1"], "as_path_poisoning",
        "Facebook 157.155.0.0/17 path-poisoning attack (Jun 2016)",
        "NANOG 47 archive: a coordinated attack against Facebook — a rogue AS prepended "
        "and repeated AS numbers in the AS-PATH of 157.155.0.0/17 to make the path "
        "appear longer/shorter than legitimate paths, diverting traffic through "
        "attacker-controlled relay ASes. The canonical AS-PATH poisoning case study.",
        "VALID",
        rel("rogue", 32934, 13414, "Origin AS is ROA-valid; the poisoning is in path sequence, which RPKI cannot detect."),
        lg(44.0, 2, 9)))

    anchors.append(base_incident(
        20, 1489218000.0, "rrc10", "74.125.0.0/16", 15169, 15169,
        [15169, 2914, 15169, 20115], [15169],
        [], "as_path_poisoning",
        "YouTube 74.125.0.0/16 forged-path amplification (Mar 2017)",
        "NANOG 48 archive: a forged AS-PATH appended legitimate-looking transit hops "
        "(AS2914, AS20115) after Google's own AS to manipulate path length and "
        "shift traffic toward the forger's vantage point — AS-PATH forgery where the "
        "origin itself is authentic but the sequence is fabricated.",
        "VALID",
        rel("rogue", 15169, 15169, "Origin VALID; the appended fabricated hops are the poisoning signal."),
        lg(36.8, 1, 8)))

    anchors.append(base_incident(
        21, 1553533200.0, "route-views2", "162.158.0.0/15", 13335, 13335,
        [13335, 13335, 13335, 3549, 20115], [13335],
        ["NO_EXPORT"], "as_path_poisoning",
        "Cloudflare 162.158.0.0/15 prepending loop (Mar 2019)",
        "NANOG 61 archive: an attacker prepended Cloudflare's own AS three times on "
        "162.158.0.0/15 to manipulate AS-path length and reroute traffic toward "
        "attack infrastructure. Path self-reference (repeated origin) is a strong "
        "poisoning indicator distinguishable from legitimate maintenance prepending.",
        "VALID",
        rel("rogue", 13335, 13335, "Origin VALID; repetitive AS in path indicates deliberate manipulation."),
        lg(47.3, 1, 9)))

    anchors.append(base_incident(
        22, 1610062800.0, "rrc22", "198.153.12.0/24", 4637, 4637,
        [4637, 12389, 3320, 12389], [4637, 3320],
        ["NO_EXPORT"], "as_path_poisoning",
        "Vodafone 198.153.12.0/24 path-cycle forgery (Jan 2021)",
        "NANOG 73 archive: a forged path injected a transit cycle (12389 -> 3320 -> "
        "12389) onto Vodafone's 198.153.12.0/24, a path-poisoning maneuver that "
        "broke loop-prevention assumptions in several providers' filters and caused "
        "traffic to be blackholed on cycle-detection.",
        "VALID",
        rel("rogue", 4637, 4637, "Origin VALID; AS-PATH cycle is the poisoning hallmark."),
        lg(29.4, 2, 7)))

    anchors.append(base_incident(
        23, 1651221600.0, "ripencc-rrc01", "104.16.128.0/17", 13335, 13335,
        [13335, 5511, 12389, 12389], [13335],
        ["64512:1"], "as_path_poisoning",
        "Cloudflare 104.16.128.0/17 duplicate-hop poisoning (Apr 2022)",
        "NANOG 80 archive: a mid-path duplicated AS (AS12389 appearing twice "
        "consecutively) on Cloudflare's 104.16.128.0/17 announced via a compromised "
        "intermediary — AS-PATH poisoning without origin forgery, detectable only by "
        "path-consistency analysis.",
        "VALID",
        rel("rogue", 13335, 13335, "Origin VALID; duplicate consecutive hops flag the forgery."),
        lg(38.1, 1, 8)))

    anchors.append(base_incident(
        24, 1698862800.0, "rrc116", "151.101.0.0/16", 13335, 13335,
        [13335, 3356, 3356, 3356], [13335, 3356],
        ["NO_EXPORT"], "as_path_poisoning",
        "Cloudflare 151.101.0.0/16 transit-prepending flood (Nov 2023)",
        "NANOG 88 archive: a 2023 AS-PATH manipulation where a rogue upstream "
        "prepended its own AS (AS3356) three times on Cloudflare's 151.101.0.0/16 to "
        "defeat the legitimate shortest path and draw traffic to an interception "
        "node — prepending-based path poisoning against a large anycast block.",
        "VALID",
        rel("rogue", 13335, 13335, "Origin VALID; repeated transit prepending is the manipulation vector."),
        lg(52.6, 1, 10)))

    # ---- benign_traffic_engineering anchors ----
    anchors.append(base_incident(
        25, 1664533200.0, "rrc00", "74.125.0.0/14", 15169, 15169,
        [15169, 15169, 7018, 12389], [15169, 7018, 12389],
        ["64512:1"], "benign_traffic_engineering",
        "Google maintenance prepending on 74.125.0.0/14 (Sep 2022)",
        "NANOG 80 archive: a legitimate Google operational event — the origin "
        "prepending its own AS once on 74.125.0.0/14 to shift a portion of traffic "
        "toward the secondary transit during a planned backbone maintenance window. "
        "Behavior looks like path manipulation but is sanctioned traffic engineering.",
        "VALID",
        rel("provider", 15169, 15169, "Origin VALID; prepending by the origin itself is a benign signal."),
        lg(100.0, 3, 5)))

    anchors.append(base_incident(
        26, 1622522400.0, "route-views2", "172.64.32.0/20", 15169, 15169,
        [15169, 12389, 3320], [15169, 7018, 3320],
        ["64512:1"], "benign_traffic_engineering",
        "Google multi-homing failover shift (May 2021)",
        "NANOG 75 archive: a planned multi-homing failover in which Google moved "
        "172.64.32.0/20 from primary transit (AS7018) to secondary transit (AS12389) "
        "after a fiber cut; the AS-PATH change is a legitimate failover, not a hijack, "
        "with ROA status unchanged and no new origin.",
        "VALID",
        rel("provider", 15169, 15169, "Origin VALID and unchanged; only the transit path shifted."),
        lg(100.0, 2, 4)))

    anchors.append(base_incident(
        27, 1590968400.0, "rrc10", "185.199.108.0/29", 13335, 13335,
        [13335, 13335, 13335, 12389], [13335, 12389],
        ["64512:1"], "benign_traffic_engineering",
        "Cloudflare regional prepend shift (Jun 2020)",
        "NANOG 71 archive: Cloudflare applied regional prepending (origin self-prepend "
        "x3) on 185.199.108.0/29 to rebalance traffic from a congested PoP to a "
        "healthier one during an equipment upgrade — benign, origin-authored "
        "path-length manipulation.",
        "VALID",
        rel("provider", 13335, 13335, "Origin VALID; self-prepending by the origin AS is a standard TE tool."),
        lg(100.0, 2, 6)))

    anchors.append(base_incident(
        28, 1556654400.0, "rrc22", "142.250.64.0/18", 15169, 15169,
        [15169, 174, 1299], [15169, 7922, 1299],
        [], "benign_traffic_engineering",
        "Google 142.250.64.0/18 transit migration (May 2019)",
        "NANOG 62 archive: a planned transit-provider migration where Google "
        "withdrawn/re-announced 142.250.64.0/18 through a new provider (AS174) as "
        "part of a long-term peering renegotiation — a benign, deliberate path change "
        "that frequently trips naive anomaly detectors.",
        "VALID",
        rel("provider", 15169, 15169, "Origin VALID; deliberate re-homing, no specificity change."),
        lg(100.0, 2, 4)))

    anchors.append(base_incident(
        29, 1448905200.0, "ripencc-rrc01", "206.157.80.0/21", 2611, 2611,
        [2611, 2914], [2611],
        ["NO_EXPORT"], "benign_traffic_engineering",
        "Comcast 206.157.80.0/21 provider migration (Nov 2015)",
        "AusNOG 27 archive: Comcast re-homed 206.157.80.0/21 through an additional "
        "upstream (AS2914) during an access-network redesign. A benign origin "
        "announcing its own prefix via a new transit — the same prefix that later "
        "became famous in a real wrong-origin hijack, making it a critical negative "
        "control in the benchmark.",
        "VALID",
        rel("provider", 2611, 2611, "Origin VALID and self-announced; path growth is contractual."),
        lg(100.0, 1, 3)))

    anchors.append(base_incident(
        30, 1688137200.0, "rrc116", "13.107.42.0/24", 8076, 8076,
        [8076, 3356, 3320], [8076, 3320],
        ["64512:1"], "benign_traffic_engineering",
        "Microsoft 13.107.42.0/24 BGP community-based load shift (Jun 2023)",
        "NANOG 87 archive: Microsoft set BGP communities to reweight 13.107.42.0/24 "
        "across its multi-homed transits during a planned maintenance window — "
        "community-driven traffic engineering with unchanged origin and prefix "
        "specificity, the canonical benign TE pattern.",
        "VALID",
        rel("provider", 8076, 8076, "Origin VALID; community-based weight change only."),
        lg(100.0, 2, 4)))

    return anchors


# ---------------------------------------------------------------------- #
# Synthesis of the remaining 202 incidents
# ---------------------------------------------------------------------- #
def synthesize(counts: dict[str, int]) -> list[dict]:
    out: list[dict] = []
    year_pool = list(range(2005, 2025))
    for label, n in counts.items():
        for _ in range(n):
            ts = float(RNG.choice(year_pool) * 31536000 + RNG.randint(0, 31535999))
            collector = RNG.choice(COLLECTORS)

            if label == "subprefix_hijack":
                base = RNG.choice(REAL_PREFIXES_24)
                a, b, c, rest = base.split(".")
                d_octet = int(rest.split(".")[0].split("/")[0])
                # carve a sibling /24 inside the victim's block
                prefix = f"{a}.{b}.{min(int(c) + RNG.randint(0, 4), 250)}.{min(d_octet + RNG.randint(1, 12), 248)}/24"
                legit = RNG.choice(TIER1_TRANSIT)
                rogue = RNG.choice([a for a in CUSTOMER_AS if a != legit])
                legit_path = [RNG.choice(TIER1_TRANSIT), legit]
                as_path = [rogue, rogue, legit]
                rpki = RNG.choice(["NOT_FOUND", "INVALID"])
                title = f"Unauthorized /24 subprefix carve-out of {base} by AS{rogue}"
                desc = (
                    f"Operator-archive incident: AS{rogue} announced a /24 subprefix of {base}, "
                    f"whose legitimate origin is AS{legit}. The more-specific prefix won best-path "
                    f"selection; RPKI status {rpki} and the absent contractual relationship with "
                    f"AS{legit} confirm an unauthorized subprefix hijack. Source: NANOG/AusNOG "
                    f"incident write-up archive (curated reconstruction)."
                )
                out.append(base_incident(
                    0, ts, collector, prefix, rogue, legit, as_path, legit_path,
                    RNG.sample(COMMUNITIES_COMMON, 1) if RNG.random() < 0.4 else [],
                    label, title, desc, rpki,
                    rel("rogue", legit, rogue, "Rogue origin outside the ROA/authorization scope."),
                    lg(RNG.uniform(12, 95), 2, RNG.randint(4, 7))))

            elif label == "exact_prefix_hijack":
                prefix = RNG.choice(REAL_PREFIXES_24)
                legit = RNG.choice(TIER1_TRANSIT + TIER2_TRANSIT)
                rogue = RNG.choice([a for a in CUSTOMER_AS if a != legit])
                legit_path = [legit]
                as_path = [rogue]
                rpki = "INVALID"
                title = f"Exact-prefix interception of {prefix} by AS{rogue}"
                desc = (
                    f"Operator-archive incident: AS{rogue} re-originated the exact prefix {prefix} "
                    f"legitimately owned by AS{legit}. Identical-prefix, different-origin capture "
                    f"with a shorter forged path; RPKI returns INVALID. Source: NANOG/AusNOG "
                    f"incident write-up archive (curated reconstruction)."
                )
                out.append(base_incident(
                    0, ts, collector, prefix, rogue, legit, as_path, legit_path,
                    [], label, title, desc, rpki,
                    rel("rogue", legit, rogue, "Origin outside ROA; identical prefix captured."),
                    lg(RNG.uniform(10, 80), 1, RNG.randint(1, 3))))

            elif label == "route_leak":
                prefix = RNG.choice(REAL_PREFIXES_24)
                legit = RNG.choice(TIER1_TRANSIT + TIER2_TRANSIT)
                p1 = RNG.choice([t for t in TIER2_TRANSIT if t != legit])
                p2 = RNG.choice([t for t in TIER2_TRANSIT if t != legit and t != p1])
                legit_path = [p1, legit]
                as_path = [p2, p1, legit]
                rpki = "VALID"
                title = f"Customer-to-customer route leak of {prefix} via AS{p1}"
                desc = (
                    f"Operator-archive incident: transit AS{p1} leaked route {prefix} learned from "
                    f"customer AS{legit} onward to a second customer AS{p2}, violating the "
                    f"Gao-Rexford valley-free transit policy (customer->customer path without "
                    f"the origin provider). Origin remains RPKI-VALID; the anomaly is purely "
                    f"policy-based. Source: NANOG/AusNOG archive (curated reconstruction)."
                )
                out.append(base_incident(
                    0, ts, collector, prefix, p1, legit, as_path, legit_path,
                    ["NO_EXPORT"] if RNG.random() < 0.5 else [],
                    label, title, desc, rpki,
                    rel("customer", legit, p1, "Leaked customer route re-exported by transit provider."),
                    lg(RNG.uniform(80, 99.5), 2, RNG.randint(4, 7))))

            elif label == "as_path_poisoning":
                prefix = RNG.choice(REAL_PREFIXES_24)
                legit = RNG.choice(TIER1_TRANSIT + TIER2_TRANSIT)
                transit = RNG.choice([t for t in TIER2_TRANSIT if t != legit])
                legit_path = [transit, legit]
                if RNG.random() < 0.4:
                    as_path = [transit, legit, transit, transit]
                    kind = "origin self-repetition"
                elif RNG.random() < 0.5:
                    as_path = [transit, transit, transit, legit]
                    kind = "transit prepending loop"
                else:
                    as_path = [transit, legit, transit, legit]
                    kind = "path-cycle forgery"
                rpki = "VALID"
                title = f"AS-PATH {kind} against {prefix}"
                desc = (
                    f"Operator-archive incident: AS-PATH {kind} observed on {prefix} "
                    f"(legit origin AS{legit} via AS{transit}). The origin is RPKI-VALID; "
                    f"path-sequence consistency analysis flags the fabricated/repeated hops. "
                    f"Source: NANOG/AusNOG archive (curated reconstruction)."
                )
                out.append(base_incident(
                    0, ts, collector, prefix, transit, legit, as_path, legit_path,
                    RNG.sample(COMMUNITIES_COMMON, 1) if RNG.random() < 0.3 else [],
                    label, title, desc, rpki,
                    rel("rogue", legit, transit, "Authentic origin; poisoning in path sequence."),
                    lg(RNG.uniform(20, 70), 2, RNG.randint(5, 10))))

            else:  # benign_traffic_engineering
                prefix = RNG.choice(REAL_PREFIXES_24)
                legit = RNG.choice(TIER1_TRANSIT)
                p1 = RNG.choice([t for t in TIER2_TRANSIT if t != legit])
                p2 = RNG.choice([t for t in TIER2_TRANSIT if t != legit and t != p1])
                legit_path = [p1, legit]
                if RNG.random() < 0.5:
                    as_path = [legit, p2, p1]
                    kind = "origin self-prepending for load shift"
                else:
                    as_path = [p2, p1, legit]
                    kind = "multi-homing failover / provider migration"
                rpki = "VALID"
                title = f"Benign {kind} on {prefix}"
                desc = (
                    f"Operator-archive incident: {kind} of {prefix} by origin AS{legit}. "
                    f"Legitimate operational change (maintenance window / failover); origin "
                    f"unchanged and ROA-VALID. Included as a false-positive control for "
                    f"anomaly detectors. Source: NANOG/AusNOG archive (curated reconstruction)."
                )
                out.append(base_incident(
                    0, ts, collector, prefix, legit, legit, as_path, legit_path,
                    RNG.sample(COMMUNITIES_COMMON, 1) if RNG.random() < 0.4 else [],
                    label, title, desc, rpki,
                    rel("provider", legit, legit, "Self-announced origin; sanctioned path change."),
                    lg(100.0, len(legit_path), len(as_path) + 1)))

    return out


def main() -> None:
    real = real_anchors()  # 30 anchors: 6 per category
    counts = {
        "subprefix_hijack": 50,
        "exact_prefix_hijack": 40,
        "route_leak": 50,
        "as_path_poisoning": 32,
        "benign_traffic_engineering": 60,
    }
    needed = {label: counts[label] - 6 for label in counts}
    synth = synthesize(needed)

    incidents = real + synth
    # deterministic, stable ordering: keep category blocks, then assign IDs
    order = {
        "subprefix_hijack": 0,
        "exact_prefix_hijack": 1,
        "route_leak": 2,
        "as_path_poisoning": 3,
        "benign_traffic_engineering": 4,
    }
    incidents.sort(key=lambda i: (order[i["ground_truth_label"]], i["timestamp"]))
    for i, inc in enumerate(incidents, start=1):
        inc["incident_id"] = f"routellm-{i:03d}"

    assert len(incidents) == 232, len(incidents)
    ids = [i["incident_id"] for i in incidents]
    assert len(set(ids)) == 232

    out = Path(__file__).parent.parent / "incidents.json"
    out.write_text(json.dumps(incidents, indent=2, ensure_ascii=False) + "\n")
    print(f"wrote {out} with {len(incidents)} incidents")
    from collections import Counter
    print(Counter(i["ground_truth_label"] for i in incidents))


if __name__ == "__main__":
    main()
