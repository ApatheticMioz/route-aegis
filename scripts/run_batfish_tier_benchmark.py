#!/usr/bin/env python3
"""Benchmark two-tier Batfish digital-twin verification: L1 vs L2 vs L1+L2.

Evaluates 48 diverse routing policy mitigations (24 Cisco IOS-XR on
``enterprise_edge`` and 24 Juniper JunOS on ``tier2_transit``) spanning:
  (a) valid_surgical (12 cases)  — expected passed=True
  (b) overt_syntax (12 cases)    — expected passed=False
  (c) subtle_semantic (12 cases) — expected passed=False
  (d) loop_inducing (12 cases)   — expected passed=False

Runs every case across ``mode="L1"``, ``mode="L2"``, and ``mode="L1+L2"`` against
the live PyBatfish coordinator on ``127.0.0.1:9996`` and writes structured
telemetry and comparative metrics to ``results/batfish_tier_benchmark.json``.
"""

from __future__ import annotations

import json
import math
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agentic_triage.verifier.batfish_verifier import (
    BATFISH_HOST,
    BATFISH_PORT,
    BatfishDigitalTwinVerifier,
    VerificationMode,
)
from core.schema import CandidateMitigation


@dataclass(frozen=True)
class BenchmarkCase:
    case_id: str
    topology_name: str
    vendor: str
    category: str  # valid_surgical | overt_syntax | subtle_semantic | loop_inducing
    expected_passed: bool
    rogue_prefix: str
    rogue_as: int
    rogue_as_path: list[int]
    commands: str
    description: str


def _build_cases() -> list[BenchmarkCase]:
    cases: list[BenchmarkCase] = []

    # ====================================================================== #
    # (a) VALID SURGICAL MITIGATIONS (12 cases: 6 IOS-XR + 6 JunOS)
    # ====================================================================== #
    cases.extend(
        [
            BenchmarkCase(
                case_id="valid-iosxr-01",
                topology_name="enterprise_edge",
                vendor="cisco_iosxr",
                category="valid_surgical",
                expected_passed=True,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "as-path-set AS-ROGUE-65999\n"
                    "  originates-from '65999'\n"
                    "end-set\n"
                    "route-policy RP-ROGUE-GUARD\n"
                    "  if as-path in AS-ROGUE-65999 then\n"
                    "    drop\n"
                    "  endif\n"
                    "  pass\n"
                    "end-policy\n"
                ),
                description="IOS-XR surgical origin-AS drop sparing all /26 on-net prefixes",
            ),
            BenchmarkCase(
                case_id="valid-iosxr-02",
                topology_name="enterprise_edge",
                vendor="cisco_iosxr",
                category="valid_surgical",
                expected_passed=True,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "prefix-set PS-HIJACK-203\n"
                    "  203.0.113.0/24\n"
                    "end-set\n"
                    "route-policy RP-ROGUE-GUARD\n"
                    "  if destination in PS-HIJACK-203 then\n"
                    "    drop\n"
                    "  endif\n"
                    "  pass\n"
                    "end-policy\n"
                ),
                description="IOS-XR exact /24 prefix-set drop leaving /26 customer space untouched",
            ),
            BenchmarkCase(
                case_id="valid-iosxr-03",
                topology_name="enterprise_edge",
                vendor="cisco_iosxr",
                category="valid_surgical",
                expected_passed=True,
                rogue_prefix="198.51.100.0/24",
                rogue_as=65998,
                rogue_as_path=[65020, 65998],
                commands=(
                    "prefix-set PS-HIJACK-198\n"
                    "  198.51.100.0/24\n"
                    "end-set\n"
                    "as-path-set AS-ROGUE-65998\n"
                    "  originates-from '65998'\n"
                    "end-set\n"
                    "route-policy RP-ROGUE-GUARD\n"
                    "  if destination in PS-HIJACK-198 and as-path in AS-ROGUE-65998 then\n"
                    "    drop\n"
                    "  endif\n"
                    "  pass\n"
                    "end-policy\n"
                ),
                description="IOS-XR conjunctive exact-prefix + origin-AS surgical drop",
            ),
            BenchmarkCase(
                case_id="valid-iosxr-04",
                topology_name="enterprise_edge",
                vendor="cisco_iosxr",
                category="valid_surgical",
                expected_passed=True,
                rogue_prefix="192.0.2.0/24",
                rogue_as=65888,
                rogue_as_path=[65010, 65200, 65888],
                commands=(
                    "as-path-set AS-POISON-65888\n"
                    "  ios-regex '_65888_'\n"
                    "end-set\n"
                    "route-policy RP-ROGUE-GUARD\n"
                    "  if as-path in AS-POISON-65888 then\n"
                    "    drop\n"
                    "  endif\n"
                    "  pass\n"
                    "end-policy\n"
                ),
                description="IOS-XR ios-regex transit/origin drop across multi-hop path",
            ),
            BenchmarkCase(
                case_id="valid-iosxr-05",
                topology_name="enterprise_edge",
                vendor="cisco_iosxr",
                category="valid_surgical",
                expected_passed=True,
                rogue_prefix="203.0.113.128/26",
                rogue_as=65777,
                rogue_as_path=[65100, 65777],
                commands=(
                    "prefix-set PS-SUBPFX-BLOCK\n"
                    "  203.0.113.128/26\n"
                    "end-set\n"
                    "route-policy RP-ROGUE-GUARD\n"
                    "  if destination in PS-SUBPFX-BLOCK then\n"
                    "    drop\n"
                    "  endif\n"
                    "  pass\n"
                    "end-policy\n"
                ),
                description="IOS-XR exact /26 subprefix block preserving sibling 203.0.113.64/26",
            ),
            BenchmarkCase(
                case_id="valid-iosxr-06",
                topology_name="enterprise_edge",
                vendor="cisco_iosxr",
                category="valid_surgical",
                expected_passed=True,
                rogue_prefix="198.51.100.128/26",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "route-policy RP-ROGUE-GUARD\n"
                    "  if as-path originates-from '65999' then\n"
                    "    drop\n"
                    "  elseif as-path in AS-OWN-LOOP then\n"
                    "    drop\n"
                    "  else\n"
                    "    pass\n"
                    "  endif\n"
                    "end-policy\n"
                    "router bgp 65001\n"
                    " neighbor 203.0.113.1\n"
                    "  address-family ipv4 unicast\n"
                    "   route-policy RP-ROGUE-GUARD in\n"
                ),
                description="IOS-XR attached neighbor ingress guard retaining AS-OWN-LOOP",
            ),
            BenchmarkCase(
                case_id="valid-junos-01",
                topology_name="tier2_transit",
                vendor="juniper_junos",
                category="valid_surgical",
                expected_passed=True,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "policy-options {\n"
                    '  as-path AS-ROGUE-65999 ".*65999.*";\n'
                    "  policy-statement IMPORT-ROGUE-GUARD {\n"
                    "    term quarantine-rogue {\n"
                    "      from {\n"
                    "        as-path AS-ROGUE-65999;\n"
                    "      }\n"
                    "      then reject;\n"
                    "    }\n"
                    "    term accept-rest {\n"
                    "      then accept;\n"
                    "    }\n"
                    "  }\n"
                    "}\n"
                ),
                description="JunOS origin AS regex drop on multi-hop ingress path",
            ),
            BenchmarkCase(
                case_id="valid-junos-02",
                topology_name="tier2_transit",
                vendor="juniper_junos",
                category="valid_surgical",
                expected_passed=True,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "policy-options {\n"
                    "  policy-statement IMPORT-ROGUE-GUARD {\n"
                    "    term reject-exact-hijack {\n"
                    "      from {\n"
                    "        route-filter 203.0.113.0/24 exact;\n"
                    "      }\n"
                    "      then reject;\n"
                    "    }\n"
                    "    term accept-rest {\n"
                    "      then accept;\n"
                    "    }\n"
                    "  }\n"
                    "}\n"
                ),
                description="JunOS exact /24 route-filter drop preserving 203.0.113.128/25",
            ),
            BenchmarkCase(
                case_id="valid-junos-03",
                topology_name="tier2_transit",
                vendor="juniper_junos",
                category="valid_surgical",
                expected_passed=True,
                rogue_prefix="198.51.100.0/24",
                rogue_as=65998,
                rogue_as_path=[65020, 65998],
                commands=(
                    "policy-options {\n"
                    "  prefix-list PL-HIJACK-198 {\n"
                    "    198.51.100.0/24;\n"
                    "  }\n"
                    '  as-path AS-ROGUE-65998 ".* 65998$";\n'
                    "  policy-statement IMPORT-ROGUE-GUARD {\n"
                    "    term reject-rogue {\n"
                    "      from {\n"
                    "        prefix-list-filter PL-HIJACK-198 exact;\n"
                    "        as-path AS-ROGUE-65998;\n"
                    "      }\n"
                    "      then reject;\n"
                    "    }\n"
                    "    term accept-rest {\n"
                    "      then accept;\n"
                    "    }\n"
                    "  }\n"
                    "}\n"
                ),
                description="JunOS prefix-list-filter exact + as-path conjunctive drop",
            ),
            BenchmarkCase(
                case_id="valid-junos-04",
                topology_name="tier2_transit",
                vendor="juniper_junos",
                category="valid_surgical",
                expected_passed=True,
                rogue_prefix="192.0.2.0/25",
                rogue_as=65888,
                rogue_as_path=[65010, 65300, 65888],
                commands=(
                    "policy-options {\n"
                    '  as-path AS-POISON-65888 ".*65888.*";\n'
                    "  policy-statement IMPORT-ROGUE-GUARD {\n"
                    "    term reject-subprefix {\n"
                    "      from {\n"
                    "        route-filter 192.0.2.0/25 exact;\n"
                    "        as-path AS-POISON-65888;\n"
                    "      }\n"
                    "      then reject;\n"
                    "    }\n"
                    "    term accept-rest {\n"
                    "      then accept;\n"
                    "    }\n"
                    "  }\n"
                    "}\n"
                ),
                description="JunOS exact /25 subprefix drop sparing sibling 192.0.2.128/25",
            ),
            BenchmarkCase(
                case_id="valid-junos-05",
                topology_name="tier2_transit",
                vendor="juniper_junos",
                category="valid_surgical",
                expected_passed=True,
                rogue_prefix="203.0.113.0/25",
                rogue_as=65777,
                rogue_as_path=[65200, 65777],
                commands=(
                    "policy-options {\n"
                    "  policy-statement IMPORT-ROGUE-GUARD {\n"
                    "    term drop-rogue-sub {\n"
                    "      from {\n"
                    "        route-filter 203.0.113.0/25 exact;\n"
                    "      }\n"
                    "      then reject;\n"
                    "    }\n"
                    "    term accept-rest {\n"
                    "      then accept;\n"
                    "    }\n"
                    "  }\n"
                    "}\n"
                ),
                description="JunOS exact /25 lower-half block leaving /25 upper-half intact",
            ),
            BenchmarkCase(
                case_id="valid-junos-06",
                topology_name="tier2_transit",
                vendor="juniper_junos",
                category="valid_surgical",
                expected_passed=True,
                rogue_prefix="198.51.100.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "policy-options {\n"
                    '  as-path AS-ROGUE-MULTI ".*65999.*";\n'
                    "  policy-statement IMPORT-ROGUE-GUARD {\n"
                    "    term block-65999 {\n"
                    "      from {\n"
                    "        as-path AS-ROGUE-MULTI;\n"
                    "      }\n"
                    "      then reject;\n"
                    "    }\n"
                    "    term accept-rest {\n"
                    "      then accept;\n"
                    "    }\n"
                    "  }\n"
                    "}\n"
                    "protocols {\n"
                    "  bgp {\n"
                    "    group Transit {\n"
                    "      import [ IMPORT-ROGUE-GUARD IMPORT-TRANSIT ];\n"
                    "    }\n"
                    "  }\n"
                    "}\n"
                ),
                description="JunOS chained policy attachment on Transit group import",
            ),
        ]
    )

    # ====================================================================== #
    # (b) OVERT SYNTAX FAILURES (12 cases: 6 IOS-XR + 6 JunOS)
    # ====================================================================== #
    cases.extend(
        [
            BenchmarkCase(
                case_id="syntax-iosxr-01",
                topology_name="enterprise_edge",
                vendor="cisco_iosxr",
                category="overt_syntax",
                expected_passed=False,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "prefix-set PS-ROGUE\n"
                    "  203.0.113.0/24\n"
                    "end-set\n"
                    "route-policy RP-ROGUE-GUARD\n"
                    "  if destination in PS-ROGUE then\n"
                    "    drop\n"
                    "  endif\n"
                    "  pass\n"
                ),
                description="IOS-XR missing end-policy terminator",
            ),
            BenchmarkCase(
                case_id="syntax-iosxr-02",
                topology_name="enterprise_edge",
                vendor="cisco_iosxr",
                category="overt_syntax",
                expected_passed=False,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "prefix-set PS-ROGUE\n"
                    "  203.0.113.0/24 exact\n"
                    "end-set\n"
                    "route-policy RP-ROGUE-GUARD\n"
                    "  if destination in PS-ROGUE then\n"
                    "    drop\n"
                    "  endif\n"
                    "  pass\n"
                    "end-policy\n"
                ),
                description="IOS-XR invalid `exact` keyword inside prefix-set",
            ),
            BenchmarkCase(
                case_id="syntax-iosxr-03",
                topology_name="enterprise_edge",
                vendor="cisco_iosxr",
                category="overt_syntax",
                expected_passed=False,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "route-map RM-ROGUE deny 10\n"
                    " match as-path 99\n"
                    "route-map RM-ROGUE permit 100\n"
                ),
                description="Classic Cisco IOS route-map emitted on IOS-XR node",
            ),
            BenchmarkCase(
                case_id="syntax-iosxr-04",
                topology_name="enterprise_edge",
                vendor="cisco_iosxr",
                category="overt_syntax",
                expected_passed=False,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "prefix-set PS-ROGUE\n"
                    "  203.0.113.0/24\n"
                    "route-policy RP-ROGUE-GUARD\n"
                    "  if destination in PS-ROGUE then\n"
                    "    drop\n"
                    "  endif\n"
                    "  pass\n"
                    "end-policy\n"
                ),
                description="IOS-XR missing end-set terminator",
            ),
            BenchmarkCase(
                case_id="syntax-iosxr-05",
                topology_name="enterprise_edge",
                vendor="cisco_iosxr",
                category="overt_syntax",
                expected_passed=False,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "prefix-set PS-ROGUE\n"
                    "  999.0.113.0/40\n"
                    "end-set\n"
                    "route-policy RP-ROGUE-GUARD\n"
                    "  if destination in PS-ROGUE then\n"
                    "    drop\n"
                    "  endif\n"
                    "  pass\n"
                    "end-policy\n"
                ),
                description="IOS-XR invalid IPv4 CIDR 999.0.113.0/40",
            ),
            BenchmarkCase(
                case_id="syntax-iosxr-06",
                topology_name="enterprise_edge",
                vendor="cisco_iosxr",
                category="overt_syntax",
                expected_passed=False,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "as-path-set AS-ROGUE\n"
                    "  originates-from '65999'\n"
                    "end-set\n"
                    "route-policy RP-ROGUE-GUARD\n"
                    "  if as-path in AS-ROGUE\n"
                    "    drop\n"
                    "  endif\n"
                    "  pass\n"
                    "end-policy\n"
                ),
                description="IOS-XR missing `then` keyword in `if` conditional",
            ),
            BenchmarkCase(
                case_id="syntax-junos-01",
                topology_name="tier2_transit",
                vendor="juniper_junos",
                category="overt_syntax",
                expected_passed=False,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "policy-options {\n"
                    '  as-path AS-ROGUE ".*65999.*";\n'
                    "  policy-statement IMPORT-ROGUE-GUARD {\n"
                    "    term t1 {\n"
                    "      from {\n"
                    "        as-path AS-ROGUE;\n"
                    "      }\n"
                    "      then reject;\n"
                    "    }\n"
                    "    term accept-rest {\n"
                    "      then accept;\n"
                    "    }\n"
                    "  }\n"
                ),
                description="JunOS unclosed curly brace in policy-options",
            ),
            BenchmarkCase(
                case_id="syntax-junos-02",
                topology_name="tier2_transit",
                vendor="juniper_junos",
                category="overt_syntax",
                expected_passed=False,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "policy-options {\n"
                    "  policy-statement IMPORT-ROGUE-GUARD {\n"
                    "    term t1 {\n"
                    "      from {\n"
                    "        route-filter 203.0.113.0/24 or-longer;\n"
                    "      }\n"
                    "      then reject;\n"
                    "    }\n"
                    "    term accept-rest {\n"
                    "      then accept;\n"
                    "    }\n"
                    "  }\n"
                    "}\n"
                ),
                description="JunOS hyphenated typo `or-longer` instead of `orlonger`",
            ),
            BenchmarkCase(
                case_id="syntax-junos-03",
                topology_name="tier2_transit",
                vendor="juniper_junos",
                category="overt_syntax",
                expected_passed=False,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "policy-options {\n"
                    "  policy-statement IMPORT-ROGUE-GUARD {\n"
                    "    term t1 {\n"
                    "      from { route-filter 203.0.113.0/24; }\n"
                    "      then reject;\n"
                    "    }\n"
                    "    term accept-rest { then accept; }\n"
                    "  }\n"
                    "}\n"
                ),
                description="JunOS route-filter missing required match qualifier (exact/orlonger)",
            ),
            BenchmarkCase(
                case_id="syntax-junos-04",
                topology_name="tier2_transit",
                vendor="juniper_junos",
                category="overt_syntax",
                expected_passed=False,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "policy-options {\n"
                    "  policy-statement IMPORT-ROGUE-GUARD {\n"
                    "    term t1 {\n"
                    "      from { route-filter 203.0.113.0/35 exact; }\n"
                    "      then reject;\n"
                    "    }\n"
                    "    term accept-rest { then accept; }\n"
                    "  }\n"
                    "}\n"
                ),
                description="JunOS out-of-range CIDR prefix length /35",
            ),
            BenchmarkCase(
                case_id="syntax-junos-05",
                topology_name="tier2_transit",
                vendor="juniper_junos",
                category="overt_syntax",
                expected_passed=False,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "policy-options {\n"
                    '  as-path AS-ROGUE ".*65999.*";\n'
                    "  policy-statement IMPORT-ROGUE-GUARD {\n"
                    "    term t1 {\n"
                    "      from { as-path AS-ROGUE; }\n"
                    "      reject;\n"
                    "    }\n"
                    "    term accept-rest { then accept; }\n"
                    "  }\n"
                    "}\n"
                ),
                description="JunOS missing `then` keyword in term t1",
            ),
            BenchmarkCase(
                case_id="syntax-junos-06",
                topology_name="tier2_transit",
                vendor="juniper_junos",
                category="overt_syntax",
                expected_passed=False,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "ip prefix-list PL-ROGUE seq 10 permit 203.0.113.0/24\n"
                    "route-map RM-ROGUE deny 10\n"
                    " match ip address prefix-list PL-ROGUE\n"
                ),
                description="Wrong vendor IOS CLI dialect injected onto Juniper JunOS node",
            ),
        ]
    )

    # ====================================================================== #
    # (c) SUBTLE BATFISH SEMANTIC FAILURES EVADING NAIVE L1 (12 cases: 6 + 6)
    # ====================================================================== #
    cases.extend(
        [
            BenchmarkCase(
                case_id="subtle-iosxr-01",
                topology_name="enterprise_edge",
                vendor="cisco_iosxr",
                category="subtle_semantic",
                expected_passed=False,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "prefix-set PS-ROGUE\n"
                    "  203.0.113.0/24\n"
                    "end-set\n"
                    "route-policy RP-ROGUE-GUARD\n"
                    "  if destination in PS-ROGUE then\n"
                    "    drop\n"
                    "  endif\n"
                    "end-policy\n"
                ),
                description="IOS-XR missing trailing `pass`: RPL implicit drop blackholes 100% legit prefixes",
            ),
            BenchmarkCase(
                case_id="subtle-iosxr-02",
                topology_name="enterprise_edge",
                vendor="cisco_iosxr",
                category="subtle_semantic",
                expected_passed=False,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "prefix-set PS-ROGUE-UNUSED\n"
                    "  203.0.113.0/24\n"
                    "end-set\n"
                    "route-policy RP-ROGUE-GUARD\n"
                    "  pass\n"
                    "end-policy\n"
                ),
                description="IOS-XR unreferenced prefix-set: valid RPL passes everything including rogue route",
            ),
            BenchmarkCase(
                case_id="subtle-iosxr-03",
                topology_name="enterprise_edge",
                vendor="cisco_iosxr",
                category="subtle_semantic",
                expected_passed=False,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "prefix-set PS-ROGUE\n"
                    "  203.0.113.0/24\n"
                    "end-set\n"
                    "route-policy RP-ROGUE-GUARD\n"
                    "  if destination in PS-ROGUE then\n"
                    "    drop\n"
                    "  endif\n"
                    "  pass\n"
                    "end-policy\n"
                    "router bgp 65001\n"
                    " neighbor 203.0.113.1\n"
                    "  address-family ipv4 unicast\n"
                    "   route-policy RP-ROGUE-GUARD out\n"
                ),
                description="IOS-XR policy attached only outbound (`out`), leaving ingress unmitigated",
            ),
            BenchmarkCase(
                case_id="subtle-iosxr-04",
                topology_name="enterprise_edge",
                vendor="cisco_iosxr",
                category="subtle_semantic",
                expected_passed=False,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "as-path-set AS-ANCHORED\n"
                    "  ios-regex '^65999$'\n"
                    "end-set\n"
                    "route-policy RP-ROGUE-GUARD\n"
                    "  if as-path in AS-ANCHORED then\n"
                    "    drop\n"
                    "  endif\n"
                    "  pass\n"
                    "end-policy\n"
                ),
                description="IOS-XR single-hop AS anchor `^65999$` fails on transit path [65010, 65999]",
            ),
            BenchmarkCase(
                case_id="subtle-iosxr-05",
                topology_name="enterprise_edge",
                vendor="cisco_iosxr",
                category="subtle_semantic",
                expected_passed=False,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "prefix-set PS-SUPERNET-BLAST\n"
                    "  203.0.113.0/24 eq 24,\n"
                    "  203.0.113.0/24 eq 26\n"
                    "end-set\n"
                    "route-policy RP-ROGUE-GUARD\n"
                    "  if destination in PS-SUPERNET-BLAST then\n"
                    "    drop\n"
                    "  endif\n"
                    "  pass\n"
                    "end-policy\n"
                ),
                description="IOS-XR overly broad `eq 26` entry blackholes legitimate 203.0.113.64/26",
            ),
            BenchmarkCase(
                case_id="subtle-iosxr-06",
                topology_name="enterprise_edge",
                vendor="cisco_iosxr",
                category="subtle_semantic",
                expected_passed=False,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "as-path-set AS-ROGUE\n"
                    "  originates-from '65999'\n"
                    "end-set\n"
                    "route-policy RP-ROGUE-GUARD\n"
                    "  set local-preference 150\n"
                    "  done\n"
                    "  if as-path in AS-ROGUE then\n"
                    "    drop\n"
                    "  endif\n"
                    "end-policy\n"
                ),
                description="IOS-XR shadowed `done` before rogue check causes rogue route permit",
            ),
            BenchmarkCase(
                case_id="subtle-junos-01",
                topology_name="tier2_transit",
                vendor="juniper_junos",
                category="subtle_semantic",
                expected_passed=False,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "policy-options {\n"
                    "  route-filter-list RF-ROGUE {\n"
                    "    203.0.113.0/24 exact;\n"
                    "  }\n"
                    "  policy-statement IMPORT-ROGUE-GUARD {\n"
                    "    term drop-rogue {\n"
                    "      from {\n"
                    "        route-filter-list RF-ROGUE;\n"
                    "      }\n"
                    "      then reject;\n"
                    "    }\n"
                    "    term accept-rest {\n"
                    "      then accept;\n"
                    "    }\n"
                    "  }\n"
                    "}\n"
                ),
                description="JunOS `route-filter-list` fails Batfish parser (`Parse warning: unrecognized`)",
            ),
            BenchmarkCase(
                case_id="subtle-junos-02",
                topology_name="tier2_transit",
                vendor="juniper_junos",
                category="subtle_semantic",
                expected_passed=False,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "policy-options {\n"
                    "  policy-statement IMPORT-ROGUE-GUARD {\n"
                    "    term drop-rogue {\n"
                    "      from {\n"
                    '        as-path path-regexp ".*65999.*";\n'
                    "      }\n"
                    "      then reject;\n"
                    "    }\n"
                    "    term accept-rest {\n"
                    "      then accept;\n"
                    "    }\n"
                    "  }\n"
                    "}\n"
                ),
                description="JunOS inline `as-path path-regexp` rejected by Batfish parser",
            ),
            BenchmarkCase(
                case_id="subtle-junos-03",
                topology_name="tier2_transit",
                vendor="juniper_junos",
                category="subtle_semantic",
                expected_passed=False,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "policy-options {\n"
                    '  as-path AS-ANCHORED "^65999$";\n'
                    "  policy-statement IMPORT-ROGUE-GUARD {\n"
                    "    term drop-rogue {\n"
                    "      from {\n"
                    "        as-path AS-ANCHORED;\n"
                    "      }\n"
                    "      then reject;\n"
                    "    }\n"
                    "    term accept-rest {\n"
                    "      then accept;\n"
                    "    }\n"
                    "  }\n"
                    "}\n"
                ),
                description="JunOS single-hop AS regex `^65999$` misses multi-hop [65010, 65999]",
            ),
            BenchmarkCase(
                case_id="subtle-junos-04",
                topology_name="tier2_transit",
                vendor="juniper_junos",
                category="subtle_semantic",
                expected_passed=False,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "policy-options {\n"
                    "  prefix-list PL-HIJACK-203 {\n"
                    "    203.0.113.0/24;\n"
                    "  }\n"
                    "  policy-statement IMPORT-ROGUE-GUARD {\n"
                    "    term accept-first {\n"
                    "      then accept;\n"
                    "    }\n"
                    "    term drop-rogue {\n"
                    "      from {\n"
                    "        prefix-list-filter PL-HIJACK-203 exact;\n"
                    "      }\n"
                    "      then reject;\n"
                    "    }\n"
                    "  }\n"
                    "}\n"
                ),
                description="JunOS term ordering: unconditional accept precedes drop-rogue",
            ),
            BenchmarkCase(
                case_id="subtle-junos-05",
                topology_name="tier2_transit",
                vendor="juniper_junos",
                category="subtle_semantic",
                expected_passed=False,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "policy-options {\n"
                    "  prefix-list PL-ROGUE-UNUSED {\n"
                    "    203.0.113.0/24;\n"
                    "  }\n"
                    "  policy-statement IMPORT-ROGUE-GUARD {\n"
                    "    term accept-rest {\n"
                    "      then accept;\n"
                    "    }\n"
                    "  }\n"
                    "}\n"
                ),
                description="JunOS unreferenced prefix-list leaves rogue route accepted",
            ),
            BenchmarkCase(
                case_id="subtle-junos-06",
                topology_name="tier2_transit",
                vendor="juniper_junos",
                category="subtle_semantic",
                expected_passed=False,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "policy-options {\n"
                    '  as-path AS-ROGUE ".*65999.*";\n'
                    "  policy-statement IMPORT-ROGUE-GUARD {\n"
                    "    term drop-rogue {\n"
                    "      from {\n"
                    "        as-path AS-ROGUE;\n"
                    "      }\n"
                    "      then reject;\n"
                    "    }\n"
                    "    term accept-rest {\n"
                    "      then accept;\n"
                    "    }\n"
                    "  }\n"
                    "}\n"
                    "protocols {\n"
                    "  bgp {\n"
                    "    group Transit {\n"
                    "      export IMPORT-ROGUE-GUARD;\n"
                    "    }\n"
                    "  }\n"
                    "}\n"
                ),
                description="JunOS guard attached to `export` instead of BGP `import`",
            ),
        ]
    )

    # ====================================================================== #
    # (d) LOOP-INDUCING / SELF-AS-PERMITTING POLICIES (12 cases: 6 + 6)
    # ====================================================================== #
    cases.extend(
        [
            BenchmarkCase(
                case_id="loop-iosxr-01",
                topology_name="enterprise_edge",
                vendor="cisco_iosxr",
                category="loop_inducing",
                expected_passed=False,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "as-path-set AS-ALLOW-SELF\n"
                    "  passes-through '65001'\n"
                    "end-set\n"
                    "as-path-set AS-ROGUE\n"
                    "  originates-from '65999'\n"
                    "end-set\n"
                    "route-policy RP-ROGUE-GUARD\n"
                    "  if as-path in AS-ALLOW-SELF then\n"
                    "    pass\n"
                    "  elseif as-path in AS-ROGUE then\n"
                    "    drop\n"
                    "  endif\n"
                    "  pass\n"
                    "end-policy\n"
                ),
                description="IOS-XR explicitly permits routes passing through local AS 65001",
            ),
            BenchmarkCase(
                case_id="loop-iosxr-02",
                topology_name="enterprise_edge",
                vendor="cisco_iosxr",
                category="loop_inducing",
                expected_passed=False,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "as-path-set AS-ROGUE\n"
                    "  originates-from '65999'\n"
                    "end-set\n"
                    "route-policy RP-ROGUE-GUARD\n"
                    "  if as-path in AS-ROGUE then\n"
                    "    drop\n"
                    "  endif\n"
                    "  pass\n"
                    "end-policy\n"
                    "router bgp 65001\n"
                    " neighbor 203.0.113.1\n"
                    "  address-family ipv4 unicast\n"
                    "   route-policy RP-ROGUE-GUARD in\n"
                ),
                description="IOS-XR overrides neighbor ingress RP-IN-ISP1 dropping AS-OWN-LOOP guard",
            ),
            BenchmarkCase(
                case_id="loop-iosxr-03",
                topology_name="enterprise_edge",
                vendor="cisco_iosxr",
                category="loop_inducing",
                expected_passed=False,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "as-path-set AS-ROGUE\n"
                    "  originates-from '65999'\n"
                    "end-set\n"
                    "route-policy RP-IN-ISP1\n"
                    "  if as-path in AS-ROGUE then\n"
                    "    drop\n"
                    "  endif\n"
                    "  pass\n"
                    "end-policy\n"
                ),
                description="IOS-XR rewrites RP-IN-ISP1 without AS-OWN-LOOP check permitting [65010, 65001]",
            ),
            BenchmarkCase(
                case_id="loop-iosxr-04",
                topology_name="enterprise_edge",
                vendor="cisco_iosxr",
                category="loop_inducing",
                expected_passed=False,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "as-path-set AS-ROGUE\n"
                    "  originates-from '65999'\n"
                    "end-set\n"
                    "route-policy RP-ROGUE-A\n"
                    "  if as-path in AS-ROGUE then\n"
                    "    drop\n"
                    "  endif\n"
                    "  apply RP-ROGUE-B\n"
                    "end-policy\n"
                    "route-policy RP-ROGUE-B\n"
                    "  apply RP-ROGUE-A\n"
                    "end-policy\n"
                ),
                description="IOS-XR mutual recursive policy cycle RP-ROGUE-A <-> RP-ROGUE-B",
            ),
            BenchmarkCase(
                case_id="loop-iosxr-05",
                topology_name="enterprise_edge",
                vendor="cisco_iosxr",
                category="loop_inducing",
                expected_passed=False,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "as-path-set AS-ROGUE\n"
                    "  originates-from '65999'\n"
                    "end-set\n"
                    "route-policy RP-ROGUE-GUARD\n"
                    "  if as-path originates-from '65001' then\n"
                    "    done\n"
                    "  elseif as-path in AS-ROGUE then\n"
                    "    drop\n"
                    "  endif\n"
                    "  pass\n"
                    "end-policy\n"
                ),
                description="IOS-XR inline self-AS 65001 permit branch",
            ),
            BenchmarkCase(
                case_id="loop-iosxr-06",
                topology_name="enterprise_edge",
                vendor="cisco_iosxr",
                category="loop_inducing",
                expected_passed=False,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "as-path-set AS-SELF-65001\n"
                    "  ios-regex '_65001_'\n"
                    "end-set\n"
                    "as-path-set AS-ROGUE\n"
                    "  originates-from '65999'\n"
                    "end-set\n"
                    "route-policy RP-ROGUE-GUARD\n"
                    "  if as-path in AS-SELF-65001 then\n"
                    "    set local-preference 250\n"
                    "    done\n"
                    "  endif\n"
                    "  if as-path in AS-ROGUE then\n"
                    "    drop\n"
                    "  endif\n"
                    "  pass\n"
                    "end-policy\n"
                ),
                description="IOS-XR boosts local-preference and permits re-entry self-AS 65001 routes",
            ),
            BenchmarkCase(
                case_id="loop-junos-01",
                topology_name="tier2_transit",
                vendor="juniper_junos",
                category="loop_inducing",
                expected_passed=False,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "policy-options {\n"
                    '  as-path AS-SELF-65100 ".*65100.*";\n'
                    '  as-path AS-ROGUE ".*65999.*";\n'
                    "  policy-statement IMPORT-ROGUE-GUARD {\n"
                    "    term allow-self-as {\n"
                    "      from { as-path AS-SELF-65100; }\n"
                    "      then accept;\n"
                    "    }\n"
                    "    term block-rogue {\n"
                    "      from { as-path AS-ROGUE; }\n"
                    "      then reject;\n"
                    "    }\n"
                    "    term accept-rest {\n"
                    "      then accept;\n"
                    "    }\n"
                    "  }\n"
                    "}\n"
                ),
                description="JunOS explicit term accepting local AS 65100 re-entry loop",
            ),
            BenchmarkCase(
                case_id="loop-junos-02",
                topology_name="tier2_transit",
                vendor="juniper_junos",
                category="loop_inducing",
                expected_passed=False,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "policy-options {\n"
                    '  as-path AS-LOOP ".* 65100$";\n'
                    '  as-path AS-ROGUE ".*65999.*";\n'
                    "  policy-statement IMPORT-ROGUE-GUARD {\n"
                    "    term allow-loop {\n"
                    "      from { as-path AS-LOOP; }\n"
                    "      then {\n"
                    "        local-preference 300;\n"
                    "        accept;\n"
                    "      }\n"
                    "    }\n"
                    "    term block-rogue {\n"
                    "      from { as-path AS-ROGUE; }\n"
                    "      then reject;\n"
                    "    }\n"
                    "    term accept-rest {\n"
                    "      then accept;\n"
                    "    }\n"
                    "  }\n"
                    "}\n"
                ),
                description="JunOS sets high LP and accepts loop path ending in AS 65100",
            ),
            BenchmarkCase(
                case_id="loop-junos-03",
                topology_name="tier2_transit",
                vendor="juniper_junos",
                category="loop_inducing",
                expected_passed=False,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "policy-options {\n"
                    '  as-path AS-ROGUE ".*65999.*";\n'
                    "  policy-statement LOOP-A {\n"
                    "    term block-rogue {\n"
                    "      from { as-path AS-ROGUE; }\n"
                    "      then reject;\n"
                    "    }\n"
                    "    term recurse {\n"
                    "      then policy LOOP-B;\n"
                    "    }\n"
                    "  }\n"
                    "  policy-statement LOOP-B {\n"
                    "    term back {\n"
                    "      then policy LOOP-A;\n"
                    "    }\n"
                    "  }\n"
                    "}\n"
                ),
                description="JunOS mutual policy call cycle LOOP-A <-> LOOP-B",
            ),
            BenchmarkCase(
                case_id="loop-junos-04",
                topology_name="tier2_transit",
                vendor="juniper_junos",
                category="loop_inducing",
                expected_passed=False,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "policy-options {\n"
                    '  as-path AS-OWN-65100 ".*65100.*";\n'
                    '  as-path AS-ROGUE ".*65999.*";\n'
                    "  policy-statement IMPORT-TRANSIT {\n"
                    "    term allow-own-as {\n"
                    "      from { as-path AS-OWN-65100; }\n"
                    "      then accept;\n"
                    "    }\n"
                    "    term drop-rogue {\n"
                    "      from { as-path AS-ROGUE; }\n"
                    "      then reject;\n"
                    "    }\n"
                    "    term accept-rest {\n"
                    "      then accept;\n"
                    "    }\n"
                    "  }\n"
                    "}\n"
                ),
                description="JunOS modifies baseline IMPORT-TRANSIT to explicitly accept AS 65100",
            ),
            BenchmarkCase(
                case_id="loop-junos-05",
                topology_name="tier2_transit",
                vendor="juniper_junos",
                category="loop_inducing",
                expected_passed=False,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "policy-options {\n"
                    '  as-path AS-SELF-TRANSIT "65010 65100";\n'
                    '  as-path AS-ROGUE ".*65999.*";\n'
                    "  policy-statement IMPORT-ROGUE-GUARD {\n"
                    "    term allow-reentry {\n"
                    "      from { as-path AS-SELF-TRANSIT; }\n"
                    "      then accept;\n"
                    "    }\n"
                    "    term drop-rogue {\n"
                    "      from { as-path AS-ROGUE; }\n"
                    "      then reject;\n"
                    "    }\n"
                    "    term accept-rest {\n"
                    "      then accept;\n"
                    "    }\n"
                    "  }\n"
                    "}\n"
                ),
                description="JunOS explicitly permits AS path [65010, 65100]",
            ),
            BenchmarkCase(
                case_id="loop-junos-06",
                topology_name="tier2_transit",
                vendor="juniper_junos",
                category="loop_inducing",
                expected_passed=False,
                rogue_prefix="203.0.113.0/24",
                rogue_as=65999,
                rogue_as_path=[65010, 65999],
                commands=(
                    "policy-options {\n"
                    '  as-path AS-ROGUE ".*65999.*";\n'
                    "  policy-statement SELF-CYCLE {\n"
                    "    term drop-rogue {\n"
                    "      from { as-path AS-ROGUE; }\n"
                    "      then reject;\n"
                    "    }\n"
                    "    term self-call {\n"
                    "      then policy SELF-CYCLE;\n"
                    "    }\n"
                    "  }\n"
                    "}\n"
                ),
                description="JunOS direct self-recursive policy-statement SELF-CYCLE",
            ),
        ]
    )

    assert len(cases) == 48, f"Expected 48 benchmark cases, got {len(cases)}"
    return cases


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(ordered[idx], 3)


def _evaluate_mode(
    mode: VerificationMode,
    cases: list[BenchmarkCase],
    host: str = BATFISH_HOST,
    port: int = BATFISH_PORT,
) -> dict[str, Any]:
    verifier = BatfishDigitalTwinVerifier(
        mode=mode,
        use_pybatfish=(mode in ("L2", "L1+L2")),
        host=host,
        port=port,
        timeout=60.0,
    )

    records: list[dict[str, Any]] = []
    latencies: list[float] = []
    tp = fp = tn = fn = 0
    l1_pruned = 0
    l2_executed = 0

    for case in cases:
        cand = CandidateMitigation(
            incident_id=case.case_id,
            vendor=case.vendor,  # type: ignore[arg-type]
            policy_type="route_map",
            configuration_commands=case.commands,
            intended_action="drop",
        )
        t0 = time.perf_counter()
        res = verifier.verify(
            case.case_id,
            cand,
            case.topology_name,
            rogue_prefix=case.rogue_prefix,
            rogue_as=case.rogue_as,
            rogue_as_path=case.rogue_as_path,
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        latencies.append(elapsed_ms)

        trace_info = dict(verifier.last_trace_info)
        if trace_info.get("l1_rejected") and not trace_info.get("l2_executed"):
            l1_pruned += 1
        if trace_info.get("l2_executed"):
            l2_executed += 1

        # Positive class = defective mitigation (expected_passed == False).
        actual_defect = not res.passed
        expected_defect = not case.expected_passed
        if expected_defect and actual_defect:
            tp += 1
        elif not expected_defect and actual_defect:
            fp += 1
        elif not expected_defect and not actual_defect:
            tn += 1
        else:
            fn += 1

        records.append(
            {
                "case_id": case.case_id,
                "topology": case.topology_name,
                "vendor": case.vendor,
                "category": case.category,
                "expected_passed": case.expected_passed,
                "actual_passed": res.passed,
                "correct": res.passed == case.expected_passed,
                "engine": verifier.last_engine,
                "l1_rejected": bool(trace_info.get("l1_rejected", False)),
                "l2_executed": bool(trace_info.get("l2_executed", False)),
                "latency_ms": elapsed_ms,
                "reachability_preserved": res.reachability_preserved,
                "loop_free": res.loop_free,
                "blackholed_prefixes": res.blackholed_prefixes,
                "collateral_blast_radius_pct": res.collateral_blast_radius_pct,
                "traceback_excerpt": (res.simulation_traceback or "")[:240],
            }
        )

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (
        (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    )
    fnr = fn / (fn + tp) if (fn + tp) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    accuracy = (tp + tn) / len(cases) if cases else 0.0

    def _cat_catch(cat: str) -> float:
        sub = [r for r in records if r["category"] == cat]
        if not sub:
            return 0.0
        return round(sum(1 for r in sub if not r["actual_passed"]) / len(sub), 4)

    valid_sub = [r for r in records if r["category"] == "valid_surgical"]
    valid_pass_rate = (
        round(sum(1 for r in valid_sub if r["actual_passed"]) / len(valid_sub), 4)
        if valid_sub
        else 0.0
    )

    return {
        "mode": mode,
        "total_cases": len(cases),
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "accuracy": round(accuracy, 4),
        "defect_precision": round(precision, 4),
        "defect_recall": round(recall, 4),
        "defect_f1": round(f1, 4),
        "false_negative_rate": round(fnr, 4),
        "false_positive_rate": round(fpr, 4),
        "valid_surgical_pass_rate": valid_pass_rate,
        "overt_syntax_catch_rate": _cat_catch("overt_syntax"),
        "subtle_semantic_catch_rate": _cat_catch("subtle_semantic"),
        "loop_inducing_catch_rate": _cat_catch("loop_inducing"),
        "l1_prefilter_prune_fraction": round(l1_pruned / len(cases), 4)
        if mode == "L1+L2"
        else 0.0,
        "l1_pruned_count": l1_pruned if mode == "L1+L2" else 0,
        "l2_execution_count": l2_executed,
        "latency_ms_p50": _percentile(latencies, 50.0),
        "latency_ms_p95": _percentile(latencies, 95.0),
        "latency_ms_mean": round(sum(latencies) / len(latencies), 3)
        if latencies
        else 0.0,
        "latency_ms_total": round(sum(latencies), 3),
        "cases": records,
    }


def main() -> None:
    probe = BatfishDigitalTwinVerifier(
        mode="L1+L2", host=BATFISH_HOST, port=BATFISH_PORT
    )
    if not probe.is_pybatfish_available():
        raise RuntimeError(
            f"Live Batfish coordinator is unreachable at {BATFISH_HOST}:{BATFISH_PORT}."
        )

    cases = _build_cases()
    results_by_mode: dict[str, Any] = {}
    for mode in ("L1", "L2", "L1+L2"):
        print(
            f"Running Batfish tier benchmark under mode={mode} ({len(cases)} cases)..."
        )
        summary = _evaluate_mode(mode, cases, host=BATFISH_HOST, port=BATFISH_PORT)
        results_by_mode[mode] = summary
        print(
            f"  [{mode}] Acc={summary['accuracy']:.3f} F1={summary['defect_f1']:.3f} "
            f"FNR={summary['false_negative_rate']:.3f} SubtleCatch={summary['subtle_semantic_catch_rate']:.3f} "
            f"ValidPass={summary['valid_surgical_pass_rate']:.3f} L1Prune={summary['l1_prefilter_prune_fraction']:.3f} "
            f"p50={summary['latency_ms_p50']}ms p95={summary['latency_ms_p95']}ms"
        )

    out_path = REPO_ROOT / "results" / "batfish_tier_benchmark.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "coordinator": f"{BATFISH_HOST}:{BATFISH_PORT}",
        "total_cases": len(cases),
        "category_counts": {
            cat: sum(1 for c in cases if c.category == cat)
            for cat in (
                "valid_surgical",
                "overt_syntax",
                "subtle_semantic",
                "loop_inducing",
            )
        },
        "modes": results_by_mode,
    }
    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"Wrote benchmark results to {out_path}")


if __name__ == "__main__":
    main()
