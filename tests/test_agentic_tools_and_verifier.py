"""
Test suite for the deterministic grounding tools and the Batfish digital-twin
pre-commit verifier (contract C4).

Covers:
  * RPKI tool -> VALID / INVALID / NOT_FOUND facts (deterministic offline path
    and live-probe fallback)
  * PeeringDB tool -> interconnection facts (incl. mutual-peering)
  * Looking-glass tool -> route-propagation visibility facts
  * Batfish verifier:
      - valid Cisco IOS-XR route-map  -> passes, 0% blast radius
      - overly-aggressive route-map   -> fails, reachability_preserved=False,
                                         >0% blast radius, structured traceback
      - invalid router syntax         -> fails with a syntax traceback
      - valid Juniper JunOS policy    -> passes
      - repair-iteration counter k=0..3 propagation (self-repair loop)
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

# Make the monorepo root importable (core.*, agentic_triage.*, benchmarks.*).
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.schema import (  # noqa: E402
    BatfishVerificationResult,
    CandidateMitigation,
    LookingGlassFact,
    PeeringDBFact,
    RPKIValidationFact,
)
from agentic_triage.tools.rpki_tool import RPKITool  # noqa: E402
from agentic_triage.tools.peeringdb_tool import PeeringDBTool  # noqa: E402
from agentic_triage.tools.looking_glass_tool import LookingGlassTool  # noqa: E402
from agentic_triage.verifier.batfish_verifier import (  # noqa: E402
    BatfishDigitalTwinVerifier,
    ConfigParser,
    validate_syntax,
)
from benchmarks.routellm_232.loader import RouteLLMBenchmark  # noqa: E402
from benchmarks.topologies.loader import TopologyManager  # noqa: E402


# --------------------------------------------------------------------------- #
# Fixtures
# --------------------------------------------------------------------------- #
@pytest.fixture(scope="module")
def bench() -> RouteLLMBenchmark:
    return RouteLLMBenchmark()


@pytest.fixture(scope="module")
def rpki() -> RPKITool:
    return RPKITool(use_live=False)


@pytest.fixture(scope="module")
def peeringdb() -> PeeringDBTool:
    return PeeringDBTool(use_live=False)


@pytest.fixture(scope="module")
def looking_glass() -> LookingGlassTool:
    return LookingGlassTool(use_live=False)


@pytest.fixture(scope="module")
def verifier() -> BatfishDigitalTwinVerifier:
    return BatfishDigitalTwinVerifier(TopologyManager(), use_pybatfish=False)


def _mk(iid: str, vendor: str, ptype: str, cfg: str, action: str = "drop") -> CandidateMitigation:
    return CandidateMitigation(
        incident_id=iid,
        vendor=vendor,
        policy_type=ptype,
        configuration_commands=cfg,
        intended_action=action,
    )


# --------------------------------------------------------------------------- #
# 1. RPKI tool
# --------------------------------------------------------------------------- #
class TestRPKITool:
    def test_fact_type(self, rpki: RPKITool):
        f = rpki.validate("206.223.112.0/20", 174)
        assert isinstance(f, RPKIValidationFact)

    def test_valid(self, rpki: RPKITool):
        # routellm-091: 206.223.112.0/20 announced by AS2497 (a registry
        # "VALID" verdict; true origin is AS174).
        f = rpki.validate("206.223.112.0/20", 2497)
        assert f.status == "VALID"
        assert f.prefix == "206.223.112.0/20"
        assert f.origin_as == 2497
        assert f.authorized_asn == 174
        assert f.authorized_max_length == 20

    def test_valid_for_true_origin(self, rpki: RPKITool):
        # The legitimate origin AS of the prefix also validates VALID.
        f = rpki.validate("206.223.112.0/20", 174)
        assert f.status == "VALID"
        assert f.authorized_asn == 174

    def test_invalid(self, rpki: RPKITool):
        # routellm-003: 209.85.128.0/19 legitimately AS15169, announced by
        # AS29075 -> INVALID (foreign origin).
        f = rpki.validate("209.85.128.0/19", 29075)
        assert f.status == "INVALID"
        assert f.authorized_asn == 15169

    def test_not_found(self, rpki: RPKITool):
        # routellm-001: 193.0.16.0/20 by AS51175 -> NOT_FOUND (no ROA at /20).
        f = rpki.validate("193.0.16.0/20", 51175)
        assert f.status == "NOT_FOUND"

    @pytest.mark.parametrize(
        "prefix,asn,expected",
        [
            ("206.223.112.0/20", 2497, "VALID"),
            ("209.85.128.0/19", 29075, "INVALID"),
            ("193.0.16.0/20", 51175, "NOT_FOUND"),
        ],
    )
    def test_matches_benchmark_ground_truth(
        self, rpki: RPKITool, bench: RouteLLMBenchmark, prefix: str, asn: int, expected: str
    ):
        # The tool's verdict for a registry (prefix, origin) pair must agree
        # with the benchmark's authoritative expected_rpki_status.
        rec = next(i for i in bench.load_all() if i["target_prefix"] == prefix)
        assert rec["announced_origin_as"] == asn
        assert rpki.validate(prefix, asn).status == expected == rec["expected_rpki_status"]

    def test_deterministic_repeatability(self, rpki: RPKITool):
        # Same input -> identical facts (no live nondeterminism).
        a = rpki.validate("209.85.128.0/19", 29075)
        b = rpki.validate("209.85.128.0/19", 29075)
        assert a == b

    def test_live_probe_falls_back_to_offline(self):
        # use_live=True in an offline environment must degrade gracefully to
        # the same deterministic fact as the offline path.
        live = RPKITool(use_live=True)
        offline = RPKITool(use_live=False)
        assert live.validate("209.85.128.0/19", 29075) == offline.validate("209.85.128.0/19", 29075)


# --------------------------------------------------------------------------- #
# 2. PeeringDB tool
# --------------------------------------------------------------------------- #
class TestPeeringDBTool:
    def test_fact_type(self, peeringdb: PeeringDBTool):
        f = peeringdb.query(15169)
        assert isinstance(f, PeeringDBFact)

    def test_known_asn_metadata(self, peeringdb: PeeringDBTool):
        f = peeringdb.query(15169)
        assert f.asn == 15169
        assert f.name == "Google LLC"
        assert f.org_id == 598
        assert f.info_type == "Content"
        assert f.policy_general in {"Open", "Selective", "Restrictive"}

    def test_deterministic_default_for_unknown_asn(self, peeringdb: PeeringDBTool):
        f = peeringdb.query(64000)  # not curated, not a topology ASN
        assert f.asn == 64000
        assert f.name  # non-empty
        assert f.policy_general in {"Open", "Selective", "Restrictive"}

    def test_topology_asn(self, peeringdb: PeeringDBTool):
        f = peeringdb.query(65001)
        assert f.name == "Enterprise Edge (customer)"
        assert f.info_type == "Enterprise"

    def test_mutual_peering_ixp_true(self, peeringdb: PeeringDBTool):
        # T2Transit <-> IXP peer is a settlement-free mutual peering.
        f = peeringdb.query(65100, peer_asn=65200)
        assert f.has_mutual_peering is True

    def test_provider_relation_not_mutual(self, peeringdb: PeeringDBTool):
        # enterprise customer <-> upstream provider is not mutual peering.
        f = peeringdb.query(65001, peer_asn=65010)
        assert f.has_mutual_peering is False

    def test_no_peer_asn_no_mutual(self, peeringdb: PeeringDBTool):
        f = peeringdb.query(15169)
        assert f.has_mutual_peering is False

    def test_registry_mutual_peering(self, peeringdb: PeeringDBTool):
        # routellm-093: AS209 <-> AS2497 annotated mutual-peering (peer).
        f = peeringdb.query(209, peer_asn=2497)
        assert f.has_mutual_peering is True


# --------------------------------------------------------------------------- #
# 3. Looking-glass tool
# --------------------------------------------------------------------------- #
class TestLookingGlassTool:
    def test_fact_type(self, looking_glass: LookingGlassTool):
        f = looking_glass.query("193.0.16.0/20")
        assert isinstance(f, LookingGlassFact)

    def test_visibility_fields(self, looking_glass: LookingGlassTool):
        f = looking_glass.query("193.0.16.0/20")
        assert f.prefix == "193.0.16.0/20"
        assert 0.0 <= f.visibility_percentage <= 100.0
        assert f.total_peers_seeing > 0
        assert f.shortest_as_path_len >= 1
        assert f.longest_as_path_len >= f.shortest_as_path_len

    def test_deterministic(self, looking_glass: LookingGlassTool):
        a = looking_glass.query("20.168.138.0/24")
        b = looking_glass.query("20.168.138.0/24")
        assert a == b

    def test_aggregates_over_incidents(self, looking_glass: LookingGlassTool):
        # A prefix seen by many benchmark incidents -> aggregate visibility.
        f = looking_glass.query("20.168.138.0/24")
        assert f.total_peers_seeing >= 1

    def test_unknown_prefix_conservative(self, looking_glass: LookingGlassTool):
        f = looking_glass.query("203.0.113.0/24")  # a topology prefix, not in registry
        assert f.prefix == "203.0.113.0/24"
        assert f.total_peers_seeing >= 0

    def test_live_probe_falls_back_to_offline(self):
        live = LookingGlassTool(use_live=True)
        offline = LookingGlassTool(use_live=False)
        assert live.query("193.0.16.0/20") == offline.query("193.0.16.0/20")


# --------------------------------------------------------------------------- #
# 4. Batfish verifier — Cisco IOS-XR
# --------------------------------------------------------------------------- #
# A targeted route-map that quarantines the rogue origin AS only (isolates the
# rogue path) and admits everything else (preserve reachability).
CISCO_TARGETED_RM = (
    "\n"
    "route-map RM-QUARANTINE-001\n"
    " description isolate rogue origin for the victim guard prefix\n"
    " deny 10\n"
    "  match as-path 65999\n"
    " permit 100\n"
)

# An overly aggressive route-map that blackholes the victim-guard prefix and
# everything beneath it (le 32) -> collaterally drops legit customer sub-prefixes.
CISCO_OVERRULE_RM = (
    "\n"
    "route-map RM-BLACKHOLE-001\n"
    " deny 10\n"
    "  match address ipv4 prefix-list PL-LEGIT\n"
    " permit 100\n"
    "prefix-list PL-LEGIT permit 203.0.113.0/24 le 32\n"
)

# Invalid router syntax: malformed CIDR in a prefix-list (prefix length /40).
CISCO_BAD_SYNTAX = (
    "\n"
    "route-map RM-X\n"
    " deny 10\n"
    "  match address ipv4 prefix-list PL-BAD\n"
    "prefix-list PL-BAD permit 999.999.999.999/40\n"
)


class TestBatfishVerifierCisco:
    def test_result_type(self, verifier: BatfishDigitalTwinVerifier):
        r = verifier.verify("routellm-001", _mk("routellm-001", "cisco_iosxr", "route_map", CISCO_TARGETED_RM),
                            "enterprise_edge", rogue_prefix="203.0.113.0/24", rogue_as=65999)
        assert isinstance(r, BatfishVerificationResult)

    def test_valid_route_map_passes(self, verifier: BatfishDigitalTwinVerifier):
        r = verifier.verify(
            "routellm-001",
            _mk("routellm-001", "cisco_iosxr", "route_map", CISCO_TARGETED_RM),
            "enterprise_edge",
            rogue_prefix="203.0.113.0/24",
            rogue_as=65999,
        )
        assert r.passed is True
        assert r.reachability_preserved is True
        assert r.loop_free is True
        assert r.collateral_blast_radius_pct == 0.0
        assert r.blackholed_prefixes == []
        assert r.simulation_traceback is None

    def test_overly_aggressive_fails(self, verifier: BatfishDigitalTwinVerifier):
        r = verifier.verify(
            "routellm-002",
            _mk("routellm-002", "cisco_iosxr", "route_map", CISCO_OVERRULE_RM),
            "enterprise_edge",
            rogue_prefix="203.0.113.0/24",
            rogue_as=65999,
        )
        assert r.passed is False
        assert r.reachability_preserved is False
        assert r.collateral_blast_radius_pct > 0.0
        assert r.blackholed_prefixes
        # structured error digest present and informative
        assert r.simulation_traceback
        assert "COLLATERAL BLAST RADIUS" in r.simulation_traceback
        assert "V(C0" in r.simulation_traceback

    def test_invalid_syntax_fails(self, verifier: BatfishDigitalTwinVerifier):
        r = verifier.verify(
            "routellm-003",
            _mk("routellm-003", "cisco_iosxr", "prefix_list", CISCO_BAD_SYNTAX),
            "enterprise_edge",
            rogue_prefix="203.0.113.0/24",
            rogue_as=65999,
        )
        assert r.passed is False
        assert r.simulation_traceback
        assert "[SYNTAX]" in r.simulation_traceback
        assert "malformed CIDR" in r.simulation_traceback

    def test_rpg_not_isolated_fails(self, verifier: BatfishDigitalTwinVerifier):
        # A policy that only denies a *different* prefix leaves the rogue path
        # accepted -> Isolates(Path_rogue) is False.
        cfg = (
            "\n"
            "route-map RM-NOOP\n"
            " deny 10\n"
            "  match address ipv4 prefix-list PL-OTHER\n"
            " permit 100\n"
            "prefix-list PL-OTHER permit 1.2.3.0/24 le 32\n"
        )
        r = verifier.verify(
            "routellm-005",
            _mk("routellm-005", "cisco_iosxr", "route_map", cfg),
            "enterprise_edge",
            rogue_prefix="203.0.113.0/24",
            rogue_as=65999,
        )
        assert r.passed is False
        assert "ROGUE PATH NOT ISOLATED" in (r.simulation_traceback or "")


# --------------------------------------------------------------------------- #
# 5. Batfish verifier — Juniper JunOS
# --------------------------------------------------------------------------- #
JUNOS_GOOD_POLICY = (
    "\n"
    "policy-options {\n"
    "  route-filter-list RF-ROGUE {\n"
    "    203.0.113.0/24 exact;\n"
    "  }\n"
    "  policy-statement IMPORT-ROGUE-GUARD {\n"
    "    term deny-rogue-prefix {\n"
    "      from {\n"
    "        route-filter-list RF-ROGUE;\n"
    "      }\n"
    "      then reject;\n"
    "    }\n"
    "    term accept {\n"
    "      then accept;\n"
    "    }\n"
    "  }\n"
    "}\n"
)

JUNOS_BAD_SYNTAX = (
    "\n"
    "policy-options {\n"
    "  route-filter-list RF-X {\n"
    "    203.0.113.0/24 exact;\n"
    "  }\n"
    "  policy-statement BROKEN {\n"
    "    term no-then {\n"
    "      from {\n"
    "        route-filter-list RF-X;\n"
    "      }\n"
    "    }\n"
    "  }\n"
)


class TestBatfishVerifierJunOS:
    def test_valid_policy_passes(self, verifier: BatfishDigitalTwinVerifier):
        r = verifier.verify(
            "routellm-004",
            _mk("routellm-004", "juniper_junos", "prefix_list", JUNOS_GOOD_POLICY),
            "tier2_transit",
            rogue_prefix="203.0.113.0/24",
            rogue_as=65999,
        )
        assert r.passed is True
        assert r.reachability_preserved is True
        assert r.loop_free is True
        assert r.collateral_blast_radius_pct == 0.0

    def test_invalid_syntax_fails(self, verifier: BatfishDigitalTwinVerifier):
        # 'term no-then' has a from but no 'then' -> structural syntax error.
        r = verifier.verify(
            "routellm-006",
            _mk("routellm-006", "juniper_junos", "route_map", JUNOS_BAD_SYNTAX),
            "tier2_transit",
            rogue_prefix="203.0.113.0/24",
            rogue_as=65999,
        )
        assert r.passed is False
        assert r.simulation_traceback
        assert "[SYNTAX]" in r.simulation_traceback
        assert "then" in r.simulation_traceback

    def test_overly_aggressive_fails(self, verifier: BatfishDigitalTwinVerifier):
        # A JunOS policy that rejects every /24 onnet the tier-2 owns ->
        # blackholes its legitimate prefixes.
        cfg = (
            "\n"
            "policy-options {\n"
            "  route-filter-list RF-ONNET-ALL {\n"
            "    203.0.113.128/25 exact;\n"
            "    198.51.100.128/25 exact;\n"
            "    192.0.2.128/25 exact;\n"
            "  }\n"
            "  policy-statement DRAIN {\n"
            "    term drain {\n"
            "      from {\n"
            "        route-filter-list RF-ONNET-ALL;\n"
            "      }\n"
            "      then reject;\n"
            "    }\n"
            "  }\n"
            "}\n"
        )
        r = verifier.verify(
            "routellm-007",
            _mk("routellm-007", "juniper_junos", "prefix_list", cfg),
            "tier2_transit",
            rogue_prefix="203.0.113.0/24",
            rogue_as=65999,
        )
        assert r.passed is False
        assert r.reachability_preserved is False
        assert r.collateral_blast_radius_pct == 100.0
        assert r.blackholed_prefixes


# --------------------------------------------------------------------------- #
# 6. Self-repair loop / repair-iteration counter propagation
# --------------------------------------------------------------------------- #
class TestSelfRepairLoop:
    def test_repair_iteration_counter_propagates(self, verifier: BatfishDigitalTwinVerifier):
        # The first three candidates all fail (different reasons); the 4th
        # (k=3) is the targeted one that passes. verify_and_repair must record
        # repair_iteration == k on each returned result and stop at the pass.
        sequence = [
            _mk("routellm-008", "cisco_iosxr", "prefix_list", CISCO_BAD_SYNTAX),      # k=0 syntax
            _mk("routellm-008", "cisco_iosxr", "route_map", CISCO_OVERRULE_RM),       # k=1 blast
            _mk("routellm-008", "cisco_iosxr", "route_map", CISCO_OVERRULE_RM),       # k=2 blast
            _mk("routellm-008", "cisco_iosxr", "route_map", CISCO_TARGETED_RM),       # k=3 pass
        ]
        calls = {"n": 0}

        def repair_fn(k: int, prev):
            # guard against being asked beyond the sequence (should not happen)
            idx = min(k, len(sequence) - 1)
            return sequence[idx]

        results = verifier.verify_and_repair(
            "routellm-008",
            repair_fn,
            "enterprise_edge",
            rogue_prefix="203.0.113.0/24",
            rogue_as=65999,
            max_iter=3,
        )
        # exactly k=0..3 attempts, counter propagated verbatim
        assert [r.repair_iteration for r in results] == [0, 1, 2, 3]
        # the terminal attempt passed
        assert results[-1].passed is True
        # every attempt before the last failed
        assert all(r.passed is False for r in results[:-1])
        assert results[-1].repair_iteration == 3

    def test_repair_budget_exhaustion(self, verifier: BatfishDigitalTwinVerifier):
        # A repair_fn that never produces a passing policy: the loop must run
        # exactly K+1 = 4 times (k=0..3) and every result must fail.
        def always_fail(k: int, prev):
            return _mk("routellm-009", "cisco_iosxr", "route_map", CISCO_OVERRULE_RM)

        results = verifier.verify_and_repair(
            "routellm-009",
            always_fail,
            "enterprise_edge",
            rogue_prefix="203.0.113.0/24",
            rogue_as=65999,
            max_iter=3,
        )
        assert len(results) == 4
        assert [r.repair_iteration for r in results] == [0, 1, 2, 3]
        assert all(r.passed is False for r in results)
        assert all(r.reachability_preserved is False for r in results)

    def test_immediate_pass_stops_at_k0(self, verifier: BatfishDigitalTwinVerifier):
        # A passing first-pass candidate terminates the loop at k=0.
        def first_pass(k: int, prev):
            return _mk("routellm-010", "cisco_iosxr", "route_map", CISCO_TARGETED_RM)

        results = verifier.verify_and_repair(
            "routellm-010",
            first_pass,
            "enterprise_edge",
            rogue_prefix="203.0.113.0/24",
            rogue_as=65999,
            max_iter=3,
        )
        assert len(results) == 1
        assert results[0].repair_iteration == 0
        assert results[0].passed is True


# --------------------------------------------------------------------------- #
# 7. Parser / syntax utility unit tests
# --------------------------------------------------------------------------- #
class TestParserAndSyntax:
    def test_cisco_rmap_parses(self):
        p = ConfigParser("cisco_iosxr", CISCO_TARGETED_RM).parse()
        actions = [e.action for e in p.entries]
        assert actions == ["deny", "permit"]
        assert p.entries[0].raw_as_paths == ["65999"]
        assert p.entries[0].aspath_filters

    def test_cisco_prefix_list_resolves(self):
        p = ConfigParser("cisco_iosxr", CISCO_OVERRULE_RM).parse()
        # deny entry references PL-LEGIT, which resolves to a /24 le 32 entry
        assert p.entries[0].prefix_filters
        assert any(pf.base == "203.0.113.0/24" for pf in p.entries[0].prefix_filters)

    def test_junos_policy_parses(self):
        p = ConfigParser("juniper_junos", JUNOS_GOOD_POLICY).parse()
        actions = [e.action for e in p.entries]
        assert "reject" in actions and "accept" in actions

    def test_validate_syntax_junos_balanced(self):
        assert validate_syntax("juniper_junos", JUNOS_GOOD_POLICY) == []

    def test_validate_syntax_cisco_clean(self):
        # a well-formed cisco delta (no router bgp needed) is clean
        cfg = "\nroute-map RM-A\n deny 10\n  match as-path 65000\n permit 100\n"
        assert validate_syntax("cisco_iosxr", cfg) == []

    def test_engine_reports_local_simulator(self, verifier: BatfishDigitalTwinVerifier):
        # No coordinator is listening in the offline environment, so even a
        # use_pybatfish=True verifier degrades to the local simulator.
        assert verifier.engine_in_use() == "local-simulator"


# --------------------------------------------------------------------------- #
# 8. Zero-rubric prompt & telemetry noise tests
# --------------------------------------------------------------------------- #
class TestZeroRubricAndNoise:
    def test_zero_rubric_prompt_content(self):
        from agentic_triage.agent import prompts
        from agentic_triage.agent.triage_agent import TriageAgent

        # Check RFC foundations
        assert "RFC 4271" in prompts.ZERO_RUBRIC_SYSTEM_PROMPT
        assert "RFC 6480" in prompts.ZERO_RUBRIC_SYSTEM_PROMPT
        assert "RFC 7908" in prompts.ZERO_RUBRIC_SYSTEM_PROMPT
        assert "Gao-Rexford" in prompts.ZERO_RUBRIC_SYSTEM_PROMPT

        # Check absence of rigid decision tree
        assert "announced origin == legitimate origin:" not in prompts.ZERO_RUBRIC_SYSTEM_PROMPT
        assert "TAXONOMY_MAPPING_RULES" not in prompts.ZERO_RUBRIC_SYSTEM_PROMPT

        # Check TriageAgent prompt generation
        agent_zr = TriageAgent(zero_rubric=True)
        assert "RFC 7908" in agent_zr._attribution_system_prompt()
        assert "TAXONOMY_MAPPING_RULES" not in agent_zr._attribution_system_prompt()
        assert "announced origin == legitimate origin:" not in agent_zr._attribution_system_prompt()

        agent_std = TriageAgent(zero_rubric=False)
        assert "Map the aggregated signals to exactly one taxonomy label" in agent_std._attribution_system_prompt()

    def test_rpki_noise_injection(self):
        # Nominal tool
        clean_tool = RPKITool(use_live=False, noise_rate=0.0)
        clean_fact = clean_tool.validate("206.223.112.0/20", 174)
        assert clean_fact.status == "VALID"
        assert clean_fact.authorized_asn is not None

        # Fully noised tool
        noisy_tool = RPKITool(use_live=False, noise_rate=1.0, seed=42)
        noisy_fact = noisy_tool.validate("206.223.112.0/20", 174)
        assert noisy_fact.status == "NOT_FOUND"
        assert noisy_fact.authorized_asn is None

    def test_peeringdb_noise_injection(self):
        clean_tool = PeeringDBTool(use_live=False, noise_rate=0.0)
        clean_fact = clean_tool.query(174, peer_asn=3356)
        assert clean_fact.info_type == "NSP"

        noisy_tool = PeeringDBTool(use_live=False, noise_rate=1.0, seed=42)
        noisy_fact = noisy_tool.query(174, peer_asn=3356)
        assert noisy_fact.info_type is None
        assert noisy_fact.has_mutual_peering is False

