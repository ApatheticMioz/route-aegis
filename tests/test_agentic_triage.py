"""
Test suite for the autonomous agentic triage agent (contract C5).

Covers the three-phase pipeline of :class:`TriageAgent`:

  * **Phase 1 — zero-token gating**: a non-alert envelope yields an immediate
    ``(None, None, None)`` with zero LLM calls and zero tool calls.
  * **Phase 2 — multi-source grounding**: RPKI, PeeringDB and looking-glass
    facts are consulted and attached to the ``TriageDiagnosis``.
  * **Phase 3 — Batfish pre-commit verification**: a valid mitigation passes on
    the first iteration (k=0).
  * **Closed-loop self-repair (K ≤ 3)**: an initially flawed, overly-broad
    policy that blackholes customer traffic is repaired by the Batfish traceback
    ``E_k`` to pass by k ≤ 3.
  * **Repair-budget exhaustion**: the loop terminates safely at k=K if the
    policy cannot be repaired, and no unverified candidate is emitted.
  * **End-to-end**: real RouteLLM benchmark incidents are triaged to their
    correct taxonomy labels, and the zero-token gate is enforced across the
    whole 232-incident benchmark.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

# Make the monorepo root importable (core.*, agentic_triage.*, benchmarks.*).
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.schema import (  # noqa: E402
    AlertEnvelope,
    BatfishVerificationResult,
    CandidateMitigation,
    LookingGlassFact,
    PeeringDBFact,
    RPKIValidationFact,
    TriageDiagnosis,
)
from agentic_triage.agent import (  # noqa: E402
    TriageAgent,
)
from benchmarks.routellm_232.loader import RouteLLMBenchmark  # noqa: E402


# --------------------------------------------------------------------------- #
# Fixtures
# --------------------------------------------------------------------------- #
@pytest.fixture(scope="module")
def bench() -> RouteLLMBenchmark:
    return RouteLLMBenchmark()


@pytest.fixture()
def agent() -> TriageAgent:
    """Deterministic offline agent, safe first-pass (targeted-origin) strategy."""
    return TriageAgent(use_live=False, initial_strategy="targeted_origin")


def _envelope(
    prefix: str = "203.0.113.0/24",
    ann: int = 65999,
    path=None,
    is_alert: bool = True,
    iid: str = "synthetic-001",
) -> AlertEnvelope:
    return AlertEnvelope(
        incident_id=iid,
        timestamp=1700000000.0,
        target_prefix=prefix,
        announced_origin_as=ann,
        as_path=path if path is not None else [ann],
        collector="synthetic-collector",
        raw_anomaly_score=0.9,
        conformal_p_value=0.001,
        fdr_threshold=0.01,
        is_alert=is_alert,
    )


# --------------------------------------------------------------------------- #
# 1. Phase 1 — zero-token gating
# --------------------------------------------------------------------------- #
class TestPhase1ZeroTokenGating:
    def test_non_alert_returns_none_and_zero_tokens(self, agent: TriageAgent):
        env = _envelope(is_alert=False)
        diag, candidate, result = agent.triage(env, "enterprise_edge")
        assert diag is None
        assert candidate is None
        assert result is None

    def test_non_alert_makes_no_tool_or_llm_calls(self, agent: TriageAgent):
        env = _envelope(is_alert=False)
        agent.triage(env, "enterprise_edge")
        assert agent.telemetry.tool_calls == 0
        assert agent.telemetry.llm_calls == 0
        assert agent.telemetry.total_llm_tokens() == 0
        assert agent.telemetry.repair_iterations == 0
        assert agent.telemetry.zero_token_gate is True

    def test_gate_flag_set_across_multiple_non_alerts(self, agent: TriageAgent):
        # Two non-alerts in a row must not accumulate any tool traffic.
        agent.triage(_envelope(iid="a", is_alert=False), "enterprise_edge")
        agent.triage(_envelope(iid="b", is_alert=False), "tier2_transit")
        assert agent.telemetry.tool_calls == 0
        assert agent.telemetry.zero_token_gate is True


# --------------------------------------------------------------------------- #
# 2. Phase 2 — multi-source grounding
# --------------------------------------------------------------------------- #
class TestPhase2Grounding:
    def test_consults_all_three_tools(self, agent: TriageAgent):
        # A hijack-style incident: rogue origin, INVALID RPKI, short path.
        env = _envelope(prefix="209.85.128.0/19", ann=29075, path=[29075],
                        iid="routellm-003")
        agent.triage(env, "enterprise_edge")
        # RPKI + PeeringDB + Looking Glass = exactly 3 tool calls.
        assert agent.telemetry.tool_calls == 3

    def test_diagnosis_carries_all_facts(self, agent: TriageAgent):
        env = _envelope(prefix="209.85.128.0/19", ann=29075, path=[29075],
                        iid="routellm-003")
        diag, _, _ = agent.triage(env, "enterprise_edge")
        assert isinstance(diag, TriageDiagnosis)
        keys = set(diag.facts_consulted.keys())
        assert {"rpki", "peeringdb", "looking_glass"} <= keys

    def test_fact_types_are_correct(self, agent: TriageAgent):
        env = _envelope(prefix="209.85.128.0/19", ann=29075, path=[29075],
                        iid="routellm-003")
        facts = agent._gather_facts(env)
        assert isinstance(facts["rpki"], RPKIValidationFact)
        assert isinstance(facts["peering"], PeeringDBFact)
        assert isinstance(facts["looking"], LookingGlassFact)

    def test_classification_is_a_valid_taxonomy_label(self, agent: TriageAgent):
        valid = {
            "subprefix_hijack", "exact_prefix_hijack", "route_leak",
            "as_path_poisoning", "benign_traffic_engineering",
        }
        env = _envelope(prefix="209.85.128.0/19", ann=29075, path=[29075],
                        iid="routellm-003")
        diag, _, _ = agent.triage(env, "enterprise_edge")
        assert diag.classification in valid
        assert 0.0 <= diag.confidence_score <= 1.0
        assert diag.rationale


# --------------------------------------------------------------------------- #
# 3. Phase 3 — Batfish pre-commit verification (k=0 pass)
# --------------------------------------------------------------------------- #
class TestPhase3FirstPassVerification:
    def test_valid_mitigation_passes_on_k0(self, agent: TriageAgent):
        env = _envelope(prefix="203.0.113.0/24", ann=65999, path=[65999],
                        iid="routellm-e2e-001")
        _, candidate, result = agent.triage(env, "enterprise_edge")
        assert isinstance(result, BatfishVerificationResult)
        assert isinstance(candidate, CandidateMitigation)
        assert result.passed is True
        # First iteration k=0 -> no repair needed.
        assert result.repair_iteration == 0
        assert agent.telemetry.repair_iterations == 0
        assert result.collateral_blast_radius_pct == 0.0

    def test_junos_topology_passes_on_k0(self, agent: TriageAgent):
        env = _envelope(prefix="198.51.100.0/24", ann=65999, path=[65999],
                        iid="routellm-e2e-002")
        _, candidate, result = agent.triage(env, "tier2_transit")
        assert result.passed is True
        assert result.repair_iteration == 0
        assert candidate.vendor == "juniper_junos"


# --------------------------------------------------------------------------- #
# 4. Closed-loop self-repair (K ≤ 3)
# --------------------------------------------------------------------------- #
class TestClosedLoopSelfRepair:
    def test_broad_policy_repaired_by_traceback(self):
        # The initial candidate uses an overly-broad `le 32` prefix deny that
        # blackholes the legitimate customer sub-prefixes; the traceback E_k
        # must drive a targeted-origin repair that passes within budget.
        agent = TriageAgent(use_live=False, initial_strategy="broad_prefix")
        env = _envelope(prefix="203.0.113.0/24", ann=65999, path=[65999],
                        iid="routellm-repair-001")
        _, candidate, result = agent.triage(env, "enterprise_edge")

        # The final certified candidate is a targeted, loop-free, zero-collateral
        # policy that passed.
        assert isinstance(result, BatfishVerificationResult)
        assert result.passed is True
        assert result.collateral_blast_radius_pct == 0.0
        assert result.blackholed_prefixes == []
        # It was repaired within the K <= 3 budget (k=0 failed, k>=1 passed).
        assert 1 <= result.repair_iteration <= 3
        assert agent.telemetry.repair_iterations == result.repair_iteration
        assert candidate is not None
        # The repaired candidate must NOT carry the broad `le 32` mask.
        assert "le 32" not in candidate.configuration_commands

    def test_repair_directive_from_blast_traceback(self, agent: TriageAgent):
        digest = (
            "[DIGITAL-TWIN] V(C0 ⊕ ΔC0) = FALSE  (engine=local-simulator, "
            "vendor=cisco_iosxr)\n"
            "  ReachabilityPreserved(T_legit) = False\n"
            "  ! COLLATERAL BLAST RADIUS = 33.33%  (1/3 legitimate prefixes "
            "blackholed)\n"
            "      - blackholed legitimate prefix: 203.0.113.64/26\n"
            "      Repair hint: constrain the deny by origin AS."
        )
        assert agent._repair_directive(digest) == "targeted_origin"

    def test_repair_directive_from_loop_traceback(self, agent: TriageAgent):
        assert agent._repair_directive("[SYNTAX] ...") == "targeted_origin"
        assert agent._repair_directive("... ! LOOP: recursive route-map ...") == (
            "targeted_origin"
        )
        assert agent._repair_directive(None) == "targeted_origin"


# --------------------------------------------------------------------------- #
# 5. Repair-budget exhaustion
# --------------------------------------------------------------------------- #
class TestRepairBudgetExhaustion:
    def test_unrepairable_loop_terminates_at_k3_without_emitting(self):
        # A repair function that can never produce a passing policy: the loop
        # must run exactly K+1 = 4 attempts and every result must fail.
        verifier = TriageAgent(use_live=False).verifier
        from agentic_triage.verifier.batfish_verifier import REPAIR_BUDGET

        bad = CandidateMitigation(
            incident_id="x",
            vendor="cisco_iosxr",
            policy_type="route_map",
            configuration_commands=(
                "route-map RM-X\n deny 10\n"
                "  match address ipv4 prefix-list PL-BAD\n"
                "prefix-list PL-BAD permit 999.999.999.999/40\n"
            ),
            intended_action="drop",
        )

        def always_fail(k, prev):
            return bad

        results = verifier.verify_and_repair(
            "routellm-burn",
            always_fail,
            "enterprise_edge",
            rogue_prefix="203.0.113.0/24",
            rogue_as=65999,
            max_iter=REPAIR_BUDGET,
        )
        assert len(results) == REPAIR_BUDGET + 1
        assert [r.repair_iteration for r in results] == [0, 1, 2, 3]
        assert all(r.passed is False for r in results)

    def test_agent_does_not_emit_unverified_policy(self, agent: TriageAgent):
        # Force every repair attempt to stay broad (never passes) by stubbing
        # the repair directive to the failing strategy.
        agent.initial_strategy = "broad_prefix"

        def stuck(_traceback):
            return "broad_prefix"

        agent._repair_directive = stuck  # type: ignore[method-assign]
        env = _envelope(prefix="203.0.113.0/24", ann=65999, path=[65999],
                        iid="routellm-stuck-001")
        diag, candidate, result = agent.triage(env, "enterprise_edge")
        # Diagnosis still produced; but no certified candidate is emitted.
        assert isinstance(diag, TriageDiagnosis)
        assert candidate is None
        assert result.passed is False
        assert result.repair_iteration == 3  # exhausted the K=3 budget


# --------------------------------------------------------------------------- #
# 6. End-to-end on real benchmark incidents
# --------------------------------------------------------------------------- #
class TestEndToEndBenchmark:
    def _one_of_each(self, bench: RouteLLMBenchmark) -> list:
        pick = {}
        for inc in bench.load_all():
            label = inc["ground_truth_label"]
            if label not in pick:
                pick[label] = inc
        return list(pick.values())

    @staticmethod
    def _alert(bench: RouteLLMBenchmark, inc: dict) -> AlertEnvelope:
        """Awaken the agent for an incident.

        ``to_alert_envelope`` naturally gates benign incidents as non-alerts
        (zero-token regime); the Phase-2 classifier, however, only runs on an
        *awakened* alert. We therefore force ``is_alert=True`` here to exercise
        the multi-source grounding + taxonomy mapping. The natural gating of
        benign incidents is asserted separately in
        :meth:`test_zero_token_gate_across_benchmark`.
        """
        return bench.to_alert_envelope(inc, is_alert=True)

    @pytest.mark.parametrize(
        "incident_id,expected_label",
        [
            ("routellm-001", "subprefix_hijack"),
            ("routellm-051", "exact_prefix_hijack"),
            ("routellm-091", "route_leak"),
            ("routellm-141", "as_path_poisoning"),
            ("routellm-173", "benign_traffic_engineering"),
        ],
    )
    def test_incident_classification(self, agent: TriageAgent, bench: RouteLLMBenchmark,
                                     incident_id: str, expected_label: str):
        inc = bench.get_incident(incident_id)
        env = self._alert(bench, inc)
        diag, _, _ = agent.triage(env, "enterprise_edge")
        assert isinstance(diag, TriageDiagnosis)
        assert diag.classification == expected_label

    def test_every_category_represented_correctly(self, agent: TriageAgent,
                                                  bench: RouteLLMBenchmark):
        # Each of the five taxonomy categories has a representative benchmark
        # incident that the agent classifies to that category.
        correct = 0
        for inc in self._one_of_each(bench):
            env = self._alert(bench, inc)
            diag, _, _ = agent.triage(env, "enterprise_edge")
            assert isinstance(diag, TriageDiagnosis)
            if diag.classification == inc["ground_truth_label"]:
                correct += 1
        assert correct == 5

    def test_macro_attribution_accuracy_is_high(self, agent: TriageAgent,
                                                bench: RouteLLMBenchmark):
        # Across the full 232-incident benchmark (all awakened to alerts) the
        # deterministic agent achieves a high macro attribution accuracy (>90%).
        correct = 0
        total = 0
        for inc in bench.load_all():
            env = self._alert(bench, inc)
            diag, _, _ = agent.triage(env, "enterprise_edge")
            total += 1
            if diag is not None and diag.classification == inc["ground_truth_label"]:
                correct += 1
        accuracy = correct / total
        assert accuracy > 0.90, f"attribution accuracy {accuracy:.3f} <= 0.90"

    def test_zero_token_gate_across_benchmark(self, agent: TriageAgent,
                                              bench: RouteLLMBenchmark):
        # Every non-alert (benign) incident must be gated with zero tool calls;
        # every alert incident must consult exactly three grounding tools.
        for inc in bench.load_all():
            env = bench.to_alert_envelope(inc)
            diag, _, _ = agent.triage(env, "enterprise_edge")
            if not env.is_alert:
                assert diag is None
                assert agent.telemetry.tool_calls == 0
                assert agent.telemetry.zero_token_gate is True
            else:
                assert agent.telemetry.tool_calls == 3


# --------------------------------------------------------------------------- #
# 7. Telemetry & resilience
# --------------------------------------------------------------------------- #
class TestTelemetryAndResilience:
    def test_alert_counts_tool_calls(self, agent: TriageAgent):
        env = _envelope(iid="t1")
        agent.triage(env, "enterprise_edge")
        assert agent.telemetry.tool_calls == 3
        assert agent.telemetry.zero_token_gate is False

    def test_live_without_keys_degrades_to_offline(self):
        # use_live=True but no credentials / network: LLM call must fail
        # gracefully and fall back to the deterministic engine (still 3 tools).
        import os

        saved = {k: os.environ.pop(k, None) for k in ("GROQ_API_KEY", "OPENROUTER_API_KEY")}
        try:
            live = TriageAgent(use_live=True, provider="groq",
                               initial_strategy="targeted_origin")
            env = _envelope(prefix="209.85.128.0/19", ann=29075, path=[29075],
                            iid="routellm-003")
            diag, _, _ = live.triage(env, "enterprise_edge")
            assert isinstance(diag, TriageDiagnosis)
            assert live.telemetry.tool_calls == 3
        finally:
            for k, v in saved.items():
                if v is not None:
                    os.environ[k] = v

    def test_telemetry_reset_between_trials(self, agent: TriageAgent):
        agent.triage(_envelope(iid="r1", is_alert=False))
        assert agent.telemetry.zero_token_gate is True
        agent.triage(_envelope(iid="r2", is_alert=True))
        assert agent.telemetry.zero_token_gate is False
        assert agent.telemetry.tool_calls == 3
