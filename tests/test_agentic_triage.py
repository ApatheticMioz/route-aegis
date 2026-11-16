"""
Test suite for the autonomous agentic triage agent (contract C5).

Covers the three-phase pipeline and LLM-only invariants of :class:`TriageAgent`:

  * **Constructor & LLM-client guards**: instantiation without an LLM client
    raises ``RuntimeError``; supports ``llm_chat_fn`` (raw strings, dicts,
    OpenAI/Anthropic SDK responses), ``local_vllm_client`` (vLLM / OpenAI /
    Anthropic SDK interfaces), and live API clients without deterministic
    fallback classifiers or hardcoded policy synthesizers.
  * **Phase 1 — zero-token gating**: a non-alert envelope yields an immediate
    ``(None, None, None)`` with zero LLM calls and zero tool calls.
  * **Phase 2 — multi-source grounding & factual path telemetry**: RPKI,
    PeeringDB (including per-hop profiles), and Looking-Glass facts plus
    structural path telemetry are consulted with zero oracle imports.
  * **Benign no-op short-circuit**: ``benign_traffic_engineering`` triggers
    zero Phase-3 LLM calls and emits the canonical vendor permit/no-op policy.
  * **Phase 3 — Batfish pre-commit verification & closed-loop self-repair
    (K <= 3)**: flawed IOS-XR and JunOS policies that blackhole legitimate
    routes are repaired from ``E_k`` tracebacks within ``k <= 3``, and budget
    exhaustion emits ``candidate is None``.
  * **End-to-end & resilience**: RouteLLM 232-incident pipeline execution,
    zero-token gating across all 232 incidents, explicit live-without-keys and
    live-tool errors, and clean LLM/JSON failure handling without fallbacks.
"""

from __future__ import annotations

import ast
import inspect
import itertools
import json
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

# Make the monorepo root importable (core.*, agentic_triage.*, benchmarks.*).
REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from agentic_triage.agent import TriageAgent, prompts
from agentic_triage.agent.triage_agent import LocalVLLMClient
from agentic_triage.verifier import BatfishDigitalTwinVerifier
from agentic_triage.verifier.batfish_verifier import REPAIR_BUDGET
from benchmarks.routellm_232.loader import RouteLLMBenchmark
from core.schema import (
    AlertEnvelope,
    BatfishVerificationResult,
    CandidateMitigation,
    LookingGlassFact,
    PeeringDBFact,
    RPKIValidationFact,
    TriageDiagnosis,
)

VALID_LABELS: frozenset[str] = frozenset(
    {
        "subprefix_hijack",
        "exact_prefix_hijack",
        "route_leak",
        "as_path_poisoning",
        "benign_traffic_engineering",
    }
)


# --------------------------------------------------------------------------- #
# Helpers & Fixtures
# --------------------------------------------------------------------------- #
class _DummyLocalVLLMClient(LocalVLLMClient):
    """In-memory mock matching ``LocalVLLMClient.chat`` with zero network I/O."""

    def __init__(
        self,
        responder: list[str] | Callable[[int, str, str], str],
    ) -> None:
        super().__init__(base_url="http://offline.invalid/v1")
        self._responder = responder
        self.calls: list[dict[str, str]] = []

    def chat(
        self,
        system_prompt: str,
        user_prompt: str,
        max_tokens: int = 8192,
        temperature: float = 1.0,
        top_p: float | None = None,
        top_k: int | None = None,
        min_p: float | None = None,
    ) -> dict[str, Any]:
        _ = max_tokens, temperature, top_p, top_k, min_p
        idx = len(self.calls)
        self.calls.append({"system": system_prompt, "user": user_prompt})
        if callable(self._responder):
            content = self._responder(idx, system_prompt, user_prompt)
        else:
            content = self._responder[idx]
        return {
            "content": content,
            "reasoning": "",
            "finish_reason": "stop",
            "prompt_tokens": 120,
            "completion_tokens": 45,
            "total_tokens": 165,
            "prompt_tokens_estimated": False,
        }


def _extract_prompt_json(user_prompt: str, prefix: str) -> dict[str, Any]:
    """Parse the JSON object embedded in a Phase-2 or Phase-3 user prompt."""
    start = user_prompt.index("{")
    decoder = json.JSONDecoder()
    obj, _ = decoder.raw_decode(user_prompt[start:])
    assert prefix in user_prompt
    assert isinstance(obj, dict)
    return obj


def _scripted_llm_responder(_system_prompt: str, user_prompt: str) -> str:
    """Prompt-driven scripted LLM responder for deterministic L1 integration tests.

    Reads strictly the serialized prompt JSON payload (never benchmark labels)
    and emits authentic Phase-2 diagnosis JSON or Phase-3 vendor policy JSON.
    """
    if "Incident Telemetry & Grounding Facts:" in user_prompt:
        payload = _extract_prompt_json(
            user_prompt, "Incident Telemetry & Grounding Facts:"
        )
        as_path = [int(a) for a in payload.get("as_path", [])]
        origin = int(payload["announced_origin_as"])
        collapsed = [k for k, _g in itertools.groupby(as_path)]
        non_contig = len(collapsed) != len(set(collapsed))

        rpki = payload.get("rpki") or {}
        lg = payload.get("looking_glass") or {}
        edges = payload.get("as_path_edges_origin_to_collector") or []
        valleys = any(
            e1.get("relationship") in {"p2c", "p2p"}
            and e2.get("relationship") in {"c2p", "p2p"}
            for e1, e2 in itertools.pairwise(edges)
        )

        if non_contig:
            label = "as_path_poisoning"
        elif rpki.get("status") == "VALID" and valleys:
            label = "route_leak"
        elif rpki.get("status") == "VALID":
            label = "benign_traffic_engineering"
        elif rpki.get("status") == "NOT_FOUND" or not lg.get("exact_prefix_seen", True):
            label = "subprefix_hijack"
        else:
            label = "exact_prefix_hijack"

        return json.dumps(
            {
                "classification": label,
                "confidence_score": 0.91,
                "evidence_summary": (
                    f"prefix={payload['target_prefix']} origin=AS{origin} "
                    f"rpki={rpki.get('status', 'none')}"
                ),
                "rationale": f"Derived {label} strictly from prompt telemetry.",
            }
        )

    ctx = _extract_prompt_json(user_prompt, "Context:")
    vendor = ctx["baseline_router"]["vendor"]
    inc_route = ctx["incident_route"]
    pfx = inc_route["target_prefix"]
    asn = int(inc_route["announced_origin_as"])
    if vendor == "juniper_junos":
        cfg = (
            "policy-options {\n"
            f'  as-path AS-INCIDENT-{asn} ".*{asn}.*";\n'
            "  policy-statement IMPORT-INCIDENT-GUARD {\n"
            "    term block-incident {\n"
            "      from {\n"
            f"        route-filter {pfx} exact;\n"
            f"        as-path AS-INCIDENT-{asn};\n"
            "      }\n"
            "      then reject;\n"
            "    }\n"
            "    term allow-rest {\n"
            "      then accept;\n"
            "    }\n"
            "  }\n"
            "}"
        )
    else:
        cfg = (
            "prefix-set PS-INCIDENT-PFX\n"
            f"  {pfx}\n"
            "end-set\n"
            f"as-path-set AS-INCIDENT-{asn}\n"
            f"  ios-regex '_{asn}_'\n"
            "end-set\n"
            "route-policy RP-INCIDENT-GUARD\n"
            f"  if destination in PS-INCIDENT-PFX and as-path in AS-INCIDENT-{asn} then\n"
            "    drop\n"
            "  else\n"
            "    pass\n"
            "  endif\n"
            "end-policy"
        )
    return json.dumps(
        {
            "policy_type": "route_map",
            "intended_action": "drop",
            "configuration_commands": cfg,
            "summary": f"Surgical conjunctive filter on {pfx} and AS{asn}.",
        }
    )


def _make_callable_agent(
    chat_fn: Callable[[str, str], Any] = _scripted_llm_responder,
    *,
    prompt_mode: str = "first_principles",
    max_repair: int = REPAIR_BUDGET,
) -> TriageAgent:
    """Create a callable-LLM agent wired to the offline L1 verifier."""
    return TriageAgent(
        use_live=False,
        use_local_vllm=False,
        llm_chat_fn=chat_fn,
        use_pybatfish=False,
        prompt_mode=prompt_mode,  # type: ignore[arg-type]
        max_repair=max_repair,
        batfish_port=1,
    )


def _make_vllm_agent(
    client: Any,
    *,
    max_repair: int = REPAIR_BUDGET,
    prompt_mode: str = "first_principles",
) -> TriageAgent:
    """Create a local-vLLM/SDK-mode agent wired to the offline L1 verifier."""
    return TriageAgent(
        use_live=False,
        use_local_vllm=True,
        local_vllm_client=client,
        use_pybatfish=False,
        prompt_mode=prompt_mode,  # type: ignore[arg-type]
        max_repair=max_repair,
        batfish_port=1,
    )


@pytest.fixture(scope="module")
def bench() -> RouteLLMBenchmark:
    return RouteLLMBenchmark()


@pytest.fixture()
def agent() -> TriageAgent:
    """Prompt-driven callable-LLM agent wired to the L1 Batfish pre-filter."""
    return _make_callable_agent()


def _envelope(
    prefix: str = "203.0.113.0/24",
    ann: int = 65999,
    path: list[int] | None = None,
    is_alert: bool = True,
    iid: str = "synthetic-001",
    conformal_p_value: float = 0.001,
    fdr_threshold: float = 0.01,
) -> AlertEnvelope:
    return AlertEnvelope(
        incident_id=iid,
        timestamp=1700000000.0,
        target_prefix=prefix,
        announced_origin_as=ann,
        as_path=path if path is not None else [ann],
        collector="synthetic-collector",
        raw_anomaly_score=0.9 if is_alert else 0.1,
        conformal_p_value=conformal_p_value,
        fdr_threshold=fdr_threshold,
        is_alert=is_alert,
        ground_truth_label=None,
    )


# --------------------------------------------------------------------------- #
# 0. Constructor, strict-mode, and SDK/callable client invariants
# --------------------------------------------------------------------------- #
class TestConstructorAndLLMBackendContracts:
    def test_requires_llm_client_at_construction(self) -> None:
        with pytest.raises(RuntimeError, match="requires an LLM client"):
            TriageAgent(
                use_live=False,
                use_local_vllm=False,
                use_pybatfish=False,
                batfish_port=1,
            )

    def test_purged_compat_params_and_methods_are_absent(self) -> None:
        sig = inspect.signature(TriageAgent.__init__)
        assert "allow_deterministic_fallback" not in sig.parameters
        assert "initial_strategy" not in sig.parameters
        for removed_attr in (
            "_classify_offline",
            "_classify_offline_no_tools",
            "_synthesize",
        ):
            assert not hasattr(TriageAgent, removed_attr)

    def test_non_callable_llm_chat_fn_rejected(self) -> None:
        with pytest.raises(TypeError, match="callable"):
            TriageAgent(
                llm_chat_fn="not-callable",  # type: ignore[arg-type]
                use_pybatfish=False,
                batfish_port=1,
            )

    def test_callable_backend_runs_in_l1_when_configured(
        self, agent: TriageAgent
    ) -> None:
        assert agent.verifier.use_pybatfish is False
        assert agent.verifier.mode == "L1"
        assert agent._llm_backend_name() == "callable"

    def test_supports_openai_and_anthropic_sdk_clients_and_responses(self) -> None:
        class _OpenAISDKMock:
            model = "gpt-test"

            def __init__(self) -> None:
                self.calls = 0
                self.chat = SimpleNamespace(
                    completions=SimpleNamespace(create=self._create)
                )

            def _create(self, **_kwargs: Any) -> Any:
                self.calls += 1
                if self.calls == 1:
                    body = json.dumps(
                        {
                            "classification": "exact_prefix_hijack",
                            "confidence_score": 0.94,
                            "evidence_summary": "Origin conflict.",
                            "rationale": "Verified via OpenAI SDK response.",
                        }
                    )
                else:
                    body = json.dumps(
                        {
                            "policy_type": "route_map",
                            "intended_action": "drop",
                            "configuration_commands": (
                                "prefix-set PS-TARGET\n"
                                "  203.0.113.0/24\n"
                                "end-set\n"
                                "as-path-set AS-ROGUE\n"
                                "  ios-regex '_65999_'\n"
                                "end-set\n"
                                "route-policy RP-BLOCK\n"
                                "  if destination in PS-TARGET and as-path in AS-ROGUE then\n"
                                "    drop\n"
                                "  else\n"
                                "    pass\n"
                                "  endif\n"
                                "end-policy"
                            ),
                        }
                    )
                return SimpleNamespace(
                    choices=[
                        SimpleNamespace(
                            message=SimpleNamespace(content=body, reasoning=""),
                            finish_reason="stop",
                        )
                    ],
                    usage=SimpleNamespace(
                        prompt_tokens=110, completion_tokens=40, total_tokens=150
                    ),
                )

        openai_agent = _make_vllm_agent(_OpenAISDKMock())
        env = _envelope(
            prefix="203.0.113.0/24", ann=65999, path=[65999], iid="sdk-openai"
        )
        diag, cand, res = openai_agent.triage(env, "enterprise_edge")
        assert isinstance(diag, TriageDiagnosis)
        assert diag.classification == "exact_prefix_hijack"
        assert isinstance(cand, CandidateMitigation)
        assert isinstance(res, BatfishVerificationResult) and res.passed is True
        assert openai_agent.telemetry.total_llm_tokens() == 300

        class _AnthropicSDKMock:
            model = "claude-test"

            def __init__(self) -> None:
                self.calls = 0
                self.messages = SimpleNamespace(create=self._create)

            def _create(self, **_kwargs: Any) -> Any:
                self.calls += 1
                payload = json.dumps(
                    {
                        "classification": "benign_traffic_engineering",
                        "confidence_score": 0.97,
                        "evidence_summary": "Authorized origin.",
                        "rationale": "Anthropic SDK test.",
                    }
                )
                return SimpleNamespace(
                    content=[
                        SimpleNamespace(type="thinking", thinking="Checking ROA"),
                        SimpleNamespace(type="text", text=payload),
                    ],
                    stop_reason="end_turn",
                    usage=SimpleNamespace(input_tokens=90, output_tokens=30),
                )

        anthropic_agent = _make_vllm_agent(_AnthropicSDKMock())
        diag_a, cand_a, res_a = anthropic_agent.triage(env, "enterprise_edge")
        assert isinstance(diag_a, TriageDiagnosis)
        assert diag_a.classification == "benign_traffic_engineering"
        assert "Checking ROA" in diag_a.rationale
        assert cand_a is not None and res_a is not None and res_a.passed is True
        assert anthropic_agent.telemetry.total_llm_tokens() == 120


# --------------------------------------------------------------------------- #
# 1. Phase 1 — zero-token gating
# --------------------------------------------------------------------------- #
class TestPhase1ZeroTokenGating:
    def test_non_alert_returns_none_and_zero_tokens(self, agent: TriageAgent) -> None:
        env = _envelope(is_alert=False)
        diag, candidate, result = agent.triage(env, "enterprise_edge")
        assert diag is None
        assert candidate is None
        assert result is None
        assert agent.last_diagnostics["status"] == "dormant_zero_token"

    def test_non_alert_makes_no_tool_or_llm_calls(self, agent: TriageAgent) -> None:
        env = _envelope(is_alert=False)
        agent.triage(env, "enterprise_edge")
        assert agent.telemetry.tool_calls == 0
        assert agent.telemetry.llm_calls == 0
        assert agent.telemetry.total_llm_tokens() == 0
        assert agent.telemetry.repair_iterations == 0
        assert agent.telemetry.zero_token_gate is True

    def test_gate_flag_set_across_multiple_non_alerts(self, agent: TriageAgent) -> None:
        agent.triage(_envelope(iid="a", is_alert=False), "enterprise_edge")
        agent.triage(_envelope(iid="b", is_alert=False), "tier2_transit")
        assert agent.telemetry.tool_calls == 0
        assert agent.telemetry.zero_token_gate is True

    def test_non_alert_stays_dormant_in_vllm_mode(self) -> None:
        client = _DummyLocalVLLMClient([])
        llm_agent = _make_vllm_agent(client)
        diag, candidate, result = llm_agent.triage(
            _envelope(is_alert=False), "enterprise_edge"
        )
        assert diag is None
        assert candidate is None
        assert result is None
        assert client.calls == []
        assert llm_agent.telemetry.tool_calls == 0
        assert llm_agent.telemetry.llm_calls == 0
        assert llm_agent.telemetry.total_llm_tokens() == 0
        assert llm_agent.telemetry.zero_token_gate is True


# --------------------------------------------------------------------------- #
# 2. Phase 2 — multi-source grounding, path telemetry & zero oracle imports
# --------------------------------------------------------------------------- #
class TestPhase2Grounding:
    def test_consults_all_three_tools(self, agent: TriageAgent) -> None:
        env = _envelope(
            prefix="209.85.128.0/19", ann=29075, path=[29075], iid="routellm-003"
        )
        agent.triage(env, "enterprise_edge")
        assert agent.telemetry.tool_calls == 3

    def test_diagnosis_carries_all_facts(self, agent: TriageAgent) -> None:
        env = _envelope(
            prefix="209.85.128.0/19", ann=29075, path=[29075], iid="routellm-003"
        )
        diag, _, _ = agent.triage(env, "enterprise_edge")
        assert isinstance(diag, TriageDiagnosis)
        keys = set(diag.facts_consulted.keys())
        assert {
            "rpki",
            "peeringdb",
            "looking_glass",
            "peeringdb_hop_profiles",
            "path_telemetry",
            "as_path_edges_origin_to_collector",
        } <= keys

    def test_fact_types_are_correct(self, agent: TriageAgent) -> None:
        env = _envelope(
            prefix="209.85.128.0/19", ann=29075, path=[29075], iid="routellm-003"
        )
        facts = agent._gather_facts(env)
        assert isinstance(facts["rpki"], RPKIValidationFact)
        assert isinstance(facts["peering"], PeeringDBFact)
        assert isinstance(facts["looking"], LookingGlassFact)
        assert isinstance(facts["peeringdb_hop_profiles"], dict)
        assert isinstance(facts["path_telemetry"], dict)

    def test_no_tools_prompt_mode_exercises_telemetry_only_path(self) -> None:
        captured: list[tuple[str, str]] = []

        def _respond(sys_p: str, usr_p: str) -> str:
            captured.append((sys_p, usr_p))
            return json.dumps(
                {
                    "classification": "benign_traffic_engineering",
                    "confidence_score": 0.72,
                    "evidence_summary": "Telemetry-only mode.",
                    "rationale": "Evaluated without external tool lookups.",
                }
            )

        no_tool_agent = _make_callable_agent(_respond, prompt_mode="no_tools")
        env = _envelope(
            prefix="203.0.113.0/24", ann=65001, path=[65010, 65001], iid="no-tools-1"
        )
        diag, cand, res = no_tool_agent.triage(env, "enterprise_edge")
        assert no_tool_agent.telemetry.tool_calls == 0
        assert len(captured) == 1
        assert captured[0][0] == prompts.NO_TOOL_PROMPT
        assert '"rpki"' not in captured[0][1]
        assert isinstance(diag, TriageDiagnosis)
        assert diag.facts_consulted == {"mode": "no_tools"}
        assert cand is not None and res is not None and res.passed is True

    def test_parses_fenced_markdown_json_from_llm_prose(self) -> None:
        responses = [
            "Analysis complete:\n```json\n"
            + json.dumps(
                {
                    "classification": "exact_prefix_hijack",
                    "confidence_score": 0.89,
                    "evidence_summary": "RPKI INVALID.",
                    "rationale": "Unauthorized ASN.",
                }
            )
            + "\n```\nEnd.",
            "Here is the policy:\n```json\n"
            + json.dumps(
                {
                    "policy_type": "route_map",
                    "intended_action": "drop",
                    "configuration_commands": (
                        "prefix-set PS-FENCED\n"
                        "  203.0.113.0/24\n"
                        "end-set\n"
                        "as-path-set AS-FENCED\n"
                        "  ios-regex '_65999_'\n"
                        "end-set\n"
                        "route-policy RP-FENCED\n"
                        "  if destination in PS-FENCED and as-path in AS-FENCED then\n"
                        "    drop\n"
                        "  else\n"
                        "    pass\n"
                        "  endif\n"
                        "end-policy"
                    ),
                }
            )
            + "\n```",
        ]
        idx = {"i": 0}

        def _fenced(_sys: str, _usr: str) -> str:
            out = responses[idx["i"]]
            idx["i"] += 1
            return out

        llm_agent = _make_callable_agent(_fenced)
        env = _envelope(prefix="203.0.113.0/24", ann=65999, path=[65999], iid="fenced")
        diag, cand, res = llm_agent.triage(env, "enterprise_edge")
        assert isinstance(diag, TriageDiagnosis)
        assert diag.classification == "exact_prefix_hijack"
        assert isinstance(cand, CandidateMitigation)
        assert isinstance(res, BatfishVerificationResult) and res.passed is True

    def test_gather_facts_and_compute_path_telemetry_discriminators(
        self,
        agent: TriageAgent,
        bench: RouteLLMBenchmark,
    ) -> None:
        # 1) Route leak incident: valley violations present, origin matches baseline, path differs.
        leak_inc = bench.get_incident("routellm-091")
        leak_env = bench.to_alert_envelope(
            leak_inc, raw_anomaly_score=0.9, conformal_p_value=0.001, is_alert=True
        )
        leak_facts = agent._gather_facts(leak_env)
        hop_profiles = leak_facts["peeringdb_hop_profiles"]
        for hop_asn in leak_env.as_path:
            profile = hop_profiles[str(hop_asn)]
            assert {
                "name",
                "info_type",
                "policy_general",
                "ix_count",
                "fac_count",
            } <= set(profile.keys())
        leak_pt = leak_facts["path_telemetry"]
        expected_pt_keys = {
            "collapsed_as_path",
            "non_contiguous_repeated_asns",
            "consecutive_prepend_asns",
            "valley_violations",
            "rib_origin_match",
            "rib_path_match",
        }
        assert expected_pt_keys <= set(leak_pt.keys())
        assert leak_pt["non_contiguous_repeated_asns"] == []
        assert len(leak_pt["valley_violations"]) > 0
        assert leak_pt["rib_origin_match"] is True
        assert leak_pt["rib_path_match"] is False

        # 2) AS-PATH poisoning incident: non-contiguous ASN repetition detected.
        poison_inc = bench.get_incident("routellm-141")
        poison_env = bench.to_alert_envelope(
            poison_inc, raw_anomaly_score=0.9, conformal_p_value=0.001, is_alert=True
        )
        poison_pt = agent._gather_facts(poison_env)["path_telemetry"]
        assert poison_pt["non_contiguous_repeated_asns"] == [6939]
        assert poison_pt["consecutive_prepend_asns"] == []

        # 3) _compute_path_telemetry discriminates contiguous prepending vs unknown path.
        benign_inc = bench.get_incident("routellm-173")
        benign_env = bench.to_alert_envelope(
            benign_inc, raw_anomaly_score=0.2, conformal_p_value=0.5, is_alert=True
        )
        lg = agent.looking_glass.query(
            benign_env.target_prefix, as_path=benign_env.as_path
        )
        prepended_path = [174, 3356, 3356, 2611]
        pt_match = agent._compute_path_telemetry(
            benign_env,
            prepended_path,
            [(2611, 3356, "c2p"), (3356, 174, "p2p")],
            lg,
        )
        assert pt_match["collapsed_as_path"] == [174, 3356, 2611]
        assert pt_match["consecutive_prepend_asns"] == [3356]
        assert pt_match["non_contiguous_repeated_asns"] == []
        assert pt_match["valley_violations"] == []
        assert pt_match["rib_origin_match"] is True
        assert pt_match["rib_path_match"] is True

        pt_mismatch = agent._compute_path_telemetry(
            benign_env,
            [174, 99999, 2611],
            [(2611, 99999, "c2p"), (99999, 174, "c2p")],
            lg,
        )
        assert pt_mismatch["rib_origin_match"] is True
        assert pt_mismatch["rib_path_match"] is False

    def test_zero_oracle_imports_in_agent_and_tools(
        self,
        agent: TriageAgent,
        bench: RouteLLMBenchmark,
    ) -> None:
        # Static AST verification across all source modules under agentic_triage/{agent,tools}.
        for subdir in ("agent", "tools"):
            for py_file in sorted((REPO_ROOT / "agentic_triage" / subdir).glob("*.py")):
                tree = ast.parse(
                    py_file.read_text(encoding="utf-8"), filename=str(py_file)
                )
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            assert "ground_truth" not in alias.name, (
                                f"Oracle import {alias.name!r} forbidden in {py_file}"
                            )
                    elif isinstance(node, ast.ImportFrom):
                        mod = node.module or ""
                        assert "ground_truth" not in mod, (
                            f"Oracle import from {mod!r} forbidden in {py_file}"
                        )
                        for alias in node.names:
                            assert "ground_truth" not in alias.name, (
                                f"Oracle symbol {alias.name!r} forbidden in {py_file}"
                            )

        # Runtime subprocess verification: importing agent & tools never loads ground_truth.
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "import sys, agentic_triage.agent, agentic_triage.tools; "
                    "assert 'agentic_triage.ground_truth' not in sys.modules"
                ),
            ],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr or proc.stdout

        # Prompt payload never leaks AlertEnvelope.ground_truth_label.
        inc = bench.get_incident("routellm-091")
        env = bench.to_alert_envelope(
            inc, raw_anomaly_score=0.9, conformal_p_value=0.001, is_alert=True
        )
        facts = agent._gather_facts(env)
        prompt = agent._attribution_user_prompt(
            env,
            facts["rpki"],
            facts["peering"],
            facts["looking"],
            facts["as_path_edges"],
            peeringdb_hop_profiles=facts["peeringdb_hop_profiles"],
            path_telemetry=facts["path_telemetry"],
        )
        assert "ground_truth_label" not in prompt
        assert str(inc["ground_truth_label"]) not in prompt


# --------------------------------------------------------------------------- #
# 3. Benign traffic engineering canonical no-op short-circuit
# --------------------------------------------------------------------------- #
class TestBenignTrafficEngineeringNoop:
    def test_benign_triggers_zero_phase3_llm_calls_iosxr(
        self, bench: RouteLLMBenchmark
    ) -> None:
        client = _DummyLocalVLLMClient(
            [
                json.dumps(
                    {
                        "classification": "benign_traffic_engineering",
                        "confidence_score": 0.96,
                        "evidence_summary": "Authorized origin with baseline TE path.",
                        "rationale": "RPKI valid, no non-contiguous repeats, no valley violation.",
                    }
                )
            ]
        )
        llm_agent = _make_vllm_agent(client)
        inc = bench.get_incident("routellm-173")
        env = bench.to_alert_envelope(
            inc, raw_anomaly_score=0.25, conformal_p_value=0.005, is_alert=True
        )

        diag, candidate, result = llm_agent.triage(env, "enterprise_edge")
        assert isinstance(diag, TriageDiagnosis)
        assert diag.classification == "benign_traffic_engineering"
        assert len(client.calls) == 1  # Phase 2 only; 0 Phase-3 LLM calls
        assert llm_agent.telemetry.llm_calls == 1
        assert llm_agent.telemetry.phase2_total_tokens > 0
        assert llm_agent.telemetry.phase3_prompt_tokens == 0
        assert llm_agent.telemetry.phase3_completion_tokens == 0
        assert llm_agent.telemetry.phase3_total_tokens == 0
        assert llm_agent.telemetry.repair_iterations == 0

        assert isinstance(candidate, CandidateMitigation)
        assert candidate.vendor == "cisco_iosxr"
        assert "route-policy" in candidate.configuration_commands
        assert "pass" in candidate.configuration_commands
        assert "end-policy" in candidate.configuration_commands
        assert "route-map" not in candidate.configuration_commands

        assert isinstance(result, BatfishVerificationResult)
        assert result.passed is True
        assert result.repair_iteration == 0
        assert result.collateral_blast_radius_pct == 0.0
        p3 = llm_agent.last_diagnostics["phase3_iterations"]
        assert len(p3) == 1
        assert p3[0]["benign_noop"] is True
        assert p3[0]["llm_synthesized"] is False

    def test_benign_triggers_zero_phase3_llm_calls_junos(
        self, bench: RouteLLMBenchmark
    ) -> None:
        client = _DummyLocalVLLMClient(
            [
                json.dumps(
                    {
                        "classification": "benign_traffic_engineering",
                        "confidence_score": 0.95,
                        "evidence_summary": "Benign TE prepend.",
                        "rationale": "Origin authorized and valley-free.",
                    }
                )
            ]
        )
        llm_agent = _make_vllm_agent(client)
        inc = bench.get_incident("routellm-173")
        env = bench.to_alert_envelope(
            inc, raw_anomaly_score=0.25, conformal_p_value=0.005, is_alert=True
        )

        diag, candidate, result = llm_agent.triage(env, "tier2_transit")
        assert isinstance(diag, TriageDiagnosis)
        assert diag.classification == "benign_traffic_engineering"
        assert len(client.calls) == 1
        assert llm_agent.telemetry.phase3_total_tokens == 0
        assert isinstance(candidate, CandidateMitigation)
        assert candidate.vendor == "juniper_junos"
        assert "allow-all" in candidate.configuration_commands
        assert "then accept;" in candidate.configuration_commands
        assert isinstance(result, BatfishVerificationResult)
        assert result.passed is True


# --------------------------------------------------------------------------- #
# 4. Phase 3 — Batfish pre-commit verification (k=0 pass)
# --------------------------------------------------------------------------- #
class TestPhase3FirstPassVerification:
    def test_valid_mitigation_passes_on_k0_iosxr(self, agent: TriageAgent) -> None:
        env = _envelope(
            prefix="203.0.113.0/24", ann=65999, path=[65999], iid="routellm-e2e-001"
        )
        _, candidate, result = agent.triage(env, "enterprise_edge")
        assert isinstance(result, BatfishVerificationResult)
        assert isinstance(candidate, CandidateMitigation)
        assert result.passed is True
        assert result.repair_iteration == 0
        assert agent.telemetry.repair_iterations == 0
        assert agent.telemetry.llm_calls == 2
        assert result.collateral_blast_radius_pct == 0.0
        assert candidate.vendor == "cisco_iosxr"
        assert "route-policy" in candidate.configuration_commands
        assert "end-policy" in candidate.configuration_commands
        assert "route-map" not in candidate.configuration_commands

    def test_valid_mitigation_passes_on_k0_junos(self, agent: TriageAgent) -> None:
        env = _envelope(
            prefix="198.51.100.0/24", ann=65999, path=[65999], iid="routellm-e2e-002"
        )
        _, candidate, result = agent.triage(env, "tier2_transit")
        assert isinstance(result, BatfishVerificationResult)
        assert isinstance(candidate, CandidateMitigation)
        assert result.passed is True
        assert result.repair_iteration == 0
        assert agent.telemetry.llm_calls == 2
        assert candidate.vendor == "juniper_junos"
        assert "policy-options" in candidate.configuration_commands


# --------------------------------------------------------------------------- #
# 5. Closed-loop self-repair (K <= 3)
# --------------------------------------------------------------------------- #
class TestClosedLoopSelfRepair:
    def test_llm_closed_loop_self_repair_within_budget_iosxr(self) -> None:
        broad_iosxr = (
            "prefix-set PS-ROGUE-PREFIX\n"
            "  203.0.113.0/24 le 32\n"
            "end-set\n"
            "route-policy RP-ROGUE-GUARD\n"
            "  if destination in PS-ROGUE-PREFIX then\n"
            "    drop\n"
            "  else\n"
            "    pass\n"
            "  endif\n"
            "end-policy"
        )
        surgical_iosxr = (
            "prefix-set PS-ROGUE-PREFIX\n"
            "  203.0.113.0/24\n"
            "end-set\n"
            "as-path-set APS-ROGUE-ASN\n"
            "  ios-regex '_65999_'\n"
            "end-set\n"
            "route-policy RP-ROGUE-GUARD\n"
            "  if destination in PS-ROGUE-PREFIX and as-path in APS-ROGUE-ASN then\n"
            "    drop\n"
            "  else\n"
            "    pass\n"
            "  endif\n"
            "end-policy"
        )

        client = _DummyLocalVLLMClient(
            [
                json.dumps(
                    {
                        "classification": "exact_prefix_hijack",
                        "confidence_score": 0.93,
                        "evidence_summary": "Unauthorized origin AS65999.",
                        "rationale": "Origin conflicts with ROA.",
                    }
                ),
                json.dumps(
                    {
                        "policy_type": "route_map",
                        "intended_action": "drop",
                        "configuration_commands": broad_iosxr,
                    }
                ),
                json.dumps(
                    {
                        "policy_type": "route_map",
                        "intended_action": "drop",
                        "configuration_commands": surgical_iosxr,
                    }
                ),
            ]
        )
        llm_agent = _make_vllm_agent(client)
        env = _envelope(
            prefix="203.0.113.0/24", ann=65999, path=[65999], iid="llm-repair-001"
        )
        diag, candidate, result = llm_agent.triage(env, "enterprise_edge")

        assert isinstance(diag, TriageDiagnosis)
        assert isinstance(result, BatfishVerificationResult)
        assert result.passed is True
        assert result.repair_iteration == 1
        assert llm_agent.telemetry.repair_iterations == 1
        assert llm_agent.telemetry.llm_calls == 3  # 1 Phase-2 + 2 Phase-3 (k=0, k=1)
        assert isinstance(candidate, CandidateMitigation)
        assert "le 32" not in candidate.configuration_commands
        assert "route-policy" in candidate.configuration_commands
        assert "end-policy" in candidate.configuration_commands

        # Verify k=1 prompt received the E_k traceback & blackholed customer prefix.
        repair_user_prompt = client.calls[2]["user"]
        assert "Batfish Verification Result (E_k)" in repair_user_prompt
        assert "203.0.113.64/26" in repair_user_prompt
        assert llm_agent.last_diagnostics["first_blast_pct"] > 0.0
        assert llm_agent.last_diagnostics["final_blast_pct"] == 0.0
        assert llm_agent.last_diagnostics["min_pass_k"] == 1

    def test_llm_multi_iteration_self_repair_junos(self) -> None:
        # k=0: syntax error (unbalanced braces)
        # k=1: prefix-only drop (blackholes sibling legitimate AS-PATH)
        # k=2: conjunctive JunOS guard (passes!)
        bad_syntax_junos = (
            "policy-options { policy-statement PS-BAD { term a { then reject; }"
        )
        prefix_only_junos = (
            "policy-options {\n"
            "  policy-statement IMPORT-LEAK-GUARD {\n"
            "    term block-pfx {\n"
            "      from {\n"
            "        route-filter 198.51.100.0/24 exact;\n"
            "      }\n"
            "      then reject;\n"
            "    }\n"
            "    term allow-rest {\n"
            "      then accept;\n"
            "    }\n"
            "  }\n"
            "}"
        )
        surgical_junos = (
            "policy-options {\n"
            '  as-path AS-LEAKER-65250 ".*65250.*";\n'
            "  policy-statement IMPORT-LEAK-GUARD {\n"
            "    term block-leak {\n"
            "      from {\n"
            "        route-filter 198.51.100.0/24 exact;\n"
            "        as-path AS-LEAKER-65250;\n"
            "      }\n"
            "      then reject;\n"
            "    }\n"
            "    term allow-rest {\n"
            "      then accept;\n"
            "    }\n"
            "  }\n"
            "}"
        )

        client = _DummyLocalVLLMClient(
            [
                json.dumps(
                    {
                        "classification": "route_leak",
                        "confidence_score": 0.90,
                        "evidence_summary": "Valley-free violation via AS65250.",
                        "rationale": "Peer-to-provider export leak.",
                    }
                ),
                json.dumps(
                    {
                        "policy_type": "route_map",
                        "intended_action": "drop",
                        "configuration_commands": bad_syntax_junos,
                    }
                ),
                json.dumps(
                    {
                        "policy_type": "route_map",
                        "intended_action": "drop",
                        "configuration_commands": prefix_only_junos,
                    }
                ),
                json.dumps(
                    {
                        "policy_type": "route_map",
                        "intended_action": "drop",
                        "configuration_commands": surgical_junos,
                    }
                ),
            ]
        )
        llm_agent = _make_vllm_agent(client)
        env = _envelope(
            prefix="198.51.100.0/24",
            ann=65001,
            path=[65250, 65001],
            iid="junos-multi-repair",
        )
        diag, cand, res = llm_agent.triage(env, "tier2_transit")

        assert isinstance(diag, TriageDiagnosis)
        assert diag.classification == "route_leak"
        assert isinstance(cand, CandidateMitigation)
        assert cand.vendor == "juniper_junos"
        assert isinstance(res, BatfishVerificationResult)
        assert res.passed is True
        assert res.repair_iteration == 2
        assert res.collateral_blast_radius_pct == 0.0
        assert llm_agent.telemetry.repair_iterations == 2
        assert llm_agent.telemetry.llm_calls == 4
        assert llm_agent.last_diagnostics["min_pass_k"] == 2
        assert "[SYNTAX]" in client.calls[2]["user"]
        assert "COLLATERAL BLAST RADIUS" in client.calls[3]["user"]


# --------------------------------------------------------------------------- #
# 6. Repair-budget exhaustion
# --------------------------------------------------------------------------- #
class TestRepairBudgetExhaustion:
    def test_unrepairable_loop_terminates_at_k3_without_emitting(self) -> None:
        verifier = BatfishDigitalTwinVerifier(use_pybatfish=False, mode="L1", port=1)
        bad = CandidateMitigation(
            incident_id="x",
            vendor="cisco_iosxr",
            policy_type="route_map",
            configuration_commands=(
                "prefix-set PS-BAD\n"
                "  999.999.999.999/40\n"
                "end-set\n"
                "route-policy RP-BAD\n"
                "  if destination in PS-BAD then\n"
                "    drop\n"
                "  endif\n"
                "  pass\n"
                "end-policy\n"
            ),
            intended_action="drop",
        )

        def always_fail(
            k: int, prev: BatfishVerificationResult | None
        ) -> CandidateMitigation:
            _ = k, prev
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

    def test_llm_budget_exhaustion_emits_no_candidate(self) -> None:
        broad_iosxr = (
            "prefix-set PS-ROGUE-PREFIX\n"
            "  203.0.113.0/24 le 32\n"
            "end-set\n"
            "route-policy RP-ROGUE-GUARD\n"
            "  if destination in PS-ROGUE-PREFIX then\n"
            "    drop\n"
            "  else\n"
            "    pass\n"
            "  endif\n"
            "end-policy"
        )
        diag_json = json.dumps(
            {
                "classification": "exact_prefix_hijack",
                "confidence_score": 0.91,
                "evidence_summary": "Unauthorized origin AS65999.",
                "rationale": "RPKI INVALID.",
            }
        )
        pol_json = json.dumps(
            {
                "policy_type": "route_map",
                "intended_action": "drop",
                "configuration_commands": broad_iosxr,
            }
        )
        client = _DummyLocalVLLMClient(
            [diag_json, pol_json, pol_json, pol_json, pol_json]
        )
        llm_agent = _make_vllm_agent(client, max_repair=REPAIR_BUDGET)
        env = _envelope(
            prefix="203.0.113.0/24", ann=65999, path=[65999], iid="llm-stuck-001"
        )

        diag, candidate, result = llm_agent.triage(env, "enterprise_edge")
        assert isinstance(diag, TriageDiagnosis)
        assert candidate is None
        assert isinstance(result, BatfishVerificationResult)
        assert result.passed is False
        assert result.repair_iteration == REPAIR_BUDGET
        assert (
            llm_agent.telemetry.llm_calls == 5
        )  # 1 Phase-2 + 4 Phase-3 attempts (k=0..3)
        assert len(llm_agent.last_diagnostics["phase3_iterations"]) == REPAIR_BUDGET + 1
        assert llm_agent.last_diagnostics["status"] == "verification_failed"
        assert llm_agent.last_diagnostics["min_pass_k"] is None


# --------------------------------------------------------------------------- #
# 7. End-to-end on RouteLLM benchmark incidents
# --------------------------------------------------------------------------- #
class TestEndToEndBenchmark:
    @staticmethod
    def _alert(bench: RouteLLMBenchmark, inc: dict[str, Any]) -> AlertEnvelope:
        return bench.to_alert_envelope(
            inc,
            raw_anomaly_score=0.9,
            conformal_p_value=0.001,
            fdr_threshold=0.01,
            is_alert=True,
        )

    def test_all_232_incidents_complete_llm_l1_pipeline(
        self,
        agent: TriageAgent,
        bench: RouteLLMBenchmark,
    ) -> None:
        incidents = bench.load_all()
        assert len(incidents) == 232
        for inc in incidents:
            env = self._alert(bench, inc)
            diag, candidate, result = agent.triage(env, "enterprise_edge")
            assert isinstance(diag, TriageDiagnosis)
            assert diag.classification in VALID_LABELS
            assert 0.0 <= diag.confidence_score <= 1.0
            assert agent.telemetry.tool_calls == 3
            assert agent.telemetry.llm_calls >= 1
            assert isinstance(candidate, CandidateMitigation)
            assert isinstance(result, BatfishVerificationResult)
            assert result.passed is True
            assert result.collateral_blast_radius_pct == 0.0

    def test_llm_end_to_end_across_all_five_categories(
        self,
        bench: RouteLLMBenchmark,
    ) -> None:
        cases = [
            ("routellm-001", "subprefix_hijack"),
            ("routellm-051", "exact_prefix_hijack"),
            ("routellm-091", "route_leak"),
            ("routellm-141", "as_path_poisoning"),
            ("routellm-173", "benign_traffic_engineering"),
        ]
        for iid, expected_label in cases:
            inc = bench.get_incident(iid)
            env = self._alert(bench, inc)

            def _respond(
                idx: int,
                _sys: str,
                user_prompt: str,
                *,
                lbl: str = expected_label,
                pfx: str = str(inc["target_prefix"]),
                asn: int = int(inc["announced_origin_as"]),
            ) -> str:
                assert "ground_truth_label" not in user_prompt
                if idx == 0:
                    assert lbl not in user_prompt
                    return json.dumps(
                        {
                            "classification": lbl,
                            "confidence_score": 0.94,
                            "evidence_summary": f"Grounded {lbl} evidence.",
                            "rationale": f"Derived {lbl} from tool telemetry.",
                        }
                    )
                iosxr = (
                    "prefix-set PS-ROGUE-PREFIX\n"
                    f"  {pfx}\n"
                    "end-set\n"
                    "as-path-set APS-ROGUE-ASN\n"
                    f"  ios-regex '_{asn}_'\n"
                    "end-set\n"
                    "route-policy RP-ROGUE-GUARD\n"
                    "  if destination in PS-ROGUE-PREFIX and as-path in APS-ROGUE-ASN then\n"
                    "    drop\n"
                    "  else\n"
                    "    pass\n"
                    "  endif\n"
                    "end-policy"
                )
                return json.dumps(
                    {
                        "policy_type": "route_map",
                        "intended_action": "drop",
                        "configuration_commands": iosxr,
                    }
                )

            client = _DummyLocalVLLMClient(_respond)
            llm_agent = _make_vllm_agent(client)
            diag, candidate, result = llm_agent.triage(env, "enterprise_edge")
            assert isinstance(diag, TriageDiagnosis)
            assert diag.classification == expected_label
            assert llm_agent.telemetry.tool_calls == 3
            assert isinstance(candidate, CandidateMitigation)
            assert isinstance(result, BatfishVerificationResult)
            assert result.passed is True
            assert result.collateral_blast_radius_pct == 0.0
            if expected_label == "benign_traffic_engineering":
                assert len(client.calls) == 1
                assert llm_agent.telemetry.phase3_total_tokens == 0
                assert "pass" in candidate.configuration_commands
            else:
                assert len(client.calls) == 2

    def test_zero_token_gate_across_benchmark(
        self,
        agent: TriageAgent,
        bench: RouteLLMBenchmark,
    ) -> None:
        # Benign incidents sit above alpha (dormant); malicious sit <= alpha (awakened).
        for idx, inc in enumerate(bench.load_all()):
            is_benign = inc["ground_truth_label"] == "benign_traffic_engineering"
            p_val = 0.010001 if is_benign else (0.01 if idx % 2 == 0 else 0.001)
            env = bench.to_alert_envelope(
                inc,
                raw_anomaly_score=0.2 if is_benign else 0.9,
                conformal_p_value=p_val,
                fdr_threshold=0.01,
            )
            assert env.is_alert is (not is_benign)
            diag, candidate, result = agent.triage(env, "enterprise_edge")
            if not env.is_alert:
                assert diag is None
                assert candidate is None
                assert result is None
                assert agent.telemetry.tool_calls == 0
                assert agent.telemetry.llm_calls == 0
                assert agent.telemetry.total_llm_tokens() == 0
                assert agent.telemetry.zero_token_gate is True
            else:
                assert isinstance(diag, TriageDiagnosis)
                assert agent.telemetry.tool_calls == 3
                assert agent.telemetry.llm_calls >= 1
                assert agent.telemetry.zero_token_gate is False


# --------------------------------------------------------------------------- #
# 8. Telemetry & resilience
# --------------------------------------------------------------------------- #
class TestTelemetryAndResilience:
    def test_alert_counts_tool_calls(self, agent: TriageAgent) -> None:
        env = _envelope(iid="t1")
        agent.triage(env, "enterprise_edge")
        assert agent.telemetry.tool_calls == 3
        assert agent.telemetry.zero_token_gate is False

    @pytest.mark.parametrize(
        "provider,env_var,expected_err",
        [
            ("groq", "GROQ_API_KEY", "GROQ_API_KEY missing in environment"),
            (
                "openrouter",
                "OPENROUTER_API_KEY",
                "OPENROUTER_API_KEY missing in environment",
            ),
        ],
    )
    def test_live_without_keys_fails_explicitly(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        provider: str,
        env_var: str,
        expected_err: str,
    ) -> None:
        monkeypatch.delenv(env_var, raising=False)
        live = TriageAgent(
            use_live=True,
            use_live_tools=False,
            provider=provider,
            use_pybatfish=False,
            env_path=str(tmp_path / "missing.env"),
            batfish_port=1,
        )
        # Ensure an ambient .env already loaded into process env cannot leak a key.
        if provider == "groq":
            live.groq_key = ""
        else:
            live.openrouter_key = ""

        env = _envelope(
            prefix="209.85.128.0/19", ann=29075, path=[29075], iid="routellm-003"
        )
        diag, candidate, result = live.triage(env, "enterprise_edge")
        assert diag is None
        assert candidate is None
        assert result is None
        assert live.telemetry.tool_calls == 3
        assert live.last_diagnostics["status"] == "phase2_failed"
        assert any(expected_err in err for err in live.telemetry.llm_errors)

    def test_live_tools_unreachable_raises_without_fallback(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import agentic_triage.tools.rpki_tool as rpki_mod

        monkeypatch.setattr(
            rpki_mod, "live_endpoint_reachable", lambda *_a, **_kw: False
        )
        live = TriageAgent(
            use_live=True,
            provider="groq",
            use_pybatfish=False,
            batfish_port=1,
        )
        env = _envelope(
            prefix="209.85.128.0/19", ann=29075, path=[29075], iid="live-fail-001"
        )
        with pytest.raises(RuntimeError, match="Live RPKI endpoint unreachable"):
            live.triage(env, "enterprise_edge")

    def test_llm_errors_and_malformed_json_fail_cleanly_without_fallback(self) -> None:
        # Phase-2 LLM exception fails cleanly with phase2_failed
        def _boom(_sys: str, _usr: str) -> str:
            raise RuntimeError("upstream vLLM timeout")

        err_agent = _make_callable_agent(_boom)
        env = _envelope(prefix="203.0.113.0/24", ann=65999, path=[65999], iid="err-p2")
        diag, cand, res = err_agent.triage(env, "enterprise_edge")
        assert diag is None and cand is None and res is None
        assert err_agent.last_diagnostics["status"] == "phase2_failed"
        assert any("upstream vLLM timeout" in e for e in err_agent.telemetry.llm_errors)

        # Phase-2 unparseable JSON fails cleanly without falling back to heuristics
        bad_json_agent = _make_callable_agent(lambda _s, _u: "not valid json at all")
        diag_j, cand_j, res_j = bad_json_agent.triage(env, "enterprise_edge")
        assert diag_j is None and cand_j is None and res_j is None
        assert bad_json_agent.last_diagnostics["status"] == "phase2_failed"
        assert bad_json_agent.telemetry.parse_errors

        # Phase-3 malformed JSON records parse errors and fails verification without templates
        calls = {"n": 0}

        def _bad_p3(_sys: str, _usr: str) -> str:
            calls["n"] += 1
            if calls["n"] == 1:
                return json.dumps(
                    {
                        "classification": "exact_prefix_hijack",
                        "confidence_score": 0.9,
                        "evidence_summary": "Bad origin.",
                        "rationale": "RPKI INVALID.",
                    }
                )
            return "unparseable policy output"

        p3_err_agent = _make_callable_agent(_bad_p3, max_repair=1)
        diag_3, cand_3, res_3 = p3_err_agent.triage(env, "enterprise_edge")
        assert isinstance(diag_3, TriageDiagnosis)
        assert cand_3 is None
        assert isinstance(res_3, BatfishVerificationResult)
        assert res_3.passed is False
        assert p3_err_agent.last_diagnostics["status"] == "verification_failed"
        assert len(p3_err_agent.telemetry.parse_errors) == 2

    def test_telemetry_reset_between_trials(self, agent: TriageAgent) -> None:
        agent.triage(_envelope(iid="r1", is_alert=False))
        assert agent.telemetry.zero_token_gate is True
        agent.triage(_envelope(iid="r2", is_alert=True))
        assert agent.telemetry.zero_token_gate is False
        assert agent.telemetry.tool_calls == 3


# --------------------------------------------------------------------------- #
# 9. Non-leaked Condition A prompts, raw tool payload, grounded router context
# --------------------------------------------------------------------------- #
class TestNonLeakedFirstPrinciplesPrompts:
    def test_compat_aliases_purged_and_first_principles_prompts_clean(self) -> None:
        for purged in (
            "SYSTEM_PROMPT",
            "DIAGNOSTIC_HEURISTICS",
            "TAXONOMY_MAPPING_RULES",
            "REMEDIATION_TEMPLATES",
            "SAFETY_CONSTRAINTS",
            "REFLECTION_INSTRUCTIONS",
        ):
            assert not hasattr(prompts, purged), f"Purged alias {purged} still present"

        forbidden_phase2 = [
            "non_contiguous_repeated_asns",
            "consecutive_prepend_asns",
            "valley_violations",
            "rib_origin_match",
            "rib_path_match",
            "collapsed_as_path",
            "path_telemetry",
            "1) as_path_poisoning",
        ]
        for token in forbidden_phase2:
            assert token not in prompts.FIRST_PRINCIPLES_PROMPT, (
                f"Leaked decision-tree/flag token {token!r} found in FIRST_PRINCIPLES_PROMPT"
            )

        forbidden_phase3 = [
            "PS-ROGUE-PREFIX",
            "APS-ROGUE-ASN",
            "RP-ROGUE-GUARD",
            "PL-ROGUE-PREFIX",
            "AP-ROGUE-ASN",
            "IMPORT-ROGUE-GUARD",
        ]
        for token in forbidden_phase3:
            assert token not in prompts.SYNTHESIS_FIRST_PRINCIPLES_PROMPT
            assert token not in prompts.REPAIR_REFLECTION_PROMPT

    def test_attribution_user_prompt_raw_under_first_principles_vs_guided_rubric(
        self, bench: RouteLLMBenchmark
    ) -> None:
        inc = bench.get_incident("routellm-091")
        env = bench.to_alert_envelope(
            inc, raw_anomaly_score=0.9, conformal_p_value=0.001, is_alert=True
        )

        fp_agent = _make_callable_agent(prompt_mode="first_principles")
        fp_facts = fp_agent._gather_facts(env)
        fp_prompt = fp_agent._attribution_user_prompt(
            env,
            fp_facts["rpki"],
            fp_facts["peering"],
            fp_facts["looking"],
            fp_facts["as_path_edges"],
            peeringdb_hop_profiles=fp_facts["peeringdb_hop_profiles"],
            path_telemetry=fp_facts["path_telemetry"],
            observed_baseline_paths=fp_facts["observed_baseline_paths"],
        )
        assert '"path_telemetry"' not in fp_prompt
        assert '"non_contiguous_repeated_asns"' not in fp_prompt
        assert '"valley_violations"' not in fp_prompt
        assert '"observed_baseline_paths"' in fp_prompt

        gr_agent = _make_callable_agent(prompt_mode="guided_rubric")
        gr_facts = gr_agent._gather_facts(env)
        gr_prompt = gr_agent._attribution_user_prompt(
            env,
            gr_facts["rpki"],
            gr_facts["peering"],
            gr_facts["looking"],
            gr_facts["as_path_edges"],
            peeringdb_hop_profiles=gr_facts["peeringdb_hop_profiles"],
            path_telemetry=gr_facts["path_telemetry"],
            observed_baseline_paths=gr_facts["observed_baseline_paths"],
        )
        assert '"path_telemetry"' in gr_prompt
        assert '"observed_baseline_paths"' in gr_prompt

    def test_phase3_synthesis_prompt_grounded_and_without_canned_templates(
        self,
    ) -> None:
        client = _DummyLocalVLLMClient(
            [
                json.dumps(
                    {
                        "classification": "exact_prefix_hijack",
                        "confidence_score": 0.94,
                        "evidence_summary": "Unauthorized origin AS.",
                        "rationale": "RPKI invalid.",
                    }
                ),
                json.dumps(
                    {
                        "policy_type": "route_map",
                        "intended_action": "drop",
                        "configuration_commands": (
                            "prefix-set PS-HIJACK-TARGET\n"
                            "  198.18.0.0/24\n"
                            "end-set\n"
                            "as-path-set AS-HIJACKER\n"
                            "  originates-from '65999'\n"
                            "end-set\n"
                            "route-policy RP-HIJACK-BLOCK\n"
                            "  if destination in PS-HIJACK-TARGET and as-path in AS-HIJACKER then\n"
                            "    drop\n"
                            "  else\n"
                            "    pass\n"
                            "  endif\n"
                            "end-policy"
                        ),
                    }
                ),
            ]
        )
        llm_agent = _make_vllm_agent(client)
        env = _envelope(
            prefix="198.18.0.0/24", ann=65999, path=[65010, 65999], iid="p3-grounded"
        )
        _, cand, res = llm_agent.triage(env, "enterprise_edge")
        assert cand is not None and res is not None and res.passed is True
        p3_user = client.calls[1]["user"]
        assert "PS-ROGUE-PREFIX" not in p3_user
        assert "APS-ROGUE-ASN" not in p3_user
        assert "RP-ROGUE-GUARD" not in p3_user
        assert "203.0.113.64/26" in p3_user
        assert "RP-IN-ISP1" in p3_user

    def test_benign_route_runs_through_batfish_verifier(
        self,
        agent: TriageAgent,
        bench: RouteLLMBenchmark,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        verify_calls: list[dict[str, Any]] = []
        orig_verify = agent.verifier.verify

        def spy_verify(*args: Any, **kwargs: Any) -> BatfishVerificationResult:
            verify_calls.append(kwargs)
            return orig_verify(*args, **kwargs)

        monkeypatch.setattr(agent.verifier, "verify", spy_verify)
        inc = bench.get_incident("routellm-173")
        env = bench.to_alert_envelope(
            inc, raw_anomaly_score=0.2, conformal_p_value=0.001, is_alert=True
        )
        diag, cand, res = agent.triage(env, "enterprise_edge")
        assert diag is not None and diag.classification == "benign_traffic_engineering"
        assert cand is not None and res is not None and res.passed is True
        assert len(verify_calls) == 1
        assert verify_calls[0].get("expect_benign_allow") is True
