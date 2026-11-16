"""Autonomous agentic BGP triage agent (AI 4015).

:class:`TriageAgent` executes a three-phase closed-loop pipeline per awakened
:class:`~core.schema.AlertEnvelope`:

* **Phase 1 — Event-Gated Dormancy (zero-token boundary).** When ``is_alert`` is
  False, returns immediately without touching any tool or LLM.
* **Phase 2 — Multi-Source Grounding & Attribution.** Unless
  ``prompt_mode="no_tools"``, gathers RPKI, PeeringDB, and Looking-Glass facts
  and constructs a :class:`~core.schema.TriageDiagnosis` using first-principles
  domain prompting (or the requested prompt-mode ablation).
* **Phase 3 — Pre-Commit Simulation & Closed-Loop Self-Repair (K <= 3).** At
  ``k = 0``, the active LLM synthesizes the initial vendor routing policy from
  first principles and topology constraints (never bypassed to templates). If
  Batfish digital-twin verification rejects the candidate, the full
  :class:`~core.schema.BatfishVerificationResult` (traceback, blackholed
  prefixes, collateral blast radius) is fed back to the LLM for iterations
  ``k = 1 .. K``.
"""

from __future__ import annotations

import itertools
import json
import os
import re
import threading
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Literal

import httpx

from agentic_triage.agent import prompts
from agentic_triage.tools import LookingGlassTool, PeeringDBTool, RPKITool
from agentic_triage.verifier import BatfishDigitalTwinVerifier
from agentic_triage.verifier.batfish_verifier import REPAIR_BUDGET, VerificationMode
from core.schema import (
    AlertEnvelope,
    BatfishVerificationResult,
    CandidateMitigation,
    LookingGlassFact,
    PeeringDBFact,
    RPKIValidationFact,
    TriageDiagnosis,
)

try:  # optional .env loader (never fatal)
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover
    load_dotenv = None  # type: ignore[assignment]

PromptMode = Literal["first_principles", "guided_rubric", "no_tools"]
VendorLiteral = Literal["cisco_ios", "cisco_iosxr", "juniper_junos"]
PolicyTypeLiteral = Literal["route_map", "prefix_list", "community_filter"]
ActionLiteral = Literal["drop", "prepend", "set_local_pref", "set_community"]

_CATEGORY_ORDER: tuple[str, ...] = (
    "subprefix_hijack",
    "exact_prefix_hijack",
    "route_leak",
    "as_path_poisoning",
    "benign_traffic_engineering",
)


# --------------------------------------------------------------------------- #
# JSON extraction (robust to reasoning / JunOS braces in surrounding prose)
# --------------------------------------------------------------------------- #
def _extract_balanced_json_candidates(text: str) -> list[str]:
    """Scan ``text`` for string-aware balanced ``{...}`` JSON object substrings."""
    candidates: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        if text[i] == "{":
            depth = 0
            in_str = False
            escape = False
            j = i
            while j < n:
                ch = text[j]
                if in_str:
                    if escape:
                        escape = False
                    elif ch == "\\":
                        escape = True
                    elif ch == '"':
                        in_str = False
                else:
                    if ch == '"':
                        in_str = True
                    elif ch == "{":
                        depth += 1
                    elif ch == "}":
                        depth -= 1
                        if depth == 0:
                            candidates.append(text[i : j + 1])
                            break
                j += 1
        i += 1
    return candidates


def _parse_json_object(
    text: str, preferred_keys: Sequence[str] = ()
) -> dict[str, Any] | None:
    """Extract a valid JSON dict from raw LLM output (handling code fences & prose)."""
    if not text or not text.strip():
        return None

    blocks: list[str] = []
    for m in re.finditer(r"```(?:json)?\s*([\s\S]*?)```", text, re.IGNORECASE):
        blocks.append(m.group(1).strip())
    blocks.append(text)

    parsed_dicts: list[dict[str, Any]] = []
    for block in blocks:
        stripped = block.strip()
        if stripped.startswith("{") and stripped.endswith("}"):
            try:
                obj = json.loads(stripped)
                if isinstance(obj, dict):
                    parsed_dicts.append(obj)
            except json.JSONDecodeError:
                pass
        for cand in _extract_balanced_json_candidates(block):
            try:
                obj = json.loads(cand)
                if isinstance(obj, dict):
                    parsed_dicts.append(obj)
            except json.JSONDecodeError:
                continue

    if not parsed_dicts:
        return None
    if preferred_keys:
        for obj in parsed_dicts:
            if any(k in obj for k in preferred_keys):
                return obj
    return parsed_dicts[-1]


def _normalize_vendor(vendor: str) -> VendorLiteral:
    if vendor == "cisco_ios":
        return "cisco_ios"
    if vendor == "cisco_iosxr":
        return "cisco_iosxr"
    if vendor == "juniper_junos":
        return "juniper_junos"
    raise ValueError(f"unsupported router vendor: {vendor!r}")


# --------------------------------------------------------------------------- #
# Local (on-prem) vLLM client
# --------------------------------------------------------------------------- #
class LocalVLLMClient:
    """OpenAI-compatible client for a locally served HyperQwen/vLLM endpoint.

    Default sampling parameters follow the HyperQwen ``qwen3.8-27b`` Thinking
    Mode specification (``temperature=1.0``, ``top_p=0.95``, ``top_k=20``,
    ``min_p=0.0``) paired with ``reasoning_effort="medium"``, high ``max_tokens``
    (``32768`` within ``MAX_LEN=150000``), and bounded concurrency matching
    ``start_swarm.sh`` (``MAX_SEQS=4``).
    """

    def __init__(
        self,
        base_url: str = "http://localhost:18020/v1",
        model: str = "qwen3.8-27b",
        timeout: float = 300.0,
        reasoning_effort: str | None = "medium",
        top_p: float | None = 0.95,
        top_k: int | None = 20,
        min_p: float | None = 0.0,
        max_concurrency: int = 4,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout = timeout
        self.reasoning_effort = reasoning_effort
        self.top_p = top_p
        self.top_k = top_k
        self.min_p = min_p
        self.max_concurrency = max(1, int(max_concurrency))
        self._sem = threading.BoundedSemaphore(self.max_concurrency)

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
        eff_top_p = self.top_p if top_p is None else top_p
        eff_top_k = self.top_k if top_k is None else top_k
        eff_min_p = self.min_p if min_p is None else min_p
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "max_tokens": max_tokens,
            "temperature": temperature,
        }
        if eff_top_p is not None:
            payload["top_p"] = eff_top_p
        if eff_top_k is not None:
            payload["top_k"] = eff_top_k
        if eff_min_p is not None:
            payload["min_p"] = eff_min_p
        if self.reasoning_effort is not None:
            payload["reasoning_effort"] = self.reasoning_effort

        with self._sem, httpx.Client(timeout=self.timeout) as client:
            resp = client.post(f"{self.base_url}/chat/completions", json=payload)
            resp.raise_for_status()
            data = resp.json()
            choice_obj = data["choices"][0]
            choice = choice_obj["message"]
            finish_reason = choice_obj.get("finish_reason", "")
            reasoning = choice.get("reasoning") or choice.get("reasoning_content") or ""
            content = choice.get("content") or ""
            usage = data.get("usage", {}) or {}
            pt = int(usage.get("prompt_tokens", 0) or 0)
            ct = int(usage.get("completion_tokens", 0) or 0)
            tt = int(usage.get("total_tokens", pt + ct) or (pt + ct))
            return {
                "content": content,
                "reasoning": reasoning,
                "finish_reason": finish_reason,
                "prompt_tokens": pt,
                "completion_tokens": ct,
                "total_tokens": tt,
                "prompt_tokens_estimated": False,
            }

    def chat_batch(
        self,
        requests: Sequence[tuple[str, str]],
        *,
        max_tokens: int = 8192,
        temperature: float = 1.0,
    ) -> list[dict[str, Any]]:
        """Execute ``(system_prompt, user_prompt)`` pairs concurrently up to ``max_concurrency``."""
        if not requests:
            return []
        workers = min(self.max_concurrency, len(requests))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [
                pool.submit(
                    self.chat,
                    sys_p,
                    usr_p,
                    max_tokens=max_tokens,
                    temperature=temperature,
                )
                for sys_p, usr_p in requests
            ]
            return [f.result() for f in futures]


# --------------------------------------------------------------------------- #
# LLM response normalization (raw text, dict, OpenAI, and Anthropic payloads)
# --------------------------------------------------------------------------- #
def _estimate_tokens(text: str) -> int:
    return max(1, len(text) // 4)


def _normalize_llm_response(
    raw: Any,
    system_prompt: str,
    user_prompt: str,
) -> dict[str, Any]:
    """Normalize string, dict, OpenAI, or Anthropic responses into one schema."""
    if isinstance(raw, str):
        pt = _estimate_tokens(system_prompt + user_prompt)
        ct = _estimate_tokens(raw)
        return {
            "content": raw,
            "reasoning": "",
            "finish_reason": "stop",
            "prompt_tokens": pt,
            "completion_tokens": ct,
            "total_tokens": pt + ct,
            "prompt_tokens_estimated": True,
        }

    if isinstance(raw, dict):
        if "choices" in raw and isinstance(raw["choices"], list) and raw["choices"]:
            choice_obj = raw["choices"][0] or {}
            msg = choice_obj.get("message", {}) or {}
            content = str(msg.get("content") or "")
            reasoning = str(
                msg.get("reasoning") or msg.get("reasoning_content") or ""
            ).strip()
            finish_reason = str(choice_obj.get("finish_reason") or "")
            usage = raw.get("usage", {}) or {}
            has_usage = "prompt_tokens" in usage or "completion_tokens" in usage
            pt = int(usage.get("prompt_tokens", 0) or 0)
            ct = int(usage.get("completion_tokens", 0) or 0)
            tt = int(usage.get("total_tokens", pt + ct) or (pt + ct))
            est = not has_usage
            if est:
                pt = _estimate_tokens(system_prompt + user_prompt)
                ct = _estimate_tokens(content)
                tt = pt + ct
            return {
                "content": content,
                "reasoning": reasoning,
                "finish_reason": finish_reason,
                "prompt_tokens": pt,
                "completion_tokens": ct,
                "total_tokens": tt,
                "prompt_tokens_estimated": est,
            }

        content = str(raw.get("content", "") or "")
        reasoning = str(
            raw.get("reasoning") or raw.get("reasoning_content") or ""
        ).strip()
        finish_reason = str(raw.get("finish_reason", "") or "")
        has_usage = "prompt_tokens" in raw or "completion_tokens" in raw
        pt = int(raw.get("prompt_tokens", 0) or 0)
        ct = int(raw.get("completion_tokens", 0) or 0)
        tt = int(raw.get("total_tokens", pt + ct) or (pt + ct))
        est = bool(raw.get("prompt_tokens_estimated", not has_usage))
        if not has_usage:
            pt = _estimate_tokens(system_prompt + user_prompt)
            ct = _estimate_tokens(content)
            tt = pt + ct
        return {
            "content": content,
            "reasoning": reasoning,
            "finish_reason": finish_reason,
            "prompt_tokens": pt,
            "completion_tokens": ct,
            "total_tokens": tt,
            "prompt_tokens_estimated": est,
        }

    # OpenAI ChatCompletion-like response object
    choices = getattr(raw, "choices", None)
    if isinstance(choices, Sequence) and choices:
        choice_obj = choices[0]
        msg = getattr(choice_obj, "message", None)
        content = str(getattr(msg, "content", "") or "")
        reasoning = str(
            getattr(msg, "reasoning", None)
            or getattr(msg, "reasoning_content", None)
            or ""
        ).strip()
        finish_reason = str(getattr(choice_obj, "finish_reason", "") or "")
        usage = getattr(raw, "usage", None)
        pt = int(getattr(usage, "prompt_tokens", 0) or 0)
        ct = int(getattr(usage, "completion_tokens", 0) or 0)
        tt = int(getattr(usage, "total_tokens", pt + ct) or (pt + ct))
        est = usage is None
        if est:
            pt = _estimate_tokens(system_prompt + user_prompt)
            ct = _estimate_tokens(content)
            tt = pt + ct
        return {
            "content": content,
            "reasoning": reasoning,
            "finish_reason": finish_reason,
            "prompt_tokens": pt,
            "completion_tokens": ct,
            "total_tokens": tt,
            "prompt_tokens_estimated": est,
        }

    # Anthropic Message-like response object
    raw_content = getattr(raw, "content", None)
    if raw_content is not None:
        text_parts: list[str] = []
        reasoning_parts: list[str] = []
        if isinstance(raw_content, str):
            text_parts.append(raw_content)
        elif isinstance(raw_content, Sequence):
            for block in raw_content:
                btype = getattr(block, "type", "")
                if btype == "thinking":
                    thinking_txt = getattr(block, "thinking", "") or ""
                    if thinking_txt:
                        reasoning_parts.append(str(thinking_txt))
                else:
                    txt = getattr(block, "text", None)
                    if txt is None and isinstance(block, dict):
                        if block.get("type") == "thinking":
                            if block.get("thinking"):
                                reasoning_parts.append(str(block["thinking"]))
                            continue
                        txt = block.get("text")
                    if txt:
                        text_parts.append(str(txt))
        content = "\n".join(text_parts)
        reasoning = "\n".join(reasoning_parts).strip()
        usage = getattr(raw, "usage", None)
        pt = int(
            getattr(usage, "input_tokens", 0) or getattr(usage, "prompt_tokens", 0) or 0
        )
        ct = int(
            getattr(usage, "output_tokens", 0)
            or getattr(usage, "completion_tokens", 0)
            or 0
        )
        tt = pt + ct
        est = usage is None
        if est:
            pt = _estimate_tokens(system_prompt + user_prompt)
            ct = _estimate_tokens(content)
            tt = pt + ct
        return {
            "content": content,
            "reasoning": reasoning,
            "finish_reason": str(getattr(raw, "stop_reason", "") or ""),
            "prompt_tokens": pt,
            "completion_tokens": ct,
            "total_tokens": tt,
            "prompt_tokens_estimated": est,
        }

    raise TypeError(f"unsupported LLM response object: {type(raw).__name__}")


# --------------------------------------------------------------------------- #
# Telemetry (RQ4: exact token & compute accounting)
# --------------------------------------------------------------------------- #
@dataclass
class AgentTelemetry:
    """Per-incident accounting of LLM, tool, error, and self-repair activity."""

    llm_calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    prompt_tokens_estimated: bool = False
    phase2_prompt_tokens: int = 0
    phase2_completion_tokens: int = 0
    phase2_total_tokens: int = 0
    phase3_prompt_tokens: int = 0
    phase3_completion_tokens: int = 0
    phase3_total_tokens: int = 0
    tool_calls: int = 0
    repair_iterations: int = 0
    zero_token_gate: bool = False
    llm_errors: list[str] = field(default_factory=list)
    parse_errors: list[str] = field(default_factory=list)

    def total_llm_tokens(self) -> int:
        if self.total_tokens > 0:
            return self.total_tokens
        return self.prompt_tokens + self.completion_tokens

    def reset(self) -> None:
        self.llm_calls = 0
        self.prompt_tokens = 0
        self.completion_tokens = 0
        self.total_tokens = 0
        self.prompt_tokens_estimated = False
        self.phase2_prompt_tokens = 0
        self.phase2_completion_tokens = 0
        self.phase2_total_tokens = 0
        self.phase3_prompt_tokens = 0
        self.phase3_completion_tokens = 0
        self.phase3_total_tokens = 0
        self.tool_calls = 0
        self.repair_iterations = 0
        self.zero_token_gate = False
        self.llm_errors.clear()
        self.parse_errors.clear()


# --------------------------------------------------------------------------- #
# The agent
# --------------------------------------------------------------------------- #
class TriageAgent:
    """Autonomous event-gated NetOps triage agent with Batfish self-repair."""

    def __init__(
        self,
        use_live: bool = False,
        provider: str = "groq",
        use_local_vllm: bool = False,
        local_vllm_client: Any | None = None,
        llm_chat_fn: Callable[[str, str], Any] | None = None,
        use_live_tools: bool | None = None,
        use_pybatfish: bool | None = None,
        verifier_mode: VerificationMode | None = None,
        prompt_mode: PromptMode = "first_principles",
        max_repair: int = REPAIR_BUDGET,
        noise_rate: float = 0.0,
        noise_seed: int | None = None,
        roa_dropout_rate: float | None = None,
        env_path: str | None = None,
        batfish_host: str = "127.0.0.1",
        batfish_port: int = 9996,
    ) -> None:
        if provider not in ("groq", "openrouter"):
            raise ValueError(f"unsupported LLM provider: {provider!r}")
        if prompt_mode not in ("first_principles", "guided_rubric", "no_tools"):
            raise ValueError(f"unsupported prompt_mode: {prompt_mode!r}")
        if llm_chat_fn is not None and not callable(llm_chat_fn):
            raise TypeError("llm_chat_fn must be callable when provided")

        self.use_live = bool(use_live)
        self.use_local_vllm = bool(use_local_vllm or local_vllm_client is not None)
        self.local_vllm_client: Any | None = (
            local_vllm_client
            if local_vllm_client is not None
            else (LocalVLLMClient() if self.use_local_vllm else None)
        )
        self.llm_chat_fn = llm_chat_fn
        self.provider = provider
        self.prompt_mode: PromptMode = prompt_mode
        self.max_repair = int(max_repair)

        if not self._in_llm_mode():
            raise RuntimeError(
                "TriageAgent requires an LLM client: pass llm_chat_fn, "
                "local_vllm_client, use_local_vllm=True, or use_live=True."
            )

        self.noise_rate = float(noise_rate)
        self.noise_seed = noise_seed
        self.roa_dropout_rate = roa_dropout_rate

        # Resolve effective verification tier
        if verifier_mode is not None:
            effective_mode: VerificationMode = verifier_mode
            effective_pybatfish = verifier_mode in ("L2", "L1+L2")
        elif use_pybatfish is not None:
            effective_pybatfish = bool(use_pybatfish)
            effective_mode = "L1+L2" if effective_pybatfish else "L1"
        else:
            effective_mode = "L1+L2"
            effective_pybatfish = True

        if load_dotenv is not None:
            load_dotenv(env_path) if env_path else load_dotenv()
        self.groq_key = os.environ.get("GROQ_API_KEY", "")
        self.openrouter_key = os.environ.get("OPENROUTER_API_KEY", "")
        if provider == "groq":
            self.model = os.environ.get("GROQ_MODEL", "llama-3.3-70b-versatile")
        else:
            self.model = os.environ.get(
                "OPENROUTER_MODEL", "meta-llama/llama-3.3-70b-instruct:free"
            )

        effective_live_tools = (
            self.use_live if use_live_tools is None else bool(use_live_tools)
        )
        self.rpki = RPKITool(
            use_live=effective_live_tools,
            noise_rate=self.noise_rate,
            noise_seed=self.noise_seed,
            roa_dropout_rate=self.roa_dropout_rate,
        )
        self.peeringdb = PeeringDBTool(
            use_live=effective_live_tools,
            noise_rate=self.noise_rate,
            noise_seed=self.noise_seed,
        )
        self.looking_glass = LookingGlassTool(
            use_live=effective_live_tools,
            noise_rate=self.noise_rate,
            noise_seed=self.noise_seed,
        )
        self.verifier = BatfishDigitalTwinVerifier(
            use_pybatfish=effective_pybatfish,
            mode=effective_mode,
            host=batfish_host,
            port=batfish_port,
        )

        self.telemetry = AgentTelemetry()
        self._topologies = self.verifier.topologies
        self._last_candidates: list[CandidateMitigation] = []
        self._active_envelope: AlertEnvelope | None = None
        self._active_diagnosis: TriageDiagnosis | None = None
        self._active_facts: dict[str, Any] = {}
        self._active_topology: str = "enterprise_edge"
        self.last_diagnostics: dict[str, Any] = {}

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #
    def triage(
        self,
        envelope: AlertEnvelope,
        topology_name: str = "enterprise_edge",
    ) -> tuple[
        TriageDiagnosis | None,
        CandidateMitigation | None,
        BatfishVerificationResult | None,
    ]:
        """Run the three-phase triage pipeline on an awakened incident."""
        self.telemetry.reset()
        self._last_candidates = []
        self._active_envelope = envelope
        self._active_topology = topology_name
        self.last_diagnostics = {
            "incident_id": envelope.incident_id,
            "prompt_mode": self.prompt_mode,
            "verifier_mode": self.verifier.mode,
            "llm_mode": self._in_llm_mode(),
            "llm_backend": self._llm_backend_name(),
            "noise_rate": self.noise_rate,
            "noise_seed": self.noise_seed,
            "roa_dropout_rate": self.roa_dropout_rate,
            "llm_error": None,
            "parse_error": None,
            "phase2_usage": {
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "total_tokens": 0,
                "prompt_tokens_estimated": False,
            },
            "phase3_iterations": [],
            "first_blast_pct": None,
            "final_blast_pct": None,
            "min_pass_k": None,
        }

        # ---- Phase 1: Event-Gated Dormancy (zero-token boundary) ---- #
        if not envelope.is_alert:
            self.telemetry.zero_token_gate = True
            self.last_diagnostics["status"] = "dormant_zero_token"
            return None, None, None

        # ---- Phase 2: Grounding & Attribution ---- #
        facts = self._gather_facts(envelope)
        self._active_facts = facts
        classified = self._classify(envelope, facts)
        if classified is None:
            self.last_diagnostics["status"] = "phase2_failed"
            return None, None, None
        label, confidence, rationale, evidence_summary = classified
        diagnosis = self._build_diagnosis(
            envelope, facts, label, confidence, rationale, evidence_summary
        )
        self._active_diagnosis = diagnosis

        # ---- Phase 3: Pre-Commit Simulation & Closed-Loop Self-Repair ---- #
        vendor, rogue_prefix, rogue_as = self._topology_context(topology_name, envelope)
        rogue_as_path = list(envelope.as_path) if envelope.as_path else [rogue_as]
        if diagnosis.classification == "benign_traffic_engineering":
            noop_candidate = self._benign_noop_candidate(
                incident_id=envelope.incident_id,
                vendor=vendor,
            )
            final = self.verifier.verify(
                envelope.incident_id,
                noop_candidate,
                topology_name=topology_name,
                rogue_prefix=rogue_prefix,
                rogue_as=rogue_as,
                rogue_as_path=rogue_as_path,
                expect_benign_allow=True,
                repair_iteration=0,
            )
            self._last_candidates.append(noop_candidate)
            self.telemetry.repair_iterations = final.repair_iteration
            self.last_diagnostics["phase3_iterations"] = [
                {
                    "k": final.repair_iteration,
                    "llm_synthesized": False,
                    "benign_noop": True,
                    "error": None,
                    "prompt_tokens": 0,
                    "completion_tokens": 0,
                    "total_tokens": 0,
                    "prompt_tokens_estimated": False,
                    "passed": bool(final.passed),
                    "reachability_preserved": bool(final.reachability_preserved),
                    "loop_free": bool(final.loop_free),
                    "collateral_blast_radius_pct": float(
                        final.collateral_blast_radius_pct
                    ),
                    "blackholed_prefixes": list(final.blackholed_prefixes),
                    "simulation_traceback": final.simulation_traceback,
                    "verifier_mode": self.verifier.mode,
                }
            ]
            self.last_diagnostics["first_blast_pct"] = float(
                final.collateral_blast_radius_pct
            )
            self.last_diagnostics["final_blast_pct"] = float(
                final.collateral_blast_radius_pct
            )
            self.last_diagnostics["min_pass_k"] = 0 if final.passed else None
            self.last_diagnostics["status"] = (
                "verified" if final.passed else "verification_failed"
            )
            if final.passed:
                return diagnosis, noop_candidate, final
            return diagnosis, None, final
        results = self.verifier.verify_and_repair(
            envelope.incident_id,
            self._make_repair_fn(
                vendor,
                rogue_prefix,
                rogue_as,
                topology_name=topology_name,
                envelope=envelope,
                diagnosis=diagnosis,
                rogue_as_path=rogue_as_path,
            ),
            topology_name,
            rogue_prefix=rogue_prefix,
            rogue_as=rogue_as,
            rogue_as_path=rogue_as_path,
            max_iter=self.max_repair,
        )
        final = results[-1]
        self.telemetry.repair_iterations = final.repair_iteration
        final_candidate = self._last_candidates[-1] if self._last_candidates else None

        phase3_iters: list[dict[str, Any]] = self.last_diagnostics.setdefault(
            "phase3_iterations", []
        )
        for idx, res in enumerate(results):
            if idx < len(phase3_iters):
                entry = phase3_iters[idx]
            else:
                entry = {
                    "k": res.repair_iteration,
                    "llm_synthesized": False,
                    "error": None,
                    "prompt_tokens": 0,
                    "completion_tokens": 0,
                    "total_tokens": 0,
                    "prompt_tokens_estimated": False,
                }
                phase3_iters.append(entry)
            entry.update(
                {
                    "passed": bool(res.passed),
                    "reachability_preserved": bool(res.reachability_preserved),
                    "loop_free": bool(res.loop_free),
                    "collateral_blast_radius_pct": float(
                        res.collateral_blast_radius_pct
                    ),
                    "blackholed_prefixes": list(res.blackholed_prefixes),
                    "simulation_traceback": res.simulation_traceback,
                    "verifier_mode": self.verifier.mode,
                }
            )
        self.last_diagnostics["first_blast_pct"] = (
            float(results[0].collateral_blast_radius_pct) if results else None
        )
        self.last_diagnostics["final_blast_pct"] = float(
            final.collateral_blast_radius_pct
        )
        self.last_diagnostics["min_pass_k"] = next(
            (int(r.repair_iteration) for r in results if r.passed), None
        )
        self.last_diagnostics["status"] = (
            "verified" if final.passed else "verification_failed"
        )

        if final.passed:
            return diagnosis, final_candidate, final
        return diagnosis, None, final

    # ------------------------------------------------------------------ #
    # Prompt & Mode Helpers
    # ------------------------------------------------------------------ #
    def _llm_backend_name(self) -> str:
        if self.llm_chat_fn is not None:
            return "callable"
        if self.use_local_vllm:
            return "local_vllm"
        if self.use_live:
            return "live"
        return "unconfigured"

    def _in_llm_mode(self) -> bool:
        return bool(
            self.llm_chat_fn is not None or self.use_local_vllm or self.use_live
        )

    def _invoke_llm(
        self,
        system_prompt: str,
        user_prompt: str,
        *,
        stage: Literal["phase2", "phase3"],
        error_stage: str,
        max_tokens: int = 8192,
        temperature: float = 1.0,
    ) -> tuple[dict[str, Any] | None, str | None, dict[str, Any]]:
        """Dispatch a prompt to the active LLM backend and record usage or errors."""
        empty_usage: dict[str, Any] = {
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "total_tokens": 0,
            "prompt_tokens_estimated": False,
        }
        if not self._in_llm_mode():
            raise RuntimeError(
                "TriageAgent requires an LLM client: pass llm_chat_fn, "
                "local_vllm_client, use_local_vllm=True, or use_live=True."
            )

        if self.llm_chat_fn is not None:
            try:
                raw_resp = self.llm_chat_fn(system_prompt, user_prompt)
                resp = _normalize_llm_response(raw_resp, system_prompt, user_prompt)
            except Exception as exc:  # noqa: BLE001
                err = f"llm_chat_fn request failed: {exc}"
                self._record_llm_error(error_stage, err)
                return None, err, empty_usage
        elif self.use_local_vllm:
            if self.local_vllm_client is None:
                err = "local_vllm_client is None"
                self._record_llm_error(error_stage, err)
                return None, err, empty_usage
            try:
                client = self.local_vllm_client
                chat_attr = getattr(client, "chat", None)
                if callable(chat_attr):
                    raw_resp = chat_attr(
                        system_prompt,
                        user_prompt,
                        max_tokens=max_tokens,
                        temperature=temperature,
                    )
                elif (
                    chat_attr is not None
                    and hasattr(chat_attr, "completions")
                    and callable(getattr(chat_attr.completions, "create", None))
                ):
                    sdk_model = getattr(client, "model", None) or self.model
                    raw_resp = chat_attr.completions.create(
                        model=sdk_model,
                        messages=[
                            {"role": "system", "content": system_prompt},
                            {"role": "user", "content": user_prompt},
                        ],
                        max_tokens=max_tokens,
                        temperature=temperature,
                    )
                elif hasattr(client, "messages") and callable(
                    getattr(client.messages, "create", None)
                ):
                    sdk_model = getattr(client, "model", None) or self.model
                    raw_resp = client.messages.create(
                        model=sdk_model,
                        system=system_prompt,
                        messages=[{"role": "user", "content": user_prompt}],
                        max_tokens=max_tokens,
                        temperature=temperature,
                    )
                else:
                    raise TypeError(
                        f"Unsupported local_vllm_client interface: {type(client).__name__}"
                    )
                resp = _normalize_llm_response(raw_resp, system_prompt, user_prompt)
            except Exception as exc:  # noqa: BLE001
                err = f"local vLLM request failed: {exc}"
                self._record_llm_error(error_stage, err)
                return None, err, empty_usage
        else:
            text, (pt, ct, tt, est) = self._llm_chat(system_prompt, user_prompt)
            if text is None:
                err = (
                    self.last_diagnostics.get("llm_error") or "live LLM request failed"
                )
                return None, str(err), empty_usage
            resp = {
                "content": text,
                "reasoning": "",
                "finish_reason": "",
                "prompt_tokens": pt,
                "completion_tokens": ct,
                "total_tokens": tt,
                "prompt_tokens_estimated": est,
            }

        usage_meta = self._record_usage(
            int(resp.get("prompt_tokens", 0)),
            int(resp.get("completion_tokens", 0)),
            resp.get("total_tokens"),
            bool(resp.get("prompt_tokens_estimated", False)),
            stage=stage,
        )
        return resp, None, usage_meta

    def _classification_system_prompt(self) -> str:
        if self.prompt_mode == "guided_rubric":
            return prompts.GUIDED_RUBRIC_PROMPT
        if self.prompt_mode == "no_tools":
            return prompts.NO_TOOL_PROMPT
        return prompts.FIRST_PRINCIPLES_PROMPT

    def _record_usage(
        self,
        pt: int,
        ct: int,
        tt: int | None,
        estimated: bool,
        *,
        stage: Literal["phase2", "phase3"] | None = None,
    ) -> dict[str, Any]:
        ipt = int(pt)
        ict = int(ct)
        effective_tt = int(tt) if tt and int(tt) > 0 else (ipt + ict)
        self.telemetry.llm_calls += 1
        self.telemetry.prompt_tokens += ipt
        self.telemetry.completion_tokens += ict
        self.telemetry.total_tokens += effective_tt
        if estimated:
            self.telemetry.prompt_tokens_estimated = True
        if stage == "phase2":
            self.telemetry.phase2_prompt_tokens += ipt
            self.telemetry.phase2_completion_tokens += ict
            self.telemetry.phase2_total_tokens += effective_tt
            self.last_diagnostics["phase2_usage"] = {
                "prompt_tokens": self.telemetry.phase2_prompt_tokens,
                "completion_tokens": self.telemetry.phase2_completion_tokens,
                "total_tokens": self.telemetry.phase2_total_tokens,
                "prompt_tokens_estimated": bool(estimated),
            }
        elif stage == "phase3":
            self.telemetry.phase3_prompt_tokens += ipt
            self.telemetry.phase3_completion_tokens += ict
            self.telemetry.phase3_total_tokens += effective_tt
        return {
            "prompt_tokens": ipt,
            "completion_tokens": ict,
            "total_tokens": effective_tt,
            "prompt_tokens_estimated": bool(estimated),
        }

    def _record_llm_error(self, stage: str, msg: str) -> None:
        entry = f"[{stage}] {msg}"
        self.telemetry.llm_errors.append(entry)
        self.last_diagnostics["llm_error"] = entry

    def _record_parse_error(self, stage: str, msg: str) -> None:
        entry = f"[{stage}] {msg}"
        self.telemetry.parse_errors.append(entry)
        self.last_diagnostics["parse_error"] = entry

    @staticmethod
    def _collapse_as_path(path: Sequence[int]) -> list[int]:
        """Collapse consecutive duplicate ASNs (TE prepends) while preserving order."""
        collapsed: list[int] = []
        for asn in path:
            iasn = int(asn)
            if not collapsed or collapsed[-1] != iasn:
                collapsed.append(iasn)
        return collapsed

    def _benign_noop_candidate(
        self,
        *,
        incident_id: str,
        vendor: VendorLiteral,
    ) -> CandidateMitigation:
        """Emit a canonical vendor no-op permit policy for benign incidents."""
        if vendor == "cisco_iosxr":
            commands = "route-policy RP-ROGUE-GUARD\n  pass\nend-policy"
        elif vendor == "juniper_junos":
            commands = (
                "policy-options {\n"
                "    policy-statement PS-ROGUE-GUARD {\n"
                "        term allow-all {\n"
                "            then accept;\n"
                "        }\n"
                "    }\n"
                "}"
            )
        else:
            commands = "route-map RM-ROGUE-GUARD permit 10"
        return CandidateMitigation(
            incident_id=incident_id,
            vendor=vendor,
            policy_type="route_map",
            configuration_commands=commands,
            intended_action="set_local_pref",
        )

    def _compute_path_telemetry(
        self,
        envelope: AlertEnvelope,
        path: Sequence[int],
        as_path_edges: Sequence[tuple[int, int, str]],
        looking: LookingGlassFact,
    ) -> dict[str, Any]:
        """Compute purely structural AS-PATH and baseline-RIB comparison descriptors."""
        collapsed = self._collapse_as_path(path)
        consecutive_preps = sorted(
            {
                int(path[i])
                for i in range(len(path) - 1)
                if int(path[i]) == int(path[i + 1])
            }
        )
        counts: dict[int, int] = {}
        for asn in collapsed:
            counts[asn] = counts.get(asn, 0) + 1
        non_contiguous_repeats = sorted(asn for asn, cnt in counts.items() if cnt > 1)

        non_self_edges = [
            (int(u), int(v), str(rel))
            for u, v, rel in as_path_edges
            if int(u) != int(v)
        ]
        valley_violations: list[dict[str, Any]] = []
        for (u, v1, rel1), (v2, w, rel2) in itertools.pairwise(non_self_edges):
            if v1 == v2 and rel1 in {"p2c", "p2p"} and rel2 in {"c2p", "p2p"}:
                valley_violations.append(
                    {
                        "hop_from": u,
                        "via_as": v1,
                        "hop_to": w,
                        "rel_in": rel1,
                        "rel_out": rel2,
                        "pattern": f"{rel1} -> {rel2}",
                    }
                )

        origin = int(envelope.announced_origin_as)
        rib_origin_match = bool(
            looking.exact_prefix_seen and origin in looking.observed_origin_asns
        )

        rib_path_match = False
        baseline_fn = getattr(self.looking_glass, "observed_baseline_paths", None)
        if (
            callable(baseline_fn)
            and looking.exact_prefix_seen
            and looking.observed_origin_asns
        ):
            collapsed_baselines = {
                tuple(self._collapse_as_path(bp))
                for bp in baseline_fn(envelope.target_prefix, lg_fact=looking)
                if bp
            }
            rib_path_match = tuple(collapsed) in collapsed_baselines

        return {
            "collapsed_as_path": collapsed,
            "non_contiguous_repeated_asns": non_contiguous_repeats,
            "consecutive_prepend_asns": consecutive_preps,
            "valley_violations": valley_violations,
            "rib_origin_match": rib_origin_match,
            "rib_path_match": rib_path_match,
        }

    # ------------------------------------------------------------------ #
    # Phase 2 — Grounding & Attribution
    # ------------------------------------------------------------------ #
    def _gather_facts(self, envelope: AlertEnvelope) -> dict[str, Any]:
        if self.prompt_mode == "no_tools":
            return {}
        path = [int(a) for a in envelope.as_path]
        origin = int(envelope.announced_origin_as)
        upstream_peer: int | None = next(
            (a for a in reversed(path[:-1]) if a != origin),
            path[-2] if len(path) >= 2 else None,
        )

        rpki = self.rpki.validate(envelope.target_prefix, origin)
        self.telemetry.tool_calls += 1

        peering = self.peeringdb.query(origin, peer_asn=upstream_peer)
        hop_profiles: dict[str, dict[str, Any]] = {}
        for hop_asn in dict.fromkeys(path):
            hop_fact = peering if hop_asn == origin else self.peeringdb.query(hop_asn)
            hop_profiles[str(hop_asn)] = {
                "name": hop_fact.name,
                "info_type": hop_fact.info_type,
                "policy_general": hop_fact.policy_general,
                "ix_count": getattr(hop_fact, "ix_count", None),
                "fac_count": getattr(hop_fact, "fac_count", None),
            }
        as_path_edges: list[tuple[int, int, str]] = [
            (
                path[idx],
                path[idx - 1],
                self.peeringdb.relationship_with(path[idx], path[idx - 1]),
            )
            for idx in range(len(path) - 1, 0, -1)
        ]
        self.telemetry.tool_calls += 1

        looking = self.looking_glass.query(envelope.target_prefix, as_path=path)
        self.telemetry.tool_calls += 1

        baseline_fn = getattr(self.looking_glass, "observed_baseline_paths", None)
        observed_baseline_paths: list[list[int]] = (
            [
                [int(a) for a in bp]
                for bp in baseline_fn(envelope.target_prefix, lg_fact=looking)
                if bp
            ]
            if callable(baseline_fn)
            else []
        )

        path_telemetry = self._compute_path_telemetry(
            envelope, path, as_path_edges, looking
        )

        return {
            "rpki": rpki,
            "peering": peering,
            "looking": looking,
            "observed_baseline_paths": observed_baseline_paths,
            "as_path_edges": as_path_edges,
            "peeringdb_hop_profiles": hop_profiles,
            "path_telemetry": path_telemetry,
        }

    def _classify(
        self, envelope: AlertEnvelope, facts: dict[str, Any]
    ) -> tuple[str, float, str, str] | None:
        if not self._in_llm_mode():
            raise RuntimeError(
                "TriageAgent requires an LLM client: pass llm_chat_fn, "
                "local_vllm_client, use_local_vllm=True, or use_live=True."
            )
        return self._classify_via_llm(envelope, facts)

    def _attribution_user_prompt(
        self,
        envelope: AlertEnvelope,
        rpki: RPKIValidationFact | None,
        peering: PeeringDBFact | None,
        looking: LookingGlassFact | None,
        as_path_edges: Sequence[tuple[int, int, str]] | None = None,
        peeringdb_hop_profiles: dict[str, dict[str, Any]] | None = None,
        path_telemetry: dict[str, Any] | None = None,
        observed_baseline_paths: Sequence[Sequence[int]] | None = None,
    ) -> str:
        """Build the Phase-2 attribution user message from AlertEnvelope and tool facts."""
        payload: dict[str, Any] = {
            "incident_id": envelope.incident_id,
            "timestamp": envelope.timestamp,
            "target_prefix": envelope.target_prefix,
            "announced_origin_as": envelope.announced_origin_as,
            "as_path": envelope.as_path,
            "collector": envelope.collector,
            "raw_anomaly_score": envelope.raw_anomaly_score,
            "conformal_p_value": envelope.conformal_p_value,
            "fdr_threshold": envelope.fdr_threshold,
        }
        if rpki is not None and peering is not None and looking is not None:
            payload["rpki"] = rpki.model_dump()
            payload["peeringdb"] = peering.model_dump()
            if peeringdb_hop_profiles is not None:
                payload["peeringdb_hop_profiles"] = peeringdb_hop_profiles
            if as_path_edges is not None:
                payload["as_path_edges_origin_to_collector"] = [
                    {
                        "sender_as": int(s),
                        "receiver_as": int(r),
                        "relationship": str(rel),
                    }
                    for s, r, rel in as_path_edges
                ]
            lg_payload = looking.model_dump()
            if observed_baseline_paths is not None:
                lg_payload["observed_baseline_paths"] = [
                    [int(a) for a in bp] for bp in observed_baseline_paths
                ]
            payload["looking_glass"] = lg_payload
            # Condition A (first_principles) receives ONLY raw tool facts;
            # pre-computed path_telemetry flags remain exclusive to Condition B (guided_rubric).
            if self.prompt_mode == "guided_rubric" and path_telemetry is not None:
                payload["path_telemetry"] = path_telemetry

        return (
            "Incident Telemetry & Grounding Facts:\n"
            + json.dumps(payload, indent=2)
            + "\n\nRespond with STRICT JSON only."
        )

    def _classify_via_llm(
        self,
        envelope: AlertEnvelope,
        facts: dict[str, Any],
    ) -> tuple[str, float, str, str] | None:
        rpki = facts.get("rpki")
        peering = facts.get("peering")
        looking = facts.get("looking")
        as_path_edges = facts.get("as_path_edges")
        peeringdb_hop_profiles = facts.get("peeringdb_hop_profiles")
        observed_baseline_paths = facts.get("observed_baseline_paths")
        path_telemetry = (
            facts.get("path_telemetry") if self.prompt_mode == "guided_rubric" else None
        )
        system_prompt = self._classification_system_prompt()
        user_prompt = self._attribution_user_prompt(
            envelope,
            rpki,
            peering,
            looking,
            as_path_edges,
            peeringdb_hop_profiles=peeringdb_hop_profiles,
            path_telemetry=path_telemetry,
            observed_baseline_paths=observed_baseline_paths,
        )

        resp, _err, _usage = self._invoke_llm(
            system_prompt,
            user_prompt,
            stage="phase2",
            error_stage="phase2",
            max_tokens=8192,
            temperature=1.0,
        )
        if resp is None:
            return None

        content = str(resp.get("content", "") or "")
        reasoning = str(resp.get("reasoning", "") or "").strip()
        finish_reason = str(resp.get("finish_reason", "") or "")

        parsed = _parse_json_object(content, preferred_keys=("classification",))
        if parsed is None:
            self._record_parse_error(
                "phase2",
                f"could not parse JSON classification (finish_reason={finish_reason!r}): {content[:240]!r}",
            )
            return None

        label = parsed.get("classification")
        if label not in _CATEGORY_ORDER:
            self._record_parse_error(
                "phase2", f"invalid classification label: {label!r}"
            )
            return None

        raw_conf = parsed.get("confidence_score", parsed.get("confidence", 0.5))
        try:
            confidence = max(0.0, min(1.0, float(raw_conf)))
        except (TypeError, ValueError):
            confidence = 0.5

        rationale = str(parsed.get("rationale", "") or "").strip()
        if reasoning:
            rationale = (
                f"{rationale} [LLM reasoning: {reasoning[:800]}]"
                if rationale
                else f"[LLM reasoning: {reasoning[:800]}]"
            )
        if not rationale:
            rationale = f"Classified as {label} with confidence {confidence:.3f}."

        evidence_summary = str(parsed.get("evidence_summary", "") or "").strip()
        if not evidence_summary:
            if rpki is not None and looking is not None:
                evidence_summary = (
                    f"RPKI={rpki.status}; announced AS{envelope.announced_origin_as} "
                    f"vs authorized AS{rpki.authorized_asn}; visibility "
                    f"{looking.visibility_percentage}%."
                )
            else:
                evidence_summary = (
                    f"Telemetry-only (no_tools): prefix={envelope.target_prefix}, "
                    f"origin=AS{envelope.announced_origin_as}, path={envelope.as_path}."
                )

        return label, round(confidence, 3), rationale, evidence_summary

    def _llm_chat(
        self,
        system: str,
        user: str,
        max_attempts: int = 3,
        max_tokens: int = 4096,
        temperature: float = 0.0,
    ) -> tuple[str | None, tuple[int, int, int, bool]]:
        """Resilient httpx chat-completion call (Groq / OpenRouter)."""
        if self.provider == "groq":
            if not self.groq_key:
                self._record_llm_error("chat", "GROQ_API_KEY missing in environment")
                return None, (0, 0, 0, False)
            url = "https://api.groq.com/openai/v1/chat/completions"
            headers = {
                "Authorization": f"Bearer {self.groq_key}",
                "Content-Type": "application/json",
            }
        else:
            if not self.openrouter_key:
                self._record_llm_error(
                    "chat", "OPENROUTER_API_KEY missing in environment"
                )
                return None, (0, 0, 0, False)
            url = "https://openrouter.ai/api/v1/chat/completions"
            headers = {
                "Authorization": f"Bearer {self.openrouter_key}",
                "Content-Type": "application/json",
                "HTTP-Referer": "https://routeaegis.local",
                "X-Title": "RouteAegis Triage",
            }

        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "max_tokens": max_tokens,
            "temperature": temperature,
        }
        last_exc: Exception | None = None
        for _ in range(max_attempts):
            try:
                with httpx.Client(timeout=60.0) as client:
                    resp = client.post(url, json=payload, headers=headers)
                    resp.raise_for_status()
                    data = resp.json()
                text = data["choices"][0]["message"]["content"]
                usage = data.get("usage", {}) or {}
                pt = int(usage.get("prompt_tokens", 0) or 0)
                ct = int(usage.get("completion_tokens", 0) or 0)
                tt = int(usage.get("total_tokens", pt + ct) or (pt + ct))
                return text, (pt, ct, tt, False)
            except Exception as exc:  # noqa: BLE001
                last_exc = exc
                continue
        self._record_llm_error(
            "chat",
            f"{self.provider} call failed after {max_attempts} attempts: {last_exc}",
        )
        return None, (0, 0, 0, False)

    def _build_diagnosis(
        self,
        envelope: AlertEnvelope,
        facts: dict[str, Any],
        label: str,
        confidence: float,
        rationale: str,
        evidence_summary: str,
    ) -> TriageDiagnosis:
        if facts:
            rpki: RPKIValidationFact = facts["rpki"]
            peering: PeeringDBFact = facts["peering"]
            looking: LookingGlassFact = facts["looking"]
            facts_consulted: dict[str, Any] = {
                "rpki": rpki.model_dump(),
                "peeringdb": peering.model_dump(),
                "looking_glass": looking.model_dump(),
            }
            if "peeringdb_hop_profiles" in facts:
                facts_consulted["peeringdb_hop_profiles"] = facts[
                    "peeringdb_hop_profiles"
                ]
            if "path_telemetry" in facts:
                facts_consulted["path_telemetry"] = facts["path_telemetry"]
            if "as_path_edges" in facts:
                facts_consulted["as_path_edges_origin_to_collector"] = [
                    {
                        "sender_as": int(s),
                        "receiver_as": int(r),
                        "relationship": str(rel),
                    }
                    for s, r, rel in facts["as_path_edges"]
                ]
        else:
            facts_consulted = {"mode": "no_tools"}
        return TriageDiagnosis(
            incident_id=envelope.incident_id,
            classification=label,  # type: ignore[arg-type]
            confidence_score=confidence,
            evidence_summary=evidence_summary,
            facts_consulted=facts_consulted,
            rationale=rationale,
        )

    # ------------------------------------------------------------------ #
    # Phase 3 — Closed-Loop LLM Synthesis & Repair
    # ------------------------------------------------------------------ #
    def _topology_context(
        self, topology_name: str, envelope: AlertEnvelope
    ) -> tuple[VendorLiteral, str, int]:
        manifest = self._topologies.load_manifest()
        topo = manifest["topologies"][topology_name]
        vendor = _normalize_vendor(topo["vendor"])
        guards = manifest.get("victim_guard_prefixes", [])
        rogue_prefix = envelope.target_prefix.strip() if envelope.target_prefix else ""
        if not rogue_prefix:
            rogue_prefix = guards[0] if guards else "0.0.0.0/0"
        return vendor, rogue_prefix, envelope.announced_origin_as

    def _make_repair_fn(
        self,
        vendor: str,
        rogue_prefix: str,
        rogue_as: int,
        *,
        topology_name: str | None = None,
        envelope: AlertEnvelope | None = None,
        diagnosis: TriageDiagnosis | None = None,
        rogue_as_path: list[int] | None = None,
    ) -> Callable[[int, BatfishVerificationResult | None], CandidateMitigation]:
        """Build the closed-loop synthesis/repair callback for ``verify_and_repair``."""
        norm_vendor = _normalize_vendor(vendor)
        active_env = envelope or self._active_envelope
        active_diag = diagnosis or self._active_diagnosis
        active_topo = topology_name or self._active_topology
        effective_path = (
            list(rogue_as_path)
            if rogue_as_path
            else (
                list(active_env.as_path)
                if active_env and active_env.as_path
                else [rogue_as]
            )
        )
        incident_id = active_env.incident_id if active_env else f"triage-{rogue_as}"

        def repair_fn(
            k: int,
            prev: BatfishVerificationResult | None,
        ) -> CandidateMitigation:
            if not self._in_llm_mode():
                raise RuntimeError(
                    "TriageAgent requires an LLM client: pass llm_chat_fn, "
                    "local_vllm_client, use_local_vllm=True, or use_live=True."
                )

            prev_cfg = (
                self._last_candidates[-1].configuration_commands
                if self._last_candidates
                else None
            )

            # Always invoke LLM at k=0 AND k=1..max_repair (never bypass k=0 to templates).
            llm_candidate, err_msg, iter_usage = self._synthesize_llm(
                incident_id=incident_id,
                topology_name=active_topo,
                vendor=norm_vendor,
                rogue_prefix=rogue_prefix,
                rogue_as=rogue_as,
                rogue_as_path=effective_path,
                diagnosis=active_diag,
                prev_result=prev,
                prev_commands=prev_cfg,
                iteration=k,
            )
            self.last_diagnostics.setdefault("phase3_iterations", []).append(
                {
                    "k": k,
                    "llm_synthesized": llm_candidate is not None,
                    "error": err_msg,
                    **iter_usage,
                }
            )
            if llm_candidate is not None:
                self._last_candidates.append(llm_candidate)
                return llm_candidate

            # Emit an explicit error marker (rejected by L1 prefilter without faking success).
            failed_stub = CandidateMitigation(
                incident_id=incident_id,
                vendor=norm_vendor,
                policy_type="route_map",
                configuration_commands=f"! LLM_SYNTHESIS_ERROR(k={k}): {err_msg or 'unknown failure'}",
                intended_action="drop",
            )
            self._last_candidates.append(failed_stub)
            return failed_stub

        return repair_fn

    def _baseline_router_context(self, topology_name: str) -> dict[str, Any]:
        """Extract neutral baseline router metadata (C0) from topologies manifest."""
        manifest = self._topologies.load_manifest()
        topo = manifest.get("topologies", {}).get(topology_name, {})
        bgp_meta = topo.get("bgp", {})
        neighbors = [
            {
                "interface": iface.get("name"),
                "local_ip": iface.get("ip"),
                "peer_ip": iface.get("peer_ip"),
                "peer_asn": iface.get("peer_asn"),
                "description": iface.get("description"),
            }
            for iface in topo.get("interfaces", [])
            if iface.get("peer_asn") is not None
        ]
        vendor_str = _normalize_vendor(str(topo.get("vendor", "cisco_iosxr")))
        if vendor_str == "cisco_iosxr":
            rp_all = list(bgp_meta.get("route_policies", []))
            inbound_policies = [p for p in rp_all if "-IN-" in p]
            outbound_policies = [p for p in rp_all if "-OUT-" in p]
            named_sets: dict[str, Any] = {
                "prefix_sets": list(bgp_meta.get("prefix_sets", [])),
                "as_path_sets": list(bgp_meta.get("as_path_sets", [])),
                "community_sets": list(bgp_meta.get("community_sets", [])),
            }
        else:
            ps_all = list(bgp_meta.get("policy_statements", []))
            inbound_policies = [p for p in ps_all if p.startswith("IMPORT-")]
            outbound_policies = [p for p in ps_all if p.startswith("EXPORT-")]
            named_sets = {
                "prefix_lists": list(bgp_meta.get("prefix_lists", [])),
                "groups": list(bgp_meta.get("groups", [])),
            }

        legit_prefixes = list(
            manifest.get("legitimate_prefix_sets", {}).get(topology_name, [])
        )
        return {
            "name": topology_name,
            "hostname": topo.get("hostname", ""),
            "vendor": vendor_str,
            "local_asn": topo.get("asn"),
            "role": topo.get("role", ""),
            "bgp_neighbors": neighbors,
            "existing_inbound_policies": inbound_policies,
            "existing_outbound_policies": outbound_policies,
            "existing_policy_objects": named_sets,
            "protected_customer_prefixes": legit_prefixes,
        }

    def _synthesize_llm(
        self,
        *,
        incident_id: str,
        topology_name: str,
        vendor: VendorLiteral,
        rogue_prefix: str,
        rogue_as: int,
        rogue_as_path: Sequence[int],
        diagnosis: TriageDiagnosis | None,
        prev_result: BatfishVerificationResult | None,
        prev_commands: str | None,
        iteration: int,
    ) -> tuple[CandidateMitigation | None, str | None, dict[str, Any]]:
        """Synthesize initial (k=0) or repaired (k>=1) vendor policy using active LLM."""
        router_ctx = self._baseline_router_context(topology_name)

        context_payload: dict[str, Any] = {
            "iteration": iteration,
            "incident_id": incident_id,
            "baseline_router": router_ctx,
            "incident_route": {
                "target_prefix": rogue_prefix,
                "announced_origin_as": rogue_as,
                "observed_as_path": list(rogue_as_path),
            },
            "diagnosis": {
                "classification": diagnosis.classification if diagnosis else "unknown",
                "confidence_score": diagnosis.confidence_score if diagnosis else None,
                "evidence_summary": diagnosis.evidence_summary if diagnosis else None,
            },
        }

        in_pols = (
            ", ".join(router_ctx["existing_inbound_policies"]) or "inbound BGP policies"
        )
        protected = ", ".join(router_ctx["protected_customer_prefixes"])
        if vendor == "cisco_iosxr":
            attachment_hint = (
                f"Baseline IOS-XR node {router_ctx['hostname']} (local AS{router_ctx['local_asn']}) "
                f"already attaches inbound route-policies [{in_pols}] on BGP uplinks "
                f"(including own-AS loop protection AS-OWN-LOOP and protected customer prefixes [{protected}]). "
                "Emit ONLY standalone IOS-XR RPL sets (`prefix-set`, `as-path-set`, `community-set`) "
                "and a standalone `route-policy` guard definition (do NOT emit `router bgp` stanzas); "
                "the digital-twin harness attaches your guard ahead of the baseline inbound policy body. "
                "Filter conjunctively on the incident prefix and the anomalous origin/transit/poisoned AS-PATH "
                "signature so authorized alternate paths for the same prefix continue to pass."
            )
        elif vendor == "juniper_junos":
            attachment_hint = (
                f"Baseline JunOS node {router_ctx['hostname']} (local AS{router_ctx['local_asn']}) "
                f"already attaches inbound policy-statements [{in_pols}] under `protocols bgp` "
                f"(protecting customer prefixes [{protected}]). "
                "Emit ONLY a standalone `policy-options { ... }` hierarchy (do NOT redefine `protocols bgp`); "
                "the digital-twin harness chains your guard policy ahead of the baseline inbound policies. "
                "Remember JunOS default-reject: include a final permissive `term` (`then accept;` or `then next policy;`) "
                "so legitimate sibling and customer routes are preserved."
            )
        else:
            attachment_hint = f"Target vendor is {vendor}; preserve all protected customer and sibling prefixes."

        system_prompt = prompts.SYNTHESIS_FIRST_PRINCIPLES_PROMPT
        if prev_result is not None and iteration > 0:
            system_prompt = system_prompt + "\n\n" + prompts.REPAIR_REFLECTION_PROMPT
            user_prompt = (
                "Context:\n"
                + json.dumps(context_payload, indent=2)
                + f"\n\nTopology note: {attachment_hint}\n\n"
                + "Previous Candidate Configuration (FAILED):\n"
                + f"```\n{prev_commands or ''}\n```\n\n"
                + "Batfish Verification Result (E_k):\n"
                + json.dumps(prev_result.model_dump(), indent=2)
                + "\n\nRepair the policy to pass V(C0 + delta_C) with zero collateral blackholes and full loop freedom. "
                "Respond with STRICT JSON only."
            )
        else:
            user_prompt = (
                "Context:\n"
                + json.dumps(context_payload, indent=2)
                + f"\n\nTopology note: {attachment_hint}\n\n"
                + "Synthesize a minimal, surgical vendor mitigation configuration for iteration k=0. "
                "Respond with STRICT JSON only."
            )

        resp, err, usage_meta = self._invoke_llm(
            system_prompt,
            user_prompt,
            stage="phase3",
            error_stage=f"phase3_k{iteration}",
            max_tokens=8192,
            temperature=1.0,
        )
        if resp is None:
            return None, err, usage_meta

        content = str(resp.get("content", "") or "")
        finish_reason = str(resp.get("finish_reason", "") or "")

        parsed = _parse_json_object(content, preferred_keys=("configuration_commands",))
        if parsed is None:
            err = f"unparseable JSON synthesis response (finish_reason={finish_reason!r}): {content[:240]!r}"
            self._record_parse_error(f"phase3_k{iteration}", err)
            return None, err, usage_meta

        cfg = str(parsed.get("configuration_commands", "") or "").strip()
        if not cfg:
            err = "empty configuration_commands in LLM JSON response"
            self._record_parse_error(f"phase3_k{iteration}", err)
            return None, err, usage_meta

        raw_policy_type = str(parsed.get("policy_type", "route_map"))
        policy_type: PolicyTypeLiteral = (
            raw_policy_type  # type: ignore[assignment]
            if raw_policy_type in ("route_map", "prefix_list", "community_filter")
            else "route_map"
        )
        raw_action = str(parsed.get("intended_action", "drop"))
        intended_action: ActionLiteral = (
            raw_action  # type: ignore[assignment]
            if raw_action in ("drop", "prepend", "set_local_pref", "set_community")
            else "drop"
        )

        # Strictly preserve topology vendor (never silently coerce juniper_junos -> cisco_ios).
        return (
            CandidateMitigation(
                incident_id=incident_id,
                vendor=vendor,
                policy_type=policy_type,
                configuration_commands=cfg,
                intended_action=intended_action,
            ),
            None,
            usage_meta,
        )
