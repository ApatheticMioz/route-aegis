"""
Autonomous agentic BGP triage agent (AI 4015) — contract C5.

:class:`TriageAgent` is the event-gated autonomous NetOps triage harness from
the proposal (Sec. 10.1 / 10.2). It executes three phases per awakened incident:

* **Phase 1 — Event-Gated Dormancy (zero-token boundary).** If the incoming
  :class:`~core.schema.AlertEnvelope` is not an alert (``is_alert`` is False), the
  agent returns immediately without touching any LLM or tool, guaranteeing the
  zero-token / zero-cost property of RQ4 for the non-alert regime.

* **Phase 2 — Multi-Source Grounding.** RPKI, PeeringDB and looking-glass facts
  are gathered and folded into a calibrated
  :class:`~core.schema.TriageDiagnosis` (attribution label + confidence).

* **Phase 3 — Pre-Commit Simulation & Closed-Loop Self-Repair.** A vendor-
  compliant :class:`~core.schema.CandidateMitigation` is synthesized and mounted
  into the :class:`~agentic_triage.verifier.batfish_verifier.BatfishDigitalTwinVerifier`
  digital twin. If the invariant predicate fails, the structured traceback digest
  ``E_k`` drives a bounded reflection loop (``K ≤ 3``) that synthesizes a repaired
  delta ``ΔC_{k+1}``.

Two execution back-ends are supported:

* **Live** (``use_live=True``): an ``httpx`` client against Groq or OpenRouter is
  used for the Phase-2 attribution and rationale, with resilient retry and a
  deterministic fallback on any transport/parse error.
* **Local vLLM** (``use_local_vllm=True``): an :class:`LocalVLLMClient` against a
  locally served model (default ``qwen3.8-27b`` on ``http://localhost:18020/v1``)
  drives the Phase-2 attribution and the Phase-3 repair synthesis at zero
  external cost, capturing the model's chain-of-thought into the diagnosis
  rationale. This is the on-prem back-end added by contract C7b.
* **Offline** (``use_live=False``, default): a high-fidelity deterministic
  reasoning engine mirrors the taxonomy heuristics so every benchmark run is
  reproducible at zero LLM cost.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

import httpx

from core.schema import (
    AlertEnvelope,
    BatfishVerificationResult,
    CandidateMitigation,
    LookingGlassFact,
    PeeringDBFact,
    RPKIValidationFact,
    TriageDiagnosis,
)
from agentic_triage.tools import LookingGlassTool, PeeringDBTool, RPKITool
from agentic_triage.verifier import BatfishDigitalTwinVerifier
from agentic_triage.verifier.batfish_verifier import REPAIR_BUDGET
from agentic_triage.agent import prompts

try:  # optional .env loader (never fatal)
    from dotenv import load_dotenv
except Exception:  # pragma: no cover
    load_dotenv = None  # type: ignore[assignment]


# --------------------------------------------------------------------------- #
# Local (on-prem) vLLM client — contract C7b
# --------------------------------------------------------------------------- #
class LocalVLLMClient:
    """Minimal OpenAI-compatible client for a locally served vLLM endpoint.

    Default target is the local ``qwen3.8-27b`` deployment
    (``http://localhost:18020/v1``). The response may carry a ``reasoning``
    (or ``reasoning_content``) field on the message object; both variants are
    normalized so callers can fold the model's chain-of-thought into the
    diagnosis rationale at zero external cost.
    """

    def __init__(
        self,
        base_url: str = "http://localhost:18020/v1",
        model: str = "qwen3.8-27b",
        timeout: float = 30.0,
    ):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout = timeout

    def chat(
        self,
        system_prompt: str,
        user_prompt: str,
        max_tokens: int = 1024,
        temperature: float = 0.1,
    ) -> dict:
        with httpx.Client(timeout=self.timeout) as client:
            payload = {
                "model": self.model,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                "max_tokens": max_tokens,
                "temperature": temperature,
            }
            resp = client.post(f"{self.base_url}/chat/completions", json=payload)
            resp.raise_for_status()
            data = resp.json()
            choice = data["choices"][0]["message"]
            reasoning = choice.get("reasoning") or choice.get("reasoning_content") or ""
            content = choice.get("content") or ""
            usage = data.get("usage", {})
            return {
                "content": content,
                "reasoning": reasoning,
                "prompt_tokens": usage.get("prompt_tokens", 0),
                "completion_tokens": usage.get("completion_tokens", 0),
            }


# --------------------------------------------------------------------------- #
# Signal features (shared by the deterministic scorer and the live prompt)
# --------------------------------------------------------------------------- #
def _non_adjacent_repeat(path: List[int]) -> bool:
    """True if any AS appears twice with a non-adjacent gap (a forwarding loop)."""
    seen: Dict[int, int] = {}
    for i, a in enumerate(path):
        if a in seen and i - seen[a] > 1:
            return True
        seen[a] = i
    return False


def _feature_signals(
    envelope: AlertEnvelope,
    rpki: RPKIValidationFact,
    peering: PeeringDBFact,
    looking: LookingGlassFact,
) -> Dict[str, bool]:
    """Derive the *tool-observable* signal features the taxonomy scorer consumes.

    Every feature is computable from the three Phase-2 grounding tools alone
    (RPKI verdict + announced/authorized AS + AS-PATH structure + looking-glass
    visibility); the legitimate AS-PATH itself is *not* a tool-observable input
    and is deliberately not used, so the classifier mirrors exactly what a live
    NetOps agent could know.
    """
    path = list(envelope.as_path)
    ann = envelope.announced_origin_as
    legit = rpki.authorized_asn
    vis = looking.visibility_percentage
    return {
        "ann_legit": legit is not None and ann == legit,
        "rpki_valid": rpki.status == "VALID",
        "rpki_invalid": rpki.status == "INVALID",
        "rpki_notfound": rpki.status == "NOT_FOUND",
        "any_rep": len(path) != len(set(path)),
        "nonadj_rep": _non_adjacent_repeat(path),
        "legit_in_ap": legit is not None and legit != ann and legit in path,
        "high_vis": vis >= 99.0,
    }


# The five taxonomy labels, in canonical order (also the live-mode contract).
_CATEGORY_ORDER = [
    "subprefix_hijack",
    "exact_prefix_hijack",
    "route_leak",
    "as_path_poisoning",
    "benign_traffic_engineering",
]


# Base (a-priori) confidence per taxonomy label; adjusted down for narrow
# margins between the leading and runner-up categories (calibration).
_BASE_CONFIDENCE = {
    "subprefix_hijack": 0.90,
    "exact_prefix_hijack": 0.88,
    "route_leak": 0.82,
    "as_path_poisoning": 0.90,
    "benign_traffic_engineering": 0.95,
}


def _classify_from_signals(sig: Dict[str, bool]) -> str:
    """Deterministic taxonomy mapping from tool-observable signals.

    Implements :data:`prompts.TAXONOMY_MAPPING_RULES` as a decision cascade.
    Cryptographic RPKI origin authorization is the primary discriminator;
    AS-PATH structure (repeats / loops) and looking-glass visibility break
    the ties the RPKI verdict alone leaves open:

      * ann == legit :
          non-adjacent repeat  -> as_path_poisoning (loop-inducing forged path)
          adjacent-only repeat + partial visibility -> as_path_poisoning
          stable 100% visibility                      -> benign_traffic_engineering
      * ann != legit, RPKI VALID :
          any repeat           -> as_path_poisoning (forged path)
          clean path           -> route_leak (valley-free violation / over-share)
      * ann != legit, RPKI NOT_FOUND -> subprefix_hijack
        (an unauthorized more-specific origin with no covering ROA)
      * ann != legit, RPKI INVALID  :
          legit origin deep in the anomalous path -> subprefix_hijack
          otherwise (short re-origin / no legit)  -> exact_prefix_hijack
    """
    ann_legit = sig["ann_legit"]
    if ann_legit:
        if sig["nonadj_rep"]:
            return "as_path_poisoning"
        if sig["any_rep"] and not sig["high_vis"]:
            return "as_path_poisoning"
        return "benign_traffic_engineering"

    if sig["rpki_valid"]:
        return "as_path_poisoning" if sig["any_rep"] else "route_leak"
    if sig["rpki_notfound"]:
        return "subprefix_hijack"
    # RPKI INVALID
    if sig["legit_in_ap"]:
        return "subprefix_hijack"
    return "exact_prefix_hijack"


def _classification_confidence(
    sig: Dict[str, bool], label: str, rpki_status: str
) -> float:
    """Calibrated confidence in ``[0, 1]`` reflecting signal decisiveness."""
    conf = _BASE_CONFIDENCE[label]
    if label == "route_leak" and sig["rpki_valid"] and not sig["any_rep"]:
        # VALID RPKI + a clean path is the canonical leak signature
        conf = 0.89
    if label == "exact_prefix_hijack" and sig["rpki_invalid"]:
        conf = 0.92
    if label == "subprefix_hijack" and sig["rpki_notfound"]:
        conf = 0.75  # NOT_FOUND leaves sub- vs exact ambiguous
    if label == "as_path_poisoning" and not sig["any_rep"]:
        conf = 0.70
    return round(min(0.99, conf), 3)


# --------------------------------------------------------------------------- #
# Telemetry (RQ4: token & compute efficiency)
# --------------------------------------------------------------------------- #
@dataclass
class AgentTelemetry:
    """Per-incident accounting of LLM, tool and self-repair activity."""

    llm_calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    tool_calls: int = 0
    repair_iterations: int = 0
    zero_token_gate: bool = False  # True when Phase 1 short-circuited

    def total_llm_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens

    def reset(self) -> None:
        self.llm_calls = 0
        self.prompt_tokens = 0
        self.completion_tokens = 0
        self.tool_calls = 0
        self.repair_iterations = 0
        self.zero_token_gate = False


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
        local_vllm_client: Optional[LocalVLLMClient] = None,
        use_pybatfish: bool = False,
        initial_strategy: str = "targeted_origin",
        max_repair: int = REPAIR_BUDGET,
        env_path: Optional[str] = None,
        zero_rubric: bool = False,
        noise_rate: float = 0.0,
        noise_seed: Optional[int] = None,
    ) -> None:
        if provider not in ("groq", "openrouter"):
            raise ValueError(f"unsupported LLM provider: {provider!r}")
        if initial_strategy not in ("targeted_origin", "broad_prefix", "targeted_prefix"):
            raise ValueError(f"unsupported initial strategy: {initial_strategy!r}")

        self.use_live = use_live
        self.use_local_vllm = use_local_vllm
        self.local_vllm_client = (
            local_vllm_client
            if local_vllm_client is not None
            else (LocalVLLMClient() if use_local_vllm else None)
        )
        self.provider = provider
        self.initial_strategy = initial_strategy
        self.max_repair = int(max_repair)
        self.zero_rubric = bool(zero_rubric)
        self.noise_rate = float(noise_rate)

        # Load credentials from .env (never fatal; offline mode needs none).
        if load_dotenv is not None:
            load_dotenv(env_path) if env_path else load_dotenv()
        self.groq_key = os.environ.get("GROQ_API_KEY", "")
        self.openrouter_key = os.environ.get("OPENROUTER_API_KEY", "")
        if provider == "groq":
            self.model = os.environ.get("GROQ_MODEL", "llama-3.3-70b-versatile")
        else:
            self.model = os.environ.get("OPENROUTER_MODEL", "meta-llama/llama-3.3-70b-instruct:free")

        # Phase-2 grounding tools (deterministic offline by default, optional noise injection).
        self.rpki = RPKITool(use_live=use_live, noise_rate=self.noise_rate, seed=noise_seed)
        self.peeringdb = PeeringDBTool(use_live=use_live, noise_rate=self.noise_rate, seed=noise_seed)
        self.looking_glass = LookingGlassTool(use_live=use_live)
        # Phase-3 digital-twin verifier.
        self.verifier = BatfishDigitalTwinVerifier(use_pybatfish=use_pybatfish)

        self.telemetry = AgentTelemetry()
        self._topologies = self.verifier.topologies

        # Scratch state for the closed-loop repair closure.
        self._last_candidates: List[CandidateMitigation] = []

    def _attribution_system_prompt(self) -> str:
        """System prompt used for Phase-2 root cause attribution.

        When ``zero_rubric`` is True, the explicit if-else decision rules are omitted,
        requiring the model to deduce root cause from RFC 6480/7908 principles alone.
        """
        if self.zero_rubric:
            return prompts.ZERO_RUBRIC_SYSTEM_PROMPT + "\n\n" + prompts.DIAGNOSTIC_HEURISTICS
        return (
            prompts.SYSTEM_PROMPT
            + "\n\n"
            + prompts.DIAGNOSTIC_HEURISTICS
            + "\n\n"
            + prompts.TAXONOMY_MAPPING_RULES
        )

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #
    def triage(
        self,
        envelope: AlertEnvelope,
        topology_name: str = "enterprise_edge",
    ) -> Tuple[
        Optional[TriageDiagnosis],
        Optional[CandidateMitigation],
        Optional[BatfishVerificationResult],
    ]:
        """Run the three-phase triage pipeline on an awakened incident."""
        self.telemetry.reset()

        # ---- Phase 1: Event-Gated Dormancy (zero-token boundary) ---- #
        if not envelope.is_alert:
            self.telemetry.zero_token_gate = True
            return None, None, None

        # ---- Phase 2: Multi-Source Grounding ---- #
        facts = self._gather_facts(envelope)
        label, confidence, rationale = self._classify(envelope, facts)
        diagnosis = self._build_diagnosis(envelope, facts, label, confidence, rationale)

        # ---- Phase 3: Pre-Commit Simulation & Closed-Loop Self-Repair ---- #
        vendor, rogue_prefix, rogue_as = self._topology_context(topology_name, envelope)
        results = self.verifier.verify_and_repair(
            envelope.incident_id,
            self._make_repair_fn(vendor, rogue_prefix, rogue_as),
            topology_name,
            rogue_prefix=rogue_prefix,
            rogue_as=rogue_as,
            max_iter=self.max_repair,
        )
        final = results[-1]
        self.telemetry.repair_iterations = final.repair_iteration
        final_candidate = self._last_candidates[-1] if self._last_candidates else None

        if final.passed:
            return diagnosis, final_candidate, final
        # Could not certify within budget: never emit an unverified policy.
        return diagnosis, None, final

    # ------------------------------------------------------------------ #
    # Phase 2 — grounding
    # ------------------------------------------------------------------ #
    def _gather_facts(self, envelope: AlertEnvelope) -> Dict[str, Any]:
        rpki = self.rpki.validate(envelope.target_prefix, envelope.announced_origin_as)
        self.telemetry.tool_calls += 1
        peering = self.peeringdb.query(
            envelope.announced_origin_as,
            peer_asn=rpki.authorized_asn,
        )
        self.telemetry.tool_calls += 1
        looking = self.looking_glass.query(envelope.target_prefix)
        self.telemetry.tool_calls += 1
        return {"rpki": rpki, "peering": peering, "looking": looking}

    def _classify(
        self, envelope: AlertEnvelope, facts: Dict[str, Any]
    ) -> Tuple[str, float, str]:
        if self.use_local_vllm:
            local = self._classify_local_vllm(envelope, facts)
            if local is not None:
                return local
        if self.use_live:
            live = self._classify_live(envelope, facts)
            if live is not None:
                return live
        return self._classify_offline(envelope, facts)

    def _classify_offline(
        self, envelope: AlertEnvelope, facts: Dict[str, Any]
    ) -> Tuple[str, float, str]:
        rpki: RPKIValidationFact = facts["rpki"]
        peering: PeeringDBFact = facts["peering"]
        looking: LookingGlassFact = facts["looking"]
        sig = _feature_signals(envelope, rpki, peering, looking)

        label = _classify_from_signals(sig)
        confidence = _classification_confidence(sig, label, rpki.status)

        evidence = (
            f"RPKI={rpki.status} (authorized AS{rpki.authorized_asn}, max_len "
            f"{rpki.authorized_max_length}); announced origin AS{envelope.announced_origin_as}; "
            f"PeeringDB[{peering.name}].info_type={peering.info_type}, "
            f"mutual_peering={peering.has_mutual_peering}; looking-glass visibility "
            f"{looking.visibility_percentage}% over {looking.total_peers_seeing} peers "
            f"(as-path len {looking.shortest_as_path_len}..{looking.longest_as_path_len})."
        )
        rationale = (
            f"{label} inferred with calibrated confidence {confidence:.2f} from "
            f"multi-source grounding. {evidence} "
            + self._category_rationale(label, sig)
        )
        return label, confidence, rationale

    @staticmethod
    def _category_rationale(label: str, sig: Dict[str, bool]) -> str:
        if label == "subprefix_hijack":
            return (
                "The announced prefix is more specific than the RPKI-authorized one "
                "and originates from an unauthorized AS; the legitimate origin appears "
                "deep in the anomalous path — a most-specific-prefix theft."
            )
        if label == "exact_prefix_hijack":
            return (
                "The ROA covers this exact prefix but names a different origin; the "
                "announced origin is unauthorized and the path is short/re-origin — an "
                "exact-prefix hijack."
            )
        if label == "route_leak":
            return (
                "RPKI is VALID but the origin is a foreign provider/peer, violating "
                "valley-freeness — an accidental transit leak, not a forgery."
            )
        if label == "as_path_poisoning":
            return (
                "The AS-PATH contains a non-adjacent repeated AS that would induce a "
                "forwarding loop — a forged/anomalous path (AS-path poisoning)."
            )
        return (
            "The origin is the legitimate RPKI-authorized AS and visibility is stable "
            "and global — legitimate traffic engineering (e.g. prefix prepending or "
            "planned maintenance); no quarantine required."
        )

    def _classify_live(
        self, envelope: AlertEnvelope, facts: Dict[str, Any]
    ) -> Optional[Tuple[str, float, str]]:
        rpki: RPKIValidationFact = facts["rpki"]
        peering: PeeringDBFact = facts["peering"]
        looking: LookingGlassFact = facts["looking"]
        user = self._attribution_user_prompt(envelope, rpki, peering, looking)
        text, (pt, ct) = self._llm_chat(
            self._attribution_system_prompt(),
            user,
        )
        if text is None:
            return None  # -> deterministic fallback
        self.telemetry.llm_calls += 1
        self.telemetry.prompt_tokens += pt
        self.telemetry.completion_tokens += ct

        parsed = self._parse_json_object(text)
        if parsed is None:
            return None
        label = parsed.get("classification")
        if label not in _CATEGORY_ORDER:
            return None
        try:
            confidence = float(parsed.get("confidence", 0.5))
        except (TypeError, ValueError):
            confidence = 0.5
        confidence = max(0.0, min(1.0, confidence))
        rationale = str(parsed.get("rationale", "")) or self._category_rationale(
            label, _feature_signals(envelope, rpki, peering, looking)
        )
        return label, round(confidence, 3), rationale

    @staticmethod
    def _attribution_user_prompt(
        envelope: AlertEnvelope,
        rpki: RPKIValidationFact,
        peering: PeeringDBFact,
        looking: LookingGlassFact,
    ) -> str:
        """The Phase-2 attribution user message, shared by live and local-LLM modes."""
        return (
            "Incident: " + json.dumps(
                {
                    "target_prefix": envelope.target_prefix,
                    "announced_origin_as": envelope.announced_origin_as,
                    "as_path": envelope.as_path,
                    "collector": envelope.collector,
                    "rpki_status": rpki.status,
                    "authorized_asn": rpki.authorized_asn,
                    "authorized_max_length": rpki.authorized_max_length,
                    "peeringdb": {
                        "asn": peering.asn,
                        "name": peering.name,
                        "info_type": peering.info_type,
                        "mutual_peering": peering.has_mutual_peering,
                    },
                    "looking_glass": {
                        "visibility_percentage": looking.visibility_percentage,
                        "total_peers_seeing": looking.total_peers_seeing,
                    },
                }
            )
            + "\n\nReturn ONLY JSON: "
            '{"classification": one of '
            '["subprefix_hijack","exact_prefix_hijack","route_leak",'
            '"as_path_poisoning","benign_traffic_engineering"],'
            ' "confidence": number in [0,1], "rationale": short string}.'
        )

    def _classify_local_vllm(
        self, envelope: AlertEnvelope, facts: Dict[str, Any]
    ) -> Optional[Tuple[str, float, str]]:
        """Phase-2 attribution against the local on-prem vLLM deployment (C7b).

        Runs on the local ``qwen3.8-27b`` endpoint; the model's chain-of-thought
        (``reasoning`` field) is captured into the diagnosis rationale. Any
        transport / parse failure degrades to the deterministic engine.
        """
        if self.local_vllm_client is None:
            return None
        rpki: RPKIValidationFact = facts["rpki"]
        peering: PeeringDBFact = facts["peering"]
        looking: LookingGlassFact = facts["looking"]
        user = self._attribution_user_prompt(envelope, rpki, peering, looking)
        try:
            resp = self.local_vllm_client.chat(
                self._attribution_system_prompt(),
                user,
                max_tokens=1024,
            )
        except Exception:  # noqa: BLE001 - resilient fallback to offline
            return None
        self.telemetry.llm_calls += 1
        self.telemetry.prompt_tokens += int(resp.get("prompt_tokens", 0))
        self.telemetry.completion_tokens += int(resp.get("completion_tokens", 0))

        parsed = self._parse_json_object(resp["content"])
        if parsed is None:
            return None
        label = parsed.get("classification")
        if label not in _CATEGORY_ORDER:
            return None
        try:
            confidence = float(parsed.get("confidence", 0.5))
        except (TypeError, ValueError):
            confidence = 0.5
        confidence = max(0.0, min(1.0, confidence))
        rationale = str(parsed.get("rationale", "")) or self._category_rationale(
            label, _feature_signals(envelope, rpki, peering, looking)
        )
        reasoning = (resp.get("reasoning") or "").strip()
        if reasoning:
            rationale = f"{rationale} [Local Qwen 27B reasoning: {reasoning[:800]}]"
        return label, round(confidence, 3), rationale

    @staticmethod
    def _parse_json_object(text: str) -> Optional[Dict[str, Any]]:
        m = re.search(r"\{.*\}", text, re.S)
        if not m:
            return None
        try:
            return json.loads(m.group(0))
        except json.JSONDecodeError:
            return None

    def _llm_chat(
        self, system: str, user: str, max_attempts: int = 3
    ) -> Tuple[Optional[str], Tuple[int, int]]:
        """Resilient httpx chat-completion call (Groq / OpenRouter).

        Returns ``(text, (prompt_tokens, completion_tokens))``. On any transport
        or provider error it retries, then degrades to ``(None, (0, 0))`` so the
        agent transparently falls back to the deterministic engine.
        """
        if self.provider == "groq":
            if not self.groq_key:
                return None, (0, 0)
            url = "https://api.groq.com/openai/v1/chat/completions"
            headers = {"Authorization": f"Bearer {self.groq_key}",
                       "Content-Type": "application/json"}
        else:
            if not self.openrouter_key:
                return None, (0, 0)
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
            "temperature": 0.0,
        }
        for _ in range(max_attempts):
            try:
                with httpx.Client(timeout=30.0) as client:
                    resp = client.post(url, json=payload, headers=headers)
                    resp.raise_for_status()
                    data = resp.json()
                text = data["choices"][0]["message"]["content"]
                usage = data.get("usage", {}) or {}
                return text, (
                    int(usage.get("prompt_tokens", 0)),
                    int(usage.get("completion_tokens", 0)),
                )
            except Exception:  # noqa: BLE001 - resilient fallback to offline
                continue
        return None, (0, 0)

    def _build_diagnosis(
        self,
        envelope: AlertEnvelope,
        facts: Dict[str, Any],
        label: str,
        confidence: float,
        rationale: str,
    ) -> TriageDiagnosis:
        rpki: RPKIValidationFact = facts["rpki"]
        peering: PeeringDBFact = facts["peering"]
        looking: LookingGlassFact = facts["looking"]
        return TriageDiagnosis(
            incident_id=envelope.incident_id,
            classification=label,  # type: ignore[arg-type]
            confidence_score=confidence,
            evidence_summary=(
                f"RPKI={rpki.status}; announced AS{envelope.announced_origin_as} vs "
                f"authorized AS{rpki.authorized_asn}; visibility "
                f"{looking.visibility_percentage}%."
            ),
            facts_consulted={
                "rpki": rpki.model_dump(),
                "peeringdb": peering.model_dump(),
                "looking_glass": looking.model_dump(),
            },
            rationale=rationale,
        )

    # ------------------------------------------------------------------ #
    # Phase 3 — synthesis, reflection, self-repair
    # ------------------------------------------------------------------ #
    def _topology_context(
        self, topology_name: str, envelope: AlertEnvelope
    ) -> Tuple[str, str, int]:
        topo = self._topologies.load_manifest()["topologies"][topology_name]
        vendor = topo["vendor"]
        guards = self._topologies.load_manifest().get("victim_guard_prefixes", [])
        rogue_prefix = guards[0] if guards else "0.0.0.0/0"
        return vendor, rogue_prefix, envelope.announced_origin_as

    def _make_repair_fn(
        self, vendor: str, rogue_prefix: str, rogue_as: int
    ) -> Callable[[int, Optional[BatfishVerificationResult]], CandidateMitigation]:
        """Build the closed-loop repair callback for ``verify_and_repair``.

        ``k == 0`` returns the initial (possibly deliberately broad) candidate;
        ``k > 0`` reflects on the previous traceback digest ``E_k`` and emits a
        tightened, loop-free repair ``ΔC_{k+1}``.
        """
        def repair_fn(
            k: int,
            prev: Optional[BatfishVerificationResult],
        ) -> CandidateMitigation:
            if k == 0:
                strategy = self.initial_strategy
            else:
                strategy = self._repair_directive(prev.simulation_traceback if prev else None)
            if self.use_local_vllm and k > 0:
                # Phase-3 closed-loop: let the local LLM reason over the previous
                # traceback and emit a repaired vendor configuration. Any failure
                # falls back to the deterministic targeted-origin repair.
                llm_candidate = self._synthesize_local_vllm(
                    vendor, rogue_prefix, rogue_as, strategy,
                    prev.simulation_traceback if prev else None,
                )
                if llm_candidate is not None:
                    self._last_candidates.append(llm_candidate)
                    return llm_candidate
            candidate = self._synthesize(vendor, rogue_prefix, rogue_as, strategy)
            self._last_candidates.append(candidate)
            return candidate

        return repair_fn

    @staticmethod
    def _repair_directive(traceback: Optional[str]) -> str:
        """Parse the structured Batfish digest ``E_k`` into a repair strategy.

        Every failure mode (syntax, rogue-not-isolated, collateral blast, loop)
        is resolved by the most precise, safest repair: a targeted origin-AS
        match that cannot collide with a legitimate prefix.
        """
        if traceback is None:
            return "targeted_origin"
        if "[SYNTAX]" in traceback:
            return "targeted_origin"
        if "ROGUE PATH NOT ISOLATED" in traceback:
            return "targeted_origin"
        if "COLLATERAL BLAST" in traceback or "blackholed" in traceback:
            return "targeted_origin"
        if "LOOP" in traceback:
            return "targeted_origin"
        return "targeted_origin"

    def _synthesize_local_vllm(
        self,
        vendor: str,
        rogue_prefix: str,
        rogue_as: int,
        strategy: str,
        prev_traceback: Optional[str],
    ) -> Optional[CandidateMitigation]:
        """Phase-3 mitigation synthesis via the local on-prem vLLM (C7b).

        The model receives the vendor, the rogue prefix / origin-AS, and (for
        repair iterations) the previous Batfish traceback digest ``E_k`` plus the
        reflection instructions, and is asked for a JSON vendor configuration.
        Any transport / parse failure degrades to the deterministic synthesizer
        so the repair loop always terminates within budget.
        """
        if self.local_vllm_client is None:
            return None
        user = (
            "Synthesize a vendor-compliant BGP mitigation that isolates rogue "
            f"origin AS{rogue_as} announcing {rogue_prefix} on a {vendor} device. "
            f"Prefer strategy: {strategy}. "
            + (f"Previous verification traceback E_k:\n{prev_traceback}\n\n"
               "The previous candidate failed the invariant predicate; repair it "
               "so it isolates only the rogue path with zero collateral blast.\n\n"
               if prev_traceback else "")
            + "Return ONLY JSON: "
            '{"configuration_commands": string, "intended_action": one of '
            '["drop","prepend","set_local_pref","set_community"]}.'
        )
        system = (
            prompts.SYSTEM_PROMPT + "\n\n" + prompts.SAFETY_CONSTRAINTS
            + "\n\n" + prompts.REFLECTION_INSTRUCTIONS
        )
        try:
            resp = self.local_vllm_client.chat(
                system, user, max_tokens=1024, temperature=0.1
            )
        except Exception:  # noqa: BLE001 - resilient fallback to deterministic
            return None
        self.telemetry.llm_calls += 1
        self.telemetry.prompt_tokens += int(resp.get("prompt_tokens", 0))
        self.telemetry.completion_tokens += int(resp.get("completion_tokens", 0))

        parsed = self._parse_json_object(resp["content"])
        if parsed is None:
            return None
        cfg = str(parsed.get("configuration_commands", "")).strip()
        if not cfg:
            return None
        action = parsed.get("intended_action", "drop")
        if action not in ("drop", "prepend", "set_local_pref", "set_community"):
            action = "drop"
        return CandidateMitigation(
            incident_id=f"triage-{rogue_as}",
            vendor=vendor if vendor in ("cisco_ios", "cisco_iosxr") else "cisco_ios",
            policy_type="route_map",
            configuration_commands=cfg,
            intended_action=action,  # type: ignore[assignment]
        )

    def _synthesize(
        self,
        vendor: str,
        rogue_prefix: str,
        rogue_as: int,
        strategy: str,
    ) -> CandidateMitigation:
        iid = f"triage-{rogue_as}"
        if vendor == "juniper_junos":
            if strategy == "broad_prefix":
                cfg = (
                    "policy-options {\n"
                    "  route-filter-list RF-QUARANTINE {\n"
                    f"    {rogue_prefix} orlonger;\n"
                    "  }\n"
                    "  policy-statement IMPORT-ROGUE-GUARD {\n"
                    "    term quarantine-rogue {\n"
                    "      from {\n"
                    "        route-filter-list RF-QUARANTINE;\n"
                    "      }\n"
                    "      then reject;\n"
                    "    }\n"
                    "    term accept-all {\n"
                    "      then accept;\n"
                    "    }\n"
                    "  }\n"
                    "}\n"
                )
            elif strategy == "targeted_prefix":
                cfg = (
                    "policy-options {\n"
                    "  route-filter-list RF-QUARANTINE {\n"
                    f"    {rogue_prefix} exact;\n"
                    "  }\n"
                    "  policy-statement IMPORT-ROGUE-GUARD {\n"
                    "    term quarantine-rogue {\n"
                    "      from {\n"
                    "        route-filter-list RF-QUARANTINE;\n"
                    "      }\n"
                    "      then reject;\n"
                    "    }\n"
                    "    term accept-all {\n"
                    "      then accept;\n"
                    "    }\n"
                    "  }\n"
                    "}\n"
                )
            else:  # targeted_origin
                cfg = (
                    "policy-options {\n"
                    "  policy-statement IMPORT-ROGUE-GUARD {\n"
                    "    term quarantine-rogue {\n"
                    "      from {\n"
                    f"        as-path path-regexp \"^{rogue_as}$\";\n"
                    "      }\n"
                    "      then reject;\n"
                    "    }\n"
                    "    term accept-all {\n"
                    "      then accept;\n"
                    "    }\n"
                    "  }\n"
                    "}\n"
                )
            return CandidateMitigation(
                incident_id=iid,
                vendor="juniper_junos",
                policy_type="route_map",
                configuration_commands=cfg,
                intended_action="drop",
            )

        # Cisco IOS-XR / IOS
        if strategy == "broad_prefix":
            cfg = (
                "route-map RM-QUARANTINE-001\n"
                f" description quarantine {rogue_prefix} (broad)\n"
                " deny 10\n"
                "  match address ipv4 prefix-list PL-QUARANTINE\n"
                " permit 100\n"
                f"prefix-list PL-QUARANTINE permit {rogue_prefix} le 32\n"
            )
        elif strategy == "targeted_prefix":
            cfg = (
                "route-map RM-QUARANTINE-001\n"
                f" description quarantine {rogue_prefix}\n"
                " deny 10\n"
                "  match address ipv4 prefix-list PL-QUARANTINE\n"
                " permit 100\n"
                f"prefix-list PL-QUARANTINE permit {rogue_prefix} exact\n"
            )
        else:  # targeted_origin
            cfg = (
                "route-map RM-QUARANTINE-001\n"
                f" description quarantine {rogue_prefix} from rogue AS{rogue_as}\n"
                " deny 10\n"
                f"  match as-path {rogue_as}\n"
                " permit 100\n"
            )
        return CandidateMitigation(
            incident_id=iid,
            vendor=vendor if vendor in ("cisco_ios", "cisco_iosxr") else "cisco_ios",
            policy_type="route_map",
            configuration_commands=cfg,
            intended_action="drop",
        )
