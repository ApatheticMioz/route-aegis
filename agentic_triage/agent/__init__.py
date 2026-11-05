"""
Autonomous agentic BGP triage agent (AI 4015) — package C5.

Sub-modules:

* :mod:`agentic_triage.agent.prompts` — the NetOps triage-engineer system
  prompt, diagnostic heuristics / taxonomy mapping rules, remediation
  synthesis templates & safety constraints, and the reflection / self-repair
  instructions that steer the LLM and mirror the deterministic engine.
* :mod:`agentic_triage.agent.triage_agent` — the :class:`TriageAgent`
  event-gated autonomous harness (zero-token Phase 1, multi-source Phase 2,
  Batfish closed-loop self-repair Phase 3).
"""

from agentic_triage.agent.prompts import (
    DIAGNOSTIC_HEURISTICS,
    REFLECTION_INSTRUCTIONS,
    REMEDIATION_TEMPLATES,
    SAFETY_CONSTRAINTS,
    SYSTEM_PROMPT,
    TAXONOMY_MAPPING_RULES,
)
from agentic_triage.agent.triage_agent import (
    AgentTelemetry,
    LocalVLLMClient,
    TriageAgent,
)

__all__ = [
    "TriageAgent",
    "AgentTelemetry",
    "LocalVLLMClient",
    "SYSTEM_PROMPT",
    "DIAGNOSTIC_HEURISTICS",
    "TAXONOMY_MAPPING_RULES",
    "REMEDIATION_TEMPLATES",
    "SAFETY_CONSTRAINTS",
    "REFLECTION_INSTRUCTIONS",
]
