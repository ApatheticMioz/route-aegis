"""
Autonomous agentic BGP triage agent (AI 4015) — package C5.

Sub-modules:

* :mod:`agentic_triage.agent.prompts` — domain-grounded first-principles,
  guided-rubric, and telemetry-only prompts alongside Phase-3 synthesis and
  Batfish repair-reflection instructions that steer the LLM.
* :mod:`agentic_triage.agent.triage_agent` — the :class:`TriageAgent`
  event-gated autonomous harness (zero-token Phase 1, multi-source Phase 2,
  Batfish closed-loop self-repair Phase 3).
"""

from agentic_triage.agent.prompts import (
    FIRST_PRINCIPLES_PROMPT,
    GUIDED_RUBRIC_PROMPT,
    NO_TOOL_PROMPT,
    REPAIR_REFLECTION_PROMPT,
    SYNTHESIS_FIRST_PRINCIPLES_PROMPT,
)
from agentic_triage.agent.triage_agent import (
    AgentTelemetry,
    LocalVLLMClient,
    TriageAgent,
)

__all__ = [
    "FIRST_PRINCIPLES_PROMPT",
    "GUIDED_RUBRIC_PROMPT",
    "NO_TOOL_PROMPT",
    "REPAIR_REFLECTION_PROMPT",
    "SYNTHESIS_FIRST_PRINCIPLES_PROMPT",
    "AgentTelemetry",
    "LocalVLLMClient",
    "TriageAgent",
]
