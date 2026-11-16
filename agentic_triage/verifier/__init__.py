"""Pre-commit digital-twin verification sandbox (Phase 3) for RouteAegis.

:mod:`agentic_triage.verifier.batfish_verifier` implements the invariant
verification predicate  V(C0 ⊕ ΔCk) = ReachabilityPreserved ∧ LoopFree ∧
Isolates(Path_rogue)  against the synthetic topologies in
``benchmarks/topologies`` using fast syntactic Tier-1 pre-filtering (``L1``)
and authoritative PyBatfish digital-twin verification (``L2`` / ``L1+L2``).
"""

from agentic_triage.verifier.batfish_verifier import BatfishDigitalTwinVerifier

__all__ = [
    "BatfishDigitalTwinVerifier",
]
