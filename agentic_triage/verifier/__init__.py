"""Pre-commit digital-twin verification sandbox (Phase 3) for RouteAegis.

:mod:`agentic_triage.verifier.batfish_verifier` implements the invariant
verification predicate  V(C0 ⊕ ΔCk) = ReachabilityPreserved ∧ LoopFree ∧
Isolates(Path_rogue)  against the synthetic topologies in
``benchmarks/topologies`` using a real PyBatfish coordinator client when one
is listening, or a high-fidelity in-process Batfish simulator otherwise.
"""

from agentic_triage.verifier.batfish_verifier import BatfishDigitalTwinVerifier

__all__ = [
    "BatfishDigitalTwinVerifier",
]
