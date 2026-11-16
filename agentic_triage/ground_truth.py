"""Evaluation-only ground-truth reader for RouteAegis offline metric scoring.

This module is strictly quarantined for offline evaluation harnesses computing
RQ1-RQ4 metrics (confusion matrix, attribution F1, self-repair pass rate, and
token efficiency). Inference-time grounding tools in
:mod:`agentic_triage.tools` and triage agents in :mod:`agentic_triage.agent`
must NEVER import this module or consult ``incidents.json`` ground-truth labels.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from benchmarks.routellm_232.loader import INCIDENTS_PATH, RouteLLMBenchmark


class GroundTruthRegistry:
    """Read-only evaluation oracle exposing benchmark labels for metric scripts."""

    def __init__(
        self,
        path: str | Path | None = None,
        benchmark: RouteLLMBenchmark | None = None,
    ) -> None:
        if benchmark is not None:
            self._bench = benchmark
        elif path is not None:
            self._bench = RouteLLMBenchmark(path)
        else:
            self._bench = RouteLLMBenchmark(INCIDENTS_PATH)
        self._index: dict[str, dict[str, Any]] | None = None

    def _ensure_index(self) -> dict[str, dict[str, Any]]:
        if self._index is None:
            self._index = {
                str(inc["incident_id"]): self._bench.ground_truth(inc)
                for inc in self._bench.load_all()
            }
        return self._index

    def get(self, incident_id: str) -> dict[str, Any]:
        """Return evaluation-only ground-truth metadata for ``incident_id``."""
        idx = self._ensure_index()
        if incident_id not in idx:
            raise KeyError(f"Unknown incident_id: {incident_id}")
        return dict(idx[incident_id])

    def label_for(self, incident_id: str) -> str:
        """Return the ground-truth taxonomy category for ``incident_id``."""
        return str(self.get(incident_id)["ground_truth_label"])

    def all_labels(self) -> dict[str, str]:
        """Return ``{incident_id: ground_truth_label}`` across the benchmark."""
        idx = self._ensure_index()
        return {iid: str(rec["ground_truth_label"]) for iid, rec in idx.items()}

    def all_records(self) -> list[dict[str, Any]]:
        """Return evaluation-only ground-truth dicts for every incident."""
        return [dict(rec) for rec in self._ensure_index().values()]


__all__ = ["GroundTruthRegistry"]
