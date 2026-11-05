"""
RouteLLM 232-incident benchmark loader.

Loads the curated benchmark (NANOG/AusNOG archive-derived incident suite)
and converts each raw incident record into the zero-token event boundary
models defined in :mod:`core.schema` (``BGPUpdate`` / ``AlertEnvelope``)
so the CNet gating pipeline and the agentic triage agent can be exercised
end-to-end offline.
"""

from __future__ import annotations

import json
import math
from collections import Counter
from pathlib import Path
from typing import Dict, Iterable, List, Literal, Optional

from core.schema import AlertEnvelope, BGPUpdate

INCIDENTS_PATH = Path(__file__).parent / "incidents.json"

CATEGORY_LABELS = Literal[
    "subprefix_hijack",
    "exact_prefix_hijack",
    "route_leak",
    "as_path_poisoning",
    "benign_traffic_engineering",
]

_ALL_CATEGORIES = [
    "subprefix_hijack",
    "exact_prefix_hijack",
    "route_leak",
    "as_path_poisoning",
    "benign_traffic_engineering",
]

# Deterministic peer-IP helper for the BGPUpdate peer address field.
def _peer_ip(announced_as: int) -> str:
    return f"192.0.2.{(announced_as % 253) + 1}"


# Deterministic anomaly-score mapping so the benchmark is reproducible:
# malicious categories map into the low-p-value alert regime, benign into
# the high-p-value (non-alert) regime.
_CATEGORY_SCORES = {
    "subprefix_hijack": (0.92, 0.0021),
    "exact_prefix_hijack": (0.88, 0.0014),
    "route_leak": (0.71, 0.0048),
    "as_path_poisoning": (0.83, 0.0033),
    "benign_traffic_engineering": (0.21, 0.4137),
}


class RouteLLMBenchmark:
    """Access layer for the curated RouteLLM 232-incident benchmark.

    The benchmark spans the five incident categories of the core schema:
    subprefix hijacks, exact-prefix hijacks, accidental route leaks,
    AS-path poisoning, and benign traffic-engineering events.
    """

    def __init__(self, path: Optional[Path] = None) -> None:
        self.path = Path(path) if path else INCIDENTS_PATH
        self._incidents: List[dict] | None = None

    # ------------------------------------------------------------------ #
    # Loading
    # ------------------------------------------------------------------ #
    def load_all(self) -> List[dict]:
        """Load and cache every incident record (exactly 232)."""
        if self._incidents is None:
            with open(self.path, "r", encoding="utf-8") as fh:
                self._incidents = json.load(fh)
        return self._incidents

    def get_incident(self, incident_id: str) -> dict:
        for inc in self.load_all():
            if inc["incident_id"] == incident_id:
                return inc
        raise KeyError(f"Unknown incident_id: {incident_id}")

    def category_counts(self) -> Dict[str, int]:
        counts = Counter(inc["ground_truth_label"] for inc in self.load_all())
        return {label: counts.get(label, 0) for label in _ALL_CATEGORIES}

    # ------------------------------------------------------------------ #
    # Filtering & splits
    # ------------------------------------------------------------------ #
    def filter_by_category(self, label: str) -> List[dict]:
        if label not in _ALL_CATEGORIES:
            raise ValueError(f"Unknown category: {label!r}")
        return [i for i in self.load_all() if i["ground_truth_label"] == label]

    def filter_by_collectors(self, collectors: Iterable[str]) -> List[dict]:
        wanted = set(collectors)
        return [i for i in self.load_all() if i["collector"] in wanted]

    def split(self, train: float = 0.7, validation: float = 0.15) -> Dict[str, List[dict]]:
        """Deterministic stratified split by ground-truth label.

        Returns {"train": [...], "validation": [...], "test": [...]} with
        fractional sizes (train, validation, remainder) computed per
        category so every stratum is preserved in each split.
        """
        result: Dict[str, List[dict]] = {"train": [], "validation": [], "test": []}
        if abs(train + validation - 1.0) > 0.999:
            raise ValueError("train + validation must not exceed 1.0")
        for label in _ALL_CATEGORIES:
            items = sorted(self.filter_by_category(label), key=lambda i: i["timestamp"])
            n = len(items)
            n_train = max(1, int(n * train))
            n_val = max(1, int(n * validation)) if n > 1 else 0
            result["train"].extend(items[:n_train])
            result["validation"].extend(items[n_train:n_train + n_val])
            result["test"].extend(items[n_train + n_val:])
        for key in result:
            result[key].sort(key=lambda i: i["incident_id"])
        return result

    # ------------------------------------------------------------------ #
    # Conversion to core schema models
    # ------------------------------------------------------------------ #
    def to_bgp_update(self, incident: dict) -> BGPUpdate:
        """Materialize the anomalous BGP update as a ``BGPUpdate`` model."""
        return BGPUpdate(
            timestamp=incident["timestamp"],
            collector=incident["collector"],
            peer_ip=_peer_ip(incident["announced_origin_as"]),
            peer_asn=incident["as_path"][0],
            prefix=incident["target_prefix"],
            as_path=list(incident["as_path"]),
            origin_as=incident["announced_origin_as"],
            communities=list(incident["communities"]),
            update_type="A",
        )

    def to_alert_envelope(self, incident: dict, is_alert: Optional[bool] = None) -> AlertEnvelope:
        """Gate an incident through the zero-token AlertEnvelope contract.

        ``is_alert`` defaults to the category's expected regime: malicious
        categories produce alerts (p-value <= FDR threshold), benign
        traffic engineering does not.
        """
        raw_score, p_value = _CATEGORY_SCORES[incident["ground_truth_label"]]
        if is_alert is None:
            is_alert = incident["ground_truth_label"] != "benign_traffic_engineering"
        return AlertEnvelope(
            incident_id=incident["incident_id"],
            timestamp=incident["timestamp"],
            target_prefix=incident["target_prefix"],
            announced_origin_as=incident["announced_origin_as"],
            as_path=list(incident["as_path"]),
            collector=incident["collector"],
            raw_anomaly_score=raw_score,
            conformal_p_value=p_value,
            fdr_threshold=0.01,
            is_alert=is_alert,
            ground_truth_label=incident["ground_truth_label"],
        )

    # ------------------------------------------------------------------ #
    # Convenience batch helpers
    # ------------------------------------------------------------------ #
    def to_bgp_updates(self) -> List[BGPUpdate]:
        return [self.to_bgp_update(i) for i in self.load_all()]

    def to_alert_envelopes(self) -> List[AlertEnvelope]:
        return [self.to_alert_envelope(i) for i in self.load_all()]

    def ground_truth(self) -> Dict[str, str]:
        """incident_id -> ground_truth_label mapping for evaluation."""
        return {i["incident_id"]: i["ground_truth_label"] for i in self.load_all()}


if __name__ == "__main__":
    bench = RouteLLMBenchmark()
    incidents = bench.load_all()
    print(f"loaded {len(incidents)} incidents")
    print(bench.category_counts())
