"""Benchmark loader for the CAIDA-grounded RouteLLM-232 dataset.

Provides ``RouteLLMBenchmark`` to load ``incidents.json`` alongside the
decoupled auxiliary artifacts (``roa_table.json``, ``rib_baseline.json``,
and ``as_metadata.json``) and materialize ``BGPUpdate`` / ``AlertEnvelope``
contracts strictly honoring RFC 4271 (``as_path[-1] == announced_origin_as``).
"""

from __future__ import annotations

import json
import random
from collections import Counter
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any, Literal

from core.schema import AlertEnvelope, BGPUpdate

BENCHMARK_DIR = Path(__file__).resolve().parent
INCIDENTS_PATH = BENCHMARK_DIR / "incidents.json"
ROA_TABLE_PATH = BENCHMARK_DIR / "roa_table.json"
RIB_BASELINE_PATH = BENCHMARK_DIR / "rib_baseline.json"
AS_METADATA_PATH = BENCHMARK_DIR / "as_metadata.json"

CATEGORY_LABELS = Literal[
    "subprefix_hijack",
    "exact_prefix_hijack",
    "route_leak",
    "as_path_poisoning",
    "benign_traffic_engineering",
]

_ALL_CATEGORIES: tuple[str, ...] = (
    "subprefix_hijack",
    "exact_prefix_hijack",
    "route_leak",
    "as_path_poisoning",
    "benign_traffic_engineering",
)

_DEFAULT_PEER_ASNS: dict[str, tuple[int, str]] = {
    "rrc00": (3333, "193.0.4.28"),
    "route-views2": (6939, "64.71.137.241"),
    "rrc10": (3269, "195.22.216.1"),
    "ripencc-rrc01": (1299, "195.66.224.253"),
    "rrc22": (174, "193.105.238.1"),
}


class RouteLLMBenchmark:
    """Loader and contract adapter for the RouteLLM-232 benchmark suite."""

    def __init__(self, path: str | Path = INCIDENTS_PATH) -> None:
        self.path = Path(path)
        self.benchmark_dir = self.path.parent
        self._cache: list[dict[str, Any]] | None = None

    def load_all(self) -> list[dict[str, Any]]:
        """Load all benchmark incidents from ``incidents.json``."""
        if self._cache is None:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            self._cache = list(raw)
        return list(self._cache)

    def load_shuffled(self, seed: int = 42) -> list[dict[str, Any]]:
        """Return a deterministically shuffled copy of all benchmark incidents."""
        items = self.load_all()
        random.Random(seed).shuffle(items)
        return items

    def load_roa_table(self, path: str | Path | None = None) -> list[dict[str, Any]]:
        """Load the decoupled unlabeled RPKI ROA table."""
        target = (
            Path(path) if path is not None else (self.benchmark_dir / "roa_table.json")
        )
        return list(json.loads(target.read_text(encoding="utf-8")))

    def load_rib_baseline(self, path: str | Path | None = None) -> list[BGPUpdate]:
        """Load historical clean ``BGPUpdate`` baseline announcements."""
        target = (
            Path(path)
            if path is not None
            else (self.benchmark_dir / "rib_baseline.json")
        )
        rows = json.loads(target.read_text(encoding="utf-8"))
        return [BGPUpdate.model_validate(row) for row in rows]

    def load_as_metadata(
        self, path: str | Path | None = None
    ) -> dict[str, dict[str, Any]]:
        """Load CAIDA-derived structural AS metadata keyed by string ASN."""
        target = (
            Path(path)
            if path is not None
            else (self.benchmark_dir / "as_metadata.json")
        )
        return dict(json.loads(target.read_text(encoding="utf-8")))

    def get_incident(self, incident_id: str) -> dict[str, Any]:
        """Return a single incident dict by ``incident_id``."""
        for inc in self.load_all():
            if inc["incident_id"] == incident_id:
                return inc
        raise KeyError(f"Unknown incident_id: {incident_id}")

    def category_counts(self) -> dict[str, int]:
        """Return incident counts grouped by ``ground_truth_label``."""
        counts = Counter(inc["ground_truth_label"] for inc in self.load_all())
        return {cat: int(counts.get(cat, 0)) for cat in _ALL_CATEGORIES}

    def filter_by_category(self, label: str) -> list[dict[str, Any]]:
        """Return incidents matching *label*, validating against known categories."""
        if label not in _ALL_CATEGORIES:
            raise ValueError(
                f"Unknown category label {label!r}; expected one of {_ALL_CATEGORIES}"
            )
        return [inc for inc in self.load_all() if inc["ground_truth_label"] == label]

    def filter_by_collectors(self, collectors: Iterable[str]) -> list[dict[str, Any]]:
        """Return incidents observed by any collector in *collectors*."""
        wanted = set(collectors)
        return [inc for inc in self.load_all() if inc.get("collector") in wanted]

    def split(
        self,
        train: float = 0.7,
        validation: float = 0.15,
    ) -> dict[str, list[dict[str, Any]]]:
        """Chronological stratified split into ``train``, ``validation``, and ``test``."""
        if (
            not 0.0 < train < 1.0
            or not 0.0 <= validation < 1.0
            or train + validation >= 1.0
        ):
            raise ValueError(
                "Invalid split proportions; require 0 < train, validation >= 0, train + validation < 1"
            )

        out: dict[str, list[dict[str, Any]]] = {
            "train": [],
            "validation": [],
            "test": [],
        }
        for label in _ALL_CATEGORIES:
            items = sorted(
                self.filter_by_category(label), key=lambda x: float(x["timestamp"])
            )
            n = len(items)
            n_train = round(n * train)
            n_val = round(n * validation)
            out["train"].extend(items[:n_train])
            out["validation"].extend(items[n_train : n_train + n_val])
            out["test"].extend(items[n_train + n_val :])
        return out

    def to_bgp_update(self, incident: Mapping[str, Any]) -> BGPUpdate:
        """Convert *incident* into a :class:`~core.schema.BGPUpdate` enforcing RFC 4271."""
        as_path = [int(a) for a in incident["as_path"]]
        if not as_path:
            raise ValueError(
                f"Incident {incident.get('incident_id')} has empty as_path."
            )
        announced_origin = int(incident["announced_origin_as"])
        if as_path[-1] != announced_origin:
            raise ValueError(
                f"RFC 4271 origin mismatch in {incident.get('incident_id')}: "
                f"as_path[-1]={as_path[-1]} != announced_origin_as={announced_origin}"
            )
        collector = str(incident.get("collector", "rrc00"))
        default_peer_asn, default_peer_ip = _DEFAULT_PEER_ASNS.get(
            collector, (as_path[0], "193.0.4.28")
        )
        peer_asn = int(as_path[0])
        peer_ip = str(
            incident.get(
                "peer_ip",
                default_peer_ip
                if peer_asn == default_peer_asn
                else f"198.51.100.{(peer_asn % 250) + 1}",
            )
        )
        return BGPUpdate(
            timestamp=float(incident["timestamp"]),
            collector=collector,
            peer_ip=peer_ip,
            peer_asn=peer_asn,
            prefix=str(incident["target_prefix"]),
            as_path=as_path,
            origin_as=announced_origin,
            communities=[str(c) for c in incident.get("communities", [])],
            update_type="A",
        )

    def to_bgp_updates(self) -> list[BGPUpdate]:
        """Materialize all incidents into validated :class:`~core.schema.BGPUpdate`s."""
        return [self.to_bgp_update(inc) for inc in self.load_all()]

    def to_shuffled_bgp_updates(
        self, seed: int = 42
    ) -> tuple[list[dict[str, Any]], list[BGPUpdate]]:
        """Materialize deterministically shuffled incidents and ``BGPUpdate``s."""
        items = self.load_shuffled(seed=seed)
        return items, [self.to_bgp_update(inc) for inc in items]

    def to_alert_envelope(
        self,
        incident: Mapping[str, Any],
        *,
        raw_anomaly_score: float,
        conformal_p_value: float,
        fdr_threshold: float = 0.01,
        is_alert: bool | None = None,
    ) -> AlertEnvelope:
        """Package *incident* and externally computed statistical outputs into ``AlertEnvelope``."""
        as_path = [int(a) for a in incident["as_path"]]
        announced_origin = int(incident["announced_origin_as"])
        if as_path and as_path[-1] != announced_origin:
            raise ValueError(
                f"RFC 4271 origin mismatch in {incident.get('incident_id')}: "
                f"as_path[-1]={as_path[-1]} != announced_origin_as={announced_origin}"
            )
        alert_flag = (
            bool(conformal_p_value <= fdr_threshold)
            if is_alert is None
            else bool(is_alert)
        )
        return AlertEnvelope(
            incident_id=str(incident["incident_id"]),
            timestamp=float(incident["timestamp"]),
            target_prefix=str(incident["target_prefix"]),
            announced_origin_as=announced_origin,
            as_path=as_path,
            collector=str(incident["collector"]),
            raw_anomaly_score=float(raw_anomaly_score),
            conformal_p_value=float(conformal_p_value),
            fdr_threshold=float(fdr_threshold),
            is_alert=alert_flag,
            ground_truth_label=incident.get("ground_truth_label"),
        )

    def ground_truth(self, incident: Mapping[str, Any]) -> dict[str, Any]:
        """Return evaluation-only ground truth metadata for *incident*."""
        return {
            "incident_id": incident["incident_id"],
            "ground_truth_label": incident["ground_truth_label"],
            "legitimate_origin_as": incident["legitimate_origin_as"],
            "legitimate_as_path": list(incident["legitimate_as_path"]),
        }


__all__ = [
    "AS_METADATA_PATH",
    "BENCHMARK_DIR",
    "CATEGORY_LABELS",
    "INCIDENTS_PATH",
    "RIB_BASELINE_PATH",
    "ROA_TABLE_PATH",
    "RouteLLMBenchmark",
]
