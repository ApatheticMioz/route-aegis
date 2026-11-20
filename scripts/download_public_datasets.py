#!/usr/bin/env python3
"""Reproducible downloader and provenance verifier for RouteAegis public datasets.

Fetches, verifies (gzip/bz2 decompression + ``mrtparse`` / CAIDA ``as-rel2``
parsing + incident ground-truth attack verification), and SHA-256 hashes:
  1. Contiguous 6-year (2021-2026) RIPE RIS ``rrc00`` MRT update dumps and
     matching CAIDA ``as-rel2`` (serial-2) AS-relationship snapshots.
  2. Four genuine historical BGP incidents from RIPE RIS ``rrc00`` with matching
     CAIDA ``as-rel2`` snapshots under ``benchmarks/data/incidents_real/``:
       - ``route53_2018`` (2018-04-24, AS10297 hijack of Amazon Route 53 AS16509)
       - ``google_mainone_2018`` (2018-11-12, AS37282/AS4809 Google AS15169 leak)
       - ``verizon_cloudflare_2019`` (2019-06-24, AS396531/Verizon AS701 leak)
       - ``rostelecom_2020`` (2020-04-01, AS12389 hijack via Rascom AS20764)

Writes ``benchmarks/data/provenance_manifest.json`` containing full source URLs,
byte sizes, SHA-256 digests, parsed MRT/CAIDA counts, and verified attack
announcement statistics with sample AS paths.
"""

from __future__ import annotations

import argparse
import bz2
import hashlib
import json
import sys
import urllib.error
import urllib.request
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import mrtparse  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover - optional when only downloading
    mrtparse = None  # type: ignore[assignment]

_REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DATA_DIR = _REPO_ROOT / "benchmarks" / "data"
DEFAULT_MANIFEST_NAME = "provenance_manifest.json"
_USER_AGENT = "RouteAegis-Dataset-Acquisition/1.0"

_RIPE_BASE = "https://data.ris.ripe.net/rrc00"
_CAIDA_BASE = "https://publicdata.caida.org/datasets/as-relationships/serial-2"


@dataclass(frozen=True)
class DatasetFileSpec:
    """Declarative specification for a single downloadable public artifact."""

    rel_path: str
    url: str
    kind: str  # "mrt" or "caida_as_rel2"
    group: str  # "annual_2021", ..., or incident_id
    role: str = "archive"  # "archive", "warmup", "incident", "caida"


@dataclass(frozen=True)
class IncidentSpec:
    """Declarative specification and ground-truth detector for a real incident."""

    incident_id: str
    title: str
    date_utc: str
    incident_type: str
    victim_asn: int | None
    attacker_asn: int
    leaker_or_peer_asn: int | None
    mrt_month: str
    mrt_date: str
    warmup_windows: tuple[str, ...]
    incident_windows: tuple[str, ...]
    caida_file: str
    ground_truth_rule: str


ANNUAL_PAIRS: tuple[tuple[str, str, str], ...] = (
    ("2021", "2021.11/updates.20211101.0000.gz", "20211101.as-rel2.txt.bz2"),
    ("2022", "2022.11/updates.20221101.0000.gz", "20221101.as-rel2.txt.bz2"),
    ("2023", "2023.11/updates.20231101.0000.gz", "20231101.as-rel2.txt.bz2"),
    ("2024", "2024.11/updates.20241101.0000.gz", "20241101.as-rel2.txt.bz2"),
    ("2025", "2025.11/updates.20251101.0000.gz", "20251101.as-rel2.txt.bz2"),
    ("2026", "2026.11/updates.20261115.1200.gz", "20261101.as-rel2.txt.bz2"),
)

INCIDENTS: tuple[IncidentSpec, ...] = (
    IncidentSpec(
        incident_id="route53_2018",
        title="Amazon Route 53 / MyEtherWallet BGP Hijack (eNet AS10297)",
        date_utc="2018-04-24",
        incident_type="origin_hijack",
        victim_asn=16509,
        attacker_asn=10297,
        leaker_or_peer_asn=6939,
        mrt_month="2018.04",
        mrt_date="20180424",
        warmup_windows=("1050", "1055", "1100"),
        incident_windows=("1105", "1110", "1115"),
        caida_file="20180401.as-rel2.txt.bz2",
        ground_truth_rule="origin_as == 10297 and prefix in 205.251.192.0/21",
    ),
    IncidentSpec(
        incident_id="google_mainone_2018",
        title="MainOne AS37282 / China Telecom AS4809 Google Route Leak",
        date_utc="2018-11-12",
        incident_type="route_leak",
        victim_asn=15169,
        attacker_asn=37282,
        leaker_or_peer_asn=4809,
        mrt_month="2018.11",
        mrt_date="20181112",
        warmup_windows=("2100", "2105"),
        incident_windows=("2110", "2115", "2120"),
        caida_file="20181101.as-rel2.txt.bz2",
        ground_truth_rule="37282 in as_path and 15169 in as_path",
    ),
    IncidentSpec(
        incident_id="verizon_cloudflare_2019",
        title="Allegheny AS396531 / Verizon AS701 BGP Route Leak",
        date_utc="2019-06-24",
        incident_type="route_leak",
        victim_asn=13335,
        attacker_asn=396531,
        leaker_or_peer_asn=701,
        mrt_month="2019.06",
        mrt_date="20190624",
        warmup_windows=("1020", "1025"),
        incident_windows=("1030", "1035", "1040", "1045"),
        caida_file="20190601.as-rel2.txt.bz2",
        ground_truth_rule="396531 in as_path and 701 in as_path",
    ),
    IncidentSpec(
        incident_id="rostelecom_2020",
        title="Rostelecom AS12389 Global Origin Hijack via Rascom AS20764",
        date_utc="2020-04-01",
        incident_type="origin_hijack",
        victim_asn=None,
        attacker_asn=12389,
        leaker_or_peer_asn=20764,
        mrt_month="2020.04",
        mrt_date="20200401",
        warmup_windows=("1910", "1915", "1920"),
        incident_windows=("1925", "1930", "1935"),
        caida_file="20200401.as-rel2.txt.bz2",
        ground_truth_rule="origin_as == 12389 and 20764 in as_path",
    ),
)

_ROUTE53_PREFIX_HEADS = tuple(f"205.251.{octet}." for octet in range(192, 200))


def _is_route53_attack(prefix: str, as_path: list[int]) -> bool:
    return (
        bool(as_path)
        and as_path[-1] == 10297
        and prefix.startswith(_ROUTE53_PREFIX_HEADS)
    )


def _is_google_mainone_attack(_prefix: str, as_path: list[int]) -> bool:
    return 37282 in as_path and 15169 in as_path


def _is_verizon_cloudflare_attack(_prefix: str, as_path: list[int]) -> bool:
    return 396531 in as_path and 701 in as_path


def _is_rostelecom_attack(_prefix: str, as_path: list[int]) -> bool:
    return bool(as_path) and as_path[-1] == 12389 and 20764 in as_path


_INCIDENT_DETECTORS: dict[str, Callable[[str, list[int]], bool]] = {
    "route53_2018": _is_route53_attack,
    "google_mainone_2018": _is_google_mainone_attack,
    "verizon_cloudflare_2019": _is_verizon_cloudflare_attack,
    "rostelecom_2020": _is_rostelecom_attack,
}


def build_file_specs(
    include_annual: bool = True,
    include_incidents: bool = True,
) -> list[DatasetFileSpec]:
    """Return ordered list of all dataset files covered by the specification."""
    specs: list[DatasetFileSpec] = []
    if include_annual:
        for year, mrt_rel, caida_name in ANNUAL_PAIRS:
            mrt_name = Path(mrt_rel).name
            specs.append(
                DatasetFileSpec(
                    rel_path=mrt_name,
                    url=f"{_RIPE_BASE}/{mrt_rel}",
                    kind="mrt",
                    group=f"annual_{year}",
                    role="archive",
                )
            )
            specs.append(
                DatasetFileSpec(
                    rel_path=caida_name,
                    url=f"{_CAIDA_BASE}/{caida_name}",
                    kind="caida_as_rel2",
                    group=f"annual_{year}",
                    role="caida",
                )
            )
    if include_incidents:
        for inc in INCIDENTS:
            base = f"incidents_real/{inc.incident_id}"
            for hhmm in inc.warmup_windows:
                fname = f"updates.{inc.mrt_date}.{hhmm}.gz"
                specs.append(
                    DatasetFileSpec(
                        rel_path=f"{base}/{fname}",
                        url=f"{_RIPE_BASE}/{inc.mrt_month}/{fname}",
                        kind="mrt",
                        group=inc.incident_id,
                        role="warmup",
                    )
                )
            for hhmm in inc.incident_windows:
                fname = f"updates.{inc.mrt_date}.{hhmm}.gz"
                specs.append(
                    DatasetFileSpec(
                        rel_path=f"{base}/{fname}",
                        url=f"{_RIPE_BASE}/{inc.mrt_month}/{fname}",
                        kind="mrt",
                        group=inc.incident_id,
                        role="incident",
                    )
                )
            specs.append(
                DatasetFileSpec(
                    rel_path=f"{base}/{inc.caida_file}",
                    url=f"{_CAIDA_BASE}/{inc.caida_file}",
                    kind="caida_as_rel2",
                    group=inc.incident_id,
                    role="caida",
                )
            )
    return specs


def compute_sha256(path: Path) -> str:
    """Compute SHA-256 hex digest using streaming 64 KiB reads."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def _remote_content_length(url: str, timeout_s: int = 20) -> int | None:
    req = urllib.request.Request(
        url, method="HEAD", headers={"User-Agent": _USER_AGENT}
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            raw = resp.headers.get("Content-Length")
            return int(raw) if raw is not None else None
    except (urllib.error.URLError, ValueError):
        return None


def download_if_missing(
    spec: DatasetFileSpec,
    data_dir: Path,
    expected_sha256: str | None = None,
    force: bool = False,
) -> tuple[str, Path]:
    """Download ``spec`` atomically unless a valid local copy already exists."""
    dest = data_dir / spec.rel_path
    dest.parent.mkdir(parents=True, exist_ok=True)

    if not force and dest.exists() and dest.stat().st_size > 0:
        if expected_sha256 is not None:
            if compute_sha256(dest) == expected_sha256:
                return ("cached_sha256", dest)
        else:
            remote_len = _remote_content_length(spec.url)
            if remote_len is None or dest.stat().st_size == remote_len:
                return ("cached_size", dest)

    tmp = dest.with_suffix(dest.suffix + ".part")
    req = urllib.request.Request(spec.url, headers={"User-Agent": _USER_AGENT})
    with urllib.request.urlopen(req, timeout=120) as resp, tmp.open("wb") as out:
        while chunk := resp.read(65536):
            out.write(chunk)
    tmp.replace(dest)
    return ("downloaded", dest)


def _extract_mrt_announcement(
    entry_data: dict[str, Any],
) -> tuple[int | None, list[str], list[int]]:
    """Extract (timestamp, announced_prefixes, as_path) from an mrtparse record."""
    ts_raw = entry_data.get("timestamp")
    ts: int | None
    if isinstance(ts_raw, dict) and ts_raw:
        ts = int(next(iter(ts_raw.keys())))
    elif isinstance(ts_raw, int):
        ts = ts_raw
    else:
        ts = None

    bgp = entry_data.get("bgp_message")
    if not isinstance(bgp, dict):
        return (ts, [], [])

    as_path: list[int] = []
    mp_prefixes: list[str] = []
    for attr in bgp.get("path_attributes", []):
        attr_type = attr.get("type")
        if not isinstance(attr_type, dict):
            continue
        if 2 in attr_type:
            for seg in attr.get("value", []):
                as_path.extend(int(asn) for asn in seg.get("value", []))
        elif 14 in attr_type:
            val = attr.get("value")
            if isinstance(val, dict):
                for nlri in val.get("nlri", []):
                    mp_prefixes.append(f"{nlri.get('prefix')}/{nlri.get('length')}")

    v4_prefixes = [
        f"{nlri.get('prefix')}/{nlri.get('length')}" for nlri in bgp.get("nlri", [])
    ]
    return (ts, v4_prefixes + mp_prefixes, as_path)


def verify_single_file(args: tuple[DatasetFileSpec, str, str | None]) -> dict[str, Any]:
    """Verify integrity, compute SHA-256, and extract parsed telemetry counts."""
    spec, data_dir_str, expected_sha = args
    path = Path(data_dir_str) / spec.rel_path
    if not path.exists():
        raise FileNotFoundError(f"Missing dataset file: {path}")

    size_bytes = path.stat().st_size
    sha256 = compute_sha256(path)
    sha256_match = expected_sha is None or sha256 == expected_sha
    if not sha256_match:
        raise ValueError(
            f"SHA-256 mismatch for {spec.rel_path}: got {sha256}, expected {expected_sha}"
        )

    record: dict[str, Any] = {
        "rel_path": spec.rel_path,
        "url": spec.url,
        "kind": spec.kind,
        "group": spec.group,
        "role": spec.role,
        "size_bytes": size_bytes,
        "sha256": sha256,
    }

    if spec.kind == "caida_as_rel2":
        edges = 0
        asns: set[int] = set()
        with bz2.open(path, "rt", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                parts = stripped.split("|")
                if len(parts) < 3:
                    continue
                asns.add(int(parts[0]))
                asns.add(int(parts[1]))
                edges += 1
        record["edges"] = edges
        record["asns"] = len(asns)
        return record

    if mrtparse is None:
        raise RuntimeError(
            "mrtparse is required to verify MRT files. Run inside the project venv."
        )

    total_records = 0
    total_announcements = 0
    attack_announcements = 0
    attack_samples: list[dict[str, Any]] = []
    detector = _INCIDENT_DETECTORS.get(spec.group)

    for entry in mrtparse.Reader(str(path)):
        total_records += 1
        ts, prefixes, as_path = _extract_mrt_announcement(entry.data)
        if not prefixes or not as_path:
            continue
        total_announcements += len(prefixes)
        if detector is None:
            continue
        for pfx in prefixes:
            if detector(pfx, as_path):
                attack_announcements += 1
                if len(attack_samples) < 5:
                    attack_samples.append(
                        {
                            "timestamp": ts,
                            "prefix": pfx,
                            "origin_as": as_path[-1],
                            "as_path": list(as_path),
                        }
                    )

    record["mrt_records"] = total_records
    record["total_announcements"] = total_announcements
    if detector is not None:
        record["attack_announcements"] = attack_announcements
        record["attack_samples"] = attack_samples
    return record


def _load_expected_sha256(manifest_path: Path) -> dict[str, str]:
    if not manifest_path.exists():
        return {}
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    return {
        item["rel_path"]: item["sha256"]
        for item in data.get("files", [])
        if "rel_path" in item and "sha256" in item
    }


def _build_manifest_payload(records: list[dict[str, Any]]) -> dict[str, Any]:
    incident_summaries: dict[str, Any] = {}
    for inc in INCIDENTS:
        inc_records = [r for r in records if r["group"] == inc.incident_id]
        if not inc_records:
            continue
        mrt_recs = [r for r in inc_records if r["kind"] == "mrt"]
        samples: list[dict[str, Any]] = []
        for r in mrt_recs:
            for s in r.get("attack_samples", []):
                if len(samples) < 6:
                    samples.append({"file": Path(r["rel_path"]).name, **s})
        incident_summaries[inc.incident_id] = {
            "title": inc.title,
            "date_utc": inc.date_utc,
            "incident_type": inc.incident_type,
            "victim_asn": inc.victim_asn,
            "attacker_asn": inc.attacker_asn,
            "leaker_or_peer_asn": inc.leaker_or_peer_asn,
            "ground_truth_rule": inc.ground_truth_rule,
            "total_announcements": sum(
                r.get("total_announcements", 0) for r in mrt_recs
            ),
            "attack_announcements": sum(
                r.get("attack_announcements", 0) for r in mrt_recs
            ),
            "warmup_attack_announcements": sum(
                r.get("attack_announcements", 0)
                for r in mrt_recs
                if r["role"] == "warmup"
            ),
            "incident_window_attack_announcements": sum(
                r.get("attack_announcements", 0)
                for r in mrt_recs
                if r["role"] == "incident"
            ),
            "attack_samples": samples,
        }

    return {
        "schema_version": "1.0",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "collector": "rrc00",
        "caida_series": "as-relationships/serial-2",
        "incident_summaries": incident_summaries,
        "files": records,
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Download and SHA-256/MRT-verify RouteAegis public datasets."
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=DEFAULT_DATA_DIR,
        help=f"Target directory (default: {DEFAULT_DATA_DIR})",
    )
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="Skip HTTP downloads and verify files already present on disk.",
    )
    parser.add_argument(
        "--force-download",
        action="store_true",
        help="Re-download files even if already present locally.",
    )
    parser.add_argument(
        "--check-manifest",
        action="store_true",
        help="Require SHA-256 digests to match existing provenance_manifest.json.",
    )
    parser.add_argument(
        "--write-manifest",
        action="store_true",
        help="Write/overwrite provenance_manifest.json after verification.",
    )
    parser.add_argument(
        "--annual-only",
        action="store_true",
        help="Process only the 2021-2026 annual archive pairs.",
    )
    parser.add_argument(
        "--incidents-only",
        action="store_true",
        help="Process only the 4 real historical BGP incidents.",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=4,
        help="Parallel worker count for downloads and MRT verification (default: 4).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.annual_only and args.incidents_only:
        raise SystemExit("Cannot combine --annual-only and --incidents-only.")

    specs = build_file_specs(
        include_annual=not args.incidents_only,
        include_incidents=not args.annual_only,
    )
    manifest_path = args.data_dir / DEFAULT_MANIFEST_NAME
    expected_sha_map = (
        _load_expected_sha256(manifest_path) if args.check_manifest else {}
    )

    if not args.verify_only:
        with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
            results = pool.map(
                lambda s: download_if_missing(
                    s,
                    args.data_dir,
                    expected_sha256=expected_sha_map.get(s.rel_path),
                    force=args.force_download,
                ),
                specs,
            )
            for spec, (status, _) in zip(specs, results, strict=True):
                print(f"[download] {status:14s} {spec.rel_path}", flush=True)

    verify_jobs = [
        (spec, str(args.data_dir), expected_sha_map.get(spec.rel_path))
        for spec in specs
    ]
    with ProcessPoolExecutor(max_workers=max(1, args.workers)) as pool:
        records = list(pool.map(verify_single_file, verify_jobs))

    for rec in records:
        if rec["kind"] == "caida_as_rel2":
            print(
                f"[verified] {rec['rel_path']:62s} sha256={rec['sha256'][:12]} "
                f"edges={rec['edges']} asns={rec['asns']}",
                flush=True,
            )
        else:
            atk = (
                f" attack_ann={rec['attack_announcements']}"
                if "attack_announcements" in rec
                else ""
            )
            print(
                f"[verified] {rec['rel_path']:62s} sha256={rec['sha256'][:12]} "
                f"rec={rec['mrt_records']} ann={rec['total_announcements']}{atk}",
                flush=True,
            )

    if args.write_manifest:
        payload = _build_manifest_payload(records)
        manifest_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(f"[manifest] wrote {manifest_path}", flush=True)

    return 0


if __name__ == "__main__":
    sys.exit(main())
