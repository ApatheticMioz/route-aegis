#!/usr/bin/env python3
"""Benchmark Quarantined ACI vs 5 baselines across real RIPE RIS MRT streams.

Runs four empirical experiments grounded in CAIDA AS-relationships and real
RIPE RIS ``rrc00`` BGP4MP updates:
  1. Multi-year real RIPE RIS drift across 2021, 2023, 2024, 2025, and 2026.
  2. 100k+ continuous real BGP stream from ``updates.20261115.1200.gz``
     (comparing feedback-free vs closed-loop Q-ACI).
  3. Sustained 500-update attack burst quarantine vs poisoning collapse.
  4. Combined upward covariate drift + sustained 500-attack burst stress test.

Writes complete structured telemetry and metrics to ``results/mrt_stream_benchmark.json``.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from cnet_engine.drift import (
    SIX_METHODS,
    run_combined_drift_burst_experiment,
    run_continuous_100k_experiment,
    run_multiyear_mrt_experiment,
    run_sustained_burst_experiment,
)
from cnet_engine.telemetry.mrt_reader import CAIDARelationships

DATA_DIR = _REPO_ROOT / "benchmarks" / "data"
DEFAULT_CAIDA_PATH = DATA_DIR / "20261101.as-rel2.txt.bz2"
DEFAULT_OUTPUT_PATH = _REPO_ROOT / "results" / "mrt_stream_benchmark.json"

MULTIYEAR_FILES: tuple[tuple[str, Path], ...] = (
    ("2021", DATA_DIR / "updates.20211101.0000.gz"),
    ("2023", DATA_DIR / "updates.20231101.0000.gz"),
    ("2024", DATA_DIR / "updates.20241101.0000.gz"),
    ("2025", DATA_DIR / "updates.20251101.0000.gz"),
    ("2026", DATA_DIR / "updates.20261115.1200.gz"),
)

YEAR_CAIDA_FILES: dict[str, Path] = {
    "2021": DATA_DIR / "20211101.as-rel2.txt.bz2",
    "2023": DATA_DIR / "20231101.as-rel2.txt.bz2",
    "2024": DATA_DIR / "20241101.as-rel2.txt.bz2",
    "2025": DATA_DIR / "20251101.as-rel2.txt.bz2",
    "2026": DATA_DIR / "20261101.as-rel2.txt.bz2",
}


def run_benchmark(
    caida_path: Path = DEFAULT_CAIDA_PATH,
    output_path: Path = DEFAULT_OUTPUT_PATH,
) -> dict[str, Any]:
    """Execute all four MRT + CAIDA comparative evaluations and save JSON."""
    t_total = time.perf_counter()
    t0 = time.perf_counter()
    caida = CAIDARelationships.from_file(caida_path)
    caida_load_s = round(time.perf_counter() - t0, 3)

    year_caida: dict[str, Path | CAIDARelationships] = {
        yr: (caida if p == caida_path else p)
        for yr, p in YEAR_CAIDA_FILES.items()
        if p.exists()
    }

    multiyear = run_multiyear_mrt_experiment(
        caida=caida,
        year_files=MULTIYEAR_FILES,
        year_caida_files=year_caida,
        per_epoch_warmup=True,
        per_year_limit=10_000,
        attacks_per_year=200,
        target_alpha=0.01,
        seed=42,
    )
    continuous_100k = run_continuous_100k_experiment(
        caida=caida,
        mrt_2026_path=MULTIYEAR_FILES[-1][1],
        max_updates=120_000,
        target_alpha=0.01,
        seed=42,
    )
    sustained_burst = run_sustained_burst_experiment(
        caida=caida,
        mrt_2026_path=MULTIYEAR_FILES[-1][1],
        burst_size=500,
        target_alpha=0.01,
        seed=42,
    )
    combined_drift_burst = run_combined_drift_burst_experiment(
        caida=caida,
        mrt_2026_path=MULTIYEAR_FILES[-1][1],
        target_alpha=0.01,
        burst_size=500,
        seed=42,
    )

    total_elapsed_s = round(time.perf_counter() - t_total, 3)
    report: dict[str, Any] = {
        "benchmark": "routeaegis_mrt_stream_benchmark",
        "caida_file": str(caida_path.relative_to(_REPO_ROOT)),
        "caida_asns": caida.num_asns,
        "caida_edges": caida.num_edges,
        "caida_load_s": caida_load_s,
        "total_elapsed_s": total_elapsed_s,
        "methods": list(SIX_METHODS),
        "multiyear_drift": multiyear,
        "continuous_100k_stream": continuous_100k,
        "sustained_500_burst_quarantine": sustained_burst,
        "combined_drift_burst": combined_drift_burst,
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def _print_summary(report: dict[str, Any]) -> None:
    print(
        f"CAIDA loaded: {report['caida_asns']} ASNs, {report['caida_edges']} edges "
        f"in {report['caida_load_s']}s | Total benchmark runtime: {report['total_elapsed_s']}s"
    )
    print("\n=== (1) Multi-Year RIPE RIS rrc00 Aggregate (2021..2026) ===")
    agg = report["multiyear_drift"]["aggregate"]
    for m in report["methods"]:
        r = agg[m]
        print(
            f"  {m:18s}: Recall={r['recall']:.4f}, Precision={r['precision']:.4f}, "
            f"FDR={r['fdr']:.4f}, FPR={r['fpr']:.4f}, F1={r['f1']:.4f}"
        )

    c100 = report["continuous_100k_stream"]
    print(
        f"\n=== (2) 100k+ Continuous Real 2026 MRT Stream "
        f"({c100['total_updates_streamed']} updates in {c100['stream_elapsed_s']}s, "
        f"{c100['stream_throughput_ups']} ups/s stream, "
        f"{c100['eval_throughput_ups']} ups/s eval) ==="
    )
    for m in c100["methods"]:
        r = c100["methods"][m]
        print(f"  {m:28s}: alerts={r['alerts']:6d} ({100.0 * r['alert_rate']:.2f}%)")

    sb = report["sustained_500_burst_quarantine"]
    print(
        f"\n=== (3) Sustained {sb['burst_size']}-Attack Burst Quarantine Test "
        f"(quarantined={sb['qaci_quarantine_buffer_len']}, clean_win={sb['qaci_clean_window_len']}) ==="
    )
    for m in report["methods"]:
        b = sb["methods"][m]["burst_500"]
        p = sb["methods"][m]["post_burst_probes"]
        ov = sb["methods"][m]["overall"]
        print(
            f"  {m:18s}: BurstRecall={b['recall']:.4f} ({b['tp']}/{sb['burst_size']}), "
            f"PostProbeRecall={p['recall']:.4f}, OverallFPR={ov['fpr']:.4f}, OverallF1={ov['f1']:.4f}"
        )

    cd = report["combined_drift_burst"]
    print(
        f"\n=== (4) Combined Covariate-Drift + {cd['burst_size']}-Attack Burst "
        f"(gauss_thr={cd['gaussian_4sigma_threshold']:.4f}, static_q={cd['static_threshold']:.4f}) ==="
    )
    for m in cd["methods"]:
        ov = cd["methods"][m]["overall"]
        dr = cd["methods"][m]["covariate_drift"]
        bu = cd["methods"][m]["burst_500"]
        pp = cd["methods"][m]["post_burst_probes"]
        print(
            f"  {m:30s}: OvF1={ov['f1']:.4f}, OvFDR={ov['fdr']:.4f}, "
            f"DriftFPR={dr['fpr']:.4f}, BurstRec={bu['recall']:.4f}, ProbeRec={pp['recall']:.4f}"
        )


def main() -> None:
    """CLI entrypoint for running the MRT stream comparative benchmark."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT_PATH,
        help="Destination path for JSON report.",
    )
    args = parser.parse_args()
    report = run_benchmark(output_path=args.output)
    _print_summary(report)


if __name__ == "__main__":
    main()
