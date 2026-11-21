#!/usr/bin/env python3
"""Full publication-grade statistical sweep & ablation suite for SieveBGP / RouteAegis.

Executes all seven experimental suites over the zero-magic-number ``cnet_engine``:
  1. Exp 1: Multi-Epoch Real RIPE RIS Drift (10 seeds: 2024 -> 2025 -> 2026)
  2. Exp 2: Sustained 500-Attack Burst Poisoning (10 seeds, 6 methods + traces)
  3. Exp 3: Combined Covariate Drift + 500-Attack Burst (10 seeds, 7 methods)
  4. Exp 4: Contiguous 6-Year Archive 2021..2026 (5 seeds, 6 methods)
  5. Exp 5: Continuous 120,000-Update 2026 Stream Throughput, Latency & Peer Share
  6. Exp 6: Full Component Ablation (9 variants) & Hyperparameter Sensitivity (5 seeds)
  7. Exp 7: RouteLLM-232 Taxonomy Benchmark + Zero-Token Gating Projection

Writes structured JSON results to ``results/sievebgp_full_experiments.json``.
"""

from __future__ import annotations

import argparse
import gc
import importlib.metadata
import json
import math
import multiprocessing as mp
import os
import platform
import random
import subprocess
import sys
import time
from collections import Counter
from collections.abc import Sequence
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any

import numpy as np
from scipy.stats import wilcoxon  # type: ignore[import-untyped]
from sklearn.ensemble import IsolationForest
from sklearn.metrics import average_precision_score
from sklearn.neighbors import LocalOutlierFactor

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from benchmarks.routellm_232.loader import RouteLLMBenchmark
from cnet_engine.conformal.adaptive_conformal import (
    QuarantinedAdaptiveConformalCalibrator,
)
from cnet_engine.drift import (
    DEFAULT_DATA_DIR,
    SIX_METHODS,
    _compute_binary_metrics,
    _NaiveACIBaseline,
    _qaci_alert,
    _record_outcome,
    _synthesize_caida_attack_update,
    run_combined_drift_burst_experiment,
    run_continuous_100k_experiment,
    run_drift_evaluation,
    run_multiyear_mrt_experiment,
    run_sustained_burst_experiment,
)
from cnet_engine.embeddings.as_embedder import ASEmbedder
from cnet_engine.embeddings.gao_rexford import validate_valley_free
from cnet_engine.pipeline import CNetPipeline
from cnet_engine.scoring.scorer import NonConformityScorer, ScoreBreakdown
from cnet_engine.telemetry.mrt_reader import CAIDARelationships, stream_mrt_updates
from core.schema import BGPUpdate

SEEDS_10: list[int] = [101, 202, 303, 404, 505, 606, 707, 808, 909, 1010]
SEEDS_5: list[int] = [101, 202, 303, 404, 505]
PIPELINE_SEED: int = 42

DEFAULT_OUTPUT_PATH = _REPO_ROOT / "results" / "sievebgp_full_experiments.json"

SIX_YEAR_MRT_FILES: tuple[tuple[str, Path], ...] = (
    ("2021", DEFAULT_DATA_DIR / "updates.20211101.0000.gz"),
    ("2022", DEFAULT_DATA_DIR / "updates.20221101.0000.gz"),
    ("2023", DEFAULT_DATA_DIR / "updates.20231101.0000.gz"),
    ("2024", DEFAULT_DATA_DIR / "updates.20241101.0000.gz"),
    ("2025", DEFAULT_DATA_DIR / "updates.20251101.0000.gz"),
    ("2026", DEFAULT_DATA_DIR / "updates.20261115.1200.gz"),
)

SIX_YEAR_CAIDA_PATHS: dict[str, Path] = {
    "2021": DEFAULT_DATA_DIR / "20211101.as-rel2.txt.bz2",
    "2022": DEFAULT_DATA_DIR / "20221101.as-rel2.txt.bz2",
    "2023": DEFAULT_DATA_DIR / "20231101.as-rel2.txt.bz2",
    "2024": DEFAULT_DATA_DIR / "20241101.as-rel2.txt.bz2",
    "2025": DEFAULT_DATA_DIR / "20251101.as-rel2.txt.bz2",
    "2026": DEFAULT_DATA_DIR / "20261101.as-rel2.txt.bz2",
}

SEVEN_METHODS: tuple[str, ...] = (
    "quarantined_aci",
    "closed_loop_quarantined_aci",
    "naive_aci",
    "static_conformal",
    "gaussian_4sigma",
    "isolation_forest",
    "lof",
)

ROUTING_CATEGORIES: tuple[str, ...] = (
    "subprefix_hijack",
    "exact_prefix_hijack",
    "route_leak",
    "as_path_poisoning",
    "benign_traffic_engineering",
)

# Shared read-only objects populated in parent before fork() for copy-on-write workers.
_SHARED: dict[str, Any] = {}


# ============================================================================ #
# Statistical & Environment Helpers
# ============================================================================ #
def _agg_stats(values: Sequence[float | None]) -> dict[str, Any]:
    """Compute n, mean, sample std (ddof=1), and 95% CI half-width (1.96 * std / sqrt(n))."""
    valid = [float(v) for v in values if v is not None and math.isfinite(float(v))]
    n = len(valid)
    if n == 0:
        return {
            "n": 0,
            "mean": None,
            "std": None,
            "ci95": None,
            "min": None,
            "max": None,
        }
    arr = np.asarray(valid, dtype=np.float64)
    mean = float(arr.mean())
    std = float(arr.std(ddof=1)) if n > 1 else 0.0
    ci95 = float(1.96 * std / math.sqrt(n)) if n > 1 else 0.0
    return {
        "n": n,
        "mean": mean,
        "std": std,
        "ci95": ci95,
        "min": float(arr.min()),
        "max": float(arr.max()),
    }


def _safe_wilcoxon(x: Sequence[float], y: Sequence[float]) -> dict[str, Any]:
    """Paired two-sided Wilcoxon signed-rank test handling zero-difference edge cases."""
    xa = np.asarray(x, dtype=np.float64)
    ya = np.asarray(y, dtype=np.float64)
    if xa.shape != ya.shape or xa.size == 0:
        raise ValueError(f"Mismatched paired sample shapes: {xa.shape} vs {ya.shape}")
    diffs = xa - ya
    nonzero = diffs[np.abs(diffs) > 1e-12]
    mean_diff = float(diffs.mean())
    if nonzero.size == 0:
        return {
            "statistic": 0.0,
            "p_value": 1.0,
            "n_pairs": int(xa.size),
            "n_nonzero": 0,
            "mean_diff": mean_diff,
            "note": "all_paired_differences_zero",
        }
    res = wilcoxon(xa, ya, zero_method="wilcox", alternative="two-sided")
    return {
        "statistic": float(res.statistic),
        "p_value": float(res.pvalue),
        "n_pairs": int(xa.size),
        "n_nonzero": int(nonzero.size),
        "mean_diff": mean_diff,
        "note": None,
    }


def _get_pkg_version(name: str) -> str:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return "not_installed"


def _read_cpu_model() -> str:
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.exists():
        for line in cpuinfo.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.lower().startswith("model name"):
                _, val = line.split(":", 1)
                return val.strip()
    return platform.processor() or platform.machine()


def _read_ram_info() -> dict[str, Any]:
    meminfo = Path("/proc/meminfo")
    if meminfo.exists():
        for line in meminfo.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("MemTotal:"):
                kb = int(line.split()[1])
                return {
                    "total_kb": kb,
                    "total_gib": round(kb / (1024.0 * 1024.0), 2),
                }
    return {"total_kb": None, "total_gib": None}


def _git_metadata() -> dict[str, Any]:
    def _run_git(*args: str) -> str:
        try:
            out = subprocess.check_output(
                ["git", *args],
                cwd=str(_REPO_ROOT),
                stderr=subprocess.DEVNULL,
                text=True,
            )
            return out.strip()
        except (subprocess.SubprocessError, OSError):
            return "unknown"

    status_out = _run_git("status", "--porcelain")
    return {
        "commit": _run_git("rev-parse", "HEAD"),
        "short_commit": _run_git("rev-parse", "--short", "HEAD"),
        "branch": _run_git("rev-parse", "--abbrev-ref", "HEAD"),
        "dirty": bool(status_out and status_out != "unknown"),
    }


def collect_environment_metadata(n_workers: int) -> dict[str, Any]:
    """Collect hardware, OS, package versions, git state, and seed lists."""
    return {
        "cpu_model": _read_cpu_model(),
        "cpu_cores_logical": os.cpu_count(),
        "worker_processes": n_workers,
        "ram": _read_ram_info(),
        "os": {
            "system": platform.system(),
            "release": platform.release(),
            "version": platform.version(),
            "machine": platform.machine(),
            "platform": platform.platform(),
        },
        "python_version": platform.python_version(),
        "python_implementation": platform.python_implementation(),
        "packages": {
            "numpy": _get_pkg_version("numpy"),
            "scipy": _get_pkg_version("scipy"),
            "scikit-learn": _get_pkg_version("scikit-learn"),
            "pydantic": _get_pkg_version("pydantic"),
            "mrtparse": _get_pkg_version("mrtparse"),
        },
        "git": _git_metadata(),
        "seeds": {
            "exp1_multiepoch_10_seeds": list(SEEDS_10),
            "exp2_burst_10_seeds": list(SEEDS_10),
            "exp3_combined_10_seeds": list(SEEDS_10),
            "exp4_sixyear_5_seeds": list(SEEDS_5),
            "exp5_stream_seed": PIPELINE_SEED,
            "exp6_ablation_hp_5_seeds": list(SEEDS_5),
            "exp7_routellm_seed": PIPELINE_SEED,
        },
    }


# ============================================================================ #
# Exp 1: Multi-Epoch Real RIPE RIS Drift (10 seeds)
# ============================================================================ #
def _exp1_worker(seed: int) -> dict[str, Any]:
    res = run_drift_evaluation(
        target_fdr=0.01,
        window_size=500,
        adaptation_rate=0.005,
        seed=seed,
    )
    records = res["records"]
    epoch_names = [ep["epoch"] for ep in res["aci"]]

    method_map = {
        "static": ("static", "static_alert"),
        "aci": ("aci", "qaci_alert"),
        "aci_closed_loop": ("aci_closed_loop", "qaci_closed_alert"),
    }

    per_epoch: dict[str, dict[str, dict[str, Any]]] = {}
    overall: dict[str, dict[str, Any]] = {}

    for m_label, (res_key, alert_field) in method_map.items():
        per_epoch[m_label] = {}
        tot_tp = tot_fp = tot_tn = tot_fn = 0
        ttds: list[int] = []
        for ep_idx, ep_name in enumerate(epoch_names):
            ep_dict = res[res_key][ep_idx]
            ep_recs = [r for r in records if r["epoch_idx"] == ep_idx]
            y_true = [1 if r["is_attack"] else 0 for r in ep_recs]

            if m_label == "static":
                y_score = [float(r["score"]) for r in ep_recs]
            elif m_label == "aci":
                y_score = [1.0 - float(r["p_t"]) for r in ep_recs]
            else:
                y_score = [float(r["score"]) - float(r["q_t_closed"]) for r in ep_recs]

            auprc = (
                float(average_precision_score(y_true, y_score)) if any(y_true) else 0.0
            )
            raw_auprc = (
                float(average_precision_score(y_true, [float(r["score"]) for r in ep_recs]))
                if any(y_true)
                else 0.0
            )

            # Time to detection: 1-indexed update count from epoch start to 1st TP
            ttd: int | None = None
            first_attack_step: int | None = None
            for local_i, r in enumerate(ep_recs):
                if r["is_attack"]:
                    if first_attack_step is None:
                        first_attack_step = local_i + 1
                    if r[alert_field]:
                        ttd = local_i + 1
                        break
            if ttd is not None:
                ttds.append(ttd)

            fpr = float(ep_dict["empirical_fpr"])
            per_epoch[m_label][ep_name] = {
                "fdr": float(ep_dict["empirical_fdr"]),
                "fpr": fpr,
                "recall": float(ep_dict["recall"]),
                "f1": float(ep_dict["f1"]),
                "fp_count": int(ep_dict["fp"]),
                "tp_count": int(ep_dict["tp"]),
                "marginal_coverage_error": abs(fpr - 0.01),
                "auprc": auprc,
                "raw_score_auprc": raw_auprc,
                "time_to_detection": ttd,
                "first_attack_step": first_attack_step,
            }
            tot_tp += int(ep_dict["tp"])
            tot_fp += int(ep_dict["fp"])
            tot_tn += int(ep_dict["tn"])
            tot_fn += int(ep_dict["fn"])

        ov = _compute_binary_metrics(tot_tp, tot_fp, tot_tn, tot_fn)
        y_true_all = [1 if r["is_attack"] else 0 for r in records]
        if m_label == "static":
            y_score_all = [float(r["score"]) for r in records]
        elif m_label == "aci":
            y_score_all = [1.0 - float(r["p_t"]) for r in records]
        else:
            y_score_all = [float(r["score"]) - float(r["q_t_closed"]) for r in records]
        ov_auprc = float(average_precision_score(y_true_all, y_score_all))
        ov_raw_auprc = float(
            average_precision_score(y_true_all, [float(r["score"]) for r in records])
        )
        overall[m_label] = {
            "fdr": float(ov["fdr"]),
            "fpr": float(ov["fpr"]),
            "recall": float(ov["recall"]),
            "f1": float(ov["f1"]),
            "fp_count": int(ov["fp"]),
            "tp_count": int(ov["tp"]),
            "marginal_coverage_error": abs(float(ov["fpr"]) - 0.01),
            "auprc": ov_auprc,
            "raw_score_auprc": ov_raw_auprc,
            "time_to_detection": (
                float(np.mean(ttds)) if ttds else None
            ),
        }

    sampled = records[::25]
    q_trace = [
        {
            "step": int(r["step"]),
            "epoch_idx": int(r["epoch_idx"]),
            "q_t": float(r["q_t"]),
            "q_t_closed": float(r["q_t_closed"]),
            "alpha_t": float(r["alpha_t"]),
        }
        for r in sampled
    ]
    return {
        "seed": seed,
        "epoch_names": epoch_names,
        "static_threshold": float(res["static_threshold"]),
        "per_epoch": per_epoch,
        "overall": overall,
        "q_trace": q_trace,
    }


def run_exp1(n_workers: int) -> dict[str, Any]:
    """Exp 1: Multi-epoch real RIPE RIS drift across 10 seeds."""
    t0 = time.perf_counter()
    ctx = mp.get_context("fork")
    with ProcessPoolExecutor(max_workers=min(n_workers, 4), mp_context=ctx) as pool:
        seed_runs = list(pool.map(_exp1_worker, SEEDS_10))

    epoch_names: list[str] = seed_runs[0]["epoch_names"]
    methods = ("static", "aci", "aci_closed_loop")
    metrics = (
        "fdr",
        "fpr",
        "recall",
        "f1",
        "fp_count",
        "marginal_coverage_error",
        "auprc",
        "raw_score_auprc",
        "time_to_detection",
    )

    per_epoch_agg: dict[str, dict[str, dict[str, Any]]] = {}
    for ep_name in epoch_names:
        per_epoch_agg[ep_name] = {}
        for m in methods:
            per_epoch_agg[ep_name][m] = {
                met: _agg_stats([sr["per_epoch"][m][ep_name][met] for sr in seed_runs])
                for met in metrics
            }

    overall_agg: dict[str, dict[str, Any]] = {}
    for m in methods:
        overall_agg[m] = {
            met: _agg_stats([sr["overall"][m][met] for sr in seed_runs])
            for met in metrics
        }

    ep2 = epoch_names[2]
    wilcoxon_ep2: dict[str, dict[str, Any]] = {}
    for q_method in ("aci", "aci_closed_loop"):
        wilcoxon_ep2[f"{q_method}_vs_static"] = {}
        for met in ("fdr", "fpr", "f1"):
            x = [float(sr["per_epoch"][q_method][ep2][met]) for sr in seed_runs]
            y = [float(sr["per_epoch"]["static"][ep2][met]) for sr in seed_runs]
            wilcoxon_ep2[f"{q_method}_vs_static"][met] = _safe_wilcoxon(x, y)

    # 10-seed q_t trajectory sampled every 25 steps across the 2,400 steps
    n_pts = len(seed_runs[0]["q_trace"])
    static_thresh_stats = _agg_stats([sr["static_threshold"] for sr in seed_runs])
    q_t_trajectory: list[dict[str, Any]] = []
    for idx in range(n_pts):
        pt0 = seed_runs[0]["q_trace"][idx]
        q_open_stats = _agg_stats([sr["q_trace"][idx]["q_t"] for sr in seed_runs])
        q_closed_stats = _agg_stats(
            [sr["q_trace"][idx]["q_t_closed"] for sr in seed_runs]
        )
        alpha_stats = _agg_stats([sr["q_trace"][idx]["alpha_t"] for sr in seed_runs])
        q_t_trajectory.append(
            {
                "step": pt0["step"],
                "epoch_idx": pt0["epoch_idx"],
                "q_t_mean": q_open_stats["mean"],
                "q_t_std": q_open_stats["std"],
                "q_t_closed_mean": q_closed_stats["mean"],
                "q_t_closed_std": q_closed_stats["std"],
                "alpha_t_mean": alpha_stats["mean"],
                "alpha_t_std": alpha_stats["std"],
            }
        )

    return {
        "experiment": "exp1_multiepoch_real_ripe_ris_drift",
        "seeds": list(SEEDS_10),
        "config": {
            "alpha": 0.01,
            "window_size": 500,
            "gamma": 0.005,
            "epochs": epoch_names,
            "n_steps_per_epoch": 800,
            "total_steps": 2400,
        },
        "elapsed_s": round(time.perf_counter() - t0, 3),
        "static_threshold": static_thresh_stats,
        "per_epoch": per_epoch_agg,
        "overall": overall_agg,
        "epoch2_wilcoxon_vs_static": wilcoxon_ep2,
        "q_t_trajectory_step25": q_t_trajectory,
    }


# ============================================================================ #
# Exp 2: Sustained 500-Attack Burst Poisoning (10 seeds + Fig. 3 traces)
# ============================================================================ #
def _run_sustained_burst_with_traces(
    caida: CAIDARelationships,
    clean_pool: Sequence[BGPUpdate],
    *,
    burst_size: int = 500,
    target_alpha: float = 0.01,
    seed: int = 42,
) -> dict[str, Any]:
    """Exact mirror of ``run_sustained_burst_experiment`` capturing q_t & recall traces."""
    rng = random.Random(seed)
    warmup = list(clean_pool[:2000])
    pre_benign = list(clean_pool[2000:2500])
    post_benign = list(clean_pool[2500:3000])

    attacker_pool = list(caida.stub_asns[:600])
    attack_kinds = (
        "route_leak",
        "subprefix_hijack",
        "exact_prefix_hijack",
        "as_path_poisoning",
    )
    burst_attacks = [
        _synthesize_caida_attack_update(
            rng,
            caida,
            warmup[i % 1000],
            attack_kinds[i % len(attack_kinds)],
            float(i + 1),
            attacker_pool,
        )
        for i in range(burst_size)
    ]
    post_probes = [
        _synthesize_caida_attack_update(
            rng,
            caida,
            warmup[(500 + i) % 1000],
            attack_kinds[i % len(attack_kinds)],
            float(2000 + i),
            attacker_pool,
        )
        for i in range(50)
    ]

    seq_items = (
        [(u, False) for u in pre_benign]
        + [(u, True) for u in burst_attacks]
        + [(u, False) for u in post_benign]
        + [(u, True) for u in post_probes]
    )

    sc = NonConformityScorer(ASEmbedder(caida=caida), caida=caida)
    sc.fit_baseline(warmup[:1000])
    cal_bds = [sc.score_components(u) for u in warmup[1000:2000]]
    cal_scores = np.array([b.score for b in cal_bds], dtype=np.float64)
    cal_feats = np.array(
        [(b.d_shift, b.v_origin, b.v_valley, b.v_loop) for b in cal_bds],
        dtype=np.float64,
    )

    qaci = QuarantinedAdaptiveConformalCalibrator(
        target_alpha=target_alpha, window_size=1000, gamma=0.005
    )
    qaci.warm_fill(cal_scores.tolist())
    naive = _NaiveACIBaseline(
        cal_scores, target_alpha=target_alpha, window_size=1000, gamma=0.005
    )
    static_q = float(np.quantile(cal_scores, 1.0 - target_alpha))
    gauss_thr = float(
        cal_scores.mean() + 4.0 * max(1e-6, float(cal_scores.std(ddof=1)))
    )
    iso = IsolationForest(contamination=target_alpha, random_state=seed).fit(cal_feats)
    lof = LocalOutlierFactor(
        n_neighbors=20, contamination=target_alpha, novelty=True
    ).fit(cal_feats)

    test_bds = [sc.score_components(u) for u, _ in seq_items]
    test_feats = np.array(
        [(b.d_shift, b.v_origin, b.v_valley, b.v_loop) for b in test_bds],
        dtype=np.float64,
    )
    iso_alerts = iso.predict(test_feats) == -1
    lof_alerts = lof.predict(test_feats) == -1

    phase_stats: dict[str, dict[str, list[int]]] = {
        m: {
            "overall": [0, 0, 0, 0],
            "burst": [0, 0, 0, 0],
            "post_probe": [0, 0, 0, 0],
        }
        for m in SIX_METHODS
    }

    burst_start = len(pre_benign)
    burst_end = burst_start + len(burst_attacks)
    post_probe_start = burst_end + len(post_benign)

    qaci_q_trace: list[float] = []
    naive_q_trace: list[float] = []
    method_step_alerts: dict[str, list[bool]] = {m: [] for m in SIX_METHODS}

    for idx, ((_, is_att), bd) in enumerate(zip(seq_items, test_bds)):
        s = bd.score
        naive_arr = np.asarray(naive.window, dtype=np.float64)
        naive_q = float(np.quantile(naive_arr, 1.0 - float(naive.alpha)))
        naive_q_trace.append(naive_q)

        diag_q = qaci.step(s)
        qaci_q_trace.append(float(diag_q["q_t"]))
        al_q = _qaci_alert(diag_q)
        al_n = naive.step(s)

        decisions = {
            "quarantined_aci": al_q,
            "naive_aci": al_n,
            "static_conformal": bool(s > static_q),
            "gaussian_4sigma": bool(s > gauss_thr),
            "isolation_forest": bool(iso_alerts[idx]),
            "lof": bool(lof_alerts[idx]),
        }
        for m, al in decisions.items():
            method_step_alerts[m].append(al)
            buckets = ["overall"]
            if burst_start <= idx < burst_end:
                buckets.append("burst")
            elif idx >= post_probe_start:
                buckets.append("post_probe")
            for b in buckets:
                _record_outcome(phase_stats[m][b], is_att, al)

    methods_summary: dict[str, Any] = {}
    for m in SIX_METHODS:
        ov = _compute_binary_metrics(*phase_stats[m]["overall"])
        bu = _compute_binary_metrics(*phase_stats[m]["burst"])
        pp = _compute_binary_metrics(*phase_stats[m]["post_probe"])
        methods_summary[m] = {
            "overall": ov,
            "burst_500": bu,
            "post_burst_probes": pp,
        }

    # Sample q_t every 10 steps across 1550 steps (plus final index 1549)
    sample_indices = list(range(0, len(seq_items), 10))
    if sample_indices[-1] != len(seq_items) - 1:
        sample_indices.append(len(seq_items) - 1)

    q_trace_sampled = []
    for i in sample_indices:
        if i < burst_start:
            phase = "pre_benign"
        elif i < burst_end:
            phase = "burst_500"
        elif i < post_probe_start:
            phase = "post_benign"
        else:
            phase = "post_probes"
        q_trace_sampled.append(
            {
                "step": i,
                "phase": phase,
                "qaci_q_t": qaci_q_trace[i],
                "naive_q_t": naive_q_trace[i],
            }
        )

    # Rolling recall (window=50) and cumulative recall across the 500-burst, every 10 steps
    burst_checkpoints = list(range(25, burst_size + 1, 25))
    rolling_burst_recall: dict[str, list[float]] = {}
    cum_burst_recall: dict[str, list[float]] = {}
    for m in SIX_METHODS:
        burst_hits = [
            1.0 if method_step_alerts[m][burst_start + j] else 0.0
            for j in range(burst_size)
        ]
        rolling_vals: list[float] = []
        cum_vals: list[float] = []
        for cp in burst_checkpoints:
            lo = max(0, cp - 50)
            rolling_vals.append(float(np.mean(burst_hits[lo:cp])))
            cum_vals.append(float(np.mean(burst_hits[:cp])))
        rolling_burst_recall[m] = rolling_vals
        cum_burst_recall[m] = cum_vals

    return {
        "seed": seed,
        "static_threshold": static_q,
        "gaussian_4sigma_threshold": gauss_thr,
        "qaci_quarantine_buffer_len": len(qaci.quarantine_buffer()),
        "qaci_clean_window_len": len(qaci),
        "methods": methods_summary,
        "q_trace_sampled": q_trace_sampled,
        "burst_checkpoints": burst_checkpoints,
        "rolling_burst_recall": rolling_burst_recall,
        "cum_burst_recall": cum_burst_recall,
    }


def _exp2_worker(seed: int) -> dict[str, Any]:
    caida = _SHARED["caida_2026"]
    clean_pool = _SHARED["burst_clean_pool"]
    return _run_sustained_burst_with_traces(
        caida=caida,
        clean_pool=clean_pool,
        burst_size=500,
        target_alpha=0.01,
        seed=seed,
    )


def run_exp2(n_workers: int, caida_2026: CAIDARelationships) -> dict[str, Any]:
    """Exp 2: Sustained 500-attack burst poisoning across 10 seeds."""
    t0 = time.perf_counter()
    mrt_2026 = DEFAULT_DATA_DIR / "updates.20261115.1200.gz"

    all_ann = [
        u
        for u in stream_mrt_updates(mrt_2026, collector="rrc00", max_updates=12_000)
        if u.update_type == "A"
    ]
    clean_pool = [
        u for u in all_ann if validate_valley_free(u.as_path, caida_2026).is_valley_free
    ]
    if len(clean_pool) < 3000:
        raise RuntimeError(f"Insufficient clean valley-free updates: {len(clean_pool)}")

    _SHARED["caida_2026"] = caida_2026
    _SHARED["burst_clean_pool"] = clean_pool

    # Cross-check exact parity against cnet_engine.drift.run_sustained_burst_experiment on seed 101
    ref = run_sustained_burst_experiment(
        caida=caida_2026,
        mrt_2026_path=mrt_2026,
        burst_size=500,
        target_alpha=0.01,
        seed=SEEDS_10[0],
    )

    ctx = mp.get_context("fork")
    with ProcessPoolExecutor(max_workers=n_workers, mp_context=ctx) as pool:
        seed_runs = list(pool.map(_exp2_worker, SEEDS_10))

    for m in SIX_METHODS:
        assert seed_runs[0]["methods"][m]["overall"] == ref["methods"][m]["overall"], (
            f"Parity mismatch on {m} overall"
        )
        assert (
            seed_runs[0]["methods"][m]["burst_500"] == ref["methods"][m]["burst_500"]
        ), f"Parity mismatch on {m} burst_500"

    methods_agg: dict[str, dict[str, Any]] = {}
    for m in SIX_METHODS:
        methods_agg[m] = {
            "overall_f1": _agg_stats(
                [sr["methods"][m]["overall"]["f1"] for sr in seed_runs]
            ),
            "overall_recall": _agg_stats(
                [sr["methods"][m]["overall"]["recall"] for sr in seed_runs]
            ),
            "overall_fdr": _agg_stats(
                [sr["methods"][m]["overall"]["fdr"] for sr in seed_runs]
            ),
            "overall_fpr": _agg_stats(
                [sr["methods"][m]["overall"]["fpr"] for sr in seed_runs]
            ),
            "burst_recall": _agg_stats(
                [sr["methods"][m]["burst_500"]["recall"] for sr in seed_runs]
            ),
            "post_probe_recall": _agg_stats(
                [sr["methods"][m]["post_burst_probes"]["recall"] for sr in seed_runs]
            ),
        }

    # Wilcoxon p-values: Q-ACI vs Naive ACI, Gaussian 4sigma, IForest (plus static/LOF)
    wilcoxon_cmp: dict[str, dict[str, Any]] = {}
    cmp_targets = ("naive_aci", "gaussian_4sigma", "isolation_forest", "static_conformal", "lof")
    for base in cmp_targets:
        wilcoxon_cmp[f"quarantined_aci_vs_{base}"] = {
            "overall_f1": _safe_wilcoxon(
                [sr["methods"]["quarantined_aci"]["overall"]["f1"] for sr in seed_runs],
                [sr["methods"][base]["overall"]["f1"] for sr in seed_runs],
            ),
            "overall_fdr": _safe_wilcoxon(
                [sr["methods"]["quarantined_aci"]["overall"]["fdr"] for sr in seed_runs],
                [sr["methods"][base]["overall"]["fdr"] for sr in seed_runs],
            ),
            "overall_fpr": _safe_wilcoxon(
                [sr["methods"]["quarantined_aci"]["overall"]["fpr"] for sr in seed_runs],
                [sr["methods"][base]["overall"]["fpr"] for sr in seed_runs],
            ),
            "burst_recall": _safe_wilcoxon(
                [sr["methods"]["quarantined_aci"]["burst_500"]["recall"] for sr in seed_runs],
                [sr["methods"][base]["burst_500"]["recall"] for sr in seed_runs],
            ),
            "post_probe_recall": _safe_wilcoxon(
                [sr["methods"]["quarantined_aci"]["post_burst_probes"]["recall"] for sr in seed_runs],
                [sr["methods"][base]["post_burst_probes"]["recall"] for sr in seed_runs],
            ),
        }

    # 10-seed threshold q_t trace for Fig. 3
    n_pts = len(seed_runs[0]["q_trace_sampled"])
    q_t_trace: list[dict[str, Any]] = []
    for idx in range(n_pts):
        pt0 = seed_runs[0]["q_trace_sampled"][idx]
        qaci_q_s = _agg_stats(
            [sr["q_trace_sampled"][idx]["qaci_q_t"] for sr in seed_runs]
        )
        naive_q_s = _agg_stats(
            [sr["q_trace_sampled"][idx]["naive_q_t"] for sr in seed_runs]
        )
        q_t_trace.append(
            {
                "step": pt0["step"],
                "phase": pt0["phase"],
                "qaci_q_t_mean": qaci_q_s["mean"],
                "qaci_q_t_std": qaci_q_s["std"],
                "naive_q_t_mean": naive_q_s["mean"],
                "naive_q_t_std": naive_q_s["std"],
            }
        )

    checkpoints = seed_runs[0]["burst_checkpoints"]
    rolling_trace: dict[str, list[dict[str, Any]]] = {}
    cum_trace: dict[str, list[dict[str, Any]]] = {}
    for m in SIX_METHODS:
        rolling_trace[m] = []
        cum_trace[m] = []
        for cp_i, cp in enumerate(checkpoints):
            r_s = _agg_stats(
                [sr["rolling_burst_recall"][m][cp_i] for sr in seed_runs]
            )
            c_s = _agg_stats([sr["cum_burst_recall"][m][cp_i] for sr in seed_runs])
            rolling_trace[m].append(
                {
                    "burst_step": cp,
                    "global_step": 500 + cp,
                    "mean": r_s["mean"],
                    "std": r_s["std"],
                }
            )
            cum_trace[m].append(
                {
                    "burst_step": cp,
                    "global_step": 500 + cp,
                    "mean": c_s["mean"],
                    "std": c_s["std"],
                }
            )

    return {
        "experiment": "exp2_sustained_500_attack_burst_poisoning",
        "seeds": list(SEEDS_10),
        "config": {
            "alpha": 0.01,
            "window_size": 1000,
            "gamma": 0.005,
            "pre_benign": 500,
            "burst_size": 500,
            "post_benign": 500,
            "post_probes": 50,
        },
        "elapsed_s": round(time.perf_counter() - t0, 3),
        "static_threshold": _agg_stats([sr["static_threshold"] for sr in seed_runs]),
        "gaussian_4sigma_threshold": _agg_stats(
            [sr["gaussian_4sigma_threshold"] for sr in seed_runs]
        ),
        "qaci_quarantine_buffer_len": _agg_stats(
            [sr["qaci_quarantine_buffer_len"] for sr in seed_runs]
        ),
        "methods": methods_agg,
        "wilcoxon_tests": wilcoxon_cmp,
        "traces_fig3": {
            "q_t_trace_step10": q_t_trace,
            "rolling_burst_recall_win50": rolling_trace,
            "cumulative_burst_recall": cum_trace,
        },
    }


# ============================================================================ #
# Exp 3: Combined Covariate Drift + 500-Attack Burst (10 seeds, 7 methods)
# ============================================================================ #
def _exp3_worker(seed: int) -> dict[str, Any]:
    caida_2026: CAIDARelationships = _SHARED["caida_2026"]
    mrt_2026 = DEFAULT_DATA_DIR / "updates.20261115.1200.gz"
    res = run_combined_drift_burst_experiment(
        caida=caida_2026,
        mrt_2026_path=mrt_2026,
        target_alpha=0.01,
        window_size=500,
        gamma=0.005,
        seed=seed,
    )
    out: dict[str, dict[str, float]] = {}
    for m in SEVEN_METHODS:
        ov = res["methods"][m]["overall"]
        dr = res["methods"][m]["covariate_drift"]
        bu = res["methods"][m]["burst_500"]
        pp = res["methods"][m]["post_burst_probes"]
        drift_fpr = float(dr["fpr"])
        out[m] = {
            "drift_fpr": drift_fpr,
            "burst_recall": float(bu["recall"]),
            "post_probe_recall": float(pp["recall"]),
            "overall_fdr": float(ov["fdr"]),
            "overall_f1": float(ov["f1"]),
            "overall_recall": float(ov["recall"]),
            "marginal_coverage_error": abs(drift_fpr - 0.01),
        }
    return {
        "seed": seed,
        "static_threshold": float(res["static_threshold"]),
        "gaussian_4sigma_threshold": float(res["gaussian_4sigma_threshold"]),
        "qaci_open_clean_window_len": int(res["qaci_open_clean_window_len"]),
        "qaci_open_quarantine_buffer_len": int(res["qaci_open_quarantine_buffer_len"]),
        "qaci_closed_clean_window_len": int(res["qaci_closed_clean_window_len"]),
        "qaci_closed_quarantine_buffer_len": int(
            res["qaci_closed_quarantine_buffer_len"]
        ),
        "methods": out,
    }


def run_exp3(n_workers: int, caida_2026: CAIDARelationships) -> dict[str, Any]:
    """Exp 3: Combined covariate drift + 500-attack burst across 10 seeds."""
    t0 = time.perf_counter()
    _SHARED["caida_2026"] = caida_2026

    ctx = mp.get_context("fork")
    with ProcessPoolExecutor(max_workers=min(n_workers, 4), mp_context=ctx) as pool:
        seed_runs = list(pool.map(_exp3_worker, SEEDS_10))

    metrics = (
        "drift_fpr",
        "burst_recall",
        "post_probe_recall",
        "overall_fdr",
        "overall_f1",
        "overall_recall",
        "marginal_coverage_error",
    )
    methods_agg: dict[str, dict[str, Any]] = {}
    for m in SEVEN_METHODS:
        methods_agg[m] = {
            met: _agg_stats([sr["methods"][m][met] for sr in seed_runs])
            for met in metrics
        }

    wilcoxon_cmp: dict[str, dict[str, Any]] = {}
    baselines = (
        "naive_aci",
        "static_conformal",
        "gaussian_4sigma",
        "isolation_forest",
        "lof",
    )
    for q_method in ("quarantined_aci", "closed_loop_quarantined_aci"):
        other_targets = list(baselines) + (
            ["closed_loop_quarantined_aci"]
            if q_method == "quarantined_aci"
            else ["quarantined_aci"]
        )
        for base in other_targets:
            key = f"{q_method}_vs_{base}"
            wilcoxon_cmp[key] = {
                met: _safe_wilcoxon(
                    [sr["methods"][q_method][met] for sr in seed_runs],
                    [sr["methods"][base][met] for sr in seed_runs],
                )
                for met in metrics
            }

    return {
        "experiment": "exp3_combined_covariate_drift_and_500_burst",
        "seeds": list(SEEDS_10),
        "config": {
            "alpha": 0.01,
            "window_size": 500,
            "gamma": 0.005,
            "drift_steps": 1000,
            "burst_size": 500,
            "post_benign_steps": 500,
            "probe_count": 50,
        },
        "elapsed_s": round(time.perf_counter() - t0, 3),
        "static_threshold": _agg_stats([sr["static_threshold"] for sr in seed_runs]),
        "gaussian_4sigma_threshold": _agg_stats(
            [sr["gaussian_4sigma_threshold"] for sr in seed_runs]
        ),
        "methods": methods_agg,
        "wilcoxon_tests": wilcoxon_cmp,
    }


# ============================================================================ #
# Exp 4: Contiguous 6-Year Archive (2021..2026) — 5 seeds
# ============================================================================ #
def _exp4_worker(seed: int) -> dict[str, Any]:
    year_caida: dict[str, CAIDARelationships] = _SHARED["six_year_caida"]
    return run_multiyear_mrt_experiment(
        caida=year_caida["2026"],
        year_files=SIX_YEAR_MRT_FILES,
        year_caida_files=year_caida,
        per_epoch_warmup=True,
        per_year_limit=10_000,
        attacks_per_year=200,
        target_alpha=0.01,
        seed=seed,
    )


def run_exp4(
    n_workers: int, six_year_caida: dict[str, CAIDARelationships]
) -> dict[str, Any]:
    """Exp 4: Contiguous 6-year archive (2021..2026) across 5 seeds."""
    t0 = time.perf_counter()
    _SHARED["six_year_caida"] = six_year_caida

    ctx = mp.get_context("fork")
    with ProcessPoolExecutor(max_workers=min(n_workers, 4), mp_context=ctx) as pool:
        seed_runs = list(pool.map(_exp4_worker, SEEDS_5))

    years = [y["year"] for y in seed_runs[0]["years"]]
    met_keys = ("f1", "recall", "precision", "fdr", "fpr")
    exp4_methods = (*SIX_METHODS, "closed_loop_quarantined_aci")
    per_year_agg: dict[str, Any] = {}

    for yr_idx, yr in enumerate(years):
        yr_runs = [sr["years"][yr_idx] for sr in seed_runs]
        yr_methods: dict[str, dict[str, Any]] = {}
        for m in exp4_methods:
            yr_methods[m] = {
                mk: _agg_stats([yr_r["methods"][m][mk] for yr_r in yr_runs])
                for mk in met_keys
            }
        per_year_agg[yr] = {
            "year": yr,
            "caida_file": yr_runs[0]["caida_file"],
            "n_real_updates": yr_runs[0]["n_real_updates"],
            "n_injected_attacks": yr_runs[0]["n_injected_attacks"],
            "natural_valley_rate": _agg_stats(
                [yr_r["natural_valley_rate"] for yr_r in yr_runs]
            ),
            "natural_loop_rate": _agg_stats(
                [yr_r["natural_loop_rate"] for yr_r in yr_runs]
            ),
            "natural_mean_score": _agg_stats(
                [yr_r["natural_mean_score"] for yr_r in yr_runs]
            ),
            "natural_p99_score": _agg_stats(
                [yr_r["natural_p99_score"] for yr_r in yr_runs]
            ),
            "methods": yr_methods,
        }

    aggregate_6yr: dict[str, dict[str, Any]] = {}
    for m in exp4_methods:
        aggregate_6yr[m] = {
            mk: _agg_stats([sr["aggregate"][m][mk] for sr in seed_runs])
            for mk in met_keys
        }

    return {
        "experiment": "exp4_contiguous_6year_archive_2021_2026",
        "seeds": list(SEEDS_5),
        "years": years,
        "config": {
            "per_year_limit": 10_000,
            "attacks_per_year": 200,
            "per_epoch_warmup": True,
            "target_alpha": 0.01,
            "window_size": 1000,
            "gamma": 0.005,
        },
        "elapsed_s": round(time.perf_counter() - t0, 3),
        "per_year": per_year_agg,
        "aggregate_6year": aggregate_6yr,
    }


# ============================================================================ #
# Exp 5: Continuous 120k Stream Throughput, Per-Stage Latency & Peer Share
# ============================================================================ #
def run_exp5(caida_2026: CAIDARelationships) -> dict[str, Any]:
    """Exp 5: 120k continuous stream + 10k per-stage latency + AS204092 peer share."""
    t0 = time.perf_counter()
    mrt_2026 = DEFAULT_DATA_DIR / "updates.20261115.1200.gz"

    continuous_res = run_continuous_100k_experiment(
        caida=caida_2026,
        mrt_2026_path=mrt_2026,
        max_updates=120_000,
        target_alpha=0.01,
        seed=PIPELINE_SEED,
    )

    # Measure peer ASN share across the exact 120,000-update stream
    raw_120k = list(stream_mrt_updates(mrt_2026, collector="rrc00", max_updates=120_000))
    all_peer_counts = Counter(u.peer_asn for u in raw_120k)
    ann_120k = [u for u in raw_120k if u.update_type == "A"]
    ann_peer_counts = Counter(u.peer_asn for u in ann_120k)
    n_raw = len(raw_120k)
    n_ann = len(ann_120k)
    as204092_all = all_peer_counts.get(204092, 0)
    as204092_ann = ann_peer_counts.get(204092, 0)

    top_peers_all = [
        {
            "peer_asn": int(asn),
            "count": int(cnt),
            "share_pct": round(100.0 * cnt / max(1, n_raw), 3),
        }
        for asn, cnt in all_peer_counts.most_common(5)
    ]
    top_peers_ann = [
        {
            "peer_asn": int(asn),
            "count": int(cnt),
            "share_pct": round(100.0 * cnt / max(1, n_ann), 3),
        }
        for asn, cnt in ann_peer_counts.most_common(5)
    ]

    # Per-stage latency breakdown over 10,000 announcements
    n_bench = 10_000
    t_mrt0 = time.perf_counter()
    decoded_10k = list(
        stream_mrt_updates(
            mrt_2026,
            collector="rrc00",
            max_updates=n_bench,
            include_withdrawals=False,
        )
    )
    t_mrt = time.perf_counter() - t_mrt0

    # Warmup on 2,000 announcements, benchmark on 10,000 announcements
    fit_warm = ann_120k[:2000]
    cal_warm = ann_120k[2000:4000]
    bench_anns = ann_120k[4000 : 4000 + n_bench]

    embedder = ASEmbedder(caida=caida_2026)
    scorer = NonConformityScorer(embedder, caida=caida_2026)
    scorer.fit_baseline(fit_warm)
    cal_scores = [scorer.score_components(u).score for u in cal_warm]
    qaci = QuarantinedAdaptiveConformalCalibrator(target_alpha=0.01, window_size=1000)
    qaci.warm_fill(cal_scores[-1000:])

    # Cold-cache embedding timing (fresh embedder, 10k announcements)
    cold_embedder = ASEmbedder(caida=caida_2026)
    t_cold0 = time.perf_counter()
    _ = [cold_embedder.embed_update(u) for u in bench_anns]
    t_cold_embed = time.perf_counter() - t_cold0

    # (b) Steady-state SplitMix64 path embedding
    t_emb0 = time.perf_counter()
    vecs = [embedder.embed_update(u) for u in bench_anns]
    t_emb = time.perf_counter() - t_emb0

    # (c) CAIDA Gao-Rexford + LPM + RMS scoring (precomputed_vec avoids recounting stage b)
    t_sc0 = time.perf_counter()
    bds = [scorer.score_components(u, precomputed_vec=v) for u, v in zip(bench_anns, vecs)]
    t_sc = time.perf_counter() - t_sc0

    # (d) Q-ACI step
    bench_scores = [float(bd.score) for bd in bds]
    t_q0 = time.perf_counter()
    for s in bench_scores:
        qaci.step(s)
    t_q = time.perf_counter() - t_q0

    n_decoded = len(decoded_10k)
    us_mrt = 1e6 * t_mrt / max(1, n_decoded)
    us_emb = 1e6 * t_emb / len(bench_anns)
    us_emb_cold = 1e6 * t_cold_embed / len(bench_anns)
    us_sc = 1e6 * t_sc / len(bench_anns)
    us_q = 1e6 * t_q / len(bench_anns)
    us_infer_total = us_emb + us_sc + us_q
    us_e2e_total = us_mrt + us_infer_total

    return {
        "experiment": "exp5_continuous_120k_stream_and_latency",
        "elapsed_s": round(time.perf_counter() - t0, 3),
        "continuous_120k": continuous_res,
        "peer_distribution": {
            "total_updates": n_raw,
            "total_announcements": n_ann,
            "distinct_peers_all": len(all_peer_counts),
            "distinct_peers_announcements": len(ann_peer_counts),
            "as204092_all_count": int(as204092_all),
            "as204092_all_share_pct": round(100.0 * as204092_all / max(1, n_raw), 3),
            "as204092_ann_count": int(as204092_ann),
            "as204092_ann_share_pct": round(100.0 * as204092_ann / max(1, n_ann), 3),
            "top_5_peers_all": top_peers_all,
            "top_5_peers_announcements": top_peers_ann,
        },
        "per_stage_latency_10k": {
            "n_decoded_announcements": n_decoded,
            "n_bench_announcements": len(bench_anns),
            "stages_us_per_update": {
                "a_mrt_binary_decode": round(us_mrt, 3),
                "b_splitmix64_path_embedding_warm": round(us_emb, 3),
                "b_splitmix64_path_embedding_cold": round(us_emb_cold, 3),
                "c_caida_gao_rexford_rms_scoring": round(us_sc, 3),
                "d_qaci_step": round(us_q, 3),
                "total_in_memory_inference": round(us_infer_total, 3),
                "total_end_to_end": round(us_e2e_total, 3),
            },
            "stage_elapsed_s": {
                "a_mrt_binary_decode": round(t_mrt, 4),
                "b_splitmix64_path_embedding_warm": round(t_emb, 4),
                "b_splitmix64_path_embedding_cold": round(t_cold_embed, 4),
                "c_caida_gao_rexford_rms_scoring": round(t_sc, 4),
                "d_qaci_step": round(t_q, 4),
            },
            "in_memory_throughput_ups": round(1e6 / max(1e-9, us_infer_total), 1),
            "end_to_end_throughput_ups": round(1e6 / max(1e-9, us_e2e_total), 1),
        },
    }


# ============================================================================ #
# Exp 6: Component Ablations (9) + Hyperparameter Sensitivity Sweep (5 seeds)
# ============================================================================ #
def _eval_calibrator_on_combined(
    cal_scores: np.ndarray,
    test_bds: Sequence[ScoreBreakdown],
    items: Sequence[tuple[BGPUpdate, bool]],
    drift_len: int,
    burst_len: int,
    post_len: int,
    *,
    target_alpha: float,
    window_size: int,
    gamma: float,
    enable_quarantine: bool = True,
    freeze_alpha_on_quarantine: bool = True,
    tukey_multiplier: float = 3.0,
    closed_loop: bool = False,
) -> dict[str, float]:
    qcal = QuarantinedAdaptiveConformalCalibrator(
        target_alpha=target_alpha,
        window_size=window_size,
        gamma=gamma,
        enable_quarantine=enable_quarantine,
        freeze_alpha_on_quarantine=freeze_alpha_on_quarantine,
        tukey_multiplier=tukey_multiplier,
    )
    qcal.warmup(cal_scores[-window_size:].tolist())

    buckets = ("overall", "covariate_drift", "burst_500", "post_burst_probes")
    stats: dict[str, list[int]] = {b: [0, 0, 0, 0] for b in buckets}
    burst_end = drift_len + burst_len
    probe_start = burst_end + post_len

    for idx, ((_, is_att), bd) in enumerate(zip(items, test_bds)):
        val = float(bd.score)
        diag = qcal.step(val)
        alerted = _qaci_alert(diag)
        if (
            closed_loop
            and alerted
            and bd.v_origin == 0.0
            and bd.v_valley == 0.0
            and bd.v_loop == 0.0
        ):
            qcal.admit_verified_benign(val, update_alpha=False)

        active = ["overall"]
        if idx < drift_len:
            active.append("covariate_drift")
        elif idx < burst_end:
            active.append("burst_500")
        elif idx >= probe_start:
            active.append("post_burst_probes")

        for b in active:
            _record_outcome(stats[b], bool(is_att), alerted)

    ov = _compute_binary_metrics(*stats["overall"])
    dr = _compute_binary_metrics(*stats["covariate_drift"])
    bu = _compute_binary_metrics(*stats["burst_500"])
    pp = _compute_binary_metrics(*stats["post_burst_probes"])
    drift_fpr = float(dr["fpr"])
    return {
        "overall_f1": float(ov["f1"]),
        "overall_fdr": float(ov["fdr"]),
        "overall_recall": float(ov["recall"]),
        "drift_fpr": drift_fpr,
        "burst_recall": float(bu["recall"]),
        "post_probe_recall": float(pp["recall"]),
        "marginal_coverage_error": abs(drift_fpr - target_alpha),
    }


def _exp6_seed_worker(seed: int) -> dict[str, Any]:
    caida_2026: CAIDARelationships = _SHARED["caida_2026"]
    fit_upds: list[BGPUpdate] = _SHARED["comb_fit_upds"]
    cal_upds: list[BGPUpdate] = _SHARED["comb_cal_upds"]
    drift_upds: list[BGPUpdate] = _SHARED["comb_drift_upds"]
    post_upds: list[BGPUpdate] = _SHARED["comb_post_upds"]

    rng = random.Random(int(seed))
    attacker_pool = list(caida_2026.stub_asns[:600])
    attack_kinds = (
        "route_leak",
        "subprefix_hijack",
        "exact_prefix_hijack",
        "as_path_poisoning",
    )
    burst_upds = [
        _synthesize_caida_attack_update(
            rng,
            caida_2026,
            fit_upds[i % len(fit_upds)],
            attack_kinds[i % len(attack_kinds)],
            float(i + 1),
            attacker_pool,
        )
        for i in range(500)
    ]
    probe_upds = [
        _synthesize_caida_attack_update(
            rng,
            caida_2026,
            fit_upds[(150 + i) % len(fit_upds)],
            attack_kinds[i % len(attack_kinds)],
            float(1000 + i),
            attacker_pool,
        )
        for i in range(50)
    ]
    items: list[tuple[BGPUpdate, bool]] = (
        [(u, False) for u in drift_upds]
        + [(u, True) for u in burst_upds]
        + [(u, False) for u in post_upds]
        + [(u, True) for u in probe_upds]
    )

    # Precompute full 4-component scores once for all calibrator/HP variants
    scorer_cache: dict[tuple[bool, bool, bool, bool], tuple[np.ndarray, list[ScoreBreakdown]]] = {}
    scorer_configs = (
        (True, True, True, True),
        (True, True, False, True),   # wo_caida_valley
        (False, True, True, True),   # wo_embedding
        (True, False, True, True),   # wo_origin_check
        (True, True, True, False),   # wo_loop_check
    )
    for use_emb, use_ori, use_val, use_loop in scorer_configs:
        sc = NonConformityScorer(
            ASEmbedder(caida=caida_2026),
            caida=caida_2026,
            use_embedding=use_emb,
            use_origin=use_ori,
            use_valley=use_val,
            use_loop=use_loop,
        )
        sc.fit_baseline(fit_upds)
        c_scores = np.array(
            [sc.score_components(u).score for u in cal_upds], dtype=np.float64
        )
        t_bds = [sc.score_components(u) for u, _ in items]
        scorer_cache[(use_emb, use_ori, use_val, use_loop)] = (c_scores, t_bds)

    full_cal, full_test = scorer_cache[(True, True, True, True)]
    drift_len = len(drift_upds)
    burst_len = len(burst_upds)
    post_len = len(post_upds)

    ablation_specs: list[tuple[str, tuple[bool, bool, bool, bool], dict[str, Any]]] = [
        ("full_qaci_closed", (True, True, True, True), {"closed_loop": True}),
        ("full_qaci_open", (True, True, True, True), {"closed_loop": False}),
        (
            "tukey_inner_fence_k15",
            (True, True, True, True),
            {"tukey_multiplier": 1.5},
        ),
        (
            "wo_alpha_freeze",
            (True, True, True, True),
            {"freeze_alpha_on_quarantine": False},
        ),
        ("wo_quarantine", (True, True, True, True), {"enable_quarantine": False}),
        ("wo_caida_valley", (True, True, False, True), {}),
        ("wo_embedding", (False, True, True, True), {}),
        ("wo_origin_check", (True, False, True, True), {}),
        ("wo_loop_check", (True, True, True, False), {}),
    ]

    ablations_out: dict[str, dict[str, float]] = {}
    for name, sc_key, cal_kwargs in ablation_specs:
        c_sc, t_bd = scorer_cache[sc_key]
        ablations_out[name] = _eval_calibrator_on_combined(
            c_sc,
            t_bd,
            items,
            drift_len,
            burst_len,
            post_len,
            target_alpha=0.01,
            window_size=500,
            gamma=0.005,
            **cal_kwargs,
        )

    # Hyperparameter sensitivity sweeps
    hp_out: dict[str, dict[str, dict[str, float]]] = {
        "window_size": {},
        "gamma": {},
        "target_alpha": {},
    }
    for w_val in (250, 500, 1000, 2000):
        hp_out["window_size"][str(w_val)] = _eval_calibrator_on_combined(
            full_cal,
            full_test,
            items,
            drift_len,
            burst_len,
            post_len,
            target_alpha=0.01,
            window_size=w_val,
            gamma=0.005,
        )
    for g_val in (0.005, 0.01, 0.05, 0.10):
        hp_out["gamma"][str(g_val)] = _eval_calibrator_on_combined(
            full_cal,
            full_test,
            items,
            drift_len,
            burst_len,
            post_len,
            target_alpha=0.01,
            window_size=500,
            gamma=g_val,
        )
    for a_val in (0.005, 0.01, 0.02, 0.05):
        hp_out["target_alpha"][str(a_val)] = _eval_calibrator_on_combined(
            full_cal,
            full_test,
            items,
            drift_len,
            burst_len,
            post_len,
            target_alpha=a_val,
            window_size=500,
            gamma=0.005,
        )

    return {
        "seed": seed,
        "ablations": ablations_out,
        "hyperparameters": hp_out,
    }


def run_exp6(n_workers: int, caida_2026: CAIDARelationships) -> dict[str, Any]:
    """Exp 6: 9 component ablations & 3-axis hyperparameter sensitivity (5 seeds)."""
    t0 = time.perf_counter()
    mrt_2026 = DEFAULT_DATA_DIR / "updates.20261115.1200.gz"
    all_ann = list(
        stream_mrt_updates(
            mrt_2026,
            collector="rrc00",
            max_updates=50_000,
            include_withdrawals=False,
        )
    )
    vf_ann = [
        u for u in all_ann if validate_valley_free(u.as_path, caida_2026).is_valley_free
    ]
    u_r1 = [u for u in vf_ann if u.peer_asn == 24482]
    u_r2 = [u for u in vf_ann if u.peer_asn != 24482]
    if len(u_r1) < 400 or len(u_r2) < 1500:
        raise RuntimeError(
            f"Insufficient real rrc00 regime samples: r1={len(u_r1)}, r2={len(u_r2)}"
        )

    fit_n = min(300, len(u_r1) // 2)
    _SHARED["caida_2026"] = caida_2026
    _SHARED["comb_fit_upds"] = u_r1[:fit_n]
    _SHARED["comb_cal_upds"] = u_r1[fit_n:]
    _SHARED["comb_drift_upds"] = u_r2[:1000]
    _SHARED["comb_post_upds"] = u_r2[1000:1500]

    ctx = mp.get_context("fork")
    with ProcessPoolExecutor(max_workers=min(n_workers, 4), mp_context=ctx) as pool:
        seed_runs = list(pool.map(_exp6_seed_worker, SEEDS_5))

    met_keys = (
        "overall_f1",
        "overall_fdr",
        "overall_recall",
        "drift_fpr",
        "burst_recall",
        "post_probe_recall",
        "marginal_coverage_error",
    )

    ablation_names = list(seed_runs[0]["ablations"].keys())
    ablations_agg: dict[str, dict[str, Any]] = {}
    for name in ablation_names:
        ablations_agg[name] = {
            mk: _agg_stats([sr["ablations"][name][mk] for sr in seed_runs])
            for mk in met_keys
        }

    hp_agg: dict[str, dict[str, dict[str, Any]]] = {}
    for axis in ("window_size", "gamma", "target_alpha"):
        hp_agg[axis] = {}
        for val_str in seed_runs[0]["hyperparameters"][axis]:
            hp_agg[axis][val_str] = {
                mk: _agg_stats(
                    [sr["hyperparameters"][axis][val_str][mk] for sr in seed_runs]
                )
                for mk in met_keys
            }

    # 5-seed post-burst mid-tail probe A/B (freeze_alpha_on_quarantine True vs False)
    freeze_ab_rows: dict[str, list[dict[str, float]]] = {"freeze_true": [], "freeze_false": []}
    for p_seed in SEEDS_5:
        rng_p = np.random.default_rng(p_seed)
        warm_p = [float(x) for x in rng_p.beta(0.5, 3.0, size=1000)]
        for fz_flag, fz_key in ((True, "freeze_true"), (False, "freeze_false")):
            cal_p = QuarantinedAdaptiveConformalCalibrator(
                target_alpha=0.01,
                window_size=1000,
                gamma=0.005,
                freeze_alpha_on_quarantine=fz_flag,
            )
            cal_p.warm_fill(warm_p)
            burst_hits = sum(
                1
                for i in range(500)
                if cal_p.step(0.90 + 0.09 * ((i % 10) / 10.0))["is_alert"]
            )
            alpha_after_burst = float(cal_p.alpha)
            ext_hits = sum(
                1
                for i in range(50)
                if cal_p.step(0.85 + 0.05 * ((i % 10) / 10.0))["is_alert"]
            )
            mild_hits = sum(
                1
                for i in range(50)
                if cal_p.step(0.74 + 0.04 * ((i % 10) / 10.0))["is_alert"]
            )
            freeze_ab_rows[fz_key].append(
                {
                    "seed": float(p_seed),
                    "burst_recall": burst_hits / 500.0,
                    "alpha_after_burst": alpha_after_burst,
                    "extreme_probe_recall": ext_hits / 50.0,
                    "mild_probe_recall": mild_hits / 50.0,
                }
            )

    post_burst_freeze_ab: dict[str, Any] = {}
    for fz_key, rows in freeze_ab_rows.items():
        post_burst_freeze_ab[fz_key] = {
            "per_seed": rows,
            "burst_recall": _agg_stats([r["burst_recall"] for r in rows]),
            "alpha_after_burst": _agg_stats([r["alpha_after_burst"] for r in rows]),
            "extreme_probe_recall": _agg_stats([r["extreme_probe_recall"] for r in rows]),
            "mild_probe_recall": _agg_stats([r["mild_probe_recall"] for r in rows]),
        }

    return {
        "experiment": "exp6_component_ablation_and_hyperparameter_sensitivity",
        "seeds": list(SEEDS_5),
        "dataset": "combined_covariate_drift_and_500_burst",
        "elapsed_s": round(time.perf_counter() - t0, 3),
        "ablation_base_config": {"alpha": 0.01, "window_size": 500, "gamma": 0.005},
        "component_ablations": ablations_agg,
        "hyperparameter_sweeps": {
            "window_size_fixed_alpha_0.01_gamma_0.005": hp_agg["window_size"],
            "gamma_fixed_alpha_0.01_W_500": hp_agg["gamma"],
            "target_alpha_fixed_W_500_gamma_0.005": hp_agg["target_alpha"],
        },
        "post_burst_freeze_ab_5seed": post_burst_freeze_ab,
    }


# ============================================================================ #
# Exp 7: Synthetic RouteLLM-232 Taxonomy Benchmark + Zero-Token Gating
# ============================================================================ #
def _quantiles_summary(vals: Sequence[float]) -> dict[str, float]:
    arr = np.asarray(vals, dtype=np.float64)
    return {
        "n": int(arr.size),
        "min": float(arr.min()),
        "p10": float(np.quantile(arr, 0.10)),
        "p25": float(np.quantile(arr, 0.25)),
        "median": float(np.quantile(arr, 0.50)),
        "mean": float(arr.mean()),
        "p75": float(np.quantile(arr, 0.75)),
        "p90": float(np.quantile(arr, 0.90)),
        "max": float(arr.max()),
    }


def run_exp7(
    caida_2026: CAIDARelationships, exp5_report: dict[str, Any]
) -> dict[str, Any]:
    """Exp 7: RouteLLM-232 taxonomy benchmark & zero-token gating projection."""
    t0 = time.perf_counter()
    bench = RouteLLMBenchmark()
    rib = bench.load_rib_baseline()
    incidents, updates = bench.to_shuffled_bgp_updates(seed=PIPELINE_SEED)

    pipe = CNetPipeline(caida=caida_2026, fdr_alpha=0.01, window_size=1000)
    pipe.fit_baseline(rib)
    envelopes = pipe.process_batch(
        updates,
        incident_ids=[str(inc["incident_id"]) for inc in incidents],
    )

    tp = fp = tn = fn = 0
    cat_records: dict[str, list[tuple[dict[str, Any], Any]]] = {
        c: [] for c in ROUTING_CATEGORIES
    }
    fp_breakdown: list[dict[str, Any]] = []
    all_pvals: list[float] = []
    mal_pvals: list[float] = []
    ben_pvals: list[float] = []

    for inc, env in zip(incidents, envelopes):
        label = str(inc["ground_truth_label"])
        is_malicious = label != "benign_traffic_engineering"
        p_val = float(env.conformal_p_value)
        all_pvals.append(p_val)
        if is_malicious:
            mal_pvals.append(p_val)
        else:
            ben_pvals.append(p_val)

        cat_records[label].append((inc, env))
        if is_malicious:
            if env.is_alert:
                tp += 1
            else:
                fn += 1
        else:
            if env.is_alert:
                fp += 1
                fp_breakdown.append(
                    {
                        "incident_id": str(inc["incident_id"]),
                        "target_prefix": str(env.target_prefix),
                        "announced_origin_as": int(env.announced_origin_as),
                        "as_path": list(env.as_path),
                        "raw_anomaly_score": float(env.raw_anomaly_score),
                        "conformal_p_value": p_val,
                    }
                )
            else:
                tn += 1

    ov = _compute_binary_metrics(tp, fp, tn, fn)
    n_incidents = len(incidents)
    k_star = int(sum(1 for env in envelopes if env.is_alert))
    bh_threshold = float((k_star / n_incidents) * 0.01)

    per_category: dict[str, dict[str, Any]] = {}
    for cat in ROUTING_CATEGORIES:
        pairs = cat_records[cat]
        scores = [float(env.raw_anomaly_score) for _, env in pairs]
        pvals = [float(env.conformal_p_value) for _, env in pairs]
        alerted = int(sum(1 for _, env in pairs if env.is_alert))
        dormant = len(pairs) - alerted
        per_category[cat] = {
            "support": len(pairs),
            "alerted": alerted,
            "dormant": dormant,
            "recall": float(alerted / len(pairs))
            if cat != "benign_traffic_engineering"
            else None,
            "fpr": float(alerted / len(pairs))
            if cat == "benign_traffic_engineering"
            else None,
            "specificity": float(dormant / len(pairs))
            if cat == "benign_traffic_engineering"
            else None,
            "raw_score_min": float(min(scores)),
            "raw_score_mean": float(np.mean(scores)),
            "raw_score_max": float(max(scores)),
            "p_value_min": float(min(pvals)),
            "p_value_median": float(np.median(pvals)),
            "p_value_max": float(max(pvals)),
        }

    c120 = exp5_report["continuous_120k"]
    n_stream_eval = int(c120["evaluated_announcements"])
    qaci_stream_alerts = int(c120["methods"]["quarantined_aci"]["alerts"])
    qaci_stream_rate = float(c120["methods"]["quarantined_aci"]["alert_rate"])
    benign_te = per_category["benign_traffic_engineering"]

    return {
        "experiment": "exp7_routellm_232_churn_gating",
        "seed": PIPELINE_SEED,
        "config": {"window_size": 1000, "alpha": 0.01, "gamma": 0.005},
        "elapsed_s": round(time.perf_counter() - t0, 3),
        "n_rib_baseline": len(rib),
        "n_incidents": n_incidents,
        "bh_k_star": k_star,
        "n_dormant": n_incidents - k_star,
        "alert_rate": float(k_star / n_incidents),
        "bh_fdr_threshold": bh_threshold,
        "envelope_fdr_threshold": float(envelopes[0].fdr_threshold),
        "overall_metrics": {
            **ov,
            "dormant_benign_rate": float(tn / (tn + fp)) if (tn + fp) > 0 else 0.0,
        },
        "per_category": per_category,
        "fp_breakdown": fp_breakdown,
        "p_value_distribution": {
            "all": _quantiles_summary(all_pvals),
            "malicious": _quantiles_summary(mal_pvals),
            "benign": _quantiles_summary(ben_pvals),
        },
        "churn_suppression_summary": {
            "routellm_232": {
                "total_incidents": n_incidents,
                "alerted": k_star,
                "dormant": n_incidents - k_star,
                "churn_suppressed_pct": round(
                    100.0 * (n_incidents - k_star) / n_incidents, 2
                ),
                "benign_te_total": int(benign_te["support"]),
                "benign_te_dormant": int(benign_te["dormant"]),
                "benign_specificity_pct": round(
                    100.0 * float(benign_te["specificity"]), 2
                ),
            },
            "continuous_2026_stream": {
                "evaluated_announcements": n_stream_eval,
                "qaci_alerts": qaci_stream_alerts,
                "qaci_alert_rate": qaci_stream_rate,
                "dormant_announcements": n_stream_eval - qaci_stream_alerts,
                "churn_suppressed_pct": round(100.0 * (1.0 - qaci_stream_rate), 3),
            },
        },
    }


# ============================================================================ #
# Main Driver
# ============================================================================ #
def run_all(output_path: Path, n_workers: int) -> dict[str, Any]:
    """Execute Exp 1..7 and serialize the complete JSON artifact."""
    t_total = time.perf_counter()
    env_meta = collect_environment_metadata(n_workers)

    print(f"[1/7] Running Exp 1 (Multi-epoch RIPE RIS drift, 10 seeds, {n_workers} workers)...")
    exp1 = run_exp1(n_workers)
    print(f"      Done in {exp1['elapsed_s']}s")

    print("[Preload] Loading 6-year CAIDA AS-rel2 graphs (2021..2026)...")
    t_caida = time.perf_counter()
    six_year_caida = {
        yr: CAIDARelationships.from_file(p) for yr, p in SIX_YEAR_CAIDA_PATHS.items()
    }
    caida_2026 = six_year_caida["2026"]
    print(f"      Loaded 6 CAIDA graphs in {round(time.perf_counter() - t_caida, 2)}s")

    print("[2/7] Running Exp 2 (Sustained 500-burst poisoning, 10 seeds, 6 methods)...")
    exp2 = run_exp2(n_workers, caida_2026)
    print(f"      Done in {exp2['elapsed_s']}s")

    print("[3/7] Running Exp 3 (Combined drift + 500-burst, 10 seeds, 7 methods)...")
    exp3 = run_exp3(n_workers, caida_2026)
    print(f"      Done in {exp3['elapsed_s']}s")

    print("[4/7] Running Exp 4 (Contiguous 6-year archive 2021..2026, 5 seeds)...")
    exp4 = run_exp4(n_workers, six_year_caida)
    print(f"      Done in {exp4['elapsed_s']}s")

    # Release 2021..2025 CAIDA graphs before Exp 5..7
    for yr in ("2021", "2022", "2023", "2024", "2025"):
        six_year_caida.pop(yr, None)
    _SHARED.pop("six_year_caida", None)
    gc.collect()

    print("[5/7] Running Exp 5 (120k continuous stream + 10k per-stage latency)...")
    exp5 = run_exp5(caida_2026)
    print(f"      Done in {exp5['elapsed_s']}s")

    print("[6/7] Running Exp 6 (9 ablations + 3-axis hyperparameter sweeps, 5 seeds)...")
    exp6 = run_exp6(n_workers, caida_2026)
    print(f"      Done in {exp6['elapsed_s']}s")

    print("[7/7] Running Exp 7 (RouteLLM-232 taxonomy + zero-token gating)...")
    exp7 = run_exp7(caida_2026, exp5)
    print(f"      Done in {exp7['elapsed_s']}s")

    total_s = round(time.perf_counter() - t_total, 3)
    report: dict[str, Any] = {
        "schema_version": "sievebgp_full_experiments_v1",
        "total_elapsed_s": total_s,
        "environment": env_meta,
        "exp1_multiepoch_drift": exp1,
        "exp2_sustained_burst": exp2,
        "exp3_combined_drift_burst": exp3,
        "exp4_six_year_archive": exp4,
        "exp5_continuous_120k_and_latency": exp5,
        "exp6_ablations_and_hyperparameters": exp6,
        "exp7_routellm_232_gating": exp7,
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Saved complete experimental suite ({total_s}s) -> {output_path}")
    return report


def main() -> None:
    """CLI entrypoint for the SieveBGP full experimental suite."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT_PATH,
        help="Destination JSON path.",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=min(4, os.cpu_count() or 1),
        help="Number of parallel worker processes.",
    )
    args = parser.parse_args()
    run_all(output_path=args.output, n_workers=max(1, int(args.workers)))


if __name__ == "__main__":
    main()
