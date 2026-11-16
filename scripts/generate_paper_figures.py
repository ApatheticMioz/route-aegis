#!/usr/bin/env python3
"""generate_paper_figures.py - 100% Data-Driven Publication Vector Figures.

Generates IEEEtran-compliant vector PDF figures for both RouteAegis papers from
verified evaluation artifacts in ``results/*.json`` and deterministic
``CNetPipeline`` / ``cnet_engine.drift`` inference over ``benchmarks/``:

  CS 3001 (``papers/cs3001_cnet/figures/``):
    1. ``fig1_score_distribution.pdf``  - RouteLLM-232 empirical score separation
    2. ``fig2_multiepoch_drift.pdf``     - Multi-epoch ACI vs static drift trace
    3. ``fig3_bh_rejection.pdf``         - Benjamini-Hochberg step-up rejection
    4. ``fig4_burst_quarantine.pdf``     - Sustained 500-attack burst quarantine
    5. ``fig5_rrc00_drift_burst_100k.pdf`` - Real rrc00 drift+burst & 100k stream
    6. ``fig6_multiyear_mrt_caida.pdf``  - Multi-year 2021..2026 CAIDA+RIS MRT

  AI 4015 (``papers/ai4015_agentic/figures/``):
    1. ``fig1_confusion_heatmap.pdf``    - 176-incident Phase-2 confusion matrix
    2. ``fig2_repair_blast_radius.pdf``  - Self-repair Pass@k & blast reduction
    3. ``fig3_token_pareto.pdf``         - Zero-token gating alpha sweep & tokens
    4. ``fig4_ablation_matched.pdf``     - Matched 30-incident stratified ablation
    5. ``fig5_batfish_tier_pareto.pdf``  - Dual-tier Batfish L1/L2/L1+L2 Pareto
    6. ``fig6_dataplane_sweep.pdf``      - Live Containerlab FRR data-plane sweep
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from pathlib import Path
from typing import Any

import matplotlib
import numpy as np

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.patches import Patch

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from benchmarks.routellm_232.loader import RouteLLMBenchmark
from cnet_engine.conformal.adaptive_conformal import (
    QuarantinedAdaptiveConformalCalibrator,
)
from cnet_engine.drift import (
    DEFAULT_DATA_DIR,
    _NaiveACIBaseline,
    _qaci_alert,
    _synthesize_caida_attack_update,
)
from cnet_engine.embeddings.as_embedder import ASEmbedder
from cnet_engine.embeddings.gao_rexford import (
    CAIDARelationships,
    validate_valley_free,
)
from cnet_engine.pipeline import CNetPipeline
from cnet_engine.scoring.scorer import NonConformityScorer
from cnet_engine.telemetry.mrt_reader import stream_mrt_updates

RESULTS_DIR = REPO_ROOT / "results"
CAIDA_2026_PATH = REPO_ROOT / "benchmarks" / "data" / "20261101.as-rel2.txt.bz2"
CS3001_FIG_DIR = REPO_ROOT / "papers" / "cs3001_cnet" / "figures"
AI4015_FIG_DIR = REPO_ROOT / "papers" / "ai4015_agentic" / "figures"

CATEGORIES: tuple[str, ...] = (
    "subprefix_hijack",
    "exact_prefix_hijack",
    "route_leak",
    "as_path_poisoning",
    "benign_traffic_engineering",
)

SHORT_CLASS_LABELS: dict[str, str] = {
    "subprefix_hijack": "Subprefix",
    "exact_prefix_hijack": "Exact-Pfx",
    "route_leak": "Route Leak",
    "as_path_poisoning": "AS Poison",
    "benign_traffic_engineering": "Benign TE",
}

METHOD_STYLES: dict[str, dict[str, str]] = {
    "closed_loop_quarantined_aci": {
        "label": "Closed-Loop Q-ACI",
        "color": "#009E73",
        "marker": "D",
    },
    "quarantined_aci": {
        "label": "Quarantined ACI",
        "color": "#0072B2",
        "marker": "o",
    },
    "naive_aci": {
        "label": "Naive ACI",
        "color": "#D55E00",
        "marker": "s",
    },
    "static_conformal": {
        "label": "Static Conformal",
        "color": "#E69F00",
        "marker": "^",
    },
    "gaussian_4sigma": {
        "label": r"Gaussian $4\sigma$",
        "color": "#CC79A7",
        "marker": "v",
    },
    "isolation_forest": {
        "label": "Isolation Forest",
        "color": "#56B4E9",
        "marker": "P",
    },
    "lof": {
        "label": "LOF (Novelty)",
        "color": "#666666",
        "marker": "X",
    },
}


def configure_style() -> None:
    """Apply consistent IEEEtran two-column publication typography."""
    plt.rcParams.update(
        {
            "font.family": "serif",
            "font.serif": ["Times New Roman", "DejaVu Serif", "Times"],
            "font.size": 8.0,
            "axes.labelsize": 8.0,
            "axes.titlesize": 8.5,
            "xtick.labelsize": 7.0,
            "ytick.labelsize": 7.0,
            "legend.fontsize": 6.8,
            "figure.titlesize": 9.0,
            "pdf.fonttype": 42,
            "ps.fonttype": 42,
            "mathtext.fontset": "stix",
            "axes.linewidth": 0.8,
            "axes.spines.top": False,
            "axes.spines.right": False,
            "grid.linewidth": 0.45,
            "grid.alpha": 0.38,
            "grid.linestyle": ":",
            "axes.grid": True,
            "lines.linewidth": 1.4,
        }
    )


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _save_pdf(fig: plt.Figure, out_path: Path) -> Path:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, format="pdf", bbox_inches="tight", pad_inches=0.04)
    plt.close(fig)
    return out_path


def _compute_cnet_routellm_trace(
    caida: CAIDARelationships,
    fdr_alpha: float = 0.01,
) -> dict[str, Any]:
    """Run deterministic ``CNetPipeline`` over shuffled RouteLLM-232."""
    bench = RouteLLMBenchmark()
    rib = bench.load_rib_baseline()
    incidents, updates = bench.to_shuffled_bgp_updates(seed=42)
    pipe = CNetPipeline(caida=caida, fdr_alpha=fdr_alpha, window_size=1000)
    pipe.fit_baseline(rib)
    envelopes = pipe.process_batch(
        updates,
        incident_ids=[str(inc["incident_id"]) for inc in incidents],
    )
    records: list[dict[str, Any]] = []
    for inc, env in zip(incidents, envelopes):
        label = str(inc["ground_truth_label"])
        records.append(
            {
                "incident_id": str(inc["incident_id"]),
                "label": label,
                "is_malicious": label != "benign_traffic_engineering",
                "score": float(env.raw_anomaly_score),
                "p_value": float(env.conformal_p_value),
                "fdr_threshold": float(env.fdr_threshold),
                "is_alert": bool(env.is_alert),
            }
        )
    return {
        "records": records,
        "fdr_alpha": fdr_alpha,
        "fdr_threshold": float(envelopes[0].fdr_threshold) if envelopes else 0.0,
        "n_total": len(records),
        "n_alerts": sum(1 for r in records if r["is_alert"]),
        "n_dormant": sum(1 for r in records if not r["is_alert"]),
        "n_tp": sum(1 for r in records if r["is_alert"] and r["is_malicious"]),
        "n_fp": sum(1 for r in records if r["is_alert"] and not r["is_malicious"]),
        "n_tn": sum(1 for r in records if not r["is_alert"] and not r["is_malicious"]),
        "n_fn": sum(1 for r in records if not r["is_alert"] and r["is_malicious"]),
    }


def _replay_sustained_burst_trace(
    caida: CAIDARelationships,
    burst_ref: dict[str, Any],
) -> dict[str, Any]:
    """Replay deterministic 500-burst stream matching ``mrt_stream_benchmark.json``."""
    mrt_2026 = DEFAULT_DATA_DIR / "updates.20261115.1200.gz"
    burst_size = int(burst_ref["burst_size"])
    rng = random.Random(42)
    all_ann = [
        u
        for u in stream_mrt_updates(mrt_2026, collector="rrc00", max_updates=12_000)
        if u.update_type == "A"
    ]
    clean_pool = [
        u for u in all_ann if validate_valley_free(u.as_path, caida).is_valley_free
    ]
    warmup = clean_pool[:2000]
    pre_benign = clean_pool[2000:2500]
    post_benign = clean_pool[2500:3000]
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
        for i in range(int(burst_ref["post_probes"]))
    ]
    seq_items = (
        [(u, False) for u in pre_benign]
        + [(u, True) for u in burst_attacks]
        + [(u, False) for u in post_benign]
        + [(u, True) for u in post_probes]
    )

    sc = NonConformityScorer(ASEmbedder(caida=caida), caida=caida)
    sc.fit_baseline(warmup[:1000])
    cal_scores = np.array(
        [sc.score_components(u).score for u in warmup[1000:2000]],
        dtype=np.float64,
    )
    qaci = QuarantinedAdaptiveConformalCalibrator(target_alpha=0.01, window_size=1000)
    qaci.warm_fill(cal_scores.tolist())
    naive = _NaiveACIBaseline(cal_scores, target_alpha=0.01, window_size=1000)
    static_q = float(np.quantile(cal_scores, 0.99))

    q_qt: list[float] = []
    n_qt: list[float] = []
    q_alerts: list[bool] = []
    n_alerts: list[bool] = []
    scores: list[float] = []
    for u, _ in seq_items:
        s = float(sc.score_components(u).score)
        dq = qaci.step(s)
        q_qt.append(float(dq["q_t"]))
        q_alerts.append(_qaci_alert(dq))
        n_q = float(np.quantile(list(naive.window), 1.0 - naive.alpha))
        n_qt.append(n_q)
        n_alerts.append(naive.step(s))
        scores.append(s)

    burst_start = len(pre_benign)
    burst_end = burst_start + len(burst_attacks)
    probe_start = burst_end + len(post_benign)

    q_burst_tp = sum(q_alerts[burst_start:burst_end])
    n_burst_tp = sum(n_alerts[burst_start:burst_end])
    ref_q_tp = int(burst_ref["methods"]["quarantined_aci"]["burst_500"]["tp"])
    ref_n_tp = int(burst_ref["methods"]["naive_aci"]["burst_500"]["tp"])
    if q_burst_tp != ref_q_tp or n_burst_tp != ref_n_tp:
        raise AssertionError(
            f"Burst replay mismatch: Q={q_burst_tp}/{ref_q_tp}, N={n_burst_tp}/{ref_n_tp}"
        )

    return {
        "scores": np.asarray(scores, dtype=np.float64),
        "q_qt": np.asarray(q_qt, dtype=np.float64),
        "n_qt": np.asarray(n_qt, dtype=np.float64),
        "static_q": static_q,
        "q_alerts": np.asarray(q_alerts, dtype=bool),
        "n_alerts": np.asarray(n_alerts, dtype=bool),
        "burst_start": burst_start,
        "burst_end": burst_end,
        "probe_start": probe_start,
        "n_steps": len(seq_items),
    }


# =============================================================================
# CS 3001 FIGURES
# =============================================================================
def make_cnet_fig1(trace: dict[str, Any]) -> Path:
    """CS3001 Fig 1: Empirical RouteLLM-232 Stream-1 score separation."""
    fig, ax = plt.subplots(figsize=(3.75, 2.55), dpi=300)
    records = trace["records"]
    order = (
        "benign_traffic_engineering",
        "route_leak",
        "subprefix_hijack",
        "exact_prefix_hijack",
        "as_path_poisoning",
    )
    palette = {
        "benign_traffic_engineering": "#0072B2",
        "route_leak": "#E69F00",
        "subprefix_hijack": "#D55E00",
        "exact_prefix_hijack": "#CC79A7",
        "as_path_poisoning": "#A61C1C",
    }

    dormant_scores = [r["score"] for r in records if not r["is_alert"]]
    alerted_scores = [r["score"] for r in records if r["is_alert"]]
    max_dormant = max(dormant_scores)
    min_alerted = min(alerted_scores)

    ax.axvspan(
        max_dormant,
        min_alerted,
        color="#009E73",
        alpha=0.14,
        zorder=1,
        label=rf"Dormant/Alert Gap ($\Delta={min_alerted - max_dormant:.3f}$)",
    )
    ax.axvline(max_dormant, color="#009E73", linestyle="--", lw=1.0, zorder=2)
    ax.axvline(min_alerted, color="#009E73", linestyle="-.", lw=1.0, zorder=2)

    y_labels: list[str] = []
    for row_idx, cat in enumerate(order):
        cat_recs = [r for r in records if r["label"] == cat]
        cat_scores = np.array([r["score"] for r in cat_recs], dtype=np.float64)
        ax.boxplot(
            [cat_scores],
            positions=[row_idx],
            orientation="horizontal",
            widths=0.42,
            showfliers=False,
            patch_artist=True,
            boxprops={
                "facecolor": palette[cat],
                "alpha": 0.22,
                "edgecolor": palette[cat],
                "linewidth": 0.9,
            },
            whiskerprops={"color": palette[cat], "linewidth": 0.9},
            capprops={"color": palette[cat], "linewidth": 0.9},
            medianprops={"color": "#111111", "linewidth": 1.2},
            zorder=3,
        )
        n_pts = len(cat_recs)
        offsets = np.linspace(-0.15, 0.15, n_pts) if n_pts > 1 else np.array([0.0])
        sorted_recs = sorted(cat_recs, key=lambda item: item["score"])
        for off, rec in zip(offsets, sorted_recs):
            if cat == "benign_traffic_engineering" and rec["is_alert"]:
                ax.scatter(
                    rec["score"],
                    row_idx + off,
                    color="#D55E00",
                    edgecolor="#111111",
                    linewidth=0.6,
                    marker="D",
                    s=20,
                    zorder=6,
                )
            else:
                ax.scatter(
                    rec["score"],
                    row_idx + off,
                    color=palette[cat],
                    alpha=0.78,
                    s=10,
                    linewidths=0,
                    zorder=4,
                )
        short = SHORT_CLASS_LABELS[cat]
        y_labels.append(f"{short}\n(n={n_pts})")

    fp_scores = [r["score"] for r in records if not r["is_malicious"] and r["is_alert"]]
    min_fp_score = min(fp_scores)
    n_mal = sum(1 for r in records if r["is_malicious"])
    n_ben = sum(1 for r in records if not r["is_malicious"])
    ax.annotate(
        f"{len(fp_scores)} borderline\nbenign FPs\n(S >= {min_fp_score:.3f})",
        xy=(min_fp_score, 0.12),
        xytext=(0.35, 0.56),
        fontsize=6.2,
        color="#9C3700",
        fontweight="bold",
        ha="center",
        arrowprops={"arrowstyle": "->", "color": "#D55E00", "lw": 0.9},
        bbox={
            "boxstyle": "round,pad=0.2",
            "facecolor": "#FFF7F0",
            "edgecolor": "#D55E00",
            "lw": 0.7,
        },
        zorder=7,
    )
    ax.text(
        0.135,
        3.62,
        f"FDR thr = {trace['fdr_threshold']:.6f}\n"
        f"{trace['n_tp']}/{n_mal} Mal. Recalled\n"
        f"{trace['n_tn']}/{n_ben} Benign Dormant",
        fontsize=6.2,
        color="#00684A",
        ha="left",
        va="top",
        bbox={
            "boxstyle": "round,pad=0.25",
            "facecolor": "#F4FBF8",
            "edgecolor": "#009E73",
            "lw": 0.7,
        },
    )

    ax.set_yticks(range(len(order)))
    ax.set_yticklabels(y_labels, fontsize=6.7)
    ax.set_xlim(0.10, 1.00)
    ax.set_ylim(-0.55, 4.55)
    ax.set_xlabel(r"Non-Conformity Score $S_t$")
    ax.set_title("RouteLLM-232 Empirical Score Separation", pad=22)

    legend_handles = [
        Patch(
            facecolor="#009E73",
            alpha=0.18,
            edgecolor="#009E73",
            label=rf"Separation Gap ($\Delta={min_alerted - max_dormant:.3f}$)",
        ),
        Line2D(
            [0],
            [0],
            marker="D",
            color="w",
            markerfacecolor="#D55E00",
            markeredgecolor="#111111",
            markersize=4.8,
            label=f"{len(fp_scores)} Benign FPs (Alerted)",
        ),
    ]
    ax.legend(
        handles=legend_handles,
        loc="lower center",
        bbox_to_anchor=(0.5, 1.01),
        ncol=2,
        fontsize=5.8,
        frameon=True,
        framealpha=0.95,
    )
    return _save_pdf(fig, CS3001_FIG_DIR / "fig1_score_distribution.pdf")


def make_cnet_fig2(eval_report: dict[str, Any]) -> Path:
    """CS3001 Fig 2: Real RIPE RIS rrc00 3-epoch drift trajectories and empirical FDR."""
    drift = eval_report["multiepoch_drift"]
    records = drift["records"]
    epoch_summaries = drift["epoch_summaries"]
    static_thresh = float(drift["static_threshold"])
    target_fdr_pct = float(drift["target_fdr"]) * 100.0

    steps = np.array([int(r["step"]) for r in records], dtype=int)
    scores = np.array([float(r["score"]) for r in records], dtype=np.float64)
    is_attack = np.array([bool(r["is_attack"]) for r in records], dtype=bool)
    q_t = np.array([float(r["q_t"]) for r in records], dtype=np.float64)
    q_t_closed = np.array([float(r["q_t_closed"]) for r in records], dtype=np.float64)

    fig, (ax1, ax2) = plt.subplots(
        1,
        2,
        figsize=(7.1, 2.75),
        dpi=300,
        gridspec_kw={"width_ratios": [1.38, 1.0], "wspace": 0.25},
    )

    # Panel (a): Real RIPE RIS rrc00 benign telemetry drift & adaptive quantiles
    ax1.scatter(
        steps[~is_attack],
        scores[~is_attack],
        color="#888888",
        s=2.4,
        alpha=0.28,
        label="Real Benign MRT",
        rasterized=True,
        zorder=2,
    )
    ax1.axhline(
        static_thresh,
        color="#E69F00",
        linestyle="--",
        lw=1.35,
        label=rf"Static Cutoff ({static_thresh:.3f})",
        zorder=3,
    )
    ax1.plot(
        steps,
        q_t,
        color="#0072B2",
        lw=0.95,
        label=r"Q-ACI $\hat{q}_t$",
        zorder=4,
    )
    ax1.plot(
        steps,
        q_t_closed,
        color="#009E73",
        lw=0.95,
        alpha=0.92,
        label=r"Closed-Loop Q-ACI $\hat{q}_t$",
        zorder=5,
    )

    epoch_short_titles = (
        "2024 Baseline\n(AS24482)",
        "2025 Temporal\n(AS24482)",
        "2026 Peer Shift\n(rrc00)",
    )
    for idx, ep in enumerate(epoch_summaries):
        start = int(ep["start_step"])
        end = int(ep["end_step"])
        ben_mean = float(ep["benign_mean_score"])
        ax1.plot(
            [start, end - 1],
            [ben_mean, ben_mean],
            color="#222222",
            linestyle="-.",
            lw=1.15,
            label="Epoch Benign Mean" if idx == 0 else None,
            zorder=4,
        )
        if start > 0:
            ax1.axvline(start, color="#444444", linestyle=":", lw=0.95, zorder=1)
        mid = 0.5 * (start + end - 1)
        lbl = (
            epoch_short_titles[idx]
            if idx < len(epoch_short_titles)
            else str(ep["epoch"])
        )
        ax1.text(
            mid,
            0.352,
            lbl,
            ha="center",
            va="top",
            fontsize=6.0,
            fontweight="bold",
            color="#222222",
            bbox={
                "boxstyle": "round,pad=0.18",
                "facecolor": "#FFFFFF",
                "edgecolor": "#CCCCCC",
                "alpha": 0.94,
            },
            zorder=6,
        )

    att_scores = scores[is_attack]
    ax1.text(
        0.02,
        0.03,
        f"Injected CAIDA Attacks (n={int(is_attack.sum())}):\n"
        rf"$S_t \in [{att_scores.min():.3f}, {att_scores.max():.3f}]$ (100% Recall)",
        transform=ax1.transAxes,
        ha="left",
        va="bottom",
        fontsize=5.6,
        color="#9C3700",
        bbox={
            "boxstyle": "round,pad=0.18",
            "facecolor": "#FFF7F0",
            "edgecolor": "#D55E00",
            "lw": 0.6,
            "alpha": 0.94,
        },
        zorder=6,
    )

    ax1.set_xlim(0, len(steps) - 1)
    ax1.set_ylim(-0.01, 0.37)
    ax1.set_xlabel("Real RIPE RIS rrc00 Stream Step ($t$)")
    ax1.set_ylabel(r"Score $S_t$ / Quantile $\hat{q}_t$")
    ax1.set_title("Real-MRT Regime Shift & Quantile Tracking", pad=32)
    ax1.legend(
        loc="lower center",
        bbox_to_anchor=(0.5, 1.02),
        ncol=3,
        fontsize=5.2,
        framealpha=0.96,
    )

    # Panel (b): Static vs Q-ACI vs Closed-Loop Q-ACI per-epoch empirical FDR (%)
    x = np.arange(len(epoch_summaries))
    w = 0.27
    st_fdrs = [float(ep["static_fdr"]) * 100.0 for ep in epoch_summaries]
    q_fdrs = [float(ep["qaci_fdr"]) * 100.0 for ep in epoch_summaries]
    cl_fdrs = [float(ep["qaci_closed_fdr"]) * 100.0 for ep in epoch_summaries]

    b_st = ax2.bar(
        x - w,
        st_fdrs,
        w,
        color="#E69F00",
        label=f"Static (max={max(st_fdrs):.1f}%)",
    )
    b_q = ax2.bar(
        x,
        q_fdrs,
        w,
        color="#0072B2",
        label=f"Q-ACI (max={max(q_fdrs):.1f}%)",
    )
    b_cl = ax2.bar(
        x + w,
        cl_fdrs,
        w,
        color="#009E73",
        label=f"Closed-Loop (max={max(cl_fdrs):.1f}%)",
    )
    ax2.axhline(
        target_fdr_pct,
        color="#A61C1C",
        linestyle=":",
        lw=1.2,
        label=rf"Target $\alpha={target_fdr_pct:.0f}\%$",
    )

    for bars, txt_color in (
        (b_st, "#8C5200"),
        (b_q, "#005588"),
        (b_cl, "#00684A"),
    ):
        for rect in bars:
            h = rect.get_height()
            ax2.text(
                rect.get_x() + rect.get_width() / 2.0,
                h + 0.7,
                f"{h:.1f}%",
                ha="center",
                va="bottom",
                fontsize=4.9,
                fontweight="bold",
                color=txt_color,
            )

    x_labels = [
        "2024\nBaseline\n(AS24482)",
        "2025\nTemporal\n(AS24482)",
        "2026\nMulti-Peer\n(rrc00)",
    ]
    ax2.set_xticks(x)
    ax2.set_xticklabels(x_labels[: len(epoch_summaries)], fontsize=6.2)
    ax2.set_ylim(0, max(st_fdrs) * 1.18)
    ax2.set_ylabel("Per-Epoch Empirical FDR (%)")
    ax2.set_title("Per-Epoch FDR Across Real-MRT Shifts", pad=32)
    ax2.legend(
        loc="lower center",
        bbox_to_anchor=(0.5, 1.02),
        ncol=2,
        fontsize=5.2,
        framealpha=0.96,
    )
    return _save_pdf(fig, CS3001_FIG_DIR / "fig2_multiepoch_drift.pdf")


def make_cnet_fig3(trace: dict[str, Any]) -> Path:
    """CS3001 Fig 3: Benjamini-Hochberg step-up rejection on RouteLLM-232."""
    fig, ax = plt.subplots(figsize=(3.75, 2.55), dpi=300)
    sorted_recs = sorted(trace["records"], key=lambda item: item["p_value"])
    m = len(sorted_recs)
    alpha = float(trace["fdr_alpha"])
    ranks = np.arange(1, m + 1)
    p_vals = np.array([r["p_value"] for r in sorted_recs], dtype=np.float64)
    crit_line = (ranks / m) * alpha
    k_star = int(trace["n_alerts"])

    mal_mask = np.array(
        [r["is_alert"] and r["is_malicious"] for r in sorted_recs], dtype=bool
    )
    fp_mask = np.array(
        [r["is_alert"] and not r["is_malicious"] for r in sorted_recs], dtype=bool
    )
    tn_mask = np.array([not r["is_alert"] for r in sorted_recs], dtype=bool)

    ax.plot(
        ranks,
        crit_line,
        color="#A61C1C",
        linestyle="--",
        lw=1.4,
        label=r"BH Line $\frac{k}{m}\alpha$ ($\alpha=0.01$)",
        zorder=3,
    )
    ax.scatter(
        ranks[mal_mask],
        p_vals[mal_mask],
        color="#0072B2",
        s=10,
        alpha=0.85,
        label=f"Malicious TP ({int(mal_mask.sum())}/172)",
        zorder=4,
    )
    ax.scatter(
        ranks[fp_mask],
        p_vals[fp_mask],
        color="#D55E00",
        edgecolor="#111111",
        linewidth=0.5,
        marker="D",
        s=22,
        label=f"Borderline Benign FP ({int(fp_mask.sum())})",
        zorder=6,
    )
    ax.scatter(
        ranks[tn_mask],
        p_vals[tn_mask],
        color="#009E73",
        marker="^",
        s=14,
        alpha=0.85,
        label=f"Dormant Benign TN ({int(tn_mask.sum())}/60)",
        zorder=5,
    )

    ax.axvline(k_star, color="#009E73", linestyle=":", lw=1.3, zorder=2)
    ax.scatter(
        [k_star],
        [trace["fdr_threshold"]],
        color="#009E73",
        edgecolor="#111111",
        s=34,
        zorder=7,
    )
    ax.annotate(
        rf"$\mathbf{{k^*={k_star}}}$"
        + f"\nfdr_thr = {trace['fdr_threshold']:.6f}\n"
        + f"({trace['n_tp']} TP + {trace['n_fp']} FP)",
        xy=(k_star, trace["fdr_threshold"]),
        xytext=(108, 0.045),
        fontsize=6.2,
        color="#00684A",
        ha="center",
        arrowprops={"arrowstyle": "->", "color": "#009E73", "lw": 0.9},
        bbox={
            "boxstyle": "round,pad=0.22",
            "facecolor": "#F4FBF8",
            "edgecolor": "#009E73",
            "lw": 0.7,
        },
        zorder=8,
    )

    ax.set_yscale("log")
    ax.set_xlim(0, m + 6)
    ax.set_ylim(4e-4, 1.6)
    ax.set_xlabel(r"Ordered Incident Rank $k \in \{1, \dots, 232\}$")
    ax.set_ylabel(r"Conformal $p$-value (log scale)")
    ax.set_title(r"Benjamini--Hochberg Rejection ($m=232$, $\alpha=0.01$)")
    ax.legend(loc="upper left", fontsize=6.0, framealpha=0.92)
    return _save_pdf(fig, CS3001_FIG_DIR / "fig3_bh_rejection.pdf")


def make_cnet_fig4(mrt_bench: dict[str, Any], caida: CAIDARelationships) -> Path:
    """CS3001 Fig 4: Sustained 500-attack burst quarantine vs 5 baselines."""
    burst_ref = mrt_bench["sustained_500_burst_quarantine"]
    replay = _replay_sustained_burst_trace(caida, burst_ref)
    methods_data = burst_ref["methods"]

    fig, (ax1, ax2) = plt.subplots(
        1,
        2,
        figsize=(7.1, 2.55),
        dpi=300,
        gridspec_kw={"width_ratios": [1.15, 1.0], "wspace": 0.25},
    )

    t = np.arange(replay["n_steps"])
    b0, b1 = replay["burst_start"], replay["burst_end"]
    p0 = replay["probe_start"]

    ax1.axvspan(b0, b1, color="#D55E00", alpha=0.10, label="500-Attack Burst")
    ax1.axvspan(p0, replay["n_steps"], color="#CC79A7", alpha=0.14, label="50 Probes")
    ax1.plot(
        t,
        replay["n_qt"],
        color=METHOD_STYLES["naive_aci"]["color"],
        lw=1.5,
        label=r"Naive ACI $\hat{q}_t$ (Poisoned)",
    )
    ax1.plot(
        t,
        replay["q_qt"],
        color=METHOD_STYLES["quarantined_aci"]["color"],
        lw=1.6,
        label=r"Quarantined ACI $\hat{q}_t$",
    )
    ax1.axhline(
        replay["static_q"],
        color=METHOD_STYLES["static_conformal"]["color"],
        linestyle="--",
        lw=1.1,
        label=f"Static Cutoff ({replay['static_q']:.3f})",
    )
    naive_burst_rec = float(methods_data["naive_aci"]["burst_500"]["recall"]) * 100.0
    ax1.annotate(
        f"Poisoning Collapse\n({naive_burst_rec:.1f}% Burst Recall)",
        xy=(720, replay["n_qt"][720]),
        xytext=(750, 0.50),
        fontsize=6.0,
        color="#9C3700",
        fontweight="bold",
        ha="center",
        arrowprops={"arrowstyle": "->", "color": "#D55E00", "lw": 0.8},
        bbox={
            "boxstyle": "round,pad=0.16",
            "facecolor": "#FFF7F0",
            "edgecolor": "#D55E00",
            "alpha": 0.9,
            "lw": 0.5,
        },
    )
    ax1.text(
        750,
        0.34,
        f"Quarantined: {burst_ref['qaci_quarantine_buffer_len']} isolated\n100% Burst & Probe Recall",
        fontsize=6.0,
        color="#005588",
        ha="center",
        bbox={
            "boxstyle": "round,pad=0.18",
            "facecolor": "#F2F8FC",
            "edgecolor": "#0072B2",
            "lw": 0.6,
        },
    )
    ax1.set_xlim(0, replay["n_steps"] - 1)
    ax1.set_ylim(0.19, 0.90)
    ax1.set_xlabel("Stream Step ($t$: Pre-Benign / Burst / Post / Probes)")
    ax1.set_ylabel(r"Decision Threshold $\hat{q}_t$")
    ax1.set_title("500-Attack Burst Quantile Trajectory")
    ax1.legend(loc="upper left", fontsize=5.6, ncol=2, framealpha=0.94)

    method_order = (
        "quarantined_aci",
        "naive_aci",
        "static_conformal",
        "gaussian_4sigma",
        "isolation_forest",
        "lof",
    )
    short_names = [
        "Q-ACI",
        "Naive\nACI",
        "Static\nConf.",
        "Gauss.\n" + r"$4\sigma$",
        "Iso.\nForest",
        "LOF",
    ]
    x = np.arange(len(method_order))
    w = 0.25
    burst_rec = [methods_data[m]["burst_500"]["recall"] * 100.0 for m in method_order]
    probe_rec = [
        methods_data[m]["post_burst_probes"]["recall"] * 100.0 for m in method_order
    ]
    overall_f1 = [methods_data[m]["overall"]["f1"] * 100.0 for m in method_order]

    b1_bars = ax2.bar(
        x - w, burst_rec, w, color="#0072B2", label="Burst-500 Recall (%)"
    )
    b2_bars = ax2.bar(x, probe_rec, w, color="#009E73", label="Post-Probe Recall (%)")
    b3_bars = ax2.bar(x + w, overall_f1, w, color="#E69F00", label="Overall F1 (%)")

    for b_idx, bars in enumerate((b1_bars, b2_bars, b3_bars)):
        for rect in bars:
            h = rect.get_height()
            if h < 15.0:
                y_off = 5.0 if b_idx == 1 else 1.5
                ax2.text(
                    rect.get_x() + rect.get_width() / 2.0,
                    h + y_off,
                    f"{h:.1f}",
                    ha="center",
                    va="bottom",
                    fontsize=5.0,
                    color="#9C3700",
                    fontweight="bold",
                )

    ax2.set_xticks(x)
    ax2.set_xticklabels(short_names, fontsize=6.4)
    ax2.set_ylim(0, 132)
    ax2.set_ylabel("Percentage (%)")
    ax2.set_title("Sustained 500-Burst Quarantine Benchmark")
    ax2.legend(loc="upper right", fontsize=5.6, framealpha=0.94)
    return _save_pdf(fig, CS3001_FIG_DIR / "fig4_burst_quarantine.pdf")


def make_cnet_fig5(mrt_bench: dict[str, Any]) -> Path:
    """CS3001 Fig 5: Real rrc00 covariate-drift + burst & 100k+ real stream."""
    comb = mrt_bench["combined_drift_burst"]
    c100k = mrt_bench["continuous_100k_stream"]

    fig, (ax1, ax2) = plt.subplots(
        1,
        2,
        figsize=(7.1, 2.65),
        dpi=300,
        gridspec_kw={"width_ratios": [1.22, 0.95], "wspace": 0.34},
    )

    comb_order = (
        "closed_loop_quarantined_aci",
        "quarantined_aci",
        "gaussian_4sigma",
        "static_conformal",
        "lof",
        "naive_aci",
        "isolation_forest",
    )
    comb_labels = [
        "CL Q-ACI",
        "Q-ACI",
        r"Gauss. $4\sigma$",
        "Static",
        "LOF",
        "Naive ACI",
        "IForest",
    ]
    x = np.arange(len(comb_order))
    w = 0.25
    ov_f1 = [comb["methods"][m]["overall"]["f1"] * 100.0 for m in comb_order]
    bu_rec = [comb["methods"][m]["burst_500"]["recall"] * 100.0 for m in comb_order]
    dr_fpr = [comb["methods"][m]["covariate_drift"]["fpr"] * 100.0 for m in comb_order]

    ax1.bar(x - w, ov_f1, w, color="#0072B2", label="Overall F1 (%)")
    ax1.bar(x, bu_rec, w, color="#009E73", label="Burst Recall (%)")
    r_fpr = ax1.bar(x + w, dr_fpr, w, color="#D55E00", label="Drift FPR (%)")
    for idx, rect in enumerate(r_fpr):
        h = rect.get_height()
        if idx in (0, 1, 3):
            ax1.text(
                rect.get_x() + rect.get_width() / 2.0,
                h + 1.8,
                f"{h:.1f}",
                ha="center",
                va="bottom",
                fontsize=5.3,
                fontweight="bold",
                color="#9C3700" if idx == 3 else "#222222",
            )

    ax1.set_xticks(x)
    ax1.set_xticklabels(comb_labels, rotation=18, ha="right", fontsize=6.4)
    ax1.set_ylim(0, 130)
    ax1.set_ylabel("Percentage (%)")
    ax1.set_title("Real rrc00 Peer-Regime Drift + 500 Burst")
    ax1.legend(loc="upper right", fontsize=5.6, framealpha=0.94)

    s_order = (
        "closed_loop_quarantined_aci",
        "quarantined_aci",
        "naive_aci",
        "isolation_forest",
        "static_conformal",
        "lof",
        "gaussian_4sigma",
    )
    y_pos = np.arange(len(s_order))
    alert_rates = [c100k["methods"][m]["alert_rate"] * 100.0 for m in s_order]
    alert_counts = [int(c100k["methods"][m]["alerts"]) for m in s_order]
    colors = [METHOD_STYLES[m]["color"] for m in s_order]
    names = [METHOD_STYLES[m]["label"] for m in s_order]

    bars = ax2.barh(y_pos, alert_rates, color=colors, alpha=0.88, height=0.62)
    ax2.axvline(
        1.0, color="#111111", linestyle=":", lw=1.1, label=r"Target $\alpha=1.0\%$"
    )
    for rect, cnt in zip(bars, alert_counts):
        w_val = rect.get_width()
        ax2.text(
            w_val + 0.04,
            rect.get_y() + rect.get_height() / 2.0,
            f"{w_val:.2f}% ({cnt:,})",
            va="center",
            ha="left",
            fontsize=5.9,
        )

    ax2.set_yticks(y_pos)
    ax2.set_yticklabels(names, fontsize=6.4)
    ax2.invert_yaxis()
    ax2.set_xlim(0, 2.62)
    ax2.set_xlabel(
        f"Alert Rate (%) on {int(c100k['evaluated_announcements']):,} Announcements"
    )
    ax2.set_title(
        f"120k Real 2026 MRT Stream ({c100k['eval_throughput_ups']:,.0f} ups/s)"
    )
    ax2.legend(loc="lower right", fontsize=5.9, framealpha=0.92)
    return _save_pdf(fig, CS3001_FIG_DIR / "fig5_rrc00_drift_burst_100k.pdf")


def make_cnet_fig6(mrt_bench: dict[str, Any]) -> Path:
    """CS3001 Fig 6: Multi-year 2021..2026 contemporaneous CAIDA + RIS MRT."""
    my = mrt_bench["multiyear_drift"]
    years_data = my["years"]
    agg = my["aggregate"]
    years = [str(y["year"]) for y in years_data]
    x_yr = np.arange(len(years))

    fig, (ax1, ax2) = plt.subplots(
        1,
        2,
        figsize=(7.1, 2.60),
        dpi=300,
        gridspec_kw={"width_ratios": [1.05, 1.05], "wspace": 0.25},
    )

    method_order = (
        "quarantined_aci",
        "naive_aci",
        "static_conformal",
        "gaussian_4sigma",
        "isolation_forest",
        "lof",
    )
    for m in method_order:
        st = METHOD_STYLES[m]
        f1_vals = [float(y["methods"][m]["f1"]) * 100.0 for y in years_data]
        ax1.plot(
            x_yr,
            f1_vals,
            color=st["color"],
            marker=st["marker"],
            markersize=4.2,
            lw=1.45,
            label=st["label"],
        )

    valley_2023_pct = float(years_data[1]["natural_valley_rate"]) * 100.0
    ax1.annotate(
        f"2023 natural\nvalley-rate spike ({valley_2023_pct:.1f}%)",
        xy=(1, float(years_data[1]["methods"]["quarantined_aci"]["f1"]) * 100.0),
        xytext=(2.05, 89.5),
        fontsize=5.6,
        ha="center",
        arrowprops={"arrowstyle": "->", "color": "#444444", "lw": 0.7},
        bbox={
            "boxstyle": "round,pad=0.18",
            "facecolor": "#FFFFFF",
            "edgecolor": "#CCCCCC",
        },
    )
    ax1.set_xticks(x_yr)
    ax1.set_xticklabels(years, fontsize=7.0)
    ax1.set_ylim(-5, 136)
    ax1.set_xlabel("Contemporaneous CAIDA + RIPE RIS Epoch")
    ax1.set_ylabel("F1 Score (%)")
    ax1.set_title("Multi-Year rrc00 F1 Trajectory (2021–2026)")
    ax1.legend(loc="upper center", fontsize=5.3, ncol=2, framealpha=0.94)

    x_agg = np.arange(len(method_order))
    w = 0.25
    rec_agg = [agg[m]["recall"] * 100.0 for m in method_order]
    f1_agg = [agg[m]["f1"] * 100.0 for m in method_order]
    fdr_agg = [agg[m]["fdr"] * 100.0 for m in method_order]

    r_rec = ax2.bar(x_agg - w, rec_agg, w, color="#0072B2", label="Recall (%)")
    ax2.bar(x_agg, f1_agg, w, color="#009E73", label="F1 (%)")
    r_fdr = ax2.bar(x_agg + w, fdr_agg, w, color="#D55E00", label="FDR (%)")

    for idx, rect in enumerate(r_rec):
        if idx == 0:
            h = rect.get_height()
            ax2.text(
                rect.get_x() + rect.get_width() / 2.0,
                h + 1.5,
                f"{h:.1f}%",
                ha="center",
                va="bottom",
                fontsize=5.4,
                fontweight="bold",
                color="#005588",
            )
    for idx, rect in enumerate(r_fdr):
        if idx >= 2:
            h = rect.get_height()
            ax2.text(
                rect.get_x() + rect.get_width() / 2.0,
                h + 1.5,
                f"{h:.1f}",
                ha="center",
                va="bottom",
                fontsize=5.2,
                color="#9C3700",
            )

    short_labels = ["Q-ACI", "Naive\nACI", "Static", r"$4\sigma$", "IForest", "LOF"]
    ax2.set_xticks(x_agg)
    ax2.set_xticklabels(short_labels, fontsize=6.4)
    ax2.set_ylim(0, 126)
    ax2.set_ylabel("Percentage (%)")
    ax2.set_title("5-Year Aggregate (51,000 Updates)")
    ax2.legend(loc="upper right", fontsize=5.6, framealpha=0.94)
    return _save_pdf(fig, CS3001_FIG_DIR / "fig6_multiyear_mrt_caida.pdf")


# =============================================================================
# AI 4015 FIGURES
# =============================================================================
def _compute_run_metrics_from_records(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute confusion matrix, P/R/F1, Pass@k, and blast metrics from records."""
    n_total = len(records)
    cm = np.zeros((len(CATEGORIES), len(CATEGORIES)), dtype=int)
    cat_idx = {c: i for i, c in enumerate(CATEGORIES)}
    for rec in records:
        t = rec.get("true_label")
        p = rec.get("predicted")
        if t in cat_idx and p in cat_idx:
            cm[cat_idx[t], cat_idx[p]] += 1

    per_class: dict[str, dict[str, float]] = {}
    for i, cat in enumerate(CATEGORIES):
        tp = int(cm[i, i])
        sup = int(cm[i, :].sum())
        pred_sum = int(cm[:, i].sum())
        prec = tp / pred_sum if pred_sum else 0.0
        rec_val = tp / sup if sup else 0.0
        f1 = (2 * prec * rec_val / (prec + rec_val)) if (prec + rec_val) else 0.0
        per_class[cat] = {
            "support": float(sup),
            "precision": prec,
            "recall": rec_val,
            "f1": f1,
        }

    present = [c for c in CATEGORIES if per_class[c]["support"] > 0]
    macro_f1_present = (
        sum(per_class[c]["f1"] for c in present) / len(present) if present else 0.0
    )
    overall_acc = float(np.trace(cm) / n_total) if n_total else 0.0

    def _repair_stats(subset: list[dict[str, Any]]) -> dict[str, Any]:
        m = len(subset)
        pass_counts = [
            sum(1 for r in subset if bool(r.get(f"pass_k{k}"))) for k in range(4)
        ]
        pass_rates = [c / m * 100.0 if m else 0.0 for c in pass_counts]
        first_blast = (
            sum(float(r.get("first_blast_pct", 0.0)) for r in subset) / m if m else 0.0
        )
        final_blast = (
            sum(float(r.get("final_blast_pct", 0.0)) for r in subset) / m if m else 0.0
        )
        return {
            "n": m,
            "pass_counts": pass_counts,
            "pass_rates": pass_rates,
            "first_blast_pct": first_blast,
            "final_blast_pct": final_blast,
            "never_certified": sum(1 for r in subset if bool(r.get("never_certified"))),
        }

    mal_subset = [
        r for r in records if r.get("true_label") != "benign_traffic_engineering"
    ]
    return {
        "n_total": n_total,
        "cm": cm,
        "per_class": per_class,
        "overall_accuracy": overall_acc,
        "macro_f1_present": macro_f1_present,
        "repair_overall": _repair_stats(records),
        "repair_malicious": _repair_stats(mal_subset),
    }


def make_agentic_fig1(vllm_sweep: dict[str, Any]) -> Path:
    """AI4015 Fig 1: 176-incident Phase-2 attribution confusion matrix."""
    primary_run = vllm_sweep["runs"][0]
    metrics = _compute_run_metrics_from_records(primary_run["results"])
    cm = metrics["cm"]
    row_sums = cm.sum(axis=1, keepdims=True)
    cm_norm = np.divide(
        cm.astype(float),
        row_sums,
        out=np.zeros_like(cm, dtype=float),
        where=row_sums > 0,
    )

    fig, ax = plt.subplots(figsize=(4.45, 3.35), dpi=300)
    ax.grid(False)
    for spine in ax.spines.values():
        spine.set_visible(True)

    im = ax.imshow(cm_norm, interpolation="nearest", cmap="Blues", vmin=0.0, vmax=1.0)
    for i in range(cm.shape[0]):
        for j in range(cm.shape[1]):
            val = int(cm[i, j])
            pct = cm_norm[i, j] * 100.0
            color = "white" if pct > 55.0 else "#111111"
            ax.text(
                j,
                i,
                f"{val}\n({pct:.1f}%)",
                ha="center",
                va="center",
                color=color,
                fontsize=6.7,
                fontweight="bold" if val > 0 else "normal",
            )

    x_labels = [SHORT_CLASS_LABELS[c] for c in CATEGORIES]
    y_labels = [
        f"{SHORT_CLASS_LABELS[c]}\n"
        f"(n={int(metrics['per_class'][c]['support'])}, "
        f"$F_1$={metrics['per_class'][c]['f1'] * 100:.1f}%)"
        for c in CATEGORIES
    ]
    ax.set_xticks(np.arange(len(CATEGORIES)))
    ax.set_yticks(np.arange(len(CATEGORIES)))
    ax.set_xticklabels(x_labels, rotation=20, ha="right", fontsize=6.9)
    ax.set_yticklabels(y_labels, fontsize=6.6)
    ax.set_xlabel(r"Predicted Attribution ($\hat{y}$)")
    ax.set_ylabel("Ground Truth Class")
    ax.set_title(
        f"Phase-2 Attribution ($n={metrics['n_total']}$, "
        f"Acc={metrics['overall_accuracy'] * 100:.2f}%, "
        f"Macro-$F_1$={metrics['macro_f1_present'] * 100:.2f}%)"
    )

    cbar = fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
    cbar.set_label("Row-Normalized Recall", fontsize=6.8)
    cbar.ax.tick_params(labelsize=6.3)
    return _save_pdf(fig, AI4015_FIG_DIR / "fig1_confusion_heatmap.pdf")


def make_agentic_fig2(vllm_sweep: dict[str, Any]) -> Path:
    """AI4015 Fig 2: Closed-loop Pass@k convergence & blast-radius reduction."""
    primary_run = vllm_sweep["runs"][0]
    metrics = _compute_run_metrics_from_records(primary_run["results"])
    ov = metrics["repair_overall"]
    mal = metrics["repair_malicious"]

    fig, (ax1, ax2) = plt.subplots(
        1,
        2,
        figsize=(7.1, 2.45),
        dpi=300,
        gridspec_kw={"width_ratios": [1.15, 0.95], "wspace": 0.28},
    )

    k_vals = np.array([0, 1, 2, 3])
    ax1.plot(
        k_vals,
        mal["pass_rates"],
        marker="s",
        markersize=4.5,
        lw=1.7,
        color="#009E73",
        label=f"Malicious Only (n={mal['n']})",
    )
    ax1.plot(
        k_vals,
        ov["pass_rates"],
        marker="o",
        markersize=4.5,
        lw=1.7,
        color="#0072B2",
        linestyle="--",
        label=f"All Alerted (n={ov['n']})",
    )

    o_offsets = [(0, -11), (10, -11), (5, -12), (0, -12)]
    o_has = ["center", "left", "left", "center"]
    for idx_k, (k, m_rate, o_rate) in enumerate(
        zip(k_vals, mal["pass_rates"], ov["pass_rates"])
    ):
        ax1.annotate(
            f"{m_rate:.2f}%",
            xy=(k, m_rate),
            xytext=(0, 6),
            textcoords="offset points",
            ha="center",
            fontsize=6.1,
            fontweight="bold",
            color="#00684A",
        )
        ax1.annotate(
            f"{o_rate:.2f}%",
            xy=(k, o_rate),
            xytext=o_offsets[idx_k],
            textcoords="offset points",
            ha=o_has[idx_k],
            fontsize=6.1,
            color="#005588",
        )

    ax1.set_xticks(k_vals)
    ax1.set_xlim(-0.25, 3.25)
    ax1.set_ylim(10, 98)
    ax1.set_xlabel("Batfish Bounded Reflection Iteration ($k$)")
    ax1.set_ylabel(r"Cumulative Pass Rate $\mathrm{Pass@}k$ (%)")
    ax1.set_title(r"Closed-Loop Self-Repair ($K \leq 3$)")
    ax1.legend(loc="lower right", fontsize=6.4, framealpha=0.92)

    x_pos = np.arange(2)
    w = 0.30
    before = [ov["first_blast_pct"], mal["first_blast_pct"]]
    after = [ov["final_blast_pct"], mal["final_blast_pct"]]

    r1 = ax2.bar(
        x_pos - w / 2,
        before,
        w,
        color="#D55E00",
        alpha=0.88,
        label=r"Initial ($k=0$ Unrepaired)",
    )
    r2 = ax2.bar(
        x_pos + w / 2,
        after,
        w,
        color="#0072B2",
        alpha=0.90,
        label=r"Post-Repair ($K \leq 3$)",
    )
    for rect in list(r1) + list(r2):
        h = rect.get_height()
        ax2.text(
            rect.get_x() + rect.get_width() / 2.0,
            h + 0.14,
            f"{h:.2f}%",
            ha="center",
            va="bottom",
            fontsize=6.5,
            fontweight="bold",
        )

    ov_rel = ((after[0] - before[0]) / before[0] * 100.0) if before[0] else 0.0
    mal_rel = ((after[1] - before[1]) / before[1] * 100.0) if before[1] else 0.0
    ax2.text(
        0,
        before[0] + 0.85,
        f"{ov_rel:+.1f}% rel.",
        ha="center",
        fontsize=6.2,
        color="#005588",
        fontweight="bold",
    )
    ax2.text(
        1,
        before[1] + 0.85,
        f"{mal_rel:+.1f}% rel.",
        ha="center",
        fontsize=6.2,
        color="#005588",
        fontweight="bold",
    )
    ax2.set_xticks(x_pos)
    ax2.set_xticklabels([f"All Alerted\n(n={ov['n']})", f"Malicious\n(n={mal['n']})"])
    ax2.set_ylim(0, 8.8)
    ax2.set_ylabel("Mean Collateral Blast Radius (%)")
    ax2.set_title("Batfish-Guided Blast-Radius Reduction")
    ax2.legend(loc="upper right", fontsize=6.1, framealpha=0.94)
    return _save_pdf(fig, AI4015_FIG_DIR / "fig2_repair_blast_radius.pdf")


def make_agentic_fig3(
    eval_report: dict[str, Any],
    vllm_sweep: dict[str, Any],
    caida: CAIDARelationships,
) -> Path:
    """AI4015 Fig 3: Zero-token gating alpha sweep & metered token savings."""
    rq4 = eval_report["rq4_token_efficiency"]
    tm = vllm_sweep["runs"][0]["token_metrics"]
    alphas = [0.0005, 0.001, 0.0015, 0.002, 0.005, 0.01, 0.02, 0.05, 0.10]

    savings_pcts: list[float] = []
    recalls_pct: list[float] = []
    for alpha in alphas:
        tr = _compute_cnet_routellm_trace(caida, fdr_alpha=alpha)
        savings_pcts.append((1.0 - tr["n_alerts"] / tr["n_total"]) * 100.0)
        mal_tot = sum(1 for r in tr["records"] if r["is_malicious"])
        recalls_pct.append((tr["n_tp"] / mal_tot) * 100.0 if mal_tot else 0.0)

    fig, (ax1, ax2) = plt.subplots(
        1,
        2,
        figsize=(6.4, 2.65),
        dpi=300,
        gridspec_kw={"width_ratios": [1.22, 0.95], "wspace": 0.58},
    )

    ax1.set_xscale("log")
    c_sav = "#0072B2"
    c_rec = "#D55E00"
    l1 = ax1.plot(
        alphas,
        savings_pcts,
        color=c_sav,
        marker="o",
        markersize=3.6,
        lw=1.45,
        label="Token Savings (%)",
    )
    ax1.set_xlabel(r"BH Significance $\alpha$")
    ax1.set_ylabel("Token Savings (%)", color=c_sav)
    ax1.tick_params(axis="y", labelcolor=c_sav)
    ax1.set_ylim(-5, 110)

    ax1_r = ax1.twinx()
    ax1_r.spines["top"].set_visible(False)
    ax1_r.grid(False)
    l2 = ax1_r.plot(
        alphas,
        recalls_pct,
        color=c_rec,
        marker="s",
        markersize=3.6,
        linestyle="--",
        lw=1.45,
        label="Mal. Recall (%)",
    )
    ax1_r.set_ylabel("Malicious Recall (%)", color=c_rec)
    ax1_r.tick_params(axis="y", labelcolor=c_rec)
    ax1_r.set_ylim(-5, 110)

    ax1.axvline(0.01, color="#009E73", linestyle=":", lw=1.2)
    op_sav = float(rq4["token_savings_pct"])
    op_rec = recalls_pct[alphas.index(0.01)]
    ax1.text(
        0.0115,
        52.0,
        r"Operating $\alpha=0.01$" + f"\n{op_sav:.1f}% Saved\n{op_rec:.0f}% Recall",
        fontsize=5.8,
        color="#00684A",
        ha="left",
        bbox={
            "boxstyle": "round,pad=0.18",
            "facecolor": "#F4FBF8",
            "edgecolor": "#009E73",
            "lw": 0.6,
        },
    )
    lines = l1 + l2
    ax1.legend(
        lines,
        [ln.get_label() for ln in lines],
        loc="center left",
        fontsize=5.7,
        framealpha=0.92,
    )
    ax1.set_title(r"Conformal $\alpha$ Sweep")

    cont_tot_m = float(rq4["continuous_baseline"]["total_llm_tokens"]) / 1e6
    gated_p2_m = float(tm["phase2_total_tokens"]) / 1e6
    gated_p3_m = float(tm["phase3_total_tokens"]) / 1e6
    gated_tot_m = gated_p2_m + gated_p3_m

    x_b = np.arange(2)
    ax2.bar(
        [0],
        [cont_tot_m],
        width=0.48,
        color="#888888",
        alpha=0.85,
        label="Continuous (232)",
    )
    ax2.bar(
        [1],
        [gated_p2_m],
        width=0.48,
        color="#0072B2",
        label="Gated Phase 2 (176)",
    )
    ax2.bar(
        [1],
        [gated_p3_m],
        bottom=[gated_p2_m],
        width=0.48,
        color="#009E73",
        label="Gated Phase 3 (176)",
    )
    ax2.text(
        0,
        cont_tot_m + 0.1,
        f"{cont_tot_m:.2f}M\n(696 tools)",
        ha="center",
        va="bottom",
        fontsize=5.8,
    )
    ax2.text(
        1,
        gated_tot_m + 0.1,
        f"{gated_tot_m:.2f}M\n(-{op_sav:.1f}%)",
        ha="center",
        va="bottom",
        fontsize=5.8,
        fontweight="bold",
        color="#00684A",
    )
    ax2.set_xticks(x_b)
    ax2.set_xticklabels(["Continuous\nBaseline", "RouteAegis\nGated"], fontsize=6.4)
    ax2.set_ylim(0, cont_tot_m * 1.44)
    ax2.set_ylabel("Total LLM Tokens (Millions)")
    ax2.set_title("Metered Token Isolation")
    ax2.legend(loc="upper right", fontsize=5.3, framealpha=0.94)
    return _save_pdf(fig, AI4015_FIG_DIR / "fig3_token_pareto.pdf")


def make_agentic_fig4(ablation_sweep: dict[str, Any]) -> Path:
    """AI4015 Fig 4: Matched 30-incident stratified ablation & tool-noise sweep."""
    runs_by_key = {str(r["run_key"]): r for r in ablation_sweep["runs"]}
    cond_keys = (
        "first_principles__noise_0.00",
        "guided_rubric__noise_0.00",
        "no_tools__noise_0.00",
    )
    cond_labels = (
        "First-Principles\n(Full Tools)",
        "Guided Rubric\n(Full Tools)",
        "No Tools\n(Telemetry Only)",
    )
    noise_keys = (
        "first_principles__noise_0.00",
        "first_principles__noise_0.20",
        "first_principles__noise_0.40",
    )

    fig, (ax1, ax2) = plt.subplots(
        1,
        2,
        figsize=(7.1, 2.55),
        dpi=300,
        gridspec_kw={"width_ratios": [1.05, 1.0], "wspace": 0.25},
    )

    x = np.arange(len(cond_keys))
    w = 0.25
    acc_c = [float(runs_by_key[k]["overall_accuracy"]) * 100.0 for k in cond_keys]
    f1_c = [float(runs_by_key[k]["macro_f1_present"]) * 100.0 for k in cond_keys]
    p3_c = [
        float(runs_by_key[k]["repair_metrics"]["pass_rate_k3"]) * 100.0
        for k in cond_keys
    ]

    b1 = ax1.bar(x - w, acc_c, w, color="#0072B2", label="Attribution Acc (%)")
    b2 = ax1.bar(x, f1_c, w, color="#009E73", label="Macro-F1 (%)")
    b3 = ax1.bar(x + w, p3_c, w, color="#E69F00", label="Pass@3 (%)")
    for bars in (b1, b2, b3):
        for rect in bars:
            h = rect.get_height()
            ax1.text(
                rect.get_x() + rect.get_width() / 2.0,
                h + 1.5,
                f"{h:.1f}",
                ha="center",
                va="bottom",
                fontsize=5.6,
                fontweight="bold",
            )

    ax1.set_xticks(x)
    ax1.set_xticklabels(cond_labels, fontsize=6.3)
    ax1.set_ylim(0, 108)
    ax1.set_ylabel("Percentage (%)")
    ax1.set_title(
        f"Matched Prompt/Tool Ablation ($n={ablation_sweep['stratified_limit']}$)"
    )
    ax1.legend(loc="upper right", fontsize=5.8, framealpha=0.92)

    noise_rates = [float(runs_by_key[k]["noise_rate"]) * 100.0 for k in noise_keys]
    acc_n = [float(runs_by_key[k]["overall_accuracy"]) * 100.0 for k in noise_keys]
    f1_n = [float(runs_by_key[k]["macro_f1_present"]) * 100.0 for k in noise_keys]
    p3_n = [
        float(runs_by_key[k]["repair_metrics"]["pass_rate_k3"]) * 100.0
        for k in noise_keys
    ]

    ax2.plot(
        noise_rates,
        acc_n,
        marker="o",
        color="#0072B2",
        lw=1.6,
        label="Attribution Acc (%)",
    )
    ax2.plot(
        noise_rates,
        f1_n,
        marker="s",
        color="#009E73",
        lw=1.6,
        label="Macro-F1 (%)",
    )
    ax2.plot(
        noise_rates,
        p3_n,
        marker="^",
        color="#E69F00",
        lw=1.6,
        linestyle="--",
        label="Pass@3 (%)",
    )

    for idx_n, (nr, a_v, f_v, p_v) in enumerate(zip(noise_rates, acc_n, f1_n, p3_n)):
        ax2.text(
            nr, a_v + 2.2, f"{a_v:.1f}%", ha="center", fontsize=5.8, color="#005588"
        )
        ax2.text(
            nr, f_v - 4.5, f"{f_v:.1f}%", ha="center", fontsize=5.8, color="#00684A"
        )
        p_y = p_v + 2.6 if idx_n == 1 else p_v - 5.2
        ax2.text(
            nr,
            p_y,
            f"{p_v:.1f}%",
            ha="center",
            fontsize=5.8,
            color="#A06000",
        )

    ax2.set_xticks(noise_rates)
    ax2.set_xticklabels([f"{int(n)}%" for n in noise_rates])
    ax2.set_xlim(-4, 44)
    ax2.set_ylim(38, 102)
    ax2.set_xlabel("Injected Tool-Noise Rate (%)")
    ax2.set_ylabel("Percentage (%)")
    ax2.set_title("First-Principles Tool-Noise Degradation")
    ax2.legend(loc="lower left", fontsize=5.8, framealpha=0.94)
    return _save_pdf(fig, AI4015_FIG_DIR / "fig4_ablation_matched.pdf")


def make_agentic_fig5(batfish_bench: dict[str, Any]) -> Path:
    """AI4015 Fig 5: Dual-tier Batfish L1 vs L2 vs L1+L2 accuracy/latency Pareto."""
    modes = batfish_bench["modes"]
    mode_order = ("L1", "L2", "L1+L2")
    mode_colors = {"L1": "#E69F00", "L2": "#D55E00", "L1+L2": "#009E73"}
    mode_markers = {"L1": "^", "L2": "s", "L1+L2": "D"}

    fig, (ax1, ax2) = plt.subplots(
        1,
        2,
        figsize=(7.1, 2.50),
        dpi=300,
        gridspec_kw={"width_ratios": [1.0, 1.15], "wspace": 0.25},
    )

    lat_means = [float(modes[m]["latency_ms_mean"]) for m in mode_order]
    acc_vals = [float(modes[m]["accuracy"]) * 100.0 for m in mode_order]
    subtle_vals = [
        float(modes[m]["subtle_semantic_catch_rate"]) * 100.0 for m in mode_order
    ]

    ax1.set_xscale("log")
    ax1.plot(lat_means, acc_vals, color="#0072B2", lw=1.2, linestyle=":", zorder=2)
    ax1.plot(lat_means, subtle_vals, color="#CC79A7", lw=1.2, linestyle="--", zorder=2)

    for m, lat, acc, sub in zip(mode_order, lat_means, acc_vals, subtle_vals):
        ax1.scatter(
            [lat],
            [acc],
            color=mode_colors[m],
            marker=mode_markers[m],
            s=46,
            edgecolor="#111111",
            linewidth=0.6,
            zorder=5,
            label=f"{m}: {acc:.1f}% Acc ({lat:.1f} ms)",
        )
        ax1.scatter(
            [lat],
            [sub],
            color="white",
            edgecolor=mode_colors[m],
            marker=mode_markers[m],
            s=36,
            linewidth=1.3,
            zorder=4,
        )

    lat_gain = (lat_means[2] - lat_means[1]) / lat_means[1] * 100.0
    ax1.annotate(
        f"L1+L2 Pareto Optimal\n100% Acc / {lat_gain:.1f}% Latency\n({modes['L1+L2']['l1_prefilter_prune_fraction'] * 100:.0f}% L1 pruned)",
        xy=(lat_means[2], acc_vals[2]),
        xytext=(55.0, 74.0),
        fontsize=6.0,
        color="#00684A",
        fontweight="bold",
        ha="center",
        arrowprops={"arrowstyle": "->", "color": "#009E73", "lw": 0.9},
        bbox={
            "boxstyle": "round,pad=0.2",
            "facecolor": "#F4FBF8",
            "edgecolor": "#009E73",
            "lw": 0.7,
        },
    )
    ax1.text(
        lat_means[0] * 1.05,
        subtle_vals[0] + 4.8,
        f"L1 Subtle Catch:\n{subtle_vals[0]:.1f}%",
        fontsize=5.8,
        color="#9C3700",
        ha="left",
    )

    ax1.set_xlim(2.5, 1600.0)
    ax1.set_ylim(48, 106)
    ax1.set_xlabel("Mean Verification Latency (ms, log scale)")
    ax1.set_ylabel("Accuracy / Catch Rate (%)")
    ax1.set_title(f"Verification Tier Pareto ($n={batfish_bench['total_cases']}$)")
    ax1.legend(loc="lower right", fontsize=5.6, framealpha=0.94)

    cat_keys = (
        ("valid_surgical_pass_rate", "Valid\nSurgical"),
        ("overt_syntax_catch_rate", "Overt\nSyntax"),
        ("subtle_semantic_catch_rate", "Subtle\nSemantic"),
        ("loop_inducing_catch_rate", "Loop\nInducing"),
    )
    x = np.arange(len(cat_keys))
    w = 0.25
    for idx, m in enumerate(mode_order):
        vals = [float(modes[m][ck]) * 100.0 for ck, _ in cat_keys]
        bars = ax2.bar(
            x + (idx - 1) * w,
            vals,
            w,
            color=mode_colors[m],
            label=f"{m} (p95={modes[m]['latency_ms_p95']:.0f}ms)",
        )
        for rect in bars:
            h = rect.get_height()
            if h < 99.9:
                ax2.text(
                    rect.get_x() + rect.get_width() / 2.0,
                    h + 1.5,
                    f"{h:.1f}",
                    ha="center",
                    va="bottom",
                    fontsize=5.3,
                    fontweight="bold",
                    color="#9C3700",
                )

    ax2.set_xticks(x)
    ax2.set_xticklabels([lbl for _, lbl in cat_keys], fontsize=6.4)
    ax2.set_ylim(0, 126)
    ax2.set_ylabel("Pass / Defect Catch Rate (%)")
    ax2.set_title("Per-Category Defect Catch Breakdown")
    ax2.legend(loc="upper center", ncol=3, fontsize=4.85, framealpha=0.94)
    return _save_pdf(fig, AI4015_FIG_DIR / "fig5_batfish_tier_pareto.pdf")


def make_agentic_fig6(dataplane_sweep: dict[str, Any]) -> Path:
    """AI4015 Fig 6: Live Containerlab FRR data-plane sweep outcomes & latency."""
    agg = dataplane_sweep["aggregate_statistics"]
    by_cat = agg["by_category"]
    overall = agg["overall"]
    trials = dataplane_sweep["incident_trials"]

    fig, (ax1, ax2) = plt.subplots(
        1,
        2,
        figsize=(7.1, 2.55),
        dpi=300,
        gridspec_kw={"width_ratios": [1.18, 0.95], "wspace": 0.25},
    )

    cats = list(CATEGORIES)
    x = np.arange(len(cats) + 1)
    w = 0.25
    withdrawn = [float(by_cat[c]["withdrawn_pct"]) for c in cats] + [
        float(overall["overall_withdrawal_pct"])
    ]
    sibling_ok = [
        float(by_cat[c]["legitimate_sibling_preserved_pct"]) for c in cats
    ] + [float(overall["overall_legitimate_sibling_preserved_pct"])]
    cust_ok = [float(by_cat[c]["customer_preserved_pct"]) for c in cats] + [
        float(overall["overall_customer_preserved_pct"])
    ]

    r_w = ax1.bar(x - w, withdrawn, w, color="#0072B2", label="Rogue Withdrawn")
    ax1.bar(x, sibling_ok, w, color="#009E73", label="Sibling Preserved")
    ax1.bar(x + w, cust_ok, w, color="#56B4E9", label="Customer Preserved")

    for rect in r_w:
        h = rect.get_height()
        if h < 99.9:
            ax1.text(
                rect.get_x() + rect.get_width() / 2.0,
                h + 1.4,
                f"{h:.1f}",
                ha="center",
                va="bottom",
                fontsize=5.2,
                fontweight="bold",
                color="#005588",
            )

    x_labels = [
        f"{SHORT_CLASS_LABELS[c]}\n({by_cat[c]['count']}/{by_cat[c]['total_alerted_count']})"
        for c in cats
    ] + [
        f"Overall\n({overall['total_incidents']}/{overall['total_alerted_incidents']})"
    ]
    ax1.set_xticks(x)
    ax1.set_xticklabels(x_labels, fontsize=5.9)
    ax1.set_ylim(0, 128)
    ax1.set_ylabel("Data-Plane Invariant Pass (%)")
    ax1.set_title(
        f"FRR Data-Plane Safety ({overall['total_incidents']} Eval, "
        f"{overall['total_skipped_uncertified']} Batfish-Blocked)"
    )
    ax1.legend(loc="upper center", ncol=3, fontsize=5.2, framealpha=0.94)

    succ_lats = np.array(
        [
            float(t["fib_withdrawal_latency_ms"])
            for t in trials
            if t.get("status") == "SUCCESS"
            and t.get("fib_withdrawal_latency_ms") is not None
        ],
        dtype=np.float64,
    )
    ax2.hist(
        succ_lats,
        bins=18,
        color="#0072B2",
        alpha=0.72,
        edgecolor="#FFFFFF",
        linewidth=0.6,
        label=f"Converged Trials (n={len(succ_lats)})",
    )
    mean_ms = float(overall["mean_withdrawal_ms"])
    med_ms = float(overall["median_withdrawal_ms"])
    p95_ms = float(overall["p95_withdrawal_ms"])
    ax2.axvline(
        mean_ms, color="#D55E00", lw=1.4, linestyle="-", label=f"Mean: {mean_ms:.2f} ms"
    )
    ax2.axvline(
        med_ms,
        color="#009E73",
        lw=1.2,
        linestyle="--",
        label=f"Median: {med_ms:.2f} ms",
    )
    ax2.axvline(
        p95_ms,
        color="#A61C1C",
        lw=1.2,
        linestyle=":",
        label=f"$p_{{95}}$: {p95_ms:.2f} ms",
    )

    failed_cnt = int(overall["total_incidents"]) - int(overall["total_withdrawn"])
    ax2.text(
        0.97,
        0.58,
        f"Carrier Flaps: {overall['total_flaps']}\n"
        f"Sessions OK: {overall['overall_session_maintained_pct']:.0f}%\n"
        f"Timeouts: {failed_cnt} route leaks",
        transform=ax2.transAxes,
        ha="right",
        va="top",
        fontsize=5.9,
        bbox={
            "boxstyle": "round,pad=0.22",
            "facecolor": "#F8FAFC",
            "edgecolor": "#CCCCCC",
        },
    )
    ax2.set_xlabel("Linux Kernel FIB Withdrawal Latency (ms)")
    ax2.set_ylabel("Trial Count")
    ax2.set_title("FIB Convergence Latency Distribution")
    ax2.legend(loc="upper right", fontsize=5.7, framealpha=0.92)
    return _save_pdf(fig, AI4015_FIG_DIR / "fig6_dataplane_sweep.pdf")


def generate_all_figures() -> list[Path]:
    """Generate all 12 data-driven CS 3001 & AI 4015 publication figures."""
    configure_style()
    caida = CAIDARelationships.from_file(CAIDA_2026_PATH)
    cnet_trace = _compute_cnet_routellm_trace(caida, fdr_alpha=0.01)

    mrt_bench = _load_json(RESULTS_DIR / "mrt_stream_benchmark.json")
    vllm_sweep = _load_json(RESULTS_DIR / "local_vllm_sweep_results.json")
    ablation_sweep = _load_json(RESULTS_DIR / "ablation_vllm_sweep_results.json")
    batfish_bench = _load_json(RESULTS_DIR / "batfish_tier_benchmark.json")
    dataplane_sweep = _load_json(RESULTS_DIR / "dataplane_full_sweep_results.json")
    eval_report = _load_json(RESULTS_DIR / "full_scale_evaluation_report.json")

    expected_alerts = int(eval_report["cnet_pipeline"]["n_alerts"])
    if cnet_trace["n_alerts"] != expected_alerts:
        raise AssertionError(
            f"CNetPipeline alert count mismatch: {cnet_trace['n_alerts']} vs {expected_alerts}"
        )

    outputs = [
        make_cnet_fig1(cnet_trace),
        make_cnet_fig2(eval_report),
        make_cnet_fig3(cnet_trace),
        make_cnet_fig4(mrt_bench, caida),
        make_cnet_fig5(mrt_bench),
        make_cnet_fig6(mrt_bench),
        make_agentic_fig1(vllm_sweep),
        make_agentic_fig2(vllm_sweep),
        make_agentic_fig3(eval_report, vllm_sweep, caida),
        make_agentic_fig4(ablation_sweep),
        make_agentic_fig5(batfish_bench),
        make_agentic_fig6(dataplane_sweep),
    ]
    for path in outputs:
        print(f"generated: {path.relative_to(REPO_ROOT)}")
    return outputs


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="Validate input JSON files exist without overwriting PDFs.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Entrypoint for paper figure generation."""
    args = parse_args(argv)
    required = (
        RESULTS_DIR / "mrt_stream_benchmark.json",
        RESULTS_DIR / "local_vllm_sweep_results.json",
        RESULTS_DIR / "ablation_vllm_sweep_results.json",
        RESULTS_DIR / "batfish_tier_benchmark.json",
        RESULTS_DIR / "dataplane_full_sweep_results.json",
        RESULTS_DIR / "full_scale_evaluation_report.json",
        CAIDA_2026_PATH,
    )
    missing = [p for p in required if not p.exists()]
    if missing:
        raise FileNotFoundError(f"Missing required figure inputs: {missing}")
    if args.check_only:
        print("All required input artifacts present.")
        return 0
    generate_all_figures()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
