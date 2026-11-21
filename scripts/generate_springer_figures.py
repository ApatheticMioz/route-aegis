#!/usr/bin/env python3
"""Generate 7 Springer Nature (sn-jnl) vector PDF figures for RouteAegis CS 3001.

All numerical values are read dynamically from:
  - results/sievebgp_full_experiments.json
  - results/sievebgp_real_incidents.json

Outputs vector PDFs to:
  papers/cs3001_cnet/springer_submission/figures/
"""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.axes import Axes
from matplotlib.figure import Figure
from matplotlib.lines import Line2D
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch, Patch

REPO_ROOT = Path(__file__).resolve().parents[1]
FULL_EXP_PATH = REPO_ROOT / "results" / "sievebgp_full_experiments.json"
REAL_INC_PATH = REPO_ROOT / "results" / "sievebgp_real_incidents.json"
OUT_DIR = REPO_ROOT / "papers" / "cs3001_cnet" / "springer_submission" / "figures"

# Okabe-Ito colorblind-safe palette
C_QACI_OPEN = "#004488"
C_QACI_CLOSED = "#009988"
C_NAIVE = "#CC3311"
C_STATIC = "#EE7733"
C_IFOREST = "#AA3377"
C_LOF = "#666666"
C_GAUSS = "#56B4E9"
C_DARK = "#1F2937"
C_MUTED = "#4B5563"


def configure_springer_style() -> None:
    """Configure crisp Springer Nature single-column vector typography."""
    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "font.sans-serif": ["DejaVu Sans"],
            "mathtext.fontset": "stix",
            "font.size": 8.0,
            "axes.labelsize": 8.0,
            "axes.titlesize": 8.5,
            "axes.titleweight": "bold",
            "xtick.labelsize": 7.0,
            "ytick.labelsize": 7.0,
            "legend.fontsize": 6.6,
            "figure.titlesize": 9.0,
            "pdf.fonttype": 42,
            "ps.fonttype": 42,
            "axes.linewidth": 0.75,
            "axes.edgecolor": "#333333",
            "axes.spines.top": False,
            "axes.spines.right": False,
            "axes.grid": True,
            "grid.linestyle": "--",
            "grid.linewidth": 0.45,
            "grid.alpha": 0.3,
            "lines.linewidth": 1.4,
        }
    )


def _load_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as fh:
        data: dict[str, Any] = json.load(fh)
        return data


def _save_pdf(fig: Figure, filename: str) -> Path:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out_path = OUT_DIR / filename
    fig.savefig(out_path, format="pdf", bbox_inches="tight", pad_inches=0.04)
    plt.close(fig)
    return out_path


def _draw_box(
    ax: Axes,
    x: float,
    y: float,
    w: float,
    h: float,
    text: str,
    facecolor: str,
    edgecolor: str,
    textcolor: str = C_DARK,
    fontsize: float = 6.5,
    fontweight: str = "normal",
    lw: float = 1.0,
    pad: float = 0.06,
    alpha: float = 1.0,
    zorder: int = 3,
) -> FancyBboxPatch:
    box = FancyBboxPatch(
        (x, y),
        w,
        h,
        boxstyle=f"round,pad={pad},rounding_size=0.14",
        facecolor=facecolor,
        edgecolor=edgecolor,
        linewidth=lw,
        alpha=alpha,
        zorder=zorder,
    )
    ax.add_patch(box)
    if text:
        ax.text(
            x + w / 2.0,
            y + h / 2.0,
            text,
            ha="center",
            va="center",
            fontsize=fontsize,
            fontweight=fontweight,
            color=textcolor,
            zorder=zorder + 1,
            linespacing=1.22,
        )
    return box


def _draw_arrow(
    ax: Axes,
    start: tuple[float, float],
    end: tuple[float, float],
    color: str = "#374151",
    lw: float = 1.05,
    linestyle: str = "-",
    rad: float = 0.0,
    mutation_scale: float = 9.5,
    zorder: int = 4,
) -> None:
    arr = FancyArrowPatch(
        start,
        end,
        arrowstyle="-|>",
        mutation_scale=mutation_scale,
        linewidth=lw,
        linestyle=linestyle,
        color=color,
        connectionstyle=f"arc3,rad={rad}",
        zorder=zorder,
    )
    ax.add_patch(arr)


def make_fig1_architecture() -> Path:
    """Figure 1: SieveBGP System Architecture Diagram (7.4 x 3.35 in)."""
    fig, ax = plt.subplots(figsize=(7.4, 3.35))
    ax.set_xlim(0.0, 15.8)
    ax.set_ylim(0.0, 6.8)
    ax.axis("off")

    # Stage background containers (non-overlapping headers)
    stage_boxes = [
        (2.75, 1.25, 3.90, 5.10, "#F8FAFC", "#CBD5E1", "Stage 1: Scoring & Embed.", C_DARK),
        (7.05, 1.05, 5.55, 5.30, "#F0F9FF", "#93C5FD", "Stage 2: Quarantined ACI Gate (Q-ACI)", C_QACI_OPEN),
        (13.00, 1.25, 2.65, 5.10, "#F0FDF4", "#86EFAC", "Stage 3: Gate", C_QACI_CLOSED),
    ]
    for sx, sy, sw, sh, fc, ec, title, tc in stage_boxes:
        bg = FancyBboxPatch(
            (sx, sy),
            sw,
            sh,
            boxstyle="round,pad=0.06,rounding_size=0.18",
            facecolor=fc,
            edgecolor=ec,
            linewidth=0.95,
            zorder=1,
        )
        ax.add_patch(bg)
        ax.text(
            sx + sw / 2.0,
            sy + sh - 0.24,
            title,
            ha="center",
            va="center",
            fontsize=6.9,
            fontweight="bold",
            color=tc,
            zorder=2,
        )

    # Inputs (Left)
    ax.text(
        1.20,
        6.11,
        "Telemetry Inputs",
        ha="center",
        va="center",
        fontsize=6.9,
        fontweight="bold",
        color=C_DARK,
    )
    _draw_box(
        ax,
        0.15,
        4.35,
        2.10,
        1.22,
        "Live RIPE RIS\nMRT Stream\n(BGP4MP)",
        facecolor="#EEF2FF",
        edgecolor="#6366F1",
        fontsize=5.9,
        fontweight="bold",
    )
    _draw_box(
        ax,
        0.15,
        2.05,
        2.10,
        1.22,
        "CAIDA as-rel2\nTopology Graph",
        facecolor="#EEF2FF",
        edgecolor="#6366F1",
        fontsize=5.9,
        fontweight="bold",
    )

    # Stage 1 blocks
    _draw_box(
        ax,
        2.98,
        4.30,
        3.44,
        1.28,
        "SplitMix64 Harmonic Hash\n($d=128,\\; w_i = \\frac{1}{1+i}$)\n$\\rightarrow$ Chordal Shift $d_{\\mathrm{shift}}$",
        facecolor="#FFFFFF",
        edgecolor="#64748B",
        fontsize=6.1,
    )
    _draw_box(
        ax,
        2.98,
        2.68,
        3.44,
        1.22,
        "Strict 0-Valley Gao–Rexford\n& Protocol Checks\n($v_{\\mathrm{origin}},\\; v_{\\mathrm{valley}},\\; v_{\\mathrm{loop}}$)",
        facecolor="#FFFFFF",
        edgecolor="#64748B",
        fontsize=6.1,
    )
    _draw_box(
        ax,
        3.22,
        1.48,
        2.96,
        0.82,
        "Scale-Free RMS Score\n$S_t \\in [0, 1]$",
        facecolor="#E0F2FE",
        edgecolor=C_QACI_OPEN,
        textcolor=C_QACI_OPEN,
        fontsize=6.3,
        fontweight="bold",
    )

    # Stage 2 blocks
    _draw_box(
        ax,
        7.25,
        4.35,
        2.02,
        1.28,
        "Strict FIFO $\\mathcal{W}_t$\n($|W|$) & Quantile $q_t$\nTwo-Sided ACI $\\alpha_t$",
        facecolor="#FFFFFF",
        edgecolor=C_QACI_OPEN,
        fontsize=5.25,
        fontweight="bold",
    )
    _draw_box(
        ax,
        7.25,
        2.10,
        2.02,
        1.45,
        "Upper-Tail Octile\nTukey Fence\n$F(\\mathcal{W}_t)$ Branch",
        facecolor="#FFF7ED",
        edgecolor=C_STATIC,
        fontsize=5.35,
        fontweight="bold",
    )

    # 2 Branching blocks inside Stage 2 (clean two-branch Tukey Q-ACI)
    _draw_box(
        ax,
        9.66,
        3.95,
        2.74,
        1.65,
        "$S_t \\leq F(\\mathcal{W}_t)$\nAdmit to Strict FIFO $\\mathcal{W}_t$\n& Two-Sided ACI Update",
        facecolor="#E0F2FE",
        edgecolor=C_QACI_OPEN,
        textcolor=C_QACI_OPEN,
        fontsize=5.05,
        fontweight="bold",
    )
    _draw_box(
        ax,
        9.66,
        1.55,
        2.74,
        1.65,
        "$S_t > F(\\mathcal{W}_t)$ & Alerted\nStrict Quarantine ($\\mathcal{W}_t$ intact)\nConditional $\\alpha_t$ Freeze",
        facecolor="#FEE2E2",
        edgecolor=C_NAIVE,
        textcolor="#991B1B",
        fontsize=5.05,
        fontweight="bold",
    )

    # Stage 3 blocks
    _draw_box(
        ax,
        13.18,
        4.25,
        2.30,
        1.35,
        "Benjamini–Hochberg\nStep-Up Gate\n($\\mathrm{FDR} \\leq \\alpha$)",
        facecolor="#FFFFFF",
        edgecolor=C_QACI_CLOSED,
        fontsize=5.4,
        fontweight="bold",
    )
    _draw_box(
        ax,
        13.18,
        1.65,
        2.30,
        1.55,
        "Collector Alert\nOutput Gate\n(Suppress Nominal\nChurn)",
        facecolor="#CCFBF1",
        edgecolor=C_QACI_CLOSED,
        textcolor="#065F46",
        fontsize=5.4,
        fontweight="bold",
    )

    # Connectors: Inputs -> Stage 1
    _draw_arrow(ax, (2.31, 4.96), (2.92, 4.96))
    _draw_arrow(ax, (2.31, 4.65), (2.92, 3.45))
    _draw_arrow(ax, (2.31, 2.66), (2.92, 3.12))

    # Stage 1 internal -> S_t
    ax.plot([6.48, 6.56, 6.56, 6.24], [4.94, 4.94, 1.89, 1.89], color="#374151", lw=0.9, zorder=4)
    _draw_arrow(ax, (6.30, 1.89), (6.24, 1.89), lw=0.9)
    _draw_arrow(ax, (4.70, 2.62), (4.70, 2.36), lw=0.95)

    # S_t -> Stage 2 Fence
    _draw_arrow(ax, (6.24, 1.72), (7.19, 2.82), color=C_QACI_OPEN, lw=1.15)

    # Clean Window -> Fence
    _draw_arrow(ax, (8.26, 4.29), (8.26, 3.61), color=C_QACI_OPEN, lw=0.95)

    # Fence -> 2 branches
    _draw_arrow(ax, (9.33, 3.10), (9.60, 4.75), color=C_QACI_OPEN, lw=1.05)
    _draw_arrow(ax, (9.33, 2.55), (9.60, 2.35), color=C_NAIVE, lw=1.05)

    # Stage 2 -> Stage 3 BH Gate
    _draw_arrow(ax, (12.46, 4.95), (13.12, 4.95), color=C_QACI_CLOSED, lw=1.1)
    _draw_arrow(ax, (12.46, 2.38), (13.12, 4.55), color=C_NAIVE, lw=1.0)
    ax.text(
        12.78,
        5.22,
        "$p_t$",
        ha="center",
        va="center",
        fontsize=6.8,
        fontweight="bold",
        color=C_DARK,
    )

    # BH -> AlertEnvelope
    _draw_arrow(ax, (14.33, 4.19), (14.33, 3.26), color=C_QACI_CLOSED, lw=1.15)

    # Dashed Feedback Arrow: Optional External Verifier Hook
    ax.plot(
        [14.33, 14.33, 8.21],
        [1.59, 0.42, 0.42],
        color=C_QACI_CLOSED,
        lw=1.05,
        linestyle="--",
        zorder=4,
    )
    _draw_arrow(
        ax,
        (8.21, 0.42),
        (8.21, 1.00),
        color=C_QACI_CLOSED,
        lw=1.05,
        linestyle="--",
        zorder=4,
    )
    ax.text(
        11.27,
        0.52,
        "Optional External Verifier Hook (admit_verified_benign)",
        ha="center",
        va="bottom",
        fontsize=6.0,
        fontstyle="italic",
        color="#065F46",
        bbox={"boxstyle": "round,pad=0.14", "fc": "#ECFDF5", "ec": "#6EE7B7", "lw": 0.6},
        zorder=5,
    )

    return _save_pdf(fig, "fig1_architecture.pdf")


def make_fig2_multiepoch_drift(full_exp: dict[str, Any]) -> Path:
    """Figure 2: Multi-Epoch Real RIPE RIS Drift (7.0 x 2.9 in)."""
    e1 = full_exp["exp1_multiepoch_drift"]
    traj = e1["q_t_trajectory_step25"]
    n_seeds = len(e1["seeds"])
    static_thr = float(e1["static_threshold"]["mean"])

    steps = np.array([row["step"] for row in traj], dtype=float)
    q_open_mean = np.array([row["q_t_mean"] for row in traj], dtype=float)
    q_open_ci = 1.96 * np.array([row["q_t_std"] for row in traj], dtype=float) / math.sqrt(n_seeds)
    q_closed_mean = np.array([row["q_t_closed_mean"] for row in traj], dtype=float)
    q_closed_ci = (
        1.96 * np.array([row["q_t_closed_std"] for row in traj], dtype=float) / math.sqrt(n_seeds)
    )

    fig, (ax_a, ax_b) = plt.subplots(1, 2, figsize=(7.0, 2.9))

    # Panel (a): q_t trajectory
    ax_a.axhline(
        static_thr,
        color=C_STATIC,
        linestyle="--",
        linewidth=1.3,
        label=f"Static Conformal ({static_thr:.4f})",
        zorder=2,
    )
    ax_a.plot(steps, q_open_mean, color=C_QACI_OPEN, label="Q-ACI (Open)", zorder=4)
    ax_a.fill_between(
        steps,
        q_open_mean - q_open_ci,
        q_open_mean + q_open_ci,
        color=C_QACI_OPEN,
        alpha=0.18,
        zorder=3,
    )
    ax_a.plot(
        steps,
        q_closed_mean,
        color=C_QACI_CLOSED,
        linestyle="-.",
        label="Q-ACI (Closed-Loop)",
        zorder=5,
    )
    ax_a.fill_between(
        steps,
        q_closed_mean - q_closed_ci,
        q_closed_mean + q_closed_ci,
        color=C_QACI_CLOSED,
        alpha=0.18,
        zorder=3,
    )

    y_min_q = min(
        float(np.min(q_open_mean - q_open_ci)),
        float(np.min(q_closed_mean - q_closed_ci)),
        static_thr,
    )
    y_max_q = max(
        float(np.max(q_open_mean + q_open_ci)),
        float(np.max(q_closed_mean + q_closed_ci)),
        static_thr,
    )
    y_span = max(0.02, y_max_q - y_min_q)
    y_lo = y_min_q - 0.30 * y_span
    y_hi = y_max_q + 0.42 * y_span

    ax_a.axvline(800, color="#6B7280", linestyle=":", linewidth=1.0, zorder=1)
    ax_a.axvline(1600, color="#6B7280", linestyle=":", linewidth=1.0, zorder=1)
    ax_a.text(830, y_hi - 0.05 * y_span, "2025 Shift", fontsize=6.1, color="#374151", va="top", ha="left")
    ax_a.text(1630, y_hi - 0.05 * y_span, "2026 Peer Shift", fontsize=6.1, color="#374151", va="top", ha="left")

    ax_a.text(400, y_lo + 0.03 * y_span, "Epoch 0 (2024)", ha="center", va="bottom", fontsize=5.8, color=C_MUTED)
    ax_a.text(1200, y_lo + 0.03 * y_span, "Epoch 1 (2025)", ha="center", va="bottom", fontsize=5.8, color=C_MUTED)
    ax_a.text(2000, y_lo + 0.03 * y_span, "Epoch 2 (2026)", ha="center", va="bottom", fontsize=5.8, color=C_MUTED)

    ax_a.set_xlim(0, 2400)
    ax_a.set_ylim(y_lo, y_hi)
    ax_a.set_xlabel("Stream Step $t$ (800 updates / epoch)")
    ax_a.set_ylabel("Conformal Threshold $q_t$")
    ax_a.set_title("(a) Threshold Adaptation Across Real Epochs")
    ax_a.legend(loc="upper left", fontsize=6.0, frameon=True, framealpha=0.94, edgecolor="#E5E7EB")

    # Panel (b): Epoch-2 grouped bars (FDR, FPR, F1)
    epoch2 = e1["per_epoch"]["epoch_2_2026_peer_regime_shift"]
    metrics = [("fdr", "FDR"), ("fpr", "FPR"), ("f1", "F1 Score")]
    methods = [
        ("static", "Static Conf.", C_STATIC),
        ("aci", "Q-ACI (Open)", C_QACI_OPEN),
        ("aci_closed_loop", "Q-ACI (Closed)", C_QACI_CLOSED),
    ]

    x = np.arange(len(metrics))
    width = 0.25
    for idx, (m_key, m_lbl, col) in enumerate(methods):
        means = [float(epoch2[m_key][mk]["mean"]) for mk, _ in metrics]
        ci95s = [float(epoch2[m_key][mk]["ci95"]) for mk, _ in metrics]
        offset = (idx - 1) * width
        bars = ax_b.bar(
            x + offset,
            means,
            width,
            yerr=ci95s,
            capsize=2.5,
            color=col,
            edgecolor="#1F2937",
            linewidth=0.45,
            label=m_lbl,
            error_kw={"elinewidth": 0.9, "ecolor": "#1F2937"},
            zorder=3,
        )
        for bar, val, ci in zip(bars, means, ci95s):
            ax_b.text(
                bar.get_x() + bar.get_width() / 2.0,
                val + ci + 0.018,
                f"{val:.3f}",
                ha="center",
                va="bottom",
                fontsize=5.8,
                color=C_DARK,
            )

    p_fdr = float(e1["epoch2_wilcoxon_vs_static"]["aci_vs_static"]["fdr"]["p_value"])
    p_f1 = float(e1["epoch2_wilcoxon_vs_static"]["aci_vs_static"]["f1"]["p_value"])
    bx1, bx2 = -width, 0.0
    by = float(epoch2["static"]["fdr"]["mean"]) + float(epoch2["static"]["fdr"]["ci95"]) + 0.085
    ax_b.plot([bx1, bx1, bx2, bx2], [by - 0.015, by, by, by - 0.015], color=C_DARK, lw=0.8)
    ax_b.text((bx1 + bx2) / 2.0, by + 0.012, f"Wilcoxon $p={p_fdr:.3f}$", ha="center", va="bottom", fontsize=5.8, fontweight="bold")

    fx1, fx2 = 2 - width, 2.0
    fy = float(epoch2["aci"]["f1"]["mean"]) + float(epoch2["aci"]["f1"]["ci95"]) + 0.085
    ax_b.plot([fx1, fx1, fx2, fx2], [fy - 0.015, fy, fy, fy - 0.015], color=C_DARK, lw=0.8)
    ax_b.text((fx1 + fx2) / 2.0, fy + 0.012, f"Wilcoxon $p={p_f1:.3f}$", ha="center", va="bottom", fontsize=5.8, fontweight="bold")

    ax_b.set_xticks(x)
    ax_b.set_xticklabels([lbl for _, lbl in metrics])
    ax_b.set_ylim(0.0, max(1.13, fy + 0.09))
    ax_b.set_ylabel("Metric Value (10-Seed Mean ± 95% CI)")
    ax_b.set_title("(b) Epoch-2 (2026 Peer Shift) Performance")
    ax_b.legend(loc="upper left", fontsize=6.2, frameon=True, framealpha=0.94, edgecolor="#E5E7EB")

    fig.tight_layout(w_pad=1.6)
    return _save_pdf(fig, "fig2_multiepoch_drift.pdf")


def make_fig3_burst_and_combined(full_exp: dict[str, Any]) -> Path:
    """Figure 3: Sustained 500-Burst & Combined Drift+Burst Pareto (7.0 x 2.9 in)."""
    e2 = full_exp["exp2_sustained_burst"]
    e3 = full_exp["exp3_combined_drift_burst"]
    traces = e2["traces_fig3"]
    q_trace = traces["q_t_trace_step10"]
    roll_qaci = traces["rolling_burst_recall_win50"]["quarantined_aci"]
    roll_naive = traces["rolling_burst_recall_win50"]["naive_aci"]

    steps = np.array([r["step"] for r in q_trace], dtype=float)
    qaci_q = np.array([r["qaci_q_t_mean"] for r in q_trace], dtype=float)
    naive_q = np.array([r["naive_q_t_mean"] for r in q_trace], dtype=float)
    static_thr = float(e2["static_threshold"]["mean"])

    b_steps = np.array([r["global_step"] for r in roll_qaci], dtype=float)
    b_rec_qaci = np.array([r["mean"] for r in roll_qaci], dtype=float)
    b_rec_naive = np.array([r["mean"] for r in roll_naive], dtype=float)

    naive_burst_rec = float(e2["methods"]["naive_aci"]["burst_recall"]["mean"]) * 100.0
    qaci_burst_rec = float(e2["methods"]["quarantined_aci"]["burst_recall"]["mean"]) * 100.0

    fig, (ax_a, ax_b) = plt.subplots(1, 2, figsize=(7.0, 2.9))

    # Panel (a): Dual-axis q_t & rolling burst recall
    ax_a.axvspan(500, 1000, color="#FEE2E2", alpha=0.55, zorder=0)
    ax_a.axvspan(1500, 1550, color="#FEF3C7", alpha=0.65, zorder=0)

    (l1,) = ax_a.plot(steps, qaci_q, color=C_QACI_OPEN, lw=1.6, label="Q-ACI $q_t$", zorder=4)
    (l2,) = ax_a.plot(steps, naive_q, color=C_NAIVE, lw=1.6, label="Naive ACI $q_t$", zorder=4)
    l3 = ax_a.axhline(
        static_thr,
        color=C_STATIC,
        linestyle=":",
        lw=1.1,
        label=f"Static ({static_thr:.3f})",
        zorder=2,
    )

    ax_a2 = ax_a.twinx()
    ax_a2.spines["top"].set_visible(False)
    ax_a2.grid(False)
    (l4,) = ax_a2.plot(
        b_steps,
        b_rec_qaci * 100.0,
        color=C_QACI_CLOSED,
        linestyle="--",
        lw=1.5,
        marker="o",
        markersize=2.4,
        label=f"Q-ACI Rec. ({qaci_burst_rec:.0f}%)",
        zorder=5,
    )
    (l5,) = ax_a2.plot(
        b_steps,
        b_rec_naive * 100.0,
        color="#991B1B",
        linestyle="-.",
        lw=1.5,
        marker="s",
        markersize=2.4,
        label=f"Naive Rec. ({naive_burst_rec:.1f}%)",
        zorder=5,
    )

    ax_a.set_xlim(0, 1550)
    ax_a.set_ylim(0.28, 1.12)
    ax_a2.set_ylim(-5, 114)
    ax_a.set_xlabel("Stream Step $t$")
    ax_a.set_ylabel("Conformal Threshold $q_t$")
    ax_a2.set_ylabel("Rolling Burst Recall (%)")
    ax_a.set_title("(a) Exp 2: Sustained 500-Attack Burst")

    ax_a.text(775, 0.86, "500-Attack Burst", ha="center", va="center", fontsize=5.8, color="#991B1B", fontweight="bold")

    handles = [l1, l2, l3, l4, l5]
    labels = [str(h.get_label()) for h in handles]
    ax_a.legend(
        handles,
        labels,
        loc="upper left",
        bbox_to_anchor=(0.005, 0.99),
        fontsize=5.1,
        frameon=True,
        framealpha=0.94,
        edgecolor="#E5E7EB",
        handlelength=1.6,
        borderpad=0.32,
    )

    # Panel (b): Exp 3 Combined Drift + 500-Burst Pareto scatter
    method_specs = [
        ("closed_loop_quarantined_aci", "Q-ACI (Closed)", C_QACI_CLOSED, "D", (0.055, 0.990), "left"),
        ("quarantined_aci", "Q-ACI (Open)", C_QACI_OPEN, "o", (0.055, 0.885), "left"),
        ("static_conformal", "Static Conformal", C_STATIC, "^", (0.195, 0.775), "right"),
        ("isolation_forest", "Isolation Forest", C_IFOREST, "P", (0.135, 0.575), "left"),
        ("naive_aci", "Naive ACI", C_NAIVE, "s", (0.065, 0.145), "left"),
        ("lof", "LOF", C_LOF, "X", (0.065, 0.058), "left"),
        ("gaussian_4sigma", r"Gaussian $4\sigma$", C_GAUSS, "v", (0.065, -0.042), "left"),
    ]

    ax_b.axhspan(0.90, 1.07, xmin=0.0, xmax=0.25, color="#ECFDF5", alpha=0.6, zorder=0)
    ax_b.text(-0.005, 1.055, "Pareto Ideal", fontsize=6.0, color="#065F46", fontweight="bold")

    for m_key, lbl, col, marker, (tx, ty), ha_align in method_specs:
        mv = e3["methods"][m_key]
        fpr_m = float(mv["drift_fpr"]["mean"])
        fpr_s = float(mv["drift_fpr"]["std"])
        f1_m = float(mv["overall_f1"]["mean"])
        f1_s = float(mv["overall_f1"]["std"])
        ax_b.errorbar(
            fpr_m,
            f1_m,
            xerr=fpr_s if fpr_s > 1e-6 else None,
            yerr=f1_s if f1_s > 1e-6 else None,
            fmt=marker,
            color=col,
            ecolor=col,
            elinewidth=1.0,
            capsize=2.5,
            markersize=6.0,
            markeredgecolor="#1F2937",
            markeredgewidth=0.5,
            zorder=4,
        )
        txt = f"{lbl} ({f1_m:.3f})"
        ax_b.annotate(
            txt,
            xy=(fpr_m, f1_m),
            xytext=(tx, ty),
            fontsize=5.75,
            color=col if col != C_GAUSS else "#0369A1",
            fontweight="bold" if "Q-ACI" in lbl else "normal",
            ha=ha_align,
            va="center",
            arrowprops={"arrowstyle": "-", "color": "#9CA3AF", "lw": 0.65},
            zorder=5,
        )

    ax_b.set_xlim(-0.015, 0.265)
    ax_b.set_ylim(-0.10, 1.12)
    ax_b.set_xlabel("Covariate Drift False Positive Rate (Drift FPR $\\downarrow$)")
    ax_b.set_ylabel("Overall F1 Score ($\\uparrow$)")
    ax_b.set_title("(b) Exp 3: Combined Drift + Burst (10 Seeds)")

    fig.tight_layout(w_pad=1.5)
    return _save_pdf(fig, "fig3_burst_and_combined.pdf")


def make_fig4_sixyear_archive(full_exp: dict[str, Any]) -> Path:
    """Figure 4: Contiguous 6-Year Archive 2021-2026 (7.0 x 2.9 in)."""
    e4 = full_exp["exp4_six_year_archive"]
    years = [str(y) for y in e4["years"]]
    per_year = e4["per_year"]
    agg = e4["aggregate_6year"]

    x = np.arange(len(years))
    method_order = [
        ("quarantined_aci", "Q-ACI", C_QACI_OPEN, "o", "-"),
        ("naive_aci", "Naive ACI", C_NAIVE, "s", "-"),
        ("static_conformal", "Static Conformal", C_STATIC, "^", "--"),
        ("isolation_forest", "Isolation Forest", C_IFOREST, "P", "-."),
        ("lof", "LOF", C_LOF, "X", ":"),
        ("gaussian_4sigma", r"Gaussian $4\sigma$", C_GAUSS, "v", ":"),
    ]

    fig, (ax_a, ax_b) = plt.subplots(1, 2, figsize=(7.0, 2.95))

    idx_2023 = years.index("2023")
    valley_2023 = float(per_year["2023"]["natural_valley_rate"]["mean"]) * 100.0
    ax_a.axvspan(idx_2023 - 0.38, idx_2023 + 0.38, color="#FEF3C7", alpha=0.65, zorder=0)
    ax_a.text(
        idx_2023,
        1.07,
        f"2023 AS44393\n({valley_2023:.1f}% valley)",
        ha="center",
        va="top",
        fontsize=5.7,
        color="#92400E",
        fontweight="bold",
    )

    for m_key, lbl, col, marker, ls in method_order:
        means = [float(per_year[yr]["methods"][m_key]["recall"]["mean"]) for yr in years]
        stds = [float(per_year[yr]["methods"][m_key]["recall"]["std"]) for yr in years]
        ax_a.errorbar(
            x,
            means,
            yerr=stds,
            color=col,
            marker=marker,
            linestyle=ls,
            markersize=4.0,
            capsize=2.0,
            lw=1.35,
            label=lbl,
            zorder=4 if "ACI" in lbl else 3,
        )

    qaci_6yr_rec = float(agg["quarantined_aci"]["recall"]["mean"]) * 100.0
    naive_6yr_rec = float(agg["naive_aci"]["recall"]["mean"]) * 100.0
    ax_a.text(
        0.98,
        0.47,
        f"6-yr Mean Recall:\nQ-ACI {qaci_6yr_rec:.1f}% vs. Naive {naive_6yr_rec:.1f}%",
        transform=ax_a.transAxes,
        ha="right",
        va="center",
        fontsize=5.6,
        fontweight="bold",
        color=C_QACI_OPEN,
        bbox={"boxstyle": "round,pad=0.20", "fc": "#F0F9FF", "ec": "#93C5FD", "lw": 0.7},
        zorder=5,
    )

    ax_a.set_xticks(x)
    ax_a.set_xticklabels(years)
    ax_a.set_ylim(-0.04, 1.14)
    ax_a.set_xlabel("RIPE RIS + CAIDA Archive Year")
    ax_a.set_ylabel("Attack Recall (5-Seed Mean ± SD)")
    ax_a.set_title("(a) Per-Year Attack Recall (2021–2026)")
    ax_a.legend(
        loc="upper center",
        bbox_to_anchor=(0.5, -0.22),
        ncol=3,
        fontsize=5.6,
        frameon=True,
        edgecolor="#E5E7EB",
        columnspacing=0.9,
    )

    # Panel (b): Natural CAIDA valley rate bars + Q-ACI vs Naive ACI F1 overlay
    valley_rates = [float(per_year[yr]["natural_valley_rate"]["mean"]) for yr in years]
    qaci_f1s = [float(per_year[yr]["methods"]["quarantined_aci"]["f1"]["mean"]) for yr in years]
    naive_f1s = [float(per_year[yr]["methods"]["naive_aci"]["f1"]["mean"]) for yr in years]

    bars = ax_b.bar(
        x,
        valley_rates,
        width=0.52,
        color="#CBD5E1",
        edgecolor="#64748B",
        linewidth=0.6,
        alpha=0.75,
        label="Natural CAIDA Valley Rate",
        zorder=2,
    )
    for bar, vr in zip(bars, valley_rates):
        ax_b.text(
            bar.get_x() + bar.get_width() / 2.0,
            vr + 0.018,
            f"{vr * 100:.1f}%",
            ha="center",
            va="bottom",
            fontsize=5.7,
            color="#475569",
        )

    ax_b.plot(
        x,
        qaci_f1s,
        color=C_QACI_OPEN,
        marker="o",
        markersize=4.6,
        lw=1.6,
        label=f"Q-ACI F1 (6-yr {float(agg['quarantined_aci']['f1']['mean']):.3f})",
        zorder=4,
    )
    ax_b.plot(
        x,
        naive_f1s,
        color=C_NAIVE,
        marker="s",
        markersize=4.6,
        lw=1.6,
        label=f"Naive ACI F1 (6-yr {float(agg['naive_aci']['f1']['mean']):.3f})",
        zorder=4,
    )

    ax_b.set_xticks(x)
    ax_b.set_xticklabels(years)
    ax_b.set_ylim(0.0, 1.08)
    ax_b.set_xlabel("RIPE RIS + CAIDA Archive Year")
    ax_b.set_ylabel("Rate / F1 Score")
    ax_b.set_title("(b) CAIDA Incompleteness vs. F1 Trade-Off")
    ax_b.legend(
        loc="upper center",
        bbox_to_anchor=(0.5, -0.22),
        ncol=2,
        fontsize=5.6,
        frameon=True,
        edgecolor="#E5E7EB",
        columnspacing=0.9,
    )

    fig.tight_layout(w_pad=1.5)
    return _save_pdf(fig, "fig4_sixyear_archive.pdf")


def make_fig5_real_incidents(real_inc: dict[str, Any]) -> Path:
    """Figure 5: Four Genuine Historical RIPE RIS Incidents (7.2 x 4.8 in, 2x2)."""
    p1 = real_inc["part1_real_incidents"]
    specs = [
        ("route53_2018", "(a) Route 53 / MyEtherWallet (Apr 2018)", (0.97, 0.96, "right", "top")),
        ("google_mainone_2018", "(b) Google / MainOne Leak (Nov 2018)", (0.97, 0.96, "right", "top")),
        ("verizon_cloudflare_2019", "(c) Verizon / Cloudflare Leak (Jun 2019)", (0.03, 0.96, "left", "top")),
        ("rostelecom_2020", "(d) Rostelecom Mass Hijack (Apr 2020)", (0.03, 0.96, "left", "top")),
    ]

    fig, axes = plt.subplots(2, 2, figsize=(7.2, 4.8))
    axes_flat = axes.ravel()

    for ax, (inc_key, panel_title, (cx, cy, cha, cva)) in zip(axes_flat, specs):
        inc = p1[inc_key]
        tr = inc["time_series_trace"]
        xs = np.array([r["end_step"] / 1000.0 for r in tr], dtype=float)
        qaci_q = np.array([r["qaci_q_t_mean"] for r in tr], dtype=float)
        naive_q = np.array([r["naive_q_t_mean"] for r in tr], dtype=float)
        atk_dens = np.array([r["attack_density"] for r in tr], dtype=float)
        static_thr = float(inc["static_threshold"])
        onset_k = float(inc["first_attack_idx"]) / 1000.0

        ax2 = ax.twinx()
        ax2.spines["top"].set_visible(False)
        ax2.grid(False)
        ax2.fill_between(
            xs,
            0.0,
            atk_dens,
            color="#FCA5A5",
            alpha=0.36,
            step="mid",
            label="Attack Density",
            zorder=1,
        )
        ax2.set_ylim(0.0, 1.05)
        if inc_key in ("google_mainone_2018", "rostelecom_2020"):
            ax2.set_ylabel("Attack Density", fontsize=6.8, color="#B91C1C")
        else:
            ax2.set_yticks([])
        ax2.tick_params(axis="y", labelsize=6.2, colors="#B91C1C")

        ax.axvline(onset_k, color="#7F1D1D", linestyle="--", lw=0.95, zorder=2)
        ax.axhline(static_thr, color=C_STATIC, linestyle=":", lw=1.15, label="Static", zorder=3)
        ax.plot(xs, qaci_q, color=C_QACI_OPEN, lw=1.45, label="Q-ACI $q_t$", zorder=4)
        ax.plot(xs, naive_q, color=C_NAIVE, lw=1.35, alpha=0.92, label="Naive ACI $q_t$", zorder=4)

        y_min = min(float(qaci_q.min()), float(naive_q.min()), static_thr) - 0.03
        y_max = max(float(qaci_q.max()), float(naive_q.max()), static_thr) + 0.14
        ax.set_xlim(0.0, float(xs[-1]))
        ax.set_ylim(y_min, y_max)
        ax.set_title(panel_title, fontsize=7.8)
        if inc_key in ("verizon_cloudflare_2019", "rostelecom_2020"):
            ax.set_xlabel(r"Stream Announcements ($\times 10^3$)")
        if inc_key in ("route53_2018", "verizon_cloudflare_2019"):
            ax.set_ylabel("Threshold $q_t$")

        mq = inc["methods"]["quarantined_aci"]
        mn = inc["methods"]["naive_aci"]
        ms = inc["methods"]["static_conformal"]

        def _fmt_ttd(v: Any) -> str:
            return "—" if v is None else f"{int(v)}"

        summary_txt = (
            f"Q-ACI : {mq['recall']*100:5.1f}% (TTD {_fmt_ttd(mq['ttd_updates'])})\n"
            f"Naive : {mn['recall']*100:5.1f}% (TTD {_fmt_ttd(mn['ttd_updates'])})\n"
            f"Static: {ms['recall']*100:5.1f}% (TTD {_fmt_ttd(ms['ttd_updates'])})"
        )
        ax.text(
            cx,
            cy,
            summary_txt,
            transform=ax.transAxes,
            ha=cha,
            va=cva,
            fontsize=5.55,
            family="monospace",
            color=C_DARK,
            bbox={"boxstyle": "round,pad=0.22", "fc": "white", "ec": "#CBD5E1", "alpha": 0.94},
            zorder=6,
        )

    legend_handles = [
        Line2D([0], [0], color=C_QACI_OPEN, lw=1.5, label="Q-ACI $q_t$"),
        Line2D([0], [0], color=C_NAIVE, lw=1.4, label="Naive ACI $q_t$"),
        Line2D([0], [0], color=C_STATIC, lw=1.2, ls=":", label="Static Conformal"),
        Line2D([0], [0], color="#7F1D1D", lw=1.0, ls="--", label="Incident Onset"),
        Patch(facecolor="#FCA5A5", alpha=0.45, edgecolor="none", label="Binned Attack Density"),
    ]
    fig.legend(
        handles=legend_handles,
        loc="upper center",
        bbox_to_anchor=(0.5, 1.01),
        ncol=5,
        fontsize=6.6,
        frameon=True,
        edgecolor="#E5E7EB",
    )
    fig.tight_layout(rect=(0.0, 0.0, 1.0, 0.94), h_pad=1.2, w_pad=1.2)
    return _save_pdf(fig, "fig5_real_incidents.pdf")


def make_fig6_ablation_and_sensitivity(
    full_exp: dict[str, Any],
    real_inc: dict[str, Any],
) -> Path:
    """Figure 6: Ablation, Hyperparameters, & Verifier Phase Transition (7.4 x 2.95 in)."""
    e6 = full_exp["exp6_ablations_and_hyperparameters"]
    abl = e6["component_ablations"]
    sweeps = e6["hyperparameter_sweeps"]
    verifier = real_inc["part2_evasion_and_verifier_stress"]["imperfect_verifier_stress"]

    fig, (ax_a, ax_b, ax_c) = plt.subplots(1, 3, figsize=(7.4, 2.95))

    # Panel (a): 9-variant horizontal bars (F1 & Burst Recall)
    variants = [
        ("full_qaci_closed", "Full Q-ACI (Closed)"),
        ("full_qaci_open", "Full Q-ACI (Open)"),
        ("wo_alpha_freeze", r"w/o $\alpha_t$ Freeze"),
        ("tukey_inner_fence_k15", "Tukey Inner ($k=1.5$)"),
        ("wo_loop_check", "w/o Loop Check"),
        ("wo_caida_valley", "w/o CAIDA Valley"),
        ("wo_origin_check", "w/o Origin Check"),
        ("wo_quarantine", "w/o Quarantine"),
        ("wo_embedding", "w/o Embedding*"),
    ]
    variants_rev = list(reversed(variants))
    y_pos = np.arange(len(variants_rev))
    h = 0.36
    f1_vals = [float(abl[k]["overall_f1"]["mean"]) for k, _ in variants_rev]
    rec_vals = [float(abl[k]["burst_recall"]["mean"]) for k, _ in variants_rev]

    ax_a.barh(
        y_pos + h / 2.0,
        f1_vals,
        height=h,
        color=C_QACI_OPEN,
        edgecolor="#1F2937",
        linewidth=0.4,
        label="Overall F1",
        zorder=3,
    )
    ax_a.barh(
        y_pos - h / 2.0,
        rec_vals,
        height=h,
        color=C_QACI_CLOSED,
        edgecolor="#1F2937",
        linewidth=0.4,
        label="Burst Recall",
        zorder=3,
    )

    idx_wo_q = [k for k, _ in variants_rev].index("wo_quarantine")
    wo_q_f1 = f1_vals[idx_wo_q]
    ax_a.text(
        wo_q_f1 + 0.04,
        idx_wo_q + h / 2.0,
        f"{wo_q_f1:.3f} (collapse)",
        va="center",
        ha="left",
        fontsize=5.6,
        color=C_NAIVE,
        fontweight="bold",
    )

    ax_a.set_yticks(y_pos)
    ax_a.set_yticklabels([lbl for _, lbl in variants_rev], fontsize=6.0)
    ax_a.set_xlim(0.0, 1.15)
    ax_a.set_xlabel("Score (*structural only)")
    ax_a.set_title("(a) Component Ablation")
    ax_a.legend(
        loc="upper center",
        bbox_to_anchor=(0.48, -0.22),
        ncol=2,
        fontsize=5.6,
        frameon=True,
        edgecolor="#E5E7EB",
    )

    # Panel (b): Hyperparameter sensitivity (normalized 4-step index)
    sweep_specs = [
        ("window_size_fixed_alpha_0.01_gamma_0.005", "$W\\in[250, 2000]$", C_QACI_OPEN, "o"),
        ("gamma_fixed_alpha_0.01_W_500", "$\\gamma\\in[0.005, 0.10]$", C_QACI_CLOSED, "s"),
        ("target_alpha_fixed_W_500_gamma_0.005", "$\\alpha\\in[0.005, 0.05]$", C_STATIC, "^"),
    ]
    x_idx = np.arange(4)
    ax_b2 = ax_b.twinx()
    ax_b2.spines["top"].set_visible(False)
    ax_b2.grid(False)

    for s_key, s_lbl, col, marker in sweep_specs:
        s_dict = sweeps[s_key]
        ordered_keys = sorted(s_dict.keys(), key=lambda z: float(z))
        f1s = [float(s_dict[k]["overall_f1"]["mean"]) for k in ordered_keys]
        fprs = [float(s_dict[k]["drift_fpr"]["mean"]) for k in ordered_keys]
        ax_b.plot(x_idx, f1s, color=col, marker=marker, markersize=4.0, lw=1.4, label=s_lbl)
        ax_b2.plot(
            x_idx,
            fprs,
            color=col,
            marker=marker,
            markersize=3.4,
            lw=1.1,
            linestyle="--",
            alpha=0.85,
        )

    ax_b.set_xticks(x_idx)
    ax_b.set_xticklabels(["Low", "Nom-L", "Nom-H", "High"], fontsize=6.3)
    ax_b.set_ylim(0.90, 1.015)
    ax_b2.set_ylim(0.0, 0.08)
    ax_b.set_xlabel("Sweep Level (Solid: F1, Dash: FPR)")
    ax_b.set_ylabel("Overall F1 ($\\uparrow$)")
    ax_b2.set_ylabel("Drift FPR ($\\downarrow$)", fontsize=7.0)
    ax_b2.tick_params(axis="y", labelsize=6.3)
    ax_b.set_title("(b) Hyperparameter Stability")
    ax_b.legend(
        loc="upper center",
        bbox_to_anchor=(0.5, -0.22),
        ncol=2,
        fontsize=5.4,
        frameon=True,
        edgecolor="#E5E7EB",
        columnspacing=0.8,
    )

    # Panel (c): Imperfect Verifier Phase Transition
    eta_keys = sorted(verifier["results_by_eta"].keys(), key=lambda z: float(z))
    eta_vals = [float(k) for k in eta_keys]
    eta_crit = float(verifier["theoretical_tolerance_bound_eta_crit"])
    x_eta = np.arange(len(eta_keys))

    rec_m = [float(verifier["results_by_eta"][k]["summary"]["burst_recall"]["mean"]) for k in eta_keys]
    rec_s = [float(verifier["results_by_eta"][k]["summary"]["burst_recall"]["std"]) for k in eta_keys]
    f1_m = [float(verifier["results_by_eta"][k]["summary"]["overall_f1"]["mean"]) for k in eta_keys]
    f1_s = [float(verifier["results_by_eta"][k]["summary"]["overall_f1"]["std"]) for k in eta_keys]

    ax_c.errorbar(
        x_eta,
        rec_m,
        yerr=rec_s,
        color=C_QACI_OPEN,
        marker="o",
        markersize=4.2,
        capsize=2.2,
        lw=1.45,
        label="Burst Recall",
    )
    ax_c.errorbar(
        x_eta,
        f1_m,
        yerr=f1_s,
        color=C_QACI_CLOSED,
        marker="D",
        markersize=3.8,
        capsize=2.2,
        lw=1.45,
        linestyle="-.",
        label="Overall F1",
    )

    crit_idx = eta_vals.index(eta_crit)
    ax_c.axvline(crit_idx, color=C_NAIVE, linestyle="--", lw=1.15, zorder=2)
    ax_c.text(
        crit_idx + 0.25,
        0.92,
        f"$\\eta_{{\\mathrm{{crit}}}} = {eta_crit:.2f}$",
        fontsize=6.1,
        color=C_NAIVE,
        fontweight="bold",
        va="top",
        ha="left",
        bbox={"boxstyle": "round,pad=0.14", "fc": "white", "ec": "none", "alpha": 0.85},
        zorder=5,
    )

    ax_c.set_xticks(x_eta)
    ax_c.set_xticklabels([f"{v:.2f}" for v in eta_vals], fontsize=6.2)
    ax_c.set_ylim(-0.02, 1.12)
    ax_c.set_xlabel("Verifier False-Negative Rate $\\eta$")
    ax_c.set_ylabel("Score (5-Seed Mean ± SD)")
    ax_c.set_title("(c) Closed-Loop Phase Transition")
    ax_c.legend(
        loc="upper center",
        bbox_to_anchor=(0.5, -0.22),
        ncol=2,
        fontsize=5.6,
        frameon=True,
        edgecolor="#E5E7EB",
    )

    fig.tight_layout(w_pad=1.8)
    return _save_pdf(fig, "fig6_ablation_and_sensitivity.pdf")


def make_fig7_routellm_and_evasion(
    full_exp: dict[str, Any],
    real_inc: dict[str, Any],
) -> Path:
    """Figure 7: RouteLLM-232 Taxonomy & Evasive Valley-Free Stress Test (7.0 x 2.9 in)."""
    e7 = full_exp["exp7_routellm_232_gating"]
    cats = [
        ("subprefix_hijack", "Subprefix", C_QACI_OPEN),
        ("exact_prefix_hijack", "Exact-Pfx", C_QACI_OPEN),
        ("route_leak", "Route Leak", C_QACI_OPEN),
        ("as_path_poisoning", "AS Poison", C_QACI_OPEN),
        ("benign_traffic_engineering", "Benign TE", C_QACI_CLOSED),
    ]
    per_cat = e7["per_category"]
    ov = e7["overall_metrics"]
    churn = e7["churn_suppression_summary"]
    sav_232 = float(churn["routellm_232"]["churn_suppressed_pct"])
    sav_120k = float(churn["continuous_2026_stream"]["churn_suppressed_pct"])

    fig, (ax_a, ax_b) = plt.subplots(1, 2, figsize=(7.0, 2.9))

    # Panel (a): Per-category score profile (min..max range + mean marker)
    x = np.arange(len(cats))
    for i, (ck, _, col) in enumerate(cats):
        cv = per_cat[ck]
        s_min = float(cv["raw_score_min"])
        s_mean = float(cv["raw_score_mean"])
        s_max = float(cv["raw_score_max"])
        alerted = int(cv["alerted"])
        support = int(cv["support"])
        ax_a.plot([i, i], [s_min, s_max], color=col, lw=3.0, alpha=0.35, solid_capstyle="round", zorder=2)
        ax_a.scatter([i], [s_min], color=col, marker="_", s=60, linewidths=1.4, zorder=3)
        ax_a.scatter([i], [s_max], color=col, marker="_", s=60, linewidths=1.4, zorder=3)
        ax_a.scatter(
            [i],
            [s_mean],
            color=col,
            marker="D",
            s=34,
            edgecolor="#1F2937",
            linewidth=0.6,
            zorder=4,
        )
        lbl_txt = f"{alerted}/{support}" if ck != "benign_traffic_engineering" else f"{alerted}/{support}\n(56 dorm.)"
        ax_a.text(
            i,
            s_max + 0.025,
            lbl_txt,
            ha="center",
            va="bottom",
            fontsize=5.7,
            fontweight="bold",
            color=col,
        )

    callout_a = (
        f"Malicious: {ov['tp']}/{ov['tp'] + ov['fn']} Alerted (100%)\n"
        f"Benign TE: {ov['tn']}/{ov['tn'] + ov['fp']} Dormant ({ov['dormant_benign_rate']*100:.1f}%)\n"
        f"Churn Suppressed: {sav_232:.1f}% (232) | {sav_120k:.1f}% (115k)"
    )
    ax_a.text(
        0.025,
        0.965,
        callout_a,
        transform=ax_a.transAxes,
        ha="left",
        va="top",
        fontsize=5.05,
        color=C_DARK,
        bbox={"boxstyle": "round,pad=0.22", "fc": "#F8FAFC", "ec": "#CBD5E1", "lw": 0.75},
        zorder=5,
    )

    legend_a = [
        Line2D([0], [0], color=C_QACI_OPEN, marker="D", markersize=4.5, lw=0, label="Malicious Mean (Range)"),
        Line2D([0], [0], color=C_QACI_CLOSED, marker="D", markersize=4.5, lw=0, label="Benign TE Mean (Range)"),
    ]
    ax_a.legend(handles=legend_a, loc="lower left", fontsize=5.6, frameon=True, edgecolor="#E5E7EB")

    ax_a.set_xticks(x)
    ax_a.set_xticklabels([lbl for _, lbl, _ in cats], fontsize=6.3)
    ax_a.set_ylim(0.14, 1.24)
    ax_a.set_ylabel("Non-Conformity Score $S_t$ (Min–Mean–Max)")
    ax_a.set_title("(a) RouteLLM-232 Score Profile & Gating")

    # Panel (b): Evasive Valley-Free Stress Test (Attacks A & B)
    ev = real_inc["part2_evasion_and_verifier_stress"]["evasive_attacks"]
    atk_a_with = ev["evasive_attack_a_authorized_origin_diversion"]["with_embedding"]["summary"]
    atk_a_wo = ev["evasive_attack_a_authorized_origin_diversion"]["without_embedding"]["summary"]
    atk_b = ev["evasive_attack_b_stealthy_transit_detour"]["summary"]

    rand_baseline = float(ev["n_attacks_per_seed"]) / float(ev["n_test_benign"] + ev["n_attacks_per_seed"])

    scenarios = [
        ("Attack A:\nSieveBGP\n(with $d_{\\mathrm{shift}}$)", atk_a_with),
        ("Attack A:\nStructural Only\n(w/o $d_{\\mathrm{shift}}$)", atk_a_wo),
        ("Attack B:\nStealthy Transit\nDetour", atk_b),
    ]
    xb = np.arange(len(scenarios))
    wb = 0.34
    auprc_m = [float(s["qaci_auprc"]["mean"]) for _, s in scenarios]
    auprc_s = [float(s["qaci_auprc"]["std"]) for _, s in scenarios]
    rec_m = [float(s["qaci_recall"]["mean"]) for _, s in scenarios]
    rec_s = [float(s["qaci_recall"]["std"]) for _, s in scenarios]

    bars1 = ax_b.bar(
        xb - wb / 2.0,
        auprc_m,
        wb,
        yerr=auprc_s,
        capsize=2.5,
        color=C_QACI_OPEN,
        edgecolor="#1F2937",
        linewidth=0.45,
        label="Q-ACI AUPRC",
        zorder=3,
    )
    bars2 = ax_b.bar(
        xb + wb / 2.0,
        rec_m,
        wb,
        yerr=rec_s,
        capsize=2.5,
        color=C_NAIVE,
        edgecolor="#1F2937",
        linewidth=0.45,
        label="Q-ACI Recall",
        zorder=3,
    )

    for b_grp in (bars1, bars2):
        for bar in b_grp:
            val = bar.get_height()
            ax_b.text(
                bar.get_x() + bar.get_width() / 2.0,
                val + 0.025,
                f"{val:.3f}",
                ha="center",
                va="bottom",
                fontsize=5.8,
                color=C_DARK,
            )

    ax_b.axhline(
        rand_baseline,
        color="#4B5563",
        linestyle="--",
        lw=1.1,
        label=f"Random Baseline ({rand_baseline:.3f})",
        zorder=2,
    )

    delta_auprc = float(atk_a_with["qaci_auprc"]["mean"]) - float(atk_a_wo["qaci_auprc"]["mean"])
    atk_b_rec = float(atk_b["qaci_recall"]["mean"]) * 100.0
    ax_b.text(
        0.97,
        0.96,
        f"Evasion Limit:\n$d_{{\\mathrm{{shift}}}}$ +{delta_auprc:.3f} AUPRC (Atk A);\nAtk B valid-path mimic ({atk_b_rec:.1f}% rec.)",
        transform=ax_b.transAxes,
        ha="right",
        va="top",
        fontsize=5.2,
        color=C_DARK,
        bbox={"boxstyle": "round,pad=0.20", "fc": "#FFF7ED", "ec": "#FDBA74", "lw": 0.7},
        zorder=5,
    )

    ax_b.set_xticks(xb)
    ax_b.set_xticklabels([lbl for lbl, _ in scenarios], fontsize=6.2)
    ax_b.set_ylim(0.0, 0.60)
    ax_b.set_ylabel("Score (5-Seed Mean ± SD)")
    ax_b.set_title("(b) Evasive Valley-Free Stress Test")
    ax_b.legend(
        loc="upper left",
        fontsize=5.2,
        frameon=True,
        framealpha=0.94,
        edgecolor="#E5E7EB",
    )

    fig.tight_layout(w_pad=1.5)
    return _save_pdf(fig, "fig7_routellm_and_evasion.pdf")


def main() -> None:
    configure_springer_style()
    full_exp = _load_json(FULL_EXP_PATH)
    real_inc = _load_json(REAL_INC_PATH)

    outputs = [
        make_fig1_architecture(),
        make_fig2_multiepoch_drift(full_exp),
        make_fig3_burst_and_combined(full_exp),
        make_fig4_sixyear_archive(full_exp),
        make_fig5_real_incidents(real_inc),
        make_fig6_ablation_and_sensitivity(full_exp, real_inc),
        make_fig7_routellm_and_evasion(full_exp, real_inc),
    ]
    for path in outputs:
        print(f"Generated: {path}")


if __name__ == "__main__":
    main()
