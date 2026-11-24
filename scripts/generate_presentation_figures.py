#!/usr/bin/env python3
"""Generate publication-grade presentation figures for SieveBGP Research Poster & Standee.

Produces vector PDFs, 300+ DPI PNGs, and SVGs under artifacts/figures/:
1. fig_f1_comparison.{pdf,png,svg}       - F1 & Burst Recall comparison (Table A)
2. fig_burst_trajectory.{pdf,png,svg}     - Dynamic burst poisoning vs Q-ACI resilience (Exp 2)
3. fig_real_incidents.{pdf,png,svg}      - Historical RIPE RIS incidents recall boost (Table B)
4. fig_throughput_efficiency.{pdf,png,svg} - Throughput, latency breakdown & churn suppression (Table C)

Design aligns strictly with docs/visual_identity_spec.md and AGENTS.md invariants.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.patches import FancyBboxPatch, Patch
from matplotlib.lines import Line2D

REPO_ROOT = Path(__file__).resolve().parents[1]
FULL_EXP_PATH = REPO_ROOT / "results" / "sievebgp_full_experiments.json"
REAL_INC_PATH = REPO_ROOT / "results" / "sievebgp_real_incidents.json"
OUT_DIR = REPO_ROOT / "artifacts" / "figures"
OUT_DIR.mkdir(parents=True, exist_ok=True)

# ---- Unified Visual Identity Constants (docs/visual_identity_spec.md) ----
NAVY_PRIMARY = "#0F2744"
NAVY_DARK = "#081628"
SLATE_BODY = "#1E293B"
SLATE_MUTED = "#475569"
CARD_BORDER = "#CBD5E1"
CANVAS_BG = "#F8FAFC"
CARD_BG = "#FFFFFF"

EMERALD_SUCCESS = "#059669"
EMERALD_BG = "#ECFDF5"
RUBY_ALERT = "#DC2626"
RUBY_BG = "#FEF2F2"
AMBER_GATE = "#D97706"
AMBER_BG = "#FFFBEB"
BLUE_ACCENT = "#0284C7"
PURPLE_ACCENT = "#7C3AED"


def configure_poster_style() -> None:
    """Configure modern, high-contrast, publication-grade typography."""
    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "font.sans-serif": ["DejaVu Sans", "Helvetica", "Arial"],
            "mathtext.fontset": "stix",
            "font.size": 8.5,
            "axes.labelsize": 9.0,
            "axes.titlesize": 10.0,
            "axes.titleweight": "bold",
            "xtick.labelsize": 8.0,
            "ytick.labelsize": 8.0,
            "legend.fontsize": 8.0,
            "figure.titlesize": 11.0,
            "pdf.fonttype": 42,
            "ps.fonttype": 42,
            "axes.linewidth": 0.85,
            "axes.edgecolor": CARD_BORDER,
            "axes.spines.top": False,
            "axes.spines.right": False,
            "axes.grid": True,
            "grid.linestyle": "--",
            "grid.linewidth": 0.5,
            "grid.alpha": 0.35,
            "grid.color": "#CBD5E1",
            "lines.linewidth": 1.6,
        }
    )


def _save_all_formats(fig: plt.Figure, base_name: str) -> dict[str, Path]:
    """Save in vector PDF, high-res 300+ DPI PNG, and SVG."""
    pdf_path = OUT_DIR / f"{base_name}.pdf"
    png_path = OUT_DIR / f"{base_name}.png"
    svg_path = OUT_DIR / f"{base_name}.svg"

    fig.savefig(pdf_path, format="pdf", bbox_inches="tight", pad_inches=0.06)
    fig.savefig(png_path, format="png", dpi=300, bbox_inches="tight", pad_inches=0.06)
    fig.savefig(svg_path, format="svg", bbox_inches="tight", pad_inches=0.06)
    plt.close(fig)
    print(f"Generated: {base_name} (.pdf, .png, .svg)")
    return {"pdf": pdf_path, "png": png_path, "svg": svg_path}


def generate_fig_f1_comparison(full_exp: dict[str, Any]) -> dict[str, Path]:
    """Chart 1: F1 Score & Attack Recall under Combined Drift + 500-Burst (Table A)."""
    fig, ax = plt.subplots(figsize=(6.8, 3.8))
    fig.patch.set_facecolor(CARD_BG)
    ax.set_facecolor(CARD_BG)

    # Ground truth values from Table A / Exp 3
    methods = [
        ("SieveBGP Q-ACI (Closed)", 0.9883, 1.0000, EMERALD_SUCCESS, True),
        ("SieveBGP Q-ACI (Open)", 0.9865, 1.0000, "#004488", True),
        (r"Static Conformal ($q_{1-\alpha}$)", 0.7959, 1.0000, AMBER_GATE, False),
        ("Isolation Forest", 0.4867, 0.3854, "#AA3377", False),
        ("Naive ACI (Gibbs & Candès)", 0.0694, 0.0286, RUBY_ALERT, False),
        ("LOF (Density-Based)", 0.0282, 0.0144, "#64748B", False),
        (r"Gaussian $4\sigma$ (Fixed Bound)", 0.0000, 0.0000, "#94A3B8", False),
    ]

    methods_rev = list(reversed(methods))
    y_pos = np.arange(len(methods_rev))
    bar_height = 0.36

    f1_scores = [m[1] for m in methods_rev]
    recall_scores = [m[2] for m in methods_rev]
    colors = [m[3] for m in methods_rev]

    # Draw horizontal bars
    bars_f1 = ax.barh(
        y_pos + bar_height / 2.0,
        f1_scores,
        height=bar_height,
        color=colors,
        edgecolor=NAVY_PRIMARY,
        linewidth=0.6,
        label="Overall F1 Score",
        zorder=3,
    )

    bars_rec = ax.barh(
        y_pos - bar_height / 2.0,
        recall_scores,
        height=bar_height,
        color=colors,
        alpha=0.45,
        hatch="//",
        edgecolor=colors,
        linewidth=0.6,
        label="Burst Attack Recall",
        zorder=3,
    )

    # Add numeric labels and callouts
    for i, (m_name, f1, rec, col, is_sieve) in enumerate(methods_rev):
        y_center = y_pos[i]
        # F1 label
        if f1 > 0.05:
            ax.text(
                f1 + 0.018,
                y_center + bar_height / 2.0,
                f"F1: {f1:.3f}",
                va="center",
                ha="left",
                fontsize=7.2,
                fontweight="bold" if is_sieve else "normal",
                color=col if is_sieve else SLATE_BODY,
            )
        # Recall label
        if rec > 0.05:
            ax.text(
                rec + 0.018,
                y_center - bar_height / 2.0,
                f"Rec: {rec*100:.1f}%",
                va="center",
                ha="left",
                fontsize=6.8,
                color=SLATE_MUTED,
            )

    # Highlight Naive ACI collapse
    naive_idx = [m[0] for m in methods_rev].index("Naive ACI (Gibbs & Candès)")
    ax.annotate(
        "Poisoning Collapse!\n(Recall: 2.86%, F1: 0.069)",
        xy=(0.04, y_pos[naive_idx] - bar_height / 2.0),
        xytext=(0.28, y_pos[naive_idx] - 0.15),
        arrowprops=dict(arrowstyle="->", color=RUBY_ALERT, lw=1.2),
        fontsize=7.4,
        fontweight="bold",
        color=RUBY_ALERT,
        bbox=dict(boxstyle="round,pad=0.25", fc=RUBY_BG, ec=RUBY_ALERT, lw=0.8),
    )

    # Highlight SieveBGP Hero Badge
    ax.text(
        0.58,
        0.18,
        "SieveBGP Advantage:\n• 14.3× Higher F1 vs. Naive ACI\n• 100% Burst & Probe Recall\n• Zero Window Poisoning",
        transform=ax.transAxes,
        fontsize=7.8,
        fontweight="bold",
        color=EMERALD_SUCCESS,
        bbox=dict(boxstyle="round,pad=0.35", fc=EMERALD_BG, ec=EMERALD_SUCCESS, lw=1.0),
        zorder=5,
    )

    ax.set_yticks(y_pos)
    ax.set_yticklabels([m[0] for m in methods_rev], fontweight="bold", fontsize=7.8)
    ax.set_xlim(0.0, 1.25)
    ax.set_xlabel("Metric Value (10-Seed Evaluation, α = 0.01)", fontweight="bold")
    ax.set_title("Performance Under Covariate Drift + 500-Update Attack Burst", pad=10)

    # Custom legend
    legend_elements = [
        Patch(facecolor="#004488", edgecolor=NAVY_PRIMARY, label="Overall F1 Score (Solid)"),
        Patch(facecolor="#004488", alpha=0.45, hatch="//", edgecolor="#004488", label="Burst Attack Recall (Hatched)"),
    ]
    ax.legend(handles=legend_elements, loc="upper left", bbox_to_anchor=(0.01, 0.99), frameon=True, framealpha=0.95, edgecolor=CARD_BORDER)

    return _save_all_formats(fig, "fig_f1_comparison")


def generate_fig_burst_trajectory(full_exp: dict[str, Any]) -> dict[str, Path]:
    """Chart 2: Stream Trajectory during 500-Burst (The Window Poisoning Mechanism)."""
    e2 = full_exp["exp2_sustained_burst"]
    traces = e2["traces_fig3"]
    q_trace = traces["q_t_trace_step10"]
    roll_qaci = traces["rolling_burst_recall_win50"]["quarantined_aci"]
    roll_naive = traces["rolling_burst_recall_win50"]["naive_aci"]

    steps = np.array([r["step"] for r in q_trace], dtype=float)
    qaci_q = np.array([r["qaci_q_t_mean"] for r in q_trace], dtype=float)
    naive_q = np.array([r["naive_q_t_mean"] for r in q_trace], dtype=float)
    static_thr = float(e2["static_threshold"]["mean"])

    b_steps = np.array([r["global_step"] for r in roll_qaci], dtype=float)
    b_rec_qaci = np.array([r["mean"] for r in roll_qaci], dtype=float) * 100.0
    b_rec_naive = np.array([r["mean"] for r in roll_naive], dtype=float) * 100.0

    fig, ax1 = plt.subplots(figsize=(7.0, 3.6))
    fig.patch.set_facecolor(CARD_BG)
    ax1.set_facecolor(CARD_BG)

    # Highlight 500-burst regime and post-burst probe regime
    ax1.axvspan(500, 1000, color=RUBY_BG, alpha=0.7, zorder=0)
    ax1.axvspan(1500, 1550, color=AMBER_BG, alpha=0.8, zorder=0)

    # Primary axis: Conformal threshold q_t
    l1 = ax1.plot(steps, qaci_q, color="#004488", lw=2.2, label="SieveBGP Q-ACI Threshold ($q_t$)", zorder=4)[0]
    l2 = ax1.plot(steps, naive_q, color=RUBY_ALERT, lw=2.0, linestyle="-", label="Naive ACI Threshold ($q_t$)", zorder=4)[0]
    l3 = ax1.axhline(static_thr, color=AMBER_GATE, linestyle=":", lw=1.5, label=f"Static Conformal ({static_thr:.3f})", zorder=2)

    # Secondary axis: Rolling burst recall
    ax2 = ax1.twinx()
    ax2.spines["top"].set_visible(False)
    ax2.grid(False)

    l4 = ax2.plot(b_steps, b_rec_qaci, color=EMERALD_SUCCESS, lw=2.0, linestyle="--", marker="o", markersize=3.5, label="SieveBGP Recall (100%)", zorder=5)[0]
    l5 = ax2.plot(b_steps, b_rec_naive, color="#991B1B", lw=2.0, linestyle="-.", marker="s", markersize=3.5, label="Naive ACI Recall (3.4%)", zorder=5)[0]

    # Annotations explaining the mechanism
    ax1.text(
        750,
        1.08,
        "Sustained 500-Attack Burst Regime (Steps 500–1000)",
        ha="center",
        va="top",
        fontsize=7.4,
        fontweight="bold",
        color=RUBY_ALERT,
        bbox=dict(boxstyle="round,pad=0.20", fc="#FFFFFF", ec=RUBY_ALERT, lw=0.8),
    )

    ax1.annotate(
        "Threshold Spikes to ~0.77\n(Window Poisoned by Attacks)",
        xy=(780, 0.77),
        xytext=(830, 0.88),
        arrowprops=dict(arrowstyle="->", color=RUBY_ALERT, lw=1.1),
        fontsize=7.0,
        fontweight="bold",
        color=RUBY_ALERT,
        bbox=dict(boxstyle="round,pad=0.20", fc=RUBY_BG, ec=RUBY_ALERT, lw=0.6),
    )

    ax1.annotate(
        "Tukey Fence Isolates Attacks\n(Window Stays Clean, $q_t \\approx 0.35$)",
        xy=(720, 0.36),
        xytext=(470, 0.52),
        arrowprops=dict(arrowstyle="->", color=EMERALD_SUCCESS, lw=1.1),
        fontsize=7.0,
        fontweight="bold",
        color=EMERALD_SUCCESS,
        bbox=dict(boxstyle="round,pad=0.20", fc=EMERALD_BG, ec=EMERALD_SUCCESS, lw=0.6),
    )

    ax1.set_xlim(0, 1550)
    ax1.set_ylim(0.18, 1.20)
    ax2.set_ylim(-5, 115)
    ax1.set_xlabel("Continuous Stream Update Step $t$", fontweight="bold")
    ax1.set_ylabel("Conformal Reference Threshold $q_t$", fontweight="bold", color=NAVY_PRIMARY)
    ax2.set_ylabel("Rolling Burst Recall (%)", fontweight="bold", color=EMERALD_SUCCESS)

    ax1.set_title("The Calibration Dilemma: Window Poisoning vs. SieveBGP Quarantine", pad=10)

    # Combined legend
    lines = [l1, l2, l3, l4, l5]
    labels = [l.get_label() for l in lines]
    ax1.legend(lines, labels, loc="upper left", bbox_to_anchor=(0.01, 0.99), fontsize=6.8, frameon=True, framealpha=0.92, edgecolor=CARD_BORDER, ncol=2)

    return _save_all_formats(fig, "fig_burst_trajectory")


def generate_fig_real_incidents(real_inc: dict[str, Any]) -> dict[str, Path]:
    """Chart 3: Performance on 4 Genuine Historical RIPE RIS Incidents (Table B)."""
    fig, ax = plt.subplots(figsize=(6.8, 3.6))
    fig.patch.set_facecolor(CARD_BG)
    ax.set_facecolor(CARD_BG)

    # Table B Ground Truth Incidents
    incidents = [
        {
            "name": "Amazon Route 53\n(Apr 2018 Hijack)",
            "qaci_rec": 100.0,
            "naive_rec": 10.0,
            "static_rec": 100.0,
            "boost": "10.0×",
            "eval_size": "10 / 50k",
            "delay": "0.0s",
        },
        {
            "name": "Google / MainOne\n(Nov 2018 Leak)",
            "qaci_rec": 100.0,
            "naive_rec": 1.26,
            "static_rec": 100.0,
            "boost": "79.2×",
            "eval_size": "1.3k / 214k",
            "delay": "0.0s",
        },
        {
            "name": "Verizon / Cloudflare\n(Jun 2019 Storm)",
            "qaci_rec": 55.18,
            "naive_rec": 3.20,
            "static_rec": 52.10,
            "boost": "17.2×",
            "eval_size": "23.8k / 111k",
            "delay": "0.0s",
        },
        {
            "name": "Rostelecom\n(Apr 2020 Mass Leak)",
            "qaci_rec": 37.27,
            "naive_rec": 1.18,
            "static_rec": 34.80,
            "boost": "31.6×",
            "eval_size": "82.7k / 120k",
            "delay": "0.0s",
        },
    ]

    x = np.arange(len(incidents))
    width = 0.28

    qaci_vals = [inc["qaci_rec"] for inc in incidents]
    naive_vals = [inc["naive_rec"] for inc in incidents]
    static_vals = [inc["static_rec"] for inc in incidents]

    bars1 = ax.bar(x - width, qaci_vals, width, color=EMERALD_SUCCESS, edgecolor=NAVY_PRIMARY, linewidth=0.6, label="SieveBGP Q-ACI", zorder=3)
    bars2 = ax.bar(x, static_vals, width, color=AMBER_GATE, edgecolor=NAVY_PRIMARY, linewidth=0.6, label="Static Conformal", zorder=3)
    bars3 = ax.bar(x + width, naive_vals, width, color=RUBY_ALERT, edgecolor=NAVY_PRIMARY, linewidth=0.6, label="Naive ACI (Unquarantined)", zorder=3)

    # Add numeric labels and advantage badges
    for i, inc in enumerate(incidents):
        # Q-ACI label
        ax.text(
            x[i] - width,
            inc["qaci_rec"] + 2.0,
            f"{inc['qaci_rec']:.1f}%",
            ha="center",
            va="bottom",
            fontsize=7.4,
            fontweight="bold",
            color=EMERALD_SUCCESS,
        )
        # Naive ACI label
        ax.text(
            x[i] + width,
            inc["naive_rec"] + 2.0,
            f"{inc['naive_rec']:.1f}%",
            ha="center",
            va="bottom",
            fontsize=6.8,
            color=RUBY_ALERT,
        )
        # Recall boost badge above cluster
        top_y = max(inc["qaci_rec"], inc["static_rec"])
        ax.text(
            x[i],
            top_y + 8.0,
            f"{inc['boost']} Boost\n(Delay: {inc['delay']})",
            ha="center",
            va="bottom",
            fontsize=6.8,
            fontweight="bold",
            color=NAVY_PRIMARY,
            bbox=dict(boxstyle="round,pad=0.20", fc=EMERALD_BG, ec=EMERALD_SUCCESS, lw=0.7),
        )

    ax.set_xticks(x)
    ax.set_xticklabels([inc["name"] for inc in incidents], fontweight="bold", fontsize=7.8)
    ax.set_ylim(0, 142)
    ax.set_ylabel("Incident Attack Recall (%)", fontweight="bold")
    ax.set_title("Replay Validation Across Four Real Historical BGP Disasters", pad=10)
    ax.legend(loc="upper left", bbox_to_anchor=(0.01, 0.99), frameon=True, framealpha=0.94, edgecolor=CARD_BORDER, ncol=3)

    return _save_all_formats(fig, "fig_real_incidents")


def generate_fig_throughput_efficiency(full_exp: dict[str, Any]) -> dict[str, Path]:
    """Chart 4: Line-Rate Throughput, Latency Breakdown & Churn Suppression (Table C & Exp 5)."""
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.2, 3.4), gridspec_kw={"width_ratios": [1.2, 1.0]})
    fig.patch.set_facecolor(CARD_BG)
    ax1.set_facecolor(CARD_BG)
    ax2.set_facecolor(CARD_BG)

    # Panel 1: Per-Stage Execution Latency (Table C)
    stages = [
        ("MRT Binary Decode", 21.08, "#64748B"),
        ("SplitMix64 Embedding", 22.99, "#004488"),
        ("CAIDA Invariants + RMS", 9.17, AMBER_GATE),
        ("Q-ACI Conformal Gate", 3.27, EMERALD_SUCCESS),
    ]

    y_pos = np.arange(len(stages))
    latencies = [s[1] for s in stages]
    colors = [s[2] for s in stages]
    labels = [s[0] for s in stages]

    bars = ax1.barh(y_pos, latencies, height=0.55, color=colors, edgecolor=NAVY_PRIMARY, linewidth=0.6, zorder=3)

    for i, (name, lat, col) in enumerate(stages):
        ax1.text(
            lat + 0.6,
            i,
            f"{lat:.2f} µs",
            va="center",
            ha="left",
            fontsize=7.8,
            fontweight="bold",
            color=col if col != "#64748B" else SLATE_BODY,
        )

    ax1.set_yticks(y_pos)
    ax1.set_yticklabels(labels, fontweight="bold", fontsize=7.8)
    ax1.set_xlim(0, 30)
    ax1.set_xlabel("Processing Time per Update (µs)", fontweight="bold")
    ax1.set_title("(a) Microsecond Latency Breakdown", pad=8)

    # Panel 2: Big Metric Hero Callouts
    ax2.axis("off")

    hero_cards = [
        ("17,697", "Updates / Second", "End-to-End Stream Line-Rate\n(Single CPU Core)", EMERALD_SUCCESS, EMERALD_BG),
        ("95.98%", "Noise Churn Suppressed", "Zero Operator Interruptions\non Benign Background Churn", "#004488", "#F0F9FF"),
        ("35.43 µs", "In-Memory Inference", "28,226 updates/s In-Memory\nSplitMix64 + Invariants + Q-ACI", AMBER_GATE, AMBER_BG),
    ]

    y_starts = [0.70, 0.36, 0.02]
    for (num, title, desc, col, bg_col), y_top in zip(hero_cards, y_starts):
        rect = FancyBboxPatch(
            (0.02, y_top),
            0.96,
            0.28,
            boxstyle="round,pad=0.03,rounding_size=0.06",
            facecolor=bg_col,
            edgecolor=col,
            linewidth=0.9,
            transform=ax2.transAxes,
            zorder=2,
        )
        ax2.add_patch(rect)
        ax2.text(
            0.08,
            y_top + 0.17,
            num,
            transform=ax2.transAxes,
            fontsize=13.0,
            fontweight="bold",
            color=col,
            va="center",
            ha="left",
        )
        ax2.text(
            0.46,
            y_top + 0.20,
            title,
            transform=ax2.transAxes,
            fontsize=7.8,
            fontweight="bold",
            color=NAVY_PRIMARY,
            va="center",
            ha="left",
        )
        ax2.text(
            0.46,
            y_top + 0.09,
            desc,
            transform=ax2.transAxes,
            fontsize=6.2,
            color=SLATE_MUTED,
            va="center",
            ha="left",
        )

    ax2.set_title("(b) Stream Line-Rate & Fatigue Reduction", pad=8)
    fig.tight_layout(w_pad=2.0)

    return _save_all_formats(fig, "fig_throughput_efficiency")


def main() -> None:
    configure_poster_style()
    full_exp = json.loads(FULL_EXP_PATH.read_text(encoding="utf-8"))
    real_inc = json.loads(REAL_INC_PATH.read_text(encoding="utf-8"))

    generate_fig_f1_comparison(full_exp)
    generate_fig_burst_trajectory(full_exp)
    generate_fig_real_incidents(real_inc)
    generate_fig_throughput_efficiency(full_exp)
    print("\nAll presentation charts successfully generated in artifacts/figures/!")


if __name__ == "__main__":
    main()
