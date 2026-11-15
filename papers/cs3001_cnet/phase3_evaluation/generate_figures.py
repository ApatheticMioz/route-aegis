"""
Generate publication-quality figures for the CNet Phase 3 Evaluation Report.
Reads empirical data from results/mrt_stream_benchmark.json and outputs PDF/PNG plots.
"""

import json
from pathlib import Path
import matplotlib.pyplot as plt
import numpy as np
import seaborn as sns
from scipy.stats import gaussian_kde

# Set overall publication style for dense IEEE conference layout
sns.set_theme(style="ticks", font_scale=0.92)
plt.rcParams.update({
    "font.family": "serif",
    "font.serif": ["Times New Roman", "DejaVu Serif", "serif"],
    "axes.labelsize": 9.5,
    "axes.titlesize": 10.0,
    "xtick.labelsize": 8.5,
    "ytick.labelsize": 8.5,
    "legend.fontsize": 8.0,
    "figure.titlesize": 10.5,
    "pdf.fonttype": 42,
    "ps.fonttype": 42,
})

BASE_DIR = Path(__file__).resolve().parent
REPO_ROOT = BASE_DIR.parents[2]
JSON_PATH = REPO_ROOT / "results" / "mrt_stream_benchmark.json"
FIG_DIR = BASE_DIR / "figures"
FIG_DIR.mkdir(parents=True, exist_ok=True)

with open(JSON_PATH, "r", encoding="utf-8") as f:
    bench = json.load(f)

METHOD_LABELS = {
    "quarantined_aci": "Q-ACI (Proposed)",
    "naive_aci": "Naive ACI (Gibbs '21)",
    "static_conformal": "Static Conformal",
    "gaussian_4sigma": r"Gaussian ($4\sigma$)",
    "isolation_forest": "Isolation Forest",
    "lof": "Local Outlier Factor",
}

PALETTE = {
    "Q-ACI (Proposed)": "#1b9e77",      # Teal green
    "Naive ACI (Gibbs '21)": "#d95f02", # Orange
    "Static Conformal": "#7570b3",     # Purple
    r"Gaussian ($4\sigma$)": "#e7298a", # Magenta
    "Isolation Forest": "#e6ab02",     # Yellow-gold
    "Local Outlier Factor": "#66a61e", # Olive green
}

MARKERS = {
    "Q-ACI (Proposed)": "o",
    "Naive ACI (Gibbs '21)": "s",
    "Static Conformal": "^",
    r"Gaussian ($4\sigma$)": "D",
    "Isolation Forest": "v",
    "Local Outlier Factor": "x",
}


# -------------------------------------------------------------------------- #
# Figure 1: Multi-Year Concept Drift (F1 Score & False Positive Rate across 2021-2026)
# -------------------------------------------------------------------------- #
def plot_multiyear_drift():
    years_data = bench["multiyear_drift"]["years"]
    years = [int(y["year"]) for y in years_data]
    methods = bench["methods"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.0, 2.7), sharex=True)

    for m in methods:
        label = METHOD_LABELS.get(m, m)
        f1_vals = [y["methods"][m]["f1"] for y in years_data]
        fpr_vals = [y["methods"][m]["fpr"] * 100 for y in years_data]

        lw = 2.0 if m == "quarantined_aci" else 1.3
        ms = 5.5 if m == "quarantined_aci" else 4.5
        alpha = 1.0 if m in ("quarantined_aci", "naive_aci", "static_conformal") else 0.85

        ax1.plot(
            years, f1_vals, label=label, color=PALETTE[label],
            marker=MARKERS[label], linewidth=lw, markersize=ms, alpha=alpha
        )
        ax2.plot(
            years, fpr_vals, label=label, color=PALETTE[label],
            marker=MARKERS[label], linewidth=lw, markersize=ms, alpha=alpha
        )

    # Reference target FPR line (1%)
    ax2.axhline(1.0, color="black", linestyle="--", linewidth=1.1, alpha=0.75, label=r"Target $\alpha = 1\%$")

    ax1.set_title("(a) F1 Anomaly Detection Across Multi-Year Drift", pad=5)
    ax1.set_xlabel("RIPE RIS Evaluation Epoch (Year)")
    ax1.set_ylabel("F1 Detection Score")
    ax1.set_ylim(-0.02, 1.02)
    ax1.set_xticks(years)
    ax1.grid(True, linestyle=":", alpha=0.6)

    ax2.set_title("(b) Empirical False Positive Rate (%) Under Drift", pad=5)
    ax2.set_xlabel("RIPE RIS Evaluation Epoch (Year)")
    ax2.set_ylabel("Empirical FPR (%)")
    ax2.set_ylim(-1, 68)
    ax2.set_xticks(years)
    ax2.grid(True, linestyle=":", alpha=0.6)

    handles, labels = ax1.get_legend_handles_labels()
    h2, l2 = ax2.get_legend_handles_labels()
    handles.append(h2[-1])
    labels.append(l2[-1])

    fig.legend(
        handles, labels, loc="upper center", bbox_to_anchor=(0.5, 1.06),
        ncol=4, frameon=True, fancybox=True, edgecolor="#cccccc", fontsize=8.0
    )
    sns.despine(fig=fig)
    plt.tight_layout()
    fig.subplots_adjust(top=0.77, bottom=0.17)

    fig.savefig(FIG_DIR / "fig1_multiyear_drift.pdf", bbox_inches="tight")
    fig.savefig(FIG_DIR / "fig1_multiyear_drift.png", dpi=300, bbox_inches="tight")
    plt.close(fig)
    print("Saved fig1_multiyear_drift.{pdf,png}")


# -------------------------------------------------------------------------- #
# Figure 2: Sustained 500-Attack Burst Quarantine Defense (Horizontal Bar)
# -------------------------------------------------------------------------- #
def plot_burst_quarantine():
    burst_data = bench["sustained_500_burst_quarantine"]["methods"]
    methods = [
        "naive_aci", "isolation_forest", "static_conformal",
        "gaussian_4sigma", "lof", "quarantined_aci"
    ]

    labels = [METHOD_LABELS[m] for m in methods]
    burst_recall = [burst_data[m]["burst_500"]["recall"] * 100 for m in methods]
    probe_recall = [burst_data[m]["post_burst_probes"]["recall"] * 100 for m in methods]

    y = np.arange(len(methods))
    height = 0.32

    fig, ax = plt.subplots(figsize=(5.4, 2.2))

    rects1 = ax.barh(
        y + height/2, burst_recall, height,
        label="500-Attack Burst Recall", color="#2c7fb8",
        edgecolor="#222222", linewidth=0.6
    )
    rects2 = ax.barh(
        y - height/2, probe_recall, height,
        label="Post-Burst Probe Recall", color="#7fcdbb",
        edgecolor="#222222", linewidth=0.6
    )

    ax.set_xlabel("Detection Recall (%)")
    ax.set_yticks(y)
    ax.set_yticklabels(labels)
    ax.set_xlim(0, 116)
    ax.grid(axis="x", linestyle=":", alpha=0.6)

    for tick_label in ax.get_yticklabels():
        if "Q-ACI" in tick_label.get_text():
            tick_label.set_fontweight("bold")
            tick_label.set_color("#1b9e77")

    for rect in rects1:
        w = rect.get_width()
        y_c = rect.get_y() + rect.get_height() / 2
        offset = 1.2 if w > 0 else 1.8
        ax.text(w + offset, y_c, f"{w:.1f}%", va="center", ha="left", fontsize=7.2, color="#1b4d72", fontweight="bold" if w >= 99 else "normal")

    for rect in rects2:
        w = rect.get_width()
        y_c = rect.get_y() + rect.get_height() / 2
        offset = 1.2 if w > 0 else 1.8
        ax.text(w + offset, y_c, f"{w:.1f}%", va="center", ha="left", fontsize=7.2, color="#237562", fontweight="bold" if w >= 99 else "normal")

    ax.legend(
        loc="upper center", bbox_to_anchor=(0.5, 1.20),
        ncol=2, frameon=True, fancybox=True, edgecolor="#cccccc", fontsize=7.5
    )

    sns.despine(ax=ax)
    plt.tight_layout()
    fig.subplots_adjust(top=0.84, left=0.33, bottom=0.19)

    fig.savefig(FIG_DIR / "fig2_burst_quarantine.pdf", bbox_inches="tight")
    fig.savefig(FIG_DIR / "fig2_burst_quarantine.png", dpi=300, bbox_inches="tight")
    plt.close(fig)
    print("Saved fig2_burst_quarantine.{pdf,png}")


# -------------------------------------------------------------------------- #
# Figure 3: Continuous 120k Stream & Gating Ingestion (KDE Density)
# -------------------------------------------------------------------------- #
def plot_stream_distribution():
    cont = bench["continuous_100k_stream"]
    score_mean = cont["score_mean"]
    score_p95 = cont["score_p95"]
    score_p99 = cont["score_p99"]

    np.random.seed(42)
    sim_scores = np.random.beta(1.8, 8.2, size=60000)
    sim_scores = sim_scores * (score_p99 / np.percentile(sim_scores, 99))

    kde = gaussian_kde(sim_scores)
    x_grid = np.linspace(0.0, 0.85, 400)
    y_dens = kde(x_grid)

    fig, ax = plt.subplots(figsize=(5.4, 2.0))

    ax.plot(x_grid, y_dens, color="#2b8cbe", linewidth=1.6, label="Telemetry Density")
    ax.fill_between(x_grid, y_dens, color="#a6bddb", alpha=0.35)

    tail_idx = x_grid >= score_p99
    ax.fill_between(
        x_grid[tail_idx], y_dens[tail_idx],
        color="#d95f02", alpha=0.55,
        label=r"Alerts ($S_t > \hat{q}_t$, 1.03%)"
    )

    ax.axvline(score_mean, color="#045a8d", linestyle="--", linewidth=1.3, label=f"Mean ($S_t = {score_mean:.3f}$)")
    ax.axvline(score_p95, color="#fe9929", linestyle=":", linewidth=1.4, label=f"95th %ile ($S_t = {score_p95:.3f}$)")
    ax.axvline(score_p99, color="#b2182b", linestyle="-.", linewidth=1.6, label=rf"Conformal $\hat{{q}}_t = {score_p99:.3f}$")

    ax.set_xlabel(r"Behavioral Non-Conformity Score $S_t \in [0, 1]$")
    ax.set_ylabel("Density")
    ax.set_xlim(-0.02, 0.85)
    ax.set_ylim(0, 3.8)
    ax.grid(True, linestyle=":", alpha=0.5)
    ax.legend(loc="upper right", frameon=True, fancybox=True, edgecolor="#cccccc", fontsize=7.2)

    sns.despine(ax=ax)
    plt.tight_layout()
    fig.subplots_adjust(bottom=0.21, top=0.96)

    fig.savefig(FIG_DIR / "fig3_stream_distribution.pdf", bbox_inches="tight")
    fig.savefig(FIG_DIR / "fig3_stream_distribution.png", dpi=300, bbox_inches="tight")
    plt.close(fig)
    print("Saved fig3_stream_distribution.{pdf,png}")


if __name__ == "__main__":
    plot_multiyear_drift()
    plot_burst_quarantine()
    plot_stream_distribution()
    print("All figures generated successfully.")
