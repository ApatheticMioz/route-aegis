"""Generate clean, publication-grade seaborn figures for RouteAegis-CNet (Springer LNCS)."""
from __future__ import annotations

import json
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns

ROOT = Path(__file__).resolve().parents[2]
RESULTS_DIR = ROOT / "results"
OUT_DIR = Path(__file__).resolve().parent / "figures"
OUT_DIR.mkdir(parents=True, exist_ok=True)

# Clean academic seaborn theme
sns.set_theme(style="whitegrid", context="paper", font_scale=1.05)
PALETTE = sns.color_palette("colorblind")


def load_json(name: str) -> dict:
    with open(RESULTS_DIR / name, encoding="utf-8") as f:
        return json.load(f)


def gen_fig1_and_fig3(report: dict) -> None:
    """Fig 1: Score distribution across RouteLLM-232; Fig 3: BH step-up rejection curve."""
    import sys

    sys.path.insert(0, str(ROOT))
    from cnet_engine.embeddings.gao_rexford import CAIDARelationships
    from cnet_engine.pipeline import CNetPipeline
    from scripts.run_local_vllm_sweep import DEFAULT_CAIDA_PATH, RouteLLMBenchmark

    bench = RouteLLMBenchmark()
    rib = bench.load_rib_baseline()
    incidents, updates = bench.to_shuffled_bgp_updates(seed=42)
    caida = CAIDARelationships.from_file(DEFAULT_CAIDA_PATH)
    pipe = CNetPipeline(caida=caida, fdr_alpha=0.01, window_size=1000)
    pipe.fit_baseline(rib)
    envelopes = pipe.process_batch(
        updates,
        incident_ids=[str(inc["incident_id"]) for inc in incidents],
    )
    label_map = {str(inc["incident_id"]): str(inc["ground_truth_label"]) for inc in incidents}

    pretty_cls = {
        "benign_traffic_engineering": "Benign TE",
        "route_leak": "Route Leak",
        "subprefix_hijack": "Subprefix Hijack",
        "exact_prefix_hijack": "Exact-Prefix Hijack",
        "as_path_poisoning": "AS-Path Poisoning",
    }
    order = ["Benign TE", "Route Leak", "Subprefix Hijack", "Exact-Prefix Hijack", "AS-Path Poisoning"]

    rows = []
    pvals = []
    for env in envelopes:
        lbl = pretty_cls[label_map[env.incident_id]]
        rows.append({"Class": lbl, "Score": env.raw_anomaly_score, "Alerted": env.is_alert})
        pvals.append(env.conformal_p_value)

    df = pd.DataFrame(rows)

    # Fig 1: Clean horizontal boxplot + stripplot
    fig, ax = plt.subplots(figsize=(6.2, 3.2))
    sns.boxplot(
        data=df,
        x="Score",
        y="Class",
        order=order,
        color=PALETTE[0],
        width=0.52,
        fliersize=0,
        boxprops={"alpha": 0.35},
        ax=ax,
    )
    sns.stripplot(
        data=df,
        x="Score",
        y="Class",
        order=order,
        hue="Alerted",
        palette={False: PALETTE[7], True: PALETTE[3]},
        size=3.5,
        alpha=0.75,
        jitter=0.2,
        ax=ax,
    )
    ax.axvline(0.2982, color=PALETTE[7], linestyle="--", linewidth=1.1, label="Max dormant (0.298)")
    ax.axvline(0.5257, color=PALETTE[3], linestyle=":", linewidth=1.2, label="Min alerted (0.526)")
    ax.set_xlabel("Non-Conformity Score $S_t$")
    ax.set_ylabel("")
    ax.set_xlim(0.05, 1.0)
    handles, labels = ax.get_legend_handles_labels()
    ax.legend(handles=handles[:4], frameon=True, fontsize=8, loc="lower right")
    sns.despine(ax=ax)
    fig.tight_layout()
    fig.savefig(OUT_DIR / "fig1_score_distribution.pdf", bbox_inches="tight")
    plt.close(fig)

    # Fig 3: BH step-up rejection curve
    p_sorted = np.sort(np.asarray(pvals))
    ranks = np.arange(1, len(p_sorted) + 1)
    bh_line = (ranks / len(p_sorted)) * 0.01

    fig, ax = plt.subplots(figsize=(6.0, 3.0))
    df_bh = pd.DataFrame({"Rank $k$": ranks, "Ordered $p_{(k)}$": p_sorted, "BH Threshold $(k/m)\\alpha$": bh_line})
    sns.lineplot(data=df_bh, x="Rank $k$", y="Ordered $p_{(k)}$", color=PALETTE[0], linewidth=1.8, label="Ordered $p_{(k)}$", ax=ax)
    sns.lineplot(data=df_bh, x="Rank $k$", y="BH Threshold $(k/m)\\alpha$", color=PALETTE[3], linestyle="--", linewidth=1.5, label="BH line $(k/m)\\alpha$", ax=ax)
    ax.axvline(176, color=PALETTE[2], linestyle=":", linewidth=1.3, label="$k^* = 176$")
    ax.set_xlabel("Sorted Hypothesis Rank $k$")
    ax.set_ylabel("Conformal $p$-value")
    ax.set_ylim(-0.002, 0.05)
    ax.legend(frameon=True, fontsize=8.5, loc="upper left")
    sns.despine(ax=ax)
    fig.tight_layout()
    fig.savefig(OUT_DIR / "fig3_bh_rejection.pdf", bbox_inches="tight")
    plt.close(fig)


def gen_fig2_multiepoch_drift(report: dict) -> None:
    """Fig 2: Multi-epoch drift quantile tracking & empirical FDR."""
    drift = report["multiepoch_drift"]
    epochs = ["Epoch 0\n(2024 Base)", "Epoch 1\n(2025 Time)", "Epoch 2\n(2026 Peer)"]

    rows_q = []
    rows_fdr = []
    for idx, ep_lbl in enumerate(epochs):
        st = drift["static"][idx]
        ol = drift["aci"][idx]
        cl = drift["aci_closed_loop"][idx]
        rows_q.extend([
            {"Epoch": ep_lbl, "Method": "Static Cutoff", "Threshold": st["final_q_t"]},
            {"Epoch": ep_lbl, "Method": "Q-ACI (Open-Loop)", "Threshold": ol["final_q_t"]},
            {"Epoch": ep_lbl, "Method": "Q-ACI (Closed-Loop)", "Threshold": cl["final_q_t"]},
        ])
        rows_fdr.extend([
            {"Epoch": ep_lbl, "Method": "Static Cutoff", "FDR (%)": st["empirical_fdr"] * 100},
            {"Epoch": ep_lbl, "Method": "Q-ACI (Open-Loop)", "FDR (%)": ol["empirical_fdr"] * 100},
            {"Epoch": ep_lbl, "Method": "Q-ACI (Closed-Loop)", "FDR (%)": cl["empirical_fdr"] * 100},
        ])

    fig, axes = plt.subplots(1, 2, figsize=(9.2, 3.2))
    sns.lineplot(
        data=pd.DataFrame(rows_q),
        x="Epoch",
        y="Threshold",
        hue="Method",
        style="Method",
        markers=True,
        dashes=False,
        palette=[PALETTE[7], PALETTE[0], PALETTE[2]],
        linewidth=1.8,
        markersize=7,
        ax=axes[0],
    )
    axes[0].set_title("(a) Adaptive Quantile Tracking $\\hat{q}_t$", fontsize=10)
    axes[0].set_ylabel("Threshold $\\hat{q}_t$")
    axes[0].set_xlabel("")
    axes[0].legend(frameon=True, fontsize=8, loc="upper left")

    sns.barplot(
        data=pd.DataFrame(rows_fdr),
        x="Epoch",
        y="FDR (%)",
        hue="Method",
        palette=[PALETTE[7], PALETTE[0], PALETTE[2]],
        ax=axes[1],
    )
    axes[1].axhline(1.0, color=PALETTE[3], linestyle="--", linewidth=1.2, label="Target $\\alpha=1\\%$")
    axes[1].set_title("(b) Empirical False Discovery Rate", fontsize=10)
    axes[1].set_ylabel("FDR (%)")
    axes[1].set_xlabel("")
    axes[1].legend(frameon=True, fontsize=8, loc="upper left")

    for ax in axes:
        sns.despine(ax=ax)
    fig.tight_layout()
    fig.savefig(OUT_DIR / "fig2_multiepoch_drift.pdf", bbox_inches="tight")
    plt.close(fig)


def gen_fig4_burst_quarantine(mrt: dict) -> None:
    """Fig 4: Sustained 500-attack burst quarantine performance."""
    burst = mrt["sustained_500_burst_quarantine"]["methods"]
    method_map = [
        ("quarantined_aci", "Q-ACI (Ours)"),
        ("naive_aci", "Naive ACI"),
        ("static_conformal", "Static Conformal"),
        ("gaussian_4sigma", "Gaussian 4$\\sigma$"),
        ("isolation_forest", "IForest"),
        ("lof", "LOF"),
    ]
    rows_rec = []
    rows_f1 = []
    for key, label in method_map:
        d = burst[key]
        rows_rec.extend([
            {"Method": label, "Metric": "Burst Recall (%)", "Value": d["burst_500"]["recall"] * 100},
            {"Method": label, "Metric": "Probe Recall (%)", "Value": d["post_burst_probes"]["recall"] * 100},
        ])
        rows_f1.extend([
            {"Method": label, "Metric": "Overall F1 (%)", "Value": d["overall"]["f1"] * 100},
            {"Method": label, "Metric": "Overall FDR (%)", "Value": d["overall"]["fdr"] * 100},
        ])

    fig, axes = plt.subplots(1, 2, figsize=(9.4, 3.2))
    sns.barplot(data=pd.DataFrame(rows_rec), x="Method", y="Value", hue="Metric", palette=[PALETTE[0], PALETTE[2]], ax=axes[0])
    axes[0].set_title("(a) Burst and Post-Burst Probe Recall", fontsize=10)
    axes[0].set_ylabel("Recall (%)")
    axes[0].set_xlabel("")
    axes[0].tick_params(axis="x", rotation=20)
    axes[0].set_ylim(0, 108)
    axes[0].legend(frameon=True, fontsize=8, loc="lower right")

    sns.barplot(data=pd.DataFrame(rows_f1), x="Method", y="Value", hue="Metric", palette=[PALETTE[1], PALETTE[3]], ax=axes[1])
    axes[1].set_title("(b) Overall F1 vs. False Discovery Rate", fontsize=10)
    axes[1].set_ylabel("Percentage (%)")
    axes[1].set_xlabel("")
    axes[1].tick_params(axis="x", rotation=20)
    axes[1].set_ylim(0, 108)
    axes[1].legend(frameon=True, fontsize=8, loc="upper right")

    for ax in axes:
        sns.despine(ax=ax)
    fig.tight_layout()
    fig.savefig(OUT_DIR / "fig4_burst_quarantine.pdf", bbox_inches="tight")
    plt.close(fig)


def gen_fig5_combined_and_120k(mrt: dict) -> None:
    """Fig 5: Combined peer-regime drift + burst & 120k stream alert rate."""
    comb = mrt["combined_drift_burst"]["methods"]
    s120k = mrt["continuous_100k_stream"]["methods"]
    method_map = [
        ("closed_loop_quarantined_aci", "Closed-Loop Q-ACI"),
        ("quarantined_aci", "Q-ACI (Open)"),
        ("gaussian_4sigma", "Gaussian 4$\\sigma$"),
        ("static_conformal", "Static Conformal"),
        ("lof", "LOF"),
        ("naive_aci", "Naive ACI"),
        ("isolation_forest", "IForest"),
    ]
    rows_comb = []
    rows_120k = []
    for key, label in method_map:
        d = comb[key]
        rows_comb.extend([
            {"Method": label, "Metric": "Overall F1 (%)", "Value": d["overall"]["f1"] * 100},
            {"Method": label, "Metric": "Burst Recall (%)", "Value": d["burst_500"]["recall"] * 100},
            {"Method": label, "Metric": "Drift FPR (%)", "Value": d["covariate_drift"]["fpr"] * 100},
        ])
        rows_120k.append({"Method": label, "Alert Rate (%)": s120k[key]["alert_rate"] * 100})

    fig, axes = plt.subplots(1, 2, figsize=(9.6, 3.3))
    sns.barplot(
        data=pd.DataFrame(rows_comb),
        x="Method",
        y="Value",
        hue="Metric",
        palette=[PALETTE[0], PALETTE[2], PALETTE[3]],
        ax=axes[0],
    )
    axes[0].set_title("(a) Combined Peer-Regime Drift + 500-Burst", fontsize=10)
    axes[0].set_ylabel("Percentage (%)")
    axes[0].set_xlabel("")
    axes[0].tick_params(axis="x", rotation=24)
    axes[0].set_ylim(0, 108)
    axes[0].legend(frameon=True, fontsize=7.8, loc="upper right")

    sns.barplot(
        data=pd.DataFrame(rows_120k),
        y="Method",
        x="Alert Rate (%)",
        color=PALETTE[0],
        ax=axes[1],
    )
    axes[1].axvline(1.0, color=PALETTE[3], linestyle="--", linewidth=1.2, label="Target $\\alpha=1\\%$")
    axes[1].set_title("(b) Live 120k 2026 Stream Alert Rate", fontsize=10)
    axes[1].set_ylabel("")
    axes[1].set_xlabel("Alert Rate (%)")
    axes[1].legend(frameon=True, fontsize=8, loc="lower right")

    for ax in axes:
        sns.despine(ax=ax)
    fig.tight_layout()
    fig.savefig(OUT_DIR / "fig5_rrc00_drift_burst_100k.pdf", bbox_inches="tight")
    plt.close(fig)


def gen_fig6_multiyear(mrt: dict) -> None:
    """Fig 6: Multi-year (2021-2026) CAIDA + RIPE RIS evaluation."""
    my = mrt["multiyear_drift"]
    years_data = my["years"]
    agg_data = my["aggregate"]

    method_map = [
        ("quarantined_aci", "Q-ACI (Ours)"),
        ("naive_aci", "Naive ACI"),
        ("static_conformal", "Static Conformal"),
        ("gaussian_4sigma", "Gaussian 4$\\sigma$"),
        ("isolation_forest", "IForest"),
        ("lof", "LOF"),
    ]
    rows_yr = []
    for y_item in years_data:
        yr = str(y_item["year"])
        for key, label in method_map:
            rows_yr.append({"Year": yr, "Method": label, "F1 (%)": y_item["methods"][key]["f1"] * 100})

    rows_agg = []
    for key, label in method_map:
        d = agg_data[key]
        rows_agg.extend([
            {"Method": label, "Metric": "Recall (%)", "Value": d["recall"] * 100},
            {"Method": label, "Metric": "F1 (%)", "Value": d["f1"] * 100},
            {"Method": label, "Metric": "FDR (%)", "Value": d["fdr"] * 100},
        ])

    fig, axes = plt.subplots(1, 2, figsize=(9.6, 3.3))
    sns.lineplot(
        data=pd.DataFrame(rows_yr),
        x="Year",
        y="F1 (%)",
        hue="Method",
        style="Method",
        markers=True,
        dashes=False,
        palette="colorblind",
        linewidth=1.6,
        markersize=6,
        ax=axes[0],
    )
    axes[0].set_title("(a) Annual F1 Trajectory (2021--2026)", fontsize=10)
    axes[0].set_ylim(-5, 100)
    axes[0].legend(frameon=True, fontsize=7.5, loc="lower left")

    sns.barplot(
        data=pd.DataFrame(rows_agg),
        x="Method",
        y="Value",
        hue="Metric",
        palette=[PALETTE[0], PALETTE[2], PALETTE[3]],
        ax=axes[1],
    )
    axes[1].set_title("(b) Five-Year Aggregate Performance", fontsize=10)
    axes[1].set_ylabel("Percentage (%)")
    axes[1].set_xlabel("")
    axes[1].tick_params(axis="x", rotation=22)
    axes[1].set_ylim(0, 100)
    axes[1].legend(frameon=True, fontsize=8, loc="upper right")

    for ax in axes:
        sns.despine(ax=ax)
    fig.tight_layout()
    fig.savefig(OUT_DIR / "fig6_multiyear_mrt_caida.pdf", bbox_inches="tight")
    plt.close(fig)


def main() -> None:
    report = load_json("full_scale_evaluation_report.json")
    mrt = load_json("mrt_stream_benchmark.json")
    gen_fig1_and_fig3(report)
    gen_fig2_multiepoch_drift(report)
    gen_fig4_burst_quarantine(mrt)
    gen_fig5_combined_and_120k(mrt)
    gen_fig6_multiyear(mrt)
    print("Generated all 6 CNet seaborn figures in", OUT_DIR)


if __name__ == "__main__":
    main()
