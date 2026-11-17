"""Generate publication-grade seaborn figures for RouteAegis-CNet following Cleveland & McGill / Tufte / Wilke principles."""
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

sns.set_theme(style="whitegrid", context="paper", font_scale=1.02)
PALETTE = sns.color_palette("colorblind")


def load_json(name: str) -> dict:
    with open(RESULTS_DIR / name, encoding="utf-8") as f:
        return json.load(f)


def gen_fig1_and_fig3() -> None:
    """Fig 1: Score separation across RouteLLM-232; Fig 3: BH step-up rejection curve."""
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
        gate_state = "Alerted" if env.is_alert else "Dormant"
        rows.append({"Class": lbl, "Score": env.raw_anomaly_score, "Gate": gate_state})
        pvals.append(env.conformal_p_value)

    df = pd.DataFrame(rows)

    # Fig 1: Horizontal boxplot + stripplot with clean legend placed outside above
    fig, ax = plt.subplots(figsize=(6.0, 3.3))
    sns.boxplot(
        data=df,
        x="Score",
        y="Class",
        order=order,
        color=PALETTE[0],
        width=0.50,
        fliersize=0,
        boxprops={"alpha": 0.25},
        ax=ax,
    )
    sns.stripplot(
        data=df,
        x="Score",
        y="Class",
        order=order,
        hue="Gate",
        palette={"Dormant": PALETTE[7], "Alerted": PALETTE[3]},
        size=3.5,
        alpha=0.78,
        jitter=0.20,
        ax=ax,
    )
    ax.axvline(0.2982, color=PALETTE[7], linestyle="--", linewidth=1.2, label="Max dormant (0.298)")
    ax.axvline(0.5257, color=PALETTE[3], linestyle=":", linewidth=1.3, label="Min alerted (0.526)")
    ax.set_xlabel("Non-Conformity Score $S_t$")
    ax.set_ylabel("")
    ax.set_xlim(0.08, 1.0)
    handles, labels = ax.get_legend_handles_labels()
    ax.legend(handles[:4], labels[:4], frameon=True, fontsize=8, loc="lower center", bbox_to_anchor=(0.5, 1.02), ncol=2)
    sns.despine(ax=ax)
    fig.tight_layout()
    fig.savefig(OUT_DIR / "fig1_score_distribution.pdf", bbox_inches="tight")
    plt.close(fig)

    # Fig 3: BH step-up rejection curve (tight y-scale around alpha=0.01)
    p_sorted = np.sort(np.asarray(pvals))
    ranks = np.arange(1, len(p_sorted) + 1)
    bh_line = (ranks / len(p_sorted)) * 0.01

    fig, ax = plt.subplots(figsize=(5.8, 3.1))
    df_bh = pd.DataFrame({"Rank $k$": ranks, "Ordered $p_{(k)}$": p_sorted, "BH Threshold $(k/m)\\alpha$": bh_line})
    sns.lineplot(data=df_bh, x="Rank $k$", y="Ordered $p_{(k)}$", color=PALETTE[0], linewidth=1.9, label="Ordered $p_{(k)}$", ax=ax)
    sns.lineplot(data=df_bh, x="Rank $k$", y="BH Threshold $(k/m)\\alpha$", color=PALETTE[3], linestyle="--", linewidth=1.5, label="BH line $(k/m)\\alpha$", ax=ax)
    ax.axvline(176, color=PALETTE[2], linestyle=":", linewidth=1.4, label="Cutoff $k^* = 176$")
    ax.set_xlabel("Sorted Hypothesis Rank $k$")
    ax.set_ylabel("Conformal $p$-value")
    ax.set_ylim(-0.0005, 0.016)
    ax.legend(frameon=True, fontsize=8.2, loc="upper left")
    sns.despine(ax=ax)
    fig.tight_layout()
    fig.savefig(OUT_DIR / "fig3_bh_rejection.pdf", bbox_inches="tight")
    plt.close(fig)


def gen_fig2_multiepoch_drift(report: dict) -> None:
    """Fig 2: Multi-epoch drift tracking against benign p99 & empirical FDR."""
    drift = report["multiepoch_drift"]
    summaries = drift["epoch_summaries"]
    epochs = ["Epoch 0\n(2024 Base)", "Epoch 1\n(2025 Time)", "Epoch 2\n(2026 Peer)"]

    rows_q = []
    rows_fdr = []
    for idx, ep_lbl in enumerate(epochs):
        s = summaries[idx]
        rows_q.extend([
            {"Epoch": ep_lbl, "Series": "Benign $p_{99}$", "Value": s["benign_p99_score"]},
            {"Epoch": ep_lbl, "Series": "Static Cutoff", "Value": drift["static_threshold"]},
            {"Epoch": ep_lbl, "Series": "Q-ACI (Open)", "Value": s["q_t_final"]},
            {"Epoch": ep_lbl, "Series": "Q-ACI (Closed)", "Value": s["qaci_closed_q_t_final"]},
        ])
        rows_fdr.extend([
            {"Epoch": ep_lbl, "Method": "Static Cutoff", "FDR (%)": s["static_fdr"] * 100},
            {"Epoch": ep_lbl, "Method": "Q-ACI (Open)", "FDR (%)": s["qaci_fdr"] * 100},
            {"Epoch": ep_lbl, "Method": "Q-ACI (Closed)", "FDR (%)": s["qaci_closed_fdr"] * 100},
        ])

    fig, axes = plt.subplots(1, 2, figsize=(9.4, 3.3))
    sns.lineplot(
        data=pd.DataFrame(rows_q),
        x="Epoch",
        y="Value",
        hue="Series",
        style="Series",
        markers=True,
        dashes=False,
        palette=[PALETTE[1], PALETTE[7], PALETTE[0], PALETTE[2]],
        linewidth=1.8,
        markersize=6.5,
        ax=axes[0],
    )
    axes[0].set_title("(a) Threshold Tracking vs. Benign $p_{99}$", fontsize=10)
    axes[0].set_ylabel("Score / Threshold")
    axes[0].set_xlabel("")
    axes[0].legend(frameon=True, fontsize=7.6, loc="lower center", bbox_to_anchor=(0.5, 1.12), ncol=2)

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
    axes[1].legend(frameon=True, fontsize=7.6, loc="lower center", bbox_to_anchor=(0.5, 1.12), ncol=2)

    for ax in axes:
        sns.despine(ax=ax)
    fig.tight_layout()
    fig.savefig(OUT_DIR / "fig2_multiepoch_drift.pdf", bbox_inches="tight")
    plt.close(fig)


def gen_fig4_burst_quarantine(mrt: dict) -> None:
    """Fig 4: Sustained 500-attack burst quarantine (Cleveland dot plot + F1-vs-FDR plane)."""
    burst = mrt["sustained_500_burst_quarantine"]["methods"]
    method_map = [
        ("quarantined_aci", "Q-ACI (Ours)", (-2, -24)),
        ("lof", "LOF", (5, 7)),
        ("gaussian_4sigma", "Gaussian 4$\\sigma$", (-2, -14)),
        ("static_conformal", "Static Conformal", (7, 4)),
        ("isolation_forest", "IForest", (6, 3)),
        ("naive_aci", "Naive ACI", (-42, 6)),
    ]

    rows_dot = []
    rows_2d = []
    for key, label, offset in method_map:
        d = burst[key]
        rows_dot.extend([
            {"Method": label, "Metric": "Burst Recall (%)", "Recall (%)": d["burst_500"]["recall"] * 100},
            {"Method": label, "Metric": "Probe Recall (%)", "Recall (%)": d["post_burst_probes"]["recall"] * 100},
        ])
        rows_2d.append({
            "Method": label,
            "Overall FDR (%)": d["overall"]["fdr"] * 100,
            "Overall F1 (%)": d["overall"]["f1"] * 100,
            "Offset": offset,
        })

    fig, axes = plt.subplots(1, 2, figsize=(9.4, 3.3))

    # Panel (a): Cleveland dot plot for Burst & Probe Recall
    df_dot = pd.DataFrame(rows_dot)
    sns.stripplot(
        data=df_dot,
        x="Recall (%)",
        y="Method",
        hue="Metric",
        palette=[PALETTE[0], PALETTE[2]],
        size=8,
        jitter=False,
        dodge=0.25,
        ax=axes[0],
    )
    axes[0].set_title("(a) Burst & Post-Burst Probe Recall", fontsize=10)
    axes[0].set_xlim(-5, 108)
    axes[0].set_ylabel("")
    axes[0].legend(frameon=True, fontsize=8, loc="lower center", bbox_to_anchor=(0.5, 1.12), ncol=2)

    # Panel (b): Overall FDR (%) vs Overall F1 (%) trade-off plane (top-left is optimal)
    df_2d = pd.DataFrame(rows_2d)
    sns.scatterplot(
        data=df_2d,
        x="Overall FDR (%)",
        y="Overall F1 (%)",
        hue="Method",
        palette="colorblind",
        s=110,
        legend=False,
        ax=axes[1],
    )
    for _, row in df_2d.iterrows():
        ox, oy = row["Offset"]
        axes[1].annotate(
            row["Method"],
            (row["Overall FDR (%)"], row["Overall F1 (%)"]),
            xytext=(ox, oy),
            textcoords="offset points",
            fontsize=8,
        )
    axes[1].set_title("(b) Overall F1 vs. FDR (Top-Left Ideal)", fontsize=10)
    axes[1].set_xlim(-2, 28)
    axes[1].set_ylim(0, 108)

    for ax in axes:
        sns.despine(ax=ax)
    fig.tight_layout()
    fig.savefig(OUT_DIR / "fig4_burst_quarantine.pdf", bbox_inches="tight")
    plt.close(fig)


def gen_fig5_combined_and_120k(mrt: dict) -> None:
    """Fig 5: Combined peer-regime drift + burst (F1 vs Drift FPR) & 120k live stream alert rate."""
    comb = mrt["combined_drift_burst"]["methods"]
    s120k = mrt["continuous_100k_stream"]["methods"]
    method_map = [
        ("closed_loop_quarantined_aci", "Closed-Loop Q-ACI", (5, 3)),
        ("quarantined_aci", "Q-ACI (Open)", (5, -9)),
        ("gaussian_4sigma", "Gaussian 4$\\sigma$", (5, -3)),
        ("static_conformal", "Static Conformal", (-48, 6)),
        ("lof", "LOF", (5, 2)),
        ("naive_aci", "Naive ACI", (5, 2)),
        ("isolation_forest", "IForest", (5, -4)),
    ]

    rows_2d = []
    rows_120k = []
    for key, label, offset in method_map:
        d = comb[key]
        rows_2d.append({
            "Method": label,
            "Drift FPR (%)": d["covariate_drift"]["fpr"] * 100,
            "Overall F1 (%)": d["overall"]["f1"] * 100,
            "Offset": offset,
        })
        rows_120k.append({"Method": label, "Alert Rate (%)": s120k[key]["alert_rate"] * 100})

    fig, axes = plt.subplots(1, 2, figsize=(9.6, 3.3))

    df_2d = pd.DataFrame(rows_2d)
    sns.scatterplot(
        data=df_2d,
        x="Drift FPR (%)",
        y="Overall F1 (%)",
        hue="Method",
        palette="colorblind",
        s=110,
        legend=False,
        ax=axes[0],
    )
    for _, row in df_2d.iterrows():
        ox, oy = row["Offset"]
        axes[0].annotate(
            row["Method"],
            (row["Drift FPR (%)"], row["Overall F1 (%)"]),
            xytext=(ox, oy),
            textcoords="offset points",
            fontsize=7.8,
        )
    axes[0].set_title("(a) Drift FPR vs. Overall F1 (Top-Left Ideal)", fontsize=10)
    axes[0].set_xlim(-1.5, 24.5)
    axes[0].set_ylim(-5, 108)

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
    """Fig 6: Multi-year (2021-2026) F1 trajectories & aggregate Recall-FDR tradeoff."""
    my = mrt["multiyear_drift"]
    years_data = my["years"]
    agg_data = my["aggregate"]

    method_map = [
        ("quarantined_aci", "Q-ACI (Ours)", (-44, 5)),
        ("naive_aci", "Naive ACI", (5, 3)),
        ("static_conformal", "Static Conformal", (-42, -10)),
        ("gaussian_4sigma", "Gaussian 4$\\sigma$", (-45, -10)),
        ("isolation_forest", "IForest", (-20, -11)),
        ("lof", "LOF", (5, -4)),
    ]
    rows_yr = []
    for y_item in years_data:
        yr = str(y_item["year"])
        for key, label, _ in method_map:
            rows_yr.append({"Year": yr, "Method": label, "F1 (%)": y_item["methods"][key]["f1"] * 100})

    rows_agg = []
    for key, label, offset in method_map:
        d = agg_data[key]
        rows_agg.append({
            "Method": label,
            "Aggregate FDR (%)": d["fdr"] * 100,
            "Aggregate Recall (%)": d["recall"] * 100,
            "Offset": offset,
        })

    fig, axes = plt.subplots(1, 2, figsize=(9.6, 3.4))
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
    axes[0].set_ylim(-5, 98)
    axes[0].legend(frameon=True, fontsize=7.5, loc="lower center", bbox_to_anchor=(0.5, 1.12), ncol=3)

    df_agg = pd.DataFrame(rows_agg)
    sns.scatterplot(
        data=df_agg,
        x="Aggregate FDR (%)",
        y="Aggregate Recall (%)",
        hue="Method",
        palette="colorblind",
        s=110,
        legend=False,
        ax=axes[1],
    )
    for _, row in df_agg.iterrows():
        ox, oy = row["Offset"]
        axes[1].annotate(
            row["Method"],
            (row["Aggregate FDR (%)"], row["Aggregate Recall (%)"]),
            xytext=(ox, oy),
            textcoords="offset points",
            fontsize=8,
        )
    axes[1].set_title("(b) Five-Year Recall vs. FDR (Top-Left Ideal)", fontsize=10)
    axes[1].set_xlim(10, 70)
    axes[1].set_ylim(18, 95)

    for ax in axes:
        sns.despine(ax=ax)
    fig.tight_layout()
    fig.savefig(OUT_DIR / "fig6_multiyear_mrt_caida.pdf", bbox_inches="tight")
    plt.close(fig)


def main() -> None:
    report = load_json("full_scale_evaluation_report.json")
    mrt = load_json("mrt_stream_benchmark.json")
    gen_fig1_and_fig3()
    gen_fig2_multiepoch_drift(report)
    gen_fig4_burst_quarantine(mrt)
    gen_fig5_combined_and_120k(mrt)
    gen_fig6_multiyear(mrt)
    print("Regenerated all 6 CNet seaborn figures cleanly.")


if __name__ == "__main__":
    main()
