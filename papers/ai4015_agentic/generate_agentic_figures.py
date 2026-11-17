"""Generate clean, publication-grade seaborn figures for RouteAegis Agentic Triage (IEEE NOMS)."""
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

sns.set_theme(style="whitegrid", context="paper", font_scale=1.05)
PALETTE = sns.color_palette("colorblind")


def load_json(name: str) -> dict:
    with open(RESULTS_DIR / name, encoding="utf-8") as f:
        return json.load(f)


def gen_fig1_confusion(local_vllm: dict) -> None:
    """Fig 1: Phase-2 attribution confusion matrix (n=176)."""
    run = local_vllm["runs"][0]
    cm = run["confusion_matrix"]
    classes = [
        "subprefix_hijack",
        "exact_prefix_hijack",
        "route_leak",
        "as_path_poisoning",
        "benign_traffic_engineering",
    ]
    short_names = ["Subprefix", "Exact-Prefix", "Route Leak", "AS-Path Pois.", "Benign TE"]
    mat = np.array([[cm.get(gt, {}).get(pred, 0) for pred in classes] for gt in classes])

    fig, ax = plt.subplots(figsize=(5.2, 4.0))
    sns.heatmap(
        mat,
        annot=True,
        fmt="d",
        cmap="Blues",
        cbar=False,
        xticklabels=short_names,
        yticklabels=short_names,
        linewidths=0.6,
        linecolor="white",
        ax=ax,
    )
    ax.set_xlabel("Predicted Class")
    ax.set_ylabel("Ground-Truth Class")
    ax.tick_params(axis="x", rotation=22)
    ax.tick_params(axis="y", rotation=0)
    fig.tight_layout()
    fig.savefig(OUT_DIR / "fig1_confusion_heatmap.pdf", bbox_inches="tight")
    plt.close(fig)


def gen_fig2_repair_blast(local_vllm: dict) -> None:
    """Fig 2: Bounded self-repair Pass@k & collateral blast radius reduction."""
    run = local_vllm["runs"][0]
    rm_all = run["repair_metrics"]
    rm_mal = run["repair_metrics_malicious_only"]

    rows_pass = []
    for k in range(4):
        key = f"pass_rate_k{k}"
        rows_pass.append({"Iteration": f"k={k}", "Cohort": "All Alerts (n=176)", "Pass Rate (%)": rm_all[key] * 100})
        rows_pass.append({"Iteration": f"k={k}", "Cohort": "Malicious (n=172)", "Pass Rate (%)": rm_mal[key] * 100})

    rows_blast = [
        {"Stage": "Initial (k=0)", "Cohort": "All Alerts (n=176)", "Blast Radius (%)": rm_all["mean_first_blast_pct"]},
        {"Stage": "Final (k<=3)", "Cohort": "All Alerts (n=176)", "Blast Radius (%)": rm_all["mean_final_blast_pct"]},
        {"Stage": "Initial (k=0)", "Cohort": "Malicious (n=172)", "Blast Radius (%)": rm_mal["mean_first_blast_pct"]},
        {"Stage": "Final (k<=3)", "Cohort": "Malicious (n=172)", "Blast Radius (%)": rm_mal["mean_final_blast_pct"]},
    ]

    fig, axes = plt.subplots(1, 2, figsize=(9.0, 3.1))
    sns.lineplot(
        data=pd.DataFrame(rows_pass),
        x="Iteration",
        y="Pass Rate (%)",
        hue="Cohort",
        style="Cohort",
        markers=True,
        dashes=False,
        palette=[PALETTE[0], PALETTE[2]],
        linewidth=2.0,
        markersize=7,
        ax=axes[0],
    )
    axes[0].set_title("(a) Cumulative Batfish Certification (Pass@k)", fontsize=10)
    axes[0].set_ylim(0, 100)
    axes[0].legend(frameon=True, fontsize=8.5, loc="lower right")

    sns.barplot(
        data=pd.DataFrame(rows_blast),
        x="Cohort",
        y="Blast Radius (%)",
        hue="Stage",
        palette=[PALETTE[3], PALETTE[2]],
        ax=axes[1],
    )
    axes[1].set_title("(b) Mean Collateral Blast Radius Reduction", fontsize=10)
    axes[1].set_xlabel("")
    axes[1].set_ylim(0, 7.5)
    axes[1].legend(frameon=True, fontsize=8.5, loc="upper right")

    for ax in axes:
        sns.despine(ax=ax)
    fig.tight_layout()
    fig.savefig(OUT_DIR / "fig2_repair_blast_radius.pdf", bbox_inches="tight")
    plt.close(fig)


def gen_fig3_token_pareto(report: dict) -> None:
    """Fig 3: Conformal significance sweep & metered token isolation."""
    rq4 = report["rq4_token_efficiency"]
    # Sweep alpha values on RouteLLM-232
    import sys

    sys.path.insert(0, str(ROOT))
    from cnet_engine.embeddings.gao_rexford import CAIDARelationships
    from cnet_engine.pipeline import CNetPipeline
    from scripts.run_local_vllm_sweep import DEFAULT_CAIDA_PATH, RouteLLMBenchmark

    bench = RouteLLMBenchmark()
    rib = bench.load_rib_baseline()
    incidents, updates = bench.to_shuffled_bgp_updates(seed=42)
    caida = CAIDARelationships.from_file(DEFAULT_CAIDA_PATH)

    alphas = [0.0005, 0.001, 0.002, 0.005, 0.01, 0.02, 0.05, 0.10]
    sweep_rows = []
    for a in alphas:
        pipe = CNetPipeline(caida=caida, fdr_alpha=a, window_size=1000)
        pipe.fit_baseline(rib)
        envs = pipe.process_batch(updates, incident_ids=[str(i["incident_id"]) for i in incidents])
        n_alerts = sum(1 for e in envs if e.is_alert)
        tp = sum(1 for inc, e in zip(incidents, envs) if e.is_alert and inc["ground_truth_label"] != "benign_traffic_engineering")
        n_mal = sum(1 for inc in incidents if inc["ground_truth_label"] != "benign_traffic_engineering")
        sweep_rows.append({
            "Alpha": str(a),
            "Malicious Recall (%)": (tp / n_mal) * 100.0,
            "Token Savings (%)": ((len(incidents) - n_alerts) / len(incidents)) * 100.0,
        })

    df_sw = pd.DataFrame(sweep_rows)
    df_melt = df_sw.melt(id_vars="Alpha", var_name="Metric", value_name="Percentage (%)")

    tok_rows = [
        {"Pipeline": "Continuous (n=232)", "Phase": "Prompt Tokens", "Tokens (M)": rq4["continuous_baseline"]["prompt_tokens"] / 1e6},
        {"Pipeline": "Continuous (n=232)", "Phase": "Completion Tokens", "Tokens (M)": rq4["continuous_baseline"]["completion_tokens"] / 1e6},
        {"Pipeline": "Event-Gated (n=176)", "Phase": "Prompt Tokens", "Tokens (M)": rq4["event_gated"]["prompt_tokens"] / 1e6},
        {"Pipeline": "Event-Gated (n=176)", "Phase": "Completion Tokens", "Tokens (M)": rq4["event_gated"]["completion_tokens"] / 1e6},
    ]

    fig, axes = plt.subplots(1, 2, figsize=(9.2, 3.2))
    sns.lineplot(
        data=df_melt,
        x="Alpha",
        y="Percentage (%)",
        hue="Metric",
        style="Metric",
        markers=True,
        dashes=False,
        palette=[PALETTE[0], PALETTE[2]],
        linewidth=1.8,
        markersize=6.5,
        ax=axes[0],
    )
    axes[0].axvline("0.01", color=PALETTE[3], linestyle="--", linewidth=1.2, label="$\\alpha=0.01$")
    axes[0].set_title("(a) Conformal Significance Sweep on RouteLLM-232", fontsize=10)
    axes[0].set_xlabel("Target FDR $\\alpha$")
    axes[0].tick_params(axis="x", rotation=25)
    axes[0].set_ylim(0, 108)
    axes[0].legend(frameon=True, fontsize=8, loc="lower left")

    sns.barplot(
        data=pd.DataFrame(tok_rows),
        x="Pipeline",
        y="Tokens (M)",
        hue="Phase",
        palette=[PALETTE[0], PALETTE[1]],
        ax=axes[1],
    )
    axes[1].set_title("(b) Metered qwen3.8-27b Token Consumption", fontsize=10)
    axes[1].set_xlabel("")
    axes[1].set_ylabel("Tokens (Millions)")
    axes[1].legend(frameon=True, fontsize=8, loc="upper right")

    for ax in axes:
        sns.despine(ax=ax)
    fig.tight_layout()
    fig.savefig(OUT_DIR / "fig3_token_pareto.pdf", bbox_inches="tight")
    plt.close(fig)


def gen_fig4_ablation(ablation: dict) -> None:
    """Fig 4: Matched 30-incident stratified ablation & tool-noise robustness."""
    runs = ablation["runs"]
    cond_rows = []
    noise_rows = []
    for r in runs:
        c = r["condition"]
        nr = r["noise_rate"]
        acc = r["overall_accuracy"] * 100
        mf1 = r["macro_f1_all_5"] * 100
        p3 = r["repair_metrics"]["pass_rate_k3"] * 100
        if nr == 0.0:
            lbl = {"first_principles": "First Principles", "guided_rubric": "Guided Rubric", "no_tools": "No Tools"}[c]
            cond_rows.extend([
                {"Condition": lbl, "Metric": "Accuracy (%)", "Value": acc},
                {"Condition": lbl, "Metric": "Macro-F1 (%)", "Value": mf1},
                {"Condition": lbl, "Metric": "Pass@3 (%)", "Value": p3},
            ])
        if c == "first_principles":
            noise_rows.extend([
                {"Noise": f"{int(nr * 100)}%", "Metric": "Accuracy (%)", "Value": acc},
                {"Noise": f"{int(nr * 100)}%", "Metric": "Macro-F1 (%)", "Value": mf1},
                {"Noise": f"{int(nr * 100)}%", "Metric": "Pass@3 (%)", "Value": p3},
            ])

    fig, axes = plt.subplots(1, 2, figsize=(9.2, 3.2))
    sns.barplot(
        data=pd.DataFrame(cond_rows),
        x="Condition",
        y="Value",
        hue="Metric",
        palette=[PALETTE[0], PALETTE[2], PALETTE[1]],
        ax=axes[0],
    )
    axes[0].set_title("(a) Prompt & Grounding Ablation (Noise = 0%)", fontsize=10)
    axes[0].set_xlabel("")
    axes[0].set_ylabel("Percentage (%)")
    axes[0].set_ylim(0, 105)
    axes[0].legend(frameon=True, fontsize=8, loc="upper right")

    sns.lineplot(
        data=pd.DataFrame(noise_rows),
        x="Noise",
        y="Value",
        hue="Metric",
        style="Metric",
        markers=True,
        dashes=False,
        palette=[PALETTE[0], PALETTE[2], PALETTE[1]],
        linewidth=1.9,
        markersize=7,
        ax=axes[1],
    )
    axes[1].set_title("(b) Tool-Output Noise Robustness (First Principles)", fontsize=10)
    axes[1].set_xlabel("Injected Tool Noise Rate")
    axes[1].set_ylabel("Percentage (%)")
    axes[1].set_ylim(45, 100)
    axes[1].legend(frameon=True, fontsize=8, loc="lower left")

    for ax in axes:
        sns.despine(ax=ax)
    fig.tight_layout()
    fig.savefig(OUT_DIR / "fig4_ablation_matched.pdf", bbox_inches="tight")
    plt.close(fig)


def gen_fig5_batfish_tier(bt: dict) -> None:
    """Fig 5: Dual-tier Batfish verifier Pareto frontier & defect catch rates."""
    modes = bt["modes"]
    pareto_rows = []
    catch_rows = []
    mode_map = [("L1", "L1 Only"), ("L2", "L2 (PyBatfish)"), ("L1+L2", "L1+L2 Cascade")]
    for key, label in mode_map:
        d = modes[key]
        pareto_rows.append({"Mode": label, "Mean Latency (ms)": d["latency_ms_mean"], "Accuracy (%)": d["accuracy"] * 100})
        catch_rows.extend([
            {"Mode": label, "Category": "Overt Syntax", "Catch Rate (%)": d["overt_syntax_catch_rate"] * 100},
            {"Mode": label, "Category": "Subtle Semantic", "Catch Rate (%)": d["subtle_semantic_catch_rate"] * 100},
            {"Mode": label, "Category": "Loop-Inducing", "Catch Rate (%)": d["loop_inducing_catch_rate"] * 100},
        ])

    fig, axes = plt.subplots(1, 2, figsize=(9.2, 3.2))
    df_p = pd.DataFrame(pareto_rows)
    sns.scatterplot(
        data=df_p,
        x="Mean Latency (ms)",
        y="Accuracy (%)",
        hue="Mode",
        style="Mode",
        palette=[PALETTE[3], PALETTE[0], PALETTE[2]],
        s=130,
        ax=axes[0],
    )
    axes[0].set_title("(a) Verification Latency vs. Soundness", fontsize=10)
    axes[0].set_ylim(82, 102)
    axes[0].set_xlim(-40, 900)
    axes[0].legend(frameon=True, fontsize=8, loc="lower right")

    sns.barplot(
        data=pd.DataFrame(catch_rows),
        x="Category",
        y="Catch Rate (%)",
        hue="Mode",
        palette=[PALETTE[3], PALETTE[0], PALETTE[2]],
        ax=axes[1],
    )
    axes[1].set_title("(b) Defect Catch Rate by Category (n=48)", fontsize=10)
    axes[1].set_xlabel("")
    axes[1].set_ylim(0, 110)
    axes[1].legend(frameon=True, fontsize=8, loc="lower right")

    for ax in axes:
        sns.despine(ax=ax)
    fig.tight_layout()
    fig.savefig(OUT_DIR / "fig5_batfish_tier_pareto.pdf", bbox_inches="tight")
    plt.close(fig)


def gen_fig6_dataplane(dp: dict) -> None:
    """Fig 6: Containerlab + FRRouting 8.4 data-plane safety & convergence latency."""
    by_cat = dp["aggregate_statistics"]["by_category"]
    cat_map = [
        ("subprefix_hijack", "Subprefix"),
        ("exact_prefix_hijack", "Exact-Prefix"),
        ("route_leak", "Route Leak"),
        ("as_path_poisoning", "AS-Path Pois."),
        ("benign_traffic_engineering", "Benign TE"),
    ]
    rows_safe = []
    for key, label in cat_map:
        d = by_cat[key]
        rows_safe.extend([
            {"Class": label, "Metric": "Rogue Withdrawn (%)", "Rate (%)": d["withdrawn_pct"]},
            {"Class": label, "Metric": "Sibling Preserved (%)", "Rate (%)": d["legitimate_sibling_preserved_pct"]},
            {"Class": label, "Metric": "Customer Preserved (%)", "Rate (%)": d["customer_preserved_pct"]},
        ])

    latencies = [
        t["fib_withdrawal_latency_ms"]
        for t in dp["incident_trials"]
        if t.get("rogue_route_withdrawn") and t.get("fib_withdrawal_latency_ms") is not None
    ]

    fig, axes = plt.subplots(1, 2, figsize=(9.4, 3.2))
    sns.barplot(
        data=pd.DataFrame(rows_safe),
        x="Class",
        y="Rate (%)",
        hue="Metric",
        palette=[PALETTE[0], PALETTE[2], PALETTE[1]],
        ax=axes[0],
    )
    axes[0].set_title("(a) Live FRR Data-Plane Safety (n=147)", fontsize=10)
    axes[0].set_xlabel("")
    axes[0].tick_params(axis="x", rotation=18)
    axes[0].set_ylim(0, 112)
    axes[0].legend(frameon=True, fontsize=7.8, loc="lower right")

    sns.histplot(latencies, bins=18, kde=True, color=PALETTE[0], ax=axes[1])
    axes[1].axvline(np.mean(latencies), color=PALETTE[3], linestyle="--", linewidth=1.3, label=f"Mean ({np.mean(latencies):.1f} ms)")
    axes[1].set_title("(b) Linux Kernel FIB Withdrawal Latency", fontsize=10)
    axes[1].set_xlabel("Convergence Latency (ms)")
    axes[1].set_ylabel("Incident Count")
    axes[1].legend(frameon=True, fontsize=8.5, loc="upper right")

    for ax in axes:
        sns.despine(ax=ax)
    fig.tight_layout()
    fig.savefig(OUT_DIR / "fig6_dataplane_sweep.pdf", bbox_inches="tight")
    plt.close(fig)


def main() -> None:
    report = load_json("full_scale_evaluation_report.json")
    local_vllm = load_json("local_vllm_sweep_results.json")
    ablation = load_json("ablation_vllm_sweep_results.json")
    bt = load_json("batfish_tier_benchmark.json")
    dp = load_json("dataplane_full_sweep_results.json")

    gen_fig1_confusion(local_vllm)
    gen_fig2_repair_blast(local_vllm)
    gen_fig3_token_pareto(report)
    gen_fig4_ablation(ablation)
    gen_fig5_batfish_tier(bt)
    gen_fig6_dataplane(dp)
    print("Generated all 6 Agentic seaborn figures in", OUT_DIR)


if __name__ == "__main__":
    main()
