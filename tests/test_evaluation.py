"""
Unit and integration tests for the RouteAegis end-to-end evaluation harness
(:mod:`scripts.run_evaluation`).

Covers the pure metric functions, the report/schema layer, strict enforcement
of LLM-backed execution, and end-to-end execution with an injected mock-free
callable LLM:

  * **RQ1** — confusion-matrix construction, per-class and macro precision /
    recall / F1 (including present-classes macro and zero-support class).
  * **RQ2** — ``PassRate(k)`` semantics (never-certified counted as failure at
    every ``k``, monotone non-decreasing, ``k=0`` vs repaired).
  * **RQ3** — before/after blast-radius means and absolute / relative
    reduction (including the 0/0 guard).
  * **RQ4** — event-gated vs continuous token / tool accounting.
  * **Report schema** — Markdown rendering and JSON serializability.
  * **Callable LLM pipeline** — ``triage_stream`` and ``run_evaluation`` driven
    by a deterministic Python callable LLM (exercising Phase-1 zero-token gating
    and Phase-3 L1 self-repair), plus strict failure checks when no LLM or
    sweep artifact is supplied.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

# Make the monorepo root importable regardless of how pytest is launched.
_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))
if str(_REPO_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT / "scripts"))

from typing import Any

import pytest

from core.schema import AlertEnvelope
from scripts.run_evaluation import (
    CATEGORIES,
    FDR_ALPHA,
    _normalize_vllm_sweep,
    build_markdown,
    compute_blast,
    compute_confusion_matrix,
    compute_pass_rate,
    compute_prf,
    compute_token_efficiency,
    rq1_attribution,
    rq2_self_repair,
    run_evaluation,
    triage_stream,
)
from scripts.run_local_vllm_sweep import (
    extract_matched_run,
    merge_ablation_payloads,
    select_incident_slice,
    summarize_condition_records,
)


# --------------------------------------------------------------------------- #
# RQ1 — confusion matrix & precision/recall/F1
# --------------------------------------------------------------------------- #
class TestConfusionMatrix:
    def test_shape_is_full_grid(self):
        cm = compute_confusion_matrix([], [], CATEGORIES)
        assert set(cm.keys()) == set(CATEGORIES)
        for row in cm.values():
            assert set(row.keys()) == set(CATEGORIES)
            assert all(v == 0 for v in row.values())

    def test_counts_are_tallied(self):
        y_true = ["subprefix_hijack", "subprefix_hijack", "route_leak"]
        y_pred = ["subprefix_hijack", "exact_prefix_hijack", "route_leak"]
        cm = compute_confusion_matrix(y_true, y_pred)
        assert cm["subprefix_hijack"]["subprefix_hijack"] == 1
        assert cm["subprefix_hijack"]["exact_prefix_hijack"] == 1
        assert cm["route_leak"]["route_leak"] == 1
        # row sums equal the per-class support
        assert sum(cm["subprefix_hijack"].values()) == 2
        assert sum(cm["route_leak"].values()) == 1

    def test_off_grid_prediction_is_ignored(self):
        # A predicted label outside the taxonomy must not corrupt the grid.
        cm = compute_confusion_matrix(["route_leak"], ["not_a_label"])
        assert sum(cm["route_leak"].values()) == 0


class TestPrecisionRecallF1:
    def test_perfect_class(self):
        # 4 true route_leak, all predicted route_leak; one predicted from other.
        y_true = ["route_leak"] * 4
        y_pred = ["route_leak"] * 4
        cm = compute_confusion_matrix(y_true, y_pred)
        prf = compute_prf(cm)
        lc = prf["per_class"]["route_leak"]
        assert lc["support"] == 4
        assert lc["precision"] == 1.0
        assert lc["recall"] == 1.0
        assert lc["f1"] == 1.0

    def test_precision_recall_asymmetry(self):
        # 5 true subprefix_hijack: 3 predicted subprefix, 2 predicted exact.
        # Also 1 extra subprefix prediction from a route_leak truth.
        y_true = ["subprefix_hijack"] * 5 + ["route_leak"]
        y_pred = (
            ["subprefix_hijack"] * 3
            + ["exact_prefix_hijack"] * 2
            + ["subprefix_hijack"]
        )
        cm = compute_confusion_matrix(y_true, y_pred)
        lc = compute_prf(cm)["per_class"]["subprefix_hijack"]
        # TP=3, row (support)=5 -> recall=3/5; col (predicted sub)=4 -> prec=3/4
        assert lc["support"] == 5
        assert abs(lc["recall"] - 0.6) < 1e-9
        assert abs(lc["precision"] - 0.75) < 1e-9
        # F1 = 2*0.75*0.6/(0.75+0.6) = 0.9/1.35 = 0.6667 (rounded to 4 dp)
        assert abs(lc["f1"] - 0.6667) < 1e-4

    def test_zero_support_class_reports_zero(self):
        # benign is never present -> precision/recall/F1 = 0 (no division error)
        cm = compute_confusion_matrix(["route_leak"], ["route_leak"])
        prf = compute_prf(cm)
        b = prf["per_class"]["benign_traffic_engineering"]
        assert b["support"] == 0
        assert b["precision"] == 0.0
        assert b["recall"] == 0.0
        assert b["f1"] == 0.0

    def test_macro_vs_macro_present(self):
        # Only route_leak is present. macro(all 5) dilutes; macro(present)
        # over a single perfect class = 1.0.
        cm = compute_confusion_matrix(["route_leak"], ["route_leak"])
        prf = compute_prf(cm)
        assert prf["macro_present"]["f1"] == 1.0
        # macro over all 5 classes: 4 zero classes + 1 perfect -> 0.2
        assert abs(prf["macro"]["f1"] - 0.2) < 1e-9


class TestRQ1Attribution:
    def _records(self, n_correct: int, n_total: int) -> list:
        # n_correct route_leak correctly classified, (n_total - n_correct)
        # route_leak misclassified as exact_prefix_hijack.
        recs = []
        for i in range(n_total):
            predicted = "route_leak" if i < n_correct else "exact_prefix_hijack"
            recs.append(
                {
                    "incident_id": f"inc-{i}",
                    "true_label": "route_leak",
                    "is_alert": True,
                    "predicted": predicted,
                    "confidence": 0.9,
                }
            )
        return recs

    def test_accuracy_and_macro(self):
        recs = self._records(n_correct=4, n_total=5)
        r = rq1_attribution(recs)
        assert r["n_in_scope"] == 5
        assert abs(r["overall_accuracy"] - 0.8) < 1e-9
        # Only route_leak present (perfect recall 0.8); exact has 0 support.
        assert r["per_class"]["route_leak"]["support"] == 5
        assert r["per_class"]["exact_prefix_hijack"]["support"] == 0

    def test_non_alert_records_excluded(self):
        recs = self._records(2, 3)
        recs.append(
            {
                "incident_id": "benign-1",
                "true_label": "benign_traffic_engineering",
                "is_alert": None,  # non-alert: should be excluded from RQ1
                "predicted": None,
                "confidence": None,
            }
        )
        r = rq1_attribution(recs)
        assert r["n_in_scope"] == 3  # benign non-alert not counted
        assert r["per_class"]["benign_traffic_engineering"]["support"] == 0


# --------------------------------------------------------------------------- #
# RQ2 — PassRate(k)
# --------------------------------------------------------------------------- #
class TestPassRate:
    def test_all_pass_at_k0(self):
        pr = compute_pass_rate([0, 0, 0])
        assert pr["k=0"] == 1.0
        assert pr["k=3"] == 1.0

    def test_repaired_at_k1(self):
        # 1 passes at k=0, 1 repaired at k=1, 1 never certified.
        pr = compute_pass_rate([0, 1, None])
        assert abs(pr["k=0"] - 1 / 3) < 1e-4
        assert abs(pr["k=1"] - 2 / 3) < 1e-4
        assert abs(pr["k=2"] - 2 / 3) < 1e-4
        assert abs(pr["k=3"] - 2 / 3) < 1e-4

    def test_never_certified_is_failure_at_all_k(self):
        pr = compute_pass_rate([None, None])
        assert all(pr[f"k={k}"] == 0.0 for k in range(4))

    def test_monotone_non_decreasing(self):
        ks = [0, 1, 2, 3, None, 1, 0]
        pr = compute_pass_rate(ks)
        vals = [pr[f"k={k}"] for k in range(4)]
        assert vals == sorted(vals)

    def test_empty_input(self):
        pr = compute_pass_rate([])
        assert all(v == 0.0 for v in pr.values())

    def test_rq2_summary_fields(self):
        recs = [
            {"is_alert": True, "min_pass_k": 0},
            {"is_alert": True, "min_pass_k": 1},
            {"is_alert": True, "min_pass_k": None},
            {"is_alert": False, "min_pass_k": None},  # excluded (not in scope)
        ]
        r = rq2_self_repair(recs)
        assert r["n"] == 3
        assert r["first_pass_count"] == 1
        assert r["repaired_count"] == 1
        assert r["never_certified_count"] == 1
        # mean over the 2 certified: (0 + 1)/2 = 0.5
        assert abs(r["mean_repair_iterations"] - 0.5) < 1e-9
        assert r["budget"] == 3


# --------------------------------------------------------------------------- #
# RQ3 — blast radius
# --------------------------------------------------------------------------- #
class TestBlast:
    def test_before_after_reduction(self):
        recs = [
            {"is_alert": True, "first_blast_pct": 33.33, "final_blast_pct": 0.0},
            {"is_alert": True, "first_blast_pct": 50.0, "final_blast_pct": 0.0},
            {"is_alert": False, "first_blast_pct": 99.0},  # excluded
        ]
        b = compute_blast(recs)
        assert b["n"] == 2
        assert abs(b["mean_blast_before_pct"] - 41.665) < 1e-3
        assert b["mean_blast_after_pct"] == 0.0
        assert abs(b["reduction_abs_pct"] - 41.665) < 1e-3
        assert b["reduction_relative_pct"] == 100.0

    def test_partial_reduction(self):
        recs = [
            {"is_alert": True, "first_blast_pct": 10.0, "final_blast_pct": 5.0},
        ]
        b = compute_blast(recs)
        assert abs(b["reduction_abs_pct"] - 5.0) < 1e-9
        assert abs(b["reduction_relative_pct"] - 50.0) < 1e-9

    def test_zero_before_no_relative_division(self):
        # before == 0 -> relative reduction must be 0 (no divide-by-zero)
        recs = [
            {"is_alert": True, "first_blast_pct": 0.0, "final_blast_pct": 0.0},
        ]
        b = compute_blast(recs)
        assert b["reduction_relative_pct"] == 0.0

    def test_empty(self):
        b = compute_blast([])
        assert b["n"] == 0
        assert b["mean_blast_before_pct"] == 0.0


# --------------------------------------------------------------------------- #
# RQ4 — token & compute efficiency
# --------------------------------------------------------------------------- #
class TestTokenEfficiency:
    def test_savings_scale_with_gate_ratio(self):
        # 172 alerts out of 232 total -> 25.86% savings on both tokens and tools.
        r = compute_token_efficiency(
            n_alerts=172,
            n_total=232,
            tool_calls_per_alert=3,
            per_call_prompt_tokens=1000.0,
            per_call_completion_tokens=250.0,
        )
        assert r["n_non_alerts"] == 60
        # event-gated totals are exactly 172/232 of the continuous totals
        assert r["event_gated"]["total_llm_tokens"] == 172 * 1250
        assert r["continuous_baseline"]["total_llm_tokens"] == 232 * 1250
        assert r["event_gated"]["tool_calls"] == 172 * 3
        assert r["continuous_baseline"]["tool_calls"] == 232 * 3
        assert abs(r["token_savings_pct"] - (1 - 172 / 232) * 100) < 1e-3
        assert abs(r["tool_call_savings_pct"] - (1 - 172 / 232) * 100) < 1e-3
        assert r["zero_token_gated_count"] == 60

    def test_perfect_gate_zero_tokens(self):
        # If nothing alerts, event-gated costs nothing -> 100% savings.
        r = compute_token_efficiency(
            n_alerts=0,
            n_total=100,
            tool_calls_per_alert=3,
            per_call_prompt_tokens=500.0,
            per_call_completion_tokens=100.0,
        )
        assert r["event_gated"]["total_llm_tokens"] == 0
        assert r["token_savings_pct"] == 100.0
        assert r["tool_call_savings_pct"] == 100.0

    def test_no_alerts_no_baseline_no_division(self):
        # Both zero -> savings guarded to 0 (no ZeroDivisionError).
        r = compute_token_efficiency(
            n_alerts=0,
            n_total=0,
            tool_calls_per_alert=3,
            per_call_prompt_tokens=500.0,
            per_call_completion_tokens=100.0,
        )
        assert r["token_savings_pct"] == 0.0
        assert r["tool_call_savings_pct"] == 0.0


# --------------------------------------------------------------------------- #
# Report & JSON schema integrity
# --------------------------------------------------------------------------- #
def _sample_report_result() -> dict[str, Any]:
    """Build a minimal structurally complete result dict mirroring run_evaluation."""
    n_total, n_alerts, n_non = 232, 176, 56
    per_class = {
        c: {"precision": 1.0, "recall": 1.0, "f1": 1.0, "support": 0}
        for c in CATEGORIES
    }
    cm = {
        t: {p: (1 if t == p == "route_leak" else 0) for p in CATEGORIES}
        for t in CATEGORIES
    }
    rq3 = {
        "enterprise_edge": {
            "n": n_alerts,
            "mean_blast_before_pct": 12.5,
            "mean_blast_after_pct": 0.0,
            "reduction_abs_pct": 12.5,
            "reduction_relative_pct": 100.0,
        },
        "tier2_transit": {
            "n": n_alerts,
            "mean_blast_before_pct": 10.0,
            "mean_blast_after_pct": 0.0,
            "reduction_abs_pct": 10.0,
            "reduction_relative_pct": 100.0,
        },
    }
    rq2 = {
        "enterprise_edge": {
            "n": n_alerts,
            "pass_rate": {"k=0": 0.5, "k=1": 0.9, "k=2": 0.95, "k=3": 0.95},
            "first_pass_count": 88,
            "repaired_count": 79,
            "never_certified_count": 9,
            "mean_repair_iterations": 0.55,
            "budget": 3,
        },
        "tier2_transit": {
            "n": n_alerts,
            "pass_rate": {"k=0": 0.6, "k=1": 0.9, "k=2": 0.95, "k=3": 0.95},
            "first_pass_count": 106,
            "repaired_count": 61,
            "never_certified_count": 9,
            "mean_repair_iterations": 0.45,
            "budget": 3,
        },
    }
    return {
        "meta": {
            "benchmark": "RouteLLM 232-incident suite",
            "n_incidents": n_total,
            "category_counts": {c: 1 for c in CATEGORIES},
            "fdr_alpha": FDR_ALPHA,
            "topologies": {
                "enterprise_edge": "cisco_iosxr",
                "tier2_transit": "juniper_junos",
            },
            "execution_mode": "vllm_sweep_backed",
            "use_live": False,
            "use_local_vllm": False,
            "skip_vllm": False,
            "generated_at": "2026-11-16T00:00:00Z",
        },
        "cnet_pipeline": {
            "n_incidents": n_total,
            "n_alerts": n_alerts,
            "n_non_alerts": n_non,
            "fdr_alpha": FDR_ALPHA,
            "raw_score_separation": {
                c: {"n": 1, "min": 0.0, "mean": 0.1, "max": 0.9} for c in CATEGORIES
            },
            "aci_window_size": n_total,
            "aci_alpha_final": 0.0015,
            "detection": {
                "true_positives": n_alerts,
                "false_positives": 0,
                "true_negatives": n_non,
                "false_negatives": 0,
            },
        },
        "rq1_attribution": {
            "n_in_scope": n_alerts,
            "overall_accuracy": 0.95,
            "confusion_matrix": cm,
            "per_class": per_class,
            "macro_f1": 0.2,
            "macro_precision": 0.2,
            "macro_recall": 0.2,
            "macro_f1_present_classes": 1.0,
            "macro_precision_present_classes": 1.0,
            "macro_recall_present_classes": 1.0,
            "invariant_across_topologies": True,
            "source": "live_local_vllm_sweep",
        },
        "rq2_self_repair": rq2,
        "rq3_blast_radius": rq3,
        "rq4_token_efficiency": compute_token_efficiency(
            n_alerts=n_alerts,
            n_total=n_total,
            tool_calls_per_alert=3,
            per_call_prompt_tokens=1000.0,
            per_call_completion_tokens=250.0,
        ),
        "per_topology_agentic": {
            "enterprise_edge": {
                "vendor": "cisco_iosxr",
                "n_in_scope": n_alerts,
                "n_zero_token_gated": n_non,
                "total_tool_calls": n_alerts * 3,
                "total_llm_tokens": 220000,
                "mode": "live_local_vllm_sweep",
            },
            "tier2_transit": {
                "vendor": "juniper_junos",
                "n_in_scope": n_alerts,
                "n_zero_token_gated": n_non,
                "total_tool_calls": n_alerts * 3,
                "total_llm_tokens": 220000,
                "mode": "live_local_vllm_sweep",
            },
        },
        "live_llm_probe": {
            "providers": {
                "groq": {
                    "provider": "groq",
                    "model": "m",
                    "latency_s": 0.5,
                    "text": "OK",
                    "prompt_tokens": 78,
                    "completion_tokens": 32,
                }
            },
            "success": True,
            "chosen": {
                "provider": "groq",
                "model": "m",
                "latency_s": 0.5,
                "text": "OK",
                "prompt_tokens": 78,
                "completion_tokens": 32,
            },
        },
        "local_vllm_probe": {
            "base_url": "http://127.0.0.1:18020/v1",
            "model": "qwen3.8-27b",
            "success": True,
            "latency_s": 5.2,
            "prompt": "BGP incident: ...",
            "content": '{"classification": "route_leak", "confidence": 0.9, "rationale": "..."}',
            "reasoning": "Let me analyze: ...",
            "prompt_tokens": 83,
            "completion_tokens": 358,
            "error": None,
        },
        "multiepoch_drift": {
            "method": "Quarantined ACI vs frozen split-conformal cutoff on real RIPE RIS rrc00 MRT streams",
            "data_source": "ripe_ris_rrc00_mrt_with_caida_as_rel2",
            "target_fdr": FDR_ALPHA,
            "seed": 20260105,
            "window_size": 500,
            "adaptation_rate": 0.05,
            "static_threshold": 0.257648,
            "aci_q_t_trace": [0.2514, 0.2676, 0.2710],
            "aci": [
                {
                    "epoch": "epoch_0_2024_baseline",
                    "label": "Epoch 0: 2024 Baseline (AS24482)",
                    "n_steps": 800,
                    "n_discovered": 80,
                    "fp": 0,
                    "tp": 80,
                    "empirical_fdr": 0.0,
                },
                {
                    "epoch": "epoch_1_2025_temporal_shift",
                    "label": "Epoch 1: 2025 Temporal Shift (AS24482)",
                    "n_steps": 800,
                    "n_discovered": 83,
                    "fp": 3,
                    "tp": 80,
                    "empirical_fdr": 0.036145,
                },
                {
                    "epoch": "epoch_2_2026_peer_regime_shift",
                    "label": "Epoch 2: 2026 Multi-Peer Shift (rrc00)",
                    "n_steps": 800,
                    "n_discovered": 88,
                    "fp": 8,
                    "tp": 80,
                    "empirical_fdr": 0.090909,
                },
            ],
            "aci_closed_loop": [
                {
                    "epoch": "epoch_0_2024_baseline",
                    "label": "Epoch 0: 2024 Baseline (AS24482)",
                    "n_steps": 800,
                    "n_discovered": 80,
                    "fp": 0,
                    "tp": 80,
                    "empirical_fdr": 0.0,
                },
                {
                    "epoch": "epoch_1_2025_temporal_shift",
                    "label": "Epoch 1: 2025 Temporal Shift (AS24482)",
                    "n_steps": 800,
                    "n_discovered": 83,
                    "fp": 3,
                    "tp": 80,
                    "empirical_fdr": 0.036145,
                },
                {
                    "epoch": "epoch_2_2026_peer_regime_shift",
                    "label": "Epoch 2: 2026 Multi-Peer Shift (rrc00)",
                    "n_steps": 800,
                    "n_discovered": 83,
                    "fp": 3,
                    "tp": 80,
                    "empirical_fdr": 0.036145,
                },
            ],
            "static": [
                {
                    "epoch": "epoch_0_2024_baseline",
                    "label": "Epoch 0: 2024 Baseline (AS24482)",
                    "n_steps": 800,
                    "n_discovered": 81,
                    "fp": 1,
                    "tp": 80,
                    "empirical_fdr": 0.012346,
                },
                {
                    "epoch": "epoch_1_2025_temporal_shift",
                    "label": "Epoch 1: 2025 Temporal Shift (AS24482)",
                    "n_steps": 800,
                    "n_discovered": 92,
                    "fp": 12,
                    "tp": 80,
                    "empirical_fdr": 0.130435,
                },
                {
                    "epoch": "epoch_2_2026_peer_regime_shift",
                    "label": "Epoch 2: 2026 Multi-Peer Shift (rrc00)",
                    "n_steps": 800,
                    "n_discovered": 126,
                    "fp": 46,
                    "tp": 80,
                    "empirical_fdr": 0.365079,
                },
            ],
            "aci_max_fdr": 0.090909,
            "aci_closed_max_fdr": 0.036145,
            "static_max_fdr": 0.365079,
        },
    }


class TestReportSchema:
    def test_json_serializable(self):
        result = _sample_report_result()
        blob = json.dumps(result, ensure_ascii=False)
        assert "rq1_attribution" in blob
        assert "rq4_token_efficiency" in blob

    def test_markdown_renders_with_all_sections(self):
        md = build_markdown(_sample_report_result())
        for section in [
            "## 1. Experimental Setup",
            "## 2. CNet Conformal-Gating Stage",
            "### 2a. Multi-Epoch Real-MRT Conformal Drift",
            "## 3. RQ1",
            "## 4. RQ2",
            "## 5. RQ3",
            "## 6. RQ4",
            "## 7. Live LLM Connectivity Probe",
            "## 8. Conclusion",
        ]:
            assert section in md, f"missing section: {section}"

    def test_markdown_contains_confusion_matrix(self):
        md = build_markdown(_sample_report_result())
        for c in CATEGORIES:
            assert c in md

    def test_markdown_live_probe_block(self):
        md = build_markdown(_sample_report_result())
        assert "Live connectivity **verified**" in md

    def test_top_level_keys_present(self):
        result = _sample_report_result()
        expected = {
            "meta",
            "cnet_pipeline",
            "rq1_attribution",
            "rq2_self_repair",
            "rq3_blast_radius",
            "rq4_token_efficiency",
            "per_topology_agentic",
            "live_llm_probe",
            "local_vllm_probe",
            "multiepoch_drift",
        }
        assert expected == set(result.keys())

    def test_cnet_detection_consistency(self):
        result = _sample_report_result()
        det = result["cnet_pipeline"]["detection"]
        total = (
            det["true_positives"]
            + det["false_positives"]
            + det["true_negatives"]
            + det["false_negatives"]
        )
        assert total == result["meta"]["n_incidents"]

    def test_markdown_renders_primary_and_ablation_sweeps(self):
        result = _sample_report_result()
        sample_run = {
            "run_key": "first_principles__noise_0.00",
            "condition": "first_principles",
            "noise_rate": 0.0,
            "n_processed": 30,
            "overall_accuracy": 0.9667,
            "macro_f1_present": 0.965,
            "repair_metrics": {
                "pass_rate_k0": 0.8,
                "pass_rate_k1": 0.9333,
                "pass_rate_k2": 0.9667,
                "pass_rate_k3": 0.9667,
                "uncertified_total_count": 1,
                "mean_first_blast_pct": 10.0,
                "mean_final_blast_pct": 0.0,
            },
            "token_metrics": {
                "prompt_tokens_total": 30000,
                "completion_tokens_total": 15000,
                "total_tokens": 45000,
                "mean_total_tokens": 1500.0,
            },
            "error_metrics": {"total_llm_errors": 0, "total_parse_errors": 0},
            "latency_stats": {"mean": 12.5, "p95": 24.0, "total_wall_time_s": 70.0},
        }
        result["local_vllm_sweep"] = {"runs": [sample_run]}
        result["ablation_vllm_sweep"] = {
            "stratified_limit": 30,
            "selection_seed": 42,
            "selected_by_category": {c: 6 for c in CATEGORIES},
            "runs": [sample_run],
        }
        md = build_markdown(result)
        assert "### 3b. Live Local-vLLM Primary Full Sweep" in md
        assert "### 3c. Matched Stratified Ablation" in md
        assert "first_principles__noise_0.00" in md


# --------------------------------------------------------------------------- #
# Strict LLM / schema gates and mock-free callable LLM integration
# --------------------------------------------------------------------------- #
def _callable_iosxr_llm(system_prompt: str, user_prompt: str) -> dict[str, Any]:
    """Deterministic Python callable LLM exercising attribution and L1 self-repair."""
    marker = (
        "Context:\n"
        if "Context:\n" in user_prompt
        else "Incident Telemetry & Grounding Facts:\n"
    )
    json_part = user_prompt.split(marker, 1)[1].split("\n\n", 1)[0]
    ctx = json.loads(json_part)

    if "incident_route" not in ctx:
        return {
            "content": json.dumps(
                {
                    "classification": "subprefix_hijack",
                    "confidence_score": 0.96,
                    "rationale": "RPKI mismatch and anomalous origin.",
                    "evidence_summary": "Origin differs from ROA.",
                }
            ),
            "prompt_tokens": 220,
            "completion_tokens": 45,
        }

    prefix = str(ctx["incident_route"]["target_prefix"])
    origin = int(ctx["incident_route"]["announced_origin_as"])
    iteration = int(ctx.get("iteration", 0))
    if iteration == 0:
        # Prefix-only filter at k=0 hits legitimate alternate origin (blast > 0).
        commands = (
            f"prefix-set PS-HIJACK\n"
            f"  {prefix}\n"
            "end-set\n"
            "route-policy RP-ROGUE-GUARD\n"
            "  if destination in PS-HIJACK then\n"
            "    drop\n"
            "  endif\n"
            "  pass\n"
            "end-policy"
        )
    else:
        # Conjunctive repair at k>=1 isolates only (prefix, rogue origin).
        commands = (
            f"prefix-set PS-HIJACK\n"
            f"  {prefix}\n"
            "end-set\n"
            "as-path-set AS-ROGUE\n"
            f"  originates-from '{origin}'\n"
            "end-set\n"
            "route-policy RP-ROGUE-GUARD\n"
            "  if destination in PS-HIJACK and as-path in AS-ROGUE then\n"
            "    drop\n"
            "  endif\n"
            "  pass\n"
            "end-policy"
        )
    return {
        "content": json.dumps(
            {
                "policy_type": "route_map",
                "intended_action": "drop",
                "configuration_commands": commands,
            }
        ),
        "prompt_tokens": 310,
        "completion_tokens": 90,
    }


class TestEvaluationCallableLLM:
    def test_requires_llm_or_sweep_artifact(self):
        with pytest.raises(RuntimeError, match="requires an active LLM"):
            triage_stream(None, [], [], "enterprise_edge")  # type: ignore[arg-type]

        with pytest.raises(RuntimeError, match="requires an active LLM mode"):
            run_evaluation(
                use_live=False,
                use_local_vllm=False,
                skip_vllm=True,
                skip_drift=True,
                vllm_sweep_path=None,
                ablation_sweep_path=None,
            )

    def test_rejects_malformed_sweep_schema_without_runs(self):
        with pytest.raises(ValueError, match="runs"):
            _normalize_vllm_sweep({"overall_accuracy": 0.9}, Path("bad.json"))

    def test_triage_stream_callable_exercises_dormancy_and_repair(self):
        dormant = AlertEnvelope(
            incident_id="benign-001",
            timestamp=1700000000.0,
            target_prefix="192.0.2.0/24",
            announced_origin_as=64512,
            as_path=[65010, 64512],
            collector="rrc00",
            raw_anomaly_score=0.12,
            conformal_p_value=0.45,
            is_alert=False,
        )
        alerted = AlertEnvelope(
            incident_id="hijack-001",
            timestamp=1700000001.0,
            target_prefix="203.0.113.128/26",
            announced_origin_as=65999,
            as_path=[65010, 65999],
            collector="rrc00",
            raw_anomaly_score=0.92,
            conformal_p_value=0.001,
            is_alert=True,
        )
        incidents = [
            {
                "incident_id": "benign-001",
                "ground_truth_label": "benign_traffic_engineering",
            },
            {"incident_id": "hijack-001", "ground_truth_label": "subprefix_hijack"},
        ]
        records = triage_stream(
            None,  # type: ignore[arg-type]
            [dormant, alerted],
            incidents,
            "enterprise_edge",
            llm_chat_fn=_callable_iosxr_llm,
            verifier_mode="L1",
        )
        assert len(records) == 2
        assert records[0]["zero_token_gated"] is True
        assert records[0]["llm_calls"] == 0
        assert records[0]["prompt_tokens"] == 0
        assert records[0]["tool_calls"] == 0

        assert records[1]["zero_token_gated"] is False
        assert records[1]["predicted"] == "subprefix_hijack"
        assert records[1]["min_pass_k"] == 1
        assert records[1]["first_blast_pct"] > 0.0
        assert records[1]["final_blast_pct"] == 0.0
        assert records[1]["final_passed"] is True
        assert records[1]["tool_calls"] == 3

    def test_run_evaluation_with_callable_llm_end_to_end(self):
        result = run_evaluation(
            llm_chat_fn=_callable_iosxr_llm,
            verifier_mode="L1",
            topologies=("enterprise_edge",),
            max_triage_incidents=6,
            skip_vllm=True,
            skip_drift=True,
            vllm_sweep_path=None,
            ablation_sweep_path=None,
        )
        assert result["meta"]["execution_mode"] == "callable_llm"
        assert result["rq1_attribution"]["source"] == "callable_llm"
        assert result["rq4_token_efficiency"]["source"].startswith("callable_llm")
        assert "enterprise_edge" in result["rq2_self_repair"]
        assert "enterprise_edge" in result["rq3_blast_radius"]
        md = build_markdown(result)
        assert "## 1. Experimental Setup" in md
        assert "## 8. Conclusion" in md


class TestSweepSelectionAndMerge:
    def _make_record(
        self, idx: int, label: str, pred: str, min_k: int | None
    ) -> dict[str, Any]:
        return {
            "incident_id": f"inc-{idx:03d}",
            "true_label": label,
            "predicted": pred,
            "correct": pred == label,
            "prompt_tokens": 100,
            "completion_tokens": 50,
            "total_tokens": 150,
            "prompt_tokens_estimated": False,
            "phase2_usage": {
                "prompt_tokens": 60,
                "completion_tokens": 30,
                "total_tokens": 90,
            },
            "phase3_usage": {
                "prompt_tokens": 40,
                "completion_tokens": 20,
                "total_tokens": 60,
            },
            "phase3_attempted": True,
            "min_pass_k": min_k,
            "pass_k0": min_k == 0,
            "pass_k1": min_k is not None and min_k <= 1,
            "pass_k2": min_k is not None and min_k <= 2,
            "pass_k3": min_k is not None and min_k <= 3,
            "never_certified": min_k is None,
            "first_blast_pct": 20.0,
            "final_blast_pct": 0.0 if min_k is not None else 20.0,
            "llm_errors": [],
            "parse_errors": [],
            "wall_time_s": 2.0,
        }

    def test_stratified_slice_fills_shortfall_deterministically(self):
        from core.schema import AlertEnvelope

        counts = {
            "subprefix_hijack": 10,
            "exact_prefix_hijack": 10,
            "route_leak": 10,
            "as_path_poisoning": 10,
            "benign_traffic_engineering": 4,
        }
        pairs: list[tuple[dict[str, Any], AlertEnvelope]] = []
        idx = 0
        for cat, n in counts.items():
            for _ in range(n):
                inc = {"incident_id": f"inc-{idx:03d}", "ground_truth_label": cat}
                env = AlertEnvelope(
                    incident_id=inc["incident_id"],
                    timestamp=1700000000.0 + idx,
                    target_prefix="192.0.2.0/24",
                    announced_origin_as=65001,
                    as_path=[65000, 65001],
                    collector="rrc00",
                    raw_anomaly_score=0.9,
                    conformal_p_value=0.001,
                    is_alert=True,
                )
                pairs.append((inc, env))
                idx += 1

        chosen = select_incident_slice(pairs, max_incidents=30)
        assert len(chosen) == 30
        by_cat: dict[str, int] = {}
        for inc, _ in chosen:
            c = inc["ground_truth_label"]
            by_cat[c] = by_cat.get(c, 0) + 1
        assert by_cat["benign_traffic_engineering"] == 4
        assert by_cat["subprefix_hijack"] == 7
        assert by_cat["exact_prefix_hijack"] == 7
        assert by_cat["route_leak"] == 6
        assert by_cat["as_path_poisoning"] == 6
        assert [
            i["incident_id"] for i, _ in select_incident_slice(pairs, max_incidents=30)
        ] == [i["incident_id"] for i, _ in chosen]

    def test_extract_matched_and_merge_ablation(self):
        full_recs = [
            self._make_record(0, "subprefix_hijack", "subprefix_hijack", 0),
            self._make_record(1, "route_leak", "exact_prefix_hijack", 1),
            self._make_record(2, "as_path_poisoning", "as_path_poisoning", None),
        ]
        full_run = summarize_condition_records(
            full_recs,
            run_key="first_principles__noise_0.00",
            condition="first_principles",
            noise_rate=0.0,
            noise_seed=42,
            roa_dropout_rate=None,
            topology="enterprise_edge",
            batfish_mode="L1+L2",
            model="qwen3.8-27b",
            total_wall_s=6.0,
        )
        ablation_recs = [
            self._make_record(0, "subprefix_hijack", "subprefix_hijack", 1),
            self._make_record(2, "as_path_poisoning", "as_path_poisoning", 0),
        ]
        ablation_run = summarize_condition_records(
            ablation_recs,
            run_key="guided_rubric__noise_0.00",
            condition="guided_rubric",
            noise_rate=0.0,
            noise_seed=42,
            roa_dropout_rate=None,
            topology="enterprise_edge",
            batfish_mode="L1+L2",
            model="qwen3.8-27b",
            total_wall_s=4.0,
        )
        extracted = extract_matched_run(full_run, ["inc-000", "inc-002"])
        assert extracted["n_processed"] == 2
        assert extracted["overall_accuracy"] == 1.0
        assert extracted["repair_metrics"]["pass_rate_k0"] == 0.5
        assert extracted["repair_metrics"]["pass_rate_k3"] == 0.5

        merged = merge_ablation_payloads(
            [
                {
                    "model": "qwen3.8-27b",
                    "topology": "enterprise_edge",
                    "batfish_mode": "L1+L2",
                    "selected_incident_ids": ["inc-000", "inc-002"],
                    "runs": [ablation_run],
                }
            ],
            primary_payload={"runs": [full_run]},
        )
        assert merged["matched_incident_ids_verified"] is True
        assert merged["stratified_limit"] == 2
        assert [r["run_key"] for r in merged["runs"]] == [
            "first_principles__noise_0.00",
            "guided_rubric__noise_0.00",
        ]
