"""
Unit tests for the C6 end-to-end evaluation harness
(:mod:`scripts.run_evaluation`).

Covers the pure metric functions and the report/schema layer independently of
the network and the live LLM:

  * **RQ1** — confusion-matrix construction, per-class and macro precision /
    recall / F1 (including the present-classes macro and the degenerate
    zero-support class), and end-to-end attribution on synthetic records.
  * **RQ2** — ``PassRate(k)`` semantics (never-certified counted as a failure
    at every ``k``, monotone non-decreasing, ``k=0`` vs repaired).
  * **RQ3** — before/after blast-radius means and absolute / relative
    reduction (including the 0/0 guard).
  * **RQ4** — event-gated vs continuous token / tool accounting and the
    savings-ratio invariance.
  * **Report schema** — the Markdown report renders without error and the JSON
    result dict is JSON-serializable with the expected top-level keys.

The ``run_evaluation`` orchestrator and ``live_llm_probe`` (which make network
calls) are intentionally *not* exercised here; the metric and rendering layers
are tested against deterministic inputs.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

# Make the monorepo root importable (core.*, agentic_triage.*, benchmarks.*,
# scripts.*) regardless of how pytest is launched.
_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))
if str(_REPO_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT / "scripts"))

from scripts.run_evaluation import (  # noqa: E402
    CATEGORIES,
    FDR_ALPHA,
    compute_blast,
    compute_confusion_matrix,
    compute_pass_rate,
    compute_prf,
    compute_token_efficiency,
    build_markdown,
    rq1_attribution,
    rq2_self_repair,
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
        y_pred = ["subprefix_hijack"] * 3 + ["exact_prefix_hijack"] * 2 + ["subprefix_hijack"]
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
            n_alerts=172, n_total=232, tool_calls_per_alert=3,
            per_call_prompt_tokens=1000.0, per_call_completion_tokens=250.0,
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
            n_alerts=0, n_total=100, tool_calls_per_alert=3,
            per_call_prompt_tokens=500.0, per_call_completion_tokens=100.0,
        )
        assert r["event_gated"]["total_llm_tokens"] == 0
        assert r["token_savings_pct"] == 100.0
        assert r["tool_call_savings_pct"] == 100.0

    def test_no_alerts_no_baseline_no_division(self):
        # Both zero -> savings guarded to 0 (no ZeroDivisionError).
        r = compute_token_efficiency(
            n_alerts=0, n_total=0, tool_calls_per_alert=3,
            per_call_prompt_tokens=500.0, per_call_completion_tokens=100.0,
        )
        assert r["token_savings_pct"] == 0.0
        assert r["tool_call_savings_pct"] == 0.0


# --------------------------------------------------------------------------- #
# Report & JSON schema integrity
# --------------------------------------------------------------------------- #
def _synthetic_result() -> dict:
    """A minimal but structurally complete result dict mirroring run_evaluation."""
    n_total, n_alerts, n_non = 232, 172, 60
    per_class = {}
    for c in CATEGORIES:
        per_class[c] = {"precision": 1.0, "recall": 1.0, "f1": 1.0, "support": 0}
    cm = {t: {p: (1 if t == p == "route_leak" else 0) for p in CATEGORIES} for t in CATEGORIES}
    rq3 = {}
    for strat in ("broad_prefix", "targeted_origin"):
        rq3[strat] = {}
        for topo in ("enterprise_edge", "tier2_transit"):
            rq3[strat][topo] = {
                "n": n_alerts,
                "mean_blast_before_pct": 33.33 if strat == "broad_prefix" else 0.0,
                "mean_blast_after_pct": 0.0,
                "reduction_abs_pct": 33.33 if strat == "broad_prefix" else 0.0,
                "reduction_relative_pct": 100.0 if strat == "broad_prefix" else 0.0,
            }
    rq2 = {}
    for strat in ("broad_prefix", "targeted_origin"):
        rq2[strat] = {}
        for topo in ("enterprise_edge", "tier2_transit"):
            pr = {
                f"k={k}": (
                    (0.0 if k == 0 else 1.0) if strat == "broad_prefix" else 1.0
                )
                for k in range(4)
            }
            rq2[strat][topo] = {
                "n": n_alerts,
                "pass_rate": pr,
                "first_pass_count": 0 if strat == "broad_prefix" else n_alerts,
                "repaired_count": n_alerts if strat == "broad_prefix" else 0,
                "never_certified_count": 0,
                "mean_repair_iterations": 1.0 if strat == "broad_prefix" else 0.0,
                "budget": 3,
            }
    return {
        "meta": {
            "contract": "C6",
            "benchmark": "RouteLLM 232-incident suite",
            "n_incidents": n_total,
            "category_counts": {c: 1 for c in CATEGORIES},
            "fdr_alpha": FDR_ALPHA,
            "topologies": {"enterprise_edge": "cisco_iosxr", "tier2_transit": "juniper_junos"},
            "use_live": False,
            "generated_at": "2026-01-01T00:00:00Z",
        },
        "cnet_pipeline": {
            "n_incidents": n_total,
            "n_alerts": n_alerts,
            "n_non_alerts": n_non,
            "fdr_alpha": FDR_ALPHA,
            "raw_score_separation": {c: {"n": 1, "min": 0.0, "mean": 0.1, "max": 0.9} for c in CATEGORIES},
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
        },
        "rq2_self_repair": rq2,
        "rq3_blast_radius": rq3,
        "rq4_token_efficiency": compute_token_efficiency(
            n_alerts=n_alerts, n_total=n_total, tool_calls_per_alert=3,
            per_call_prompt_tokens=1000.0, per_call_completion_tokens=250.0,
        ),
        "per_topology_agentic": {
            "enterprise_edge": {
                "vendor": "cisco_iosxr",
                "n_in_scope": n_alerts,
                "n_zero_token_gated": n_non,
                "total_tool_calls": n_alerts * 3,
                "total_llm_tokens": 0,
            },
            "tier2_transit": {
                "vendor": "juniper_junos",
                "n_in_scope": n_alerts,
                "n_zero_token_gated": n_non,
                "total_tool_calls": n_alerts * 3,
                "total_llm_tokens": 0,
            },
        },
        "live_llm_probe": {
            "providers": {"groq": {"provider": "groq", "model": "m", "latency_s": 0.5, "text": "OK", "prompt_tokens": 78, "completion_tokens": 32}},
            "success": True,
            "chosen": {"provider": "groq", "model": "m", "latency_s": 0.5, "text": "OK", "prompt_tokens": 78, "completion_tokens": 32},
        },
        "local_vllm_probe": {
            "base_url": "http://localhost:18020/v1",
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
            "method": "ACI vs static BGPShield cutoff",
            "target_fdr": FDR_ALPHA,
            "seed": 20260105,
            "window_size": 500,
            "adaptation_rate": 0.01,
            "static_d_thresh": 0.210655,
            "aci_q_t_trace": [0.10, 0.28, 0.50],
            "aci": [
                {"epoch": 0, "name": "Epoch 0", "n_updates": 1200, "n_discovered": 240, "n_false_positives": 0, "n_true_positives": 240, "empirical_fdr": 0.0},
                {"epoch": 1, "name": "Epoch 1", "n_updates": 1200, "n_discovered": 240, "n_false_positives": 0, "n_true_positives": 240, "empirical_fdr": 0.0},
                {"epoch": 2, "name": "Epoch 2", "n_updates": 1200, "n_discovered": 240, "n_false_positives": 0, "n_true_positives": 240, "empirical_fdr": 0.0},
            ],
            "static": [
                {"epoch": 0, "name": "Epoch 0", "n_updates": 1200, "n_discovered": 246, "n_false_positives": 8, "n_true_positives": 238, "empirical_fdr": 0.03252},
                {"epoch": 1, "name": "Epoch 1", "n_updates": 1200, "n_discovered": 924, "n_false_positives": 712, "n_true_positives": 212, "empirical_fdr": 0.771047},
                {"epoch": 2, "name": "Epoch 2", "n_updates": 1200, "n_discovered": 925, "n_false_positives": 713, "n_true_positives": 212, "empirical_fdr": 0.771501},
            ],
            "aci_max_fdr": 0.0,
            "static_max_fdr": 0.771501,
            "aci_fdr_holds": True,
            "static_fdr_degrades": True,
        },
    }


class TestReportSchema:
    def test_json_serializable(self):
        result = _synthetic_result()
        blob = json.dumps(result, ensure_ascii=False)
        assert "rq1_attribution" in blob
        assert "rq4_token_efficiency" in blob

    def test_markdown_renders_with_all_sections(self):
        md = build_markdown(_synthetic_result())
        for section in [
            "## 1. Experimental Setup",
            "## 2. CNet Conformal-Gating Stage",
            "## 3. RQ1",
            "## 4. RQ2",
            "## 5. RQ3",
            "## 6. RQ4",
            "## 7. Live LLM Connectivity Probe",
            "## 8. Conclusion",
        ]:
            assert section in md, f"missing section: {section}"

    def test_markdown_contains_confusion_matrix(self):
        md = build_markdown(_synthetic_result())
        # confusion matrix header row lists all five categories
        for c in CATEGORIES:
            assert c in md

    def test_markdown_live_probe_block(self):
        md = build_markdown(_synthetic_result())
        assert "Live connectivity **verified**" in md

    def test_top_level_keys_present(self):
        result = _synthetic_result()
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
        result = _synthetic_result()
        det = result["cnet_pipeline"]["detection"]
        total = det["true_positives"] + det["false_positives"] + det["true_negatives"] + det["false_negatives"]
        assert total == result["meta"]["n_incidents"]
