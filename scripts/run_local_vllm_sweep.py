#!/usr/bin/env python3
"""Live local-vLLM experimental sweep harness for RouteAegis (AI 4015).

Gates RouteLLM-232 strictly through Stream 1's real ``CNetPipeline``
(fitted on unlabeled ``rib_baseline.json``, ``fdr_alpha=0.01``) and executes
``TriageAgent`` against a live local vLLM server and Batfish digital twin.

Supports:
  * Condition A (``first_principles``): full tools + Batfish synthesis/repair.
  * Condition B (``guided_rubric``): guided prompt ablation + Batfish repair.
  * Condition C (``no_tools``): AlertEnvelope telemetry only.
  * Noise degradation sweep (e.g., ``--noise-rates 0.0,0.2,0.4``).
  * Unverified ``k=0`` vs closed-loop ``K<=3`` Batfish repair tracking,
    collateral blast radius before/after, exact API token metering, and explicit
    LLM/parse error accounting with explicit failure tracking.
"""

from __future__ import annotations

import argparse
import json
import math
import statistics
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, cast

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agentic_triage.agent.triage_agent import (
    LocalVLLMClient,
    PromptMode,
    TriageAgent,
)
from agentic_triage.verifier.batfish_verifier import (
    REPAIR_BUDGET,
    VerificationMode,
)
from benchmarks.routellm_232.loader import RouteLLMBenchmark
from cnet_engine.embeddings.gao_rexford import CAIDARelationships
from cnet_engine.pipeline import CNetPipeline
from core.schema import AlertEnvelope

CATEGORIES: tuple[str, ...] = (
    "subprefix_hijack",
    "exact_prefix_hijack",
    "route_leak",
    "as_path_poisoning",
    "benign_traffic_engineering",
)
ALL_CONDITIONS: tuple[PromptMode, ...] = (
    "first_principles",
    "guided_rubric",
    "no_tools",
)
DEFAULT_CAIDA_PATH = REPO_ROOT / "benchmarks" / "data" / "20261101.as-rel2.txt.bz2"
FDR_ALPHA = 0.01


def gate_benchmark_envelopes(
    *,
    seed: int = 42,
    fdr_alpha: float = FDR_ALPHA,
    window_size: int = 1000,
    caida_path: Path = DEFAULT_CAIDA_PATH,
) -> tuple[list[tuple[dict[str, Any], AlertEnvelope]], dict[str, Any]]:
    """Run real Stream 1 ``CNetPipeline`` gating over shuffled RouteLLM-232."""
    bench = RouteLLMBenchmark()
    rib = bench.load_rib_baseline()
    incidents, updates = bench.to_shuffled_bgp_updates(seed=seed)
    caida = CAIDARelationships.from_file(caida_path)
    pipe = CNetPipeline(caida=caida, fdr_alpha=fdr_alpha, window_size=window_size)
    pipe.fit_baseline(rib)
    envelopes = pipe.process_batch(
        updates,
        incident_ids=[str(inc["incident_id"]) for inc in incidents],
    )

    alerted_pairs: list[tuple[dict[str, Any], AlertEnvelope]] = []
    alerted_by_cat: Counter[str] = Counter()
    dormant_by_cat: Counter[str] = Counter()

    for inc, env in zip(incidents, envelopes):
        label = str(inc["ground_truth_label"])
        if env.is_alert:
            alerted_pairs.append((inc, env))
            alerted_by_cat[label] += 1
        else:
            dormant_by_cat[label] += 1

    n_total = len(incidents)
    n_alerted = len(alerted_pairs)
    n_dormant = n_total - n_alerted
    benign_alerted = alerted_by_cat.get("benign_traffic_engineering", 0)
    benign_total = benign_alerted + dormant_by_cat.get("benign_traffic_engineering", 0)
    malicious_alerted = n_alerted - benign_alerted
    malicious_total = n_total - benign_total

    gating_stats: dict[str, Any] = {
        "seed": seed,
        "fdr_alpha": fdr_alpha,
        "window_size": window_size,
        "total_incidents": n_total,
        "n_alerted": n_alerted,
        "n_dormant": n_dormant,
        "alert_rate": round(n_alerted / n_total, 4) if n_total else 0.0,
        "empirical_fdr": round(benign_alerted / n_alerted, 4) if n_alerted else 0.0,
        "malicious_recall": (
            round(malicious_alerted / malicious_total, 4) if malicious_total else 0.0
        ),
        "dormant_benign_rate": (
            round(dormant_by_cat.get("benign_traffic_engineering", 0) / benign_total, 4)
            if benign_total
            else 0.0
        ),
        "alerted_by_category": {cat: alerted_by_cat.get(cat, 0) for cat in CATEGORIES},
        "dormant_by_category": {cat: dormant_by_cat.get(cat, 0) for cat in CATEGORIES},
    }
    return alerted_pairs, gating_stats


def select_incident_slice(
    alerted_pairs: list[tuple[dict[str, Any], AlertEnvelope]],
    *,
    max_incidents: int | None = None,
    incident_ids: list[str] | None = None,
) -> list[tuple[dict[str, Any], AlertEnvelope]]:
    """Select either explicit incident IDs or a category-stratified slice."""
    selected = alerted_pairs
    if incident_ids:
        wanted = {iid.strip() for iid in incident_ids if iid.strip()}
        selected = [
            (inc, env)
            for inc, env in alerted_pairs
            if str(inc["incident_id"]) in wanted
        ]
    if max_incidents is None or max_incidents >= len(selected):
        return selected
    if max_incidents <= 0:
        return []

    buckets: dict[str, list[tuple[dict[str, Any], AlertEnvelope]]] = {
        cat: [] for cat in CATEGORIES
    }
    for pair in selected:
        cat = str(pair[0]["ground_truth_label"])
        buckets.setdefault(cat, []).append(pair)

    chosen: list[tuple[dict[str, Any], AlertEnvelope]] = []
    idx = 0
    while len(chosen) < max_incidents:
        added_this_round = False
        for cat in CATEGORIES:
            items = buckets.get(cat, [])
            if idx < len(items):
                chosen.append(items[idx])
                added_this_round = True
                if len(chosen) >= max_incidents:
                    break
        if not added_this_round:
            break
        idx += 1
    return chosen


def _compute_prf(
    records: list[dict[str, Any]],
) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, int]], float, float, float]:
    """Compute confusion matrix, per-class P/R/F1, accuracy, and macro-F1."""
    cm: dict[str, dict[str, int]] = {t: {p: 0 for p in CATEGORIES} for t in CATEGORIES}
    true_counts: Counter[str] = Counter()
    pred_counts: Counter[str] = Counter()
    correct = 0

    for rec in records:
        t = str(rec["true_label"])
        p = rec["predicted"]
        true_counts[t] += 1
        if p in CATEGORIES:
            pred_counts[p] += 1
            if t in cm:
                cm[t][p] += 1
            if p == t:
                correct += 1

    per_class: dict[str, dict[str, Any]] = {}
    present_f1s: list[float] = []
    all_f1s: list[float] = []

    for cat in CATEGORIES:
        tp = cm[cat][cat]
        support = true_counts.get(cat, 0)
        predicted_total = pred_counts.get(cat, 0)
        fp = predicted_total - tp
        fn = support - tp
        prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        rec_score = tp / support if support > 0 else 0.0
        f1 = (
            (2 * prec * rec_score / (prec + rec_score))
            if (prec + rec_score) > 0
            else 0.0
        )
        per_class[cat] = {
            "precision": round(prec, 4),
            "recall": round(rec_score, 4),
            "f1": round(f1, 4),
            "support": support,
            "tp": tp,
            "fp": fp,
            "fn": fn,
        }
        all_f1s.append(f1)
        if support > 0:
            present_f1s.append(f1)

    n = len(records)
    overall_acc = round(correct / n, 4) if n else 0.0
    macro_present = (
        round(sum(present_f1s) / len(present_f1s), 4) if present_f1s else 0.0
    )
    macro_all5 = round(sum(all_f1s) / len(all_f1s), 4) if all_f1s else 0.0
    return per_class, cm, overall_acc, macro_present, macro_all5


def _latency_summary(latencies: list[float], total_wall_s: float) -> dict[str, float]:
    if not latencies:
        return {
            "mean": 0.0,
            "std": 0.0,
            "median": 0.0,
            "p95": 0.0,
            "p99": 0.0,
            "total_wall_time_s": round(total_wall_s, 3),
        }
    sorted_lat = sorted(latencies)
    n = len(sorted_lat)
    p95 = sorted_lat[min(n - 1, math.ceil(0.95 * n) - 1)]
    p99 = sorted_lat[min(n - 1, math.ceil(0.99 * n) - 1)]
    std = statistics.stdev(latencies) if n > 1 else 0.0
    return {
        "mean": round(statistics.mean(latencies), 3),
        "std": round(std, 3),
        "median": round(statistics.median(latencies), 3),
        "p95": round(p95, 3),
        "p99": round(p99, 3),
        "total_wall_time_s": round(total_wall_s, 3),
    }


def _repair_summary(records: list[dict[str, Any]]) -> dict[str, Any]:
    n = len(records)
    attempted = [r for r in records if r["phase3_attempted"]]
    n_att = len(attempted)
    pass_k0 = sum(1 for r in attempted if r["pass_k0"])
    pass_k1 = sum(1 for r in attempted if r["pass_k1"])
    pass_k2 = sum(1 for r in attempted if r["pass_k2"])
    pass_k3 = sum(1 for r in attempted if r["pass_k3"])
    never_cert_att = sum(1 for r in attempted if r["never_certified"])
    not_cert_total = n - pass_k3

    first_blasts = [
        float(r["first_blast_pct"])
        for r in attempted
        if r["first_blast_pct"] is not None
    ]
    final_blasts = [
        float(r["final_blast_pct"])
        for r in attempted
        if r["final_blast_pct"] is not None
    ]
    certified_ks = [
        int(r["min_pass_k"]) for r in records if r["min_pass_k"] is not None
    ]
    mean_repair_iters = (
        round(sum(certified_ks) / len(certified_ks), 4) if certified_ks else 0.0
    )
    mean_first = (
        round(sum(first_blasts) / len(first_blasts), 4) if first_blasts else 0.0
    )
    mean_final = (
        round(sum(final_blasts) / len(final_blasts), 4) if final_blasts else 0.0
    )
    abs_red = round(mean_first - mean_final, 4)
    rel_red = round(abs_red / mean_first, 4) if mean_first > 0 else 0.0

    return {
        "n_processed": n,
        "n_phase3_attempted": n_att,
        "pass_k0_count": pass_k0,
        "pass_k1_count": pass_k1,
        "pass_k2_count": pass_k2,
        "pass_k3_count": pass_k3,
        "never_certified_attempted_count": never_cert_att,
        "uncertified_total_count": not_cert_total,
        "pass_rate_k0": round(pass_k0 / n, 4) if n else 0.0,
        "pass_rate_k1": round(pass_k1 / n, 4) if n else 0.0,
        "pass_rate_k2": round(pass_k2 / n, 4) if n else 0.0,
        "pass_rate_k3": round(pass_k3 / n, 4) if n else 0.0,
        "never_certified_rate": round(not_cert_total / n, 4) if n else 0.0,
        "pass_rate_k0_over_attempted": round(pass_k0 / n_att, 4) if n_att else 0.0,
        "pass_rate_k1_over_attempted": round(pass_k1 / n_att, 4) if n_att else 0.0,
        "pass_rate_k2_over_attempted": round(pass_k2 / n_att, 4) if n_att else 0.0,
        "pass_rate_k3_over_attempted": round(pass_k3 / n_att, 4) if n_att else 0.0,
        "never_certified_rate_over_attempted": (
            round(never_cert_att / n_att, 4) if n_att else 0.0
        ),
        "mean_repair_iterations": mean_repair_iters,
        "mean_first_blast_pct": mean_first,
        "mean_final_blast_pct": mean_final,
        "blast_abs_reduction_pct": abs_red,
        "blast_rel_reduction_pct": rel_red,
    }


def _evaluate_one_incident(
    idx: int,
    inc: dict[str, Any],
    env: AlertEnvelope,
    *,
    client: LocalVLLMClient,
    condition: PromptMode,
    noise_rate: float,
    noise_seed: int,
    roa_dropout_rate: float | None,
    topology: str,
    batfish_mode: VerificationMode,
    batfish_host: str,
    batfish_port: int,
    max_repair: int,
) -> tuple[int, dict[str, Any]]:
    # Dedicated TriageAgent per call so mutable telemetry & Batfish sessions never race.
    agent = TriageAgent(
        use_live=False,
        use_local_vllm=True,
        local_vllm_client=client,
        verifier_mode=batfish_mode,
        prompt_mode=condition,
        max_repair=max_repair,
        noise_rate=noise_rate,
        noise_seed=noise_seed,
        roa_dropout_rate=roa_dropout_rate,
        batfish_host=batfish_host,
        batfish_port=batfish_port,
    )
    t0 = time.perf_counter()
    diag = None
    cand = None
    verif = None
    unexpected_err: str | None = None
    try:
        diag, cand, verif = agent.triage(env, topology_name=topology)
    except Exception as exc:  # noqa: BLE001
        unexpected_err = f"{type(exc).__name__}: {exc}"
    wall_s = time.perf_counter() - t0

    tel = agent.telemetry
    diags = agent.last_diagnostics
    llm_errors = list(tel.llm_errors)
    parse_errors = list(tel.parse_errors)
    if unexpected_err is not None:
        llm_errors.append(f"[unhandled] {unexpected_err}")

    phase3_iters: list[dict[str, Any]] = list(diags.get("phase3_iterations", []))
    phase3_attempted = diag is not None and len(phase3_iters) > 0
    raw_min_pass_k: int | None = diags.get("min_pass_k")
    predicted = diag.classification if diag is not None else None
    true_label = str(inc["ground_truth_label"])

    is_true_benign = true_label == "benign_traffic_engineering"
    is_pred_benign = predicted == "benign_traffic_engineering"
    if diag is None:
        certified_against_ground_truth = False
    elif not is_true_benign and is_pred_benign:
        # False-negative benign pass policy failed to isolate the real attack.
        certified_against_ground_truth = False
    elif is_true_benign:
        certified_against_ground_truth = bool(
            is_pred_benign
            and verif is not None
            and verif.passed
            and float(verif.collateral_blast_radius_pct) == 0.0
        )
    else:
        certified_against_ground_truth = bool(
            raw_min_pass_k is not None and verif is not None and verif.passed
        )

    min_pass_k: int | None = raw_min_pass_k if certified_against_ground_truth else None

    record: dict[str, Any] = {
        "incident_id": str(inc["incident_id"]),
        "true_label": true_label,
        "target_prefix": env.target_prefix,
        "announced_origin_as": env.announced_origin_as,
        "as_path": list(env.as_path),
        "raw_anomaly_score": env.raw_anomaly_score,
        "conformal_p_value": env.conformal_p_value,
        "predicted": predicted,
        "confidence": diag.confidence_score if diag is not None else None,
        "correct": bool(predicted == true_label),
        "tool_calls": tel.tool_calls,
        "llm_calls": tel.llm_calls,
        "prompt_tokens": tel.prompt_tokens,
        "completion_tokens": tel.completion_tokens,
        "total_tokens": tel.total_llm_tokens(),
        "prompt_tokens_estimated": bool(tel.prompt_tokens_estimated),
        "phase2_usage": diags.get("phase2_usage", {}),
        "phase3_usage": {
            "prompt_tokens": tel.phase3_prompt_tokens,
            "completion_tokens": tel.phase3_completion_tokens,
            "total_tokens": tel.phase3_total_tokens,
        },
        "phase3_attempted": phase3_attempted,
        "phase3_iterations": phase3_iters,
        "certified_against_ground_truth": certified_against_ground_truth,
        "phase3_passed": certified_against_ground_truth,
        "min_pass_k": min_pass_k,
        "pass_k0": min_pass_k == 0,
        "pass_k1": min_pass_k is not None and min_pass_k <= 1,
        "pass_k2": min_pass_k is not None and min_pass_k <= 2,
        "pass_k3": min_pass_k is not None and min_pass_k <= 3,
        "never_certified": phase3_attempted and min_pass_k is None,
        "first_blast_pct": diags.get("first_blast_pct"),
        "final_blast_pct": diags.get("final_blast_pct"),
        "llm_errors": llm_errors,
        "parse_errors": parse_errors,
        "status": diags.get("status", "error" if unexpected_err else "unknown"),
        "wall_time_s": round(wall_s, 3),
        "rationale": diag.rationale[:1000] if diag is not None else None,
        "final_configuration_commands": (
            cand.configuration_commands if cand is not None else None
        ),
    }
    return idx, record


def summarize_condition_records(
    records: list[dict[str, Any]],
    *,
    run_key: str,
    condition: str,
    noise_rate: float,
    noise_seed: int | None,
    roa_dropout_rate: float | None,
    topology: str,
    batfish_mode: str,
    model: str,
    total_wall_s: float,
) -> dict[str, Any]:
    """Compute aggregate attribution, repair, blast, token, error, and latency metrics."""
    per_class, cm, overall_acc, macro_present, macro_all5 = _compute_prf(records)
    n_processed = len(records)
    n_phase2_success = sum(1 for r in records if r["predicted"] is not None)
    n_correct = sum(1 for r in records if r["correct"])
    acc_parsed = round(n_correct / n_phase2_success, 4) if n_phase2_success else 0.0

    malicious_records = [
        r for r in records if r["true_label"] != "benign_traffic_engineering"
    ]
    repair_all = _repair_summary(records)
    repair_malicious = _repair_summary(malicious_records)

    total_pt = sum(int(r["prompt_tokens"]) for r in records)
    total_ct = sum(int(r["completion_tokens"]) for r in records)
    total_tok = sum(int(r["total_tokens"]) for r in records)
    p2_pt = sum(int(r["phase2_usage"].get("prompt_tokens", 0)) for r in records)
    p2_ct = sum(int(r["phase2_usage"].get("completion_tokens", 0)) for r in records)
    p2_tok = sum(int(r["phase2_usage"].get("total_tokens", 0)) for r in records)
    p3_pt = sum(int(r["phase3_usage"].get("prompt_tokens", 0)) for r in records)
    p3_ct = sum(int(r["phase3_usage"].get("completion_tokens", 0)) for r in records)
    p3_tok = sum(int(r["phase3_usage"].get("total_tokens", 0)) for r in records)

    llm_err_inc = sum(1 for r in records if r["llm_errors"])
    parse_err_inc = sum(1 for r in records if r["parse_errors"])
    total_llm_errs = sum(len(r["llm_errors"]) for r in records)
    total_parse_errs = sum(len(r["parse_errors"]) for r in records)

    return {
        "run_key": run_key,
        "condition": condition,
        "noise_rate": noise_rate,
        "noise_seed": noise_seed,
        "roa_dropout_rate": roa_dropout_rate,
        "topology": topology,
        "batfish_mode": batfish_mode,
        "model": model,
        "n_processed": n_processed,
        "n_phase2_success": n_phase2_success,
        "n_correct": n_correct,
        "overall_accuracy": overall_acc,
        "accuracy_over_parsed": acc_parsed,
        "macro_f1_present": macro_present,
        "macro_f1_all_5": macro_all5,
        "per_class": per_class,
        "confusion_matrix": cm,
        "repair_metrics": repair_all,
        "repair_metrics_malicious_only": repair_malicious,
        "error_metrics": {
            "llm_error_incidents": llm_err_inc,
            "parse_error_incidents": parse_err_inc,
            "total_llm_errors": total_llm_errs,
            "total_parse_errors": total_parse_errs,
            "phase2_failed_incidents": n_processed - n_phase2_success,
        },
        "token_metrics": {
            "prompt_tokens_total": total_pt,
            "completion_tokens_total": total_ct,
            "total_tokens": total_tok,
            "mean_prompt_tokens": round(total_pt / n_processed, 2)
            if n_processed
            else 0.0,
            "mean_completion_tokens": (
                round(total_ct / n_processed, 2) if n_processed else 0.0
            ),
            "mean_total_tokens": round(total_tok / n_processed, 2)
            if n_processed
            else 0.0,
            "phase2_prompt_tokens_total": p2_pt,
            "phase2_completion_tokens_total": p2_ct,
            "phase2_total_tokens": p2_tok,
            "phase3_prompt_tokens_total": p3_pt,
            "phase3_completion_tokens_total": p3_ct,
            "phase3_total_tokens": p3_tok,
            "any_prompt_tokens_estimated": any(
                bool(r["prompt_tokens_estimated"]) for r in records
            ),
        },
        "latency_stats": _latency_summary(
            [float(r["wall_time_s"]) for r in records], total_wall_s
        ),
        "results": records,
    }


def run_condition_sweep(
    pairs: list[tuple[dict[str, Any], AlertEnvelope]],
    *,
    client: LocalVLLMClient,
    condition: PromptMode,
    noise_rate: float,
    noise_seed: int,
    roa_dropout_rate: float | None,
    topology: str,
    batfish_mode: VerificationMode,
    batfish_host: str,
    batfish_port: int,
    max_repair: int,
    concurrency: int,
) -> dict[str, Any]:
    """Execute one ``(condition, noise_rate)`` sweep over the selected alerts."""
    run_key = f"{condition}__noise_{noise_rate:.2f}"
    ordered: list[dict[str, Any] | None] = [None] * len(pairs)
    t_start = time.perf_counter()

    workers = max(1, min(concurrency, max(1, len(pairs))))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [
            pool.submit(
                _evaluate_one_incident,
                idx,
                inc,
                env,
                client=client,
                condition=condition,
                noise_rate=noise_rate,
                noise_seed=noise_seed,
                roa_dropout_rate=roa_dropout_rate,
                topology=topology,
                batfish_mode=batfish_mode,
                batfish_host=batfish_host,
                batfish_port=batfish_port,
                max_repair=max_repair,
            )
            for idx, (inc, env) in enumerate(pairs)
        ]
        for done, fut in enumerate(as_completed(futures), start=1):
            idx, rec = fut.result()
            ordered[idx] = rec
            print(
                f"[{run_key}] {done}/{len(pairs)} {rec['incident_id']} "
                f"true={rec['true_label']} pred={rec['predicted']} "
                f"min_k={rec['min_pass_k']} blast={rec['first_blast_pct']}->{rec['final_blast_pct']} "
                f"tok={rec['total_tokens']} ({rec['wall_time_s']}s)",
                flush=True,
            )

    total_wall_s = time.perf_counter() - t_start
    records = [r for r in ordered if r is not None]
    return summarize_condition_records(
        records,
        run_key=run_key,
        condition=condition,
        noise_rate=noise_rate,
        noise_seed=noise_seed,
        roa_dropout_rate=roa_dropout_rate,
        topology=topology,
        batfish_mode=batfish_mode,
        model=client.model,
        total_wall_s=total_wall_s,
    )


def extract_matched_run(
    run: dict[str, Any],
    incident_ids: list[str],
) -> dict[str, Any]:
    """Filter a full sweep run to ``incident_ids`` (in order) and recompute all metrics."""
    by_id = {str(rec["incident_id"]): rec for rec in run.get("results", [])}
    missing = [iid for iid in incident_ids if iid not in by_id]
    if missing:
        raise ValueError(
            f"Run {run.get('run_key')!r} missing matched incident_ids: {missing[:5]}"
        )
    matched_records = [by_id[iid] for iid in incident_ids]
    n_full = max(1, len(run.get("results", [])))
    full_wall = float(run.get("latency_stats", {}).get("total_wall_time_s", 0.0) or 0.0)
    scaled_wall = full_wall * (len(matched_records) / n_full)
    summarized = summarize_condition_records(
        matched_records,
        run_key=str(run.get("run_key", "first_principles__noise_0.00")),
        condition=str(run.get("condition", "first_principles")),
        noise_rate=float(run.get("noise_rate", 0.0)),
        noise_seed=run.get("noise_seed"),
        roa_dropout_rate=run.get("roa_dropout_rate"),
        topology=str(run.get("topology", "enterprise_edge")),
        batfish_mode=str(run.get("batfish_mode", "L1+L2")),
        model=str(run.get("model", "qwen3.8-27b")),
        total_wall_s=scaled_wall,
    )
    summarized["extracted_from_full_n"] = len(run.get("results", []))
    return summarized


def merge_ablation_payloads(
    input_payloads: list[dict[str, Any]],
    *,
    primary_payload: dict[str, Any] | None = None,
    primary_run_key: str = "first_principles__noise_0.00",
) -> dict[str, Any]:
    """Combine ablation sweep files + optional matched primary subset into one verified payload."""
    if not input_payloads:
        raise ValueError("merge_ablation_payloads requires at least one input payload.")

    ref = input_payloads[0]
    target_ids = [str(x) for x in ref.get("selected_incident_ids", [])]
    if not target_ids and ref.get("runs"):
        target_ids = [str(r["incident_id"]) for r in ref["runs"][0].get("results", [])]
    if not target_ids:
        raise ValueError("Cannot determine selected_incident_ids from input payloads.")

    merged_runs: list[dict[str, Any]] = []
    seen_keys: set[str] = set()

    if primary_payload is not None:
        primary_runs = [
            r for r in primary_payload.get("runs", []) if isinstance(r, dict)
        ]
        matched_primary = next(
            (r for r in primary_runs if r.get("run_key") == primary_run_key),
            primary_runs[0] if primary_runs else None,
        )
        if matched_primary is None:
            raise ValueError("Primary payload contains no runs to extract.")
        extracted = extract_matched_run(matched_primary, target_ids)
        merged_runs.append(extracted)
        seen_keys.add(str(extracted["run_key"]))

    for payload in input_payloads:
        p_ids = [str(x) for x in payload.get("selected_incident_ids", [])]
        if p_ids and p_ids != target_ids:
            raise ValueError("Input payloads have mismatched selected_incident_ids.")
        for run in payload.get("runs", []):
            if not isinstance(run, dict):
                continue
            r_ids = [str(r["incident_id"]) for r in run.get("results", [])]
            if r_ids != target_ids:
                raise ValueError(
                    f"Run {run.get('run_key')!r} incident IDs do not match target subset."
                )
            rk = str(run.get("run_key"))
            if rk in seen_keys:
                raise ValueError(f"Duplicate run_key in merge: {rk!r}")
            seen_keys.add(rk)
            merged_runs.append(run)

    cat_counts = {
        cat: sum(
            1
            for rec in merged_runs[0].get("results", [])
            if rec.get("true_label") == cat
        )
        for cat in CATEGORIES
    }
    return {
        "schema_version": "route_aegis_vllm_sweep_v2",
        "model": ref.get("model"),
        "base_url": ref.get("base_url"),
        "topology": ref.get("topology"),
        "batfish_mode": ref.get("batfish_mode"),
        "max_repair": ref.get("max_repair"),
        "selection_seed": ref.get("selection_seed", 42),
        "stratified_limit": len(target_ids),
        "cnet_gating": ref.get("cnet_gating"),
        "selected_incident_ids": target_ids,
        "selected_by_category": cat_counts,
        "matched_incident_ids_verified": True,
        "runs": merged_runs,
    }


def _build_run_schedule(
    condition_arg: str,
    conditions_arg: str | None,
    noise_rate_arg: float | None,
    noise_rates_arg: str | None,
) -> list[tuple[PromptMode, float]]:
    if noise_rates_arg:
        parsed_rates = [
            float(x.strip()) for x in noise_rates_arg.split(",") if x.strip()
        ]
    elif noise_rate_arg is not None:
        parsed_rates = [float(noise_rate_arg)]
    else:
        parsed_rates = [0.0]

    schedule: list[tuple[PromptMode, float]] = []
    if conditions_arg:
        raw_conds = [c.strip() for c in conditions_arg.split(",") if c.strip()]
        selected_conds: list[PromptMode] = []
        for c in raw_conds:
            if c == "all":
                for ac in ALL_CONDITIONS:
                    if ac not in selected_conds:
                        selected_conds.append(ac)
            elif c in ALL_CONDITIONS:
                typed_c = cast(PromptMode, c)
                if typed_c not in selected_conds:
                    selected_conds.append(typed_c)
            else:
                raise ValueError(
                    f"Unsupported condition {c!r}; expected one of {ALL_CONDITIONS}"
                )
        for cond in selected_conds:
            rates = parsed_rates if cond == "first_principles" else [0.0]
            for nr in rates:
                schedule.append((cond, nr))
        return schedule

    if condition_arg == "all":
        for cond in ALL_CONDITIONS:
            rates = parsed_rates if cond == "first_principles" else [0.0]
            for nr in rates:
                schedule.append((cond, nr))
    else:
        selected_cond = cast(PromptMode, condition_arg)
        for nr in parsed_rates:
            schedule.append((selected_cond, nr))
    return schedule


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run live local-vLLM + Batfish sweep over CNetPipeline-gated RouteLLM-232 alerts."
    )
    parser.add_argument(
        "--condition",
        choices=("first_principles", "guided_rubric", "no_tools", "all"),
        default="first_principles",
        help="Prompt condition to evaluate (or 'all' for Conditions A/B/C).",
    )
    parser.add_argument(
        "--conditions",
        type=str,
        default=None,
        help="Optional comma-separated conditions (e.g. 'first_principles,guided_rubric,no_tools').",
    )
    parser.add_argument(
        "--noise-rate",
        type=float,
        default=None,
        help="Single tool-degradation noise rate in [0.0, 1.0].",
    )
    parser.add_argument(
        "--noise-rates",
        type=str,
        default=None,
        help="Comma-separated noise rates (e.g. '0.0,0.2,0.4'); applies to Condition A when --condition all.",
    )
    parser.add_argument(
        "--noise-seed",
        type=int,
        default=42,
        help="Deterministic seed for tool degradation noise.",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Deterministic seed for benchmark shuffling and stratified selection.",
    )
    parser.add_argument(
        "--roa-dropout-rate",
        type=float,
        default=None,
        help="Optional explicit RPKI ROA dropout override.",
    )
    parser.add_argument(
        "--stratified-limit",
        "--max-incidents",
        "--limit",
        dest="max_incidents",
        type=int,
        default=None,
        help="Deterministic category-stratified cap across alerted categories (e.g. 30).",
    )
    parser.add_argument(
        "--incidents",
        type=str,
        default=None,
        help="Optional comma-separated incident IDs to evaluate (e.g. routellm-107,routellm-229).",
    )
    parser.add_argument(
        "--merge-inputs",
        nargs="+",
        type=Path,
        default=None,
        help="Merge existing ablation sweep JSON files instead of executing live runs.",
    )
    parser.add_argument(
        "--extract-primary",
        type=Path,
        default=None,
        help="Optional primary full sweep JSON from which to extract the matched first_principles__noise_0.00 subset during --merge-inputs.",
    )
    parser.add_argument(
        "--topology",
        choices=("enterprise_edge", "tier2_transit"),
        default="enterprise_edge",
    )
    parser.add_argument(
        "--batfish-mode",
        choices=("L1", "L2", "L1+L2"),
        default="L1+L2",
    )
    parser.add_argument("--batfish-host", type=str, default="127.0.0.1")
    parser.add_argument("--batfish-port", type=int, default=9996)
    parser.add_argument("--concurrency", type=int, default=4)
    parser.add_argument("--base-url", type=str, default="http://127.0.0.1:18020/v1")
    parser.add_argument("--model", type=str, default="qwen3.8-27b")
    parser.add_argument("--timeout", type=float, default=300.0)
    parser.add_argument("--max-repair", type=int, default=REPAIR_BUDGET)
    parser.add_argument(
        "--out",
        type=Path,
        default=REPO_ROOT / "results" / "local_vllm_sweep_results.json",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.merge_inputs:
        input_payloads = [
            json.loads(Path(p).read_text(encoding="utf-8")) for p in args.merge_inputs
        ]
        primary_payload = (
            json.loads(args.extract_primary.read_text(encoding="utf-8"))
            if args.extract_primary is not None
            else None
        )
        merged = merge_ablation_payloads(
            input_payloads,
            primary_payload=primary_payload,
        )
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(merged, indent=2), encoding="utf-8")
        print(
            f"Merged {len(merged['runs'])} ablation runs (n={merged['stratified_limit']} matched incidents) to {args.out}",
            flush=True,
        )
        return 0

    alerted_pairs, gating_stats = gate_benchmark_envelopes(
        seed=args.seed, fdr_alpha=FDR_ALPHA
    )
    inc_filter = args.incidents.split(",") if args.incidents else None
    selected_pairs = select_incident_slice(
        alerted_pairs,
        max_incidents=args.max_incidents,
        incident_ids=inc_filter,
    )
    if not selected_pairs:
        raise RuntimeError("No alerted incidents matched selection criteria.")

    selected_by_category = {
        cat: sum(
            1 for inc, _ in selected_pairs if str(inc["ground_truth_label"]) == cat
        )
        for cat in CATEGORIES
    }
    print(
        f"CNetPipeline(fdr_alpha={FDR_ALPHA}) gated {gating_stats['n_alerted']}/"
        f"{gating_stats['total_incidents']} incidents; selected {len(selected_pairs)} "
        f"for sweep (topology={args.topology}, batfish={args.batfish_mode}, "
        f"by_category={selected_by_category}).",
        flush=True,
    )

    client = LocalVLLMClient(
        base_url=args.base_url,
        model=args.model,
        timeout=args.timeout,
        max_concurrency=args.concurrency,
    )
    schedule = _build_run_schedule(
        args.condition, args.conditions, args.noise_rate, args.noise_rates
    )

    runs: list[dict[str, Any]] = []
    for cond, nr in schedule:
        run_res = run_condition_sweep(
            selected_pairs,
            client=client,
            condition=cond,
            noise_rate=nr,
            noise_seed=args.noise_seed,
            roa_dropout_rate=args.roa_dropout_rate,
            topology=args.topology,
            batfish_mode=args.batfish_mode,
            batfish_host=args.batfish_host,
            batfish_port=args.batfish_port,
            max_repair=args.max_repair,
            concurrency=args.concurrency,
        )
        runs.append(run_res)

    payload: dict[str, Any] = {
        "schema_version": "route_aegis_vllm_sweep_v2",
        "model": args.model,
        "base_url": args.base_url,
        "topology": args.topology,
        "batfish_mode": args.batfish_mode,
        "max_repair": args.max_repair,
        "selection_seed": args.seed,
        "stratified_limit": args.max_incidents,
        "cnet_gating": gating_stats,
        "selected_incident_ids": [str(inc["incident_id"]) for inc, _ in selected_pairs],
        "selected_by_category": selected_by_category,
        "runs": runs,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"Saved sweep results to {args.out}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
