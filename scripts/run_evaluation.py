"""End-to-end evaluation runner for RouteAegis.

Drives the RouteLLM 232-incident benchmark and real RIPE RIS ``rrc00`` + CAIDA
multi-epoch drift evaluation across both research streams:

  * **CNet conformal gating (CS 3001).** Materializes each RouteLLM incident
    into a :class:`~core.schema.BGPUpdate`, computes behavioral non-conformity
    scores ``S_t`` (embedding -> scorer), calibrates via Quarantined Adaptive
    Conformal Inference, gates with Benjamini-Hochberg FDR control at
    ``fdr_alpha = 0.01``, and emits :class:`~core.schema.AlertEnvelope`.

  * **Multi-epoch real-MRT conformal drift (CS 3001).** Runs
    :func:`~cnet_engine.drift.run_drift_evaluation` across three real RIPE RIS
    ``rrc00`` epochs (``2024 -> 2025 -> 2026``) paired with contemporaneous
    CAIDA ``as-rel2`` graphs, comparing a frozen static cutoff against open-loop
    and closed-loop Quarantined ACI.

  * **Agentic triage & Batfish verification (AI 4015).** Executes
    :class:`~agentic_triage.agent.TriageAgent.triage` strictly with an active
    LLM backend (``--use-local-vllm``, ``--live``, or an injected ``llm_chat_fn``)
    or ingests finalized live sweep/benchmark artifacts from ``results/*.json``.
    Zero deterministic fallback or synthetic stress arms are used.

Evaluates RQ1 (attribution fidelity), RQ2 (self-repair convergence), RQ3
(blast-radius minimization), and RQ4 (metered token & tool efficiency), and
writes structured outputs to ``results/full_scale_evaluation_report.{json,md}``.
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

# --------------------------------------------------------------------------- #
# Import bootstrap — make the monorepo root importable regardless of CWD.
# --------------------------------------------------------------------------- #
_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

import httpx

from agentic_triage.agent import LocalVLLMClient, TriageAgent
from agentic_triage.tools import LookingGlassTool, PeeringDBTool, RPKITool
from agentic_triage.verifier.batfish_verifier import (
    REPAIR_BUDGET,
    VerificationMode,
)
from benchmarks.routellm_232.loader import RouteLLMBenchmark
from cnet_engine.drift import run_drift_evaluation
from cnet_engine.embeddings.gao_rexford import CAIDARelationships
from cnet_engine.pipeline import CNetPipeline
from core.schema import AlertEnvelope

try:  # optional .env loader (never fatal)
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover
    load_dotenv = None  # type: ignore[assignment]

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #
CATEGORIES = [
    "subprefix_hijack",
    "exact_prefix_hijack",
    "route_leak",
    "as_path_poisoning",
    "benign_traffic_engineering",
]
MALICIOUS = [c for c in CATEGORIES if c != "benign_traffic_engineering"]
BENIGN = "benign_traffic_engineering"
FDR_ALPHA = 0.01
TOPOLOGIES = ["enterprise_edge", "tier2_transit"]
TOPO_VENDOR = {"enterprise_edge": "cisco_iosxr", "tier2_transit": "juniper_junos"}
CAIDA_REL_PATH = _REPO_ROOT / "benchmarks" / "data" / "20261101.as-rel2.txt.bz2"
RESULTS_DIR = _REPO_ROOT / "results"
LOCAL_VLLM_URL = "http://127.0.0.1:18020/v1"
LOCAL_VLLM_MODEL = "qwen3.8-27b"


# =========================================================================== #
# CNet pipeline stage
# =========================================================================== #
def run_cnet_pipeline(
    bench: RouteLLMBenchmark, fdr_alpha: float = FDR_ALPHA
) -> dict[str, Any]:
    """Run the Stream 1 ``CNetPipeline`` over shuffled RouteLLM-232."""
    rib = bench.load_rib_baseline()
    incidents, updates = bench.to_shuffled_bgp_updates(seed=42)
    caida = CAIDARelationships.from_file(CAIDA_REL_PATH)
    pipe = CNetPipeline(caida=caida, fdr_alpha=fdr_alpha, window_size=1000)
    pipe.fit_baseline(rib)
    envelopes = pipe.process_batch(
        updates,
        incident_ids=[str(inc["incident_id"]) for inc in incidents],
    )

    raw_scores = [float(env.raw_anomaly_score) for env in envelopes]
    calibrated_p = [float(env.conformal_p_value) for env in envelopes]
    reject_flags = [bool(env.is_alert) for env in envelopes]
    raw_separation = _raw_score_profile(incidents, raw_scores)

    return {
        "incidents": incidents,
        "envelopes": envelopes,
        "raw_scores": raw_scores,
        "calibrated_p": calibrated_p,
        "raw_p_values": calibrated_p,
        "reject_flags": reject_flags,
        "fdr_alpha": fdr_alpha,
        "n_incidents": len(incidents),
        "n_alerts": int(sum(reject_flags)),
        "n_non_alerts": int(len(reject_flags) - sum(reject_flags)),
        "raw_separation": raw_separation,
        "aci_window_size": len(pipe.calibrator),
        "aci_alpha_final": float(pipe.calibrator.alpha),
    }


def _raw_score_profile(
    incidents: Sequence[dict[str, Any]], raw_scores: Sequence[float]
) -> dict[str, dict[str, float]]:
    """Per-category raw ``S_t`` min/mean/max."""
    out: dict[str, dict[str, float]] = {}
    buckets: dict[str, list[float]] = {c: [] for c in CATEGORIES}
    for inc, s in zip(incidents, raw_scores):
        buckets[inc["ground_truth_label"]].append(s)
    for c, vals in buckets.items():
        if vals:
            out[c] = {
                "n": len(vals),
                "min": round(min(vals), 4),
                "mean": round(statistics.mean(vals), 4),
                "max": round(max(vals), 4),
            }
    return out


# =========================================================================== #
# Agentic triage stage (strictly LLM-backed)
# =========================================================================== #
def triage_stream(
    bench: RouteLLMBenchmark,
    envelopes: Sequence[AlertEnvelope],
    incidents: Sequence[dict[str, Any]],
    topology: str,
    *,
    use_live: bool = False,
    provider: str = "groq",
    use_local_vllm: bool = False,
    local_vllm_client: LocalVLLMClient | None = None,
    llm_chat_fn: Callable[[str, str], Any] | None = None,
    verifier_mode: VerificationMode | None = None,
) -> list[dict[str, Any]]:
    """Run ``TriageAgent.triage`` over envelopes for a topology using an active LLM."""
    _ = bench
    if not (
        use_live
        or use_local_vllm
        or local_vllm_client is not None
        or llm_chat_fn is not None
    ):
        raise RuntimeError(
            "triage_stream requires an active LLM backend "
            "(use_live=True, use_local_vllm=True, local_vllm_client, or llm_chat_fn)."
        )

    agent = TriageAgent(
        use_live=use_live,
        provider=provider,
        use_local_vllm=use_local_vllm,
        local_vllm_client=local_vllm_client,
        llm_chat_fn=llm_chat_fn,
        verifier_mode=verifier_mode,
    )
    records: list[dict[str, Any]] = []
    for inc, env in zip(incidents, envelopes):
        diag, _candidate, final = agent.triage(env, topology)
        tel = agent.telemetry
        rec: dict[str, Any] = {
            "incident_id": inc["incident_id"],
            "true_label": inc["ground_truth_label"],
            "is_alert": env.is_alert,
            "predicted": diag.classification if diag else None,
            "confidence": diag.confidence_score if diag else None,
            "zero_token_gated": bool(tel.zero_token_gate),
            "llm_calls": tel.llm_calls,
            "prompt_tokens": tel.prompt_tokens,
            "completion_tokens": tel.completion_tokens,
            "total_tokens": tel.total_llm_tokens(),
            "prompt_tokens_estimated": bool(tel.prompt_tokens_estimated),
            "tool_calls": tel.tool_calls,
            "llm_errors": list(tel.llm_errors),
            "parse_errors": list(tel.parse_errors),
        }

        if env.is_alert and final is not None:
            phase3_iters = agent.last_diagnostics.get("phase3_iterations", [])
            if phase3_iters:
                rec["pass_iterations"] = [int(it["k"]) for it in phase3_iters]
                rec["blast_per_iteration"] = [
                    float(it.get("collateral_blast_radius_pct", 0.0))
                    for it in phase3_iters
                ]
                rec["passed_per_iteration"] = [
                    bool(it.get("passed")) for it in phase3_iters
                ]
                rec["min_pass_k"] = agent.last_diagnostics.get("min_pass_k")
                rec["first_blast_pct"] = float(
                    agent.last_diagnostics.get("first_blast_pct") or 0.0
                )
            else:
                rec["pass_iterations"] = [final.repair_iteration]
                rec["blast_per_iteration"] = [final.collateral_blast_radius_pct]
                rec["passed_per_iteration"] = [final.passed]
                rec["min_pass_k"] = final.repair_iteration if final.passed else None
                rec["first_blast_pct"] = float(final.collateral_blast_radius_pct)
            rec["final_passed"] = final.passed
            rec["final_repair_iteration"] = final.repair_iteration
            rec["final_blast_pct"] = float(final.collateral_blast_radius_pct)
        records.append(rec)
    return records


# =========================================================================== #
# RQ1 — attribution fidelity
# =========================================================================== #
def compute_confusion_matrix(
    y_true: Sequence[str], y_pred: Sequence[str], labels: Sequence[str] = CATEGORIES
) -> dict[str, dict[str, int]]:
    """
    Build a confusion matrix as ``{true_label: {pred_label: count}}``.

    Every label in ``labels`` appears as both a row (true) and a column
    (predicted), zero-filled, so the matrix is a well-defined ``len(labels) x
    len(labels)`` table even for absent classes.
    """
    matrix: dict[str, dict[str, int]] = {t: {p: 0 for p in labels} for t in labels}
    for t, p in zip(y_true, y_pred):
        if t in matrix and p in labels:
            matrix[t][p] += 1
    return matrix


def compute_prf(
    confusion: dict[str, dict[str, int]], labels: Sequence[str] = CATEGORIES
) -> dict[str, Any]:
    """
    Compute per-class precision / recall / F1 from a confusion matrix plus
    macro-averages.
    """
    per: dict[str, dict[str, float]] = {}
    for c in labels:
        tp = confusion.get(c, {}).get(c, 0)
        row_sum = sum(confusion.get(c, {}).values())
        col_sum = sum(confusion.get(t, {}).get(c, 0) for t in labels)
        prec = (tp / col_sum) if col_sum else 0.0
        rec = (tp / row_sum) if row_sum else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
        per[c] = {
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1": round(f1, 4),
            "support": row_sum,
        }

    def _mean(key: str, subset: Sequence[str]) -> float:
        vals = [per[c][key] for c in subset]
        return round(sum(vals) / len(vals), 4) if vals else 0.0

    present = [c for c in labels if per[c]["support"] > 0]
    macro = {
        "precision": _mean("precision", list(labels)),
        "recall": _mean("recall", list(labels)),
        "f1": _mean("f1", list(labels)),
    }
    macro_present = {
        "precision": _mean("precision", present),
        "recall": _mean("recall", present),
        "f1": _mean("f1", present),
    }
    return {
        "per_class": per,
        "macro": macro,
        "macro_present": macro_present,
    }


def rq1_attribution(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Assemble the RQ1 report over the in-scope (alerted) records."""
    in_scope = [r for r in records if r["is_alert"]]
    aligned_true = [r["true_label"] for r in in_scope if r["predicted"] is not None]
    y_pred = [r["predicted"] for r in in_scope if r["predicted"] is not None]
    confusion = compute_confusion_matrix(aligned_true, y_pred)
    prf = compute_prf(confusion)
    n_total = len(in_scope)
    n_pred = len(aligned_true)
    correct = sum(1 for t, p in zip(aligned_true, y_pred) if t == p)
    return {
        "n_in_scope": n_total,
        "n_classified": n_pred,
        "n_unclassified": n_total - n_pred,
        "overall_accuracy": round(correct / n_total, 4) if n_total else 0.0,
        "confusion_matrix": confusion,
        "per_class": prf["per_class"],
        "macro_f1": prf["macro"]["f1"],
        "macro_precision": prf["macro"]["precision"],
        "macro_recall": prf["macro"]["recall"],
        "macro_f1_present_classes": prf["macro_present"]["f1"],
        "macro_precision_present_classes": prf["macro_present"]["precision"],
        "macro_recall_present_classes": prf["macro_present"]["recall"],
    }


# =========================================================================== #
# RQ2 — self-repair convergence
# =========================================================================== #
def compute_pass_rate(
    min_pass_ks: Sequence[int | None], max_k: int = REPAIR_BUDGET
) -> dict[str, float]:
    """
    ``PassRate(k)`` for ``k = 0..max_k``.

    ``PassRate(k)`` is the fraction of incidents whose mitigation was certified
    at repair iteration ``<= k``. ``min_pass_k == None`` counts as a failure at
    every ``k``.
    """
    total = len(min_pass_ks)
    out: dict[str, float] = {}
    for k in range(max_k + 1):
        if total == 0:
            out[f"k={k}"] = 0.0
            continue
        passed = sum(1 for m in min_pass_ks if m is not None and m <= k)
        out[f"k={k}"] = round(passed / total, 4)
    return out


def rq2_self_repair(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Assemble the RQ2 report over alerted records with a verification trail."""
    with_trail = [r for r in records if r["is_alert"] and "min_pass_k" in r]
    min_ks = [r["min_pass_k"] for r in with_trail]
    total = len(min_ks)
    pass_rate = compute_pass_rate(min_ks)
    first_pass = sum(1 for m in min_ks if m == 0)
    repaired = sum(1 for m in min_ks if m is not None and m >= 1)
    never_certified = sum(1 for m in min_ks if m is None)
    mean_iter = (
        sum(m for m in min_ks if m is not None) / (total - never_certified)
        if (total - never_certified) > 0
        else 0.0
    )
    return {
        "n": total,
        "pass_rate": pass_rate,
        "first_pass_count": first_pass,
        "repaired_count": repaired,
        "never_certified_count": never_certified,
        "mean_repair_iterations": round(mean_iter, 4),
        "budget": REPAIR_BUDGET,
    }


# =========================================================================== #
# RQ3 — blast-radius minimization
# =========================================================================== #
def compute_blast(records: list[dict[str, Any]]) -> dict[str, float]:
    """
    Mean collateral blast radius before (``k = 0``) vs. after verification + repair.
    """
    with_trail = [r for r in records if r["is_alert"] and "first_blast_pct" in r]
    n = len(with_trail)
    if n == 0:
        return {
            "n": 0,
            "mean_blast_before_pct": 0.0,
            "mean_blast_after_pct": 0.0,
            "reduction_abs_pct": 0.0,
            "reduction_relative_pct": 0.0,
        }
    before = sum(r["first_blast_pct"] for r in with_trail) / n
    after = sum(r["final_blast_pct"] for r in with_trail) / n
    abs_red = before - after
    rel_red = (abs_red / before * 100.0) if before > 0 else 0.0
    return {
        "n": n,
        "mean_blast_before_pct": round(before, 4),
        "mean_blast_after_pct": round(after, 4),
        "reduction_abs_pct": round(abs_red, 4),
        "reduction_relative_pct": round(rel_red, 4),
    }


# =========================================================================== #
# RQ4 — token & compute efficiency
# =========================================================================== #
def compute_token_efficiency(
    n_alerts: int,
    n_total: int,
    tool_calls_per_alert: int,
    per_call_prompt_tokens: float,
    per_call_completion_tokens: float,
) -> dict[str, Any]:
    """
    Compute event-gated vs. continuous-streaming token and tool-call savings.
    """
    n_non_alerts = n_total - n_alerts

    gated_tool = n_alerts * tool_calls_per_alert
    continuous_tool = n_total * tool_calls_per_alert

    gated_prompt = n_alerts * per_call_prompt_tokens
    gated_completion = n_alerts * per_call_completion_tokens
    continuous_prompt = n_total * per_call_prompt_tokens
    continuous_completion = n_total * per_call_completion_tokens

    gated_total = gated_prompt + gated_completion
    continuous_total = continuous_prompt + continuous_completion

    token_savings = (
        (1.0 - gated_total / continuous_total) * 100.0 if continuous_total else 0.0
    )
    tool_savings = (
        (1.0 - gated_tool / continuous_tool) * 100.0 if continuous_tool else 0.0
    )
    return {
        "n_total": n_total,
        "n_alerts": n_alerts,
        "n_non_alerts": n_non_alerts,
        "tool_calls_per_alert": tool_calls_per_alert,
        "per_call_prompt_tokens": round(per_call_prompt_tokens, 2),
        "per_call_completion_tokens": round(per_call_completion_tokens, 2),
        "event_gated": {
            "prompt_tokens": round(gated_prompt, 2),
            "completion_tokens": round(gated_completion, 2),
            "total_llm_tokens": round(gated_total, 2),
            "tool_calls": gated_tool,
        },
        "continuous_baseline": {
            "prompt_tokens": round(continuous_prompt, 2),
            "completion_tokens": round(continuous_completion, 2),
            "total_llm_tokens": round(continuous_total, 2),
            "tool_calls": continuous_tool,
        },
        "token_savings_pct": round(token_savings, 4),
        "tool_call_savings_pct": round(tool_savings, 4),
        "zero_token_gated_count": n_non_alerts,
    }


# =========================================================================== #
# Live LLM connectivity probes
# =========================================================================== #
def _load_env() -> None:
    if load_dotenv is not None:
        env_file = _REPO_ROOT / ".env"
        if env_file.exists():
            load_dotenv(env_file)


def _llm_post(
    url: str, headers: dict[str, str], payload: dict[str, Any], timeout: float
) -> tuple[dict[str, Any] | None, str | None, float]:
    """POST a chat completion; return ``(data, error, latency)``."""
    t0 = time.time()
    try:
        with httpx.Client(timeout=timeout) as client:
            resp = client.post(url, json=payload, headers=headers)
        latency = time.time() - t0
        if resp.status_code != 200:
            return None, f"HTTP {resp.status_code}: {resp.text[:200]}", latency
        return resp.json(), None, latency
    except Exception as exc:  # noqa: BLE001
        return None, repr(exc), time.time() - t0


def live_llm_probe(timeout: float = 45.0) -> dict[str, Any]:
    """
    Live cloud LLM connectivity probe (Groq first, then OpenRouter).

    Tries the configured model and alternative candidate slugs so stale ``.env``
    entries do not mask active credentials. Records latency, response excerpt,
    and metered token usage.
    """
    _load_env()
    groq_key = os.environ.get("GROQ_API_KEY", "")
    or_key = os.environ.get("OPENROUTER_API_KEY", "")

    groq_models = [
        os.environ.get("GROQ_MODEL", ""),
        "openai/gpt-oss-20b",
        "meta-llama/llama-3.3-70b-versatile",
    ]
    or_models = [
        os.environ.get("OPENROUTER_MODEL", ""),
        "meta-llama/llama-3.3-70b-instruct",
        "meta-llama/llama-3.1-8b-instruct:free",
    ]

    user = "Reply with the single word: OK"
    results: dict[str, Any] = {"providers": {}, "success": False, "chosen": None}

    if groq_key:
        headers = {
            "Authorization": f"Bearer {groq_key}",
            "Content-Type": "application/json",
        }
        url = "https://api.groq.com/openai/v1/chat/completions"
        errors: list[str] = []
        chosen = None
        for model in [m for m in groq_models if m]:
            payload = {
                "model": model,
                "messages": [{"role": "user", "content": user}],
                "temperature": 0.0,
            }
            data, err, latency = _llm_post(url, headers, payload, timeout)
            if data is not None:
                usage = data.get("usage", {}) or {}
                chosen = {
                    "provider": "groq",
                    "model": model,
                    "latency_s": round(latency, 3),
                    "text": data["choices"][0]["message"]["content"][:120],
                    "prompt_tokens": int(usage.get("prompt_tokens", 0)),
                    "completion_tokens": int(usage.get("completion_tokens", 0)),
                }
                break
            errors.append(f"{model}: {err}")
        results["providers"]["groq"] = chosen or {
            "error": "; ".join(errors) or "no key"
        }
        if chosen:
            results["success"] = True
            results["chosen"] = chosen

    if not results["success"] and or_key:
        headers = {
            "Authorization": f"Bearer {or_key}",
            "Content-Type": "application/json",
            "HTTP-Referer": "https://routeaegis.local",
            "X-Title": "RouteAegis Triage",
        }
        url = "https://openrouter.ai/api/v1/chat/completions"
        errors = []
        chosen = None
        for model in [m for m in or_models if m]:
            payload = {
                "model": model,
                "messages": [{"role": "user", "content": user}],
                "temperature": 0.0,
            }
            data, err, latency = _llm_post(url, headers, payload, timeout)
            if data is not None:
                usage = data.get("usage", {}) or {}
                chosen = {
                    "provider": "openrouter",
                    "model": model,
                    "latency_s": round(latency, 3),
                    "text": data["choices"][0]["message"]["content"][:120],
                    "prompt_tokens": int(usage.get("prompt_tokens", 0)),
                    "completion_tokens": int(usage.get("completion_tokens", 0)),
                }
                break
            errors.append(f"{model}: {err}")
        results["providers"]["openrouter"] = chosen or {
            "error": "; ".join(errors) or "no key"
        }
        if chosen:
            results["success"] = True
            results["chosen"] = chosen

    return results


def _sample_incident_prompt() -> str:
    """Build an oracle-free BGP-incident prompt from grounding tools for live probing."""
    bench = RouteLLMBenchmark()
    incidents = bench.load_all()
    inc = next(
        (i for i in incidents if i["ground_truth_label"] == "route_leak"),
        incidents[0],
    )
    prefix = str(inc["target_prefix"])
    origin = int(inc["announced_origin_as"])
    path = [int(a) for a in inc["as_path"]]
    upstream_peer = next(
        (a for a in reversed(path[:-1]) if a != origin),
        path[-2] if len(path) >= 2 else None,
    )

    rpki = RPKITool().validate(prefix, origin)
    pdb_tool = PeeringDBTool()
    peering = pdb_tool.query(origin, peer_asn=upstream_peer)
    lg = LookingGlassTool().query(prefix, as_path=path)
    edges = [
        {
            "sender_as": path[idx],
            "receiver_as": path[idx - 1],
            "relationship": pdb_tool.relationship_with(path[idx], path[idx - 1]),
        }
        for idx in range(len(path) - 1, 0, -1)
    ]

    payload = {
        "incident_id": inc["incident_id"],
        "target_prefix": prefix,
        "announced_origin_as": origin,
        "as_path": path,
        "collector": inc["collector"],
        "rpki": rpki.model_dump(),
        "peeringdb": peering.model_dump(),
        "as_path_edges_origin_to_collector": edges,
        "looking_glass": lg.model_dump(),
    }
    return (
        "Incident Telemetry & Grounding Facts:\n"
        + json.dumps(payload, indent=2)
        + "\n\nClassify this BGP incident as one of [subprefix_hijack, exact_prefix_hijack, "
        "route_leak, as_path_poisoning, benign_traffic_engineering], give a confidence_score "
        "in [0,1], and a one-paragraph rationale. Return ONLY JSON: "
        '{"classification": ..., "confidence_score": ..., "rationale": ...}.'
    )


def local_vllm_probe(
    base_url: str = LOCAL_VLLM_URL,
    model: str = LOCAL_VLLM_MODEL,
    timeout: float = 90.0,
) -> dict[str, Any]:
    """Probe the locally served OpenAI-compatible vLLM endpoint."""
    out: dict[str, Any] = {
        "base_url": base_url,
        "model": model,
        "success": False,
        "latency_s": None,
        "prompt": None,
        "content": None,
        "reasoning": None,
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "error": None,
    }
    try:
        client = LocalVLLMClient(
            base_url=base_url,
            model=model,
            timeout=timeout,
        )
        prompt = _sample_incident_prompt()
        out["prompt"] = prompt
        t0 = time.time()
        resp = client.chat(
            "You are an expert BGP / RPKI incident-triage NetOps engineer. "
            "Reason from first principles, then return the requested JSON.",
            prompt,
            max_tokens=4096,
        )
        out["latency_s"] = round(time.time() - t0, 3)
        out["content"] = resp["content"]
        out["reasoning"] = resp["reasoning"]
        out["prompt_tokens"] = int(resp.get("prompt_tokens", 0))
        out["completion_tokens"] = int(resp.get("completion_tokens", 0))
        out["success"] = True
    except Exception as exc:  # noqa: BLE001 - report probe failures explicitly
        out["error"] = repr(exc)
    return out


# =========================================================================== #
# Artifact ingestion (MRT stream, Batfish tier ablation, live vLLM sweep)
# =========================================================================== #
def _load_json_if_exists(path: Path | None) -> dict[str, Any] | None:
    if path is None or not path.exists():
        return None
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
        return loaded if isinstance(loaded, dict) else None
    except Exception:  # noqa: BLE001
        return None


def _normalize_vllm_sweep(
    raw: dict[str, Any] | None,
    source_path: Path | None,
) -> tuple[dict[str, Any], dict[str, Any] | None] | None:
    """Normalize a finalized sweep JSON into a summary and primary run."""
    if raw is None:
        return None

    if "runs" not in raw:
        raise ValueError(f"Sweep artifact {source_path} must provide 'runs'.")
    runs_obj = raw["runs"]
    if not isinstance(runs_obj, list):
        raise TypeError(
            f"Sweep artifact {source_path} must provide a list under 'runs'."
        )
    raw_runs: list[dict[str, Any]] = [r for r in runs_obj if isinstance(r, dict)]
    if not raw_runs:
        return None

    schema_version = str(raw.get("schema_version", "route_aegis_vllm_sweep_v2"))
    primary = next(
        (
            r
            for r in raw_runs
            if r.get("condition") == "first_principles"
            and abs(float(r.get("noise_rate", 0.0))) < 1e-9
        ),
        raw_runs[0],
    )

    compact_runs = [
        {k: v for k, v in run.items() if k != "results"} for run in raw_runs
    ]
    summary: dict[str, Any] = {
        "schema_version": schema_version,
        "source_path": str(source_path) if source_path is not None else None,
        "model": raw.get("model", primary.get("model")),
        "cnet_gating": raw.get("cnet_gating"),
        "primary_run_key": primary.get("run_key"),
        "runs": compact_runs,
    }
    for meta_key in (
        "selection_seed",
        "stratified_limit",
        "selected_incident_ids",
        "selected_by_category",
        "matched_incident_ids_verified",
    ):
        if meta_key in raw:
            summary[meta_key] = raw[meta_key]
    return summary, primary


def _records_from_vllm_run(primary_run: dict[str, Any]) -> list[dict[str, Any]]:
    """Convert finalized live sweep incident records into RQ1/RQ2/RQ3 records."""
    raw_results = primary_run.get("results")
    if not isinstance(raw_results, list) or not raw_results:
        raise RuntimeError(
            "Finalized local vLLM sweep primary run contains no per-incident 'results'."
        )
    records: list[dict[str, Any]] = []
    for r in raw_results:
        first_blast = r.get("first_blast_pct")
        final_blast = r.get("final_blast_pct")
        rec: dict[str, Any] = {
            "incident_id": r["incident_id"],
            "true_label": r["true_label"],
            "is_alert": True,
            "predicted": r.get("predicted"),
            "confidence": r.get("confidence"),
            "tool_calls": int(r.get("tool_calls", 0)),
            "prompt_tokens": int(r.get("prompt_tokens", 0)),
            "completion_tokens": int(r.get("completion_tokens", 0)),
            "total_tokens": int(r.get("total_tokens", 0)),
        }
        if r.get("phase3_attempted", True) and first_blast is not None:
            rec["min_pass_k"] = r.get("min_pass_k")
            rec["first_blast_pct"] = float(first_blast)
            rec["final_blast_pct"] = float(
                final_blast if final_blast is not None else first_blast
            )
        records.append(rec)
    return records


# =========================================================================== #
# Orchestration
# =========================================================================== #
def run_evaluation(
    use_live: bool = False,
    *,
    use_local_vllm: bool = False,
    base_url: str = LOCAL_VLLM_URL,
    model: str = LOCAL_VLLM_MODEL,
    llm_chat_fn: Callable[[str, str], Any] | None = None,
    verifier_mode: VerificationMode | None = None,
    topologies: Sequence[str] = TOPOLOGIES,
    max_triage_incidents: int | None = None,
    skip_vllm: bool = False,
    skip_drift: bool = False,
    vllm_sweep_path: Path | None = RESULTS_DIR / "local_vllm_sweep_results.json",
    ablation_sweep_path: Path | None = RESULTS_DIR / "ablation_vllm_sweep_results.json",
) -> dict[str, Any]:
    """Run the end-to-end RouteAegis evaluation and return structured results."""
    bench = RouteLLMBenchmark()
    category_counts = bench.category_counts()

    # ---- Stream 1: CNetPipeline ---- #
    cnet = run_cnet_pipeline(bench, fdr_alpha=FDR_ALPHA)
    incidents = cnet["incidents"]
    envelopes = cnet["envelopes"]

    # ---- Ingest finalized live sweep & benchmark artifacts ---- #
    mrt_bench = _load_json_if_exists(RESULTS_DIR / "mrt_stream_benchmark.json")
    batfish_bench = _load_json_if_exists(RESULTS_DIR / "batfish_tier_benchmark.json")
    dataplane_raw = _load_json_if_exists(
        RESULTS_DIR / "dataplane_full_sweep_results.json"
    )
    dataplane_summary: dict[str, Any] | None = None
    if dataplane_raw is not None:
        dataplane_summary = {
            k: v for k, v in dataplane_raw.items() if k != "incident_trials"
        }
        trials = dataplane_raw.get("incident_trials")
        if isinstance(trials, list):
            dataplane_summary["n_incident_trials"] = len(trials)

    vllm_raw = _load_json_if_exists(vllm_sweep_path)
    normalized_sweep = _normalize_vllm_sweep(vllm_raw, vllm_sweep_path)
    vllm_sweep_summary = normalized_sweep[0] if normalized_sweep is not None else None
    primary_vllm_run = normalized_sweep[1] if normalized_sweep is not None else None

    ablation_raw = _load_json_if_exists(ablation_sweep_path)
    normalized_ablation = _normalize_vllm_sweep(ablation_raw, ablation_sweep_path)
    ablation_sweep_summary = (
        normalized_ablation[0] if normalized_ablation is not None else None
    )

    live_requested = bool(use_live or use_local_vllm or llm_chat_fn is not None)
    if not live_requested and primary_vllm_run is None:
        raise RuntimeError(
            "run_evaluation requires an active LLM mode (use_live=True, "
            "use_local_vllm=True, or llm_chat_fn) or a finalized local vLLM "
            "sweep artifact at --vllm-sweep-path."
        )

    # ---- Stream 2: Live agentic execution OR finalized live sweep ingestion ---- #
    rq2_results: dict[str, Any] = {}
    rq3_results: dict[str, Any] = {}
    per_topo: dict[str, Any] = {}

    if live_requested:
        eval_topos = list(topologies) if topologies else ["enterprise_edge"]
        if max_triage_incidents is not None and max_triage_incidents > 0:
            eval_incidents = incidents[:max_triage_incidents]
            eval_envelopes = envelopes[:max_triage_incidents]
        else:
            eval_incidents = incidents
            eval_envelopes = envelopes

        local_client = (
            LocalVLLMClient(base_url=base_url, model=model) if use_local_vllm else None
        )
        mode_tag = (
            "live_cloud_llm"
            if use_live
            else ("live_local_vllm" if use_local_vllm else "callable_llm")
        )
        topo_records: list[tuple[str, list[dict[str, Any]]]] = []
        for topo in eval_topos:
            recs = triage_stream(
                bench,
                eval_envelopes,
                eval_incidents,
                topo,
                use_live=use_live,
                use_local_vllm=use_local_vllm,
                local_vllm_client=local_client,
                llm_chat_fn=llm_chat_fn,
                verifier_mode=verifier_mode,
            )
            topo_records.append((topo, recs))
            rq2_results[topo] = rq2_self_repair(recs)
            rq3_results[topo] = compute_blast(recs)
            per_topo[topo] = {
                "vendor": TOPO_VENDOR.get(topo, "unknown"),
                "n_in_scope": sum(1 for r in recs if r["is_alert"]),
                "n_zero_token_gated": sum(1 for r in recs if r["zero_token_gated"]),
                "total_tool_calls": sum(r["tool_calls"] for r in recs),
                "total_llm_tokens": sum(
                    r["prompt_tokens"] + r["completion_tokens"] for r in recs
                ),
                "mode": mode_tag,
            }

        primary_recs = topo_records[0][1]
        rq1 = rq1_attribution(primary_recs)
        rq1["source"] = mode_tag
        rq1["invariant_across_topologies"] = all(
            rq1_attribution(recs)["confusion_matrix"] == rq1["confusion_matrix"]
            for _, recs in topo_records
        )

        alerted_recs = [r for r in primary_recs if r["is_alert"]]
        if alerted_recs:
            per_call_prompt = sum(r["prompt_tokens"] for r in alerted_recs) / len(
                alerted_recs
            )
            per_call_completion = sum(
                r["completion_tokens"] for r in alerted_recs
            ) / len(alerted_recs)
            rq4_source = f"{mode_tag}_metered"
            tokens_estimated = any(
                bool(r.get("prompt_tokens_estimated", False)) for r in alerted_recs
            )
        else:
            per_call_prompt = 0.0
            per_call_completion = 0.0
            rq4_source = f"{mode_tag}_no_alerts"
            tokens_estimated = False
        execution_mode = mode_tag
    else:
        assert primary_vllm_run is not None
        sweep_recs = _records_from_vllm_run(primary_vllm_run)
        topo_name = str(primary_vllm_run.get("topology", "enterprise_edge"))
        eval_topos = [topo_name]

        rq1 = rq1_attribution(sweep_recs)
        rq1["source"] = "live_local_vllm_sweep"
        rq1["model"] = primary_vllm_run.get("model")
        rq1["condition"] = primary_vllm_run.get("condition")
        rq1["noise_rate"] = primary_vllm_run.get("noise_rate")
        rq1["error_metrics"] = primary_vllm_run.get("error_metrics")
        rq1["invariant_across_topologies"] = True

        rq2_results[topo_name] = rq2_self_repair(sweep_recs)
        rq3_results[topo_name] = compute_blast(sweep_recs)

        tm = primary_vllm_run.get("token_metrics", {}) or {}
        per_topo[topo_name] = {
            "vendor": TOPO_VENDOR.get(topo_name, "unknown"),
            "n_in_scope": len(sweep_recs),
            "n_zero_token_gated": cnet["n_non_alerts"],
            "total_tool_calls": sum(int(r.get("tool_calls", 0)) for r in sweep_recs),
            "total_llm_tokens": int(tm.get("total_tokens", 0)),
            "mode": "live_local_vllm_sweep",
        }
        per_call_prompt = float(tm.get("mean_prompt_tokens", 0.0))
        per_call_completion = float(tm.get("mean_completion_tokens", 0.0))
        rq4_source = "live_local_vllm_sweep_metered"
        tokens_estimated = bool(tm.get("any_prompt_tokens_estimated", False))
        execution_mode = "vllm_sweep_backed"

    # ---- Connectivity probes ---- #
    if skip_vllm:
        probe: dict[str, Any] = {
            "providers": {},
            "success": False,
            "chosen": None,
            "skipped": True,
        }
        local_probe: dict[str, Any] = {
            "base_url": base_url,
            "model": model,
            "success": False,
            "latency_s": None,
            "prompt": None,
            "content": None,
            "reasoning": None,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "error": "skipped (--skip-vllm)",
        }
    else:
        probe = live_llm_probe()
        local_probe = local_vllm_probe(base_url=base_url, model=model)

    # ---- Real-MRT 3-epoch conformal drift evaluation ---- #
    drift: dict[str, Any] = {} if skip_drift else run_drift_evaluation()

    rq4 = compute_token_efficiency(
        n_alerts=cnet["n_alerts"],
        n_total=cnet["n_incidents"],
        tool_calls_per_alert=3,
        per_call_prompt_tokens=per_call_prompt,
        per_call_completion_tokens=per_call_completion,
    )
    rq4["source"] = rq4_source
    rq4["tokens_estimated"] = tokens_estimated

    result: dict[str, Any] = {
        "meta": {
            "benchmark": "RouteLLM 232-incident suite",
            "n_incidents": cnet["n_incidents"],
            "category_counts": category_counts,
            "fdr_alpha": FDR_ALPHA,
            "topologies": {t: TOPO_VENDOR.get(t, "unknown") for t in eval_topos},
            "execution_mode": execution_mode,
            "use_live": use_live,
            "use_local_vllm": use_local_vllm,
            "skip_vllm": skip_vllm,
            "local_llm": {
                "base_url": base_url,
                "model": model,
                "available": bool(
                    local_probe.get("success")
                    or primary_vllm_run is not None
                    or use_local_vllm
                ),
            },
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        },
        "cnet_pipeline": {
            "n_incidents": cnet["n_incidents"],
            "n_alerts": cnet["n_alerts"],
            "n_non_alerts": cnet["n_non_alerts"],
            "fdr_alpha": cnet["fdr_alpha"],
            "raw_score_separation": cnet["raw_separation"],
            "aci_window_size": cnet["aci_window_size"],
            "aci_alpha_final": round(cnet["aci_alpha_final"], 6),
            "detection": {
                "true_positives": _cnet_tp(cnet, incidents),
                "false_positives": _cnet_fp(cnet, incidents),
                "true_negatives": _cnet_tn(cnet, incidents),
                "false_negatives": _cnet_fn(cnet, incidents),
            },
        },
        "multiepoch_drift": drift,
        "rq1_attribution": rq1,
        "rq2_self_repair": rq2_results,
        "rq3_blast_radius": rq3_results,
        "rq4_token_efficiency": rq4,
        "per_topology_agentic": per_topo,
        "live_llm_probe": probe,
        "local_vllm_probe": local_probe,
    }
    if mrt_bench is not None:
        result["mrt_stream_benchmark"] = mrt_bench
    if batfish_bench is not None:
        result["batfish_tier_benchmark"] = batfish_bench
    if dataplane_summary is not None:
        result["dataplane_full_sweep"] = dataplane_summary
    if vllm_sweep_summary is not None:
        result["local_vllm_sweep"] = vllm_sweep_summary
    if ablation_sweep_summary is not None:
        result["ablation_vllm_sweep"] = ablation_sweep_summary
    return result


def _cnet_tp(cnet: dict[str, Any], incidents: list[dict[str, Any]]) -> int:
    return sum(
        1
        for inc, flag in zip(incidents, cnet["reject_flags"])
        if flag and inc["ground_truth_label"] != BENIGN
    )


def _cnet_fp(cnet: dict[str, Any], incidents: list[dict[str, Any]]) -> int:
    return sum(
        1
        for inc, flag in zip(incidents, cnet["reject_flags"])
        if flag and inc["ground_truth_label"] == BENIGN
    )


def _cnet_tn(cnet: dict[str, Any], incidents: list[dict[str, Any]]) -> int:
    return sum(
        1
        for inc, flag in zip(incidents, cnet["reject_flags"])
        if not flag and inc["ground_truth_label"] == BENIGN
    )


def _cnet_fn(cnet: dict[str, Any], incidents: list[dict[str, Any]]) -> int:
    return sum(
        1
        for inc, flag in zip(incidents, cnet["reject_flags"])
        if not flag and inc["ground_truth_label"] != BENIGN
    )


# =========================================================================== #
# Report rendering (derived solely from measured numbers)
# =========================================================================== #
def _fmt(x: float) -> str:
    return f"{x:.4f}"


def _primary_topo_key(section: dict[str, Any]) -> str:
    if "enterprise_edge" in section:
        return "enterprise_edge"
    return next(iter(section))


def _overall_pass_summary(rq2: dict[str, Any]) -> tuple[float, int]:
    """Return ``(k=max_budget pass rate, never_certified_count)`` for primary topology."""
    if not rq2:
        return 0.0, 0
    primary = rq2[_primary_topo_key(rq2)]
    pass_rate = primary.get("pass_rate", {})
    k_key = f"k={REPAIR_BUDGET}"
    return (
        float(pass_rate.get(k_key, 0.0)),
        int(primary.get("never_certified_count", 0)),
    )


def build_markdown(result: dict[str, Any]) -> str:
    """Render an empirical Markdown report from measured evaluation results."""
    meta = result["meta"]
    cnet = result["cnet_pipeline"]
    rq1 = result["rq1_attribution"]
    rq2 = result["rq2_self_repair"]
    rq3 = result["rq3_blast_radius"]
    rq4 = result["rq4_token_efficiency"]
    probe = result["live_llm_probe"]
    local_probe = result.get("local_vllm_probe", {})
    drift = result.get("multiepoch_drift", {})
    mrt_bench = result.get("mrt_stream_benchmark")
    batfish_bench = result.get("batfish_tier_benchmark")
    dataplane_sweep = result.get("dataplane_full_sweep")
    vllm_sweep = result.get("local_vllm_sweep")
    ablation_sweep = result.get("ablation_vllm_sweep")
    L: list[str] = []

    L.append("# RouteAegis — Full-Scale End-to-End Evaluation Report")
    L.append("")
    L.append(
        f"Evaluation of the RouteLLM {meta['n_incidents']}-incident benchmark "
        "and real RIPE RIS MRT drift stream across the CNet conformal-gating "
        "stream and the Batfish-verified agentic triage stream."
    )
    L.append("")
    rq1_source = rq1.get("source", "unknown")
    exec_mode = meta.get("execution_mode", rq1_source)
    L.append(
        f"*Generated: `{meta['generated_at']}` · execution mode: `{exec_mode}` · "
        f"RQ1 source: `{rq1_source}` · "
        f"local LLM: `{meta.get('local_llm', {}).get('model')}` @ "
        f"`{meta.get('local_llm', {}).get('base_url')}`"
        f"{' (available)' if meta.get('local_llm', {}).get('available') else ' (unavailable/skipped)'}*"
    )
    L.append("")

    # ---- Abstract ----
    det = cnet["detection"]
    n_det_alerts = det["true_positives"] + det["false_positives"]
    emp_fdr = (det["false_positives"] / n_det_alerts) if n_det_alerts else 0.0
    primary_rq3_key = _primary_topo_key(rq3)
    primary_q3 = rq3[primary_rq3_key]
    k3_pass_rate, k3_never_cert = _overall_pass_summary(rq2)

    L.append("## Abstract")
    L.append("")
    L.append(
        f"Passing all **{meta['n_incidents']}** benchmarked incidents through the "
        f"unlabeled-baseline-fitted ``CNetPipeline`` (α = {meta['fdr_alpha']}) yields "
        f"**{cnet['n_alerts']}** alerts and **{cnet['n_non_alerts']}** zero-token-"
        f"gated non-alerts (TP = {det['true_positives']}, FP = {det['false_positives']}, "
        f"TN = {det['true_negatives']}, FN = {det['false_negatives']}, empirical FDR = "
        f"{emp_fdr:.4f}). Under `{rq1_source}`, attribution attains "
        f"**{rq1['macro_f1_present_classes'] * 100:.2f}% macro-F1** "
        f"({rq1['overall_accuracy'] * 100:.2f}% overall accuracy over {rq1['n_in_scope']} alerted incidents). "
        f"Within budget K ≤ {REPAIR_BUDGET}, self-repair certifies **{k3_pass_rate * 100:.1f}%** "
        f"of evaluated incidents on `{primary_rq3_key}` (never-certified = {k3_never_cert}), "
        f"reducing mean collateral blast radius from **{primary_q3['mean_blast_before_pct']:.2f}%** to "
        f"**{primary_q3['mean_blast_after_pct']:.2f}%**. Event gating yields "
        f"**{rq4['token_savings_pct']:.1f}%** metered token savings (and "
        f"**{rq4['tool_call_savings_pct']:.1f}%** tool-call savings) relative to continuous streaming."
    )
    L.append("")

    # ---- 1. Experimental setup ----
    L.append("## 1. Experimental Setup")
    L.append("")
    L.append(
        f"The evaluation corpus is the **RouteLLM {meta['n_incidents']}-incident** "
        "suite (shuffled deterministically with seed 42), spanning five categories:"
    )
    L.append("")
    L.append("| Category | Count | Regime |")
    L.append("|---|---:|---|")
    for cat, n in meta["category_counts"].items():
        regime = "malicious (alert)" if cat != BENIGN else "benign (non-alert)"
        L.append(f"| `{cat}` | {n} | {regime} |")
    L.append("")
    topo_desc = ", ".join(
        f"**`{t}`** ({v})" for t, v in meta.get("topologies", {}).items()
    )
    L.append(
        f"Digital-twin topology scope: {topo_desc}. The CNet gate "
        f"uses ``fdr_alpha = {meta['fdr_alpha']}`` with an ACI window size of "
        f"{cnet['aci_window_size']} updates fitted solely on unlabeled `rib_baseline.json`."
    )
    L.append("")

    # ---- 2. CNet pipeline ----
    L.append("## 2. CNet Conformal-Gating Stage (CS 3001)")
    L.append("")
    L.append(
        "Each incident ``i`` is materialized into a `BGPUpdate`, scored against the "
        "unlabeled RIB baseline via CAIDA-grounded Gao–Rexford / AS embeddings, calibrated "
        "with online Quarantined Adaptive Conformal Inference, and controlled by Benjamini-Hochberg at "
        f"α = {meta['fdr_alpha']}."
    )
    L.append("")
    L.append(
        f"Table 1. Detection outcome of the CNet gate (``α = {meta['fdr_alpha']}``)."
    )
    L.append("")
    L.append("| Metric | Value |")
    L.append("|---|---:|")
    L.append(f"| Incidents processed | {cnet['n_incidents']} |")
    L.append(f"| Alerts emitted (BH-rejected) | {cnet['n_alerts']} |")
    L.append(f"| Zero-token non-alerts | {cnet['n_non_alerts']} |")
    L.append(f"| True positives | {det['true_positives']} |")
    L.append(f"| False positives | {det['false_positives']} |")
    L.append(f"| True negatives | {det['true_negatives']} |")
    L.append(f"| False negatives | {det['false_negatives']} |")
    L.append(f"| Empirical FDR | {_fmt(emp_fdr)} |")
    L.append(f"| ACI window size (final) | {cnet['aci_window_size']} |")
    L.append(f"| ACI α_t (final) | {_fmt(cnet['aci_alpha_final'])} |")
    L.append("")
    L.append("Table 2. Raw behavioral non-conformity score ``S_t`` per category.")
    L.append("")
    L.append("| Category | n | ``min(S_t)`` | ``mean(S_t)`` | ``max(S_t)`` |")
    L.append("|---|---:|---:|---:|---:|")
    for cat in CATEGORIES:
        s = cnet["raw_score_separation"].get(cat)
        if s:
            L.append(
                f"| `{cat}` | {s['n']} | {_fmt(s['min'])} | {_fmt(s['mean'])} | {_fmt(s['max'])} |"
            )
    L.append("")
    rl_stats = cnet["raw_score_separation"].get("route_leak")
    be_stats = cnet["raw_score_separation"].get(BENIGN)
    if rl_stats and be_stats:
        rl_mean = float(rl_stats["mean"])
        be_mean = float(be_stats["mean"])
        margin = rl_mean - be_mean
        L.append(
            "**Gao--Rexford Separation.** Incorporating hierarchical CAIDA commercial-relationship "
            "constraints (RFC 7908) yields measured mean scores of "
            f"$S_t = {rl_mean:.4f}$ for ``route_leak`` vs. $S_t = {be_mean:.4f}$ for "
            f"``{BENIGN}`` (empirical mean margin $\\Delta = {margin:.4f}$)."
        )
        L.append("")

    # ---- 2a. Multi-epoch real-MRT conformal drift ----
    L.append(
        "### 2a. Multi-Epoch Real-MRT Conformal Drift — Q-ACI vs. Frozen Static Cutoff (CS 3001)"
    )
    L.append("")
    if drift:
        d_thresh = float(drift.get("static_threshold", 0.0))
        target_fdr = float(drift.get("target_fdr", FDR_ALPHA))
        aci_max_fdr = float(drift.get("aci_max_fdr", 0.0))
        aci_closed_max_fdr = drift.get("aci_closed_max_fdr")
        static_max_fdr = float(drift.get("static_max_fdr", 0.0))
        static_fdr_degrades = static_max_fdr > target_fdr
        aci_fdr_holds = aci_max_fdr <= target_fdr
        aci_q_trace = drift.get("aci_q_t_trace") or [
            round(float(e.get("final_q_t", 0.0)), 4) for e in drift.get("aci", [])
        ]
        st_fdrs = [float(e["empirical_fdr"]) for e in drift["static"]]
        closed_note = (
            f" and Closed-Loop Q-ACI bounds max FDR at **{float(aci_closed_max_fdr):.4f}**"
            if aci_closed_max_fdr is not None
            else ""
        )
        L.append(
            f"Evaluated on real RIPE RIS ``rrc00`` MRT streams paired with contemporaneous "
            f"CAIDA ``as-rel2`` topologies (``{drift.get('data_source', 'ripe_ris_rrc00_mrt')}``), "
            f"a frozen static cutoff (``D_thresh = {d_thresh:.4f}``) exhibits empirical FDR "
            f"progression {', '.join(f'{v:.4f}' for v in st_fdrs)}, whereas Open-Loop Q-ACI "
            f"limits max FDR to **{aci_max_fdr:.4f}**{closed_note} against target **{target_fdr}**."
        )
        L.append("")
        L.append(
            f"Table 2b. Multi-epoch real-MRT empirical FDR (seed `{drift['seed']}`, window "
            f"`{drift['window_size']}`, adaptation rate `{drift['adaptation_rate']}`)."
        )
        L.append("")
        L.append("| Epoch | Regime | Method | n_discovered | FP | TP | Empirical FDR |")
        L.append("|---|---|---|---:|---:|---:|---:|")
        closed_list = drift.get("aci_closed_loop", [])
        for idx, (st, ac) in enumerate(zip(drift["static"], drift["aci"])):
            ep_id = st.get("epoch", "")
            regime = st.get("label") or ep_id
            L.append(
                f"| {ep_id} | {regime} | static cutoff | {st['n_discovered']} | "
                f"{st.get('fp', 0)} | {st.get('tp', 0)} | **{st['empirical_fdr']:.4f}** |"
            )
            L.append(
                f"| {ep_id} | {regime} | Q-ACI (open-loop) | {ac['n_discovered']} | "
                f"{ac.get('fp', 0)} | {ac.get('tp', 0)} | **{ac['empirical_fdr']:.4f}** |"
            )
            if idx < len(closed_list):
                cl = closed_list[idx]
                L.append(
                    f"| {ep_id} | {regime} | Q-ACI (closed-loop) | {cl['n_discovered']} | "
                    f"{cl.get('fp', 0)} | {cl.get('tp', 0)} | **{cl['empirical_fdr']:.4f}** |"
                )
        L.append("")
        closed_hl = (
            f" Closed-Loop Q-ACI max FDR = **{float(aci_closed_max_fdr):.4f}**;"
            if aci_closed_max_fdr is not None
            else ""
        )
        L.append(
            f"**Headline.** Static max FDR = **{static_max_fdr:.4f}** "
            f"({'degrades' if static_fdr_degrades else 'holds'}); "
            f"Q-ACI max FDR = **{aci_max_fdr:.4f}** "
            f"({'holds <= target' if aci_fdr_holds else 'exceeds target'});"
            f"{closed_hl} quantile trace = {aci_q_trace}."
        )
        L.append("")
    else:
        L.append(
            "Multi-epoch real-MRT drift evaluation was skipped (`skip_drift=True`)."
        )
        L.append("")

    # ---- 2b. MRT 100k stream & multi-year CAIDA drift ----
    if isinstance(mrt_bench, dict):
        L.append("### 2b. Continuous MRT Stream & Multi-Year CAIDA Drift Benchmark")
        L.append("")
        caida_asns = mrt_bench.get("caida_asns", 0)
        caida_edges = mrt_bench.get("caida_edges", 0)
        L.append(
            f"Evaluated against the live CAIDA graph ({caida_asns:,} ASNs, {caida_edges:,} edges):"
        )
        L.append("")
        agg = mrt_bench.get("multiyear_drift", {}).get("aggregate", {})
        if isinstance(agg, dict) and agg:
            L.append("| Method | TP | FP | FN | Precision | Recall | FDR | F1 |")
            L.append("|---|---:|---:|---:|---:|---:|---:|---:|")
            for method, stats in agg.items():
                if isinstance(stats, dict):
                    L.append(
                        f"| `{method}` | {stats.get('tp', 0)} | {stats.get('fp', 0)} | "
                        f"{stats.get('fn', 0)} | {stats.get('precision', 0.0):.4f} | "
                        f"{stats.get('recall', 0.0):.4f} | {stats.get('fdr', 0.0):.4f} | "
                        f"{stats.get('f1', 0.0):.4f} |"
                    )
            L.append("")
        c100k = mrt_bench.get("continuous_100k_stream", {})
        if isinstance(c100k, dict) and c100k:
            L.append(
                f"Continuous MRT stream: **{c100k.get('total_updates_streamed', 0):,}** updates at "
                f"**{c100k.get('eval_throughput_ups', 0.0):,.1f}** announcements/sec "
                f"(mean score = {c100k.get('score_mean', 0.0):.4f})."
            )
            L.append("")

    # ---- 3. RQ1 ----
    cm = rq1["confusion_matrix"]
    L.append("## 3. RQ1 — Attribution Fidelity")
    L.append("")
    L.append(
        f"Attribution is evaluated over **{rq1['n_in_scope']}** in-scope alerted incidents "
        f"(source: `{rq1_source}`; {cnet['n_non_alerts']} non-alerts remain dormant at the zero-token boundary)."
    )
    L.append("")
    L.append(
        "Table 3. Five-class confusion matrix (rows = ground truth, columns = predicted)."
    )
    L.append("")
    header = "| **True \\ Pred** | " + " | ".join(f"`{c}`" for c in CATEGORIES) + " |"
    L.append(header)
    L.append("|" + "---:|" * (len(CATEGORIES) + 1))
    for t in CATEGORIES:
        row = [str(cm[t][p]) for p in CATEGORIES]
        L.append(f"| `{t}` | " + " | ".join(row) + " |")
    L.append("")
    L.append("Table 4. Per-class and macro-averaged precision / recall / F1.")
    L.append("")
    L.append("| Class | Precision | Recall | F1 | Support |")
    L.append("|---|---:|---:|---:|---:|")
    for c in CATEGORIES:
        m = rq1["per_class"][c]
        L.append(
            f"| `{c}` | {_fmt(m['precision'])} | {_fmt(m['recall'])} | {_fmt(m['f1'])} | {m['support']} |"
        )
    L.append(
        f"| **Macro (all 5)** | {_fmt(rq1['macro_precision'])} | {_fmt(rq1['macro_recall'])} | "
        f"**{_fmt(rq1['macro_f1'])}** | — |"
    )
    L.append(
        f"| **Macro (present classes)** | {_fmt(rq1['macro_precision_present_classes'])} | "
        f"{_fmt(rq1['macro_recall_present_classes'])} | **{_fmt(rq1['macro_f1_present_classes'])}** | "
        f"{rq1['n_in_scope']} |"
    )
    L.append("")
    target_status = (
        "meeting/exceeding the 90% target"
        if rq1["macro_f1_present_classes"] >= 0.90
        else "below the 90% target"
    )
    unclassified_note = (
        f" ({rq1['n_unclassified']} unclassified / LLM-or-parse failures counted against accuracy)"
        if rq1.get("n_unclassified", 0) > 0
        else ""
    )
    L.append(
        f"**Discussion.** Under `{rq1_source}`, overall attribution accuracy is "
        f"**{rq1['overall_accuracy'] * 100:.2f}%** across {rq1['n_in_scope']} in-scope alerts"
        f"{unclassified_note}, and macro-F1 over present classes is "
        f"**{rq1['macro_f1_present_classes'] * 100:.2f}%** ({target_status})."
    )
    L.append("")

    def _vllm_runs_table_lines(runs: list[dict[str, Any]]) -> list[str]:
        rows: list[str] = [
            "| Run Key | Condition | Noise | n | Acc | Macro-F1 (present) | Pass@k=0 | Pass@k=1 | Pass@k=2 | Pass@k<=3 | Never Cert | Blast Before→After (%) | Mean Tokens | Mean / p95 Latency (s) | Errors (LLM/Parse) |",
            "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|",
        ]
        for run in runs:
            rm = run.get("repair_metrics") or {}
            tm = run.get("token_metrics") or {}
            em = run.get("error_metrics") or {}
            ls = run.get("latency_stats") or {}
            p0 = (
                f"{float(rm['pass_rate_k0']) * 100:.1f}%"
                if "pass_rate_k0" in rm
                else "—"
            )
            p1 = (
                f"{float(rm['pass_rate_k1']) * 100:.1f}%"
                if "pass_rate_k1" in rm
                else "—"
            )
            p2 = (
                f"{float(rm['pass_rate_k2']) * 100:.1f}%"
                if "pass_rate_k2" in rm
                else "—"
            )
            p3 = (
                f"{float(rm['pass_rate_k3']) * 100:.1f}%"
                if "pass_rate_k3" in rm
                else "—"
            )
            nc = str(rm.get("uncertified_total_count", "—"))
            blast = (
                f"{float(rm['mean_first_blast_pct']):.2f}→{float(rm['mean_final_blast_pct']):.2f}"
                if "mean_first_blast_pct" in rm and "mean_final_blast_pct" in rm
                else "—"
            )
            mean_tok = f"{float(tm.get('mean_total_tokens', 0.0)):,.1f}"
            lat = (
                f"{float(ls.get('mean', 0.0)):.2f} / {float(ls.get('p95', 0.0)):.2f}"
                if ls
                else "—"
            )
            errs = f"{em.get('total_llm_errors', 0)}/{em.get('total_parse_errors', 0)}"
            rows.append(
                f"| `{run.get('run_key')}` | `{run.get('condition')}` | "
                f"{float(run.get('noise_rate', 0.0)):.2f} | {run.get('n_processed', 0)} | "
                f"{float(run.get('overall_accuracy', 0.0)) * 100:.2f}% | "
                f"{float(run.get('macro_f1_present', 0.0)) * 100:.2f}% | "
                f"{p0} | {p1} | {p2} | {p3} | {nc} | {blast} | {mean_tok} | {lat} | {errs} |"
            )
        return rows

    if isinstance(vllm_sweep, dict) and vllm_sweep.get("runs"):
        L.append("### 3b. Live Local-vLLM Primary Full Sweep")
        L.append("")
        L.extend(_vllm_runs_table_lines(vllm_sweep["runs"]))
        L.append("")
        for run in vllm_sweep["runs"]:
            tm = run.get("token_metrics") or {}
            ls = run.get("latency_stats") or {}
            if tm or ls:
                L.append(
                    f"- `{run.get('run_key')}` totals: prompt={tm.get('prompt_tokens_total', 0):,} · "
                    f"completion={tm.get('completion_tokens_total', 0):,} · "
                    f"total={tm.get('total_tokens', 0):,} tokens · "
                    f"wall={float(ls.get('total_wall_time_s', 0.0)):.1f}s."
                )
        L.append("")

    if isinstance(ablation_sweep, dict) and ablation_sweep.get("runs"):
        L.append(
            "### 3c. Matched Stratified Ablation (Conditions A/B/C & Tool-Noise Sweep)"
        )
        L.append("")
        ab_n = ablation_sweep.get("stratified_limit") or len(
            ablation_sweep.get("selected_incident_ids") or []
        )
        L.append(
            f"Evaluated over the exact matched stratified subset (`n = {ab_n}`, "
            f"seed `{ablation_sweep.get('selection_seed', 42)}`, "
            f"by_category={ablation_sweep.get('selected_by_category')})."
        )
        L.append("")
        L.extend(_vllm_runs_table_lines(ablation_sweep["runs"]))
        L.append("")

    # ---- 4. RQ2 ----
    L.append("## 4. RQ2 — Self-Repair Convergence")
    L.append("")
    L.append(
        "``PassRate(k)`` is the fraction of awakened incidents whose mitigation is "
        "certified by Batfish invariant ``V(C_0 ⊕ ΔC_k)`` at repair iteration ``k`` "
        f"(budget ``K ≤ {REPAIR_BUDGET}``)."
    )
    L.append("")
    L.append("Table 5. ``PassRate(k)`` across evaluated topologies.")
    L.append("")
    L.append(
        "| Topology | Vendor | k=0 | k=1 | k=2 | k=3 | Mean iters | Never certified |"
    )
    L.append("|---|---|---:|---:|---:|---:|---:|---:|")
    for topo, r in rq2.items():
        pr = r["pass_rate"]
        vendor = TOPO_VENDOR.get(topo, "unknown")
        L.append(
            f"| `{topo}` | `{vendor}` | {pr['k=0'] * 100:.1f}% | {pr['k=1'] * 100:.1f}% | "
            f"{pr['k=2'] * 100:.1f}% | {pr['k=3'] * 100:.1f}% | "
            f"{r['mean_repair_iterations']:.2f} | {r['never_certified_count']} |"
        )
    L.append("")
    primary_rq2_key = _primary_topo_key(rq2)
    p2 = rq2[primary_rq2_key]
    L.append(
        f"**Discussion.** On `{primary_rq2_key}`, initial unverified synthesis (`k = 0`) certifies "
        f"**{p2['pass_rate']['k=0'] * 100:.1f}%**, rising under Batfish reflection to "
        f"**{p2['pass_rate']['k=1'] * 100:.1f}%** at `k = 1` and "
        f"**{p2['pass_rate'][f'k={REPAIR_BUDGET}'] * 100:.1f}%** by `k = {REPAIR_BUDGET}` "
        f"(mean iterations = {p2['mean_repair_iterations']:.2f}, never-certified = {p2['never_certified_count']})."
    )
    L.append("")

    # ---- 5. RQ3 ----
    L.append("## 5. RQ3 — Blast-Radius Minimization")
    L.append("")
    L.append(
        "The collateral blast radius is the percentage of *legitimate* prefixes "
        "blackholed by a candidate policy before (``k = 0``) vs. after verification/repair."
    )
    L.append("")
    L.append("Table 6. Mean collateral blast radius (before → after) by topology.")
    L.append("")
    L.append(
        "| Topology | Vendor | Before (%) | After (%) | Abs. reduction | Rel. reduction |"
    )
    L.append("|---|---|---:|---:|---:|---:|")
    for topo, b in rq3.items():
        vendor = TOPO_VENDOR.get(topo, "unknown")
        L.append(
            f"| `{topo}` | `{vendor}` | {b['mean_blast_before_pct']:.2f} | "
            f"{b['mean_blast_after_pct']:.2f} | {b['reduction_abs_pct']:.2f} | "
            f"{b['reduction_relative_pct']:.1f}% |"
        )
    L.append("")
    L.append(
        f"**Discussion.** On `{primary_rq3_key}`, initial synthesis incurs "
        f"**{primary_q3['mean_blast_before_pct']:.2f}%** mean collateral blast radius at `k = 0`, "
        f"dropping to **{primary_q3['mean_blast_after_pct']:.2f}%** post-repair "
        f"(relative reduction = **{primary_q3['reduction_relative_pct']:.1f}%**)."
    )
    L.append("")

    # ---- 5b. Batfish L1 / L2 / L1+L2 ablation ----
    if isinstance(batfish_bench, dict) and isinstance(batfish_bench.get("modes"), dict):
        L.append("### 5b. Batfish L1 / L2 / L1+L2 Pre-Filter Ablation")
        L.append("")
        L.append(
            f"Evaluated over **{batfish_bench.get('total_cases', 0)}** hand-crafted cases:"
        )
        L.append("")
        L.append(
            "| Mode | Accuracy | Defect F1 | Subtle Semantic Catch | Loop Catch | L1 Prune | Mean ms | p95 ms |"
        )
        L.append("|---|---:|---:|---:|---:|---:|---:|---:|")
        for mode_name, mstats in batfish_bench["modes"].items():
            if isinstance(mstats, dict):
                L.append(
                    f"| `{mode_name}` | {mstats.get('accuracy', 0.0) * 100:.1f}% | "
                    f"{mstats.get('defect_f1', 0.0):.4f} | "
                    f"{mstats.get('subtle_semantic_catch_rate', 0.0) * 100:.1f}% | "
                    f"{mstats.get('loop_inducing_catch_rate', 0.0) * 100:.1f}% | "
                    f"{mstats.get('l1_prefilter_prune_fraction', 0.0) * 100:.1f}% | "
                    f"{mstats.get('latency_ms_mean', 0.0):.2f} | "
                    f"{mstats.get('latency_ms_p95', 0.0):.2f} |"
                )
        L.append("")

    # ---- 5c. Policy-driven Containerlab + FRR data-plane sweep ----
    if isinstance(dataplane_sweep, dict) and isinstance(
        dataplane_sweep.get("aggregate_statistics"), dict
    ):
        dp_meta = dataplane_sweep.get("metadata", {}) or {}
        dp_agg = dataplane_sweep["aggregate_statistics"]
        dp_overall = dp_agg.get("overall", {}) or {}
        dp_by_cat = dp_agg.get("by_category", {}) or {}
        L.append("### 5c. Policy-Driven Containerlab + FRR Data-Plane Sweep")
        L.append("")
        L.append(
            f"Platform: `{dp_meta.get('platform', 'Containerlab / FRR')}` — "
            f"**{dp_overall.get('total_incidents', 0)}** Batfish-certified policies evaluated "
            f"(**{dp_overall.get('total_skipped_uncertified', 0)}** Batfish-rejected/blocked out of "
            f"{dp_overall.get('total_alerted_incidents', 0)} alerted): "
            f"rogue route withdrawn = **{dp_overall.get('overall_withdrawal_pct', 0.0):.2f}%** "
            f"({dp_overall.get('total_withdrawn', 0)}/{dp_overall.get('total_incidents', 0)}), "
            f"sibling preserved = **{dp_overall.get('overall_legitimate_sibling_preserved_pct', 0.0):.1f}%**, "
            f"customer preserved = **{dp_overall.get('overall_customer_preserved_pct', 0.0):.1f}%**, "
            f"mean convergence = **{dp_overall.get('mean_withdrawal_ms', 0.0):.2f} ms** "
            f"(p95 = {dp_overall.get('p95_withdrawal_ms', 0.0):.2f} ms), "
            f"carrier flaps = **{dp_overall.get('total_flaps', 0)}**."
        )
        L.append("")
        if dp_by_cat:
            L.append(
                "| Category | Evaluated | Skipped (Batfish) | Withdrawn (%) | Sibling OK (%) | Customer OK (%) | Mean ms | p95 ms | Flaps |"
            )
            L.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
            for cat_name in CATEGORIES:
                cs = dp_by_cat.get(cat_name)
                if isinstance(cs, dict):
                    L.append(
                        f"| `{cat_name}` | {cs.get('count', 0)} | "
                        f"{cs.get('skipped_uncertified_count', 0)} | "
                        f"{cs.get('withdrawn_pct', 0.0):.2f}% | "
                        f"{cs.get('legitimate_sibling_preserved_pct', 0.0):.1f}% | "
                        f"{cs.get('customer_preserved_pct', 0.0):.1f}% | "
                        f"{cs.get('mean_withdrawal_ms', 0.0):.2f} | "
                        f"{cs.get('p95_withdrawal_ms', 0.0):.2f} | "
                        f"{cs.get('total_flaps', 0)} |"
                    )
            L.append("")

    # ---- 6. RQ4 ----
    L.append("## 6. RQ4 — Token & Compute Efficiency")
    L.append("")
    ev = rq4["event_gated"]
    cont = rq4["continuous_baseline"]
    rq4_src = rq4.get("source", "metered")
    L.append("Table 7. Event-gated wakeup vs. continuous-streaming baseline.")
    L.append("")
    L.append("| Metric | Event-Gated (RouteAegis) | Continuous Baseline | Savings |")
    L.append("|---|---:|---:|---:|")
    L.append(f"| Awakened incidents | {rq4['n_alerts']} | {rq4['n_total']} | — |")
    L.append(f"| Zero-token gated (benign) | {rq4['zero_token_gated_count']} | 0 | — |")
    L.append(
        f"| Prompt tokens | {ev['prompt_tokens']:,.0f} | {cont['prompt_tokens']:,.0f} | {rq4['token_savings_pct']:.1f}% |"
    )
    L.append(
        f"| Completion tokens | {ev['completion_tokens']:,.0f} | {cont['completion_tokens']:,.0f} | {rq4['token_savings_pct']:.1f}% |"
    )
    L.append(
        f"| Total LLM tokens | {ev['total_llm_tokens']:,.0f} | {cont['total_llm_tokens']:,.0f} | **{rq4['token_savings_pct']:.1f}%** |"
    )
    L.append(
        f"| Tool calls | {ev['tool_calls']} | {cont['tool_calls']} | {rq4['tool_call_savings_pct']:.1f}% |"
    )
    L.append("")
    L.append(
        f"Per-call token accounting (source: `{rq4_src}`, estimated={rq4.get('tokens_estimated', False)}): "
        f"**{rq4['per_call_prompt_tokens']:,.1f}** prompt + **{rq4['per_call_completion_tokens']:,.1f}** "
        f"completion tokens/alert across {rq4['n_alerts']} awakened alerts (with {rq4['zero_token_gated_count']} "
        f"benign updates suppressed at zero cost), saving **{rq4['tool_call_savings_pct']:.1f}%** of tool calls "
        f"and **{rq4['token_savings_pct']:.1f}%** of metered LLM tokens."
    )
    L.append("")

    # ---- 7. Live cloud probe ----
    L.append("## 7. Live LLM Connectivity Probe")
    L.append("")
    if probe.get("success"):
        ch = probe["chosen"]
        L.append(
            f"Live connectivity **verified** against **{ch['provider']}** "
            f'(`{ch["model"]}`): response *"{ch["text"]}"* in '
            f"**{ch['latency_s']:.2f}s**, using {ch['prompt_tokens']} prompt / "
            f"{ch['completion_tokens']} completion tokens."
        )
    elif probe.get("skipped"):
        L.append("External cloud LLM probe was skipped (`--skip-vllm`).")
    else:
        L.append(
            "External cloud LLM connectivity could not be established (offline environment / "
            "missing credentials)."
        )
    L.append("")
    if probe.get("providers"):
        L.append("<details><summary>Per-provider probe detail</summary>")
        L.append("")
        L.append("```")
        L.append(json.dumps(probe["providers"], indent=2))
        L.append("```")
        L.append("</details>")
        L.append("")

    # ---- 7b. Local vLLM probe ----
    L.append("## 7b. Local vLLM Live Reasoning Probe")
    L.append("")
    if local_probe.get("success"):
        L.append(
            f"Live connectivity **verified** against the locally served "
            f"**{local_probe.get('model')}** at `{local_probe.get('base_url')}` "
            f"via :class:`LocalVLLMClient`: classified in "
            f"**{local_probe.get('latency_s')}s** using "
            f"{local_probe.get('prompt_tokens')} prompt / "
            f"{local_probe.get('completion_tokens')} completion tokens."
        )
        L.append("")
        L.append("**Model classification (content).**")
        L.append("")
        L.append("```json")
        L.append(local_probe.get("content") or "")
        L.append("```")
        L.append("")
    else:
        err = local_probe.get("error")
        L.append(
            f"Local vLLM probe at `{local_probe.get('base_url')}` did not execute live "
            f"during this report pass (`{err}`)."
        )
        L.append("")

    # ---- 8. Conclusion ----
    L.append("## 8. Conclusion")
    L.append("")
    L.append(
        f"Across {meta['n_incidents']} RouteLLM incidents: **Stream 1** gates {cnet['n_alerts']} alerts "
        f"with {cnet['n_non_alerts']} dormant updates (TP={det['true_positives']}, FP={det['false_positives']}, "
        f"FN={det['false_negatives']}, empirical FDR={emp_fdr:.4f}). "
        f"**RQ1** (`{rq1_source}`): **{rq1['macro_f1_present_classes'] * 100:.2f}%** present-class macro-F1 "
        f"and **{rq1['overall_accuracy'] * 100:.2f}%** overall accuracy. "
        f"**RQ2** (`{primary_rq2_key}`): **{k3_pass_rate * 100:.1f}%** certification within K ≤ {REPAIR_BUDGET} "
        f"(never-certified = {k3_never_cert}; PassRate(0)={p2['pass_rate']['k=0'] * 100:.1f}% -> "
        f"PassRate(1)={p2['pass_rate']['k=1'] * 100:.1f}%). "
        f"**RQ3** (`{primary_rq3_key}`): blast radius drops from {primary_q3['mean_blast_before_pct']:.2f}% to "
        f"{primary_q3['mean_blast_after_pct']:.2f}% ({primary_q3['reduction_relative_pct']:.1f}% relative reduction). "
        f"**RQ4** (`{rq4_src}`): **{rq4['token_savings_pct']:.1f}%** token savings and "
        f"**{rq4['tool_call_savings_pct']:.1f}%** tool-call savings."
    )
    L.append("")
    return "\n".join(L)


def write_reports(
    result: dict[str, Any], out_dir: Path = RESULTS_DIR
) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "full_scale_evaluation_report.json"
    md_path = out_dir / "full_scale_evaluation_report.md"
    json_path.write_text(
        json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    md_path.write_text(build_markdown(result), encoding="utf-8")
    return json_path, md_path


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="RouteAegis end-to-end evaluation runner."
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="Run live cloud LLM (Groq/OpenRouter) during triage_stream.",
    )
    parser.add_argument(
        "--use-local-vllm",
        action="store_true",
        help="Run live local vLLM during triage_stream using --base-url and --model.",
    )
    parser.add_argument(
        "--base-url",
        type=str,
        default=LOCAL_VLLM_URL,
        help="OpenAI-compatible local vLLM base URL.",
    )
    parser.add_argument(
        "--model",
        type=str,
        default=LOCAL_VLLM_MODEL,
        help="Local vLLM model identifier.",
    )
    parser.add_argument(
        "--topologies",
        type=str,
        default=",".join(TOPOLOGIES),
        help="Comma-separated topologies to evaluate when running live triage.",
    )
    parser.add_argument(
        "--max-triage-incidents",
        type=int,
        default=None,
        help="Optional cap on incidents evaluated in live triage mode.",
    )
    parser.add_argument(
        "--skip-vllm",
        "--skip-probes",
        dest="skip_vllm",
        action="store_true",
        help="Skip live LLM connectivity probes.",
    )
    parser.add_argument(
        "--vllm-sweep-path",
        type=str,
        default=str(RESULTS_DIR / "local_vllm_sweep_results.json"),
        help="Path to finalized local vLLM sweep JSON, or 'none' to disable.",
    )
    parser.add_argument(
        "--ablation-sweep-path",
        type=str,
        default=str(RESULTS_DIR / "ablation_vllm_sweep_results.json"),
        help="Path to finalized matched ablation vLLM sweep JSON, or 'none' to disable.",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=RESULTS_DIR,
        help="Directory for full_scale_evaluation_report.{json,md}.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    sweep_path: Path | None = (
        None
        if str(args.vllm_sweep_path).strip().lower() == "none"
        else Path(args.vllm_sweep_path)
    )
    ablation_path: Path | None = (
        None
        if str(args.ablation_sweep_path).strip().lower() == "none"
        else Path(args.ablation_sweep_path)
    )
    topos = [t.strip() for t in str(args.topologies).split(",") if t.strip()]
    print("=== RouteAegis Full-Scale Evaluation ===")
    t0 = time.time()
    result = run_evaluation(
        use_live=args.live,
        use_local_vllm=args.use_local_vllm,
        base_url=args.base_url,
        model=args.model,
        topologies=topos or TOPOLOGIES,
        max_triage_incidents=args.max_triage_incidents,
        skip_vllm=args.skip_vllm,
        vllm_sweep_path=sweep_path,
        ablation_sweep_path=ablation_path,
    )
    json_path, md_path = write_reports(result, out_dir=args.out_dir)
    print(f"runtime: {time.time() - t0:.1f}s")
    det = result["cnet_pipeline"]["detection"]
    print(
        f"CNet: {result['cnet_pipeline']['n_incidents']} incidents -> "
        f"{result['cnet_pipeline']['n_alerts']} alerts "
        f"(TP={det['true_positives']} FP={det['false_positives']} "
        f"TN={det['true_negatives']} FN={det['false_negatives']})"
    )
    drift = result["multiepoch_drift"]
    if drift:
        st = [round(float(e["empirical_fdr"]), 4) for e in drift["static"]]
        ac = [round(float(e["empirical_fdr"]), 4) for e in drift["aci"]]
        cl = [
            round(float(e["empirical_fdr"]), 4)
            for e in drift.get("aci_closed_loop", [])
        ]
        print(
            f"Multi-epoch real-MRT drift: static FDR {st}  Q-ACI FDR {ac}  "
            f"Closed-Loop Q-ACI FDR {cl}  "
            f"(static_max={drift['static_max_fdr']:.4f}, aci_max={drift['aci_max_fdr']:.4f})"
        )
    rq1 = result["rq1_attribution"]
    print(
        f"RQ1 ({rq1.get('source')}): acc={rq1['overall_accuracy']:.4f} "
        f"macro-F1={rq1['macro_f1']:.4f} macro-F1(present)={rq1['macro_f1_present_classes']:.4f}"
    )
    primary_key = _primary_topo_key(result["rq2_self_repair"])
    pr = result["rq2_self_repair"][primary_key]["pass_rate"]
    print(f"RQ2 ({primary_key}): {pr}")
    bq3 = result["rq3_blast_radius"][primary_key]
    print(
        f"RQ3 ({primary_key}): before={bq3['mean_blast_before_pct']}% "
        f"after={bq3['mean_blast_after_pct']}%"
    )
    rq4 = result["rq4_token_efficiency"]
    print(
        f"RQ4 ({rq4.get('source')}): token savings={rq4['token_savings_pct']:.1f}% "
        f"tool savings={rq4['tool_call_savings_pct']:.1f}% "
        f"per_call={rq4['per_call_prompt_tokens']}+{rq4['per_call_completion_tokens']}"
    )
    print(f"Live probe: success={result['live_llm_probe'].get('success')}")
    lp = result["local_vllm_probe"]
    print(
        f"Local vLLM probe: success={lp.get('success')} latency={lp.get('latency_s')}s "
        f"tokens={lp.get('prompt_tokens')}+{lp.get('completion_tokens')}"
        + (f" error={lp.get('error')}" if lp.get("error") else "")
    )
    print(f"wrote: {json_path}")
    print(f"wrote: {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
