#!/usr/bin/env python3
"""Evaluate SieveBGP / cnet_engine on 4 real RIPE RIS incidents and evasive stress tests.

Part 1 — Genuine Historical RIPE RIS ``rrc00`` BGP Incidents (ZERO synthetic attacks):
  1. ``route53_2018`` (Apr 24, 2018 — Amazon Route 53 / AS10297 hijack)
  2. ``google_mainone_2018`` (Nov 12, 2018 — MainOne AS37282 / AS4809 Google leak)
  3. ``verizon_cloudflare_2019`` (Jun 24, 2019 — Allegheny AS396531 / Verizon AS701 leak)
  4. ``rostelecom_2020`` (Apr 1, 2020 — Rostelecom AS12389 / Rascom AS20764 hijack)

  Evaluates all 6 streaming methods (``quarantined_aci``, ``naive_aci``,
  ``static_conformal``, ``gaussian_4sigma``, ``isolation_forest``, ``lof``)
  with ``W=1000, alpha=0.01, gamma=0.05`` strictly on pre-incident warmup data
  with zero attack leakage, reporting recall, background alert rate (churn),
  churn suppression, precision, F1, AUPRC, TTD (updates & BGP seconds),
  component activation breakdowns, and binned time-series traces.

Part 2 — Evasive / Subtle Attack & Imperfect-Verifier Stress Tests (5 seeds):
  1. Evasive Attack A: Valley-free authorized-origin subprefix / path-diversion
     hijack (``v_origin=0, v_valley=0, v_loop=0``), comparing ``use_embedding=True``
     vs ``use_embedding=False``.
  2. Evasive Attack B: Stealthy valley-free 1-hop transit detour + prepending
     invariance check (``v_origin=0, v_valley=0, v_loop=0``).
  3. Imperfect External Verifier Stress Test: Combined Drift + 500-Burst scenario
     with false-negative verifier error rate ``eta in {0.00, 0.02, 0.05, 0.10, 0.25, 0.50}``.

Writes complete structured JSON output to ``results/sievebgp_real_incidents.json``.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import random
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import average_precision_score
from sklearn.neighbors import LocalOutlierFactor

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from cnet_engine.conformal.adaptive_conformal import (
    QuarantinedAdaptiveConformalCalibrator,
)
from cnet_engine.drift import (
    SIX_METHODS,
    _compute_binary_metrics,
    _qaci_alert,
    _record_outcome,
    _synthesize_caida_attack_update,
)
from cnet_engine.embeddings.as_embedder import ASEmbedder
from cnet_engine.embeddings.gao_rexford import validate_valley_free
from cnet_engine.scoring.scorer import NonConformityScorer, ScoreBreakdown
from cnet_engine.telemetry.mrt_reader import (
    CAIDARelationships,
    collapse_consecutive_prepends,
    has_non_contiguous_loop,
    stream_mrt_updates,
)
from core.schema import BGPUpdate

DATA_DIR = _REPO_ROOT / "benchmarks" / "data"
INCIDENTS_DIR = DATA_DIR / "incidents_real"
DEFAULT_OUTPUT_PATH = _REPO_ROOT / "results" / "sievebgp_real_incidents.json"

WINDOW_SIZE = 1000
TARGET_ALPHA = 0.01
GAMMA = 0.05
CAL_TAIL_SIZE = 10_000
FIVE_SEEDS: tuple[int, ...] = (101, 202, 303, 404, 505)
VERIFIER_ETAS: tuple[float, ...] = (0.00, 0.02, 0.05, 0.10, 0.25, 0.50)

_ROUTE53_NET21 = ipaddress.IPv4Network("205.251.192.0/21")


@dataclass(frozen=True)
class SliceSpec:
    """Slice of a single RIPE RIS MRT file (in announcement index coordinates)."""

    filename: str
    start_idx: int = 0
    end_idx: int | None = None


@dataclass(frozen=True)
class RealIncidentSpec:
    """Configuration and ground-truth predicate for one historical BGP incident."""

    key: str
    title: str
    date_utc: str
    incident_type: str
    caida_file: str
    warmup_files: tuple[str, ...]
    eval_slices: tuple[SliceSpec, ...]
    bin_size: int
    ground_truth_rule_str: str
    is_attack: Callable[[BGPUpdate], bool]


def _is_route53_attack(upd: BGPUpdate) -> bool:
    if upd.origin_as != 10297 or ":" in upd.prefix:
        return False
    try:
        net = ipaddress.IPv4Network(upd.prefix, strict=False)
    except ValueError:
        return False
    return net.subnet_of(_ROUTE53_NET21)


def _is_google_mainone_attack(upd: BGPUpdate) -> bool:
    return 37282 in upd.as_path and 15169 in upd.as_path


def _is_verizon_cloudflare_attack(upd: BGPUpdate) -> bool:
    return 396531 in upd.as_path and 701 in upd.as_path


def _is_rostelecom_attack(upd: BGPUpdate) -> bool:
    return upd.origin_as == 12389 and 20764 in upd.as_path


REAL_INCIDENT_SPECS: tuple[RealIncidentSpec, ...] = (
    RealIncidentSpec(
        key="route53_2018",
        title="Amazon Route 53 / MyEtherWallet BGP Hijack (eNet AS10297)",
        date_utc="2018-04-24",
        incident_type="origin_hijack",
        caida_file="20180401.as-rel2.txt.bz2",
        warmup_files=(
            "updates.20180424.1050.gz",
            "updates.20180424.1055.gz",
            "updates.20180424.1100.gz",
        ),
        eval_slices=(
            SliceSpec("updates.20180424.1105.gz"),
            SliceSpec("updates.20180424.1110.gz"),
        ),
        bin_size=200,
        ground_truth_rule_str="origin_as == 10297 and prefix in 205.251.192.0/21",
        is_attack=_is_route53_attack,
    ),
    RealIncidentSpec(
        key="google_mainone_2018",
        title="MainOne AS37282 / China Telecom AS4809 Google Route Leak",
        date_utc="2018-11-12",
        incident_type="route_leak",
        caida_file="20181101.as-rel2.txt.bz2",
        warmup_files=(
            "updates.20181112.2100.gz",
            "updates.20181112.2105.gz",
        ),
        eval_slices=(
            SliceSpec("updates.20181112.2110.gz"),
            SliceSpec("updates.20181112.2115.gz"),
            SliceSpec("updates.20181112.2120.gz"),
        ),
        bin_size=500,
        ground_truth_rule_str="37282 in as_path and 15169 in as_path",
        is_attack=_is_google_mainone_attack,
    ),
    RealIncidentSpec(
        key="verizon_cloudflare_2019",
        title="Allegheny AS396531 / Verizon AS701 BGP Route Leak",
        date_utc="2019-06-24",
        incident_type="route_leak",
        caida_file="20190601.as-rel2.txt.bz2",
        warmup_files=(
            "updates.20190624.1020.gz",
            "updates.20190624.1025.gz",
        ),
        eval_slices=(
            SliceSpec("updates.20190624.1030.gz", start_idx=85_000, end_idx=None),
            SliceSpec("updates.20190624.1035.gz", start_idx=0, end_idx=30_000),
        ),
        bin_size=500,
        ground_truth_rule_str="396531 in as_path and 701 in as_path",
        is_attack=_is_verizon_cloudflare_attack,
    ),
    RealIncidentSpec(
        key="rostelecom_2020",
        title="Rostelecom AS12389 Global Origin Hijack via Rascom AS20764",
        date_utc="2020-04-01",
        incident_type="origin_hijack",
        caida_file="20200401.as-rel2.txt.bz2",
        warmup_files=(
            "updates.20200401.1910.gz",
            "updates.20200401.1915.gz",
            "updates.20200401.1920.gz",
        ),
        eval_slices=(
            SliceSpec("updates.20200401.1925.gz", start_idx=93_460, end_idx=213_460),
        ),
        bin_size=500,
        ground_truth_rule_str="origin_as == 12389 and 20764 in as_path",
        is_attack=_is_rostelecom_attack,
    ),
)


def _safe_auprc(y_true: np.ndarray, cont_scores: np.ndarray) -> float:
    """Compute exact Average Precision (AUPRC) safely on finite scores."""
    if int(np.sum(y_true)) == 0 or int(np.sum(y_true)) == len(y_true):
        return 0.0
    clean = np.nan_to_num(cont_scores, nan=0.0, posinf=1e6, neginf=-1e6)
    return float(average_precision_score(y_true, clean))


def _load_slice_updates(
    inc_dir: Path,
    slice_spec: SliceSpec,
) -> list[BGPUpdate]:
    """Stream announcement slice ``[start_idx:end_idx]`` from an MRT dump."""
    path = inc_dir / slice_spec.filename
    out: list[BGPUpdate] = []
    for idx, upd in enumerate(
        stream_mrt_updates(path, collector="rrc00", include_withdrawals=False)
    ):
        if slice_spec.end_idx is not None and idx >= slice_spec.end_idx:
            break
        if idx >= slice_spec.start_idx:
            out.append(upd)
    return out


def _inspect_route53_warmup_coverage(warmup: Sequence[BGPUpdate]) -> dict[str, Any]:
    """Record exact 205.251.192.0/21, /23 supernet, and /24 coverage in Route53 warmup."""
    exact_slash21 = 0
    exact_slash24 = 0
    supernet_prefixes: dict[str, int] = {}
    origins_seen: set[int] = set()
    for upd in warmup:
        if ":" in upd.prefix:
            continue
        try:
            net = ipaddress.IPv4Network(upd.prefix, strict=False)
        except ValueError:
            continue
        if net.overlaps(_ROUTE53_NET21):
            if upd.origin_as is not None:
                origins_seen.add(int(upd.origin_as))
            if net == _ROUTE53_NET21:
                exact_slash21 += 1
            elif net.prefixlen == 24:
                exact_slash24 += 1
            else:
                supernet_prefixes[upd.prefix] = supernet_prefixes.get(upd.prefix, 0) + 1
    return {
        "target_supernet": str(_ROUTE53_NET21),
        "exact_slash21_count": exact_slash21,
        "exact_slash24_count": exact_slash24,
        "overlapping_supernets": supernet_prefixes,
        "total_overlapping_announcements": (
            exact_slash21 + exact_slash24 + sum(supernet_prefixes.values())
        ),
        "origins_seen_in_warmup": sorted(origins_seen),
    }


def _component_summary(bds: Sequence[ScoreBreakdown]) -> dict[str, Any]:
    """Summarize ``d_shift``, structural violation fractions, and composite score."""
    if not bds:
        return {
            "count": 0,
            "mean_d_shift": 0.0,
            "frac_v_origin": 0.0,
            "frac_v_valley": 0.0,
            "frac_v_loop": 0.0,
            "frac_zero_structural": 0.0,
            "mean_score": 0.0,
        }
    d_arr = np.array([b.d_shift for b in bds], dtype=np.float64)
    vo_arr = np.array([b.v_origin for b in bds], dtype=np.float64)
    vv_arr = np.array([b.v_valley for b in bds], dtype=np.float64)
    vl_arr = np.array([b.v_loop for b in bds], dtype=np.float64)
    s_arr = np.array([b.score for b in bds], dtype=np.float64)
    zero_struct = np.mean((vo_arr == 0.0) & (vv_arr == 0.0) & (vl_arr == 0.0))
    return {
        "count": len(bds),
        "mean_d_shift": float(d_arr.mean()),
        "frac_v_origin": float(np.mean(vo_arr > 0.0)),
        "frac_v_valley": float(np.mean(vv_arr > 0.0)),
        "frac_v_loop": float(np.mean(vl_arr > 0.0)),
        "frac_zero_structural": float(zero_struct),
        "mean_score": float(s_arr.mean()),
    }


def evaluate_real_incident(
    spec: RealIncidentSpec,
    *,
    seed: int = 42,
) -> dict[str, Any]:
    """Run all 6 streaming detectors on one genuine RIPE RIS ``rrc00`` incident."""
    t_start = time.perf_counter()
    inc_dir = INCIDENTS_DIR / spec.key
    caida = CAIDARelationships.from_file(inc_dir / spec.caida_file)

    warmup: list[BGPUpdate] = []
    for fname in spec.warmup_files:
        warmup.extend(
            stream_mrt_updates(
                inc_dir / fname, collector="rrc00", include_withdrawals=False
            )
        )
    warmup_attacks = sum(1 for u in warmup if spec.is_attack(u))
    if warmup_attacks != 0:
        raise RuntimeError(
            f"{spec.key}: expected 0 warmup attacks, found {warmup_attacks}"
        )

    eval_updates: list[BGPUpdate] = []
    slice_meta: list[dict[str, Any]] = []
    for sspec in spec.eval_slices:
        part = _load_slice_updates(inc_dir, sspec)
        part_att = sum(1 for u in part if spec.is_attack(u))
        slice_meta.append(
            {
                "file": sspec.filename,
                "start_idx": sspec.start_idx,
                "end_idx": sspec.end_idx,
                "announcements": len(part),
                "attack_announcements": part_att,
            }
        )
        eval_updates.extend(part)

    y_true = np.array(
        [1 if spec.is_attack(u) else 0 for u in eval_updates], dtype=np.int32
    )
    n_eval = len(eval_updates)
    n_att = int(np.sum(y_true))
    if n_att == 0:
        raise RuntimeError(f"{spec.key}: eval slice contains 0 attack announcements")

    fit_end = max(1, len(warmup) - CAL_TAIL_SIZE)
    fit_warm = warmup[:fit_end]
    cal_warm = warmup[fit_end:]

    sc = NonConformityScorer(ASEmbedder(caida=caida), caida=caida)
    sc.fit_baseline(fit_warm)

    cal_bds = [sc.score_components(u) for u in cal_warm]
    cal_scores = np.array([b.score for b in cal_bds], dtype=np.float64)
    cal_feats = np.array(
        [(b.d_shift, b.v_origin, b.v_valley, b.v_loop) for b in cal_bds],
        dtype=np.float64,
    )

    qaci = QuarantinedAdaptiveConformalCalibrator(
        target_alpha=TARGET_ALPHA,
        window_size=WINDOW_SIZE,
        gamma=GAMMA,
    )
    qaci.warm_fill(cal_scores[-WINDOW_SIZE:].tolist())

    naive = QuarantinedAdaptiveConformalCalibrator(
        target_alpha=TARGET_ALPHA,
        window_size=WINDOW_SIZE,
        gamma=GAMMA,
        enable_quarantine=False,
        enable_drift_promotion=False,
    )
    naive.warm_fill(cal_scores[-WINDOW_SIZE:].tolist())

    static_q = float(np.quantile(cal_scores, 1.0 - TARGET_ALPHA))
    gauss_thr = float(
        cal_scores.mean() + 4.0 * max(1e-6, float(cal_scores.std(ddof=1)))
    )
    iso = IsolationForest(contamination=TARGET_ALPHA, random_state=seed).fit(cal_feats)
    lof = LocalOutlierFactor(
        n_neighbors=min(20, max(2, len(cal_feats) - 1)),
        contamination=TARGET_ALPHA,
        novelty=True,
    ).fit(cal_feats)

    test_bds = [sc.score_components(u) for u in eval_updates]
    test_scores = np.array([b.score for b in test_bds], dtype=np.float64)
    test_feats = np.array(
        [(b.d_shift, b.v_origin, b.v_valley, b.v_loop) for b in test_bds],
        dtype=np.float64,
    )
    iso_raw = -iso.score_samples(test_feats)
    lof_raw = -lof.score_samples(test_feats)
    iso_alerts = iso.predict(test_feats) == -1
    lof_alerts = lof.predict(test_feats) == -1

    att_indices = np.flatnonzero(y_true)
    first_att_idx = int(att_indices[0])
    first_att_ts = float(eval_updates[first_att_idx].timestamp)

    counts: dict[str, list[int]] = {m: [0, 0, 0, 0] for m in SIX_METHODS}
    first_tp: dict[str, tuple[int, float] | None] = dict.fromkeys(SIX_METHODS, None)

    qaci_margins = np.empty(n_eval, dtype=np.float64)
    naive_margins = np.empty(n_eval, dtype=np.float64)
    qaci_qt_arr = np.empty(n_eval, dtype=np.float64)
    naive_qt_arr = np.empty(n_eval, dtype=np.float64)
    qaci_alpha_arr = np.empty(n_eval, dtype=np.float64)
    naive_alpha_arr = np.empty(n_eval, dtype=np.float64)
    qaci_al_arr = np.zeros(n_eval, dtype=np.int32)
    naive_al_arr = np.zeros(n_eval, dtype=np.int32)

    for idx, (upd, bd) in enumerate(zip(eval_updates, test_bds)):
        s = float(bd.score)
        is_att = bool(y_true[idx])

        dq = qaci.step(s)
        dn = naive.step(s)
        al_q = _qaci_alert(dq)
        al_n = _qaci_alert(dn)
        q_qt = float(dq["q_t"])
        n_qt = float(dn["q_t"])
        qaci_qt_arr[idx] = q_qt
        naive_qt_arr[idx] = n_qt
        qaci_alpha_arr[idx] = float(dq["alpha_t"])
        naive_alpha_arr[idx] = float(dn["alpha_t"])
        qaci_margins[idx] = s - q_qt if np.isfinite(q_qt) else s
        naive_margins[idx] = s - n_qt if np.isfinite(n_qt) else s
        qaci_al_arr[idx] = 1 if al_q else 0
        naive_al_arr[idx] = 1 if al_n else 0

        decisions = {
            "quarantined_aci": al_q,
            "naive_aci": al_n,
            "static_conformal": bool(s > static_q),
            "gaussian_4sigma": bool(s > gauss_thr),
            "isolation_forest": bool(iso_alerts[idx]),
            "lof": bool(lof_alerts[idx]),
        }
        for method, alerted in decisions.items():
            _record_outcome(counts[method], is_att, alerted)
            if is_att and alerted and first_tp[method] is None:
                first_tp[method] = (idx, float(upd.timestamp))

    cont_score_map: dict[str, np.ndarray] = {
        "quarantined_aci": qaci_margins,
        "naive_aci": naive_margins,
        "static_conformal": test_scores,
        "gaussian_4sigma": test_scores,
        "isolation_forest": iso_raw,
        "lof": lof_raw,
    }

    methods_out: dict[str, dict[str, Any]] = {}
    for method in SIX_METHODS:
        m = _compute_binary_metrics(*counts[method])
        tp_hit = first_tp[method]
        ttd_updates: int | None = None
        ttd_seconds: float | None = None
        if tp_hit is not None:
            ttd_updates = int(tp_hit[0] - first_att_idx)
            ttd_seconds = round(float(tp_hit[1] - first_att_ts), 3)
        bg_alert_rate = float(m["fpr"])
        methods_out[method] = {
            **m,
            "incident_recall": m["recall"],
            "bg_alert_rate": bg_alert_rate,
            "churn_suppression": float(1.0 - bg_alert_rate),
            "auprc": _safe_auprc(y_true, cont_score_map[method]),
            "ttd_updates": ttd_updates,
            "ttd_seconds": ttd_seconds,
        }

    # Component breakdown on real attack vs background announcements
    att_bds = [test_bds[i] for i in att_indices]
    bg_bds = [bd for i, bd in enumerate(test_bds) if y_true[i] == 0]

    # Downsampled binned time-series trace for Fig. 5
    trace: list[dict[str, Any]] = []
    cum_att = 0
    cum_q_tp = 0
    cum_n_tp = 0
    bsz = spec.bin_size
    for bin_idx, start in enumerate(range(0, n_eval, bsz)):
        end = min(n_eval, start + bsz)
        y_bin = y_true[start:end]
        n_bin = end - start
        n_bin_att = int(np.sum(y_bin))
        q_bin_al = qaci_al_arr[start:end]
        n_bin_al = naive_al_arr[start:end]
        q_bin_tp = int(np.sum(q_bin_al & y_bin))
        n_bin_tp = int(np.sum(n_bin_al & y_bin))
        cum_att += n_bin_att
        cum_q_tp += q_bin_tp
        cum_n_tp += n_bin_tp
        trace.append(
            {
                "bin_idx": bin_idx,
                "start_step": start,
                "end_step": end,
                "start_ts": float(eval_updates[start].timestamp),
                "end_ts": float(eval_updates[end - 1].timestamp),
                "n_updates": n_bin,
                "n_attacks": n_bin_att,
                "attack_density": float(n_bin_att / n_bin),
                "mean_score": float(np.mean(test_scores[start:end])),
                "qaci_q_t_mean": float(np.mean(qaci_qt_arr[start:end])),
                "qaci_q_t_end": float(qaci_qt_arr[end - 1]),
                "naive_q_t_mean": float(np.mean(naive_qt_arr[start:end])),
                "naive_q_t_end": float(naive_qt_arr[end - 1]),
                "qaci_alpha_t_end": float(qaci_alpha_arr[end - 1]),
                "naive_alpha_t_end": float(naive_alpha_arr[end - 1]),
                "qaci_bin_recall": float(q_bin_tp / n_bin_att)
                if n_bin_att > 0
                else None,
                "naive_bin_recall": float(n_bin_tp / n_bin_att)
                if n_bin_att > 0
                else None,
                "qaci_cum_recall": float(cum_q_tp / cum_att) if cum_att > 0 else None,
                "naive_cum_recall": float(cum_n_tp / cum_att) if cum_att > 0 else None,
                "qaci_bin_alert_rate": float(np.mean(q_bin_al)),
                "naive_bin_alert_rate": float(np.mean(n_bin_al)),
            }
        )

    out: dict[str, Any] = {
        "incident": spec.key,
        "title": spec.title,
        "date_utc": spec.date_utc,
        "incident_type": spec.incident_type,
        "caida_file": spec.caida_file,
        "caida_asns": caida.num_asns,
        "caida_edges": caida.num_edges,
        "ground_truth_rule": spec.ground_truth_rule_str,
        "params": {
            "window_size": WINDOW_SIZE,
            "alpha": TARGET_ALPHA,
            "gamma": GAMMA,
            "cal_tail_size": len(cal_warm),
        },
        "warmup_files": list(spec.warmup_files),
        "warmup_announcements": len(warmup),
        "fit_announcements": len(fit_warm),
        "cal_announcements": len(cal_warm),
        "warmup_attack_announcements": warmup_attacks,
        "eval_slices": slice_meta,
        "eval_announcements": n_eval,
        "ground_truth_incident_announcements": n_att,
        "first_attack_idx": first_att_idx,
        "first_attack_ts": first_att_ts,
        "static_threshold": static_q,
        "gaussian_4sigma_threshold": gauss_thr,
        "raw_score_auprc": _safe_auprc(y_true, test_scores),
        "qaci_final_clean_window_len": len(qaci),
        "qaci_total_quarantined": qaci.total_quarantined,
        "qaci_total_promoted": qaci.total_promoted_count,
        "attack_component_breakdown": _component_summary(att_bds),
        "background_component_breakdown": _component_summary(bg_bds),
        "methods": methods_out,
        "bin_size": bsz,
        "time_series_trace": trace,
        "elapsed_s": round(time.perf_counter() - t_start, 3),
    }
    if spec.key == "route53_2018":
        out["warmup_prefix_coverage"] = _inspect_route53_warmup_coverage(warmup)
    return out


# ---------------------------------------------------------------------------
# Part 2: Evasive Attacks & Imperfect External Verifier Stress Tests
# ---------------------------------------------------------------------------


def _interleave_stream(
    rng: random.Random,
    benign: Sequence[BGPUpdate],
    attacks: Sequence[BGPUpdate],
) -> list[tuple[BGPUpdate, bool]]:
    """Deterministically interleave *attacks* across *benign* updates."""
    items: list[tuple[BGPUpdate, bool]] = [(u, False) for u in benign]
    positions = sorted(rng.randint(0, len(items)) for _ in range(len(attacks)))
    for offset, (pos, att) in enumerate(zip(positions, attacks)):
        items.insert(pos + offset, (att, True))
    return items


def _build_evasive_a_attacks(
    rng: random.Random,
    caida: CAIDARelationships,
    fit_upds: Sequence[BGPUpdate],
    scorer: NonConformityScorer,
    count: int = 200,
) -> list[BGPUpdate]:
    """Construct valley-free authorized-origin subprefix/path-diversion attacks.

    Every attack keeps the victim's real ``origin_as`` and uses a strictly
    CAIDA valley-free, loop-free AS path differing from the baseline template,
    so ``v_origin == 0, v_valley == 0, v_loop == 0`` holds for every sample.
    """
    candidates = [
        u
        for u in fit_upds
        if u.origin_as is not None
        and u.origin_as in caida.all_asns
        and ":" not in u.prefix
        and int(u.prefix.split("/", 1)[1]) < 24
    ]
    if not candidates:
        raise RuntimeError("No eligible templates for Evasive Attack A")
    rng.shuffle(candidates)

    attacks: list[BGPUpdate] = []
    idx = 0
    attempts = 0
    while len(attacks) < count and attempts < count * 20:
        tmpl = candidates[idx % len(candidates)]
        idx += 1
        attempts += 1
        origin = int(tmpl.origin_as)  # type: ignore[arg-type]
        ip_part, plen_part = tmpl.prefix.split("/", 1)
        plen = int(plen_part)
        sub_pfx = f"{ip_part}/{min(24, plen + 1)}"
        try:
            alt_path = caida.sample_valley_free_path(
                rng, origin_as=origin, min_len=3, max_len=6
            )
        except ValueError:
            continue
        if (
            alt_path == list(tmpl.as_path)
            or has_non_contiguous_loop(alt_path)
            or not validate_valley_free(alt_path, caida).is_valley_free
        ):
            continue
        cand = tmpl.model_copy(
            update={
                "timestamp": tmpl.timestamp + float(len(attacks) + 1),
                "prefix": sub_pfx,
                "as_path": alt_path,
                "peer_asn": alt_path[0],
            }
        )
        bd = scorer.score_components(cand)
        if bd.v_origin == 0.0 and bd.v_valley == 0.0 and bd.v_loop == 0.0:
            attacks.append(cand)
    if len(attacks) < count:
        raise RuntimeError(f"Only generated {len(attacks)}/{count} Evasive A attacks")
    return attacks


def _valley_free_detour_paths(
    as_path: Sequence[int],
    caida: CAIDARelationships,
) -> list[list[int]]:
    """Enumerate valid 1-hop CAIDA valley-free transit detours on *as_path*."""
    collapsed = collapse_consecutive_prepends(as_path)
    if len(collapsed) < 2:
        return []
    path_set = set(collapsed)
    detours: list[list[int]] = []
    for i in range(len(collapsed) - 1):
        recv = collapsed[i]
        sender = collapsed[i + 1]
        direction = caida.edge_direction(sender, recv)
        if direction == "c2p":
            mids = (caida.providers_of(sender) & caida.customers_of(recv)) - path_set
        elif direction == "p2c":
            mids = (caida.customers_of(sender) & caida.providers_of(recv)) - path_set
        else:
            mids = frozenset()
        for mid in list(mids)[:8]:
            cand = [*collapsed[: i + 1], mid, *collapsed[i + 1 :]]
            if not has_non_contiguous_loop(cand) and validate_valley_free(
                cand, caida
            ).is_valley_free:
                detours.append(cand)
    if not detours:
        for cust in list(caida.customers_of(collapsed[0]) - path_set)[:10]:
            cand = [cust, *collapsed]
            if not has_non_contiguous_loop(cand) and validate_valley_free(
                cand, caida
            ).is_valley_free:
                detours.append(cand)
    return detours


def _build_evasive_b_attacks(
    rng: random.Random,
    caida: CAIDARelationships,
    fit_upds: Sequence[BGPUpdate],
    scorer: NonConformityScorer,
    count: int = 200,
) -> list[BGPUpdate]:
    """Construct stealthy valley-free 1-hop transit detours (``v_origin=v_valley=v_loop=0``)."""
    pool = list(fit_upds)
    rng.shuffle(pool)
    attacks: list[BGPUpdate] = []
    idx = 0
    attempts = 0
    while len(attacks) < count and attempts < len(pool) * 5:
        tmpl = pool[idx % len(pool)]
        idx += 1
        attempts += 1
        detours = _valley_free_detour_paths(tmpl.as_path, caida)
        if not detours:
            continue
        detour_path = rng.choice(detours)
        # Optionally apply asymmetric 2x prepending on a non-origin transit hop
        if len(detour_path) >= 3 and rng.random() < 0.5:
            hop_idx = rng.randint(0, len(detour_path) - 2)
            detour_path = [
                *detour_path[: hop_idx + 1],
                detour_path[hop_idx],
                *detour_path[hop_idx + 1 :],
            ]
        cand = tmpl.model_copy(
            update={
                "timestamp": tmpl.timestamp + float(len(attacks) + 1),
                "as_path": detour_path,
                "peer_asn": detour_path[0],
            }
        )
        bd = scorer.score_components(cand)
        if bd.v_origin == 0.0 and bd.v_valley == 0.0 and bd.v_loop == 0.0:
            attacks.append(cand)
    if len(attacks) < count:
        raise RuntimeError(f"Only generated {len(attacks)}/{count} Evasive B attacks")
    return attacks


def _eval_stream_qaci_and_static(
    cal_scores: Sequence[float],
    items: Sequence[tuple[BGPUpdate, bool]],
    scorer: NonConformityScorer,
) -> dict[str, Any]:
    """Evaluate Q-ACI and Static Conformal on an evasion stress-test stream."""
    cal_arr = np.asarray(cal_scores, dtype=np.float64)
    static_q = float(np.quantile(cal_arr, 1.0 - TARGET_ALPHA))
    qaci = QuarantinedAdaptiveConformalCalibrator(
        target_alpha=TARGET_ALPHA,
        window_size=WINDOW_SIZE,
        gamma=GAMMA,
    )
    qaci.warm_fill(cal_arr[-WINDOW_SIZE:].tolist())

    bds = [scorer.score_components(u) for u, _ in items]
    y_true = np.array([1 if is_att else 0 for _, is_att in items], dtype=np.int32)
    raw_scores = np.array([b.score for b in bds], dtype=np.float64)
    q_margins = np.empty(len(items), dtype=np.float64)
    q_counts = [0, 0, 0, 0]
    st_counts = [0, 0, 0, 0]

    for idx, ((_, is_att), bd) in enumerate(zip(items, bds)):
        s = float(bd.score)
        dq = qaci.step(s)
        al_q = _qaci_alert(dq)
        q_t = float(dq["q_t"])
        q_margins[idx] = s - q_t if np.isfinite(q_t) else s
        _record_outcome(q_counts, is_att, al_q)
        _record_outcome(st_counts, is_att, bool(s > static_q))

    benign_d = [b.d_shift for (_, is_att), b in zip(items, bds) if not is_att]
    attack_d = [b.d_shift for (_, is_att), b in zip(items, bds) if is_att]
    q_m = _compute_binary_metrics(*q_counts)
    st_m = _compute_binary_metrics(*st_counts)
    return {
        "d_shift_benign_mean": float(np.mean(benign_d)),
        "d_shift_attack_mean": float(np.mean(attack_d)),
        "qaci_recall": q_m["recall"],
        "qaci_precision": q_m["precision"],
        "qaci_fdr": q_m["fdr"],
        "qaci_fpr": q_m["fpr"],
        "qaci_f1": q_m["f1"],
        "qaci_auprc": _safe_auprc(y_true, q_margins),
        "static_recall": st_m["recall"],
        "static_fpr": st_m["fpr"],
        "static_f1": st_m["f1"],
        "static_auprc": _safe_auprc(y_true, raw_scores),
    }


def _aggregate_seed_dicts(rows: Sequence[dict[str, float]]) -> dict[str, dict[str, float]]:
    """Compute mean and sample std across seeds for numeric metrics."""
    keys = [k for k, v in rows[0].items() if isinstance(v, (int, float))]
    agg: dict[str, dict[str, float]] = {}
    for k in keys:
        vals = np.array([float(r[k]) for r in rows], dtype=np.float64)
        agg[k] = {
            "mean": float(vals.mean()),
            "std": float(vals.std(ddof=1)) if len(vals) > 1 else 0.0,
        }
    return agg


def run_evasive_attacks(
    caida: CAIDARelationships,
    mrt_2026_path: Path,
) -> dict[str, Any]:
    """Run Evasive Attacks A and B across 5 seeds on real 2026 ``rrc00`` updates."""
    all_ann = list(
        stream_mrt_updates(
            mrt_2026_path,
            collector="rrc00",
            max_updates=12_000,
            include_withdrawals=False,
        )
    )
    vf_pool = [
        u
        for u in all_ann
        if validate_valley_free(u.as_path, caida).is_valley_free
        and not has_non_contiguous_loop(u.as_path)
    ]
    if len(vf_pool) < 4000:
        raise RuntimeError(f"Insufficient valley-free pool: {len(vf_pool)}")

    fit_upds = vf_pool[:2000]
    cal_upds = vf_pool[2000:3000]
    test_benign = vf_pool[3000:4000]

    sc_emb = NonConformityScorer(ASEmbedder(caida=caida), caida=caida, use_embedding=True)
    sc_emb.fit_baseline(fit_upds)
    cal_scores_emb = [sc_emb.score_update(u) for u in cal_upds]

    sc_no_emb = NonConformityScorer(
        ASEmbedder(caida=caida), caida=caida, use_embedding=False
    )
    sc_no_emb.fit_baseline(fit_upds)
    cal_scores_no_emb = [sc_no_emb.score_update(u) for u in cal_upds]

    # Verify exact prepend-collapse invariance on baseline paths
    prepend_deltas = []
    for u in fit_upds[:200]:
        if u.as_path:
            prep_u = u.model_copy(update={"as_path": [*u.as_path, u.as_path[-1], u.as_path[-1]]})
            prepend_deltas.append(abs(sc_emb.score_update(prep_u) - sc_emb.score_update(u)))

    ev_a_with_seeds: list[dict[str, Any]] = []
    ev_a_without_seeds: list[dict[str, Any]] = []
    ev_b_seeds: list[dict[str, Any]] = []

    for seed in FIVE_SEEDS:
        rng_a = random.Random(seed)
        att_a = _build_evasive_a_attacks(rng_a, caida, fit_upds, sc_emb, count=200)
        stream_a = _interleave_stream(rng_a, test_benign, att_a)

        res_a_with = _eval_stream_qaci_and_static(cal_scores_emb, stream_a, sc_emb)
        res_a_without = _eval_stream_qaci_and_static(
            cal_scores_no_emb, stream_a, sc_no_emb
        )
        ev_a_with_seeds.append({"seed": seed, **res_a_with})
        ev_a_without_seeds.append({"seed": seed, **res_a_without})

        rng_b = random.Random(seed + 1000)
        att_b = _build_evasive_b_attacks(rng_b, caida, fit_upds, sc_emb, count=200)
        stream_b = _interleave_stream(rng_b, test_benign, att_b)
        res_b = _eval_stream_qaci_and_static(cal_scores_emb, stream_b, sc_emb)
        ev_b_seeds.append({"seed": seed, **res_b})

    return {
        "seeds": list(FIVE_SEEDS),
        "n_fit": len(fit_upds),
        "n_cal": len(cal_upds),
        "n_test_benign": len(test_benign),
        "n_attacks_per_seed": 200,
        "evasive_attack_a_authorized_origin_diversion": {
            "description": (
                "Valley-free authorized-origin subprefix/path-diversion hijack "
                "(v_origin=0, v_valley=0, v_loop=0); only d_shift can signal."
            ),
            "with_embedding": {
                "per_seed": ev_a_with_seeds,
                "summary": _aggregate_seed_dicts(
                    [{k: v for k, v in r.items() if k != "seed"} for r in ev_a_with_seeds]
                ),
            },
            "without_embedding": {
                "per_seed": ev_a_without_seeds,
                "summary": _aggregate_seed_dicts(
                    [
                        {k: v for k, v in r.items() if k != "seed"}
                        for r in ev_a_without_seeds
                    ]
                ),
            },
        },
        "evasive_attack_b_stealthy_transit_detour": {
            "description": (
                "Stealthy valley-free 1-hop transit detour + optional asymmetric "
                "prepending on baseline rrc00 paths (v_origin=0, v_valley=0, v_loop=0)."
            ),
            "pure_consecutive_prepending_max_score_delta": float(max(prepend_deltas)),
            "per_seed": ev_b_seeds,
            "summary": _aggregate_seed_dicts(
                [{k: v for k, v in r.items() if k != "seed"} for r in ev_b_seeds]
            ),
        },
    }


def run_imperfect_verifier_stress_test(
    caida: CAIDARelationships,
    mrt_2026_path: Path,
) -> dict[str, Any]:
    """Measure closed-loop Q-ACI contamination sensitivity across verifier FN rate eta."""
    all_ann = list(
        stream_mrt_updates(
            mrt_2026_path,
            collector="rrc00",
            max_updates=50_000,
            include_withdrawals=False,
        )
    )
    vf_ann = [
        u for u in all_ann if validate_valley_free(u.as_path, caida).is_valley_free
    ]
    u_r1 = [u for u in vf_ann if u.peer_asn == 24482]
    u_r2 = [u for u in vf_ann if u.peer_asn != 24482]
    if len(u_r1) < 400 or len(u_r2) < 1500:
        raise RuntimeError(f"Insufficient regime samples: r1={len(u_r1)}, r2={len(u_r2)}")

    fit_n = min(300, len(u_r1) // 2)
    fit_upds = u_r1[:fit_n]
    cal_upds = u_r1[fit_n:]
    drift_upds = u_r2[:1000]
    post_upds = u_r2[1000:1500]

    sc = NonConformityScorer(ASEmbedder(caida=caida), caida=caida)
    sc.fit_baseline(fit_upds)
    cal_scores = [sc.score_update(u) for u in cal_upds]

    attacker_pool = list(caida.stub_asns[:600])
    attack_kinds = (
        "route_leak",
        "subprefix_hijack",
        "exact_prefix_hijack",
        "as_path_poisoning",
    )

    by_eta: dict[str, Any] = {}
    for eta in VERIFIER_ETAS:
        seed_rows: list[dict[str, Any]] = []
        for seed in FIVE_SEEDS:
            rng = random.Random(seed)
            burst_upds = [
                _synthesize_caida_attack_update(
                    rng,
                    caida,
                    fit_upds[i % len(fit_upds)],
                    attack_kinds[i % len(attack_kinds)],
                    float(i + 1),
                    attacker_pool,
                )
                for i in range(500)
            ]
            probe_upds = [
                _synthesize_caida_attack_update(
                    rng,
                    caida,
                    fit_upds[(150 + i) % len(fit_upds)],
                    attack_kinds[i % len(attack_kinds)],
                    float(1000 + i),
                    attacker_pool,
                )
                for i in range(50)
            ]
            items: list[tuple[BGPUpdate, bool]] = (
                [(u, False) for u in drift_upds]
                + [(u, True) for u in burst_upds]
                + [(u, False) for u in post_upds]
                + [(u, True) for u in probe_upds]
            )
            bds = [sc.score_components(u) for u, _ in items]

            verifier_rng = random.Random(seed + 10_000 + round(eta * 1000))
            qc = QuarantinedAdaptiveConformalCalibrator(
                target_alpha=TARGET_ALPHA,
                window_size=WINDOW_SIZE,
                gamma=GAMMA,
            )
            qc.warmup(cal_scores[-WINDOW_SIZE:])

            stats: dict[str, list[int]] = {
                "overall": [0, 0, 0, 0],
                "burst": [0, 0, 0, 0],
                "probe": [0, 0, 0, 0],
            }
            malicious_admitted = 0
            benign_admitted = 0

            burst_end = len(drift_upds) + len(burst_upds)
            probe_start = burst_end + len(post_upds)
            for idx, ((_, is_att), bd) in enumerate(zip(items, bds)):
                val = float(bd.score)
                alerted = _qaci_alert(qc.step(val))
                if alerted:
                    if not is_att:
                        if (
                            bd.v_origin == 0.0
                            and bd.v_valley == 0.0
                            and bd.v_loop == 0.0
                        ):
                            qc.admit_verified_benign(val, update_alpha=False)
                            benign_admitted += 1
                    else:
                        if verifier_rng.random() < eta:
                            qc.admit_verified_benign(val, update_alpha=False)
                            malicious_admitted += 1
                _record_outcome(stats["overall"], is_att, alerted)
                if len(drift_upds) <= idx < burst_end:
                    _record_outcome(stats["burst"], is_att, alerted)
                elif idx >= probe_start:
                    _record_outcome(stats["probe"], is_att, alerted)

            ov = _compute_binary_metrics(*stats["overall"])
            bu = _compute_binary_metrics(*stats["burst"])
            pr = _compute_binary_metrics(*stats["probe"])
            seed_rows.append(
                {
                    "seed": seed,
                    "burst_recall": bu["recall"],
                    "post_probe_recall": pr["recall"],
                    "overall_fdr": ov["fdr"],
                    "overall_fpr": ov["fpr"],
                    "overall_f1": ov["f1"],
                    "malicious_admitted": float(malicious_admitted),
                    "benign_admitted": float(benign_admitted),
                }
            )

        by_eta[f"{eta:.2f}"] = {
            "eta": eta,
            "per_seed": seed_rows,
            "summary": _aggregate_seed_dicts(
                [{k: v for k, v in r.items() if k != "seed"} for r in seed_rows]
            ),
        }

    return {
        "scenario": "combined_covariate_drift_and_500_burst",
        "seeds": list(FIVE_SEEDS),
        "etas": list(VERIFIER_ETAS),
        "theoretical_tolerance_bound_eta_crit": float(TARGET_ALPHA * WINDOW_SIZE / 500.0),
        "results_by_eta": by_eta,
    }


def run_all(output_path: Path = DEFAULT_OUTPUT_PATH) -> dict[str, Any]:
    """Execute Part 1 (4 real incidents) and Part 2 (evasion + verifier stress)."""
    t0 = time.perf_counter()

    real_incidents: dict[str, Any] = {}
    for spec in REAL_INCIDENT_SPECS:
        print(f"[Part 1] Evaluating real incident: {spec.key} ...", flush=True)
        res = evaluate_real_incident(spec)
        real_incidents[spec.key] = res
        q_m = res["methods"]["quarantined_aci"]
        n_m = res["methods"]["naive_aci"]
        print(
            f"  -> {spec.key} ({res['elapsed_s']}s): eval={res['eval_announcements']}, "
            f"gt_att={res['ground_truth_incident_announcements']} | "
            f"Q-ACI Rec={q_m['incident_recall']:.4f} BgAlert={q_m['bg_alert_rate']:.4f} "
            f"AUPRC={q_m['auprc']:.4f} TTD={q_m['ttd_updates']}upd/{q_m['ttd_seconds']}s | "
            f"Naive Rec={n_m['incident_recall']:.4f} BgAlert={n_m['bg_alert_rate']:.4f}",
            flush=True,
        )

    print("[Part 2] Loading 2026 CAIDA & running evasive + verifier stress tests ...", flush=True)
    caida_2026 = CAIDARelationships.from_file(DATA_DIR / "20261101.as-rel2.txt.bz2")
    mrt_2026 = DATA_DIR / "updates.20261115.1200.gz"
    evasive = run_evasive_attacks(caida_2026, mrt_2026)
    verifier_stress = run_imperfect_verifier_stress_test(caida_2026, mrt_2026)

    report: dict[str, Any] = {
        "benchmark": "sievebgp_real_incidents_and_evasion",
        "params": {
            "window_size": WINDOW_SIZE,
            "alpha": TARGET_ALPHA,
            "gamma": GAMMA,
        },
        "methods": list(SIX_METHODS),
        "total_elapsed_s": round(time.perf_counter() - t0, 3),
        "part1_real_incidents": real_incidents,
        "part2_evasion_and_verifier_stress": {
            "evasive_attacks": evasive,
            "imperfect_verifier_stress": verifier_stress,
        },
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Saved results to {output_path} in {report['total_elapsed_s']}s", flush=True)
    return report


def main() -> None:
    """CLI entrypoint."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT_PATH,
        help="Destination JSON output path.",
    )
    args = parser.parse_args()
    run_all(output_path=args.output)


if __name__ == "__main__":
    main()
