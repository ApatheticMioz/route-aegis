"""Multi-epoch conformal drift evaluation and 6-method baseline benchmarking.

Evaluates RouteAegis's **Quarantined Adaptive Conformal Inference (Q-ACI)**
against five streaming / static baselines:
  1. ``quarantined_aci`` — Q-ACI: strict-FIFO two-sided ACI + two-branch Tukey
     outer-fence quarantine, with optional verified-benign closed-loop admission
  2. ``naive_aci`` — Unquarantined Gibbs & Candes ACI (vulnerable to burst poisoning)
  3. ``static_conformal`` — Frozen ``(1 - alpha)`` baseline split-conformal quantile
  4. ``gaussian_4sigma`` — Parametric Gaussian ``mu + 4 * sigma`` baseline threshold
  5. ``isolation_forest`` — ``sklearn.ensemble.IsolationForest`` fitted on warmup
  6. ``lof`` — ``sklearn.neighbors.LocalOutlierFactor(novelty=True)`` fitted on warmup

Q-ACI isolates extreme (beyond-Tukey-outer-fence) alerted scores from the
null window (burst-poisoning resistance) while admitting scores within the fence
into its strict finite-``W`` FIFO window so genuine covariate drift is tracked
without censoring self-truncation or immortal warmup memory.

Includes the deterministic 3-epoch real RIPE RIS ``rrc00`` MRT drift benchmark
(``EpochSpec``, ``default_epochs``, ``run_drift_evaluation``,
``simulate_multiepoch_drift``) paired with contemporaneous CAIDA ``as-rel2``
graphs and CAIDA-grounded attack injections.
"""

from __future__ import annotations

import random
import time
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor

from cnet_engine.conformal.adaptive_conformal import (
    ALPHA_MAX,
    ALPHA_MIN,
    QuarantinedAdaptiveConformalCalibrator,
)
from cnet_engine.embeddings.as_embedder import ASEmbedder
from cnet_engine.embeddings.gao_rexford import validate_valley_free
from cnet_engine.scoring.scorer import NonConformityScorer
from cnet_engine.telemetry.mrt_reader import CAIDARelationships, stream_mrt_updates
from core.schema import BGPUpdate

DEFAULT_SEED = 20260105
DEFAULT_TARGET_FDR = 0.01
DEFAULT_DATA_DIR = Path(__file__).resolve().parents[1] / "benchmarks" / "data"

SIX_METHODS: tuple[str, ...] = (
    "quarantined_aci",
    "naive_aci",
    "static_conformal",
    "gaussian_4sigma",
    "isolation_forest",
    "lof",
)


def _qaci_alert(diag: dict[str, float | int | bool]) -> bool:
    """Return True when Q-ACI satisfies ``p_t <= alpha_eff``."""
    if "is_alert" in diag:
        return bool(diag["is_alert"])
    eff_alpha = float(
        diag.get("alpha_eff", diag.get("eff_alpha", diag["alpha_t"]))
    )
    return bool(eff_alpha > 0.0 and float(diag["p_t"]) <= eff_alpha)


def _record_outcome(counts: list[int], is_att: bool, alerted: bool) -> None:
    """Accumulate ``[tp, fp, tn, fn]`` counts in place."""
    if is_att:
        if alerted:
            counts[0] += 1
        else:
            counts[3] += 1
    else:
        if alerted:
            counts[1] += 1
        else:
            counts[2] += 1


@dataclass(frozen=True)
class EpochSpec:
    """Real RIPE RIS MRT and contemporaneous CAIDA specification for one drift epoch."""

    name: str
    label: str
    mrt_path: Path
    caida_path: Path
    n_steps: int
    anom_rate: float = 0.10
    peer_asn: int | None = None
    exclude_peer_asn: int | None = None
    skip_benign: int = 0
    max_mrt_updates: int = 100_000


@dataclass(frozen=True)
class EpochResult:
    """Empirical metrics accumulated over one real-MRT evaluation epoch."""

    epoch: str
    label: str
    n_steps: int
    n_null: int
    n_anom: int
    tp: int
    fp: int
    tn: int
    fn: int
    empirical_fdr: float
    empirical_fpr: float
    recall: float
    f1: float
    mean_q_t: float
    final_q_t: float
    n_discovered: int
    n_real_benign: int
    n_injected_attacks: int
    mrt_file: str
    caida_file: str


def default_epochs(data_dir: Path | None = None) -> list[EpochSpec]:
    """Return the canonical three-epoch real RIPE RIS ``rrc00`` drift sequence."""
    root = Path(data_dir) if data_dir is not None else DEFAULT_DATA_DIR
    return [
        EpochSpec(
            name="epoch_0_2024_baseline",
            label="Epoch 0: 2024 Baseline (AS24482)",
            mrt_path=root / "updates.20241101.0000.gz",
            caida_path=root / "20241101.as-rel2.txt.bz2",
            n_steps=800,
            anom_rate=0.10,
            peer_asn=24482,
            skip_benign=1400,
        ),
        EpochSpec(
            name="epoch_1_2025_temporal_shift",
            label="Epoch 1: 2025 Temporal Shift (AS24482)",
            mrt_path=root / "updates.20251101.0000.gz",
            caida_path=root / "20251101.as-rel2.txt.bz2",
            n_steps=800,
            anom_rate=0.10,
            peer_asn=24482,
            skip_benign=0,
        ),
        EpochSpec(
            name="epoch_2_2026_peer_regime_shift",
            label="Epoch 2: 2026 Multi-Peer Shift (rrc00)",
            mrt_path=root / "updates.20261115.1200.gz",
            caida_path=root / "20261101.as-rel2.txt.bz2",
            n_steps=800,
            anom_rate=0.10,
            exclude_peer_asn=24482,
            skip_benign=0,
        ),
    ]


def static_cutoff_from_baseline(
    calibration_scores: Sequence[float],
    target_fdr: float = DEFAULT_TARGET_FDR,
) -> float:
    """Compute a frozen ``(1 - alpha)`` split-conformal cutoff on baseline scores."""
    if not 0.0 < target_fdr < 1.0:
        raise ValueError(f"target_fdr must be in (0, 1), got {target_fdr}")
    arr = np.asarray(calibration_scores, dtype=np.float64)
    if arr.size == 0:
        raise ValueError("calibration_scores must be non-empty")
    return float(np.quantile(arr, 1.0 - target_fdr))


def _metrics_from_counts(
    epoch: str,
    tp: int,
    fp: int,
    tn: int,
    fn: int,
    q_values: Sequence[float],
    *,
    label: str = "",
    n_real_benign: int | None = None,
    n_injected_attacks: int | None = None,
    mrt_file: str = "",
    caida_file: str = "",
) -> EpochResult:
    n_null = fp + tn
    n_anom = tp + fn
    n_steps = n_null + n_anom
    discovered = tp + fp
    fdr = float(fp / discovered) if discovered > 0 else 0.0
    fpr = float(fp / n_null) if n_null > 0 else 0.0
    recall = float(tp / n_anom) if n_anom > 0 else 0.0
    prec = float(tp / discovered) if discovered > 0 else 0.0
    f1 = float(2.0 * prec * recall / (prec + recall)) if (prec + recall) > 0.0 else 0.0
    finite_q = [float(q) for q in q_values if np.isfinite(q)]
    mean_q = float(np.mean(finite_q)) if finite_q else 0.0
    final_q = float(finite_q[-1]) if finite_q else 0.0
    return EpochResult(
        epoch=epoch,
        label=label or epoch,
        n_steps=n_steps,
        n_null=n_null,
        n_anom=n_anom,
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        empirical_fdr=fdr,
        empirical_fpr=fpr,
        recall=recall,
        f1=f1,
        mean_q_t=mean_q,
        final_q_t=final_q,
        n_discovered=discovered,
        n_real_benign=n_null if n_real_benign is None else n_real_benign,
        n_injected_attacks=n_anom if n_injected_attacks is None else n_injected_attacks,
        mrt_file=mrt_file,
        caida_file=caida_file,
    )


def _collect_valley_free_mrt_updates(
    mrt_path: Path,
    caida: CAIDARelationships,
    *,
    need: int,
    peer_asn: int | None = None,
    exclude_peer_asn: int | None = None,
    max_scan: int = 100_000,
) -> list[BGPUpdate]:
    """Stream up to *need* valley-free RIPE RIS ``rrc00`` announcements."""
    if need <= 0:
        return []
    collected: list[BGPUpdate] = []
    for upd in stream_mrt_updates(
        mrt_path,
        collector="rrc00",
        max_updates=max_scan,
        include_withdrawals=False,
    ):
        if peer_asn is not None and upd.peer_asn != peer_asn:
            continue
        if exclude_peer_asn is not None and upd.peer_asn == exclude_peer_asn:
            continue
        if validate_valley_free(upd.as_path, caida).is_valley_free:
            collected.append(upd)
            if len(collected) >= need:
                break
    return collected


def _attack_schedule_indices(n_steps: int, n_anom: int) -> set[int]:
    """Return deterministic evenly spaced attack positions within ``[0, n_steps)``."""
    if n_anom <= 0 or n_steps <= 0:
        return set()
    if n_anom >= n_steps:
        return set(range(n_steps))
    start_pos = min(15, max(0, n_steps - n_anom))
    return set(np.linspace(start_pos, n_steps - 1, n_anom, dtype=int).tolist())


def run_drift_evaluation(
    epochs: Sequence[EpochSpec] | None = None,
    *,
    target_fdr: float = DEFAULT_TARGET_FDR,
    window_size: int = 500,
    adaptation_rate: float = 0.005,
    fit_updates: int = 700,
    cal_updates: int = 700,
    seed: int = DEFAULT_SEED,
) -> dict[str, Any]:
    """Evaluate Q-ACI vs a frozen static cutoff across real RIPE RIS MRT epochs."""
    if not 0.0 < target_fdr < 1.0:
        raise ValueError(f"target_fdr must be in (0, 1), got {target_fdr}")
    regime_list = list(epochs) if epochs is not None else default_epochs()
    if not regime_list:
        raise ValueError("epochs must be non-empty")
    if fit_updates <= 0 or cal_updates <= 0:
        raise ValueError("fit_updates and cal_updates must be positive")

    caida_cache: dict[Path, CAIDARelationships] = {}
    for spec in regime_list:
        c_path = Path(spec.caida_path)
        if c_path not in caida_cache:
            caida_cache[c_path] = CAIDARelationships.from_file(c_path)

    e0 = regime_list[0]
    e0_baseline_need = (
        e0.skip_benign if e0.skip_benign > 0 else (fit_updates + cal_updates)
    )
    pool_requirements: dict[
        tuple[Path, Path, int | None, int | None], tuple[int, int]
    ] = {}
    for ep_idx, spec in enumerate(regime_list):
        if spec.n_steps <= 0:
            raise ValueError(f"Epoch {spec.name!r} must have positive n_steps")
        if not 0.0 <= spec.anom_rate <= 1.0:
            raise ValueError(f"Epoch {spec.name!r} anom_rate must be in [0, 1]")
        n_anom = round(spec.n_steps * spec.anom_rate)
        n_benign = spec.n_steps - n_anom
        offset = (
            e0_baseline_need
            if (ep_idx == 0 and spec.skip_benign == 0)
            else spec.skip_benign
        )
        key = (
            Path(spec.mrt_path),
            Path(spec.caida_path),
            spec.peer_asn,
            spec.exclude_peer_asn,
        )
        need = offset + n_benign
        prev_need, prev_scan = pool_requirements.get(key, (0, 0))
        pool_requirements[key] = (
            max(prev_need, need),
            max(prev_scan, spec.max_mrt_updates),
        )

    mrt_pools: dict[tuple[Path, Path, int | None, int | None], list[BGPUpdate]] = {}
    for key, (need, max_scan) in pool_requirements.items():
        mrt_path, caida_path, peer_asn, exclude_peer_asn = key
        mrt_pools[key] = _collect_valley_free_mrt_updates(
            mrt_path,
            caida_cache[caida_path],
            need=need,
            peer_asn=peer_asn,
            exclude_peer_asn=exclude_peer_asn,
            max_scan=max_scan,
        )

    e0_key = (
        Path(e0.mrt_path),
        Path(e0.caida_path),
        e0.peer_asn,
        e0.exclude_peer_asn,
    )
    e0_pool = mrt_pools[e0_key]
    if len(e0_pool) < e0_baseline_need:
        raise RuntimeError(
            f"Insufficient real baseline updates in {e0.mrt_path}: "
            f"needed {e0_baseline_need}, got {len(e0_pool)}"
        )

    if e0.skip_benign > 0 and (fit_updates + cal_updates) > e0.skip_benign:
        actual_fit = max(
            1, (e0.skip_benign * fit_updates) // (fit_updates + cal_updates)
        )
        actual_cal = e0.skip_benign - actual_fit
    else:
        actual_fit = fit_updates
        actual_cal = cal_updates

    fit_upds = e0_pool[:actual_fit]
    cal_upds = e0_pool[actual_fit : actual_fit + actual_cal]
    c0 = caida_cache[Path(e0.caida_path)]

    scorer = NonConformityScorer(ASEmbedder(caida=c0), caida=c0)
    scorer.fit_baseline(fit_upds)
    cal_scores = [scorer.score_components(u).score for u in cal_upds]
    static_thresh = static_cutoff_from_baseline(cal_scores, target_fdr=target_fdr)

    cal_open = QuarantinedAdaptiveConformalCalibrator(
        target_alpha=target_fdr,
        window_size=window_size,
        gamma=adaptation_rate,
    )
    cal_closed = QuarantinedAdaptiveConformalCalibrator(
        target_alpha=target_fdr,
        window_size=window_size,
        gamma=adaptation_rate,
    )
    warm_slice = cal_scores[-min(window_size, len(cal_scores)) :]
    cal_open.warmup(warm_slice)
    cal_closed.warmup(warm_slice)

    rng = random.Random(int(seed))
    attack_kinds = (
        "route_leak",
        "subprefix_hijack",
        "exact_prefix_hijack",
        "as_path_poisoning",
    )

    aci_results: list[dict[str, Any]] = []
    aci_closed_results: list[dict[str, Any]] = []
    static_results: list[dict[str, Any]] = []
    epoch_summaries: list[dict[str, Any]] = []
    records: list[dict[str, Any]] = []
    global_step = 0

    for ep_idx, spec in enumerate(regime_list):
        ep_caida = caida_cache[Path(spec.caida_path)]
        scorer.caida = ep_caida
        scorer.embedder.caida = ep_caida
        attacker_pool = list(ep_caida.stub_asns[:600])

        key = (
            Path(spec.mrt_path),
            Path(spec.caida_path),
            spec.peer_asn,
            spec.exclude_peer_asn,
        )
        pool = mrt_pools[key]
        offset = (
            e0_baseline_need
            if (ep_idx == 0 and spec.skip_benign == 0)
            else spec.skip_benign
        )
        n_anom = round(spec.n_steps * spec.anom_rate)
        n_benign = spec.n_steps - n_anom
        ep_benign = pool[offset : offset + n_benign]
        if len(ep_benign) < n_benign:
            raise RuntimeError(
                f"Insufficient real benign updates for {spec.name}: "
                f"needed {n_benign} after offset {offset}, got {len(ep_benign)}"
            )

        att_indices = _attack_schedule_indices(spec.n_steps, n_anom)
        stream_items: list[tuple[BGPUpdate, bool, str | None]] = []
        b_idx = 0
        att_counter = 0
        for step_i in range(spec.n_steps):
            if step_i in att_indices:
                kind = attack_kinds[att_counter % len(attack_kinds)]
                tmpl = fit_upds[att_counter % len(fit_upds)]
                att_upd = _synthesize_caida_attack_update(
                    rng,
                    ep_caida,
                    tmpl,
                    kind,
                    float(att_counter + 1),
                    attacker_pool,
                )
                stream_items.append((att_upd, True, kind))
                att_counter += 1
            else:
                stream_items.append((ep_benign[b_idx], False, None))
                b_idx += 1

        aci_tp = aci_fp = aci_tn = aci_fn = 0
        cl_tp = cl_fp = cl_tn = cl_fn = 0
        st_tp = st_fp = st_tn = st_fn = 0
        q_hist: list[float] = []
        q_closed_hist: list[float] = []
        benign_scores: list[float] = []
        alpha_final = float(cal_open.alpha)
        start_step = global_step

        for upd, is_anom, attack_kind in stream_items:
            bd = scorer.score_components(upd)
            score = float(bd.score)
            if not is_anom:
                benign_scores.append(score)

            diag_open = cal_open.step(score)
            q_val = float(diag_open["q_t"])
            q_hist.append(q_val)
            alpha_final = float(diag_open["alpha_t"])
            aci_alert = _qaci_alert(diag_open)

            diag_closed = cal_closed.step(score)
            q_closed_val = float(diag_closed["q_t"])
            q_closed_hist.append(q_closed_val)
            cl_alert = _qaci_alert(diag_closed)
            if (
                cl_alert
                and bd.v_origin == 0.0
                and bd.v_valley == 0.0
                and bd.v_loop == 0.0
            ):
                cal_closed.admit_verified_benign(score, update_alpha=False)

            st_alert = bool(score > static_thresh)

            if is_anom:
                if aci_alert:
                    aci_tp += 1
                else:
                    aci_fn += 1
                if cl_alert:
                    cl_tp += 1
                else:
                    cl_fn += 1
                if st_alert:
                    st_tp += 1
                else:
                    st_fn += 1
            else:
                if aci_alert:
                    aci_fp += 1
                else:
                    aci_tn += 1
                if cl_alert:
                    cl_fp += 1
                else:
                    cl_tn += 1
                if st_alert:
                    st_fp += 1
                else:
                    st_tn += 1

            aci_disc = aci_tp + aci_fp
            cl_disc = cl_tp + cl_fp
            st_disc = st_tp + st_fp
            records.append(
                {
                    "step": global_step,
                    "epoch_idx": ep_idx,
                    "epoch": spec.name,
                    "timestamp": float(upd.timestamp),
                    "prefix": upd.prefix,
                    "peer_asn": int(upd.peer_asn),
                    "is_attack": is_anom,
                    "attack_kind": attack_kind,
                    "score": score,
                    "q_t": q_val,
                    "q_t_closed": q_closed_val,
                    "p_t": float(diag_open["p_t"]),
                    "alpha_t": float(diag_open["alpha_t"]),
                    "quarantined": bool(diag_open["quarantined"]),
                    "promoted": bool(diag_open["promoted"]),
                    "qaci_alert": aci_alert,
                    "qaci_closed_alert": cl_alert,
                    "static_alert": st_alert,
                    "qaci_epoch_fdr": float(aci_fp / aci_disc) if aci_disc else 0.0,
                    "qaci_closed_epoch_fdr": float(cl_fp / cl_disc) if cl_disc else 0.0,
                    "static_epoch_fdr": float(st_fp / st_disc) if st_disc else 0.0,
                }
            )
            global_step += 1

        mrt_name = Path(spec.mrt_path).name
        caida_name = Path(spec.caida_path).name
        aci_ep = _metrics_from_counts(
            spec.name,
            aci_tp,
            aci_fp,
            aci_tn,
            aci_fn,
            q_hist,
            label=spec.label,
            n_real_benign=n_benign,
            n_injected_attacks=n_anom,
            mrt_file=mrt_name,
            caida_file=caida_name,
        )
        cl_ep = _metrics_from_counts(
            spec.name,
            cl_tp,
            cl_fp,
            cl_tn,
            cl_fn,
            q_closed_hist,
            label=spec.label,
            n_real_benign=n_benign,
            n_injected_attacks=n_anom,
            mrt_file=mrt_name,
            caida_file=caida_name,
        )
        st_ep = _metrics_from_counts(
            spec.name,
            st_tp,
            st_fp,
            st_tn,
            st_fn,
            [static_thresh] * spec.n_steps,
            label=spec.label,
            n_real_benign=n_benign,
            n_injected_attacks=n_anom,
            mrt_file=mrt_name,
            caida_file=caida_name,
        )
        aci_results.append(asdict(aci_ep))
        aci_closed_results.append(asdict(cl_ep))
        static_results.append(asdict(st_ep))

        ben_arr = np.asarray(benign_scores, dtype=np.float64)
        if spec.peer_asn is not None:
            peer_filter = f"peer=={spec.peer_asn}"
        elif spec.exclude_peer_asn is not None:
            peer_filter = f"peer!={spec.exclude_peer_asn}"
        else:
            peer_filter = "all_peers"

        epoch_summaries.append(
            {
                "epoch": spec.name,
                "label": spec.label,
                "mrt_file": mrt_name,
                "caida_file": caida_name,
                "peer_filter": peer_filter,
                "start_step": start_step,
                "end_step": global_step,
                "n_steps": spec.n_steps,
                "n_null": aci_ep.n_null,
                "n_anom": aci_ep.n_anom,
                "n_real_benign": n_benign,
                "n_injected_attacks": n_anom,
                "benign_mean_score": float(ben_arr.mean()) if ben_arr.size else 0.0,
                "benign_p99_score": float(np.quantile(ben_arr, 0.99))
                if ben_arr.size
                else 0.0,
                "static_fdr": st_ep.empirical_fdr,
                "static_fpr": st_ep.empirical_fpr,
                "static_recall": st_ep.recall,
                "static_f1": st_ep.f1,
                "static_fp": st_ep.fp,
                "static_tp": st_ep.tp,
                "static_discovered": st_ep.n_discovered,
                "qaci_fdr": aci_ep.empirical_fdr,
                "qaci_fpr": aci_ep.empirical_fpr,
                "qaci_recall": aci_ep.recall,
                "qaci_f1": aci_ep.f1,
                "qaci_fp": aci_ep.fp,
                "qaci_tp": aci_ep.tp,
                "qaci_discovered": aci_ep.n_discovered,
                "qaci_closed_fdr": cl_ep.empirical_fdr,
                "qaci_closed_fpr": cl_ep.empirical_fpr,
                "qaci_closed_recall": cl_ep.recall,
                "qaci_closed_f1": cl_ep.f1,
                "qaci_closed_fp": cl_ep.fp,
                "qaci_closed_tp": cl_ep.tp,
                "qaci_closed_q_t_final": cl_ep.final_q_t,
                "q_t_mean": aci_ep.mean_q_t,
                "q_t_final": aci_ep.final_q_t,
                "alpha_t_final": alpha_final,
            }
        )

    return {
        "method": "Quarantined ACI vs frozen split-conformal cutoff on real RIPE RIS rrc00 MRT streams",
        "data_source": "ripe_ris_rrc00_mrt_with_caida_as_rel2",
        "target_fdr": float(target_fdr),
        "seed": int(seed),
        "window_size": int(window_size),
        "adaptation_rate": float(adaptation_rate),
        "baseline_mrt_file": Path(e0.mrt_path).name,
        "baseline_caida_file": Path(e0.caida_path).name,
        "baseline_peer_asn": e0.peer_asn,
        "n_fit_updates": len(fit_upds),
        "n_cal_updates": len(cal_upds),
        "static_threshold": float(static_thresh),
        "aci": aci_results,
        "aci_closed_loop": aci_closed_results,
        "static": static_results,
        "aci_max_fdr": max(r["empirical_fdr"] for r in aci_results),
        "aci_closed_max_fdr": max(r["empirical_fdr"] for r in aci_closed_results),
        "static_max_fdr": max(r["empirical_fdr"] for r in static_results),
        "aci_q_t_trace": [round(float(r["q_t_final"]), 6) for r in epoch_summaries],
        "epoch_summaries": epoch_summaries,
        "records": records,
    }


simulate_multiepoch_drift = run_drift_evaluation


class _NaiveACIBaseline:
    """Unquarantined Gibbs & Candes ACI baseline (admits every score blindly)."""

    def __init__(
        self,
        warmup_scores: np.ndarray,
        target_alpha: float = DEFAULT_TARGET_FDR,
        window_size: int = 1000,
        gamma: float = 0.005,
    ) -> None:
        self.target_alpha = float(target_alpha)
        self.window_size = int(window_size)
        self.gamma = float(gamma)
        self.alpha = float(target_alpha)
        self.window: deque[float] = deque(
            (float(x) for x in warmup_scores[-window_size:]),
            maxlen=window_size,
        )

    def step(self, score: float) -> bool:
        arr = np.asarray(self.window, dtype=np.float64)
        alpha_t = float(self.alpha)
        q_t = float(np.quantile(arr, 1.0 - alpha_t))
        p_t = float((1.0 + np.sum(arr >= score)) / (arr.size + 1.0))
        err_t = 1 if score > q_t else 0
        self.alpha = float(
            min(
                ALPHA_MAX,
                max(ALPHA_MIN, alpha_t + self.gamma * (self.target_alpha - err_t)),
            )
        )
        self.window.append(float(score))
        return bool(p_t <= alpha_t or err_t == 1)


def _compute_binary_metrics(tp: int, fp: int, tn: int, fn: int) -> dict[str, Any]:
    discovered = tp + fp
    total = tp + fp + tn + fn
    prec = float(tp / discovered) if discovered > 0 else 0.0
    rec = float(tp / (tp + fn)) if (tp + fn) > 0 else 0.0
    fdr = float(fp / discovered) if discovered > 0 else 0.0
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    f1 = float(2.0 * prec * rec / (prec + rec)) if (prec + rec) > 0.0 else 0.0
    return {
        "n_total": total,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "alerts": discovered,
        "alert_rate": float(discovered / total) if total > 0 else 0.0,
        "precision": prec,
        "recall": rec,
        "fdr": fdr,
        "fpr": fpr,
        "f1": f1,
    }


def _synthesize_caida_attack_update(
    rng: random.Random,
    caida: CAIDARelationships,
    template: BGPUpdate,
    attack_kind: str,
    ts_offset: float,
    attacker_pool: Sequence[int],
) -> BGPUpdate:
    """Create a realistic RFC 4271 CAIDA-grounded attack anchored on a real MRT update."""
    origin = (
        template.origin_as
        if template.origin_as is not None
        else (template.as_path[-1] if template.as_path else template.peer_asn)
    )
    if attack_kind == "route_leak":
        try:
            leak_path = caida.sample_route_leak_path(
                rng, origin_as=origin, min_len=4, max_len=6
            )
        except ValueError:
            leak_path = caida.sample_route_leak_path(rng, min_len=4, max_len=6)
            origin = leak_path[-1]
        return BGPUpdate(
            timestamp=template.timestamp + ts_offset,
            collector=template.collector,
            peer_ip=template.peer_ip,
            peer_asn=leak_path[0],
            prefix=template.prefix,
            as_path=leak_path,
            origin_as=origin,
            communities=list(template.communities),
            update_type="A",
        )
    if attack_kind in ("exact_prefix_hijack", "subprefix_hijack"):
        attacker = rng.choice(attacker_pool)
        tries = 0
        while (attacker == origin or attacker not in caida.all_asns) and tries < 20:
            attacker = rng.choice(attacker_pool)
            tries += 1
        try:
            hijack_path = caida.sample_valley_free_path(
                rng, origin_as=attacker, min_len=3, max_len=5
            )
        except ValueError:
            hijack_path = [template.peer_asn, attacker]
        prefix = template.prefix
        if attack_kind == "subprefix_hijack" and ":" not in prefix:
            ip_part, plen_part = prefix.split("/", 1)
            plen = int(plen_part)
            if plen < 25:
                prefix = f"{ip_part}/{min(25, plen + 1)}"
        return BGPUpdate(
            timestamp=template.timestamp + ts_offset,
            collector=template.collector,
            peer_ip=template.peer_ip,
            peer_asn=hijack_path[0],
            prefix=prefix,
            as_path=hijack_path,
            origin_as=attacker,
            communities=list(template.communities),
            update_type="A",
        )

    # as_path_poisoning: non-contiguous loop preserving origin
    base_path = list(template.as_path) if len(template.as_path) >= 2 else [3356, origin]
    loop_hop = base_path[0] if len(base_path) == 2 else base_path[1]
    if loop_hop == origin:
        loop_hop = 174 if origin != 174 else 3356
    poisoned = base_path[:-1] + [
        loop_hop,
        3356 if loop_hop != 3356 else 1299,
        loop_hop,
        origin,
    ]
    return BGPUpdate(
        timestamp=template.timestamp + ts_offset,
        collector=template.collector,
        peer_ip=template.peer_ip,
        peer_asn=poisoned[0],
        prefix=template.prefix,
        as_path=poisoned,
        origin_as=origin,
        communities=list(template.communities),
        update_type="A",
    )


def evaluate_six_methods_on_labeled_stream(
    warmup_updates: Sequence[BGPUpdate],
    stream_items: Sequence[tuple[BGPUpdate, bool]],
    caida: CAIDARelationships,
    *,
    scorer: NonConformityScorer | None = None,
    target_alpha: float = DEFAULT_TARGET_FDR,
    window_size: int = 1000,
    seed: int = DEFAULT_SEED,
    fit_end: int | None = None,
    closed_loop_benign: bool = True,
) -> dict[str, dict[str, Any]]:
    """Compare all 6 methods on a common stream of ``(BGPUpdate, is_attack)`` items."""
    sc = scorer or NonConformityScorer(ASEmbedder(caida=caida), caida=caida)
    ann_warm = [u for u in warmup_updates if u.update_type == "A"]
    split_idx = fit_end if fit_end is not None else max(1, len(ann_warm) // 2)
    sc.fit_baseline(ann_warm[:split_idx])
    cal_source = ann_warm[split_idx:] or ann_warm
    cal_bds = [sc.score_components(u) for u in cal_source]
    cal_scores = np.array([b.score for b in cal_bds], dtype=np.float64)
    cal_feats = np.array(
        [(b.d_shift, b.v_origin, b.v_valley, b.v_loop) for b in cal_bds],
        dtype=np.float64,
    )

    qaci = QuarantinedAdaptiveConformalCalibrator(
        target_alpha=target_alpha, window_size=window_size
    )
    qaci.warm_fill(cal_scores[-window_size:].tolist())
    naive = _NaiveACIBaseline(
        cal_scores, target_alpha=target_alpha, window_size=window_size
    )
    static_q = float(np.quantile(cal_scores, 1.0 - target_alpha))
    gauss_thr = float(
        cal_scores.mean() + 4.0 * max(1e-6, float(cal_scores.std(ddof=1)))
    )
    iso = IsolationForest(contamination=target_alpha, random_state=seed).fit(cal_feats)
    lof = LocalOutlierFactor(
        n_neighbors=min(20, max(2, len(cal_feats) - 1)),
        contamination=target_alpha,
        novelty=True,
    ).fit(cal_feats)

    # Batch-score test stream once for fast vectorized ML baseline inference
    test_bds = [sc.score_components(u) for u, _ in stream_items]
    test_feats = np.array(
        [(b.d_shift, b.v_origin, b.v_valley, b.v_loop) for b in test_bds],
        dtype=np.float64,
    )
    iso_alerts = iso.predict(test_feats) == -1
    lof_alerts = lof.predict(test_feats) == -1

    counts: dict[str, list[int]] = {
        m: [0, 0, 0, 0]
        for m in SIX_METHODS  # [tp, fp, tn, fn]
    }
    for idx, ((upd, is_att), bd) in enumerate(zip(stream_items, test_bds)):
        if upd.update_type == "W":
            continue
        s = bd.score
        diag_q = qaci.step(s)
        al_q = _qaci_alert(diag_q)
        if (
            closed_loop_benign
            and al_q
            and bd.v_origin == 0.0
            and bd.v_valley == 0.0
            and bd.v_loop == 0.0
        ):
            qaci.admit_verified_benign(s, update_alpha=False)

        al_n = naive.step(s)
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

    return {m: _compute_binary_metrics(*counts[m]) for m in SIX_METHODS}


def run_sustained_burst_experiment(
    caida: CAIDARelationships,
    mrt_2026_path: str | Path,
    *,
    burst_size: int = 500,
    target_alpha: float = DEFAULT_TARGET_FDR,
    seed: int = 42,
) -> dict[str, Any]:
    """Run the sustained 500-update attack burst quarantine test across all 6 methods."""
    rng = random.Random(seed)
    all_ann = [
        u
        for u in stream_mrt_updates(
            mrt_2026_path, collector="rrc00", max_updates=12_000
        )
        if u.update_type == "A"
    ]
    clean_pool = [
        u for u in all_ann if validate_valley_free(u.as_path, caida).is_valley_free
    ]
    if len(clean_pool) < 3000:
        raise RuntimeError(f"Insufficient clean valley-free updates: {len(clean_pool)}")

    warmup = clean_pool[:2000]
    pre_benign = clean_pool[2000:2500]
    post_benign = clean_pool[2500:3000]

    attacker_pool = list(caida.stub_asns[:600])
    attack_kinds = (
        "route_leak",
        "subprefix_hijack",
        "exact_prefix_hijack",
        "as_path_poisoning",
    )
    burst_attacks = [
        _synthesize_caida_attack_update(
            rng,
            caida,
            warmup[i % 1000],
            attack_kinds[i % len(attack_kinds)],
            float(i + 1),
            attacker_pool,
        )
        for i in range(burst_size)
    ]
    post_probes = [
        _synthesize_caida_attack_update(
            rng,
            caida,
            warmup[(500 + i) % 1000],
            attack_kinds[i % len(attack_kinds)],
            float(2000 + i),
            attacker_pool,
        )
        for i in range(50)
    ]

    seq_items = (
        [(u, False) for u in pre_benign]
        + [(u, True) for u in burst_attacks]
        + [(u, False) for u in post_benign]
        + [(u, True) for u in post_probes]
    )

    sc = NonConformityScorer(ASEmbedder(caida=caida), caida=caida)
    sc.fit_baseline(warmup[:1000])
    cal_bds = [sc.score_components(u) for u in warmup[1000:2000]]
    cal_scores = np.array([b.score for b in cal_bds], dtype=np.float64)
    cal_feats = np.array(
        [(b.d_shift, b.v_origin, b.v_valley, b.v_loop) for b in cal_bds],
        dtype=np.float64,
    )

    qaci = QuarantinedAdaptiveConformalCalibrator(
        target_alpha=target_alpha, window_size=1000
    )
    qaci.warm_fill(cal_scores.tolist())
    naive = _NaiveACIBaseline(cal_scores, target_alpha=target_alpha, window_size=1000)
    static_q = float(np.quantile(cal_scores, 1.0 - target_alpha))
    gauss_thr = float(
        cal_scores.mean() + 4.0 * max(1e-6, float(cal_scores.std(ddof=1)))
    )
    iso = IsolationForest(contamination=target_alpha, random_state=seed).fit(cal_feats)
    lof = LocalOutlierFactor(
        n_neighbors=20, contamination=target_alpha, novelty=True
    ).fit(cal_feats)

    test_bds = [sc.score_components(u) for u, _ in seq_items]
    test_feats = np.array(
        [(b.d_shift, b.v_origin, b.v_valley, b.v_loop) for b in test_bds],
        dtype=np.float64,
    )
    iso_alerts = iso.predict(test_feats) == -1
    lof_alerts = lof.predict(test_feats) == -1

    phase_stats: dict[str, dict[str, list[int]]] = {
        m: {
            "overall": [0, 0, 0, 0],
            "burst": [0, 0, 0, 0],
            "post_probe": [0, 0, 0, 0],
        }
        for m in SIX_METHODS
    }

    burst_start = len(pre_benign)
    burst_end = burst_start + len(burst_attacks)
    post_probe_start = burst_end + len(post_benign)

    for idx, ((_, is_att), bd) in enumerate(zip(seq_items, test_bds)):
        s = bd.score
        diag_q = qaci.step(s)
        al_q = _qaci_alert(diag_q)
        al_n = naive.step(s)

        decisions = {
            "quarantined_aci": al_q,
            "naive_aci": al_n,
            "static_conformal": bool(s > static_q),
            "gaussian_4sigma": bool(s > gauss_thr),
            "isolation_forest": bool(iso_alerts[idx]),
            "lof": bool(lof_alerts[idx]),
        }
        for m, al in decisions.items():
            buckets = ["overall"]
            if burst_start <= idx < burst_end:
                buckets.append("burst")
            elif idx >= post_probe_start:
                buckets.append("post_probe")
            for b in buckets:
                _record_outcome(phase_stats[m][b], is_att, al)

    methods_summary: dict[str, Any] = {}
    for m in SIX_METHODS:
        ov = _compute_binary_metrics(*phase_stats[m]["overall"])
        bu = _compute_binary_metrics(*phase_stats[m]["burst"])
        pp = _compute_binary_metrics(*phase_stats[m]["post_probe"])
        methods_summary[m] = {
            "overall": ov,
            "burst_500": bu,
            "post_burst_probes": pp,
        }

    return {
        "experiment": "sustained_500_attack_burst_quarantine",
        "burst_size": burst_size,
        "pre_benign": len(pre_benign),
        "post_benign": len(post_benign),
        "post_probes": len(post_probes),
        "qaci_quarantine_buffer_len": len(qaci.quarantine_buffer()),
        "qaci_clean_window_len": len(qaci),
        "methods": methods_summary,
    }


def _resolve_year_caida(
    year: str,
    mrt_path: str | Path,
    fallback_caida: CAIDARelationships,
    year_caida_files: Mapping[str, str | Path | CAIDARelationships] | None,
) -> tuple[CAIDARelationships, str]:
    """Load or select the contemporaneous CAIDA AS-relationship graph for *year*."""
    if year_caida_files and year in year_caida_files:
        spec = year_caida_files[year]
        if isinstance(spec, CAIDARelationships):
            candidate = Path(mrt_path).parent / f"{year}1101.as-rel2.txt.bz2"
            return spec, (candidate.name if candidate.exists() else f"{year}_provided")
        spec_path = Path(spec)
        return CAIDARelationships.from_file(spec_path), spec_path.name

    auto_path = Path(mrt_path).parent / f"{year}1101.as-rel2.txt.bz2"
    if auto_path.exists() and year != "2026":
        return CAIDARelationships.from_file(auto_path), auto_path.name
    label = auto_path.name if auto_path.exists() else "fallback_caida"
    return fallback_caida, label


def run_multiyear_mrt_experiment(
    caida: CAIDARelationships,
    year_files: Sequence[tuple[str, str | Path]],
    *,
    year_caida_files: Mapping[str, str | Path | CAIDARelationships] | None = None,
    per_epoch_warmup: bool = True,
    per_year_limit: int = 10_000,
    attacks_per_year: int = 200,
    target_alpha: float = DEFAULT_TARGET_FDR,
    seed: int = 42,
) -> dict[str, Any]:
    """Compare all 6 methods across multi-year RIPE RIS rrc00 archives (2021..2026)."""
    rng = random.Random(seed)
    attack_kinds = (
        "route_leak",
        "subprefix_hijack",
        "exact_prefix_hijack",
        "as_path_poisoning",
    )

    eval_methods = (*SIX_METHODS, "closed_loop_quarantined_aci")
    yearly_reports: list[dict[str, Any]] = []
    agg_counts: dict[str, list[int]] = {m: [0, 0, 0, 0] for m in eval_methods}

    shared_sc: NonConformityScorer | None = None
    shared_qaci: QuarantinedAdaptiveConformalCalibrator | None = None
    shared_qaci_closed: QuarantinedAdaptiveConformalCalibrator | None = None
    shared_naive: _NaiveACIBaseline | None = None
    shared_static_q = 0.0
    shared_gauss_thr = 0.0
    shared_iso: IsolationForest | None = None
    shared_lof: LocalOutlierFactor | None = None
    shared_fit_warm: list[BGPUpdate] = []

    if not per_epoch_warmup:
        first_year_upds = list(
            stream_mrt_updates(
                year_files[0][1],
                collector="rrc00",
                max_updates=per_year_limit + 5000,
                include_withdrawals=False,
            )
        )
        first_caida, _ = _resolve_year_caida(
            year_files[0][0], year_files[0][1], caida, year_caida_files
        )
        vf_first = [
            u
            for u in first_year_upds
            if validate_valley_free(u.as_path, first_caida).is_valley_free
        ]
        if len(vf_first) < 4000:
            raise RuntimeError(
                f"Insufficient clean valley-free {year_files[0][0]} updates: {len(vf_first)}"
            )
        shared_fit_warm = vf_first[:2000]
        cal_warm = vf_first[2000:4000]
        shared_sc = NonConformityScorer(
            ASEmbedder(caida=first_caida), caida=first_caida
        )
        shared_sc.fit_baseline(shared_fit_warm)
        cal_bds = [shared_sc.score_components(u) for u in cal_warm]
        cal_scores = np.array([b.score for b in cal_bds], dtype=np.float64)
        cal_feats = np.array(
            [(b.d_shift, b.v_origin, b.v_valley, b.v_loop) for b in cal_bds],
            dtype=np.float64,
        )
        shared_qaci = QuarantinedAdaptiveConformalCalibrator(
            target_alpha=target_alpha, window_size=1000
        )
        shared_qaci.warm_fill(cal_scores[-1000:].tolist())
        shared_qaci_closed = QuarantinedAdaptiveConformalCalibrator(
            target_alpha=target_alpha, window_size=1000
        )
        shared_qaci_closed.warm_fill(cal_scores[-1000:].tolist())
        shared_naive = _NaiveACIBaseline(
            cal_scores, target_alpha=target_alpha, window_size=1000
        )
        shared_static_q = float(np.quantile(cal_scores, 1.0 - target_alpha))
        shared_gauss_thr = float(
            cal_scores.mean() + 4.0 * max(1e-6, float(cal_scores.std(ddof=1)))
        )
        shared_iso = IsolationForest(contamination=target_alpha, random_state=seed).fit(
            cal_feats
        )
        shared_lof = LocalOutlierFactor(
            n_neighbors=20, contamination=target_alpha, novelty=True
        ).fit(cal_feats)

    last_static_q = shared_static_q
    last_gauss_thr = shared_gauss_thr

    for yr_idx, (year, path) in enumerate(year_files):
        t0 = time.perf_counter()
        yr_caida, caida_label = _resolve_year_caida(year, path, caida, year_caida_files)
        attacker_pool = list(yr_caida.stub_asns[:600])

        if per_epoch_warmup:
            upds = list(
                stream_mrt_updates(
                    path,
                    collector="rrc00",
                    max_updates=per_year_limit + 2500,
                    include_withdrawals=False,
                )
            )
            fit_warm = upds[:1500]
            cal_warm = upds[1500:2500]
            raw_year = upds[2500 : 2500 + per_year_limit]
            sc = NonConformityScorer(ASEmbedder(caida=yr_caida), caida=yr_caida)
            sc.fit_baseline(fit_warm)
            cal_bds = [sc.score_components(u) for u in cal_warm]
            cal_scores = np.array([b.score for b in cal_bds], dtype=np.float64)
            cal_feats = np.array(
                [(b.d_shift, b.v_origin, b.v_valley, b.v_loop) for b in cal_bds],
                dtype=np.float64,
            )
            qaci = QuarantinedAdaptiveConformalCalibrator(
                target_alpha=target_alpha, window_size=1000
            )
            qaci.warm_fill(cal_scores[-1000:].tolist())
            qaci_closed = QuarantinedAdaptiveConformalCalibrator(
                target_alpha=target_alpha, window_size=1000
            )
            qaci_closed.warm_fill(cal_scores[-1000:].tolist())
            naive = _NaiveACIBaseline(
                cal_scores, target_alpha=target_alpha, window_size=1000
            )
            static_q = float(np.quantile(cal_scores, 1.0 - target_alpha))
            gauss_thr = float(
                cal_scores.mean() + 4.0 * max(1e-6, float(cal_scores.std(ddof=1)))
            )
            iso = IsolationForest(contamination=target_alpha, random_state=seed).fit(
                cal_feats
            )
            lof = LocalOutlierFactor(
                n_neighbors=min(20, max(2, len(cal_feats) - 1)),
                contamination=target_alpha,
                novelty=True,
            ).fit(cal_feats)
        else:
            assert shared_sc is not None
            assert shared_qaci is not None
            assert shared_qaci_closed is not None
            assert shared_naive is not None
            assert shared_iso is not None
            assert shared_lof is not None
            sc = shared_sc
            qaci = shared_qaci
            qaci_closed = shared_qaci_closed
            naive = shared_naive
            static_q = shared_static_q
            gauss_thr = shared_gauss_thr
            iso = shared_iso
            lof = shared_lof
            fit_warm = shared_fit_warm
            upds = list(
                stream_mrt_updates(
                    path,
                    collector="rrc00",
                    max_updates=(
                        4500 + per_year_limit if yr_idx == 0 else per_year_limit
                    ),
                    include_withdrawals=False,
                )
            )
            raw_year = (
                upds[4500 : 4500 + per_year_limit]
                if yr_idx == 0
                else upds[:per_year_limit]
            )

        last_static_q = static_q
        last_gauss_thr = gauss_thr

        # Interleave controlled contemporaneous CAIDA attack probes across the real stream
        items: list[tuple[BGPUpdate, bool]] = [(u, False) for u in raw_year]
        stride = max(1, len(items) // max(1, attacks_per_year))
        injected: list[tuple[int, BGPUpdate]] = []
        for k in range(attacks_per_year):
            pos = min(len(items), (k + 1) * stride)
            tmpl = fit_warm[k % len(fit_warm)]
            att = _synthesize_caida_attack_update(
                rng,
                yr_caida,
                tmpl,
                attack_kinds[k % len(attack_kinds)],
                float(k + 1),
                attacker_pool,
            )
            injected.append((pos, att))
        for offset, (pos, att) in enumerate(injected):
            items.insert(pos + offset, (att, True))

        bds = [sc.score_components(u) for u, _ in items]
        feats = np.array(
            [(b.d_shift, b.v_origin, b.v_valley, b.v_loop) for b in bds],
            dtype=np.float64,
        )
        iso_al = iso.predict(feats) == -1
        lof_al = lof.predict(feats) == -1

        yr_counts: dict[str, list[int]] = {m: [0, 0, 0, 0] for m in eval_methods}
        nat_scores: list[float] = []
        nat_valleys = 0
        nat_loops = 0
        for idx, ((_, is_att), bd) in enumerate(zip(items, bds)):
            if is_att:
                pass
            else:
                nat_scores.append(bd.score)
                if bd.v_valley > 0:
                    nat_valleys += 1
                if bd.v_loop > 0:
                    nat_loops += 1

            s = bd.score
            diag_q = qaci.step(s)
            al_q = _qaci_alert(diag_q)
            diag_c = qaci_closed.step(s)
            al_c = _qaci_alert(diag_c)
            if (
                al_c
                and bd.v_origin == 0.0
                and bd.v_valley == 0.0
                and bd.v_loop == 0.0
            ):
                qaci_closed.admit_verified_benign(s, update_alpha=False)
            al_n = naive.step(s)

            decisions = {
                "quarantined_aci": al_q,
                "closed_loop_quarantined_aci": al_c,
                "naive_aci": al_n,
                "static_conformal": bool(s > static_q),
                "gaussian_4sigma": bool(s > gauss_thr),
                "isolation_forest": bool(iso_al[idx]),
                "lof": bool(lof_al[idx]),
            }
            for m, al in decisions.items():
                _record_outcome(yr_counts[m], is_att, al)
                _record_outcome(agg_counts[m], is_att, al)

        elapsed = time.perf_counter() - t0
        ns_arr = np.asarray(nat_scores, dtype=np.float64)
        yearly_reports.append(
            {
                "year": year,
                "caida_file": caida_label,
                "per_epoch_warmup": bool(per_epoch_warmup),
                "n_real_updates": len(raw_year),
                "n_injected_attacks": attacks_per_year,
                "elapsed_s": round(elapsed, 3),
                "natural_mean_score": float(ns_arr.mean()),
                "natural_p99_score": float(np.quantile(ns_arr, 0.99)),
                "natural_valley_rate": float(nat_valleys / max(1, len(raw_year))),
                "natural_loop_rate": float(nat_loops / max(1, len(raw_year))),
                "methods": {
                    m: _compute_binary_metrics(*yr_counts[m]) for m in eval_methods
                },
            }
        )

    return {
        "experiment": "multiyear_ripe_ris_rrc00_drift",
        "target_alpha": float(target_alpha),
        "per_epoch_warmup": bool(per_epoch_warmup),
        "static_threshold": float(last_static_q),
        "gaussian_4sigma_threshold": float(last_gauss_thr),
        "years": yearly_reports,
        "aggregate": {
            m: _compute_binary_metrics(*agg_counts[m]) for m in eval_methods
        },
    }


def run_continuous_100k_experiment(
    caida: CAIDARelationships,
    mrt_2026_path: str | Path,
    *,
    max_updates: int = 120_000,
    target_alpha: float = DEFAULT_TARGET_FDR,
    seed: int = 42,
) -> dict[str, Any]:
    """Run all 6 methods over a 100k+ continuous real RIPE RIS 2026 MRT stream."""
    t_stream_start = time.perf_counter()
    raw = list(
        stream_mrt_updates(mrt_2026_path, collector="rrc00", max_updates=max_updates)
    )
    t_stream = time.perf_counter() - t_stream_start

    anns = [u for u in raw if u.update_type == "A"]
    withdrawals = len(raw) - len(anns)
    fit_warm = anns[:2000]
    cal_warm = anns[2000:4000]
    test_anns = anns[4000:]

    t_eval_start = time.perf_counter()
    sc = NonConformityScorer(ASEmbedder(caida=caida), caida=caida)
    sc.fit_baseline(fit_warm)

    cal_bds = [sc.score_components(u) for u in cal_warm]
    cal_scores = np.array([b.score for b in cal_bds], dtype=np.float64)
    cal_feats = np.array(
        [(b.d_shift, b.v_origin, b.v_valley, b.v_loop) for b in cal_bds],
        dtype=np.float64,
    )

    qaci_open = QuarantinedAdaptiveConformalCalibrator(
        target_alpha=target_alpha, window_size=1000
    )
    qaci_open.warm_fill(cal_scores[-1000:].tolist())
    qaci_closed = QuarantinedAdaptiveConformalCalibrator(
        target_alpha=target_alpha, window_size=1000
    )
    qaci_closed.warm_fill(cal_scores[-1000:].tolist())
    naive = _NaiveACIBaseline(cal_scores, target_alpha=target_alpha, window_size=1000)
    static_q = float(np.quantile(cal_scores, 1.0 - target_alpha))
    gauss_thr = float(
        cal_scores.mean() + 4.0 * max(1e-6, float(cal_scores.std(ddof=1)))
    )
    iso = IsolationForest(contamination=target_alpha, random_state=seed).fit(cal_feats)
    lof = LocalOutlierFactor(
        n_neighbors=20, contamination=target_alpha, novelty=True
    ).fit(cal_feats)

    test_bds = [sc.score_components(u) for u in test_anns]
    test_scores = np.array([b.score for b in test_bds], dtype=np.float64)
    test_feats = np.array(
        [(b.d_shift, b.v_origin, b.v_valley, b.v_loop) for b in test_bds],
        dtype=np.float64,
    )
    iso_al = iso.predict(test_feats) == -1
    lof_al = lof.predict(test_feats) == -1

    eval_methods = (*SIX_METHODS, "closed_loop_quarantined_aci")
    alert_counts = dict.fromkeys(eval_methods, 0)
    for bd in test_bds:
        val = float(bd.score)
        diag_open = qaci_open.step(val)
        if _qaci_alert(diag_open):
            alert_counts["quarantined_aci"] += 1

        diag_closed = qaci_closed.step(val)
        if _qaci_alert(diag_closed):
            alert_counts["closed_loop_quarantined_aci"] += 1
            # Closed-loop structural verification proxy: re-admit only 0-violation updates
            if bd.v_origin == 0.0 and bd.v_valley == 0.0 and bd.v_loop == 0.0:
                qaci_closed.admit_verified_benign(val, update_alpha=False)

        if naive.step(val):
            alert_counts["naive_aci"] += 1
    alert_counts["static_conformal"] = int(np.sum(test_scores > static_q))
    alert_counts["gaussian_4sigma"] = int(np.sum(test_scores > gauss_thr))
    alert_counts["isolation_forest"] = int(np.sum(iso_al))
    alert_counts["lof"] = int(np.sum(lof_al))

    t_eval = time.perf_counter() - t_eval_start
    n_test = len(test_anns)
    open_cw = qaci_open.clean_window()
    closed_cw = qaci_closed.clean_window()
    return {
        "experiment": "continuous_100k_mrt_stream",
        "total_updates_streamed": len(raw),
        "announcements_streamed": len(anns),
        "withdrawals_streamed": withdrawals,
        "evaluated_announcements": n_test,
        "stream_elapsed_s": round(t_stream, 3),
        "stream_throughput_ups": round(len(raw) / max(1e-6, t_stream), 1),
        "eval_elapsed_s": round(t_eval, 3),
        "eval_throughput_ups": round(n_test / max(1e-6, t_eval), 1),
        "score_mean": float(test_scores.mean()),
        "score_p95": float(np.quantile(test_scores, 0.95)),
        "score_p99": float(np.quantile(test_scores, 0.99)),
        "qaci_open_quarantined_len": qaci_open.quarantined_count,
        "qaci_open_total_quarantined": qaci_open.total_quarantined,
        "qaci_open_clean_max": float(np.max(open_cw)) if open_cw.size else 0.0,
        "qaci_closed_quarantined_len": qaci_closed.quarantined_count,
        "qaci_closed_total_quarantined": qaci_closed.total_quarantined,
        "qaci_closed_clean_max": float(np.max(closed_cw)) if closed_cw.size else 0.0,
        "methods": {
            m: {
                "alerts": int(alert_counts[m]),
                "alert_rate": float(alert_counts[m] / max(1, n_test)),
            }
            for m in eval_methods
        },
    }


def run_combined_drift_burst_experiment(
    *,
    caida: CAIDARelationships | None = None,
    mrt_2026_path: str | Path | None = None,
    target_alpha: float = DEFAULT_TARGET_FDR,
    window_size: int = 500,
    gamma: float = 0.005,
    drift_steps: int = 1000,
    burst_size: int = 500,
    post_benign_steps: int = 500,
    probe_count: int = 50,
    seed: int = DEFAULT_SEED,
) -> dict[str, Any]:
    """Stress-test Q-ACI under real RIPE RIS peer-regime drift followed by a 500-attack burst.

    Transitions cleanly across two real RIPE RIS ``rrc00`` valley-free peer regimes
    (baseline peer ``AS24482`` to multi-peer ``rrc00`` updates) followed by a sustained
    CAIDA-grounded attack burst and post-burst attack probes:
      - ``gaussian_4sigma``, ``static_conformal``, ``isolation_forest``, ``lof``
        fail under the real peer-regime shift;
      - ``naive_aci`` tracks the shift but collapses during the 500-attack burst;
      - feedback-free ``quarantined_aci`` tracks moderate covariate drift via
        strict-FIFO admission within the Tukey outer fence and isolates the
        sustained attack burst without oracle labels;
      - ``closed_loop_quarantined_aci`` adds observable structural zero-violation admission.
    """
    caida_rel = caida or CAIDARelationships.from_file(
        DEFAULT_DATA_DIR / "20261101.as-rel2.txt.bz2"
    )
    mrt_path = Path(mrt_2026_path or (DEFAULT_DATA_DIR / "updates.20261115.1200.gz"))
    all_ann = list(
        stream_mrt_updates(
            mrt_path,
            collector="rrc00",
            max_updates=max(50_000, 30 * (drift_steps + post_benign_steps)),
            include_withdrawals=False,
        )
    )
    vf_ann = [
        u for u in all_ann if validate_valley_free(u.as_path, caida_rel).is_valley_free
    ]
    u_r1 = [u for u in vf_ann if u.peer_asn == 24482]
    u_r2 = [u for u in vf_ann if u.peer_asn != 24482]
    if len(u_r1) < 400 or len(u_r2) < drift_steps + post_benign_steps:
        raise RuntimeError(
            f"Insufficient real rrc00 regime samples: r1={len(u_r1)}, r2={len(u_r2)}"
        )

    fit_n = min(300, len(u_r1) // 2)
    fit_upds = u_r1[:fit_n]
    cal_upds = u_r1[fit_n:]
    drift_upds = u_r2[:drift_steps]
    post_upds = u_r2[drift_steps : drift_steps + post_benign_steps]

    rng = random.Random(int(seed))
    attacker_pool = list(caida_rel.stub_asns[:600])
    attack_kinds = (
        "route_leak",
        "subprefix_hijack",
        "exact_prefix_hijack",
        "as_path_poisoning",
    )
    burst_upds = [
        _synthesize_caida_attack_update(
            rng,
            caida_rel,
            fit_upds[i % len(fit_upds)],
            attack_kinds[i % len(attack_kinds)],
            float(i + 1),
            attacker_pool,
        )
        for i in range(burst_size)
    ]
    probe_upds = [
        _synthesize_caida_attack_update(
            rng,
            caida_rel,
            fit_upds[(150 + i) % len(fit_upds)],
            attack_kinds[i % len(attack_kinds)],
            float(1000 + i),
            attacker_pool,
        )
        for i in range(probe_count)
    ]

    sc = NonConformityScorer(ASEmbedder(caida=caida_rel), caida=caida_rel)
    sc.fit_baseline(fit_upds)
    cal_bds = [sc.score_components(u) for u in cal_upds]
    cal_scores = np.array([b.score for b in cal_bds], dtype=np.float64)
    cal_feats = np.array(
        [(b.d_shift, b.v_origin, b.v_valley, b.v_loop) for b in cal_bds],
        dtype=np.float64,
    )

    items: list[tuple[BGPUpdate, bool]] = (
        [(u, False) for u in drift_upds]
        + [(u, True) for u in burst_upds]
        + [(u, False) for u in post_upds]
        + [(u, True) for u in probe_upds]
    )
    test_bds = [sc.score_components(u) for u, _ in items]
    all_feats = np.array(
        [(b.d_shift, b.v_origin, b.v_valley, b.v_loop) for b in test_bds],
        dtype=np.float64,
    )

    static_q = float(np.quantile(cal_scores, 1.0 - target_alpha))
    gauss_thr = float(
        cal_scores.mean() + 4.0 * max(1e-6, float(cal_scores.std(ddof=1)))
    )
    iso = IsolationForest(contamination=target_alpha, random_state=int(seed)).fit(
        cal_feats
    )
    lof = LocalOutlierFactor(
        n_neighbors=min(20, max(2, len(cal_feats) - 1)),
        contamination=target_alpha,
        novelty=True,
    ).fit(cal_feats)
    iso_alerts = iso.predict(all_feats) == -1
    lof_alerts = lof.predict(all_feats) == -1

    q_open = QuarantinedAdaptiveConformalCalibrator(
        target_alpha=target_alpha, window_size=window_size, gamma=gamma
    )
    q_open.warmup(cal_scores[-window_size:].tolist())
    q_closed = QuarantinedAdaptiveConformalCalibrator(
        target_alpha=target_alpha, window_size=window_size, gamma=gamma
    )
    q_closed.warmup(cal_scores[-window_size:].tolist())
    naive = _NaiveACIBaseline(
        cal_scores, target_alpha=target_alpha, window_size=window_size, gamma=gamma
    )

    eval_methods = (*SIX_METHODS, "closed_loop_quarantined_aci")
    buckets = ("overall", "covariate_drift", "burst_500", "post_burst_probes")
    phase_stats: dict[str, dict[str, list[int]]] = {
        m: {b: [0, 0, 0, 0] for b in buckets} for m in eval_methods
    }

    burst_end = len(drift_upds) + len(burst_upds)
    probe_start = burst_end + len(post_upds)

    for idx, ((_, is_att), bd) in enumerate(zip(items, test_bds)):
        val = float(bd.score)
        is_attack = bool(is_att)

        diag_open = q_open.step(val)
        al_open = _qaci_alert(diag_open)

        diag_closed = q_closed.step(val)
        al_closed = _qaci_alert(diag_closed)
        if al_closed and bd.v_origin == 0.0 and bd.v_valley == 0.0 and bd.v_loop == 0.0:
            q_closed.admit_verified_benign(val, update_alpha=False)

        al_naive = naive.step(val)

        decisions = {
            "quarantined_aci": al_open,
            "closed_loop_quarantined_aci": al_closed,
            "naive_aci": al_naive,
            "static_conformal": bool(val > static_q),
            "gaussian_4sigma": bool(val > gauss_thr),
            "isolation_forest": bool(iso_alerts[idx]),
            "lof": bool(lof_alerts[idx]),
        }

        active = ["overall"]
        if idx < len(drift_upds):
            active.append("covariate_drift")
        elif idx < burst_end:
            active.append("burst_500")
        elif idx >= probe_start:
            active.append("post_burst_probes")

        for m, alerted in decisions.items():
            for b in active:
                _record_outcome(phase_stats[m][b], is_attack, alerted)

    return {
        "experiment": "combined_covariate_drift_and_500_burst",
        "data_source": "ripe_ris_rrc00_peer_regime_shift",
        "baseline_peer_asn": 24482,
        "target_alpha": float(target_alpha),
        "static_threshold": float(static_q),
        "gaussian_4sigma_threshold": float(gauss_thr),
        "drift_steps": len(drift_upds),
        "burst_size": len(burst_upds),
        "post_benign_steps": len(post_upds),
        "probe_count": len(probe_upds),
        "qaci_open_clean_window_len": len(q_open),
        "qaci_open_quarantine_buffer_len": q_open.quarantined_count,
        "qaci_closed_clean_window_len": len(q_closed),
        "qaci_closed_quarantine_buffer_len": q_closed.quarantined_count,
        "methods": {
            m: {b: _compute_binary_metrics(*phase_stats[m][b]) for b in buckets}
            for m in eval_methods
        },
    }


__all__ = [
    "DEFAULT_SEED",
    "DEFAULT_TARGET_FDR",
    "SIX_METHODS",
    "EpochResult",
    "EpochSpec",
    "default_epochs",
    "evaluate_six_methods_on_labeled_stream",
    "run_combined_drift_burst_experiment",
    "run_continuous_100k_experiment",
    "run_drift_evaluation",
    "run_multiyear_mrt_experiment",
    "run_sustained_burst_experiment",
    "simulate_multiepoch_drift",
    "static_cutoff_from_baseline",
]
