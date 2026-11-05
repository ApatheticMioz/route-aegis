"""
Multi-epoch conformal drift evaluation (C7).

Empirically demonstrates, under realistic distribution shift, that an
*adaptive* calibrator keeps the False Discovery Rate (FDR) of the CNet gate at
or below the nominal target across time, while a **static** cutoff (the
BGPShield-style ``D_thresh`` frozen at calibration time) suffers severe FDR
degradation once the benign-score distribution shifts.

This is the drift story behind the Adaptive Conformal Inference (ACI) stage of
:mod:`cnet_engine.conformal.adaptive_conformal` (Gibbs & Candès, 2021): the
calibrator's ``(1 - alpha_t)``-quantile threshold ``q_t`` is *time-varying* and
re-estimates itself from a sliding calibration window, so it tracks the current
null distribution. A static threshold, fixed once and for all, cannot.

Three regimes are simulated, matching the CNet proposal's temporal taxonomy:

* **Epoch 0 — Baseline (2021-2023).** Stable benign score distribution.
* **Epoch 1 — Policy churn / IXP evolution (2024).** The benign distribution
  shifts upward (new IXP interconnects widen short paths; prepending changes
  the behavioral distance), inflating the null mass near the frozen cutoff.
* **Epoch 2 — Non-stationary shift (2025-2026).** A further, larger non-
  stationary shift of the benign mass.

Within each epoch the score distribution is stationary; the shift is *between*
epochs. The static baseline's ``D_thresh`` is the ``(1 - alpha)``-quantile of
the **Epoch-0** null (the BGPShield calibration cutoff) and is frozen for all
subsequent epochs. The ACI calibrator is warmed on the Epoch-0 baseline and its
sliding window then carries across epochs, so ``q_t`` re-estimates against the
current regime at every step.

The evaluation is **deterministic** (a fixed PRNG seed) so the reported FDR
figures are reproducible run-to-run and by the test-suite. All heavy objects
are numpy; no network access is performed here.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence

import numpy as np

from cnet_engine.conformal.adaptive_conformal import AdaptiveConformalCalibrator

# Fixed seed for reproducibility of the multi-epoch FDR figures.
DEFAULT_SEED = 20260105

# The conformal FDR target the CNet gate is designed to control.
DEFAULT_TARGET_FDR = 0.01


@dataclass(frozen=True)
class EpochSpec:
    """A simulation regime: a stationary benign/anomalous score mixture."""

    name: str
    n_updates: int
    p_anom: float
    null_mean: float
    null_std: float
    anom_mean: float
    anom_std: float


@dataclass
class EpochResult:
    """Per-regime detection / FDR outcome for one method (ACI or static)."""

    epoch: int
    name: str
    n_updates: int
    n_discovered: int
    n_false_positives: int
    n_true_positives: int
    empirical_fdr: float

    def as_dict(self) -> Dict[str, object]:
        return {
            "epoch": self.epoch,
            "name": self.name,
            "n_updates": self.n_updates,
            "n_discovered": self.n_discovered,
            "n_false_positives": self.n_false_positives,
            "n_true_positives": self.n_true_positives,
            "empirical_fdr": round(float(self.empirical_fdr), 6),
        }


def default_epochs() -> List[EpochSpec]:
    """The three CNet temporal regimes (baseline -> churn -> non-stationary).

    Score bands are chosen to match the *enriched* non-conformity scale
    (:mod:`cnet_engine.scoring.scorer`): benign traffic-engineering scores are
    low, and anomalous (leak / hijack) scores are high. The benign mean and
    variance *rise* across epochs, modeling policy churn and IXP-path widening;
    the anomalous band stays high and roughly stable, which is why a frozen
    cutoff that worked in Epoch 0 becomes hopelessly loose by Epoch 2.
    """
    return [
        EpochSpec(
            name="Epoch 0 (Baseline 2021-2023)",
            n_updates=1200,
            p_anom=0.20,
            null_mean=0.10,
            null_std=0.05,
            anom_mean=0.95,
            anom_std=0.10,
        ),
        EpochSpec(
            name="Epoch 1 (2024 Policy Churn / IXP evolution)",
            n_updates=1200,
            p_anom=0.20,
            null_mean=0.28,
            null_std=0.10,
            anom_mean=1.05,
            anom_std=0.10,
        ),
        EpochSpec(
            name="Epoch 2 (2025-2026 Non-Stationary Shift)",
            n_updates=1200,
            p_anom=0.20,
            null_mean=0.50,
            null_std=0.14,
            anom_mean=1.25,
            anom_std=0.08,
        ),
    ]


def _sample_epoch(
    spec: EpochSpec, rng: np.random.Generator
) -> tuple[np.ndarray, np.ndarray]:
    """Draw one epoch of scores; returns (scores, is_null) arrays (deterministic)."""
    scores = np.empty(spec.n_updates, dtype=np.float64)
    is_null = np.empty(spec.n_updates, dtype=bool)
    for t in range(spec.n_updates):
        if rng.random() < spec.p_anom:
            scores[t] = max(0.0, rng.normal(spec.anom_mean, spec.anom_std))
            is_null[t] = False
        else:
            scores[t] = max(0.0, rng.normal(spec.null_mean, spec.null_std))
            is_null[t] = True
    return scores, is_null


def _fdr(n_fp: int, n_tp: int) -> float:
    """Empirical FDR = FP / (FP + TP); 0.0 when nothing is discovered."""
    total = n_fp + n_tp
    return (n_fp / total) if total else 0.0


def static_cutoff_from_baseline(
    epoch: EpochSpec,
    target_fdr: float = DEFAULT_TARGET_FDR,
    rng: Optional[np.random.Generator] = None,
) -> float:
    """
    The BGPShield-style frozen cutoff: the ``(1 - target_fdr)``-quantile of the
    baseline (Epoch) benign score distribution.

    This is the static reference threshold that a non-adaptive BGPShield-style
    system would fix at calibration time and never update.
    """
    rng = rng if rng is not None else np.random.default_rng(0)
    scores, is_null = _sample_epoch(epoch, rng)
    null_scores = scores[is_null]
    return float(np.quantile(null_scores, 1.0 - target_fdr))


def run_drift_evaluation(
    epochs: Optional[Sequence[EpochSpec]] = None,
    target_fdr: float = DEFAULT_TARGET_FDR,
    seed: int = DEFAULT_SEED,
    window_size: int = 500,
    adaptation_rate: float = 0.01,
) -> Dict[str, object]:
    """
    Run the full multi-epoch drift experiment: ACI vs. a static BGPShield cutoff.

    Returns a structured, JSON-serializable report with per-epoch results for
    both methods, the frozen cutoff, and the headline demonstration that the
    static method's empirical FDR degrades far past ``target_fdr`` under shift
    while ACI stays at or below it.
    """
    epochs = list(epochs) if epochs is not None else default_epochs()
    rng = np.random.default_rng(seed)

    # 1. Frozen BGPShield cutoff from the baseline epoch's benign distribution.
    d_thresh = static_cutoff_from_baseline(epochs[0], target_fdr, rng)

    # 2. ACI calibrator warmed on a baseline calibration batch (regime-aligned,
    #    full window) so its (1-alpha)-quantile is meaningful before Epoch 0.
    cal = AdaptiveConformalCalibrator(
        target_alpha=target_fdr,
        window_size=window_size,
        adaptation_rate=adaptation_rate,
        init_alpha=target_fdr,
    )
    warm_null = np.clip(rng.normal(epochs[0].null_mean, epochs[0].null_std, window_size), 0.0, None)
    for s in warm_null:
        cal.step(float(s))

    ac_epochs: List[Dict[str, object]] = []
    st_epochs: List[Dict[str, object]] = []
    q_t_trace: List[float] = []

    for idx, epoch in enumerate(epochs):
        scores, is_null = _sample_epoch(epoch, rng)

        # --- ACI: adaptive threshold p_t <= target_fdr --- #
        ac_fp = ac_tp = 0
        for s, isn in zip(scores, is_null):
            diag = cal.step(float(s))
            if diag["p_t"] <= target_fdr:
                if isn:
                    ac_fp += 1
                else:
                    ac_tp += 1
        ac_epochs.append(
            {
                "epoch": idx,
                "name": epoch.name,
                "n_updates": epoch.n_updates,
                "n_discovered": ac_fp + ac_tp,
                "n_false_positives": ac_fp,
                "n_true_positives": ac_tp,
                "empirical_fdr": round(_fdr(ac_fp, ac_tp), 6),
            }
        )
        q_t_trace.append(float(cal._quantile()))

        # --- Static: frozen D_thresh (BGPShield) --- #
        st_fp = st_tp = 0
        for s, isn in zip(scores, is_null):
            if s > d_thresh:
                if isn:
                    st_fp += 1
                else:
                    st_tp += 1
        st_epochs.append(
            {
                "epoch": idx,
                "name": epoch.name,
                "n_updates": epoch.n_updates,
                "n_discovered": st_fp + st_tp,
                "n_false_positives": st_fp,
                "n_true_positives": st_tp,
                "empirical_fdr": round(_fdr(st_fp, st_tp), 6),
            }
        )

    ac_max_fdr = max(e["empirical_fdr"] for e in ac_epochs)
    st_max_fdr = max(e["empirical_fdr"] for e in st_epochs)
    return {
        "method": "ACI vs static BGPShield cutoff",
        "target_fdr": target_fdr,
        "seed": seed,
        "window_size": window_size,
        "adaptation_rate": adaptation_rate,
        "static_d_thresh": round(d_thresh, 6),
        "aci_q_t_trace": [round(x, 6) for x in q_t_trace],
        "aci": ac_epochs,
        "static": st_epochs,
        "aci_max_fdr": round(ac_max_fdr, 6),
        "static_max_fdr": round(st_max_fdr, 6),
        "aci_fdr_holds": bool(ac_max_fdr <= target_fdr),
        "static_fdr_degrades": bool(st_max_fdr > 0.25),
    }


# The full-scale evaluation runner (scripts/run_evaluation.py) imports the
# multi-epoch simulation under this semantic name; it is the same deterministic
# ACI-vs-static drift experiment.
simulate_multiepoch_drift = run_drift_evaluation


if __name__ == "__main__":  # pragma: no cover
    import json

    report = run_drift_evaluation()
    print(json.dumps(report, indent=2))
