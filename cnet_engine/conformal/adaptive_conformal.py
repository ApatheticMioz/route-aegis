"""Quarantined Adaptive Conformal Inference (ACI) with Benjamini-Hochberg FDR control.

Implements streaming non-stationary conformal calibration (Gibbs & Candes,
NeurIPS 2021) augmented with **alert quarantine**: extreme/alerted test scores
(``p_t <= target_alpha`` or ``is_alert_hypothesis is True``) are routed to
``_quarantine_buffer`` instead of entering ``_clean_window``, preventing
sustained anomaly bursts from poisoning the empirical calibration distribution.
Confirmed benign tail observations can later enter ``_clean_window`` via
``admit_verified_benign(score)`` to track genuine distribution drift cleanly.
"""

from __future__ import annotations

import bisect
import math
from collections import deque
from collections.abc import Sequence

import numpy as np

ALPHA_MIN = 1e-4
ALPHA_MAX = 0.5


class QuarantinedAdaptiveConformalCalibrator:
    """Sliding-window ACI calibrator with tail-quarantine isolation and BH-FDR."""

    def __init__(
        self,
        target_alpha: float = 0.01,
        window_size: int = 1000,
        adaptation_rate: float = 0.05,
        init_alpha: float | None = None,
        quarantine_maxlen: int | None = None,
        quarantine: bool = True,
        min_samples: int = 10,
    ) -> None:
        if not 0.0 < target_alpha < 1.0:
            raise ValueError(f"target_alpha must be in (0, 1), got {target_alpha}")
        if window_size <= 0:
            raise ValueError(f"window_size must be positive, got {window_size}")
        if adaptation_rate <= 0.0:
            raise ValueError(f"adaptation_rate must be positive, got {adaptation_rate}")
        if min_samples < 0:
            raise ValueError(f"min_samples must be non-negative, got {min_samples}")
        self.target_alpha = float(target_alpha)
        self.window_size = int(window_size)
        self.gamma = float(adaptation_rate)
        self.alpha = float(target_alpha if init_alpha is None else init_alpha)
        self.quarantine = bool(quarantine)
        self.min_samples = int(min_samples)
        self._clean_window: deque[float] = deque()
        self._sorted_clean: list[float] = []
        self._quarantine_buffer: deque[float] = deque(maxlen=quarantine_maxlen)
        self._total_quarantined_count: int = 0
        self._recent_outcomes: deque[tuple[bool, float]] = deque(maxlen=16)
        self._drift_candidates: deque[float] = deque(maxlen=32)
        self._settling_steps_left: int = 0
        self._settling_upper: float = 0.0
        self._cooldown_steps_left: int = 0
        self._baseline_tail_anchor: float = 0.0

    def window(self) -> np.ndarray:
        """Return the current clean calibration window as a float64 numpy array."""
        return np.asarray(self._clean_window, dtype=np.float64)

    def clean_window(self) -> np.ndarray:
        """Return the unpoisoned clean calibration window as a float64 array."""
        return self.window()

    @property
    def quarantine_window(self) -> deque[float]:
        """Live deque of quarantined non-conformity scores."""
        return self._quarantine_buffer

    @property
    def quarantined_count(self) -> int:
        """Number of scores currently retained in the quarantine buffer."""
        return len(self._quarantine_buffer)

    @property
    def total_quarantined(self) -> int:
        """Cumulative count of quarantined updates observed over the stream."""
        return self._total_quarantined_count

    def quarantine_buffer(self) -> np.ndarray:
        """Return quarantined scores held outside the calibration window."""
        return np.asarray(self._quarantine_buffer, dtype=np.float64)

    def __len__(self) -> int:
        return len(self._clean_window)

    def _append_clean(self, score: float) -> None:
        val = float(score)
        if len(self._clean_window) >= self.window_size:
            oldest = self._clean_window.popleft()
            del_idx = bisect.bisect_left(self._sorted_clean, oldest)
            self._sorted_clean.pop(del_idx)
        self._clean_window.append(val)
        bisect.insort(self._sorted_clean, val)

    def warmup(self, scores: Sequence[float]) -> None:
        """Populate the clean calibration window with baseline scores before streaming."""
        for score in scores:
            self._append_clean(float(score))
        if len(self._sorted_clean) >= self.min_samples:
            self._baseline_tail_anchor = max(
                self._baseline_tail_anchor,
                self._sorted_quantile(self._sorted_clean, 1.0 - self.target_alpha),
            )

    def warm_fill(self, scores: Sequence[float]) -> None:
        """Populate the clean calibration window with baseline scores before streaming."""
        self.warmup(scores)

    def admit_verified_benign(
        self,
        score: float,
        update_alpha: bool = False,
    ) -> None:
        """Admit an externally verified benign score into ``_clean_window``.

        When an isolated/quarantined observation is confirmed benign by
        downstream investigation, admitting it allows ``_clean_window`` to track
        non-stationary benign drift without admitting unverified attacks.
        ``update_alpha`` defaults to ``False`` so callers closing the loop after
        :meth:`step` do not apply a duplicate ACI error update.
        """
        val = float(score)
        if self._quarantine_buffer:
            try:
                self._quarantine_buffer.remove(val)
            except ValueError:
                pass
        if update_alpha:
            q_t = self._quantile()
            err_t = 1 if (val > q_t) else 0
            alpha_next = self.alpha + self.gamma * (self.target_alpha - err_t)
            self.alpha = float(min(ALPHA_MAX, max(ALPHA_MIN, alpha_next)))
        self._append_clean(val)

    @staticmethod
    def _sorted_quantile(arr: list[float], q: float) -> float:
        n = len(arr)
        if n == 0:
            return float("inf")
        q_clamped = max(0.0, min(1.0, q))
        pos = q_clamped * (n - 1)
        lo = int(pos)
        hi = min(lo + 1, n - 1)
        frac = pos - lo
        return float(arr[lo] * (1.0 - frac) + arr[hi] * frac)

    def _trim_clean_recent(self, keep_count: int) -> None:
        min_resolution = math.ceil(1.0 / max(self.target_alpha, ALPHA_MIN)) + 10
        keep = max(
            self.min_samples,
            min(len(self._clean_window), max(keep_count, min_resolution)),
        )
        while len(self._clean_window) > keep:
            oldest = self._clean_window.popleft()
            del_idx = bisect.bisect_left(self._sorted_clean, oldest)
            self._sorted_clean.pop(del_idx)

    def _clean_stats(self) -> tuple[float, float, float, float]:
        if not self._sorted_clean:
            return 0.0, 0.02, 0.0, float("inf")
        med = self._sorted_quantile(self._sorted_clean, 0.5)
        q25 = self._sorted_quantile(self._sorted_clean, 0.25)
        q75 = self._sorted_quantile(self._sorted_clean, 0.75)
        q_tgt = self._sorted_quantile(self._sorted_clean, 1.0 - self.target_alpha)
        robust_scale = max(q75 - q25, 0.02)
        return med, robust_scale, q75, q_tgt

    @staticmethod
    def _is_moderate_drift_point(
        val: float,
        med: float,
        scale: float,
        q_tgt: float,
    ) -> bool:
        return bool(
            (val - med) <= 4.5 * scale
            and (val - q_tgt) <= 3.0 * scale
            and (q_tgt <= 0.05 or val <= 1.85 * q_tgt)
        )

    def _maybe_promote_drift(
        self,
        med: float,
        scale: float,
        q_tgt: float,
    ) -> bool:
        """Promote coherent, bounded-dispersion shifted observations without oracle feedback."""
        if self._cooldown_steps_left > 0 or len(self._drift_candidates) < 4:
            return False
        recent_n = len(self._recent_outcomes)
        if recent_n < 5:
            return False
        exceed_cnt = sum(1 for is_exceed, _ in self._recent_outcomes if is_exceed)
        shifted_cnt = sum(1 for _, v in self._recent_outcomes if v > med + 1.0 * scale)
        if exceed_cnt < 3 or (shifted_cnt / recent_n) < 0.65:
            return False

        valid = [
            v
            for v in self._drift_candidates
            if self._is_moderate_drift_point(v, med, scale, q_tgt)
        ]
        if len(valid) < 4:
            return False
        cands = sorted(valid)
        cand_med = self._sorted_quantile(cands, 0.5)
        cand_iqr = self._sorted_quantile(cands, 0.75) - self._sorted_quantile(
            cands, 0.25
        )
        if cand_iqr > 2.0 * scale or not self._is_moderate_drift_point(
            cand_med, med, scale, q_tgt
        ):
            return False

        self._trim_clean_recent(max(self.min_samples, self.window_size // 5))
        for v in valid:
            if self._quarantine_buffer:
                try:
                    self._quarantine_buffer.remove(v)
                except ValueError:
                    pass
            self._append_clean(v)

        settling_span = max(cand_iqr, scale)
        self._settling_steps_left = 40
        self._cooldown_steps_left = max(120, self.window_size // 3)
        self._settling_upper = min(cand_med + 2.5 * settling_span, q_tgt + 3.0 * scale)
        self._baseline_tail_anchor = max(
            self._baseline_tail_anchor, cand_med + 1.5 * settling_span
        )
        self._drift_candidates.clear()
        self._recent_outcomes.clear()
        return True

    def _quantile(self) -> float:
        """Return the ``(1 - alpha_t)``-quantile over ``_clean_window`` in O(1)."""
        return self._sorted_quantile(self._sorted_clean, 1.0 - self.alpha)

    def p_value(self, score: float) -> float:
        """Empirical conformal p-value of *score* against ``_clean_window`` in O(log W)."""
        n = len(self._sorted_clean)
        if n == 0:
            return 1.0
        idx = bisect.bisect_left(self._sorted_clean, float(score))
        ge_count = n - idx
        return float((1.0 + ge_count) / (n + 1.0))

    def step(
        self,
        score: float,
        force_quarantine: bool | None = None,
        *,
        is_alert_hypothesis: bool | None = None,
    ) -> dict[str, float | int | bool]:
        """Advance one step on *score*, isolating extreme outliers into ``_quarantine_buffer``.

        Evaluates ``q_t = Q_{1-alpha_t}(_clean_window)``, ``err_t = 1[score > q_t]``,
        and conformal ``p_t = (1 + #{s_i >= score}) / (N + 1)``, updates
        ``alpha_{t+1} = clip(alpha_t + gamma * (target_alpha - err_t))``, quarantines
        tail anomalies beyond the baseline anchor guard, and promotes coherent
        bounded-dispersion regime shifts without external oracle feedback.
        """
        val = float(score)
        alpha_t = float(self.alpha)
        n_clean = len(self._sorted_clean)
        q_t = self._quantile()
        err_t = 1 if (val > q_t) else 0
        p_t = self.p_value(val)
        eff_alpha = (
            max(alpha_t, min(self.target_alpha, 1.0 / (n_clean + 1.0)))
            if n_clean >= self.min_samples
            else 0.0
        )

        alpha_next = alpha_t + self.gamma * (self.target_alpha - err_t)
        alpha_next = float(min(ALPHA_MAX, max(ALPHA_MIN, alpha_next)))

        med, scale, q75, q_tgt = self._clean_stats()
        if self._baseline_tail_anchor == 0.0 and n_clean >= self.min_samples:
            self._baseline_tail_anchor = q_tgt
        tail_ref = max(q_tgt, self._baseline_tail_anchor)

        if self._cooldown_steps_left > 0:
            self._cooldown_steps_left -= 1
        if self._settling_steps_left > 0:
            self._settling_steps_left -= 1
            in_settling_band = val <= self._settling_upper
        else:
            in_settling_band = False

        alert = bool(n_clean >= self.min_samples and p_t <= eff_alpha)
        if force_quarantine is not None:
            quarantined = bool(force_quarantine)
        elif self.quarantine and n_clean >= self.min_samples:
            quarantined = bool(
                bool(is_alert_hypothesis)
                or (
                    (p_t <= eff_alpha or err_t == 1)
                    and val > tail_ref + 0.5 * scale
                    and not in_settling_band
                )
            )
        else:
            quarantined = False

        promoted = False
        if quarantined:
            self._quarantine_buffer.append(val)
            self._total_quarantined_count += 1
            if (
                force_quarantine is None
                and self._cooldown_steps_left == 0
                and self._is_moderate_drift_point(val, med, scale, q_tgt)
            ):
                self._recent_outcomes.append((True, val))
                self._drift_candidates.append(val)
                promoted = self._maybe_promote_drift(med, scale, q_tgt)
        else:
            self._append_clean(val)
            if force_quarantine is None and self._cooldown_steps_left == 0:
                self._recent_outcomes.append((alert, val))
                if (alert or val > q75) and self._is_moderate_drift_point(
                    val, med, scale, q_tgt
                ):
                    self._drift_candidates.append(val)
                    if alert:
                        promoted = self._maybe_promote_drift(med, scale, q_tgt)
                elif (
                    val <= med + 0.5 * scale
                    and sum(1 for q, _ in list(self._recent_outcomes)[-10:] if q) == 0
                ):
                    self._drift_candidates.clear()

        self.alpha = alpha_next
        return {
            "q_t": q_t,
            "p_t": p_t,
            "err_t": err_t,
            "alpha_t": alpha_t,
            "alpha_next": alpha_next,
            "eff_alpha": eff_alpha,
            "quarantined": quarantined,
            "promoted": promoted,
        }

    @staticmethod
    def benjamini_hochberg(
        p_values: Sequence[float],
        alpha: float,
    ) -> tuple[np.ndarray, list[int], list[bool]]:
        """Apply Benjamini-Hochberg FDR control over a batch of p-values."""
        p = np.asarray(p_values, dtype=np.float64)
        m = int(p.size)
        if m == 0:
            return np.array([], dtype=int), [], []
        if not 0.0 < alpha < 1.0:
            raise ValueError(f"alpha must be in (0, 1), got {alpha}")
        order = np.argsort(p, kind="stable")
        ranks = np.arange(1, m + 1)
        thresholds = (ranks / m) * alpha
        passes = p[order] <= thresholds
        reject_rank = int(np.max(ranks[passes])) if np.any(passes) else 0
        reject_flags = [False] * m
        for idx in order[:reject_rank]:
            reject_flags[int(idx)] = True
        reject_indices = [i for i, flag in enumerate(reject_flags) if flag]
        return order, reject_indices, reject_flags


AdaptiveConformalCalibrator = QuarantinedAdaptiveConformalCalibrator

__all__ = [
    "ALPHA_MAX",
    "ALPHA_MIN",
    "AdaptiveConformalCalibrator",
    "QuarantinedAdaptiveConformalCalibrator",
]
