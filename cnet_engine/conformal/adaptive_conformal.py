"""Quarantined Adaptive Conformal Inference (Q-ACI) + Benjamini-Hochberg FDR.

A textbook-grounded, **zero-magic-number** streaming conformal calibrator for
non-stationary, unlabeled anomaly scores ``S_t``.

Building blocks (all grounded in published statistics):

* **Two-sided Gibbs & Candes (NeurIPS 2021) ACI**: maintain a strict finite-``W``
  FIFO calibration window ``W_t`` of scores, an empirical p-value
  ``p_t = (1 + #{s in W_t : s >= S_t}) / (|W_t| + 1)``, an effective level
  ``alpha_eff = max(alpha_t, min(target_alpha, 1 / (|W_t| + 1)))``, the
  conformal quantile ``q_t = Quantile_{1 - alpha_eff}(W_t)``, and a single,
  100% consistent error term ``err_t = 1[p_t <= alpha_eff] == is_alert``.
  The level adapts across ``[ALPHA_MIN, ALPHA_MAX]`` via
  ``alpha_{t+1} = clip(alpha_t + gamma * (target_alpha - err_t), ALPHA_MIN, ALPHA_MAX)``
  with default ``gamma = 0.005`` (scale-matched to ``target_alpha = 0.01``).
* **Two-branch skew-robust Tukey (1977) fence quarantine**: with
  ``q1, q3, q875 = Quantile_{0.25, 0.75, 0.875}(W_t)``, ``iqr = q3 - q1``, and
  upper-tail spread ``4 * (q875 - q3)``, the fence is
  ``F(W_t) = max(q_t, q_target, q3 + k * min(iqr, 4 * (q875 - q3)))`` with
  canonical outer-fence multiplier ``k = 3.0`` (configurable via
  ``tukey_multiplier``, e.g., ``1.5`` for inner fence).
  - If ``is_alert`` and ``S_t > F(W_t)``: route ``S_t`` to
    ``_quarantine_buffer`` (never into ``W_t``) and freeze ``alpha_t`` when
    ``freeze_alpha_on_quarantine`` is True and ``alpha_t <= target_alpha``.
  - Otherwise (``S_t <= F(W_t)``): admit ``S_t`` into the strict finite-``W``
    FIFO ``_clean_window`` and apply the standard two-sided ACI update,
    preventing censoring self-truncation and guaranteeing finite-``W`` eviction
    under downward regime shifts.
* **Closed-loop external verifier hook**: ``admit_verified_benign`` admits
  confirmed benign observations into ``W_t`` (removing them from
  ``_quarantine_buffer`` if present).
* **Benjamini-Hochberg FDR** for batched p-values (textbook-exact).
"""

from __future__ import annotations

import bisect
from collections import deque
from collections.abc import Sequence

import numpy as np

ALPHA_MIN = 1e-4
ALPHA_MAX = 0.5


class QuarantinedAdaptiveConformalCalibrator:
    """Strict-FIFO two-sided ACI with two-branch Tukey fence quarantine."""

    def __init__(
        self,
        target_alpha: float = 0.01,
        window_size: int = 1000,
        gamma: float = 0.005,
        min_samples: int = 10,
        enable_quarantine: bool = True,
        enable_drift_promotion: bool = False,
        quarantine_maxlen: int | None = None,
        init_alpha: float | None = None,
        freeze_alpha_on_quarantine: bool = True,
        adaptation_rate: float | None = None,
        tukey_multiplier: float = 3.0,
    ) -> None:
        eff_gamma = gamma if adaptation_rate is None else adaptation_rate
        if not 0.0 < target_alpha < 1.0:
            raise ValueError(f"target_alpha must be in (0, 1), got {target_alpha}")
        if window_size <= 0:
            raise ValueError(f"window_size must be positive, got {window_size}")
        if eff_gamma <= 0.0:
            raise ValueError(f"gamma must be positive, got {eff_gamma}")
        if min_samples < 0:
            raise ValueError(f"min_samples must be non-negative, got {min_samples}")
        if tukey_multiplier <= 0.0:
            raise ValueError(
                f"tukey_multiplier must be positive, got {tukey_multiplier}"
            )

        self.target_alpha = float(target_alpha)
        self.window_size = int(window_size)
        self.gamma = float(eff_gamma)
        self.min_samples = int(min_samples)
        self.enable_quarantine = bool(enable_quarantine)
        # Retained as a no-op attribute for signature compatibility with legacy callers.
        self.enable_drift_promotion = bool(enable_drift_promotion)
        self.freeze_alpha_on_quarantine = bool(freeze_alpha_on_quarantine)
        self.tukey_multiplier = float(tukey_multiplier)
        self.alpha = float(target_alpha if init_alpha is None else init_alpha)

        self._clean_window: deque[float] = deque(maxlen=self.window_size)
        self._sorted_clean: list[float] = []
        self._quarantine_buffer: deque[float] = deque(maxlen=quarantine_maxlen)
        self._total_quarantined_count: int = 0

    # ------------------------------------------------------------------ #
    # Public window / buffer accessors
    # ------------------------------------------------------------------ #
    def window(self) -> np.ndarray:
        """Return the current clean calibration window as a float64 numpy array."""
        return np.asarray(self._clean_window, dtype=np.float64)

    def clean_window(self) -> np.ndarray:
        """Return the unpoisoned clean calibration window as a float64 array."""
        return self.window()

    @property
    def quarantine_window(self) -> deque[float]:
        """Live deque of quarantined (extreme) non-conformity scores."""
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

    # ------------------------------------------------------------------ #
    # Internal helpers
    # ------------------------------------------------------------------ #
    def _append_clean(self, score: float) -> None:
        """Admit *score* into the strict finite-W FIFO window and sorted mirror."""
        val = float(score)
        if len(self._clean_window) >= self.window_size:
            oldest = self._clean_window.popleft()
            del_idx = bisect.bisect_left(self._sorted_clean, oldest)
            self._sorted_clean.pop(del_idx)
        self._clean_window.append(val)
        bisect.insort(self._sorted_clean, val)

    @staticmethod
    def _sorted_quantile(arr: list[float], q: float) -> float:
        """Linearly interpolated ``(q)``-quantile of a *sorted* list, O(1)."""
        n = len(arr)
        if n == 0:
            return float("inf")
        q_clamped = max(0.0, min(1.0, q))
        pos = q_clamped * (n - 1)
        lo = int(pos)
        hi = min(lo + 1, n - 1)
        frac = pos - lo
        return float(arr[lo] * (1.0 - frac) + arr[hi] * frac)

    def p_value(self, score: float) -> float:
        """Empirical conformal p-value of *score* against ``_clean_window``."""
        n = len(self._sorted_clean)
        if n == 0:
            return 1.0
        idx = bisect.bisect_left(self._sorted_clean, float(score))
        ge_count = n - idx
        return float((1.0 + ge_count) / (n + 1.0))

    def _tukey_fence(self, q_t: float, q_target: float) -> float:
        """Skew-robust Tukey (1977) fence using upper-tail octile spread.

        Enforces ``fence >= max(q_t, q_target)`` so Proposition 2(a) holds
        exactly: ``S_t > fence`` implies ``is_alert`` and strict quarantine.
        """
        q1 = self._sorted_quantile(self._sorted_clean, 0.25)
        q3 = self._sorted_quantile(self._sorted_clean, 0.75)
        q875 = self._sorted_quantile(self._sorted_clean, 0.875)
        iqr = q3 - q1
        upper_spread = 4.0 * (q875 - q3)
        spread = min(iqr, upper_spread)
        return float(max(q_t, q_target, q3 + self.tukey_multiplier * spread))

    # ------------------------------------------------------------------ #
    # Warm-up & closed-loop feedback
    # ------------------------------------------------------------------ #
    def warmup(self, scores: Sequence[float]) -> None:
        """Populate the clean calibration window with baseline scores."""
        for score in scores:
            self._append_clean(float(score))

    def warm_fill(self, scores: Sequence[float]) -> None:
        """Alias of :meth:`warmup` (populate the clean window with baseline scores)."""
        self.warmup(scores)

    def admit_verified_benign(
        self,
        score: float,
        update_alpha: bool = False,
    ) -> None:
        """Admit an externally verified benign score into ``_clean_window``.

        When a quarantined observation is confirmed benign by downstream
        verification, admitting it lets the clean window track genuine extreme
        drift without admitting unverified attacks. ``update_alpha`` defaults to
        ``False`` so callers closing the loop after :meth:`step` do not apply
        a duplicate ACI update.
        """
        val = float(score)
        if self._quarantine_buffer:
            try:
                self._quarantine_buffer.remove(val)
            except ValueError:
                pass
        if update_alpha:
            n_clean = len(self._sorted_clean)
            alpha_eff = (
                max(
                    self.alpha,
                    min(self.target_alpha, 1.0 / (n_clean + 1.0)),
                )
                if n_clean >= self.min_samples
                else 0.0
            )
            err = 1 if (alpha_eff > 0.0 and self.p_value(val) <= alpha_eff) else 0
            alpha_next = self.alpha + self.gamma * (self.target_alpha - err)
            self.alpha = float(min(ALPHA_MAX, max(ALPHA_MIN, alpha_next)))
        self._append_clean(val)

    # ------------------------------------------------------------------ #
    # Core step
    # ------------------------------------------------------------------ #
    def step(
        self,
        score: float,
        force_quarantine: bool | None = None,
        *,
        is_alert_hypothesis: bool | None = None,
    ) -> dict[str, float | int | bool]:
        """Advance one step on *score* using two-sided ACI + two-branch Tukey quarantine.

        Routing (warm window, ``n = len(W_t) >= min_samples``):

        * ``is_alert and S_t > fence`` -> extreme outlier: route to
          ``_quarantine_buffer`` (never into ``W_t``); ``alpha_t`` is frozen
          when ``freeze_alpha_on_quarantine`` is True and
          ``alpha_t <= target_alpha``, or ACI-updated with ``err_t = 1``.
        * Otherwise (``S_t <= fence``) -> admit into strict FIFO ``W_t`` and
          apply the standard two-sided Gibbs & Candes ACI update over
          ``[ALPHA_MIN, ALPHA_MAX]``.

        Cold start (``n < min_samples``) bootstraps ``W_t`` with every score.
        ``is_alert_hypothesis`` is an optional downstream hint forcing
        quarantine on a flagged observation.
        """
        val = float(score)
        alpha_t = float(self.alpha)
        n_clean = len(self._sorted_clean)

        p_t = self.p_value(val)
        alpha_eff = (
            max(alpha_t, min(self.target_alpha, 1.0 / (n_clean + 1.0)))
            if n_clean >= self.min_samples
            else 0.0
        )
        # 100% consistent: the alert flag and the ACI error term are identical.
        is_alert = bool(alpha_eff > 0.0 and p_t <= alpha_eff)
        err_t = 1 if is_alert else 0
        q_t = self._sorted_quantile(self._sorted_clean, 1.0 - alpha_eff)

        if n_clean < self.min_samples:
            self._append_clean(val)
            alpha_next = self.alpha + self.gamma * (self.target_alpha - err_t)
            self.alpha = float(min(ALPHA_MAX, max(ALPHA_MIN, alpha_next)))
            return {
                "q_t": q_t,
                "p_t": p_t,
                "err_t": err_t,
                "is_alert": False,
                "alpha_t": alpha_t,
                "alpha_next": self.alpha,
                "alpha_eff": 0.0,
                "quarantined": False,
                "probationed": False,
                "fence": float("inf"),
                "promoted": False,
            }

        q_target = self._sorted_quantile(self._sorted_clean, 1.0 - self.target_alpha)
        fence = self._tukey_fence(q_t, q_target)

        if force_quarantine is not None:
            quarantined = bool(force_quarantine)
            extreme_quarantined = False
        elif not self.enable_quarantine:
            quarantined = False
            extreme_quarantined = False
        elif is_alert_hypothesis:
            quarantined = True
            extreme_quarantined = False
        elif is_alert and val > fence:
            quarantined = True
            extreme_quarantined = True
        else:
            quarantined = False
            extreme_quarantined = False

        if (
            extreme_quarantined
            and self.freeze_alpha_on_quarantine
            and alpha_t <= self.target_alpha
        ):
            alpha_next = alpha_t
        else:
            alpha_raw = self.alpha + self.gamma * (self.target_alpha - err_t)
            alpha_next = float(min(ALPHA_MAX, max(ALPHA_MIN, alpha_raw)))

        if quarantined:
            self._quarantine_buffer.append(val)
            self._total_quarantined_count += 1
        else:
            self._append_clean(val)

        self.alpha = float(alpha_next)
        return {
            "q_t": q_t,
            "p_t": p_t,
            "err_t": err_t,
            "is_alert": is_alert,
            "alpha_t": alpha_t,
            "alpha_next": self.alpha,
            "alpha_eff": alpha_eff,
            "quarantined": quarantined,
            "probationed": False,
            "fence": fence,
            "promoted": False,
        }

    # ------------------------------------------------------------------ #
    # Batch FDR
    # ------------------------------------------------------------------ #
    @staticmethod
    def benjamini_hochberg(
        p_values: Sequence[float],
        alpha: float,
    ) -> tuple[np.ndarray, list[int], list[bool]]:
        """Apply Benjamini-Hochberg FDR control over a batch of p-values.

        Textbook-exact: sort p-values, find the largest rank ``k*`` with
        ``p_{(k*)} <= (k*/m) * alpha``, and reject the top ``k*``.
        """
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
