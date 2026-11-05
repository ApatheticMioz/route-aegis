"""
Online Adaptive Conformal Inference (ACI) with Benjamini-Hochberg FDR control.

Implements the streaming calibration loop of Gibbs & Cand`es
("Adaptive Conformal Inference Under Distribution Shift", NeurIPS 2021):

* A sliding calibration window ``W_t`` of size ``W`` holds recent
  non-conformity scores ``{S_tau}``.
* A time-varying significance level is updated each step:
      alpha_{t+1} = clip(alpha_t + gamma * (alpha - err_t), 1e-4, 0.5)
  where ``err_t = I(S_t > q_t)`` (miscoverage indicator) and ``gamma`` is the
  adaptation rate.
* The dynamic threshold ``q_t`` is the ``(1 - alpha_t)``-quantile of the window.
* The empirical conformal p-value is:
      p_t = (1 + sum_{tau in W_t} I(S_tau >= S_t)) / (|W_t| + 1)

On top of that, a Benjamini-Hochberg procedure controls the False Discovery
Rate across a batch (or stream) of test p-values, certifying ``E[FDR] <= alpha``.
"""

from __future__ import annotations

from collections import deque
from typing import List, Optional, Sequence

import numpy as np

# Boundaries for the adaptive significance level (see Gibbs & Candes 2021).
ALPHA_MIN = 1e-4
ALPHA_MAX = 0.5


class AdaptiveConformalCalibrator:
    """Sliding-window adaptive conformal calibrator with ACI + BH-FDR."""

    def __init__(
        self,
        target_alpha: float = 0.01,
        window_size: int = 500,
        adaptation_rate: float = 0.01,
        init_alpha: Optional[float] = None,
    ) -> None:
        if not 0.0 < target_alpha < 1.0:
            raise ValueError(f"target_alpha must be in (0, 1), got {target_alpha}")
        if window_size <= 0:
            raise ValueError(f"window_size must be positive, got {window_size}")
        if adaptation_rate <= 0.0:
            raise ValueError(f"adaptation_rate must be positive, got {adaptation_rate}")
        self.target_alpha = float(target_alpha)
        self.window_size = int(window_size)
        self.gamma = float(adaptation_rate)
        self.alpha = float(target_alpha if init_alpha is None else init_alpha)
        self._window: deque[float] = deque(maxlen=self.window_size)

    # ------------------------------------------------------------------ #
    # Sliding window helpers
    # ------------------------------------------------------------------ #

    def window(self) -> np.ndarray:
        """Current calibration window as a numpy array (may be empty)."""
        return np.array(self._window, dtype=np.float64)

    def __len__(self) -> int:
        return len(self._window)

    def _quantile(self) -> float:
        """``q_t = Quantile(1 - alpha_t; {S_tau}_W)`` (or ``+inf`` if empty)."""
        if not self._window:
            return float("inf")
        scores = np.asarray(self._window, dtype=np.float64)
        return float(np.quantile(scores, 1.0 - self.alpha))

    # ------------------------------------------------------------------ #
    # ACI step
    # ------------------------------------------------------------------ #

    def step(self, score: float) -> dict:
        """
        Advance the calibrator one timestep on a new score ``S_t``.

        Returns a dict with the current-step diagnostics:
          * ``q_t``   - dynamic threshold used for this step
          * ``p_t``   - empirical conformal p-value
          * ``err_t`` - miscoverage indicator ``I(S_t > q_t)``
          * ``alpha_next`` - updated significance level for the next step

        The calibrator window is updated in place (score appended), and the
        stored ``alpha`` advances to ``alpha_{t+1}``.
        """
        q_t = self._quantile()
        # Miscoverage indicator against the current threshold.
        err_t = 1 if (score > q_t) else 0
        # Empirical conformal p-value over the *current* window (pre-append),
        # matching p_t = (1 + sum I(S_tau >= S_t)) / (|W_t| + 1).
        window = self.window()
        if window.size > 0:
            p_t = float((1.0 + np.sum(window >= score)) / (window.size + 1.0))
        else:
            p_t = 1.0
        # ACI update rule.
        alpha_next = self.alpha + self.gamma * (self.target_alpha - err_t)
        alpha_next = float(min(ALPHA_MAX, max(ALPHA_MIN, alpha_next)))
        # Commit state.
        self._window.append(float(score))
        self.alpha = alpha_next
        return {"q_t": q_t, "p_t": p_t, "err_t": err_t, "alpha_next": alpha_next}

    def p_value(self, score: float) -> float:
        """Empirical conformal p-value of ``score`` against the current window."""
        window = self.window()
        if window.size == 0:
            return 1.0
        return float((1.0 + np.sum(window >= score)) / (window.size + 1.0))

    # ------------------------------------------------------------------ #
    # Benjamini-Hochberg FDR control
    # ------------------------------------------------------------------ #

    @staticmethod
    def benjamini_hochberg(
        p_values: Sequence[float],
        alpha: float,
    ) -> tuple[np.ndarray, List[int], List[int]]:
        """
        Apply the Benjamini-Hochberg procedure to a batch of p-values.

        Returns:
          * ``sorted_indices`` - indices sorted by ascending p-value
          * ``reject_indices`` - indices of hypotheses rejected (in original
            order), i.e. those with rank ``k`` satisfying ``p_(k) <= (k/m)*alpha``
          * ``reject_flags``   - boolean mask over the original order

        The BH decision identifies the largest ``k`` such that
        ``p_(k) <= (k / m) * alpha`` and rejects hypotheses ``1..k``. This
        controls ``E[FDR] <= alpha`` when the null p-values are independent.
        """
        p = np.asarray(p_values, dtype=np.float64)
        m = int(p.size)
        if m == 0:
            return np.array([], dtype=int), [], []
        if not (0.0 < alpha < 1.0):
            raise ValueError(f"alpha must be in (0, 1), got {alpha}")
        order = np.argsort(p, kind="stable")
        thresholds = (np.arange(1, m + 1) / m) * alpha
        # Largest k where the k-th order statistic clears its BH threshold.
        ranks = np.arange(1, m + 1)
        passes = p[order] <= thresholds
        reject_rank = int(np.max(ranks[passes])) if np.any(passes) else 0
        reject_sorted = list(order[:reject_rank])
        reject_flags = [False] * m
        for idx in reject_sorted:
            reject_flags[idx] = True
        reject_indices = [i for i, f in enumerate(reject_flags) if f]
        return order, sorted(reject_indices), reject_flags
