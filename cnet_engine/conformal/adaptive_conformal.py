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
    """Sliding-window adaptive conformal calibrator with ACI + BH-FDR.

    Supports both:
    * Standard ACI (Gibbs & Candes 2021): unconditionally appends all scores to W_t.
    * Quarantined ACI (Q-ACI, quarantine=True): isolates non-conformal anomaly
      scores (err_t == 1) into a quarantine buffer W_quarantine so attack bursts
      do not inflate the decision quantile q_t (preventing anomaly masking).
    """

    def __init__(
        self,
        target_alpha: float = 0.01,
        window_size: int = 500,
        adaptation_rate: float = 0.01,
        init_alpha: Optional[float] = None,
        quarantine: bool = False,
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
        self._window: deque[float] = deque(maxlen=self.window_size)
        self._quarantine_window: deque[float] = deque(maxlen=self.window_size)
        self._total_quarantined_count: int = 0

    def warmup(self, scores: Sequence[float]) -> None:
        """Pre-populate the reference null window with known nominal calibration scores."""
        for s in scores:
            self._window.append(float(s))

    # ------------------------------------------------------------------ #
    # Sliding window helpers
    # ------------------------------------------------------------------ #

    def window(self) -> np.ndarray:
        """Current calibration window as a numpy array (may be empty)."""
        return np.array(self._window, dtype=np.float64)

    @property
    def quarantine_window(self) -> np.ndarray:
        """Current quarantine buffer as a numpy array."""
        return np.array(self._quarantine_window, dtype=np.float64)

    @property
    def quarantined_count(self) -> int:
        """Number of anomalous scores currently stored in the quarantine window."""
        return len(self._quarantine_window)

    @property
    def total_quarantined(self) -> int:
        """Cumulative total of scores routed to quarantine since initialization."""
        return self._total_quarantined_count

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

    def step(self, score: float, force_quarantine: Optional[bool] = None) -> dict:
        """
        Advance the calibrator one timestep on a new score ``S_t``.

        Returns a dict with the current-step diagnostics:
          * ``q_t``   - dynamic threshold used for this step
          * ``p_t``   - empirical conformal p-value
          * ``err_t`` - miscoverage indicator ``I(S_t > q_t)``
          * ``alpha_next`` - updated significance level for the next step
          * ``quarantined`` - whether this score was routed to quarantine

        The stored ``alpha`` advances to ``alpha_{t+1}``. When quarantine is
        active and ``err_t == 1``, the score is isolated from the reference
        null window to prevent threshold explosion during sustained attacks.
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

        # Commit state: Quarantined ACI defense against attack contamination.
        # Quarantine activates only after min_samples have been accumulated
        # in the null window, avoiding cold-start lockup on initial samples.
        can_quarantine = (len(self._window) >= self.min_samples)
        should_quarantine = (
            force_quarantine
            if force_quarantine is not None
            else (self.quarantine and err_t == 1 and can_quarantine)
        )
        if should_quarantine:
            self._quarantine_window.append(float(score))
            self._total_quarantined_count += 1
        else:
            self._window.append(float(score))

        self.alpha = alpha_next
        return {
            "q_t": q_t,
            "p_t": p_t,
            "err_t": err_t,
            "alpha_next": alpha_next,
            "quarantined": should_quarantine,
        }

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


class QuarantinedAdaptiveConformalCalibrator(AdaptiveConformalCalibrator):
    """Adaptive Conformal Calibrator with automatic anomaly quarantine (Q-ACI).

    Isolates non-conformal scores (err_t == 1) from the reference null window W_t,
    protecting the decision quantile q_t from inflation during persistent attacks.
    """

    def __init__(
        self,
        target_alpha: float = 0.01,
        window_size: int = 500,
        adaptation_rate: float = 0.01,
        init_alpha: Optional[float] = None,
        min_samples: int = 10,
    ) -> None:
        super().__init__(
            target_alpha=target_alpha,
            window_size=window_size,
            adaptation_rate=adaptation_rate,
            init_alpha=init_alpha,
            quarantine=True,
            min_samples=min_samples,
        )

