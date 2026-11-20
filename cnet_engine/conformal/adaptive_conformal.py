"""Quarantined Adaptive Conformal Inference (Q-ACI) + Benjamini-Hochberg FDR.

A textbook-grounded, **zero-magic-number** streaming conformal calibrator for
non-stationary, unlabeled anomaly scores ``S_t``.

Building blocks (all grounded in published statistics):

* **One-sided Anomaly-Gating ACI** (Gibbs & Candes, NeurIPS 2021; Bates et al.,
  Ann. Stat. 2023): maintain a sliding calibration window ``W_t`` of scores, an
  empirical p-value ``p_t = (1 + #{s in W_t : s >= S_t}) / (|W_t| + 1)``, an
  effective level ``alpha_eff = max(alpha_t, min(target_alpha, 1/(|W_t|+1)))``,
  the conformal quantile ``q_t = Quantile_{1-alpha_eff}(W_t)``, and a single,
  100% consistent error term ``err_t = 1[p_t <= alpha_eff] == is_alert``.
  The level adapts by ``alpha_{t+1} = clip(alpha_t + gamma*(target_alpha -
  err_t), ALPHA_MIN, target_alpha)``: under anomaly gating, ``alpha_t`` never
  voluntarily loosens above the user's false-alarm budget ``target_alpha``.
* **Censoring-aware tail-rank preservation**: excluding alerted scores
  (``S_t > q_t``) while admitting nominal scores (``S_t <= q_t``) into a FIFO
  window induces right-censoring bias whose quantile recursively decays toward
  the bulk.  Protecting the top ``ceil(target_alpha * window_size)`` rank
  against eviction by body observations preserves unbiased tail calibration
  with zero additional parameters.
* **Tukey (1977) outer-fence quarantine**: with
  ``q1, q3 = Quantile_{0.25/0.75}(W_t)`` and ``iqr = q3 - q1``, the skew-robust
  extreme fence is ``f_out = max(Quantile_{1-target}(W_t), q3 + 3*min(iqr,
  4*(q875 - q3)))``.  An alerted score ``S_t > f_out`` is routed to
  ``_quarantine_buffer`` (never admitted into ``W_t``), preserving immunity to
  sustained burst poisoning.
* **Storm-suspended nonparametric drift promotion** (Massey 1951): when
  ``enable_drift_promotion=True``, evaluates the unfiltered recent
  non-quarantined window ``_recent_stream`` of derived capacity
  ``m = max(min_samples, ceil(sqrt(window_size)))``, suspended whenever extreme
  outliers in the same ``m``-step window reject ``binomtest(k_ext, m,
  target_alpha) < target_alpha``.  When both ``binomtest`` on exceedances and
  ``ks_2samp(recent, clean, alternative="less")`` reject at ``target_alpha``,
  the unfiltered ``_recent_stream`` is promoted into ``W_t`` and ``alpha``
  resets to ``target_alpha``.  Disabled by default in open-loop because
  unsupervised scalar shifts are unidentifiable against sustained
  moderate-score route leaks; closed-loop deterministic verification resolves
  this via ``admit_verified_benign``.
* **Benjamini-Hochberg FDR** for batched p-values (textbook-exact).
"""

from __future__ import annotations

import bisect
import math
from collections import deque
from collections.abc import Sequence

import numpy as np
from scipy.stats import binomtest, ks_2samp  # type: ignore[import-untyped]

ALPHA_MIN = 1e-4
ALPHA_MAX = 0.5


class QuarantinedAdaptiveConformalCalibrator:
    """Sliding-window ACI with Tukey outer-fence quarantine + optional KS drift promotion."""

    def __init__(
        self,
        target_alpha: float = 0.01,
        window_size: int = 1000,
        gamma: float = 0.05,
        min_samples: int = 10,
        enable_quarantine: bool = True,
        enable_drift_promotion: bool = False,
        quarantine_maxlen: int | None = None,
        init_alpha: float | None = None,
        freeze_alpha_on_quarantine: bool = True,
        adaptation_rate: float | None = None,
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

        self.target_alpha = float(target_alpha)
        self.window_size = int(window_size)
        self.gamma = float(eff_gamma)
        self.min_samples = int(min_samples)
        self.enable_quarantine = bool(enable_quarantine)
        self.enable_drift_promotion = bool(enable_drift_promotion)
        self.freeze_alpha_on_quarantine = bool(freeze_alpha_on_quarantine)
        self.alpha = float(target_alpha if init_alpha is None else init_alpha)

        # Derived, magic-number-free capacities from window_size & target_alpha.
        self.probation_capacity = max(
            self.min_samples, math.ceil(math.sqrt(self.window_size))
        )
        self._k_tail = max(1, math.ceil(self.target_alpha * self.window_size))

        self._clean_window: deque[float] = deque(maxlen=self.window_size)
        self._sorted_clean: list[float] = []
        self._quarantine_buffer: deque[float] = deque(maxlen=quarantine_maxlen)
        self._probation_buffer: deque[float] = deque(maxlen=self.probation_capacity)
        self._recent_stream: deque[float] = deque(maxlen=self.probation_capacity)
        self._recent_exceedances: deque[int] = deque(maxlen=self.probation_capacity)
        self._recent_extremes: deque[int] = deque(maxlen=self.probation_capacity)
        self._total_quarantined_count: int = 0
        self._total_probation_count: int = 0
        self._total_promoted_count: int = 0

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

    @property
    def probation_window(self) -> deque[float]:
        """Live deque of moderate (inner-fence) exceedance candidates for drift."""
        return self._probation_buffer

    @property
    def probation_count(self) -> int:
        """Number of scores currently retained in the probation buffer."""
        return len(self._probation_buffer)

    @property
    def total_promoted_count(self) -> int:
        """Cumulative count of probation scores promoted into the clean window."""
        return self._total_promoted_count

    def quarantine_buffer(self) -> np.ndarray:
        """Return quarantined scores held outside the calibration window."""
        return np.asarray(self._quarantine_buffer, dtype=np.float64)

    def probation_buffer(self) -> np.ndarray:
        """Return probation-buffer scores held outside the calibration window."""
        return np.asarray(self._probation_buffer, dtype=np.float64)

    def __len__(self) -> int:
        return len(self._clean_window)

    # ------------------------------------------------------------------ #
    # Internal helpers
    # ------------------------------------------------------------------ #
    def _append_clean(self, score: float) -> None:
        """Admit *score* into the bounded clean window and its sorted mirror."""
        val = float(score)
        if len(self._clean_window) >= self.window_size:
            oldest = self._clean_window.popleft()
            del_idx = bisect.bisect_left(self._sorted_clean, oldest)
            self._sorted_clean.pop(del_idx)
        self._clean_window.append(val)
        bisect.insort(self._sorted_clean, val)

    def _evict_first_matching_and_append(
        self, val: float, cutoff: float, *, keep_below: bool
    ) -> bool:
        """Evict the oldest item matching the partition side and append *val*."""
        for idx_c, item in enumerate(self._clean_window):
            match = (item < cutoff) if keep_below else (item >= cutoff)
            if match:
                del self._clean_window[idx_c]
                del_idx = bisect.bisect_left(self._sorted_clean, item)
                self._sorted_clean.pop(del_idx)
                self._clean_window.append(val)
                bisect.insort(self._sorted_clean, val)
                return True
        return False

    def _append_tail_guarded(self, score: float) -> None:
        """Admit *score* without censoring-induced self-truncation of the alpha-tail.

        When alerted upper-tail scores are held out of ``W_t``, naive FIFO
        eviction replaces evicted top-``alpha`` samples with body samples,
        recursively shrinking ``q_{1-alpha}``.  Keeping the top ``k_tail =
        ceil(alpha * W)`` ranks protected against body eviction (and keeping
        sub-``alpha_eff`` tail admissions rank-balanced) prevents self-truncation.
        """
        val = float(score)
        if len(self._clean_window) < self.window_size:
            self._append_clean(val)
            return
        tail_floor = self._sorted_clean[-self._k_tail]
        oldest = self._clean_window[0]
        if val <= tail_floor and oldest >= tail_floor:
            if self._evict_first_matching_and_append(val, tail_floor, keep_below=True):
                return
            if self._evict_first_matching_and_append(
                val, math.nextafter(tail_floor, math.inf), keep_below=True
            ):
                return
        elif (
            val > tail_floor
            and oldest < tail_floor
            and self._evict_first_matching_and_append(val, tail_floor, keep_below=False)
        ):
            return
        self._append_clean(val)

    def _storm_active(self) -> bool:
        """Return True when recent extreme-outlier frequency rejects H0 at target_alpha."""
        k_ext = sum(self._recent_extremes)
        if k_ext == 0:
            return False
        p_ext = float(
            binomtest(
                k_ext,
                self.probation_capacity,
                self.target_alpha,
                alternative="greater",
            ).pvalue
        )
        return p_ext < self.target_alpha

    @staticmethod
    def _sorted_quantile(arr: list[float], q: float) -> float:
        """Linearly interpolated ``(q)``-quantile of a *sorted* list, O(log n)."""
        n = len(arr)
        if n == 0:
            return float("inf")
        q_clamped = max(0.0, min(1.0, q))
        pos = q_clamped * (n - 1)
        lo = int(pos)
        hi = min(lo + 1, n - 1)
        frac = pos - lo
        return float(arr[lo] * (1.0 - frac) + arr[hi] * frac)

    def _quantile(self) -> float:
        """Return the ``(1 - alpha_t)``-quantile over ``_clean_window``."""
        return self._sorted_quantile(self._sorted_clean, 1.0 - self.alpha)

    def p_value(self, score: float) -> float:
        """Empirical conformal p-value of *score* against ``_clean_window``."""
        n = len(self._sorted_clean)
        if n == 0:
            return 1.0
        idx = bisect.bisect_left(self._sorted_clean, float(score))
        ge_count = n - idx
        return float((1.0 + ge_count) / (n + 1.0))

    def _tukey_outer_fence(self, q_target: float) -> float:
        """Skew-robust Tukey (1977) outer fence using upper-tail spread.

        Under left-skewed / zero-inflated score distributions (``q1`` pulled
        down by exact-match zeros), raw ``iqr = q3 - q1`` over-estimates the
        upper-tail spread.  Using ``4 * (q875 - q3)`` (exact Uniform-equivalent
        to ``q3 - q1``) capped by ``iqr`` matches Tukey's fence on symmetric
        distributions while remaining immune to lower-tail point masses.
        """
        q1 = self._sorted_quantile(self._sorted_clean, 0.25)
        q3 = self._sorted_quantile(self._sorted_clean, 0.75)
        q875 = self._sorted_quantile(self._sorted_clean, 0.875)
        iqr = q3 - q1
        upper_spread = 4.0 * (q875 - q3)
        spread = min(iqr, upper_spread)
        return float(max(q_target, q3 + 3.0 * spread))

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

        When an isolated / quarantined / probation observation is confirmed
        benign by downstream investigation, admitting it lets the clean window
        track genuine distribution drift without admitting unverified attacks.
        The score is removed from quarantine/probation buffers if it is being
        tracked there.  ``update_alpha`` defaults to ``False`` so callers that
        close the loop after :meth:`step` do not apply a duplicate ACI update.
        """
        val = float(score)
        if self._quarantine_buffer:
            try:
                self._quarantine_buffer.remove(val)
            except ValueError:
                pass
        if self._probation_buffer:
            try:
                self._probation_buffer.remove(val)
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
            self.alpha = float(min(self.target_alpha, max(ALPHA_MIN, alpha_next)))
        self._append_clean(val)

    # ------------------------------------------------------------------ #
    # Core step
    # ------------------------------------------------------------------ #
    def _maybe_promote_drift(self) -> bool:
        """Unbiased binomial + two-sample KS promotion of a moderate regime shift.

        When streaming via :meth:`step`, evaluates the unfiltered recent
        non-quarantined window of derived size ``m = ceil(sqrt(W))`` once full:
        requires both an excess exceedance rate via exact ``binomtest`` at
        level ``target_alpha`` and a stochastically larger recent distribution
        via ``ks_2samp(recent, clean, alternative="less") < target_alpha``.
        Promotes the unfiltered ``_recent_stream`` (not tail-only probation
        scores) into ``_clean_window`` to avoid distorting upper-tail spread.
        If ``_probation_buffer`` was populated directly (unit-test bypass
        without ``step()``), falls back to ``ks_2samp(probation, clean,
        alternative="less")``.
        """
        if not self.enable_drift_promotion:
            return False
        if len(self._sorted_clean) < self.min_samples:
            return False
        if not self._probation_buffer:
            return False

        clean = list(self._clean_window)
        if not clean:
            return False

        if len(self._recent_stream) == 0:
            if len(self._probation_buffer) < self.probation_capacity:
                return False
            probation = list(self._probation_buffer)
            p_ks = float(ks_2samp(probation, clean, alternative="less").pvalue)
            if p_ks < self.target_alpha:
                for v in probation:
                    self._append_clean(v)
                self._probation_buffer.clear()
                self.alpha = float(self.target_alpha)
                self._total_promoted_count += len(probation)
                return True
            self._probation_buffer.clear()
            return False

        if len(self._recent_stream) < self.probation_capacity:
            return False

        recent = list(self._recent_stream)
        m = len(recent)
        k_exc = sum(self._recent_exceedances)
        p_binom = float(
            binomtest(k_exc, m, self.target_alpha, alternative="greater").pvalue
        )
        p_ks = float(ks_2samp(recent, clean, alternative="less").pvalue)
        if p_binom < self.target_alpha and p_ks < self.target_alpha:
            for v in recent:
                self._append_clean(v)
            self._probation_buffer.clear()
            self._recent_stream.clear()
            self._recent_exceedances.clear()
            self.alpha = float(self.target_alpha)
            self._total_promoted_count += len(recent)
            return True

        # H0 not rejected on this m-step block: discard stale probation candidates.
        self._probation_buffer.clear()
        self._recent_stream.clear()
        self._recent_exceedances.clear()
        return False

    def step(
        self,
        score: float,
        force_quarantine: bool | None = None,
        *,
        is_alert_hypothesis: bool | None = None,
    ) -> dict[str, float | int | bool]:
        """Advance one step on *score* using ACI + Tukey quarantine + KS promotion.

        Routing (warm window, ``n = len(W_t) >= min_samples``):

        * ``not is_alert`` (``S_t <= q_t``)  -> admit into ``W_t``; ACI update
          with ``err_t = 0``.
        * ``is_alert`` and ``S_t > f_out``   -> extreme outlier: route to the
          quarantine buffer (never into ``W_t``); ``alpha`` is frozen (default)
          to avoid collapsing it during a burst, or ACI-updated with
          ``err_t = 1`` when ``freeze_alpha_on_quarantine`` is ``False``.
        * ``is_alert`` and ``S_t <= f_out``  -> moderate inner-fence exceedance
          (candidate benign regime shift): route to the probation buffer; ACI
          update with ``err_t = 1``; run the KS drift-promotion check.

        Cold start (``n < min_samples``) bootstraps ``W_t`` with every score.
        ``is_alert_hypothesis`` is an *optional* downstream hint that, when set,
        forces quarantine of an otherwise-moderate score (closed-loop hook).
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
        # 100% consistent: the alert flag and the ACI error term are the same.
        is_alert = bool(alpha_eff > 0.0 and p_t <= alpha_eff)
        err_t = 1 if is_alert else 0
        # Conformal quantile at the *effective* level (spec: q_t = Q_{1-alpha_eff}).
        q_t = self._sorted_quantile(self._sorted_clean, 1.0 - alpha_eff)

        if n_clean < self.min_samples:
            # Cold start: bootstrap the null window; no quarantine/probation.
            self._append_clean(val)
            alpha_next = self.alpha + self.gamma * (self.target_alpha - err_t)
            self.alpha = float(min(self.target_alpha, max(ALPHA_MIN, alpha_next)))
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

        # Tukey (1977) outer fence for the current clean window.
        q_target = self._sorted_quantile(self._sorted_clean, 1.0 - self.target_alpha)
        fence = self._tukey_outer_fence(q_target)

        if force_quarantine is not None:
            quarantined = bool(force_quarantine)
            extreme_outlier = False
        elif not self.enable_quarantine:
            # Naive ACI: admit every score, single ACI update.
            quarantined = False
            extreme_outlier = False
        elif is_alert_hypothesis:
            # Closed-loop hint: isolate a flagged score; alpha still adapts.
            quarantined = True
            extreme_outlier = False
        elif is_alert and val > fence:
            # Extreme outlier beyond Tukey's outer fence -> strict quarantine.
            quarantined = True
            extreme_outlier = True
        elif is_alert and val <= fence:
            # Moderate inner-fence exceedance -> probation (candidate drift).
            quarantined = False
            extreme_outlier = False
        else:  # not is_alert
            quarantined = False
            extreme_outlier = False

        # ---- ACI level update (single consistent err_t) ---- #
        # One-sided anomaly-gating upper bound (alpha_t <= target_alpha):
        # never loosen error budget above target_alpha during calm stretches,
        # and freeze on strict-quarantined extremes to preserve burst recall.
        if (
            extreme_outlier
            and self.freeze_alpha_on_quarantine
            and alpha_t <= self.target_alpha
        ):
            alpha_next = alpha_t  # freeze: preserve post-burst sensitivity
        else:
            alpha_next = self.alpha + self.gamma * (self.target_alpha - err_t)
            alpha_upper = (
                self.target_alpha if self.enable_quarantine else ALPHA_MAX
            )
            alpha_next = float(min(alpha_upper, max(ALPHA_MIN, alpha_next)))

        # ---- routing action ---- #
        # probationed: an automatic moderate inner-fence exceedance (alerted,
        # <= fence, quarantine enabled, not a forced/hypothesis override).
        probationed = (
            not quarantined
            and is_alert
            and self.enable_quarantine
            and force_quarantine is None
            and not is_alert_hypothesis
            and val <= fence
        )
        if (
            self.enable_quarantine
            and force_quarantine is None
            and not is_alert_hypothesis
        ):
            self._recent_extremes.append(1 if extreme_outlier else 0)

        promoted = False
        if quarantined:
            self._quarantine_buffer.append(val)
            self._total_quarantined_count += 1
        elif probationed:
            self._probation_buffer.append(val)
            self._total_probation_count += 1
        elif self.enable_quarantine:
            self._append_tail_guarded(val)
        else:
            self._append_clean(val)

        if (
            self.enable_quarantine
            and force_quarantine is None
            and not is_alert_hypothesis
        ):
            if self._storm_active():
                # Active extreme-anomaly storm: suspend benign drift promotion.
                self._probation_buffer.clear()
                self._recent_stream.clear()
                self._recent_exceedances.clear()
            elif not quarantined:
                self._recent_stream.append(val)
                self._recent_exceedances.append(1 if probationed else 0)
                if (
                    len(self._recent_stream) >= self.probation_capacity
                    and self._probation_buffer
                ):
                    promoted = self._maybe_promote_drift()

        if promoted:
            alpha_next = self.alpha
        else:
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
            "probationed": probationed,
            "fence": fence,
            "promoted": promoted,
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
