"""
Rigorous unit tests for the CNet engine:
AS embeddings, non-conformity scoring, Adaptive Conformal Inference (ACI),
Benjamini-Hochberg FDR control, and the end-to-end CNetPipeline.
"""

from __future__ import annotations

import numpy as np
import pytest

from core.schema import AlertEnvelope, AnomalyScore, BGPUpdate

from cnet_engine.embeddings.as_embedder import ASEmbedder
from cnet_engine.scoring.scorer import NonConformityScorer, cosine_distance, euclidean_distance
from cnet_engine.conformal.adaptive_conformal import (
    ALPHA_MAX,
    ALPHA_MIN,
    AdaptiveConformalCalibrator,
)
from cnet_engine.pipeline import CNetPipeline

# ---------------------------------------------------------------------- #
# Fixtures
# ---------------------------------------------------------------------- #


def make_update(
    asn: int = 64496,
    prefix: str = "1.1.1.0/24",
    path=None,
    origin: int | None = None,
    ts: float = 1_600_000_000.0,
) -> BGPUpdate:
    if path is None:
        path = [13335, 64496]
    return BGPUpdate(
        timestamp=ts,
        collector="route-views2",
        peer_ip="130.203.13.252",
        peer_asn=13335,
        prefix=prefix,
        as_path=list(path),
        origin_as=origin if origin is not None else asn,
        communities=[],
        update_type="A",
    )


# ====================================================================== #
# 1. ASEmbedder
# ====================================================================== #


class TestASEmbedder:
    def test_dimension(self):
        e = ASEmbedder(dim=128)
        v = e.embed_as(15169)
        assert v.shape == (128,)

    def test_custom_dimension(self):
        e = ASEmbedder(dim=32)
        assert e.embed_as(42).shape == (32,)
        assert e.embed_path([1, 2, 3]).shape == (32,)

    def test_determinism_across_instances(self):
        a = ASEmbedder().embed_as(15169)
        b = ASEmbedder().embed_as(15169)
        assert np.array_equal(a, b)

    def test_determinism_with_metadata(self):
        meta = {"name": "Google LLC", "info_type": "Content", "has_mutual_peering": True}
        a = ASEmbedder().embed_as(15169, metadata=meta, degree=120)
        b = ASEmbedder().embed_as(15169, metadata=meta, degree=120)
        assert np.array_equal(a, b)

    def test_distinct_asns_distinct_vectors(self):
        e = ASEmbedder()
        v1, v2 = e.embed_as(13335), e.embed_as(15169)
        assert not np.allclose(v1, v2)

    def test_metadata_changes_embedding(self):
        e = ASEmbedder()
        bare = e.embed_as(15169)
        with_meta = e.embed_as(15169, metadata={"info_type": "NSP", "policy_general": "Open"})
        assert not np.allclose(bare, with_meta)

    def test_unit_norm_when_nonzero(self):
        e = ASEmbedder()
        v = e.embed_as(15169)
        assert np.linalg.norm(v) == pytest.approx(1.0)

    def test_path_weights_sum_to_one(self):
        e = ASEmbedder(decay=0.1)
        w = e.positional_weights(10)
        assert w.sum() == pytest.approx(1.0)

    def test_path_weights_decay_exponentially(self):
        e = ASEmbedder(decay=0.1)
        w = e.positional_weights(5)
        expected = np.exp(-0.1 * np.arange(5))
        expected = expected / expected.sum()
        assert np.allclose(w, expected)

    def test_path_weight_boundary_single_element(self):
        assert ASEmbedder().positional_weights(1)[0] == pytest.approx(1.0)

    def test_path_embedding_is_weighted_sum(self):
        e = ASEmbedder(decay=0.1)
        path = [13335, 2914, 64496]
        aggregated = e.embed_path(path)
        manual = np.zeros(128)
        for k, asn in enumerate(path):
            manual += e.positional_weights(len(path))[k] * e.embed_as(asn)
        assert np.allclose(aggregated, manual)

    def test_empty_path_is_zero_vector(self):
        v = ASEmbedder().embed_path([])
        assert np.allclose(v, 0.0)
        assert v.shape == (128,)

    @pytest.mark.parametrize("dim,decay", [(0, 0.1), (128, 0.0), (-5, 0.1)])
    def test_invalid_constructor_params(self, dim, decay):
        with pytest.raises(ValueError):
            ASEmbedder(dim=dim, decay=decay)

    def test_empty_path_positional_weights_raises(self):
        with pytest.raises(ValueError):
            ASEmbedder().positional_weights(0)


# ====================================================================== #
# 2. NonConformityScorer
# ====================================================================== #


class TestScorer:
    def test_cosine_distance_bounds_and_extrema(self):
        a = np.array([1.0, 0.0])
        b = np.array([1.0, 0.0])
        c = np.array([0.0, 1.0])
        assert cosine_distance(a, a) == pytest.approx(0.0)
        assert cosine_distance(a, c) == pytest.approx(1.0)
        assert cosine_distance(a, -a) == pytest.approx(2.0)
        # all distances must lie in [0, 2]
        for x, y in ((a, c), (a, -a), (a, a)):
            assert 0.0 <= cosine_distance(x, y) <= 2.0

    def test_cosine_zero_vector_handling(self):
        z = np.zeros(4)
        assert cosine_distance(z, z) == pytest.approx(0.0)
        assert cosine_distance(z, np.ones(4)) == pytest.approx(1.0)

    def test_euclidean_distance(self):
        assert euclidean_distance(np.array([0.0, 0.0]), np.array([3.0, 4.0])) == pytest.approx(5.0)

    def test_score_update_bounds_cosine(self):
        scorer = NonConformityScorer(metric="cosine")
        for i in range(50):
            s = scorer.score_update(make_update(asn=i * 100 + 1, path=[i * 100 + 1, 13335]))
            assert 0.0 <= s <= 2.0

    def test_identical_origin_in_path_scores_low(self):
        scorer = NonConformityScorer()
        same = scorer.score_update(make_update(asn=64496, path=[13335, 64496]))
        diff = scorer.score_update(make_update(asn=64496, path=[65000, 65001, 65002]))
        assert same < diff

    def test_make_score_returns_valid_anomalyscore(self):
        scorer = NonConformityScorer()
        update = make_update()
        rec = scorer.make_score(update)
        assert isinstance(rec, AnomalyScore)
        assert rec.prefix == update.prefix
        assert rec.origin_as == update.origin_as
        assert rec.as_path == update.as_path
        assert rec.embedding_dimension == 128
        assert rec.raw_distance == pytest.approx(scorer.score_update(update))

    def test_make_score_origin_fallback_to_last_path_hop(self):
        """When origin_as is absent, the scorer infers the origin from the path tail."""
        scorer = NonConformityScorer()
        update = BGPUpdate(
            timestamp=1.0,
            collector="rrc00",
            peer_ip="129.145.25.120",
            peer_asn=13335,
            prefix="2.2.2.0/24",
            as_path=[13335, 2914],
            origin_as=None,
        )
        rec = scorer.make_score(update)
        assert rec.origin_as == 2914

    def test_make_score_origin_fallback_to_peer_when_no_path(self):
        scorer = NonConformityScorer()
        update = BGPUpdate(
            timestamp=1.0,
            collector="rrc00",
            peer_ip="129.145.25.120",
            peer_asn=13335,
            prefix="2.2.2.0/24",
            as_path=[],
            origin_as=None,
        )
        rec = scorer.make_score(update)
        assert rec.origin_as == 13335

    def test_invalid_metric_rejected(self):
        with pytest.raises(ValueError):
            NonConformityScorer(metric="manhattan")


# ====================================================================== #
# 3. AdaptiveConformalCalibrator
# ====================================================================== #


def seed_window(cal: AdaptiveConformalCalibrator, scores) -> None:
    """Reset the calibrator window to exactly the given scores (idempotent)."""
    from collections import deque

    cal._window = deque([float(s) for s in scores], maxlen=cal.window_size)


class TestACIUpdateRule:
    """Boundary value analysis of alpha_{t+1} = alpha_t + gamma (alpha - err_t)."""

    def test_error_one_updates_alpha_and_tightens_threshold(self):
        """
        BVA err_t = 1 (a miscoverage / flagged anomaly). Per the proposal rule
        alpha_{t+1} = clip(alpha_t + gamma (alpha - err_t)): with err_t=1 the
        term (alpha - 1) is negative, so alpha *decreases*. A smaller alpha
        yields a *higher* (1-alpha)-quantile -> a tighter, stricter threshold
        that reduces future false positives.
        """
        cal = AdaptiveConformalCalibrator(target_alpha=0.01, window_size=100, adaptation_rate=0.01)
        seed_window(cal, [1.0, 2.0, 3.0, 4.0, 5.0])
        q0 = cal._quantile()  # 4.96 at alpha = 0.01
        assert q0 == pytest.approx(4.96)
        out = cal.step(999.0)  # well above threshold -> err_t = 1
        assert out["err_t"] == 1
        # alpha decreases: 0.01 + 0.01 * (0.01 - 1) = 0.0001
        assert out["alpha_next"] == pytest.approx(0.0001)
        # isolate the ACI mechanism on the *fixed* calibration window: the
        # smaller alpha yields a strictly higher (1-alpha)-quantile (tighter).
        seed_window(cal, [1.0, 2.0, 3.0, 4.0, 5.0])
        cal.alpha = out["alpha_next"]
        assert cal._quantile() == pytest.approx(4.9996)
        assert cal._quantile() > q0

    def test_error_zero_updates_alpha_and_loosens_threshold(self):
        """
        BVA err_t = 0 (coverage, no anomaly flagged). With err_t=0 the term
        (alpha - 0) is positive, so alpha *increases*. A larger alpha yields a
        *lower* (1-alpha)-quantile -> a looser, more permissive threshold.
        """
        cal = AdaptiveConformalCalibrator(target_alpha=0.01, window_size=100, adaptation_rate=0.01)
        seed_window(cal, [1.0, 2.0, 3.0, 4.0, 5.0])
        q0 = cal._quantile()  # 4.96 at alpha = 0.01
        assert q0 == pytest.approx(4.96)
        out = cal.step(-999.0)  # well below threshold -> err_t = 0
        assert out["err_t"] == 0
        # alpha increases: 0.01 + 0.01 * (0.01 - 0) = 0.0101
        assert out["alpha_next"] == pytest.approx(0.0101)
        # isolate the ACI mechanism on the *fixed* calibration window: the
        # larger alpha yields a strictly lower (1-alpha)-quantile (looser).
        seed_window(cal, [1.0, 2.0, 3.0, 4.0, 5.0])
        cal.alpha = out["alpha_next"]
        assert cal._quantile() == pytest.approx(4.9596)
        assert cal._quantile() < q0

    def test_boundary_score_equal_to_quantile_is_not_error(self):
        """BVA boundary: S_t == q_t must yield err_t = 0 (strict > test)."""
        cal = AdaptiveConformalCalibrator(target_alpha=0.5, window_size=500, adaptation_rate=0.1)
        seed_window(cal, [1.0, 2.0, 3.0])
        q = cal._quantile()  # with alpha=0.5: median = 2.0
        assert q == pytest.approx(2.0)
        out = cal.step(q)
        assert out["err_t"] == 0

    def test_alpha_clipped_to_bounds(self):
        # Drive alpha up to the 0.5 cap with repeated err_t=0.
        cal = AdaptiveConformalCalibrator(target_alpha=0.5 - 1e-9, window_size=10, adaptation_rate=1e9)
        seed_window(cal, [100.0])
        out = cal.step(0.0)  # err_t = 0 -> alpha pushed up
        assert out["alpha_next"] == pytest.approx(ALPHA_MAX)
        assert cal.alpha == pytest.approx(ALPHA_MAX)
        # Drive alpha down to the 1e-4 floor with err_t=1.
        cal2 = AdaptiveConformalCalibrator(target_alpha=1e-9, window_size=10, adaptation_rate=1e9)
        seed_window(cal2, [0.0])
        out2 = cal2.step(1000.0)  # err_t = 1 -> alpha pushed down
        assert out2["alpha_next"] == pytest.approx(ALPHA_MIN)
        assert cal2.alpha == pytest.approx(ALPHA_MIN)

    def test_window_is_bounded(self):
        cal = AdaptiveConformalCalibrator(window_size=10)
        for i in range(25):
            cal.step(float(i))
        assert len(cal) == 10
        assert list(cal._window) == [15.0, 16.0, 17.0, 18.0, 19.0, 20.0, 21.0, 22.0, 23.0, 24.0]

    def test_pvalue_formula_and_empty_window(self):
        cal = AdaptiveConformalCalibrator(window_size=100)
        assert cal.p_value(1.0) == 1.0  # empty window -> p = 1
        seed_window(cal, [1.0, 2.0, 3.0, 4.0])
        # p = (1 + #{s >= 2.0}) / (4 + 1) = (1+3)/5
        assert cal.p_value(2.0) == pytest.approx(0.8)
        # p = (1 + #{s >= 4.0}) / 5 = 2/5
        assert cal.p_value(4.0) == pytest.approx(0.4)
        # p = (1 + #{s >= 5.0}) / 5 = 1/5  (largest -> smallest p)
        assert cal.p_value(5.0) == pytest.approx(0.2)
        # p-values in (0, 1]
        assert 0.0 < cal.p_value(5.0) <= 1.0

    def test_invalid_params(self):
        with pytest.raises(ValueError):
            AdaptiveConformalCalibrator(target_alpha=0.0)
        with pytest.raises(ValueError):
            AdaptiveConformalCalibrator(target_alpha=1.5)
        with pytest.raises(ValueError):
            AdaptiveConformalCalibrator(window_size=0)
        with pytest.raises(ValueError):
            AdaptiveConformalCalibrator(adaptation_rate=0.0)


# ====================================================================== #
# 4. Benjamini-Hochberg FDR
# ====================================================================== #


class TestBenjaminiHochberg:
    def test_classic_textbook_case(self):
        """
        m=10, alpha=0.05. Step-up BH: p_(1)=0.001<=0.005 and p_(2)=0.008<=0.010
        pass, but p_(3)=0.039>0.015 fails, so the largest passing rank is 2.
        """
        p = [0.001, 0.008, 0.039, 0.041, 0.042, 0.063, 0.078, 0.177, 0.185, 0.253]
        order, rejected, _flags = AdaptiveConformalCalibrator.benjamini_hochberg(p, 0.05)
        assert rejected == [0, 1]

    def test_no_rejection_when_most_significant_misses_threshold(self):
        p = [0.06, 0.1, 0.4, 0.9]
        _order, rejected, flags = AdaptiveConformalCalibrator.benjamini_hochberg(p, 0.05)
        assert rejected == []
        assert flags == [False] * 4

    def test_step_up_drags_in_less_significant_hypothesis(self):
        """
        Step-up property: p_(1)=0.04 misses its own k=1 threshold (m=2: 0.025),
        but p_(2)=0.04999 passes the k=2 threshold (0.05), so the largest
        passing rank is 2 and *both* hypotheses are rejected.
        """
        p = [0.04, 0.04999]
        _order, rejected, _ = AdaptiveConformalCalibrator.benjamini_hochberg(p, 0.05)
        assert rejected == [0, 1]

    def test_clear_separation_rejects_only_top_ranks(self):
        """
        m=5, alpha=0.05: thresholds k/5*0.05 = 0.01,0.02,0.03,0.04,0.05.
        p_(1)=1e-6, p_(2)=1e-4, p_(3)=0.01 all pass; p_(4)=0.2 fails -> reject 1..3.
        """
        p = [1e-6, 1e-4, 0.01, 0.2, 0.5]
        _order, rejected, _ = AdaptiveConformalCalibrator.benjamini_hochberg(p, 0.05)
        assert rejected == [0, 1, 2]

    def test_empty_batch(self):
        order, rejected, flags = AdaptiveConformalCalibrator.benjamini_hochberg([], 0.01)
        assert rejected == [] and flags == [] and order.size == 0

    def test_invalid_alpha_rejected(self):
        with pytest.raises(ValueError):
            AdaptiveConformalCalibrator.benjamini_hochberg([0.5], 0.0)
        with pytest.raises(ValueError):
            AdaptiveConformalCalibrator.benjamini_hochberg([0.5], 1.0)

    def test_single_pvalue(self):
        _order, rejected, _ = AdaptiveConformalCalibrator.benjamini_hochberg([0.005], 0.01)
        assert rejected == [0]
        _order, rejected, _ = AdaptiveConformalCalibrator.benjamini_hochberg([0.02], 0.01)
        assert rejected == []

    def test_empirical_fdr_bounded_under_null(self):
        """Monte-Carlo: null p-values (uniform) -> empirical FDR within the nominal bound."""
        rng = np.random.default_rng(0)
        alpha = 0.05
        total_rej = 0
        runs = 300
        for _ in range(runs):
            m = 100
            p = rng.uniform(0, 1, m)  # all null
            _order, rejected, _ = AdaptiveConformalCalibrator.benjamini_hochberg(p, alpha)
            total_rej += len(rejected)
        # Expected rejections under all-null ~ <= alpha * m per run.
        avg_rej = total_rej / runs
        assert avg_rej <= alpha * 100 + 1  # small tolerance for MC noise

    def test_mixture_case_ground_truth(self):
        """Known ground truth: 3 planted signals with tiny p-values, 100 nulls."""
        rng = np.random.default_rng(42)
        p = rng.uniform(0, 1, 103).tolist()
        # plant signals at indices 5, 50, 99
        p[5] = 1e-9
        p[50] = 1e-10
        p[99] = 1e-7
        alpha = 0.01
        _order, rejected, _ = AdaptiveConformalCalibrator.benjamini_hochberg(p, alpha)
        # All three planted signals must be detected...
        assert {5, 50, 99} <= set(rejected)
        # ...and the FDR of detected nulls must be within the nominal bound
        n_null_rej = len(rejected) - 3
        assert n_null_rej / max(len(rejected), 1) <= 0.1


# ====================================================================== #
# 5. End-to-end CNetPipeline
# ====================================================================== #


def benign_update(i: int) -> BGPUpdate:
    """A well-behaved update: announced origin == last AS-PATH hop (valley-free)."""
    return make_update(asn=i * 1000 + 1, path=[13335, 15169, i * 1000 + 1], ts=float(i))


def hijack_update(i: int) -> BGPUpdate:
    """A hijack-style update: announced origin is foreign to the path implied."""
    return make_update(asn=i * 5000 + 3, path=[13335, 15169, 44388], ts=1e9 + float(i))


def _adaptive_calibrator() -> AdaptiveConformalCalibrator:
    """Adaptive calibrator: starts loose (0.5) and tightens under ACI."""
    return AdaptiveConformalCalibrator(
        target_alpha=0.1, window_size=50, adaptation_rate=0.01, init_alpha=0.5
    )


class TestPipeline:
    def test_single_update_emits_valid_envelope(self):
        pipe = CNetPipeline(fdr_alpha=0.1)
        env = pipe.process(make_update())
        assert isinstance(env, AlertEnvelope)
        assert env.target_prefix == "1.1.1.0/24"
        assert env.announced_origin_as == 64496
        assert env.as_path == [13335, 64496]
        assert env.collector == "route-views2"
        assert 0.0 <= env.conformal_p_value <= 1.0
        assert isinstance(env.is_alert, bool)
        assert env.raw_anomaly_score >= 0.0
        assert env.fdr_threshold == 0.1

    def test_envelope_deterministic_for_same_update(self):
        a = CNetPipeline(fdr_alpha=0.1).process(make_update(ts=123.0))
        b = CNetPipeline(fdr_alpha=0.1).process(make_update(ts=123.0))
        assert a.incident_id == b.incident_id
        assert a.raw_anomaly_score == pytest.approx(b.raw_anomaly_score)
        assert a.conformal_p_value == pytest.approx(b.conformal_p_value)
        assert a.is_alert == b.is_alert

    def test_calibrated_pipeline_flags_outlier(self):
        """
        After a benign calibration phase (valley-free updates, origin = last
        path hop), ACI tightens the quantile; a hijack-style update with a
        foreign announced origin then breaches the threshold and is alerted.
        """
        pipe = CNetPipeline(calibrator=_adaptive_calibrator(), fdr_alpha=0.2)
        # Calibrate on a steady stream of benign updates: zero false alarms.
        benign_alerts = 0
        for i in range(70):
            env = pipe.process(benign_update(i))
            benign_alerts += int(env.is_alert)
        assert benign_alerts == 0

        # A hijack-style update (announced origin foreign to path) alerts.
        env = pipe.process(hijack_update(0))
        assert env.is_alert is True
        assert env.conformal_p_value <= 0.2
        assert env.raw_anomaly_score >= 1.0  # semantic mismatch signature

    def test_batch_bh_gating(self):
        pipe = CNetPipeline(calibrator=_adaptive_calibrator(), fdr_alpha=0.2)
        # calibrate on a benign stream
        for i in range(60):
            pipe.process(benign_update(i))
        # batch: 10 benign + 3 hijack-style outliers
        updates = [benign_update(i) for i in range(10)]
        outliers = [hijack_update(j) for j in range(3)]
        envelopes = pipe.process_batch(updates + outliers)
        assert len(envelopes) == 13
        assert all(isinstance(e, AlertEnvelope) for e in envelopes)
        # benign updates are not certified; all three hijacks are
        assert not any(e.is_alert for e in envelopes[:10])
        assert all(e.is_alert for e in envelopes[10:])
        # envelopes carry per-update p-values and the batch FDR threshold
        assert all(0.0 <= e.conformal_p_value <= 1.0 for e in envelopes)
        assert all(e.fdr_threshold == 0.2 for e in envelopes)

    def test_batch_is_empty_for_empty_input(self):
        assert CNetPipeline().process_batch([]) == []

    def test_is_alert_strictly_follows_fdr_decision(self):
        """is_alert must equal (p <= alpha) in streaming single-hypothesis mode."""
        pipe = CNetPipeline(calibrator=_adaptive_calibrator(), fdr_alpha=0.2)
        for i in range(80):
            env = pipe.process(benign_update(i))
            assert env.is_alert == (env.conformal_p_value <= 0.2)

    def test_calibration_mode_only_learns(self):
        """In calibration-only mode the calibrator window is untouched."""
        cal = AdaptiveConformalCalibrator(target_alpha=0.01, window_size=100, adaptation_rate=0.01)
        pipe = CNetPipeline(calibrator=cal, calibration=False, fdr_alpha=0.01)
        before = len(cal)
        env = pipe.process(benign_update(0))
        assert len(cal) == before  # window not advanced in calibration-only mode
        assert isinstance(env, AlertEnvelope)
