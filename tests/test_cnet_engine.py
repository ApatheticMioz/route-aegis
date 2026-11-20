"""Unit and integration tests for Stream 1 (``cnet_engine``).

Covers:
  - Deterministic O(L) feature-hashing structural ``ASEmbedder`` (harmonic + legacy)
  - Unlabeled ``NonConformityScorer`` (LPM supernet hijacks, MOAS, CAIDA leaks,
    loops/bogons) with exact scale-invariant RMS ablation toggles
  - Principled zero-magic-number Q-ACI: Gibbs & Candes base ACI with 100%
    consistent ``is_alert == err_t``, Tukey (1977) outer-fence quarantine,
    nonparametric two-sample KS drift promotion, burst-poisoning resistance,
    and the ``freeze`` vs ``update`` ``alpha_t`` A/B during strict quarantine
  - End-to-end ``CNetPipeline`` + BH-FDR (zero silent ``fdr_threshold`` mutation)
  - Strict Stream-1 isolation invariant (zero ``agentic_triage`` imports)
"""

from __future__ import annotations

import ast
from math import ceil, sqrt
from pathlib import Path

import numpy as np
import pytest

from benchmarks.routellm_232.loader import RouteLLMBenchmark
from cnet_engine.conformal.adaptive_conformal import (
    AdaptiveConformalCalibrator,
    QuarantinedAdaptiveConformalCalibrator,
)
from cnet_engine.embeddings.as_embedder import ASEmbedder
from cnet_engine.pipeline import CNetPipeline
from cnet_engine.scoring.scorer import (
    NonConformityScorer,
    cosine_distance,
    euclidean_distance,
)
from cnet_engine.telemetry.mrt_reader import CAIDARelationships
from core.schema import AlertEnvelope, AnomalyScore, BGPUpdate


def _make_update(
    prefix: str = "198.51.100.0/24",
    as_path: list[int] | None = None,
    origin_as: int | None = 64496,
    peer_asn: int = 3356,
    ts: float = 1762000000.0,
    update_type: str = "A",
) -> BGPUpdate:
    path = [3356, 174, 64496] if as_path is None else as_path
    return BGPUpdate(
        timestamp=ts,
        collector="rrc00",
        peer_ip="193.0.4.28",
        peer_asn=peer_asn,
        prefix=prefix,
        as_path=path,
        origin_as=origin_as,
        update_type=update_type,  # type: ignore[arg-type]
    )


def _toy_caida(tmp_path: Path) -> CAIDARelationships:
    rel_file = tmp_path / "toy_caida.txt"
    rel_file.write_text(
        "# p2p: 3356-174; p2c: 3356->1299, 174->209, 1299->13335, 209->13335, 174->15169, 3356->6939, 6939->39326\n"
        "3356|174|0|bgp\n"
        "3356|1299|-1|bgp\n"
        "174|209|-1|bgp\n"
        "1299|13335|-1|bgp\n"
        "209|13335|-1|bgp\n"
        "174|15169|-1|bgp\n"
        "3356|6939|-1|bgp\n"
        "6939|39326|-1|bgp\n",
        encoding="utf-8",
    )
    return CAIDARelationships.from_file(rel_file)


class TestStreamIsolation:
    def test_cnet_engine_has_zero_agentic_triage_imports(self) -> None:
        root = Path("cnet_engine")
        offenders: list[str] = []
        for py_file in root.rglob("*.py"):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name.startswith("agentic_triage"):
                            offenders.append(f"{py_file}:{alias.name}")
                elif (
                    isinstance(node, ast.ImportFrom)
                    and node.module
                    and node.module.startswith("agentic_triage")
                ):
                    offenders.append(f"{py_file}:{node.module}")
        assert offenders == []


class TestASEmbedder:
    def test_dimension_and_unit_norm(self) -> None:
        emb = ASEmbedder()
        assert emb.dim == 128
        v = emb.embed_as(15169)
        assert v.shape == (128,)
        assert np.isclose(np.linalg.norm(v), 1.0)

        emb64 = ASEmbedder(dim=64, decay=0.2)
        assert emb64.embed_path([174, 3356, 15169]).shape == (64,)
        assert np.isclose(np.linalg.norm(emb64.embed_path([])), 1.0)

    def test_determinism_and_caida_structural_sensitivity(self, tmp_path: Path) -> None:
        caida = _toy_caida(tmp_path)
        e1 = ASEmbedder(caida=caida)
        e2 = ASEmbedder(caida=caida)
        assert np.array_equal(
            e1.embed_path([3356, 1299, 13335]), e2.embed_path([3356, 1299, 13335])
        )

        e_plain = ASEmbedder()
        assert not np.allclose(e1.embed_as(13335), e_plain.embed_as(13335))
        assert not np.allclose(e1.embed_as(13335), e1.embed_as(15169))

    def test_harmonic_positional_weights(self) -> None:
        # Default (decay=None): parameter-free harmonic decay 1/(1+i), origin-anchored.
        emb = ASEmbedder()
        assert emb.decay is None
        w = emb.positional_weights(5)
        assert np.isclose(w.sum(), 1.0)
        # Successive ratio w_{i+1}/w_i = i/(i+1) < 1 (decreasing from origin).
        assert np.all(np.diff(w) < 0.0)
        # Exact harmonic values normalized: 1, 1/2, 1/3, 1/4, 1/5 -> / (1.2833..)
        harmonic = 1.0 / np.arange(1, 6, dtype=float)
        assert np.allclose(w, harmonic / harmonic.sum())
        assert np.allclose(emb.positional_weights(1), np.array([1.0]))
        assert emb.positional_weights(0).size == 0

    def test_legacy_exponential_decay_still_supported(self) -> None:
        emb = ASEmbedder(decay=0.15)
        assert emb.decay == 0.15
        w = emb.positional_weights(5)
        assert np.isclose(w.sum(), 1.0)
        assert np.all(np.diff(w) > 0.0)

    def test_contiguous_prepends_preserve_spine_similarity(
        self, tmp_path: Path
    ) -> None:
        caida = _toy_caida(tmp_path)
        emb = ASEmbedder(caida=caida)
        base = emb.embed_path([3356, 1299, 13335])
        prep = emb.embed_path([3356, 1299, 13335, 13335, 13335])
        hijack = emb.embed_path([3356, 6939, 39326])
        assert np.dot(base, prep) > 0.99
        assert np.dot(base, hijack) < 0.70

    @pytest.mark.parametrize(("dim", "decay"), [(0, 0.1), (-16, 0.1), (64, -0.01)])
    def test_invalid_constructor_params(self, dim: int, decay: float) -> None:
        with pytest.raises(ValueError):
            ASEmbedder(dim=dim, decay=decay)


class TestNonConformityScorer:
    def test_distance_metrics_and_validation(self) -> None:
        a = np.array([1.0, 0.0])
        b = np.array([0.0, 1.0])
        assert np.isclose(cosine_distance(a, a), 0.0)
        assert np.isclose(cosine_distance(a, b), 1.0)
        assert np.isclose(cosine_distance(a, -a), 2.0)
        assert np.isclose(cosine_distance(np.zeros(4), a), 1.0)
        assert np.isclose(euclidean_distance(a, b), np.sqrt(2.0))
        with pytest.raises(ValueError):
            NonConformityScorer(metric="manhattan")  # type: ignore[arg-type]

    def test_all_components_disabled_raises(self) -> None:
        with pytest.raises(ValueError):
            NonConformityScorer(
                use_embedding=False,
                use_origin=False,
                use_valley=False,
                use_loop=False,
            )

    def test_unfitted_scorer_and_make_score_fallbacks(self) -> None:
        scorer = NonConformityScorer()
        u = _make_update(as_path=[13335], origin_as=13335)
        assert 0.0 <= scorer.score_update(u) <= 1.0
        assert scorer.score_update(u) == pytest.approx(0.0, abs=1e-9)

        u_no_orig = _make_update(as_path=[3356, 15169], origin_as=None)
        s1 = scorer.make_score(u_no_orig)
        assert isinstance(s1, AnomalyScore)
        assert s1.origin_as == 15169

        u_no_path = _make_update(
            as_path=[], origin_as=None, peer_asn=2914, update_type="W"
        )
        s2 = scorer.make_score(u_no_path)
        assert s2.origin_as == 2914
        assert s2.raw_distance == 0.0

    def test_rms_scale_invariance_over_active_components(self) -> None:
        # The composite is the exact RMS over the *active* (enabled) components.
        # With only v_origin enabled the composite == 1.0 for a hijack (not 0.5),
        # proving the re-normalization by m_active with zero magic scaling.
        scorer = NonConformityScorer(
            use_embedding=False, use_origin=True, use_valley=False, use_loop=False
        )
        u = _make_update(as_path=[3356, 174, 13335], origin_as=13335)  # no origin mismatch
        assert scorer.score_components(u).v_origin == 0.0
        # Force an origin mismatch via a different as_path tail.
        u_bad = _make_update(as_path=[3356, 174, 99999], origin_as=13335)
        bd = scorer.score_components(u_bad)
        assert bd.v_origin == 1.0
        assert bd.score == pytest.approx(1.0)  # sqrt(1^2 / 1) == 1

    def test_fitted_scorer_catches_moas_subprefix_leak_and_loop_without_labels(
        self, tmp_path: Path
    ) -> None:
        caida = _toy_caida(tmp_path)
        scorer = NonConformityScorer(caida=caida)

        # Unlabeled clean baseline on 198.51.100.0/24 originated by AS13335
        clean = [
            _make_update(
                "198.51.100.0/24", [3356, 1299, 13335], 13335, peer_asn=3356, ts=10.0
            ),
            _make_update(
                "198.51.100.0/24", [174, 209, 13335], 13335, peer_asn=174, ts=20.0
            ),
        ]
        scorer.fit_baseline(clean)
        assert scorer.is_fitted

        # Benign TE: contiguous prepending + authorized TE subprefix
        te_prep = _make_update("198.51.100.0/24", [3356, 1299, 13335, 13335], 13335)
        te_sub = _make_update("198.51.100.0/25", [174, 209, 13335], 13335)
        bd_prep = scorer.score_components(te_prep)
        bd_sub = scorer.score_components(te_sub)
        assert (
            bd_prep.v_origin == 0.0
            and bd_prep.v_valley == 0.0
            and bd_prep.v_loop == 0.0
        )
        assert (
            bd_sub.v_origin == 0.0 and bd_sub.v_valley == 0.0 and bd_sub.v_loop == 0.0
        )
        assert bd_prep.score < 0.25 and bd_sub.score < 0.25

        # Subprefix hijack via LPM supernet check: AS39326 announces /25 inside /24
        sub_hijack = _make_update("198.51.100.0/25", [3356, 6939, 39326], 39326)
        bd_hij = scorer.score_components(sub_hijack)
        assert bd_hij.v_origin == 1.0
        # v_origin=1 alone (with 0-valley + no loop) => RMS over >=1 active term >= 0.5
        assert bd_hij.score >= 0.5

        # Exact prefix MOAS hijack
        moas = _make_update("198.51.100.0/24", [3356, 6939, 39326], 39326)
        assert scorer.score_components(moas).v_origin == 1.0

        # Route leak preserving legitimate origin over a p2c -> c2p valley topology
        leak_caida_file = tmp_path / "leak.txt"
        leak_caida_file.write_text(
            "100|200|-1|bgp\n200|300|-1|bgp\n400|300|-1|bgp\n10|100|-1|bgp\n",
            encoding="utf-8",
        )
        leak_caida = CAIDARelationships.from_file(leak_caida_file)
        l_scorer = NonConformityScorer(caida=leak_caida)
        l_scorer.fit_baseline([_make_update("198.51.100.0/24", [100, 200], 200)])
        # Propagation 200->100(c2p) is valid; 200->300(p2c)->400(c2p) has valley p2c->c2p while origin==200!
        leak = _make_update("198.51.100.0/24", [400, 300, 200], 200)
        bd_leak = l_scorer.score_components(leak)
        assert (
            bd_leak.v_origin == 0.0 and bd_leak.v_valley == 1.0 and bd_leak.score >= 0.5
        )

        # Non-contiguous loop & bogon
        poison = _make_update("198.51.100.0/24", [3356, 1299, 3356, 13335], 13335)
        bogon = _make_update("198.51.100.0/24", [3356, 23456, 13335], 13335)
        assert scorer.score_components(poison).v_loop == 1.0
        assert scorer.score_components(bogon).v_loop == 1.0


class TestQuarantinedACI:
    def test_alias_exists(self) -> None:
        assert AdaptiveConformalCalibrator is QuarantinedAdaptiveConformalCalibrator
        legacy = AdaptiveConformalCalibrator(adaptation_rate=0.08)
        assert legacy.gamma == pytest.approx(0.08)

    def test_pvalue_formula_and_empty_window(self) -> None:
        cal = QuarantinedAdaptiveConformalCalibrator(target_alpha=0.05, window_size=100)
        assert cal.p_value(0.5) == 1.0
        cal.warm_fill([0.1, 0.2, 0.3, 0.4, 0.5])
        # p_t = (1 + #{s >= val}) / (n + 1)
        assert cal.p_value(0.6) == pytest.approx(1.0 / 6.0)
        assert cal.p_value(0.3) == pytest.approx((1.0 + 3.0) / 6.0)
        assert cal.p_value(0.05) == pytest.approx(1.0)

    def test_alpha_eff_and_q_t_use_effective_level(self) -> None:
        # alpha_eff = max(alpha_t, min(target_alpha, 1/(n+1))). With a warm window
        # of n=100 and target 0.05, alpha_t starts at target (0.05) and
        # min(0.05, 1/101)=1/101, so alpha_eff = 0.05.
        cal = QuarantinedAdaptiveConformalCalibrator(
            target_alpha=0.05, window_size=100, init_alpha=0.05
        )
        cal.warm_fill([float(i) / 100.0 for i in range(100)])
        diag = cal.step(0.10)
        assert diag["alpha_eff"] == pytest.approx(0.05)
        # q_t is the (1 - alpha_eff)-quantile of the clean window.
        q_expected = float(np.quantile(list(cal.clean_window()), 1.0 - 0.05))
        assert diag["q_t"] == pytest.approx(q_expected, rel=1e-6, abs=1e-6)

    def test_alert_and_err_t_are_100_percent_consistent(self) -> None:
        # Invariant: is_alert == (err_t == 1) on EVERY step, warm or cold.
        rng = np.random.default_rng(3)
        cal = QuarantinedAdaptiveConformalCalibrator(
            target_alpha=0.01, window_size=200, min_samples=10
        )
        cal.warm_fill([float(x) for x in rng.beta(0.5, 3.0, size=200)])
        for val in rng.uniform(0.0, 1.0, size=300).tolist():
            diag = cal.step(val)
            assert diag["is_alert"] == (diag["err_t"] == 1)
        # And the conformal decision is exactly p_t <= alpha_eff when warm.
        for val in rng.uniform(0.0, 1.0, size=200).tolist():
            diag = cal.step(val)
            if diag["alpha_eff"] > 0.0:
                assert diag["is_alert"] == (diag["p_t"] <= diag["alpha_eff"])

    def test_cold_start_bootstraps_clean_window_without_alerts(self) -> None:
        cal = QuarantinedAdaptiveConformalCalibrator(
            target_alpha=0.05, window_size=100, min_samples=10
        )
        # During cold start (< min_samples) every score bootstraps the window.
        for i in range(9):
            diag = cal.step(float(i) * 0.1)
            assert diag["quarantined"] is False
            assert diag["is_alert"] is False  # alpha_eff == 0 during cold start
        assert len(cal) == 9
        assert cal.total_quarantined == 0
        # The 10th sample completes the minimum; the next outlier is handled.
        assert cal.step(0.9)["quarantined"] is False
        assert len(cal) == 10

    def test_naive_aci_when_quarantine_disabled(self) -> None:
        # enable_quarantine=False behaves as naive ACI: admit every score into the
        # window and apply a single ACI update (no Tukey isolation, no probation).
        cal = QuarantinedAdaptiveConformalCalibrator(
            target_alpha=0.05, window_size=50, enable_quarantine=False, min_samples=5
        )
        cal.warmup([0.1] * 20)
        diag = cal.step(5.0)  # extreme, but quarantining is disabled
        assert diag["quarantined"] is False
        assert diag["probationed"] is False
        assert cal.total_quarantined == 0
        assert len(cal) == 21  # the extreme score was admitted into the window
        assert 5.0 in cal.clean_window()

    def test_alpha_clips_and_invalid_params(self) -> None:
        cal = QuarantinedAdaptiveConformalCalibrator(
            target_alpha=0.01, window_size=50, gamma=10.0, init_alpha=0.49
        )
        cal.warm_fill([0.1] * 20)
        # A cold-start step with err_t=0 pushes alpha toward target; a large
        # gamma with init 0.49 and a forced alert (err_t=1) drives it down hard.
        assert cal.step(0.05)["alpha_next"] > 0.49 or cal.step(5.0)["alpha_next"] < 0.49
        # Explicit bound: with init at the max and an alert, alpha clips downward.
        cal2 = QuarantinedAdaptiveConformalCalibrator(
            target_alpha=0.01, window_size=50, gamma=10.0, init_alpha=0.49
        )
        cal2.warm_fill([0.1] * 20)
        assert cal2.step(5.0)["alpha_next"] < 0.49

        with pytest.raises(ValueError):
            QuarantinedAdaptiveConformalCalibrator(target_alpha=1.0)
        with pytest.raises(ValueError):
            QuarantinedAdaptiveConformalCalibrator(window_size=0)
        with pytest.raises(ValueError):
            QuarantinedAdaptiveConformalCalibrator(gamma=0.0)
        with pytest.raises(ValueError):
            QuarantinedAdaptiveConformalCalibrator(min_samples=-1)

    def test_probation_capacity_is_derived(self) -> None:
        # m = max(min_samples, ceil(sqrt(window_size))) — zero magic numbers.
        for window in (100, 225, 1000, 400):
            cal = QuarantinedAdaptiveConformalCalibrator(
                target_alpha=0.01, window_size=window, min_samples=10
            )
            expected = max(10, ceil(sqrt(window)))
            assert cal.probation_capacity == expected
        # min_samples dominates when it exceeds sqrt(window).
        cal = QuarantinedAdaptiveConformalCalibrator(
            target_alpha=0.01, window_size=100, min_samples=20
        )
        assert cal.probation_capacity == 20

    def test_tukey_outer_fence_quarantines_500_attack_burst(self) -> None:
        cal = QuarantinedAdaptiveConformalCalibrator(
            target_alpha=0.01, window_size=1000
        )
        cal.warm_fill([0.05 + 0.20 * (i / 999.0) for i in range(1000)])
        assert len(cal) == 1000
        clean_max_before = float(np.max(cal.clean_window()))
        alpha_before = cal.alpha

        # Sustained 500-update attack burst (scores 0.75..0.95) all beyond the
        # Tukey outer fence -> strict quarantine, never admitted, alpha frozen.
        burst_alerts = 0
        for i in range(500):
            s = 0.75 + 0.20 * ((i % 10) / 10.0)
            diag = cal.step(s)
            assert diag["quarantined"] is True
            assert diag["probationed"] is False
            assert diag["is_alert"] == (diag["err_t"] == 1)
            if diag["is_alert"]:
                burst_alerts += 1

        assert burst_alerts == 500
        assert cal.total_quarantined == 500
        # The clean window is byte-for-byte untouched by the burst.
        assert float(np.max(cal.clean_window())) == pytest.approx(clean_max_before)
        # freeze_alpha_on_quarantine (default True): alpha did not collapse.
        assert cal.alpha == pytest.approx(alpha_before)

        # Post-burst sensitivity is preserved: the same extreme probes still alert.
        probe_alerts = 0
        for i in range(50):
            s = 0.75 + 0.20 * ((i % 10) / 10.0)
            if cal.step(s)["is_alert"]:
                probe_alerts += 1
        assert probe_alerts == 50

    def test_naive_aci_poisons_window_where_qaci_isolated(self) -> None:
        # The same 500-burst poisons a naive (quarantine-disabled) ACI, collapsing
        # its alpha, while the quarantined calibrator holds its window intact.
        rng = np.random.default_rng(0)
        warm = [float(x) for x in rng.beta(0.5, 3.0, size=1000)]
        naive = QuarantinedAdaptiveConformalCalibrator(
            target_alpha=0.01, window_size=1000, enable_quarantine=False
        )
        naive.warm_fill(warm)
        qaci = QuarantinedAdaptiveConformalCalibrator(
            target_alpha=0.01, window_size=1000, enable_quarantine=True
        )
        qaci.warm_fill(warm)
        burst = [0.9 + 0.09 * ((i % 10) / 10.0) for i in range(500)]
        for s in burst:
            naive.step(s)
            qaci.step(s)
        # Naive alpha absorbs the burst into W_t (poisoning q_t > 0.95) and loses
        # post-burst sensitivity, while Q-ACI keeps W_t untouched and alpha intact.
        assert float(np.quantile(naive.clean_window(), 0.99)) > 0.95
        assert np.array_equal(qaci.clean_window(), np.asarray(warm))
        assert qaci.alpha == pytest.approx(0.01)
        assert qaci.total_quarantined >= 500
        assert naive.total_quarantined == 0
        naive_post = sum(1 for s in burst[:50] if naive.step(s)["is_alert"])
        qaci_post = sum(1 for s in burst[:50] if qaci.step(s)["is_alert"])
        assert qaci_post == 50
        assert naive_post < 10

    def test_freeze_beats_update_alpha_during_strict_quarantine(self) -> None:
        # A/B (documented decision): freezing alpha_t on strict-quarantined
        # extremes preserves post-burst sensitivity better than updating it.
        # After a 500-burst, mid-tail probes with p_t in (1/(n+1), 0.01]
        # (between q_{0.99} ≈ 0.72 and max ≈ 0.81 for Beta(0.5, 3)) still alert
        # under frozen alpha_t = 0.01, whereas collapsed alpha_t = 1e-4 misses.
        rng = np.random.default_rng(7)
        warm = [float(x) for x in rng.beta(0.5, 3.0, size=1000)]

        def run(freeze: bool) -> tuple[int, int]:
            cal = QuarantinedAdaptiveConformalCalibrator(
                target_alpha=0.01,
                window_size=1000,
                freeze_alpha_on_quarantine=freeze,
            )
            cal.warm_fill(warm)
            for i in range(500):
                cal.step(0.90 + 0.09 * ((i % 10) / 10.0))
            extreme = mild = 0
            for i in range(50):
                s = 0.85 + 0.05 * ((i % 10) / 10.0)
                if cal.step(s)["is_alert"]:
                    extreme += 1
            for i in range(50):
                s = 0.74 + 0.04 * ((i % 10) / 10.0)
                if cal.step(s)["is_alert"]:
                    mild += 1
            return extreme, mild

        ext_fz, mild_fz = run(True)
        ext_up, mild_up = run(False)
        # Freezing strictly preserves post-burst recall on sub-extreme tail probes.
        assert (ext_fz, mild_fz) > (ext_up, mild_up)
        assert ext_fz >= ext_up
        assert mild_fz > mild_up  # the freeze advantage is real, not a tie

    def test_kS_drift_promotion_promotes_genuine_regime_shift(self) -> None:
        # A coherent upward regime shift (moderate exceedances inside the fence)
        # triggers unbiased binomial + KS confirmation and promotes the recent
        # stream into the clean window, resetting alpha to target on promotion.
        rng = np.random.default_rng(7)
        cal = QuarantinedAdaptiveConformalCalibrator(
            target_alpha=0.01,
            window_size=500,
            min_samples=10,
            enable_drift_promotion=True,
        )
        cal.warmup([float(x) for x in rng.uniform(0.05, 0.25, size=500)])

        promoted_alphas: list[float] = []
        drift = [float(x) for x in rng.uniform(0.20, 0.45, size=300)]
        for val in drift:
            diag = cal.step(val)
            if diag["promoted"]:
                promoted_alphas.append(float(diag["alpha_next"]))
        assert len(promoted_alphas) >= 1
        # The clean window now tracks the new (higher) regime.
        assert float(np.max(cal.clean_window())) > 0.35
        # Every KS promotion resets alpha back to target on the promotion step.
        assert all(a == pytest.approx(0.01) for a in promoted_alphas)

    def test_kS_promotion_direction_is_stochastically_larger(self) -> None:
        # Verify the KS direction: a probation buffer of scores *larger* than the
        # clean window must trigger promotion, while a buffer of scores *smaller*
        # than the clean window must NOT (probation just clears, no promotion).
        cal = QuarantinedAdaptiveConformalCalibrator(
            target_alpha=0.01,
            window_size=100,
            min_samples=10,
            enable_drift_promotion=True,
        )
        cal.warmup([0.5] * 100)
        cal._probation_buffer.extend([0.9] * 10)  # stochastically larger
        assert cal._maybe_promote_drift() is True
        assert cal.total_promoted_count == 10

        cal2 = QuarantinedAdaptiveConformalCalibrator(
            target_alpha=0.01,
            window_size=100,
            min_samples=10,
            enable_drift_promotion=True,
        )
        cal2.warmup([0.5] * 100)
        cal2._probation_buffer.extend([0.1] * 10)  # stochastically smaller
        assert cal2._maybe_promote_drift() is False
        assert cal2.total_promoted_count == 0
        assert not cal2._probation_buffer  # cleared, not promoted

    def test_kS_promotion_disabled_by_flag_and_default(self) -> None:
        cal_default = QuarantinedAdaptiveConformalCalibrator(
            target_alpha=0.01, window_size=100, min_samples=10
        )
        assert cal_default.enable_drift_promotion is False
        cal = QuarantinedAdaptiveConformalCalibrator(
            target_alpha=0.01,
            window_size=100,
            min_samples=10,
            enable_drift_promotion=False,
        )
        cal.warmup([0.5] * 100)
        cal._probation_buffer.extend([0.9] * 10)
        assert cal._maybe_promote_drift() is False
        assert cal.total_promoted_count == 0

    def test_one_sided_anomaly_gating_caps_alpha_at_target(self) -> None:
        cal = QuarantinedAdaptiveConformalCalibrator(
            target_alpha=0.01, window_size=200, gamma=0.05
        )
        cal.warmup([0.1 + 0.1 * (i / 199.0) for i in range(200)])
        for _ in range(2000):
            diag = cal.step(0.05)
            assert float(diag["alpha_next"]) <= 0.01 + 1e-12
        assert cal.alpha == pytest.approx(0.01)

    def test_tail_rank_guard_prevents_censoring_self_truncation(self) -> None:
        rng = np.random.default_rng(19)
        warm = [
            float(rng.uniform(0.55, 0.61))
            if i % 20 == 0
            else float(rng.uniform(0.20, 0.35))
            for i in range(500)
        ]
        cal = QuarantinedAdaptiveConformalCalibrator(
            target_alpha=0.01, window_size=500, gamma=0.05
        )
        cal.warmup(warm)
        alerts = 0
        n_steps = 5000
        for i in range(n_steps):
            val = (
                float(rng.uniform(0.55, 0.61))
                if (i % 20 == 0 or rng.random() < 0.01)
                else float(rng.uniform(0.20, 0.35))
            )
            if cal.step(val)["is_alert"]:
                alerts += 1
        assert float(np.quantile(cal.clean_window(), 0.99)) >= 0.54
        assert alerts / n_steps < 0.03

    def test_storm_suspends_ks_drift_promotion(self) -> None:
        rng = np.random.default_rng(11)
        cal = QuarantinedAdaptiveConformalCalibrator(
            target_alpha=0.01,
            window_size=225,
            min_samples=10,
            enable_drift_promotion=True,
        )
        cal.warmup([float(x) for x in rng.uniform(0.05, 0.25, size=225)])
        # Interleave extreme Tukey outliers (> fence=0.50) with moderate scores:
        # active extreme-quarantine storm must suspend KS promotion.
        for i in range(120):
            val = 0.90 if i % 4 == 0 else 0.35
            diag = cal.step(val)
            assert diag["promoted"] is False
        assert cal.total_promoted_count == 0

    def test_ks_promotion_admits_unfiltered_recent_stream_not_tail_only(self) -> None:
        rng = np.random.default_rng(23)
        cal = QuarantinedAdaptiveConformalCalibrator(
            target_alpha=0.01,
            window_size=400,
            min_samples=10,
            enable_drift_promotion=True,
        )
        cal.warmup([float(x) for x in rng.uniform(0.05, 0.25, size=400)])
        promoted_step = False
        for val in rng.uniform(0.18, 0.32, size=200):
            if cal.step(float(val))["promoted"]:
                promoted_step = True
                # Unfiltered m=20 stream includes body scores <= 0.25 as well as tail,
                # so the promoted window must preserve below-q_target support.
                assert float(np.quantile(cal.clean_window(), 0.25)) < 0.24
                break
        assert promoted_step is True

    def test_no_double_alpha_update_on_benign_readmission(self) -> None:
        cal_default = QuarantinedAdaptiveConformalCalibrator(
            target_alpha=0.15, window_size=100, gamma=0.05
        )
        cal_explicit = QuarantinedAdaptiveConformalCalibrator(
            target_alpha=0.15, window_size=100, gamma=0.05
        )
        baseline = [0.10 + 0.001 * i for i in range(100)]
        cal_default.warmup(baseline)
        cal_explicit.warmup(baseline)

        # A 0.50 score exceeds the (1 - alpha_eff) quantile -> alerted -> and,
        # being within the Tukey fence, lands in probation (not quarantine).
        diag1 = cal_default.step(0.50)
        assert diag1["is_alert"] is True
        alpha_after_step = float(diag1["alpha_next"])
        cal_explicit.step(0.50)
        assert cal_explicit.alpha == pytest.approx(alpha_after_step)

        # Default update_alpha=False: readmission does not re-update alpha.
        cal_default.admit_verified_benign(0.50)
        assert cal_default.alpha == pytest.approx(alpha_after_step)
        assert 0.50 in cal_default.clean_window()

        # Opt-in update_alpha=True applies a further (strictly different) update.
        cal_explicit.admit_verified_benign(0.50, update_alpha=True)
        assert cal_explicit.alpha != pytest.approx(alpha_after_step)

    def test_admit_verified_benign_removes_from_quarantine(self) -> None:
        cal = QuarantinedAdaptiveConformalCalibrator(
            target_alpha=0.01, window_size=100
        )
        cal.warm_fill([0.05 + 0.20 * (i / 99.0) for i in range(100)])
        # Force an extreme value into quarantine, then verify-benign it.
        cal.step(0.99, force_quarantine=True)
        assert 0.99 in cal.quarantine_buffer()
        cal.admit_verified_benign(0.99)
        assert 0.99 not in cal.quarantine_buffer()
        assert 0.99 in cal.clean_window()


class TestBenjaminiHochberg:
    def test_bh_boundaries_and_step_up(self) -> None:
        pvals = [0.001, 0.008, 0.039, 0.041, 0.50]
        _order, rej_idx, rej_flags = (
            QuarantinedAdaptiveConformalCalibrator.benjamini_hochberg(pvals, alpha=0.05)
        )
        # k=3 threshold = (3/5)*0.05 = 0.03 < 0.039, k=2 threshold = 0.02 >= 0.008
        assert rej_idx == [0, 1]
        assert rej_flags == [True, True, False, False, False]

        # Step-up drags in p=0.025 at k=2 when alpha=0.05 (k=2 threshold = 0.025 exact BVA!)
        _, rej_step, _ = QuarantinedAdaptiveConformalCalibrator.benjamini_hochberg(
            [0.024, 0.025, 0.90, 0.95], alpha=0.05
        )
        assert rej_step == [0, 1]

    def test_bh_zero_rejections_reports_zero_threshold(self) -> None:
        # When no p-value passes, k* = 0 and the BH threshold (k*/m)*alpha == 0.
        _order, rej_idx, rej_flags = (
            QuarantinedAdaptiveConformalCalibrator.benjamini_hochberg(
                [0.20, 0.30, 0.90], alpha=0.01
            )
        )
        assert rej_idx == []
        assert all(not f for f in rej_flags)

        order_e, idx_e, flags_e = (
            QuarantinedAdaptiveConformalCalibrator.benjamini_hochberg([], 0.05)
        )
        assert order_e.size == 0 and idx_e == [] and flags_e == []
        with pytest.raises(ValueError):
            QuarantinedAdaptiveConformalCalibrator.benjamini_hochberg([0.01], 0.0)


class TestCNetPipelineIntegration:
    def test_pipeline_envelope_contract_and_withdrawal_isolation(
        self, tmp_path: Path
    ) -> None:
        caida = _toy_caida(tmp_path)
        pipe = CNetPipeline(caida=caida, fdr_alpha=0.01, window_size=500)
        clean = [
            _make_update("198.51.100.0/24", [3356, 1299, 13335], 13335, ts=float(i))
            for i in range(150)
        ]
        pipe.fit_baseline(clean)
        assert len(pipe.calibrator) == 150

        wd = _make_update("198.51.100.0/24", [], None, update_type="W", ts=999.0)
        env_wd = pipe.process(wd)
        assert isinstance(env_wd, AlertEnvelope)
        assert env_wd.is_alert is False
        assert env_wd.conformal_p_value == 1.0
        assert len(pipe.calibrator) == 150  # withdrawal did not enter clean window

        attack = _make_update("198.51.100.0/25", [3356, 6939, 39326], 39326, ts=1000.0)
        env_att = pipe.process(attack)
        assert env_att.is_alert is True
        assert env_att.ground_truth_label is None
        # Zero-token boundary contract: is_alert == (p_t <= fdr_threshold).
        assert env_att.is_alert == (env_att.conformal_p_value <= env_att.fdr_threshold)

    def test_pipeline_uses_adaptive_alpha_t_and_no_double_alpha(
        self, tmp_path: Path
    ) -> None:
        caida = _toy_caida(tmp_path)
        cal = QuarantinedAdaptiveConformalCalibrator(
            target_alpha=0.01,
            window_size=200,
            gamma=0.05,
            init_alpha=0.20,
        )
        pipe = CNetPipeline(
            caida=caida, calibrator=cal, fdr_alpha=0.01, window_size=200
        )
        # Baseline of 60 updates: only 1/60 uses secondary transit [174, 1299, 13335]
        # while the remaining 59 use [3356, 1299, 13335] (so unseen shift has p_t in (0.01, 0.20])
        baseline = [
            _make_update(
                "198.51.100.0/24",
                [174, 1299, 13335] if i == 55 else [3356, 1299, 13335],
                13335,
                ts=float(i),
            )
            for i in range(60)
        ]
        # Add 2 higher-score prepends so p_t(shift) = (1 + 2) / 61 ≈ 0.049 > 0.01
        baseline.append(
            _make_update("198.51.100.0/24", [3356, 174, 1299, 13335], 13335, ts=60.0)
        )
        pipe.fit_baseline(baseline)
        # Mild shift [174, 1299, 13335] has p_t > target_alpha=0.01, yet <= init_alpha=0.20
        mid = _make_update("198.51.100.0/24", [174, 1299, 13335], 13335, ts=200.0)
        expected_alpha_t = pipe.calibrator.alpha
        assert expected_alpha_t == pytest.approx(0.20)
        env = pipe.process(mid)
        # The envelope fdr_threshold strictly reports the alpha_eff used (no silent mutation).
        assert env.fdr_threshold == pytest.approx(expected_alpha_t)
        assert 0.01 < env.conformal_p_value <= expected_alpha_t
        assert env.is_alert is True

        # Verify pipeline.admit_verified_benign preserves alpha (update_alpha=False default)
        alpha_before_admit = pipe.calibrator.alpha
        pipe.admit_verified_benign(
            mid, score=env.raw_anomaly_score, update_baseline=False
        )
        assert pipe.calibrator.alpha == pytest.approx(alpha_before_admit)

    def test_end_to_end_routellm_232_no_oracle(self) -> None:
        caida_path = Path("benchmarks/data/20261101.as-rel2.txt.bz2")
        if not caida_path.exists():
            pytest.skip("CAIDA file not present")
        caida = CAIDARelationships.from_file(caida_path)
        bench = RouteLLMBenchmark()
        rib = bench.load_rib_baseline()
        roas = bench.load_roa_table()
        incidents, updates = bench.to_shuffled_bgp_updates(seed=42)

        # Confirm benchmark includes realistic unseen benign customer prefixes absent from RIB
        rib_prefixes = {u.prefix for u in rib}
        roa_prefixes = {r["prefix"] for r in roas}
        unseen_benign = [
            inc
            for inc in incidents
            if inc["ground_truth_label"] == "benign_traffic_engineering"
            and inc["target_prefix"] not in rib_prefixes
            and inc["target_prefix"] in roa_prefixes
        ]
        assert len(unseen_benign) >= 2

        pipe = CNetPipeline(caida=caida, fdr_alpha=0.01, window_size=1000)
        pipe.fit_baseline(rib)
        envelopes = pipe.process_batch(
            updates, incident_ids=[i["incident_id"] for i in incidents]
        )

        assert len(envelopes) == 232
        tp = fp = fn = tn = 0
        alerted_categories: set[str] = set()
        for inc, env in zip(incidents, envelopes):
            assert env.ground_truth_label is None
            # Zero-token boundary: the gating decision is exactly p_t <= fdr_threshold.
            assert env.is_alert == (env.conformal_p_value <= env.fdr_threshold)
            cat = inc["ground_truth_label"]
            is_attack = cat != "benign_traffic_engineering"
            if env.is_alert:
                alerted_categories.add(cat)
            if is_attack and env.is_alert:
                tp += 1
            elif not is_attack and env.is_alert:
                fp += 1
            elif is_attack and not env.is_alert:
                fn += 1
            else:
                tn += 1

        assert tp == 172 and fn == 0
        # Realistic benign TE edge cases naturally cross the zero-token boundary into Stream 2
        assert 2 <= fp <= 7 and tn == 60 - fp
        assert len(alerted_categories) == 5

    def test_process_batch_fdr_threshold_exact_and_no_silent_mutation(
        self, tmp_path: Path
    ) -> None:
        caida = _toy_caida(tmp_path)
        cal = QuarantinedAdaptiveConformalCalibrator(
            target_alpha=0.01,
            window_size=600,
            init_alpha=0.45,
        )
        pipe = CNetPipeline(
            caida=caida, calibrator=cal, fdr_alpha=0.01, window_size=600
        )
        # With n_clean = 520 > 500, 1/(n+1) < (1/5)*0.01 = 0.002 so a single
        # subprefix hijack in a 5-item batch satisfies BH step-up rejection.
        # Mix two valid upstream paths so the baseline score distribution is non-degenerate.
        baseline = [
            _make_update(
                "198.51.100.0/24",
                [3356, 1299, 13335] if i % 2 == 0 else [174, 209, 13335],
                13335,
                ts=float(i),
            )
            for i in range(520)
        ]
        pipe.fit_baseline(baseline)

        batch = [
            _make_update("198.51.100.0/25", [3356, 6939, 39326], 39326, ts=600.0)
        ] + [
            _make_update(
                "198.51.100.0/24",
                [3356, 1299, 13335] if i % 2 == 0 else [174, 209, 13335],
                13335,
                ts=601.0 + i,
            )
            for i in range(4)
        ]
        envs = pipe.process_batch(batch)
        assert len(envs) == 5

        m = len(envs)
        k_star = sum(1 for e in envs if e.is_alert)
        # fdr_threshold is the batch-global (k*/m)*alpha, identical for every
        # envelope, with zero silent mutation.
        expected_thr = (k_star / m) * 0.01
        for env in envs:
            assert env.fdr_threshold == pytest.approx(expected_thr, abs=1e-12)
            # The gating decision is exactly p_t <= fdr_threshold.
            assert env.is_alert == (env.conformal_p_value <= env.fdr_threshold)
        # The hijack must alert; the benign repeats must not (BH step-up consistency).
        assert envs[0].is_alert is True
        assert k_star == 1

        # Zero-rejection batch must report fdr_threshold == 0.0 (not (1/m)*alpha).
        benign_batch = [
            _make_update("198.51.100.0/24", [3356, 1299, 13335], 13335, ts=700.0 + i)
            for i in range(5)
        ]
        benign_envs = pipe.process_batch(benign_batch)
        assert all(not e.is_alert for e in benign_envs)
        assert all(e.fdr_threshold == 0.0 for e in benign_envs)
