"""Unit and integration tests for Stream 1 (``cnet_engine``).

Covers:
  - Deterministic O(L) feature-hashing structural ``ASEmbedder``
  - Unlabeled ``NonConformityScorer`` (LPM supernet hijacks, MOAS, CAIDA leaks, loops/bogons)
  - ``QuarantinedAdaptiveConformalCalibrator`` (BVA on ``q_t``, burst quarantine isolation, ``admit_verified_benign``, BH-FDR)
  - End-to-end ``CNetPipeline`` + strict Stream-1 isolation invariant (zero ``agentic_triage`` imports)
"""

from __future__ import annotations

import ast
from pathlib import Path

import numpy as np
import pytest

from benchmarks.routellm_232.loader import RouteLLMBenchmark
from cnet_engine.conformal.adaptive_conformal import (
    ALPHA_MAX,
    ALPHA_MIN,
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

    def test_positional_weights_decay_toward_peer(self) -> None:
        emb = ASEmbedder(decay=0.15)
        w = emb.positional_weights(5)
        assert np.isclose(w.sum(), 1.0)
        assert np.all(np.diff(w) > 0.0)
        assert emb.positional_weights(0).size == 0
        assert np.allclose(emb.positional_weights(1), np.array([1.0]))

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
        assert bd_hij.v_origin == 1.0 and bd_hij.score >= 0.5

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

    def test_aci_step_and_bva_quantile_equality(self) -> None:
        cal = QuarantinedAdaptiveConformalCalibrator(
            target_alpha=0.05, window_size=200, adaptation_rate=0.05, init_alpha=0.10
        )
        cal.warm_fill([float(i) / 100.0 for i in range(100)])
        q_boundary = cal._quantile()
        # Exact boundary equality must NOT count as miscoverage (strict > check)
        diag_eq = cal.step(q_boundary)
        assert diag_eq["err_t"] == 0
        assert diag_eq["alpha_next"] > 0.10

        diag_hi = cal.step(10.0)
        assert diag_hi["err_t"] == 1
        assert diag_hi["alpha_next"] < diag_eq["alpha_next"]
        assert diag_hi["quarantined"] is True

    def test_alpha_clipped_and_invalid_params(self) -> None:
        cal = QuarantinedAdaptiveConformalCalibrator(
            target_alpha=0.01, window_size=50, adaptation_rate=10.0, init_alpha=0.49
        )
        cal.warm_fill([0.1] * 20)
        assert cal.step(0.05)["alpha_next"] == ALPHA_MAX
        assert cal.step(5.0, is_alert_hypothesis=True)["alpha_next"] == ALPHA_MIN

        with pytest.raises(ValueError):
            QuarantinedAdaptiveConformalCalibrator(target_alpha=1.0)
        with pytest.raises(ValueError):
            QuarantinedAdaptiveConformalCalibrator(window_size=0)
        with pytest.raises(ValueError):
            QuarantinedAdaptiveConformalCalibrator(adaptation_rate=0.0)

    def test_quarantine_isolates_500_attack_burst_from_clean_window(self) -> None:
        cal = QuarantinedAdaptiveConformalCalibrator(
            target_alpha=0.01, window_size=1000
        )
        cal.warm_fill([0.05 + 0.20 * (i / 999.0) for i in range(1000)])
        assert len(cal) == 1000
        clean_max_before = float(np.max(cal.clean_window()))

        # Sustained 500-update attack burst (scores 0.75..0.95)
        burst_alerts = 0
        for i in range(500):
            s = 0.75 + 0.20 * ((i % 10) / 10.0)
            diag = cal.step(s)
            assert diag["quarantined"] is True
            if float(diag["p_t"]) <= 0.01:
                burst_alerts += 1

        assert burst_alerts == 500
        assert len(cal.quarantine_buffer()) == 500
        assert float(np.max(cal.clean_window())) == pytest.approx(clean_max_before)

        # Confirmed benign false-positive admission updates clean window without burst poison
        cal.admit_verified_benign(0.32)
        assert float(np.max(cal.clean_window())) == pytest.approx(0.32)

    def test_pvalue_formula_and_empty_window(self) -> None:
        cal = QuarantinedAdaptiveConformalCalibrator(target_alpha=0.05, window_size=100)
        assert cal.p_value(0.5) == 1.0
        cal.warm_fill([0.1, 0.2, 0.3, 0.4, 0.5])
        assert cal.p_value(0.6) == pytest.approx(1.0 / 6.0)
        assert cal.p_value(0.3) == pytest.approx((1.0 + 3.0) / 6.0)
        assert cal.p_value(0.05) == pytest.approx(1.0)

    def test_min_samples_warmup_guard_and_quarantine_toggles(self) -> None:
        cal = QuarantinedAdaptiveConformalCalibrator(
            target_alpha=0.05, window_size=100, min_samples=10, quarantine=True
        )
        # During cold start (< min_samples), extreme scores bootstrap _clean_window instead of starving it
        for i in range(9):
            diag = cal.step(float(i) * 0.1)
            assert diag["quarantined"] is False
        assert len(cal) == 9
        assert cal.quarantined_count == 0
        assert cal.total_quarantined == 0

        # Next outlier at len == 9 still bootstraps the 10th sample; once len >= 10, outliers quarantine
        assert cal.step(0.9)["quarantined"] is False
        assert len(cal) == 10
        diag_after = cal.step(5.0)
        assert diag_after["quarantined"] is True
        assert cal.quarantined_count == 1
        assert cal.total_quarantined == 1
        assert list(cal.quarantine_window) == [5.0]

        # force_quarantine overrides automatic rule, and quarantine=False disables quarantining
        assert cal.step(6.0, force_quarantine=False)["quarantined"] is False
        assert cal.step(0.01, force_quarantine=True)["quarantined"] is True

        unq = QuarantinedAdaptiveConformalCalibrator(
            target_alpha=0.05, window_size=50, quarantine=False, min_samples=5
        )
        unq.warmup([0.1] * 20)
        assert unq.step(5.0)["quarantined"] is False
        assert unq.quarantined_count == 0
        assert len(unq) == 21

        with pytest.raises(ValueError):
            QuarantinedAdaptiveConformalCalibrator(min_samples=-1)

    def test_no_double_alpha_update_on_benign_readmission(self) -> None:
        cal_default = QuarantinedAdaptiveConformalCalibrator(
            target_alpha=0.15, window_size=100, adaptation_rate=0.05
        )
        cal_explicit = QuarantinedAdaptiveConformalCalibrator(
            target_alpha=0.15, window_size=100, adaptation_rate=0.05
        )
        baseline = [0.10 + 0.001 * i for i in range(100)]
        cal_default.warmup(baseline)
        cal_explicit.warmup(baseline)

        diag1 = cal_default.step(0.50)
        cal_explicit.step(0.50)
        assert diag1["quarantined"] is True
        alpha_after_step = float(diag1["alpha_next"])
        assert alpha_after_step > 0.05
        assert cal_default.alpha == pytest.approx(alpha_after_step)

        # Default update_alpha=False avoids double alpha decay on closed-loop admission
        cal_default.admit_verified_benign(0.50)
        assert cal_default.alpha == pytest.approx(alpha_after_step)
        assert cal_default.quarantined_count == 0
        assert 0.50 in cal_default.clean_window()

        # Opt-in update_alpha=True produces a strictly smaller second update when still > q_t
        cal_explicit.admit_verified_benign(0.50, update_alpha=True)
        assert cal_explicit.alpha < alpha_after_step

    def test_bounded_drift_promotion_adapts_without_oracle_while_isolating_burst(
        self,
    ) -> None:
        rng = np.random.default_rng(7)
        cal = QuarantinedAdaptiveConformalCalibrator(target_alpha=0.01, window_size=500)
        cal.warmup(rng.uniform(0.05, 0.25, size=500).tolist())

        # Moderate coherent benign regime shift should promote cleanly without oracle labels
        prom_count = 0
        drift_scores = rng.uniform(0.24, 0.36, size=200).tolist()
        for val in drift_scores:
            diag = cal.step(val)
            prom_count += int(bool(diag["promoted"]))
        assert prom_count >= 1
        assert float(np.max(cal.clean_window())) > 0.28

        clean_max_pre_burst = float(np.max(cal.clean_window()))
        # Severe 500-update attack burst must stay quarantined with zero drift promotion
        burst_alerts = 0
        burst_prom = 0
        for val in rng.uniform(0.75, 0.95, size=500).tolist():
            diag = cal.step(val)
            assert diag["quarantined"] is True
            burst_prom += int(bool(diag["promoted"]))
            if float(diag["p_t"]) <= float(diag["eff_alpha"]):
                burst_alerts += 1
        assert burst_prom == 0
        assert burst_alerts == 500
        assert float(np.max(cal.clean_window())) == pytest.approx(clean_max_pre_burst)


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

    def test_pipeline_uses_adaptive_alpha_t_and_no_double_alpha(
        self, tmp_path: Path
    ) -> None:
        caida = _toy_caida(tmp_path)
        cal = QuarantinedAdaptiveConformalCalibrator(
            target_alpha=0.01,
            window_size=200,
            adaptation_rate=0.05,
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

    def test_process_batch_bh_threshold_governs_is_alert_without_err_bypass(
        self, tmp_path: Path
    ) -> None:
        caida = _toy_caida(tmp_path)
        cal = QuarantinedAdaptiveConformalCalibrator(
            target_alpha=0.01,
            window_size=200,
            init_alpha=0.45,
        )
        pipe = CNetPipeline(
            caida=caida, calibrator=cal, fdr_alpha=0.01, window_size=200
        )
        baseline = [
            _make_update("198.51.100.0/24", [3356, 1299, 13335], 13335, ts=float(i))
            for i in range(60)
        ] + [
            _make_update(
                "198.51.100.0/24", [3356, 174, 1299, 13335], 13335, ts=60.0 + i
            )
            for i in range(4)
        ]
        pipe.fit_baseline(baseline)

        # Mild shifted batch has err_t == 1 at init_alpha=0.45 yet fails BH at fdr_alpha=0.01
        mild_batch = [
            _make_update("198.51.100.0/24", [174, 1299, 13335], 13335, ts=200.0 + i)
            for i in range(5)
        ]
        envs = pipe.process_batch(mild_batch)
        assert len(envs) == 5
        for env in envs:
            assert env.is_alert is (env.conformal_p_value <= env.fdr_threshold)
            assert env.is_alert is False
            assert env.fdr_threshold == pytest.approx(0.002)
