"""Tests for CAIDA-backed Gao-Rexford validation and Quarantined ACI drift control.

Covers:
- Strict 0-valley CAIDA edge-directed Gao-Rexford validation
  (:mod:`cnet_engine.embeddings.gao_rexford`).
- Tier fallback inference, metadata mapping, and boundary cases.
- Multi-regime conformal drift evaluation (:func:`run_drift_evaluation`) showing
  static cutoff FDR explosion vs Quarantined ACI holding FDR <= target alpha.
- Six-method baseline comparison (:func:`evaluate_six_methods_on_labeled_stream`)
  demonstrating sustained burst poisoning of naive ACI vs quarantine isolation.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from cnet_engine.drift import (
    DEFAULT_SEED,
    DEFAULT_TARGET_FDR,
    SIX_METHODS,
    EpochSpec,
    _resolve_year_caida,
    default_epochs,
    evaluate_six_methods_on_labeled_stream,
    run_combined_drift_burst_experiment,
    run_continuous_100k_experiment,
    run_drift_evaluation,
    run_multiyear_mrt_experiment,
    simulate_multiepoch_drift,
    static_cutoff_from_baseline,
)
from cnet_engine.embeddings.gao_rexford import (
    TIER_RANK,
    ValleyFreeReport,
    gao_rexford_nonconformity,
    hierarchy_inversion,
    infer_tier,
    tier_map_from_metadata,
    tier_rank,
    validate_valley_free,
    valley_free_violation,
)
from cnet_engine.telemetry.mrt_reader import CAIDARelationships
from core.schema import BGPUpdate


def _toy_caida(tmp_path: Path) -> CAIDARelationships:
    """Create a rich synthetic CAIDA topology with Tier-1 clique, transit, and stubs."""
    edges: list[tuple[int, int, int]] = [
        # Tier-1 settlement-free peering clique
        (3356, 174, 0),
        (3356, 1299, 0),
        (3356, 2914, 0),
        (174, 1299, 0),
        (174, 2914, 0),
        (1299, 2914, 0),
        # Transit providers & peering
        (3356, 6939, -1),
        (1299, 6939, -1),
        (174, 209, -1),
        (2914, 3257, -1),
        (6939, 209, 0),
        (209, 3257, 0),
        # Customer stubs
        (6939, 13335, -1),
        (209, 13335, -1),
        (6939, 15169, -1),
        (3257, 15169, -1),
        (209, 64520, -1),
        (3257, 64521, -1),
    ]
    rel_file = tmp_path / "toy.as-rel2.txt"
    rel_file.write_text(
        "\n".join(f"{a}|{b}|{rel}|bgp" for a, b, rel in edges) + "\n",
        encoding="utf-8",
    )
    return CAIDARelationships.from_file(rel_file)


def _upd(prefix: str, as_path: list[int], origin: int, ts: float = 1.0) -> BGPUpdate:
    return BGPUpdate(
        timestamp=ts,
        collector="rrc00",
        peer_ip="193.0.4.28",
        peer_asn=as_path[0],
        prefix=prefix,
        as_path=as_path,
        origin_as=origin,
        communities=[],
        update_type="A",
    )


class TestCAIDAGaoRexfordValidation:
    def test_valid_c2p_p2p_p2c_valley_free_paths(self, tmp_path: Path) -> None:
        caida = _toy_caida(tmp_path)
        # origin 13335 -> 6939(c2p) -> 3356(c2p) -> 174(p2p) -> 209(p2c) -> 64520(p2c)
        valid_full = [64520, 209, 174, 3356, 6939, 13335]
        rep = validate_valley_free(valid_full, caida)
        assert isinstance(rep, ValleyFreeReport)
        assert rep.is_valley_free is True
        assert rep.valley_count == 0
        assert rep.unknown_edges == 0
        assert rep.known_edges == 5
        assert valley_free_violation(valid_full, caida=caida) == 0.0
        assert gao_rexford_nonconformity(valid_full, caida=caida) == 0.0

        # Pure downhill from Tier-1 to stub and pure uphill from stub to Tier-1
        assert validate_valley_free([13335, 6939, 3356], caida).is_valley_free is True
        assert validate_valley_free([3356, 6939, 13335], caida).is_valley_free is True

    def test_contiguous_prepends_do_not_trigger_false_valley(
        self, tmp_path: Path
    ) -> None:
        caida = _toy_caida(tmp_path)
        prep = [174, 209, 13335, 13335, 13335]
        rep = validate_valley_free(prep, caida)
        assert rep.is_valley_free is True
        assert rep.valley_count == 0

    @pytest.mark.parametrize(
        "leak_path",
        [
            # p2c -> c2p leak: origin 15169 -> 6939(c2p) -> 13335(p2c) -> 209(c2p) -> 174(c2p)
            [174, 209, 13335, 6939, 15169],
            # p2p -> c2p leak: origin 13335 -> 6939(c2p) -> 209(p2p) -> 174(c2p)
            [174, 209, 6939, 13335],
            # p2p -> p2p leak: origin 13335 -> 209(c2p) -> 6939(p2p)? No: [6939, 209, 3257] is 3257->209(p2p)->6939(p2p)
            [6939, 209, 3257, 15169],
            # p2c -> p2p leak: origin 15169 -> 3257(c2p) -> 2914(c2p)? Try [3257, 209, 174, 209] or:
            # origin 3356 -> 6939(p2c) -> 209(p2p)
            [209, 6939, 3356],
        ],
    )
    def test_strict_zero_valley_catches_every_violation_transition(
        self, tmp_path: Path, leak_path: list[int]
    ) -> None:
        caida = _toy_caida(tmp_path)
        rep = validate_valley_free(leak_path, caida)
        assert rep.is_valley_free is False
        assert rep.valley_count >= 1
        assert len(rep.violation_edges) == rep.valley_count
        assert valley_free_violation(leak_path, caida=caida) == 1.0
        assert hierarchy_inversion(leak_path, caida=caida) == 1.0
        assert gao_rexford_nonconformity(leak_path, caida=caida) == 1.0

    def test_unknown_edges_tracked_separately_and_short_paths(
        self, tmp_path: Path
    ) -> None:
        caida = _toy_caida(tmp_path)
        assert validate_valley_free([], caida).is_valley_free is True
        assert validate_valley_free([13335], caida).is_valley_free is True
        assert valley_free_violation([13335], caida=caida) == 0.0

        # Unknown intermediate AS999999 edge should increment unknown_edges without mutating phase
        rep = validate_valley_free([174, 999999, 13335], caida)
        assert rep.unknown_edges == 2
        assert rep.known_edges == 0
        assert rep.valley_count == 0
        assert rep.is_valley_free is True


class TestTierInferenceAndFallback:
    def test_tier_map_from_metadata_and_caida(self, tmp_path: Path) -> None:
        caida = _toy_caida(tmp_path)
        t_caida = tier_map_from_metadata(caida)
        assert t_caida[3356] == "tier1"
        assert t_caida[6939] == "transit"
        assert t_caida[13335] == "stub"

        t_meta = tier_map_from_metadata(
            {
                "174": {"tier": "tier1"},
                209: {"provider_count": 2, "customer_count": 10, "peer_count": 5},
                64520: {"provider_count": 2, "customer_count": 0, "peer_count": 0},
            }
        )
        assert t_meta == {174: "tier1", 209: "transit", 64520: "stub"}
        assert TIER_RANK == {"tier1": 2, "transit": 1, "stub": 0}
        assert infer_tier(174, tier_map=t_meta) == "tier1"
        assert infer_tier(64520, caida=caida) == "stub"
        assert tier_rank(3356, caida=caida) == 2
        assert tier_rank("TRANSIT") == 1
        assert tier_rank("unknown_value") == 0

    def test_tier_fallback_strict_zero_valleys(self) -> None:
        tmap = {1: "tier1", 2: "transit", 3: "stub", 4: "transit", 5: "tier1"}
        # Uphill then downhill (stub -> transit -> tier1 -> transit -> stub) is 0-valley
        assert valley_free_violation([3, 2, 1, 4, 3], tier_map=tmap) == 0.0
        # Downhill then uphill (tier1 -> stub -> transit) is strict 1-valley -> 1.0
        assert valley_free_violation([4, 3, 1], tier_map=tmap) == 1.0
        assert gao_rexford_nonconformity([1, 3, 5], tier_map=tmap) == 1.0


class TestDriftEvaluation:
    def test_default_epochs_and_static_cutoff_boundaries(self) -> None:
        epochs = default_epochs()
        assert len(epochs) == 3
        assert [e.name for e in epochs] == [
            "epoch_0_2024_baseline",
            "epoch_1_2025_temporal_shift",
            "epoch_2_2026_peer_regime_shift",
        ]
        assert epochs[0].mrt_path.name == "updates.20241101.0000.gz"
        assert epochs[1].mrt_path.name == "updates.20251101.0000.gz"
        assert epochs[2].mrt_path.name == "updates.20261115.1200.gz"
        assert epochs[0].caida_path.name == "20241101.as-rel2.txt.bz2"
        assert epochs[1].caida_path.name == "20251101.as-rel2.txt.bz2"
        assert epochs[2].caida_path.name == "20261101.as-rel2.txt.bz2"

        cutoff = static_cutoff_from_baseline([0.1, 0.2, 0.3, 0.4, 0.5], target_fdr=0.2)
        assert cutoff == pytest.approx(0.42)
        with pytest.raises(ValueError):
            static_cutoff_from_baseline([], target_fdr=0.01)
        with pytest.raises(ValueError):
            static_cutoff_from_baseline([0.1, 0.2], target_fdr=1.0)

    def test_static_fdr_explodes_while_qaci_controls_fdr_under_real_mrt_drift(
        self,
    ) -> None:
        epochs = default_epochs()
        if any(not (e.mrt_path.exists() and e.caida_path.exists()) for e in epochs):
            pytest.skip("Real 2024/2025/2026 RIPE RIS MRT or CAIDA files not present")

        report = run_drift_evaluation(seed=DEFAULT_SEED)
        assert simulate_multiepoch_drift is run_drift_evaluation
        assert report["data_source"] == "ripe_ris_rrc00_mrt_with_caida_as_rel2"
        assert report["target_fdr"] == DEFAULT_TARGET_FDR

        st = report["static"]
        ac = report["aci"]
        summaries = report["epoch_summaries"]
        records = report["records"]
        assert [e["epoch"] for e in st] == [e.name for e in epochs]
        assert len(summaries) == 3
        assert len(records) == sum(e.n_steps for e in epochs)

        # Frozen split-conformal cutoff explodes under 2026 multi-peer drift
        assert st[0]["empirical_fdr"] < st[2]["empirical_fdr"]
        assert st[0]["empirical_fpr"] < st[2]["empirical_fpr"]
        assert report["static_max_fdr"] > 0.30

        # Non-oracle Q-ACI adapts quantile upward in the drifted regime and cuts E2 FPs >3x
        assert ac[2]["final_q_t"] > ac[0]["final_q_t"]
        assert ac[2]["final_q_t"] > ac[1]["final_q_t"]
        assert ac[0]["empirical_fpr"] <= DEFAULT_TARGET_FDR
        assert report["aci_max_fdr"] < 0.30
        assert report["aci_closed_max_fdr"] < 0.20
        assert report["aci_max_fdr"] < 0.55 * report["static_max_fdr"]
        assert st[2]["fp"] > 3 * ac[2]["fp"]
        assert st[2]["fp"] > 5 * report["aci_closed_loop"][2]["fp"]
        assert all(ep["recall"] == pytest.approx(1.0) for ep in ac)

        required_summary_keys = {
            "static_fdr",
            "qaci_fdr",
            "static_fpr",
            "qaci_fpr",
            "q_t_final",
            "qaci_recall",
            "start_step",
            "end_step",
        }
        for summary in summaries:
            assert required_summary_keys.issubset(summary.keys())
            assert summary["qaci_recall"] == pytest.approx(1.0)
            assert summary["end_step"] - summary["start_step"] == summary["n_steps"]

    def test_deterministic_and_custom_epochs(self) -> None:
        m24 = Path("benchmarks/data/updates.20241101.0000.gz")
        c24 = Path("benchmarks/data/20241101.as-rel2.txt.bz2")
        m26 = Path("benchmarks/data/updates.20261115.1200.gz")
        c26 = Path("benchmarks/data/20261101.as-rel2.txt.bz2")
        if not (m24.exists() and c24.exists() and m26.exists() and c26.exists()):
            pytest.skip("Real 2024/2026 MRT or CAIDA files not present")

        custom = [
            EpochSpec(
                name="custom_e0",
                label="Custom 2024 Baseline",
                mrt_path=m24,
                caida_path=c24,
                n_steps=150,
                anom_rate=0.10,
                peer_asn=24482,
                skip_benign=400,
                max_mrt_updates=40_000,
            ),
            EpochSpec(
                name="custom_e1",
                label="Custom 2026 Shift",
                mrt_path=m26,
                caida_path=c26,
                n_steps=150,
                anom_rate=0.10,
                exclude_peer_asn=24482,
                skip_benign=0,
                max_mrt_updates=10_000,
            ),
        ]
        rep1 = run_drift_evaluation(
            epochs=custom,
            window_size=80,
            fit_updates=200,
            cal_updates=200,
            seed=12345,
        )
        rep2 = run_drift_evaluation(
            epochs=custom,
            window_size=80,
            fit_updates=200,
            cal_updates=200,
            seed=12345,
        )
        assert rep1 == rep2
        assert len(rep1["aci"]) == 2
        assert len(rep1["epoch_summaries"]) == 2
        assert len(rep1["records"]) == 300
        assert 0.0 <= rep1["aci_max_fdr"] <= 1.0


class TestSixMethodBurstComparison:
    def test_quarantined_aci_survives_burst_that_poisons_naive_aci(
        self, tmp_path: Path
    ) -> None:
        caida = _toy_caida(tmp_path)
        benign_templates = [
            _upd("198.51.100.0/24", [3356, 6939, 13335], 13335, ts=float(i))
            for i in range(60)
        ] + [
            _upd("203.0.113.0/24", [174, 209, 64520], 64520, ts=float(60 + i))
            for i in range(60)
        ]
        warmup = benign_templates * 4  # 480 clean updates

        # Pre-burst benign (100), sustained 300-attack burst, post-burst benign + 40 probes
        pre_benign = [
            (
                _upd("198.51.100.0/24", [3356, 6939, 13335], 13335, ts=float(500 + i)),
                False,
            )
            for i in range(100)
        ]
        burst_attacks = [
            (_upd("198.51.100.0/24", [174, 209, 64520], 64520, ts=float(600 + i)), True)
            for i in range(300)
        ]
        post_benign = [
            (_upd("203.0.113.0/24", [174, 209, 64520], 64520, ts=float(900 + i)), False)
            for i in range(100)
        ]
        post_probes = [
            (
                _upd("203.0.113.0/25", [3356, 6939, 13335], 13335, ts=float(1000 + i)),
                True,
            )
            for i in range(40)
        ]
        stream = pre_benign + burst_attacks + post_benign + post_probes

        results = evaluate_six_methods_on_labeled_stream(
            warmup,
            stream,
            caida,
            target_alpha=0.01,
            window_size=200,
            seed=42,
        )
        assert set(results.keys()) == set(SIX_METHODS)
        assert results["quarantined_aci"]["recall"] >= 0.99
        assert results["quarantined_aci"]["f1"] > 0.90
        # Naive unquarantined ACI absorbs the 300-attack burst into window_size=200 and collapses
        assert results["naive_aci"]["recall"] < 0.25
        assert (
            results["quarantined_aci"]["recall"] - results["naive_aci"]["recall"] > 0.70
        )

    def test_combined_covariate_drift_and_sustained_burst_ablation(self) -> None:
        caida_path = Path("benchmarks/data/20261101.as-rel2.txt.bz2")
        mrt_path = Path("benchmarks/data/updates.20261115.1200.gz")
        if not caida_path.exists() or not mrt_path.exists():
            pytest.skip("CAIDA or 2026 MRT file not present")

        report = run_combined_drift_burst_experiment(
            target_alpha=DEFAULT_TARGET_FDR,
            burst_size=500,
            seed=DEFAULT_SEED,
        )
        assert report["data_source"] == "ripe_ris_rrc00_peer_regime_shift"
        methods = report["methods"]
        assert set(methods.keys()) == {*SIX_METHODS, "closed_loop_quarantined_aci"}

        # Frozen split-conformal breaks under real peer-regime covariate shift
        assert methods["static_conformal"]["covariate_drift"]["fpr"] > 0.15
        assert methods["static_conformal"]["overall"]["fdr"] > 0.25
        # Parametric / tree / density baselines miss substantial portions of real CAIDA attacks
        assert methods["gaussian_4sigma"]["burst_500"]["recall"] < 0.90
        assert methods["isolation_forest"]["burst_500"]["recall"] < 0.55
        assert methods["lof"]["burst_500"]["recall"] < 0.80

        # Naive ACI tracks covariate shift, then collapses under the 500-attack burst
        assert methods["naive_aci"]["covariate_drift"]["fpr"] < 0.10
        assert methods["naive_aci"]["burst_500"]["recall"] < 0.20
        assert methods["naive_aci"]["post_burst_probes"]["recall"] < 0.25

        # Open-loop Q-ACI cuts static drift FPR >2x and survives the burst;
        # deterministic closed-loop verification further resolves scalar drift ambiguity.
        q_open = methods["quarantined_aci"]
        assert q_open["covariate_drift"]["fpr"] < 0.12
        assert (
            q_open["covariate_drift"]["fpr"]
            < 0.5 * methods["static_conformal"]["covariate_drift"]["fpr"]
        )
        assert q_open["burst_500"]["recall"] >= 0.98
        assert q_open["post_burst_probes"]["recall"] >= 0.95
        assert q_open["overall"]["fdr"] < 0.25
        assert q_open["overall"]["f1"] > 0.90

        # Structural closed-loop predicate (zero oracle) eliminates covariate-drift FPR spike
        q_closed = methods["closed_loop_quarantined_aci"]
        assert q_closed["covariate_drift"]["fpr"] < 0.03
        assert q_closed["covariate_drift"]["fpr"] <= q_open["covariate_drift"]["fpr"]
        assert q_closed["burst_500"]["recall"] >= 0.98
        assert q_closed["overall"]["f1"] > 0.97
        assert q_closed["overall"]["f1"] >= q_open["overall"]["f1"]

    def test_multiyear_contemporaneous_caida_resolution(self, tmp_path: Path) -> None:
        caida_fallback = _toy_caida(tmp_path)
        yr_rel = tmp_path / "20211101.as-rel2.txt.bz2"
        import bz2

        yr_rel.write_bytes(bz2.compress(b"3356|174|0|bgp\n174|64496|-1|bgp\n"))
        mrt_dummy = tmp_path / "updates.20211101.0000.gz"
        mrt_dummy.write_bytes(b"")
        loaded, label = _resolve_year_caida("2021", mrt_dummy, caida_fallback, None)
        assert label == "20211101.as-rel2.txt.bz2"
        assert loaded.num_edges == 2

        yr_override = _resolve_year_caida(
            "2021", mrt_dummy, caida_fallback, {"2021": caida_fallback}
        )
        assert yr_override[0] is caida_fallback

        c21 = Path("benchmarks/data/20211101.as-rel2.txt.bz2")
        m21 = Path("benchmarks/data/updates.20211101.0000.gz")
        c26 = Path("benchmarks/data/20261101.as-rel2.txt.bz2")
        m26 = Path("benchmarks/data/updates.20261115.1200.gz")
        if not (c21.exists() and m21.exists() and c26.exists() and m26.exists()):
            pytest.skip("Real 2021/2026 CAIDA + MRT files not present")

        caida26 = CAIDARelationships.from_file(c26)
        rep = run_multiyear_mrt_experiment(
            caida=caida26,
            year_files=[("2021", m21), ("2026", m26)],
            per_epoch_warmup=True,
            per_year_limit=2_000,
            attacks_per_year=40,
            target_alpha=DEFAULT_TARGET_FDR,
            seed=42,
        )
        assert rep["per_epoch_warmup"] is True
        assert [y["caida_file"] for y in rep["years"]] == [
            "20211101.as-rel2.txt.bz2",
            "20261101.as-rel2.txt.bz2",
        ]
        assert "closed_loop_quarantined_aci" in rep["aggregate"]
        for y in rep["years"]:
            assert y["natural_valley_rate"] < 0.20
            assert "closed_loop_quarantined_aci" in y["methods"]
            q_yr = y["methods"]["quarantined_aci"]
            assert q_yr["fpr"] < 0.12
            assert q_yr["recall"] >= 0.55
        assert rep["years"][0]["methods"]["quarantined_aci"]["recall"] >= rep["years"][0]["methods"]["static_conformal"]["recall"]
        assert rep["years"][1]["methods"]["quarantined_aci"]["fpr"] <= rep["years"][1]["methods"]["static_conformal"]["fpr"]
        assert rep["years"][1]["methods"]["quarantined_aci"]["recall"] >= 0.85

    def test_continuous_mrt_distinguishes_feedback_free_from_closed_loop(self) -> None:
        caida_path = Path("benchmarks/data/20261101.as-rel2.txt.bz2")
        mrt_path = Path("benchmarks/data/updates.20261115.1200.gz")
        if not caida_path.exists() or not mrt_path.exists():
            pytest.skip("CAIDA or 2026 MRT file not present")

        caida = CAIDARelationships.from_file(caida_path)
        report = run_continuous_100k_experiment(
            caida=caida,
            mrt_2026_path=mrt_path,
            max_updates=12_000,
            target_alpha=DEFAULT_TARGET_FDR,
            seed=42,
        )
        methods = report["methods"]
        assert "quarantined_aci" in methods
        assert "closed_loop_quarantined_aci" in methods
        # Feedback-free Q-ACI truncates upper benign tail more aggressively than closed-loop
        assert report["qaci_open_clean_max"] <= report["qaci_closed_clean_max"]
        assert (
            methods["closed_loop_quarantined_aci"]["alert_rate"]
            <= methods["quarantined_aci"]["alert_rate"]
        )
