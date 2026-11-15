"""
Tests for the Gao-Rexford commercial-hierarchy primitives
(:mod:`cnet_engine.embeddings.gao_rexford`) and the multi-epoch conformal
drift evaluation (:mod:`cnet_engine.drift`).

The drift tests demonstrate the CNet headline result on a deterministic,
fixed-seed simulation:

* the *static* BGPShield-style ``D_thresh`` (frozen at the Epoch-0 baseline
  calibration) suffers rising empirical FDR across Epoch 0 -> 1 -> 2,
  degrading far past the target FDR once the benign distribution shifts;
* the *Adaptive Conformal Inference* calibrator re-estimates ``q_t`` each
  step from its sliding window and holds empirical FDR <= alpha = 0.01
  across all epochs.
"""

from __future__ import annotations

from typing import List

import numpy as np
import pytest

from cnet_engine.embeddings.gao_rexford import (
    CUSTOMER,
    PEER,
    PROVIDER,
    REL_C2P,
    REL_P2C,
    REL_P2P,
    TIER_RANK,
    ASRelationshipGraph,
    gao_rexford_nonconformity,
    hierarchy_inversion,
    infer_tier,
    tier_map_from_metadata,
    tier_rank,
    valley_free_violation,
)
from cnet_engine.conformal import (
    AdaptiveConformalCalibrator,
    QuarantinedAdaptiveConformalCalibrator,
)

from cnet_engine.drift import (
    DEFAULT_TARGET_FDR,
    EpochSpec,
    default_epochs,
    run_drift_evaluation,
    static_cutoff_from_baseline,
)

# ---------------------------------------------------------------------- #
# Gao-Rexford tier inference
# ---------------------------------------------------------------------- #


class TestInferTier:
    @pytest.mark.parametrize(
        "info_type",
        ["ixp", "peering", "content"],
    )
    def test_peer_info_types(self, info_type):
        assert infer_tier(info_type=info_type) == PEER

    @pytest.mark.parametrize(
        "info_type",
        ["nsp", "registry", "isp", "transit"],
    )
    def test_provider_info_types(self, info_type):
        assert infer_tier(info_type=info_type) == PROVIDER

    def test_open_peering_policy_is_provider(self):
        assert infer_tier(policy_general="open") == PROVIDER

    def test_ixp_wins_over_open_policy(self):
        # explicit peering metadata takes precedence over the open-policy rule
        assert infer_tier(info_type="ixp", policy_general="open") == PEER

    def test_non_open_policy_without_info_type_is_customer(self):
        assert infer_tier(policy_general="limited") == CUSTOMER

    def test_degree_prior_hub(self):
        assert infer_tier(degree=500.0) == PROVIDER

    def test_degree_prior_transit(self):
        assert infer_tier(degree=50.0) == PEER

    def test_degree_prior_leaf(self):
        assert infer_tier(degree=2.0) == CUSTOMER

    def test_degree_only_applies_without_metadata(self):
        # metadata present (non-open policy) overrides the degree prior
        assert infer_tier(info_type="customer", degree=500.0) == CUSTOMER

    def test_no_information_defaults_to_customer(self):
        # the conservative lowest tier when nothing is known
        assert infer_tier() == CUSTOMER

    def test_tier_rank_maps_strings(self):
        assert tier_rank(CUSTOMER) == 0
        assert tier_rank(PEER) == 1
        assert tier_rank(PROVIDER) == 2
        assert tier_rank("PROVIDER") == 2  # case-insensitive

    def test_tier_rank_unknown_maps_to_customer(self):
        assert tier_rank("garbage") == 0
        assert tier_rank(None) == 0

    def test_tier_rank_matches_order_table(self):
        assert TIER_RANK == {CUSTOMER: 0, PEER: 1, PROVIDER: 2}

    def test_tier_map_from_metadata_resolver(self):
        resolver = tier_map_from_metadata(
            {
                15169: {"info_type": "ixp"},
                174: {"info_type": "nsp"},
                64496: {"policy_general": "limited", "degree": 3},
            }
        )
        assert resolver(15169) == PEER
        assert resolver(174) == PROVIDER
        assert resolver(64496) == CUSTOMER
        assert resolver(99999999) == CUSTOMER  # unlisted ASN -> customer


# ---------------------------------------------------------------------- #
# Origin re-hierarchy inversion
# ---------------------------------------------------------------------- #


class TestHierarchyInversion:
    def test_same_origin_is_zero(self):
        assert hierarchy_inversion("customer", "provider", same_as=True) == 0.0

    def test_customer_claiming_provider_prefix_is_max(self):
        # the canonical valley-free customer-transit route leak
        assert hierarchy_inversion("customer", "provider") == 1.0

    def test_peer_claiming_provider_prefix_is_max(self):
        assert hierarchy_inversion("peer", "provider") == 1.0

    def test_equal_tier_foreign_origin(self):
        assert hierarchy_inversion("peer", "peer") == 0.4

    def test_higher_tier_announcing_lower_tier_prefix(self):
        # anomalous but rarer: provider claiming a customer's prefix
        assert hierarchy_inversion("provider", "customer") == 0.2
        assert hierarchy_inversion("provider", "peer") == 0.2


# ---------------------------------------------------------------------- #
# Valley-freeness
# ---------------------------------------------------------------------- #


class TestValleyFreeViolation:
    def test_single_valley_customer_transit_is_violation(self):
        # provider -> customer -> provider: one valley, illegal route leak (RFC 7908)
        assert valley_free_violation(["provider", "customer", "provider"]) == 1.0

    def test_single_peak_up_down_is_valley_free(self):
        # customer -> provider -> customer (ranks 0,2,0): one peak, valid valley-free path
        assert valley_free_violation(["customer", "provider", "customer"]) == 0.0

    def test_peak_with_mid_tier_is_valley_free(self):
        # customer -> provider -> peer -> customer (ranks 0,2,1,0): valid valley-free path
        assert valley_free_violation(
            ["customer", "provider", "peer", "customer"]
        ) == 0.0

    def test_two_valleys_is_violation(self):
        # provider -> customer -> peer -> customer -> provider
        # (ranks 2,0,1,0,2): two valleys -> illegal transit arrangement
        assert valley_free_violation(
            ["provider", "customer", "peer", "customer", "provider"]
        ) == 1.0

    def test_three_valleys_is_violation(self):
        # ranks 0,2,0,1,0,2: three valleys
        assert valley_free_violation(
            ["customer", "provider", "customer", "peer", "customer", "provider"]
        ) == 1.0

    def test_monotone_path_is_valley_free(self):
        assert valley_free_violation(["provider", "provider", "customer"]) == 0.0
        assert valley_free_violation(["customer", "customer", "provider"]) == 0.0

    def test_flat_path_is_valley_free(self):
        assert valley_free_violation(["peer", "peer", "peer"]) == 0.0

    def test_short_path_is_valley_free(self):
        assert valley_free_violation(["customer", "provider"]) == 0.0
        assert valley_free_violation(["customer"]) == 0.0

    def test_equal_tiers_do_not_break_direction_chain(self):
        # ranks 2,2,0,0,1: descent (2->0) followed by ascent (0->1) -> valley violation
        assert valley_free_violation(
            ["provider", "provider", "customer", "customer", "peer"]
        ) == 1.0


class TestASRelationshipGraph:
    def test_caida_parsing(self):
        graph = ASRelationshipGraph()
        assert graph.parse_caida_line("3356|65001|-1|bgp")
        assert graph.parse_caida_line("15169|20940|0|bgp")
        assert not graph.parse_caida_line("# comment")
        assert not graph.parse_caida_line("")

        # 3356 is provider of 65001 (rel=-1)
        assert graph.get_relationship(3356, 65001) == REL_P2C
        assert graph.get_relationship(65001, 3356) == REL_C2P
        # 15169 and 20940 are peers (rel=0)
        assert graph.get_relationship(15169, 20940) == REL_P2P
        assert graph.get_relationship(20940, 15169) == REL_P2P
        # Unknown pair
        assert graph.get_relationship(1, 2) == 99

    def test_valley_free_hill(self):
        graph = ASRelationshipGraph()
        # 65001 -> 3356 is c2p (+1), 3356 -> 65002 is p2c (-1)
        graph.add_relationship(3356, 65001, REL_P2C)
        graph.add_relationship(3356, 65002, REL_P2C)

        assert graph.is_valley_free([65001, 3356, 65002])

    def test_valley_free_hill_with_peer(self):
        graph = ASRelationshipGraph()
        # 65001 (c2p) -> 3356 (p2p) -> 2914 (p2c) -> 65002
        graph.add_relationship(3356, 65001, REL_P2C)
        graph.add_relationship(3356, 2914, REL_P2P)
        graph.add_relationship(2914, 65002, REL_P2C)

        assert graph.is_valley_free([65001, 3356, 2914, 65002])

    def test_route_leak_valley_detected(self):
        graph = ASRelationshipGraph()
        # 3356 -> 65001 is p2c (-1); 65001 -> 174 is c2p (+1).
        # Customer 65001 transits between two providers 3356 and 174!
        graph.add_relationship(3356, 65001, REL_P2C)
        graph.add_relationship(174, 65001, REL_P2C)

        assert not graph.is_valley_free([3356, 65001, 174])

    def test_multiple_peer_links_violation(self):
        graph = ASRelationshipGraph()
        graph.add_relationship(15169, 20940, REL_P2P)
        graph.add_relationship(20940, 2914, REL_P2P)

        assert not graph.is_valley_free([15169, 20940, 2914])

    def test_peer_link_after_descent_violation(self):
        graph = ASRelationshipGraph()
        # 3356 (p2c) -> 65001 (p2p) -> 65002
        graph.add_relationship(3356, 65001, REL_P2C)
        graph.add_relationship(65001, 65002, REL_P2P)

        assert not graph.is_valley_free([3356, 65001, 65002])


# ---------------------------------------------------------------------- #
# Composite Gao-Rexford non-conformity
# ---------------------------------------------------------------------- #


class TestGaoRexfordNonconformity:
    def test_benign_traffic_engineering_is_zero(self):
        # authorized origin, valley-free path -> no hierarchy non-conformity
        r = gao_rexford_nonconformity(
            15169, 15169, PROVIDER, PROVIDER, [PROVIDER, PROVIDER, CUSTOMER]
        )
        assert r == 0.0

    def test_customer_transit_route_leak_is_large(self):
        # customer re-originating a provider's prefix: reorigin + inversion
        r = gao_rexford_nonconformity(
            65000, 15169, CUSTOMER, PROVIDER, [PROVIDER, PROVIDER, CUSTOMER]
        )
        # 0.4 (reorigin) + 0.35 (inversion) + 0 (valley-free path)
        assert r == pytest.approx(0.75)

    def test_leak_with_valley_free_path_violation_saturates_towards_one(self):
        # two-valley path (ranks 2,0,1,0,2) adds the valley penalty
        r = gao_rexford_nonconformity(
            65000,
            15169,
            CUSTOMER,
            PROVIDER,
            ["provider", "customer", "peer", "customer", "provider"],
        )
        # 0.4 (reorigin) + 0.35 (inversion) + 0.25 (valley) = 1.0
        assert r == pytest.approx(1.0)

    def test_composite_is_bounded_in_unit_interval(self):
        r = gao_rexford_nonconformity(
            1, 2, CUSTOMER, PROVIDER, [CUSTOMER, PROVIDER, CUSTOMER]
        )
        assert 0.0 <= r <= 1.0

    def test_equal_tier_foreign_origin(self):
        # 0.4 reorigin + 0.35 * 0.4 inversion, valley-free path
        r = gao_rexford_nonconformity(
            64496, 3356, PEER, PEER, [PEER, PEER, CUSTOMER]
        )
        assert r == pytest.approx(0.4 + 0.35 * 0.4)


# ---------------------------------------------------------------------- #
# Multi-epoch conformal drift evaluation
# ---------------------------------------------------------------------- #


class TestDriftEvaluation:
    def test_default_epochs_are_stationary_regimes(self):
        epochs = default_epochs()
        assert len(epochs) == 3
        # the benign (null) score distribution shifts upward across epochs
        assert epochs[0].null_mean < epochs[1].null_mean < epochs[2].null_mean
        assert epochs[0].null_std < epochs[1].null_std < epochs[2].null_std
        # the anomalous band stays high and roughly stable
        assert all(e.anom_mean >= 0.9 for e in epochs)

    def test_static_cutoff_is_baseline_quantile(self):
        # frozen cutoff must sit near the top of the Epoch-0 benign mass
        e0 = default_epochs()[0]
        d = static_cutoff_from_baseline(e0)
        assert d > e0.null_mean
        assert d < e0.anom_mean

    def _full_run(self):
        return run_drift_evaluation()

    def test_static_threshold_fdr_rises_and_exceeds_target(self):
        report = self._full_run()
        static = report["static"]
        assert [e["epoch"] for e in static] == [0, 1, 2]
        fdrs = [e["empirical_fdr"] for e in static]
        # monotonically rising across the epochs (shift-inflated FDR)
        assert fdrs[0] < fdrs[1] < fdrs[2]
        # the headline: the frozen BGPShield cutoff blows well past target
        assert fdrs[2] > DEFAULT_TARGET_FDR
        assert report["static_max_fdr"] > 0.25
        assert report["static_fdr_degrades"] is True
        # even the baseline epoch's static FDR is above nominal (the frozen
        # cutoff is a coarse empirical quantile, not a calibrated gate)
        assert fdrs[0] > DEFAULT_TARGET_FDR

    def test_aci_holds_fdr_at_or_below_alpha(self):
        report = self._full_run()
        alpha = report["target_fdr"]
        assert alpha == DEFAULT_TARGET_FDR
        acis = report["aci"]
        assert [e["epoch"] for e in acis] == [0, 1, 2]
        fdrs = [e["empirical_fdr"] for e in acis]
        # empirical FDR <= alpha in *every* epoch, including the shifted ones
        assert all(f <= alpha for f in fdrs)
        assert report["aci_max_fdr"] <= alpha
        assert report["aci_fdr_holds"] is True

    def test_aci_q_t_tracks_the_shift(self):
        report = self._full_run()
        q = report["aci_q_t_trace"]
        assert len(q) == 3
        # the adaptive quantile rises with the benign distribution shift
        assert q[0] < q[2]

    def test_aci_detects_anomalies_in_all_epochs(self):
        # adaptation must not simply freeze the gate closed
        report = self._full_run()
        for e in report["aci"]:
            assert e["n_true_positives"] > 0

    def test_static_overdetects_under_shift(self):
        report = self._full_run()
        st = report["static"]
        ac = report["aci"]
        # once the benign mass shifts past the frozen cutoff, the static
        # method drowns in false positives the ACI gate rejects
        assert st[2]["n_false_positives"] > ac[2]["n_false_positives"]
        assert st[2]["n_discovered"] > ac[2]["n_discovered"]

    def test_deterministic_across_seeds(self):
        a = run_drift_evaluation(seed=20260105)
        b = run_drift_evaluation(seed=20260105)
        assert a == b  # same seed -> identical report

    def test_custom_epochs_smoke(self):
        # a minimal two-regime run with a small window still runs cleanly
        epochs: List[EpochSpec] = [
            EpochSpec("e0", 200, 0.3, 0.10, 0.05, 0.95, 0.10),
            EpochSpec("e1", 200, 0.3, 0.35, 0.12, 1.10, 0.10),
        ]
        report = run_drift_evaluation(epochs=epochs, window_size=100)
        assert len(report["aci"]) == 2
        assert len(report["static"]) == 2
        assert 0.0 <= report["aci_max_fdr"] <= 1.0


# ---------------------------------------------------------------------- #
# Quarantined Adaptive Conformal Inference (Q-ACI)
# ---------------------------------------------------------------------- #


class TestQuarantinedACI:
    def test_benign_scores_warmup_populates_null_window(self):
        calibrator = QuarantinedAdaptiveConformalCalibrator(target_alpha=0.05, window_size=100)
        rng = np.random.default_rng(123)
        benign_scores = rng.uniform(0.1, 0.2, size=30)
        calibrator.warmup(benign_scores)
        # Null window holds all benign scores, none quarantined
        assert len(calibrator) == 30
        assert calibrator.quarantined_count == 0
        assert calibrator.total_quarantined == 0

    def test_sustained_attack_anomaly_masking_defense(self):
        """
        Demonstrate that under a sustained attack burst:
        1. Standard ACI (quarantine=False) appends outliers (S_t=10.0) into W_t,
           inflating q_t to 10.0, causing subsequent attack steps to be masked (err_t=0).
        2. Quarantined ACI (quarantine=True) isolates outliers into W_quarantine,
           keeping W_t pure (q_t remains ~0.5), achieving 100% detection rate.
        """
        rng = np.random.default_rng(42)
        benign_warmup = rng.uniform(0.1, 0.5, size=100)

        standard_aci = AdaptiveConformalCalibrator(target_alpha=0.05, window_size=50, quarantine=False)
        quarantined_aci = QuarantinedAdaptiveConformalCalibrator(target_alpha=0.05, window_size=50)

        standard_aci.warmup(benign_warmup)
        quarantined_aci.warmup(benign_warmup)

        # Initial thresholds are both identical and reasonable (< 0.55)
        assert standard_aci._quantile() == pytest.approx(quarantined_aci._quantile())
        assert standard_aci._quantile() < 0.6

        # Inject a sustained 60-step burst of attack scores (S_t = 10.0)
        standard_detections = 0
        quarantined_detections = 0

        for _ in range(60):
            s_attack = 10.0
            res_std = standard_aci.step(s_attack)
            res_q = quarantined_aci.step(s_attack)

            if res_std["err_t"] == 1:
                standard_detections += 1
            if res_q["err_t"] == 1:
                quarantined_detections += 1

        # In standard ACI, attack scores displace benign scores in W_t.
        # Once W_t is saturated with 10.0, quantile q_t becomes 10.0, and S_t > q_t is FALSE!
        # Thus standard ACI suffers severe anomaly masking.
        assert standard_detections < 60
        assert standard_aci._quantile() == pytest.approx(10.0)

        # In Quarantined ACI, every attack score is shunted to quarantine!
        # Null window W_t remains pristine (q_t < 0.6), achieving 100% detection (60/60).
        assert quarantined_detections == 60
        assert quarantined_aci.total_quarantined == 60
        assert quarantined_aci.quarantined_count == 50  # buffer maxlen is window_size (50)
        assert quarantined_aci._quantile() < 0.6
        assert len(quarantined_aci.quarantine_window) == 50

