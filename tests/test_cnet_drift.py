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

import pytest

from cnet_engine.embeddings.gao_rexford import (
    CUSTOMER,
    PEER,
    PROVIDER,
    TIER_RANK,
    gao_rexford_nonconformity,
    hierarchy_inversion,
    infer_tier,
    tier_map_from_metadata,
    tier_rank,
    valley_free_violation,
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
    def test_single_valley_customer_transit_is_allowed(self):
        # provider -> customer -> provider: one valley, legitimate transit
        assert valley_free_violation(["provider", "customer", "provider"]) == 0.0

    def test_single_valley_up_down_up(self):
        # customer -> provider -> customer (ranks 0,2,0): one valley
        assert valley_free_violation(["customer", "provider", "customer"]) == 0.0

    def test_single_valley_with_mid_tier(self):
        # customer -> provider -> peer -> customer (ranks 0,2,1,0): one valley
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
        # ranks 2,2,0,0,1: one descent then one ascent -> one valley
        assert valley_free_violation(
            ["provider", "provider", "customer", "customer", "peer"]
        ) == 0.0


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
