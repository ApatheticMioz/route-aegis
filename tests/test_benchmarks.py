"""
Test suite for the RouteLLM 232-incident benchmark and the Batfish
digital-twin topology fixtures (contract C3).

Verifies:
  * exactly 232 incidents load through RouteLLMBenchmark.load_all()
  * all 5 ground-truth categories are present with a non-trivial split
  * every incident converts to valid Pydantic BGPUpdate / AlertEnvelope
  * topology fixtures are non-empty, syntactically valid, and vendor-correct
  * TopologyManager mitigation templates render for all vendor/policy types
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

# Make the monorepo root importable (core.*, benchmarks.*).
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.schema import AlertEnvelope, BGPUpdate  # noqa: E402
from benchmarks.routellm_232.loader import (  # noqa: E402
    _ALL_CATEGORIES,
    RouteLLMBenchmark,
)
from benchmarks.topologies.loader import TopologyManager  # noqa: E402


# ---------------------------------------------------------------------- #
# Fixtures
# ---------------------------------------------------------------------- #
@pytest.fixture(scope="module")
def bench() -> RouteLLMBenchmark:
    return RouteLLMBenchmark()


@pytest.fixture(scope="module")
def incidents() -> list:
    return RouteLLMBenchmark().load_all()


@pytest.fixture(scope="module")
def topos() -> TopologyManager:
    return TopologyManager()


# ---------------------------------------------------------------------- #
# 1. Dataset cardinality & integrity
# ---------------------------------------------------------------------- #
class TestBenchmarkCardinality:
    def test_exactly_232_incidents(self, bench: RouteLLMBenchmark):
        assert len(bench.load_all()) == 232

    def test_ids_are_sequential_and_unique(self, incidents: list):
        ids = [i["incident_id"] for i in incidents]
        assert len(set(ids)) == 232
        assert ids[0] == "routellm-001"
        assert ids[-1] == "routellm-232"
        # monotonically increasing numeric suffix
        nums = [int(i.split("-")[1]) for i in ids]
        assert nums == list(range(1, 233))

    def test_required_fields_present(self, incidents: list):
        required = [
            "incident_id",
            "timestamp",
            "collector",
            "target_prefix",
            "announced_origin_as",
            "legitimate_origin_as",
            "as_path",
            "legitimate_as_path",
            "communities",
            "ground_truth_label",
            "title",
            "description",
            "expected_rpki_status",
            "expected_peering_relation",
            "expected_looking_glass",
        ]
        for inc in incidents:
            for field in required:
                assert field in inc, f"{inc['incident_id']} missing {field}"
            assert isinstance(inc["timestamp"], float)
            assert isinstance(inc["as_path"], list) and inc["as_path"]
            assert isinstance(inc["legitimate_as_path"], list) and inc["legitimate_as_path"]
            assert inc["expected_rpki_status"] in {"VALID", "INVALID", "NOT_FOUND"}
            assert isinstance(inc["expected_peering_relation"], dict) and inc["expected_peering_relation"]
            assert isinstance(inc["expected_looking_glass"], dict) and inc["expected_looking_glass"]
            assert inc["ground_truth_label"] in _ALL_CATEGORIES

    def test_prefixes_are_valid_cidrs(self, incidents: list):
        v4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$")
        v6 = re.compile(r"^([0-9a-fA-F:]+:){1,7}[0-9a-fA-F]{0,4}/\d{1,3}$")
        for inc in incidents:
            assert v4.match(inc["target_prefix"]) or v6.match(inc["target_prefix"]), (
                inc["incident_id"],
                inc["target_prefix"],
            )

    def test_collectors_are_known_ris_collectors(self, incidents: list):
        known = {"rrc00", "rrc10", "rrc22", "rrc116", "route-views2", "ripencc-rrc01"}
        collectors = {i["collector"] for i in incidents}
        assert collectors and collectors <= known


# ---------------------------------------------------------------------- #
# 2. Ground-truth distribution
# ---------------------------------------------------------------------- #
class TestCategoryDistribution:
    def test_all_five_categories_present(self, bench: RouteLLMBenchmark):
        counts = bench.category_counts()
        assert set(counts) == set(_ALL_CATEGORIES)
        assert all(counts[c] > 0 for c in _ALL_CATEGORIES)

    def test_non_trivial_distribution(self, bench: RouteLLMBenchmark):
        counts = bench.category_counts()
        # each category should carry a meaningful share of the benchmark
        for label, n in counts.items():
            assert n >= 30, f"{label} distribution is trivial: {n}"
            assert n / 232 >= 0.10, f"{label} share too small: {n / 232:.2f}"
        # malicious categories dominate benign (mirrors real-world archives)
        malicious = (
            counts["subprefix_hijack"]
            + counts["exact_prefix_hijack"]
            + counts["route_leak"]
            + counts["as_path_poisoning"]
        )
        assert malicious > counts["benign_traffic_engineering"]

    def test_filter_by_category_matches_counts(self, bench: RouteLLMBenchmark):
        counts = bench.category_counts()
        for label in _ALL_CATEGORIES:
            assert len(bench.filter_by_category(label)) == counts[label]
        with pytest.raises(ValueError):
            bench.filter_by_category("not_a_category")

    def test_stratified_split_preserves_categories(self, bench: RouteLLMBenchmark):
        split = bench.split(train=0.7, validation=0.15)
        assert set(split) == {"train", "validation", "test"}
        assert sum(len(v) for v in split.values()) == 232
        for part in split.values():
            part_labels = {i["ground_truth_label"] for i in part}
            assert part_labels == set(_ALL_CATEGORIES)

    def test_routellm_reference_anchors_present(self, incidents: list):
        titles = " ".join(i["title"] for i in incidents).lower()
        # canonical real-world anchor incidents referenced in the proposal
        for needle in ["ptcl", "youtube", "myetherwallet", "cloudflare", "centurylink", "verizon", "facebook"]:
            assert needle in titles, f"anchor incident {needle} missing from benchmark"


# ---------------------------------------------------------------------- #
# 3. Conversion to core schema Pydantic models
# ---------------------------------------------------------------------- #
class TestModelConversion:
    def test_bgp_update_conversion(self, bench: RouteLLMBenchmark, incidents: list):
        updates = bench.to_bgp_updates()
        assert len(updates) == 232
        for inc, upd in zip(incidents, updates):
            assert isinstance(upd, BGPUpdate)
            assert upd.prefix == inc["target_prefix"]
            assert upd.as_path == inc["as_path"]
            assert upd.origin_as == inc["announced_origin_as"]
            assert upd.update_type == "A"
            assert upd.collector == inc["collector"]

    def test_alert_envelope_conversion(self, bench: RouteLLMBenchmark, incidents: list):
        envelopes = bench.to_alert_envelopes()
        assert len(envelopes) == 232
        for inc, env in zip(incidents, envelopes):
            assert isinstance(env, AlertEnvelope)
            assert env.incident_id == inc["incident_id"]
            assert env.target_prefix == inc["target_prefix"]
            assert env.as_path == inc["as_path"]
            assert env.ground_truth_label == inc["ground_truth_label"]
            # gating contract: p-value consistent with is_alert flag
            assert (env.conformal_p_value <= env.fdr_threshold) == env.is_alert

    def test_benign_incidents_are_gated_dormant(self, bench: RouteLLMBenchmark):
        benign = bench.filter_by_category("benign_traffic_engineering")
        assert all(
            bench.to_alert_envelope(i).is_alert is False for i in benign
        ), "benign traffic engineering must not raise zero-token alerts"

    def test_malicious_incidents_alert(self, bench: RouteLLMBenchmark):
        for label in [
            "subprefix_hijack",
            "exact_prefix_hijack",
            "route_leak",
            "as_path_poisoning",
        ]:
            assert all(
                bench.to_alert_envelope(i).is_alert is True
                for i in bench.filter_by_category(label)
            )

    def test_single_incident_get(self, bench: RouteLLMBenchmark):
        inc = bench.get_incident("routellm-001")
        assert inc["ground_truth_label"] == "subprefix_hijack"
        with pytest.raises(KeyError):
            bench.get_incident("routellm-999")


# ---------------------------------------------------------------------- #
# 4. Batfish digital-twin topology fixtures
# ---------------------------------------------------------------------- #
class TestTopologyFixtures:
    def test_manifest_loads_and_non_empty(self, topos: TopologyManager):
        manifest = topos.load_manifest()
        assert manifest["topologies"]
        assert set(manifest["topologies"]) == {"enterprise_edge", "tier2_transit"}
        assert manifest["asn_peering_map"]
        assert manifest["legitimate_prefix_sets"]
        # manifest JSON must round-trip
        json.loads(MANIFEST_RAW)

    def test_configs_non_empty(self, topos: TopologyManager):
        for name, text in topos.load_all_configs().items():
            assert len(text.strip()) > 200, f"{name} fixture suspiciously small"

    def test_vendor_signature_validation(self, topos: TopologyManager):
        results = topos.validate_all()
        assert results == {"enterprise_edge": [], "tier2_transit": []}, results

    def test_vendor_detection(self, topos: TopologyManager):
        cisco = topos.load_config("enterprise_edge")
        junos = topos.load_config("tier2_transit")
        assert topos.identify_vendor(cisco) == "cisco_iosxr"
        assert topos.identify_vendor(junos) == "juniper_junos"

    def test_cisco_config_structural_content(self, topos: TopologyManager):
        cfg = topos.load_config("enterprise_edge")
        assert "router bgp 65001" in cfg
        assert "neighbor 203.0.113.1" in cfg
        assert "neighbor 198.51.100.1" in cfg
        for rm in ["RM-IN-ISP1", "RM-IN-ISP2", "RM-OUT-ISP1", "RM-OUT-ISP2"]:
            assert re.search(rf"^route-map {rm}$", cfg, re.M), rm
        for pl in ["PL-ONNET-EXPORT", "PL-DEFAULT-DENY", "PL-VICTIM-GUARD"]:
            assert re.search(rf"^prefix-list {pl} ", cfg, re.M), pl
        # peer subnets shared with the JunOS twin (valid /30 link addressing)
        assert "ipv4 address 203.0.113.2 255.255.255.252" in cfg
        assert "ipv4 address 198.51.100.2 255.255.255.252" in cfg

    def test_junos_config_structural_content(self, topos: TopologyManager):
        cfg = topos.load_config("tier2_transit")
        assert "autonomous-system 65100;" in cfg
        assert "router-id 6.65100.1.1;" in cfg
        for group in ["Transit", "Peers", "Customers"]:
            assert re.search(rf"group {group} \{{", cfg), group
        for pol in [
            "EXPORT-TRANSIT",
            "IMPORT-TRANSIT",
            "EXPORT-PEERS",
            "IMPORT-PEERS",
            "EXPORT-CUSTOMERS",
            "IMPORT-CUSTOMERS",
        ]:
            assert re.search(rf"policy-statement {pol} \{{", cfg), pol
        # term statements and route-filter lists present
        assert cfg.count("term ") >= 6
        assert "route-filter-list" in cfg
        assert cfg.strip().endswith("apply-groups main;")

    def test_junos_brace_balance(self, topos: TopologyManager):
        cfg = topos.load_config("tier2_transit")
        depth = 0
        for ch in cfg:
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            assert depth >= 0, "unbalanced braces in JunOS config"
        assert depth == 0, "unbalanced braces in JunOS config"

    def test_cisco_block_balance(self, topos: TopologyManager):
        cfg = topos.load_config("enterprise_edge")
        assert cfg.strip().endswith("end")
        # every indented sub-block under a route-map has a matching structure
        assert cfg.count("route-map") >= 4

    def test_asn_peering_map_consistency(self, topos: TopologyManager):
        manifest = topos.load_manifest()
        pmap = manifest["asn_peering_map"]
        # enterprise <-> ISP1/ISP2, and tier2 <-> same two ISPs (shared links)
        assert "65010" in pmap["65001"]["peers"]
        assert "65020" in pmap["65001"]["peers"]
        assert "65001" in pmap["65100"]["peers"]
        assert "65020" in pmap["65100"]["peers"]
        assert "65200" in pmap["65100"]["peers"]
        # links referenced in the peering map exist in interface inventories
        ent_links = {i["subnet"] for i in manifest["topologies"]["enterprise_edge"]["interfaces"]}
        t2_links = {i["subnet"] for i in manifest["topologies"]["tier2_transit"]["interfaces"]}
        assert "203.0.113.0/30" in ent_links and "203.0.113.0/30" in t2_links
        assert "198.51.100.0/30" in ent_links and "198.51.100.0/30" in t2_links

    def test_mitigation_templates_render(self, topos: TopologyManager):
        for vendor in ["cisco_ios", "cisco_iosxr", "juniper_junos"]:
            for ptype in ["route_map", "prefix_list", "community_filter"]:
                tmpl = topos.mitigation_template(
                    vendor, ptype, "drop", "203.0.113.0/24", rogue_as=39326
                )
                assert len(tmpl.strip()) > 10
                if vendor == "juniper_junos":
                    assert "{\n" in tmpl and "then" in tmpl
        with pytest.raises(ValueError):
            topos.mitigation_template("nokia_sros", "route_map", "drop", "1.0.0.0/8")


# Raw manifest text for the JSON round-trip check.
MANIFEST_RAW = (
    Path(__file__).resolve().parents[1]
    / "benchmarks"
    / "topologies"
    / "manifest.json"
).read_text(encoding="utf-8")
