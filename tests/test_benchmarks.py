"""
Test suite for the RouteLLM 232-incident benchmark and the Batfish
digital-twin topology fixtures (contract C3).

Verifies:
  * exactly 232 incidents load through RouteLLMBenchmark.load_all() with zero
    leaked ``expected_*`` oracle fields
  * RFC 4271 origin invariant (``as_path[-1] == announced_origin_as``) across
    incidents and RIB baseline, plus rejection on mismatch
  * decoupled ``roa_table.json``, ``rib_baseline.json``, and ``as_metadata.json``
  * deterministic ``load_shuffled(seed=42)`` without mutating cached order
  * all 5 ground-truth categories are present with a non-trivial split
  * every incident converts to valid Pydantic BGPUpdate / AlertEnvelope with
    exact conformal boundary gating (``conformal_p_value <= fdr_threshold``)
  * topology fixtures match IOS-XR RPL (``border_cisco.cfg``) and flattened
    JunOS (``transit_juniper.cfg``) syntax and balance invariants
  * TopologyManager mitigation templates render for all vendor/policy types
"""

from __future__ import annotations

import ipaddress
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

# Make the monorepo root importable (core.*, benchmarks.*).
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from benchmarks.routellm_232.loader import (
    _ALL_CATEGORIES,
    RouteLLMBenchmark,
)
from benchmarks.topologies.loader import TopologyManager
from core.schema import AlertEnvelope, BGPUpdate

KNOWN_COLLECTORS = {
    "rrc00",
    "rrc10",
    "rrc22",
    "rrc116",
    "route-views2",
    "ripencc-rrc01",
}


# ---------------------------------------------------------------------- #
# Fixtures
# ---------------------------------------------------------------------- #
@pytest.fixture(scope="module")
def bench() -> RouteLLMBenchmark:
    return RouteLLMBenchmark()


@pytest.fixture(scope="module")
def incidents() -> list[dict[str, Any]]:
    return RouteLLMBenchmark().load_all()


@pytest.fixture(scope="module")
def topos() -> TopologyManager:
    return TopologyManager()


# ---------------------------------------------------------------------- #
# 1. Dataset cardinality, RFC 4271 & zero-oracle-leakage integrity
# ---------------------------------------------------------------------- #
class TestBenchmarkCardinality:
    def test_exactly_232_incidents(self, bench: RouteLLMBenchmark) -> None:
        assert len(bench.load_all()) == 232

    def test_ids_are_sequential_and_unique(
        self, incidents: list[dict[str, Any]]
    ) -> None:
        ids = [i["incident_id"] for i in incidents]
        assert len(set(ids)) == 232
        assert ids[0] == "routellm-001"
        assert ids[-1] == "routellm-232"
        nums = [int(i.split("-")[1]) for i in ids]
        assert nums == list(range(1, 233))

    def test_required_fields_present_and_no_oracle_leakage(
        self, incidents: list[dict[str, Any]]
    ) -> None:
        required = (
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
        )
        for inc in incidents:
            for field in required:
                assert field in inc, f"{inc['incident_id']} missing {field}"
            leaked = [k for k in inc if k.startswith("expected_")]
            assert not leaked, f"{inc['incident_id']} leaked oracle fields: {leaked}"
            assert isinstance(inc["timestamp"], float)
            assert (
                isinstance(inc["announced_origin_as"], int)
                and inc["announced_origin_as"] > 0
            )
            assert (
                isinstance(inc["legitimate_origin_as"], int)
                and inc["legitimate_origin_as"] > 0
            )
            assert isinstance(inc["as_path"], list) and inc["as_path"]
            assert all(isinstance(a, int) for a in inc["as_path"])
            assert (
                isinstance(inc["legitimate_as_path"], list)
                and inc["legitimate_as_path"]
            )
            assert all(isinstance(a, int) for a in inc["legitimate_as_path"])
            assert isinstance(inc["communities"], list)
            assert inc["ground_truth_label"] in _ALL_CATEGORIES
            assert isinstance(inc["title"], str) and inc["title"].strip()
            assert isinstance(inc["description"], str) and inc["description"].strip()

    def test_rfc4271_origin_matches_as_path_tail(
        self, incidents: list[dict[str, Any]]
    ) -> None:
        for inc in incidents:
            assert inc["as_path"][-1] == inc["announced_origin_as"], (
                f"{inc['incident_id']}: as_path[-1]={inc['as_path'][-1]} "
                f"!= announced_origin_as={inc['announced_origin_as']}"
            )
            assert inc["legitimate_as_path"][-1] == inc["legitimate_origin_as"], (
                f"{inc['incident_id']}: legitimate_as_path[-1]="
                f"{inc['legitimate_as_path'][-1]} != "
                f"legitimate_origin_as={inc['legitimate_origin_as']}"
            )

    def test_prefixes_are_valid_cidrs(self, incidents: list[dict[str, Any]]) -> None:
        v4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$")
        v6 = re.compile(r"^([0-9a-fA-F:]+:){1,7}[0-9a-fA-F]{0,4}/\d{1,3}$")
        for inc in incidents:
            prefix = inc["target_prefix"]
            assert v4.match(prefix) or v6.match(prefix), (inc["incident_id"], prefix)
            ipaddress.ip_network(prefix, strict=True)

    def test_collectors_are_known_ris_collectors(
        self, incidents: list[dict[str, Any]]
    ) -> None:
        collectors = {i["collector"] for i in incidents}
        assert collectors and collectors <= KNOWN_COLLECTORS


# ---------------------------------------------------------------------- #
# 2. Decoupled auxiliary artifacts & deterministic shuffling
# ---------------------------------------------------------------------- #
class TestDecoupledArtifactsAndShuffling:
    def test_roa_table_schema_and_prefix_lengths(
        self, bench: RouteLLMBenchmark
    ) -> None:
        roa = bench.load_roa_table()
        assert len(roa) >= 100
        expected_keys = {"prefix", "max_length", "asn", "trust_anchor"}
        valid_anchors = {"APNIC", "ARIN", "RIPE", "LACNIC", "AFRINIC"}
        for entry in roa:
            assert set(entry.keys()) == expected_keys
            net = ipaddress.ip_network(entry["prefix"], strict=True)
            assert net.prefixlen <= entry["max_length"] <= net.max_prefixlen
            assert isinstance(entry["asn"], int) and entry["asn"] >= 0
            assert entry["trust_anchor"] in valid_anchors

    def test_rib_baseline_schema_and_rfc4271(self, bench: RouteLLMBenchmark) -> None:
        rib = bench.load_rib_baseline()
        assert len(rib) >= 500
        for upd in rib:
            assert isinstance(upd, BGPUpdate)
            assert upd.update_type == "A"
            assert upd.as_path and upd.as_path[-1] == upd.origin_as
            assert upd.collector in KNOWN_COLLECTORS
            ipaddress.ip_network(upd.prefix, strict=True)

    def test_as_metadata_schema_and_incident_coverage(
        self, bench: RouteLLMBenchmark, incidents: list[dict[str, Any]]
    ) -> None:
        as_meta = bench.load_as_metadata()
        assert len(as_meta) >= 500
        required_keys = {
            "asn",
            "tier",
            "degree",
            "provider_count",
            "customer_count",
            "peer_count",
            "providers",
            "customers_sample",
            "peers_sample",
            "info_type",
            "policy_general",
        }
        for key, entry in as_meta.items():
            assert str(entry["asn"]) == key
            assert required_keys <= set(entry.keys())
            assert entry["tier"] in {"tier1", "transit", "stub"}
            assert entry["degree"] >= 0

        incident_asns = {str(a) for inc in incidents for a in inc["as_path"]} | {
            str(inc["legitimate_origin_as"]) for inc in incidents
        }
        missing = incident_asns - set(as_meta.keys())
        assert not missing, (
            f"ASNs missing from as_metadata.json: {sorted(missing)[:10]}"
        )

    def test_load_shuffled_deterministic_and_non_mutating(
        self, bench: RouteLLMBenchmark
    ) -> None:
        raw_ids = [inc["incident_id"] for inc in bench.load_all()]
        shuf_a = bench.load_shuffled(seed=42)
        shuf_b = bench.load_shuffled(seed=42)
        shuf_other = bench.load_shuffled(seed=99)

        ids_a = [inc["incident_id"] for inc in shuf_a]
        ids_b = [inc["incident_id"] for inc in shuf_b]
        ids_other = [inc["incident_id"] for inc in shuf_other]

        assert len(shuf_a) == 232
        assert ids_a == ids_b
        assert set(ids_a) == set(raw_ids)
        assert ids_a != raw_ids
        assert ids_a != ids_other
        # load_shuffled must not mutate the cached canonical ordering
        assert [inc["incident_id"] for inc in bench.load_all()] == raw_ids

    def test_to_shuffled_bgp_updates_matches_load_shuffled(
        self, bench: RouteLLMBenchmark
    ) -> None:
        items, updates = bench.to_shuffled_bgp_updates(seed=42)
        expected_items = bench.load_shuffled(seed=42)
        assert [i["incident_id"] for i in items] == [
            i["incident_id"] for i in expected_items
        ]
        assert len(updates) == 232
        for inc, upd in zip(items, updates):
            assert isinstance(upd, BGPUpdate)
            assert upd.prefix == inc["target_prefix"]
            assert upd.as_path == inc["as_path"]
            assert upd.origin_as == inc["announced_origin_as"]


# ---------------------------------------------------------------------- #
# 3. Ground-truth distribution
# ---------------------------------------------------------------------- #
class TestCategoryDistribution:
    def test_all_five_categories_present(self, bench: RouteLLMBenchmark) -> None:
        counts = bench.category_counts()
        assert set(counts) == set(_ALL_CATEGORIES)
        assert all(counts[c] > 0 for c in _ALL_CATEGORIES)

    def test_non_trivial_distribution(self, bench: RouteLLMBenchmark) -> None:
        counts = bench.category_counts()
        for label, n in counts.items():
            assert n >= 30, f"{label} distribution is trivial: {n}"
            assert n / 232 >= 0.10, f"{label} share too small: {n / 232:.2f}"
        malicious = (
            counts["subprefix_hijack"]
            + counts["exact_prefix_hijack"]
            + counts["route_leak"]
            + counts["as_path_poisoning"]
        )
        assert malicious > counts["benign_traffic_engineering"]

    def test_filter_by_category_matches_counts(self, bench: RouteLLMBenchmark) -> None:
        counts = bench.category_counts()
        for label in _ALL_CATEGORIES:
            assert len(bench.filter_by_category(label)) == counts[label]
        with pytest.raises(ValueError):
            bench.filter_by_category("not_a_category")

    def test_filter_by_collectors(self, bench: RouteLLMBenchmark) -> None:
        rrc00_only = bench.filter_by_collectors(["rrc00"])
        assert rrc00_only
        assert all(inc["collector"] == "rrc00" for inc in rrc00_only)
        assert bench.filter_by_collectors(["nonexistent-collector"]) == []

    def test_stratified_split_preserves_categories(
        self, bench: RouteLLMBenchmark
    ) -> None:
        split = bench.split(train=0.7, validation=0.15)
        assert set(split) == {"train", "validation", "test"}
        assert sum(len(v) for v in split.values()) == 232
        for part in split.values():
            part_labels = {i["ground_truth_label"] for i in part}
            assert part_labels == set(_ALL_CATEGORIES)
        with pytest.raises(ValueError):
            bench.split(train=0.8, validation=0.25)

    def test_routellm_reference_anchors_present(
        self, incidents: list[dict[str, Any]]
    ) -> None:
        titles = " ".join(i["title"] for i in incidents).lower()
        for needle in (
            "ptcl",
            "youtube",
            "myetherwallet",
            "cloudflare",
            "verizon",
            "facebook",
            "google",
            "telekom malaysia",
            "github pages",
            "belnet",
        ):
            assert needle in titles, f"anchor incident {needle} missing from benchmark"


# ---------------------------------------------------------------------- #
# 4. Conversion to core schema Pydantic models & boundary checks
# ---------------------------------------------------------------------- #
class TestModelConversion:
    def test_bgp_update_conversion(
        self, bench: RouteLLMBenchmark, incidents: list[dict[str, Any]]
    ) -> None:
        updates = bench.to_bgp_updates()
        assert len(updates) == 232
        for inc, upd in zip(incidents, updates):
            assert isinstance(upd, BGPUpdate)
            assert upd.prefix == inc["target_prefix"]
            assert upd.as_path == inc["as_path"]
            assert upd.origin_as == inc["announced_origin_as"]
            assert upd.update_type == "A"
            assert upd.collector == inc["collector"]

    def test_alert_envelope_conversion_and_bva_threshold(
        self, bench: RouteLLMBenchmark, incidents: list[dict[str, Any]]
    ) -> None:
        alpha = 0.01
        for idx, inc in enumerate(incidents):
            # Exercise boundary values: below, exact equality (p == alpha), and just above
            if idx % 3 == 0:
                p_val = alpha
                expected_alert = True
            elif idx % 3 == 1:
                p_val = 0.002
                expected_alert = True
            else:
                p_val = alpha + 1e-6
                expected_alert = False

            env = bench.to_alert_envelope(
                inc,
                raw_anomaly_score=4.2 if expected_alert else 0.4,
                conformal_p_value=p_val,
                fdr_threshold=alpha,
            )
            assert isinstance(env, AlertEnvelope)
            assert env.incident_id == inc["incident_id"]
            assert env.target_prefix == inc["target_prefix"]
            assert env.announced_origin_as == inc["announced_origin_as"]
            assert env.as_path == inc["as_path"]
            assert env.ground_truth_label == inc["ground_truth_label"]
            assert env.is_alert is expected_alert
            assert (env.conformal_p_value <= env.fdr_threshold) == env.is_alert

    def test_benign_incidents_gate_dormant_above_threshold(
        self, bench: RouteLLMBenchmark
    ) -> None:
        benign = bench.filter_by_category("benign_traffic_engineering")
        assert all(
            bench.to_alert_envelope(
                inc, raw_anomaly_score=0.15, conformal_p_value=0.50
            ).is_alert
            is False
            for inc in benign
        ), "benign traffic engineering above alpha must stay dormant"

    def test_malicious_incidents_alert_at_or_below_threshold(
        self, bench: RouteLLMBenchmark
    ) -> None:
        for label in (
            "subprefix_hijack",
            "exact_prefix_hijack",
            "route_leak",
            "as_path_poisoning",
        ):
            assert all(
                bench.to_alert_envelope(
                    inc, raw_anomaly_score=6.5, conformal_p_value=0.01
                ).is_alert
                is True
                for inc in bench.filter_by_category(label)
            )

    def test_rfc4271_mismatch_and_empty_path_rejected(
        self, bench: RouteLLMBenchmark
    ) -> None:
        valid = dict(bench.get_incident("routellm-001"))

        mismatched = dict(valid)
        mismatched["announced_origin_as"] = valid["announced_origin_as"] + 1
        with pytest.raises(ValueError, match="RFC 4271"):
            bench.to_bgp_update(mismatched)
        with pytest.raises(ValueError, match="RFC 4271"):
            bench.to_alert_envelope(
                mismatched, raw_anomaly_score=5.0, conformal_p_value=0.005
            )

        empty_path = dict(valid)
        empty_path["as_path"] = []
        with pytest.raises(ValueError, match="empty as_path"):
            bench.to_bgp_update(empty_path)

    def test_single_incident_get_and_ground_truth(
        self, bench: RouteLLMBenchmark
    ) -> None:
        inc = bench.get_incident("routellm-001")
        assert inc["ground_truth_label"] == "subprefix_hijack"
        gt = bench.ground_truth(inc)
        assert gt == {
            "incident_id": "routellm-001",
            "ground_truth_label": "subprefix_hijack",
            "legitimate_origin_as": inc["legitimate_origin_as"],
            "legitimate_as_path": inc["legitimate_as_path"],
        }
        with pytest.raises(KeyError):
            bench.get_incident("routellm-999")


# ---------------------------------------------------------------------- #
# 5. Batfish digital-twin topology fixtures
# ---------------------------------------------------------------------- #
class TestTopologyFixtures:
    def test_manifest_loads_and_non_empty(self, topos: TopologyManager) -> None:
        manifest = topos.load_manifest()
        assert manifest["topologies"]
        assert set(manifest["topologies"]) == {"enterprise_edge", "tier2_transit"}
        assert manifest["asn_peering_map"]
        assert manifest["legitimate_prefix_sets"]
        assert manifest["victim_guard_prefixes"]
        json.loads(MANIFEST_RAW)

    def test_configs_non_empty(self, topos: TopologyManager) -> None:
        for name, text in topos.load_all_configs().items():
            assert len(text.strip()) > 200, f"{name} fixture suspiciously small"

    def test_vendor_signature_validation(self, topos: TopologyManager) -> None:
        results = topos.validate_all()
        assert results == {"enterprise_edge": [], "tier2_transit": []}, results

    def test_vendor_detection(self, topos: TopologyManager) -> None:
        cisco = topos.load_config("enterprise_edge")
        junos = topos.load_config("tier2_transit")
        assert topos.identify_vendor(cisco) == "cisco_iosxr"
        assert topos.identify_vendor(junos) == "juniper_junos"
        assert topos.identify_vendor("hostname Foo\nrouter bgp 65001\n") == "cisco_ios"
        with pytest.raises(ValueError, match="unrecognized"):
            topos.identify_vendor("not a valid router config")

    def test_cisco_config_structural_content(self, topos: TopologyManager) -> None:
        cfg = topos.load_config("enterprise_edge")
        assert "!! IOS XR" in cfg
        assert "hostname BorderCisco-EE-01" in cfg
        assert "router bgp 65001" in cfg
        assert "bgp router-id 10.255.1.1" in cfg
        assert "interface Loopback0" in cfg
        assert "ipv4 address 10.255.1.1 255.255.255.255" in cfg
        assert "neighbor 203.0.113.1" in cfg
        assert "neighbor 198.51.100.1" in cfg
        assert "neighbor 198.51.100.254" in cfg

        for rp in (
            "RP-IN-ISP1",
            "RP-IN-ISP2",
            "RP-IN-TRANSIT65100",
            "RP-OUT-ISP1",
            "RP-OUT-ISP2",
            "RP-OUT-TRANSIT65100",
        ):
            assert re.search(rf"^route-policy {rp}$", cfg, re.MULTILINE), rp
        for ps in ("PS-ONNET-EXPORT", "PS-VICTIM-GUARD", "PS-BOGON-DENY"):
            assert re.search(rf"^prefix-set {ps}$", cfg, re.MULTILINE), ps
        for cs in ("CS-ONNET-EXPORT", "CS-STD"):
            assert re.search(rf"^community-set {cs}$", cfg, re.MULTILINE), cs
        for aps in ("AS-OWN-LOOP", "AS-REENTRY-LOOP"):
            assert re.search(rf"^as-path-set {aps}$", cfg, re.MULTILINE), aps

        # Peer subnets shared with the JunOS twin (valid /30 link addressing)
        assert "ipv4 address 203.0.113.2 255.255.255.252" in cfg
        assert "ipv4 address 198.51.100.2 255.255.255.252" in cfg
        assert "ipv4 address 198.51.100.253 255.255.255.252" in cfg

        # IOS-XR fixture excludes classic IOS syntax and invalid IP literals
        assert "route-map" not in cfg
        assert "prefix-list " not in cfg
        assert "6.65001.1.1" not in cfg

    def test_cisco_block_balance(self, topos: TopologyManager) -> None:
        cfg = topos.load_config("enterprise_edge")
        assert cfg.strip().endswith("end")

        rp_starts = re.findall(r"^route-policy\s+\S+$", cfg, re.MULTILINE)
        rp_ends = re.findall(r"^end-policy$", cfg, re.MULTILINE)
        assert len(rp_starts) >= 6
        assert len(rp_starts) == len(rp_ends)

        set_starts = re.findall(
            r"^(?:prefix-set|community-set|as-path-set)\s+\S+$",
            cfg,
            re.MULTILINE,
        )
        set_ends = re.findall(r"^end-set$", cfg, re.MULTILINE)
        assert len(set_starts) >= 7
        assert len(set_starts) == len(set_ends)

        if_starts = re.findall(r"^\s+if\b", cfg, re.MULTILINE)
        if_ends = re.findall(r"^\s+endif$", cfg, re.MULTILINE)
        assert len(if_starts) >= 12
        assert len(if_starts) == len(if_ends)

    def test_junos_config_structural_content(self, topos: TopologyManager) -> None:
        cfg = topos.load_config("tier2_transit")
        assert "autonomous-system 65100;" in cfg
        assert "router-id 10.255.100.1;" in cfg
        assert "address 10.255.100.1/32;" in cfg

        for stanza in (
            "system {",
            "routing-options {",
            "interfaces {",
            "policy-options {",
            "protocols {",
        ):
            assert stanza in cfg, stanza
        for group in ("Transit", "Peers", "Customers"):
            assert re.search(rf"group {group} \{{", cfg), group
        for pol in (
            "EXPORT-TRANSIT",
            "IMPORT-TRANSIT",
            "EXPORT-PEERS",
            "IMPORT-PEERS",
            "EXPORT-CUSTOMERS",
            "IMPORT-CUSTOMERS",
        ):
            assert re.search(rf"policy-statement {pol} \{{", cfg), pol
        for plist in ("RF-ONNET-EXPORT", "RF-CUSTOMER-IMPORT"):
            assert re.search(rf"prefix-list {plist} \{{", cfg), plist

        assert cfg.count("term ") >= 6
        assert "prefix-list-filter RF-ONNET-EXPORT exact;" in cfg
        assert "prefix-list-filter RF-CUSTOMER-IMPORT orlonger;" in cfg
        assert "route-filter " in cfg

        # Flattened JunOS fixture excludes route-filter-list, apply-groups, and invalid IDs
        assert "route-filter-list" not in cfg
        assert "apply-groups main;" not in cfg
        assert "6.65100.1.1" not in cfg

    def test_junos_brace_balance(self, topos: TopologyManager) -> None:
        cfg = topos.load_config("tier2_transit")
        _assert_braces_balanced(cfg, context="JunOS config")

    def test_asn_peering_map_consistency(self, topos: TopologyManager) -> None:
        manifest = topos.load_manifest()
        pmap = manifest["asn_peering_map"]
        assert "65010" in pmap["65001"]["peers"]
        assert "65020" in pmap["65001"]["peers"]
        assert "65100" in pmap["65001"]["peers"]
        assert "65001" in pmap["65100"]["peers"]
        assert "65020" in pmap["65100"]["peers"]
        assert "65200" in pmap["65100"]["peers"]

        ent_ifaces = manifest["topologies"]["enterprise_edge"]["interfaces"]
        t2_ifaces = manifest["topologies"]["tier2_transit"]["interfaces"]
        ent_links = {i["subnet"] for i in ent_ifaces}
        t2_links = {i["subnet"] for i in t2_ifaces}
        assert "203.0.113.0/30" in ent_links and "203.0.113.0/30" in t2_links
        assert "198.51.100.0/30" in ent_links and "198.51.100.0/30" in t2_links
        assert "198.51.100.252/30" in ent_links and "198.51.100.252/30" in t2_links
        assert "10.255.1.1/32" in ent_links
        assert "10.255.100.1/32" in t2_links

    def test_mitigation_templates_render(self, topos: TopologyManager) -> None:
        prefix = "203.0.113.0/24"
        rogue_as = 39326
        for vendor in ("cisco_ios", "cisco_iosxr", "juniper_junos"):
            for ptype in ("route_map", "prefix_list", "community_filter"):
                tmpl = topos.mitigation_template(
                    vendor, ptype, "drop", prefix, rogue_as=rogue_as
                )
                assert len(tmpl.strip()) > 10
                if vendor == "juniper_junos":
                    assert "policy-options {" in tmpl
                    assert "then reject;" in tmpl
                    _assert_braces_balanced(tmpl, context=f"junos {ptype}")
                if ptype == "prefix_list":
                    assert prefix in tmpl
                if vendor == "cisco_iosxr" and ptype == "route_map":
                    assert prefix in tmpl and str(rogue_as) in tmpl
                if vendor == "juniper_junos" and ptype == "route_map":
                    assert str(rogue_as) in tmpl

        with pytest.raises(ValueError):
            topos.mitigation_template("nokia_sros", "route_map", "drop", "1.0.0.0/8")
        with pytest.raises(ValueError):
            topos.mitigation_template(
                "cisco_iosxr", "unknown_policy", "drop", "1.0.0.0/8"
            )


def _assert_braces_balanced(text: str, *, context: str) -> None:
    depth = 0
    for ch in text:
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        assert depth >= 0, f"unbalanced braces in {context}"
    assert depth == 0, f"unbalanced braces in {context}"


# Raw manifest text for the JSON round-trip check.
MANIFEST_RAW = (
    Path(__file__).resolve().parents[1] / "benchmarks" / "topologies" / "manifest.json"
).read_text(encoding="utf-8")
