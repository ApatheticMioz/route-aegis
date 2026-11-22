"""Test suite for deterministic grounding tools and the Batfish L1 verifier.

Covers:
  * RPKI tool -> RFC 6811 validation over ``roa_table.json`` (VALID / INVALID /
    NOT_FOUND, maxLength enforcement, ``noise_rate`` / ``roa_dropout_rate``
    determinism, and zero import of ``agentic_triage.ground_truth``)
  * PeeringDB tool -> real CAIDA ``as-rel2`` + anonymized ``as_metadata.json``,
    ``relationship_with`` vs symmetric ``noise_rate`` masking, unknown ASN handling
  * Looking-glass tool -> ``rib_baseline.json`` exact match vs unseen subprefix
    covering fallback vs ``noise_rate`` masking
  * Batfish verifier (``use_pybatfish=False``, L1-prefilter mode):
      - valid Cisco IOS-XR ``route-policy RP-ROGUE-GUARD`` -> passes, 0% blast
      - quoted regex brace quantifiers (``'{1,}'``) -> no JunOS false positive
      - overly broad IOS-XR policy denying customer ``/26``s -> fails blast check
      - invalid IOS-XR / JunOS syntax -> fails with ``[SYNTAX]``
      - ``drop``-only repeated-AS regex -> ``loop_free=True``, while permitting,
        unreferenced, or ``prepend`` repeated-AS loops -> ``loop_free=False``
      - policy not isolating rogue route -> fails ``ROGUE PATH NOT ISOLATED``
      - valid/invalid JunOS policies and repair-iteration ``k=0..3`` loop
      - ``engine_in_use()`` reports ``"L1-prefilter"`` with ``use_pybatfish=False``
"""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any, Literal

import httpx
import pytest

from agentic_triage.tools.looking_glass_tool import LookingGlassTool
from agentic_triage.tools.peeringdb_tool import PeeringDBTool
from agentic_triage.tools.rpki_tool import RPKITool
from agentic_triage.verifier.batfish_verifier import (
    _BASELINE_INBOUND_POLICIES,
    _BASELINE_OUTBOUND_POLICIES,
    BatfishDigitalTwinVerifier,
    ConfigParser,
    _junos_spliced_import_policies,
    detect_loops,
    validate_syntax,
)
from benchmarks.topologies.loader import TopologyManager
from core.schema import (
    BatfishVerificationResult,
    CandidateMitigation,
    LookingGlassFact,
    PeeringDBFact,
    RPKIValidationFact,
)

REPO_ROOT = Path(__file__).resolve().parents[1]

VendorLiteral = Literal["cisco_ios", "cisco_iosxr", "juniper_junos"]
PolicyTypeLiteral = Literal["route_map", "prefix_list", "community_filter"]
ActionLiteral = Literal["drop", "prepend", "set_local_pref", "set_community"]


# --------------------------------------------------------------------------- #
# Fixtures (all offline / L1-prefilter only)
# --------------------------------------------------------------------------- #
@pytest.fixture(scope="module")
def rpki() -> RPKITool:
    return RPKITool(use_live=False)


@pytest.fixture(scope="module")
def peeringdb() -> PeeringDBTool:
    return PeeringDBTool(use_live=False)


@pytest.fixture(scope="module")
def looking_glass() -> LookingGlassTool:
    return LookingGlassTool(use_live=False)


@pytest.fixture(scope="module")
def verifier() -> BatfishDigitalTwinVerifier:
    return BatfishDigitalTwinVerifier(TopologyManager(), use_pybatfish=False)


def _mk(
    iid: str,
    vendor: VendorLiteral,
    ptype: PolicyTypeLiteral,
    cfg: str,
    action: ActionLiteral = "drop",
) -> CandidateMitigation:
    return CandidateMitigation(
        incident_id=iid,
        vendor=vendor,
        policy_type=ptype,
        configuration_commands=cfg,
        intended_action=action,
    )


# --------------------------------------------------------------------------- #
# 1. RPKI tool (RFC 6811 over roa_table.json)
# --------------------------------------------------------------------------- #
class TestRPKITool:
    def test_fact_type(self, rpki: RPKITool) -> None:
        f = rpki.validate("206.223.112.0/20", 39146)
        assert isinstance(f, RPKIValidationFact)

    def test_valid_exact_roa(self, rpki: RPKITool) -> None:
        # roa_table.json authorizes AS39146 for 206.223.112.0/20 (maxLength=20).
        f = rpki.validate("206.223.112.0/20", 39146)
        assert f.status == "VALID"
        assert f.prefix == "206.223.112.0/20"
        assert f.origin_as == 39146
        assert f.authorized_asn == 39146
        assert f.authorized_max_length == 20

        # 142.250.64.0/18 is authorized for AS15169 (maxLength=18).
        g = rpki.validate("142.250.64.0/18", 15169)
        assert g.status == "VALID"
        assert g.authorized_asn == 15169
        assert g.authorized_max_length == 18

    def test_rfc6811_max_length_boundary(self, rpki: RPKITool) -> None:
        # roa_table.json: 172.64.32.0/20 -> AS13335, maxLength=21.
        ok = rpki.validate("172.64.32.0/21", 13335)
        assert ok.status == "VALID"
        assert ok.authorized_asn == 13335
        assert ok.authorized_max_length == 21

        too_specific = rpki.validate("172.64.32.0/22", 13335)
        assert too_specific.status == "INVALID"
        assert too_specific.authorized_asn == 13335
        assert too_specific.authorized_max_length == 21

    def test_invalid_foreign_origin(self, rpki: RPKITool) -> None:
        # 206.223.112.0/20 announced by AS2497 -> INVALID (ROA is AS39146).
        f = rpki.validate("206.223.112.0/20", 2497)
        assert f.status == "INVALID"
        assert f.origin_as == 2497
        assert f.authorized_asn == 39146
        assert f.authorized_max_length == 20

        # 209.85.128.0/19 covered by 209.85.128.0/17 ROA (AS15169, maxLength=17).
        g = rpki.validate("209.85.128.0/19", 29075)
        assert g.status == "INVALID"
        assert g.authorized_asn == 15169
        assert g.authorized_max_length == 17

        # 193.0.16.0/20 covered by 193.0.0.0/19 ROA (AS3269, maxLength=19).
        h = rpki.validate("193.0.16.0/20", 51175)
        assert h.status == "INVALID"
        assert h.authorized_asn == 3269
        assert h.authorized_max_length == 19

    def test_not_found(self, rpki: RPKITool) -> None:
        for pfx, asn in [("54.240.0.0/18", 16509), ("198.51.100.0/24", 65001)]:
            f = rpki.validate(pfx, asn)
            assert f.status == "NOT_FOUND"
            assert f.authorized_asn is None
            assert f.authorized_max_length is None

    def test_deterministic_repeatability(self, rpki: RPKITool) -> None:
        a = rpki.validate("209.85.128.0/19", 29075)
        b = rpki.validate("209.85.128.0/19", 29075)
        assert a == b

    def test_noise_rate_and_roa_dropout_determinism(self) -> None:
        samples = [
            ("142.250.64.0/18", 15169),
            ("206.223.112.0/20", 39146),
            ("13.107.42.0/24", 8075),
            ("131.107.0.0/16", 8075),
            ("157.240.0.0/17", 32934),
        ]
        t_noise = RPKITool(use_live=False, noise_rate=0.5, noise_seed=42)
        t_dropout = RPKITool(use_live=False, roa_dropout_rate=0.5, noise_seed=42)

        for pfx, asn in samples:
            first = t_noise.validate(pfx, asn)
            second = t_noise.validate(pfx, asn)
            alias = t_dropout.validate(pfx, asn)
            assert first == second == alias

        # Selective dropout under seed=42, rate=0.5 (not all-or-nothing).
        assert t_noise.validate("206.223.112.0/20", 39146).status == "NOT_FOUND"
        assert t_noise.validate("142.250.64.0/18", 15169).status == "VALID"

        # Full dropout (1.0) drops every ROA to NOT_FOUND.
        t_full = RPKITool(use_live=False, roa_dropout_rate=1.0, noise_seed=42)
        for pfx, asn in samples:
            assert t_full.validate(pfx, asn).status == "NOT_FOUND"

        with pytest.raises(ValueError):
            RPKITool(use_live=False, noise_rate=-0.1)
        with pytest.raises(ValueError):
            RPKITool(use_live=False, noise_rate=0.2, roa_dropout_rate=0.5)

    def test_zero_ground_truth_imports(self) -> None:
        tools_dir = REPO_ROOT / "agentic_triage" / "tools"
        for py_file in sorted(tools_dir.glob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        assert "ground_truth" not in alias.name
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    assert "ground_truth" not in mod
                    for alias in node.names:
                        assert "ground_truth" not in alias.name

    def test_live_mode_errors_propagate_without_local_fallback(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import agentic_triage.tools.rpki_tool as rpki_mod

        live = RPKITool(use_live=True)

        monkeypatch.setattr(
            rpki_mod, "live_endpoint_reachable", lambda *_a, **_kw: False
        )
        with pytest.raises(RuntimeError, match="unreachable"):
            live.validate("206.223.112.0/20", 39146)

        monkeypatch.setattr(
            rpki_mod, "live_endpoint_reachable", lambda *_a, **_kw: True
        )

        def _raise_http(*_a: Any, **_kw: Any) -> Any:
            raise httpx.ConnectError("simulated network outage")

        monkeypatch.setattr(httpx.Client, "get", _raise_http)
        with pytest.raises(httpx.HTTPError):
            live.validate("206.223.112.0/20", 39146)

        class _BadResp:
            def raise_for_status(self) -> None:
                return None

            def json(self) -> dict[str, Any]:
                return {"data": {"status": "corrupt_status"}}

        monkeypatch.setattr(httpx.Client, "get", lambda *_a, **_kw: _BadResp())
        with pytest.raises(RuntimeError, match="Unrecognized live RPKI"):
            live.validate("206.223.112.0/20", 39146)


# --------------------------------------------------------------------------- #
# 2. PeeringDB tool (CAIDA as-rel2 + anonymized as_metadata.json)
# --------------------------------------------------------------------------- #
class TestPeeringDBTool:
    def test_fact_type(self, peeringdb: PeeringDBTool) -> None:
        f = peeringdb.query(15169)
        assert isinstance(f, PeeringDBFact)

    def test_anonymized_as_metadata(self, peeringdb: PeeringDBTool) -> None:
        f = peeringdb.query(15169)
        assert f.asn == 15169
        assert f.name == "AS15169"
        assert f.org_id is None
        assert f.info_type == "NSP"
        assert f.policy_general == "Open"
        assert f.has_mutual_peering is False

        g = peeringdb.query(1)
        assert g.name == "AS1"
        assert g.info_type == "Cable/DSL/ISP"
        assert g.policy_general == "Selective"

    def test_unknown_asn_handling(self, peeringdb: PeeringDBTool) -> None:
        f = peeringdb.query(64000)  # absent from as_metadata, CAIDA, and topology
        assert f.asn == 64000
        assert f.name == "AS64000"
        assert f.org_id is None
        assert f.info_type is None
        assert f.policy_general is None
        assert f.has_mutual_peering is False

    def test_topology_asn_and_relations(self, peeringdb: PeeringDBTool) -> None:
        f = peeringdb.query(65001)
        assert f.name == "Enterprise Edge (customer)"
        assert f.info_type == "Enterprise"
        assert f.policy_general == "Restrictive"

        ixp_peer = peeringdb.query(65100, peer_asn=65200)
        assert ixp_peer.has_mutual_peering is True
        assert peeringdb.relationship_with(65100, 65200) == "p2p"
        assert peeringdb.relationship_with(65200, 65100) == "p2p"

        transit_cust = peeringdb.query(65001, peer_asn=65010)
        assert transit_cust.has_mutual_peering is False
        assert peeringdb.relationship_with(65001, 65010) == "c2p"
        assert peeringdb.relationship_with(65010, 65001) == "p2c"

        assert peeringdb.relationship_with(15169, 15169) == "unknown"

    def test_caida_as_rel2_relationships(self, peeringdb: PeeringDBTool) -> None:
        # Verified edges from benchmarks/data/20261101.as-rel2.txt.bz2.
        assert peeringdb.relationship_with(4, 174) == "c2p"
        assert peeringdb.relationship_with(174, 4) == "p2c"

        assert peeringdb.relationship_with(1, 11537) == "p2p"
        assert peeringdb.relationship_with(11537, 1) == "p2p"
        assert peeringdb.query(1, peer_asn=11537).has_mutual_peering is True

    def test_symmetric_noise_masking(self, peeringdb: PeeringDBTool) -> None:
        noisy = PeeringDBTool(use_live=False, noise_rate=0.4, noise_seed=42)

        # Raw (1, 29132) is c2p/p2c; seed=42, rate=0.4 masks BOTH directions.
        assert peeringdb.relationship_with(1, 29132) == "c2p"
        assert peeringdb.relationship_with(29132, 1) == "p2c"
        assert noisy.relationship_with(1, 29132) == "unknown"
        assert noisy.relationship_with(29132, 1) == "unknown"

        # Raw (1, 7046) remains unmasked symmetrically under seed=42, rate=0.4.
        assert noisy.relationship_with(1, 7046) == "c2p"
        assert noisy.relationship_with(7046, 1) == "p2c"

        full_noise = PeeringDBTool(use_live=False, noise_rate=1.0, noise_seed=42)
        assert full_noise.relationship_with(1, 7046) == "unknown"
        assert full_noise.relationship_with(65100, 65200) == "unknown"
        assert full_noise.relationship_with(65001, 65010) == "unknown"
        degraded = full_noise.query(15169)
        assert degraded == PeeringDBFact(
            asn=15169,
            name="AS15169",
            org_id=None,
            info_type=None,
            policy_general=None,
            has_mutual_peering=False,
        )

    def test_live_mode_errors_propagate_without_local_fallback(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import agentic_triage.tools.peeringdb_tool as pdb_mod

        live = PeeringDBTool(use_live=True)

        monkeypatch.setattr(
            pdb_mod, "live_endpoint_reachable", lambda *_a, **_kw: False
        )
        with pytest.raises(RuntimeError, match="unreachable"):
            live.query(15169)

        monkeypatch.setattr(pdb_mod, "live_endpoint_reachable", lambda *_a, **_kw: True)

        def _raise_http(*_a: Any, **_kw: Any) -> Any:
            raise httpx.ConnectError("simulated network outage")

        monkeypatch.setattr(httpx.Client, "get", _raise_http)
        with pytest.raises(httpx.HTTPError):
            live.query(15169)

        class _MalformedResp:
            def raise_for_status(self) -> None:
                return None

            def json(self) -> dict[str, Any]:
                return {"data": "invalid_payload"}

        monkeypatch.setattr(httpx.Client, "get", lambda *_a, **_kw: _MalformedResp())
        with pytest.raises(RuntimeError, match="Malformed live PeeringDB"):
            live.query(15169)

        # Empty live result must NOT silently downgrade to as_metadata.json (which has NSP/Open for AS15169).
        class _EmptyResp:
            def raise_for_status(self) -> None:
                return None

            def json(self) -> dict[str, Any]:
                return {"data": []}

        monkeypatch.setattr(httpx.Client, "get", lambda *_a, **_kw: _EmptyResp())
        empty_fact = live.query(15169)
        assert empty_fact.info_type is None
        assert empty_fact.policy_general is None


# --------------------------------------------------------------------------- #
# 3. Looking-glass tool (rib_baseline.json)
# --------------------------------------------------------------------------- #
class TestLookingGlassTool:
    def test_fact_type(self, looking_glass: LookingGlassTool) -> None:
        f = looking_glass.query("193.0.0.0/19")
        assert isinstance(f, LookingGlassFact)

    def test_exact_match_visibility_and_origins(
        self, looking_glass: LookingGlassTool
    ) -> None:
        f = looking_glass.query("193.0.0.0/19")
        assert f.prefix == "193.0.0.0/19"
        assert f.exact_prefix_seen is True
        assert f.observed_origin_asns == [3269]
        assert f.total_peers_seeing == 5
        assert f.visibility_percentage == 100.0
        assert f.shortest_as_path_len == 3
        assert f.longest_as_path_len == 4
        assert f.covering_prefix is None
        assert f.covering_origin_asns == []

        g = looking_glass.query("206.223.112.0/20")
        assert g.exact_prefix_seen is True
        assert g.observed_origin_asns == [39146]
        assert g.total_peers_seeing == 5
        assert g.visibility_percentage == 100.0

        paths = looking_glass.observed_baseline_paths("193.0.0.0/19", lg_fact=f)
        assert paths
        assert all(path[-1] == 3269 for path in paths)

    def test_unseen_subprefix_covering_fallback(
        self, looking_glass: LookingGlassTool
    ) -> None:
        f = looking_glass.query("193.0.16.0/20")
        assert f.prefix == "193.0.16.0/20"
        assert f.exact_prefix_seen is False
        assert f.total_peers_seeing == 0
        assert f.visibility_percentage == 0.0
        assert f.observed_origin_asns == []
        assert f.covering_prefix == "193.0.0.0/19"
        assert f.covering_origin_asns == [3269]
        assert f.shortest_as_path_len == 0
        assert f.longest_as_path_len == 0

        with_obs = looking_glass.query("193.0.16.0/20", as_path=[3333, 6762, 51175])
        assert with_obs.exact_prefix_seen is False
        assert with_obs.shortest_as_path_len == 3
        assert with_obs.longest_as_path_len == 3
        assert with_obs.covering_prefix == "193.0.0.0/19"

    def test_unknown_prefix_no_covering(self, looking_glass: LookingGlassTool) -> None:
        f = looking_glass.query("203.0.113.0/24")
        assert f.prefix == "203.0.113.0/24"
        assert f.exact_prefix_seen is False
        assert f.total_peers_seeing == 0
        assert f.visibility_percentage == 0.0
        assert f.observed_origin_asns == []
        assert f.covering_prefix is None
        assert f.covering_origin_asns == []

    def test_deterministic(self, looking_glass: LookingGlassTool) -> None:
        a = looking_glass.query("206.223.112.0/20")
        b = looking_glass.query("206.223.112.0/20")
        assert a == b

    def test_noise_rate_masking(self, looking_glass: LookingGlassTool) -> None:
        clean = looking_glass.query("193.0.0.0/19")
        full_noise = LookingGlassTool(use_live=False, noise_rate=1.0, noise_seed=42)

        masked_exact = full_noise.query("193.0.0.0/19")
        assert masked_exact.observed_origin_asns == []
        assert masked_exact.visibility_percentage < clean.visibility_percentage
        assert masked_exact.total_peers_seeing < clean.total_peers_seeing
        assert full_noise.observed_baseline_paths("193.0.0.0/19") == []

        masked_sub = full_noise.query("193.0.16.0/20")
        assert masked_sub.exact_prefix_seen is False
        assert masked_sub.total_peers_seeing == 0
        assert masked_sub.visibility_percentage == 0.0
        assert masked_sub.covering_prefix is None
        assert masked_sub.covering_origin_asns == []

        partial_noise = LookingGlassTool(use_live=False, noise_rate=0.5, noise_seed=42)
        assert partial_noise.query("193.0.0.0/19") == partial_noise.query(
            "193.0.0.0/19"
        )

    def test_live_mode_errors_propagate_without_local_fallback(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import agentic_triage.tools.looking_glass_tool as lg_mod

        live = LookingGlassTool(use_live=True)

        monkeypatch.setattr(lg_mod, "live_endpoint_reachable", lambda *_a, **_kw: False)
        with pytest.raises(RuntimeError, match="unreachable"):
            live.query("193.0.0.0/19")

        monkeypatch.setattr(lg_mod, "live_endpoint_reachable", lambda *_a, **_kw: True)

        def _raise_http(*_a: Any, **_kw: Any) -> Any:
            raise httpx.ConnectError("simulated network outage")

        monkeypatch.setattr(httpx.Client, "get", _raise_http)
        with pytest.raises(httpx.HTTPError):
            live.query("193.0.0.0/19")

        class _MalformedResp:
            def raise_for_status(self) -> None:
                return None

            def json(self) -> dict[str, Any]:
                return {"data": {}}

        monkeypatch.setattr(httpx.Client, "get", lambda *_a, **_kw: _MalformedResp())
        with pytest.raises(RuntimeError, match="Malformed live LookingGlass"):
            live.query("193.0.0.0/19")

        # Valid empty RRC peers must NOT silently downgrade to rib_baseline.json (which shows 100% visibility).
        class _UnseenResp:
            def raise_for_status(self) -> None:
                return None

            def json(self) -> dict[str, Any]:
                return {"data": {"rrcs": [{"rrc": "rrc00", "peers": []}]}}

        monkeypatch.setattr(httpx.Client, "get", lambda *_a, **_kw: _UnseenResp())
        unseen = live.query("193.0.0.0/19")
        assert unseen.exact_prefix_seen is False
        assert unseen.visibility_percentage == 0.0

    def test_empty_rrcs_returns_graceful_fact(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import agentic_triage.tools.looking_glass_tool as lg_mod

        live = LookingGlassTool(use_live=True)
        monkeypatch.setattr(
            lg_mod, "fetch_live_json", lambda *_a, **_kw: {"data": {"rrcs": {}}}
        )
        # Reachable service with zero RRC coverage must NOT raise: it should
        # report the prefix as unseen (0% visibility, zero peers).
        fact = live.query("193.0.0.0/19", as_path=[1, 2, 3])
        assert isinstance(fact, LookingGlassFact)
        assert fact.exact_prefix_seen is False
        assert fact.visibility_percentage == 0.0
        assert fact.total_peers_seeing == 0
        assert fact.longest_as_path_len == 3
        assert fact.shortest_as_path_len == 3
        assert fact.observed_origin_asns == []


# --------------------------------------------------------------------------- #
# 4. Batfish verifier (L1-prefilter) — Cisco IOS-XR RPL
# --------------------------------------------------------------------------- #
CISCO_IOSXR_ROGUE_GUARD = """
prefix-set PS-ROGUE
  203.0.113.0/24
end-set
as-path-set AS-ROGUE-65999
  ios-regex '_65999{1,}_'
end-set
route-policy RP-ROGUE-GUARD
  if destination in PS-ROGUE and as-path in AS-ROGUE-65999 then
    drop
  else
    pass
  endif
end-policy
"""

CISCO_IOSXR_OVERBROAD = """
prefix-set PS-BROAD
  203.0.113.0/24 le 32
end-set
route-policy RP-OVERBROAD
  if destination in PS-BROAD then
    drop
  else
    pass
  endif
end-policy
"""

CISCO_IOSXR_BAD_CIDR = """
prefix-set PS-BAD
  999.999.999.999/40
end-set
route-policy RP-BAD
  if destination in PS-BAD then
    drop
  else
    pass
  endif
end-policy
"""

CISCO_IOSXR_NOOP = """
prefix-set PS-OTHER
  1.2.3.0/24 le 32
end-set
route-policy RP-NOOP
  if destination in PS-OTHER then
    drop
  else
    pass
  endif
end-policy
"""


class TestBatfishVerifierCisco:
    def test_result_type(self, verifier: BatfishDigitalTwinVerifier) -> None:
        r = verifier.verify(
            "routellm-001",
            _mk("routellm-001", "cisco_iosxr", "route_map", CISCO_IOSXR_ROGUE_GUARD),
            "enterprise_edge",
            rogue_prefix="203.0.113.0/24",
            rogue_as=65999,
        )
        assert isinstance(r, BatfishVerificationResult)

    def test_valid_iosxr_rogue_guard_passes(
        self, verifier: BatfishDigitalTwinVerifier
    ) -> None:
        r = verifier.verify(
            "routellm-001",
            _mk("routellm-001", "cisco_iosxr", "route_map", CISCO_IOSXR_ROGUE_GUARD),
            "enterprise_edge",
            rogue_prefix="203.0.113.0/24",
            rogue_as=65999,
        )
        assert r.passed is True
        assert r.reachability_preserved is True
        assert r.loop_free is True
        assert r.collateral_blast_radius_pct == 0.0
        assert r.blackholed_prefixes == []
        assert r.simulation_traceback is None

    def test_quoted_regex_braces_do_not_trigger_junos_error(
        self, verifier: BatfishDigitalTwinVerifier
    ) -> None:
        cfg_dfa = """
prefix-set PS-ROGUE
  203.0.113.0/24
end-set
as-path-set AS-ROGUE-65999
  dfa-regex '^_65010_65999{1,3}_$'
end-set
route-policy RP-ROGUE-GUARD
  if destination in PS-ROGUE and as-path in AS-ROGUE-65999 then
    drop
  else
    pass
  endif
end-policy
"""
        assert validate_syntax("cisco_iosxr", CISCO_IOSXR_ROGUE_GUARD) == []
        assert validate_syntax("cisco_iosxr", cfg_dfa) == []
        r = verifier.verify(
            "routellm-brace-ok",
            _mk("routellm-brace-ok", "cisco_iosxr", "route_map", cfg_dfa),
            "enterprise_edge",
            rogue_prefix="203.0.113.0/24",
            rogue_as=65999,
            rogue_as_path=[65010, 65999],
        )
        assert r.passed is True

        # Unquoted braces MUST still be flagged as JunOS syntax on IOS-XR.
        unquoted = """
route-policy RP-UNQUOTED {
  pass
end-policy
"""
        errs = validate_syntax("cisco_iosxr", unquoted)
        assert any("JunOS brace" in e for e in errs)

    def test_overly_broad_denies_customer_subprefixes(
        self, verifier: BatfishDigitalTwinVerifier
    ) -> None:
        r = verifier.verify(
            "routellm-002",
            _mk("routellm-002", "cisco_iosxr", "route_map", CISCO_IOSXR_OVERBROAD),
            "enterprise_edge",
            rogue_prefix="203.0.113.0/24",
            rogue_as=65999,
        )
        assert r.passed is False
        assert r.reachability_preserved is False
        assert r.collateral_blast_radius_pct > 0.0
        assert "203.0.113.64/26" in r.blackholed_prefixes
        assert r.simulation_traceback is not None
        assert "COLLATERAL BLAST RADIUS" in r.simulation_traceback
        assert "V(C0" in r.simulation_traceback

    def test_invalid_syntax_fails(self, verifier: BatfishDigitalTwinVerifier) -> None:
        r_cidr = verifier.verify(
            "routellm-003",
            _mk("routellm-003", "cisco_iosxr", "prefix_list", CISCO_IOSXR_BAD_CIDR),
            "enterprise_edge",
            rogue_prefix="203.0.113.0/24",
            rogue_as=65999,
        )
        assert r_cidr.passed is False
        assert r_cidr.simulation_traceback is not None
        assert "[SYNTAX]" in r_cidr.simulation_traceback
        assert "malformed CIDR" in r_cidr.simulation_traceback

        classic_ios = (
            "\nroute-map RM-LEGACY\n deny 10\n  match as-path 65999\n permit 100\n"
        )
        r_legacy = verifier.verify(
            "routellm-legacy",
            _mk("routellm-legacy", "cisco_iosxr", "route_map", classic_ios),
            "enterprise_edge",
            rogue_prefix="203.0.113.0/24",
            rogue_as=65999,
        )
        assert r_legacy.passed is False
        assert r_legacy.simulation_traceback is not None
        assert "[SYNTAX]" in r_legacy.simulation_traceback
        assert "classic Cisco IOS" in r_legacy.simulation_traceback

    def test_drop_only_repeated_as_regex_not_flagged_as_loop(
        self, verifier: BatfishDigitalTwinVerifier
    ) -> None:
        poison_drop_cfg = """
prefix-set PS-TARGET
  203.0.113.0/24
end-set
as-path-set AS-POISON-DROP
  ios-regex '_65999_65999_'
end-set
route-policy RP-POISON-GUARD
  if destination in PS-TARGET and as-path in AS-POISON-DROP then
    drop
  else
    pass
  endif
end-policy
"""
        assert detect_loops("cisco_iosxr", poison_drop_cfg) == []
        r = verifier.verify(
            "routellm-poison-drop",
            _mk("routellm-poison-drop", "cisco_iosxr", "route_map", poison_drop_cfg),
            "enterprise_edge",
            rogue_prefix="203.0.113.0/24",
            rogue_as=65999,
            rogue_as_path=[65010, 65999, 65999],
        )
        assert r.loop_free is True
        assert r.passed is True

    @pytest.mark.parametrize(
        "action,cfg",
        [
            (
                "drop",
                """
as-path-set AS-LOOP-PERMIT
  ios-regex '_65999_65999_'
end-set
route-policy RP-LOOP-PERMIT
  if as-path in AS-LOOP-PERMIT then
    pass
  else
    pass
  endif
end-policy
""",
            ),
            (
                "drop",
                """
prefix-set PS-ROGUE
  203.0.113.0/24
end-set
as-path-set AS-UNREF-LOOP
  ios-regex '_65999_65999_'
end-set
route-policy RP-ROGUE-GUARD
  if destination in PS-ROGUE then
    drop
  else
    pass
  endif
end-policy
""",
            ),
            (
                "prepend",
                """
as-path-set AS-LOOP-PREPEND
  ios-regex '_65999_65999_'
end-set
route-policy RP-LOOP-PREPEND
  if as-path in AS-LOOP-PREPEND then
    prepend as-path 65001 2
    pass
  else
    pass
  endif
end-policy
""",
            ),
        ],
    )
    def test_permitting_unreferenced_or_prepend_loop_fails_loop_free(
        self,
        verifier: BatfishDigitalTwinVerifier,
        action: ActionLiteral,
        cfg: str,
    ) -> None:
        assert detect_loops("cisco_iosxr", cfg)
        r = verifier.verify(
            "routellm-loop-fail",
            _mk("routellm-loop-fail", "cisco_iosxr", "route_map", cfg, action=action),
            "enterprise_edge",
            rogue_prefix="203.0.113.0/24",
            rogue_as=65999,
        )
        assert r.loop_free is False
        assert r.passed is False
        assert r.simulation_traceback is not None
        assert "LOOP:" in r.simulation_traceback

    def test_rogue_path_not_isolated_fails(
        self, verifier: BatfishDigitalTwinVerifier
    ) -> None:
        r = verifier.verify(
            "routellm-005",
            _mk("routellm-005", "cisco_iosxr", "route_map", CISCO_IOSXR_NOOP),
            "enterprise_edge",
            rogue_prefix="203.0.113.0/24",
            rogue_as=65999,
        )
        assert r.passed is False
        assert r.reachability_preserved is True
        assert r.loop_free is True
        assert r.simulation_traceback is not None
        assert "ROGUE PATH NOT ISOLATED" in r.simulation_traceback


# --------------------------------------------------------------------------- #
# 5. Batfish verifier (L1-prefilter) — Juniper JunOS
# --------------------------------------------------------------------------- #
JUNOS_GOOD_POLICY = """
policy-options {
  route-filter-list RF-ROGUE {
    203.0.113.0/24 exact;
  }
  as-path AS-ROGUE-65999 ".*65999.*";
  policy-statement IMPORT-ROGUE-GUARD {
    term deny-rogue-prefix {
      from {
        route-filter-list RF-ROGUE;
        as-path AS-ROGUE-65999;
      }
      then reject;
    }
    term accept {
      then accept;
    }
  }
}
"""

JUNOS_BAD_SYNTAX = """
policy-options {
  route-filter-list RF-X {
    203.0.113.0/24 exact;
  }
  policy-statement BROKEN {
    term no-then {
      from {
        route-filter-list RF-X;
      }
    }
  }
}
"""


class TestBatfishVerifierJunOS:
    def test_valid_policy_passes(self, verifier: BatfishDigitalTwinVerifier) -> None:
        r = verifier.verify(
            "routellm-004",
            _mk("routellm-004", "juniper_junos", "prefix_list", JUNOS_GOOD_POLICY),
            "tier2_transit",
            rogue_prefix="203.0.113.0/24",
            rogue_as=65999,
        )
        assert r.passed is True
        assert r.reachability_preserved is True
        assert r.loop_free is True
        assert r.collateral_blast_radius_pct == 0.0

    def test_invalid_syntax_fails(self, verifier: BatfishDigitalTwinVerifier) -> None:
        r = verifier.verify(
            "routellm-006",
            _mk("routellm-006", "juniper_junos", "route_map", JUNOS_BAD_SYNTAX),
            "tier2_transit",
            rogue_prefix="203.0.113.0/24",
            rogue_as=65999,
        )
        assert r.passed is False
        assert r.simulation_traceback is not None
        assert "[SYNTAX]" in r.simulation_traceback
        assert "then" in r.simulation_traceback

    def test_overly_aggressive_fails(
        self, verifier: BatfishDigitalTwinVerifier
    ) -> None:
        cfg = """
policy-options {
  route-filter-list RF-ONNET-ALL {
    203.0.113.128/25 exact;
    198.51.100.128/25 exact;
    192.0.2.128/25 exact;
  }
  policy-statement DRAIN {
    term drain {
      from {
        route-filter-list RF-ONNET-ALL;
      }
      then reject;
    }
  }
}
"""
        r = verifier.verify(
            "routellm-007",
            _mk("routellm-007", "juniper_junos", "prefix_list", cfg),
            "tier2_transit",
            rogue_prefix="203.0.113.0/24",
            rogue_as=65999,
        )
        assert r.passed is False
        assert r.reachability_preserved is False
        assert r.collateral_blast_radius_pct == 100.0
        assert r.blackholed_prefixes

    def test_prepend_repeated_as_fails_loop_free(
        self, verifier: BatfishDigitalTwinVerifier
    ) -> None:
        cfg = """
policy-options {
  as-path AS-LOOP "65999 65999";
  policy-statement IMPORT-PREPEND-LOOP {
    term prepend-it {
      from {
        as-path AS-LOOP;
      }
      then {
        as-path-prepend "65100 65100";
        accept;
      }
    }
    term accept-rest {
      then accept;
    }
  }
}
"""
        r = verifier.verify(
            "routellm-junos-prepend",
            _mk(
                "routellm-junos-prepend",
                "juniper_junos",
                "route_map",
                cfg,
                action="prepend",
            ),
            "tier2_transit",
            rogue_prefix="203.0.113.0/24",
            rogue_as=65999,
            rogue_as_path=[65010, 65999, 65999],
        )
        assert r.loop_free is False
        assert r.passed is False


# --------------------------------------------------------------------------- #
# 6. Self-repair loop / repair-iteration counter propagation
# --------------------------------------------------------------------------- #
class TestSelfRepairLoop:
    def test_repair_iteration_counter_propagates(
        self, verifier: BatfishDigitalTwinVerifier
    ) -> None:
        sequence = [
            _mk("routellm-008", "cisco_iosxr", "prefix_list", CISCO_IOSXR_BAD_CIDR),
            _mk("routellm-008", "cisco_iosxr", "route_map", CISCO_IOSXR_OVERBROAD),
            _mk("routellm-008", "cisco_iosxr", "route_map", CISCO_IOSXR_NOOP),
            _mk("routellm-008", "cisco_iosxr", "route_map", CISCO_IOSXR_ROGUE_GUARD),
        ]
        seen_prev: list[BatfishVerificationResult | None] = []

        def repair_fn(
            k: int, prev: BatfishVerificationResult | None
        ) -> CandidateMitigation:
            seen_prev.append(prev)
            return sequence[min(k, len(sequence) - 1)]

        results = verifier.verify_and_repair(
            "routellm-008",
            repair_fn,
            "enterprise_edge",
            rogue_prefix="203.0.113.0/24",
            rogue_as=65999,
            max_iter=3,
        )
        assert [r.repair_iteration for r in results] == [0, 1, 2, 3]
        assert seen_prev[0] is None
        assert [p.repair_iteration for p in seen_prev[1:] if p is not None] == [0, 1, 2]
        assert results[-1].passed is True
        assert all(r.passed is False for r in results[:-1])

    def test_repair_budget_exhaustion(
        self, verifier: BatfishDigitalTwinVerifier
    ) -> None:
        def always_fail(
            _k: int, _prev: BatfishVerificationResult | None
        ) -> CandidateMitigation:
            return _mk(
                "routellm-009", "cisco_iosxr", "route_map", CISCO_IOSXR_OVERBROAD
            )

        results = verifier.verify_and_repair(
            "routellm-009",
            always_fail,
            "enterprise_edge",
            rogue_prefix="203.0.113.0/24",
            rogue_as=65999,
            max_iter=3,
        )
        assert len(results) == 4
        assert [r.repair_iteration for r in results] == [0, 1, 2, 3]
        assert all(r.passed is False for r in results)
        assert all(r.reachability_preserved is False for r in results)

    def test_immediate_pass_stops_at_k0(
        self, verifier: BatfishDigitalTwinVerifier
    ) -> None:
        def first_pass(
            _k: int, _prev: BatfishVerificationResult | None
        ) -> CandidateMitigation:
            return _mk(
                "routellm-010", "cisco_iosxr", "route_map", CISCO_IOSXR_ROGUE_GUARD
            )

        results = verifier.verify_and_repair(
            "routellm-010",
            first_pass,
            "enterprise_edge",
            rogue_prefix="203.0.113.0/24",
            rogue_as=65999,
            max_iter=3,
        )
        assert len(results) == 1
        assert results[0].repair_iteration == 0
        assert results[0].passed is True


# --------------------------------------------------------------------------- #
# 7. Parser / syntax / engine utility unit tests
# --------------------------------------------------------------------------- #
class TestParserAndSyntax:
    def test_cisco_iosxr_rpl_parses(self) -> None:
        p = ConfigParser("cisco_iosxr", CISCO_IOSXR_ROGUE_GUARD).parse()
        assert [e.action for e in p.entries] == ["deny", "permit"]
        assert p.entries[0].raw_prefix_lists == ["PS-ROGUE"]
        assert p.entries[0].raw_as_paths == ["AS-ROGUE-65999"]
        assert p.entries[0].prefix_filters
        assert p.entries[0].aspath_filters

    def test_cisco_iosxr_prefix_set_resolves(self) -> None:
        p = ConfigParser("cisco_iosxr", CISCO_IOSXR_OVERBROAD).parse()
        assert p.entries[0].prefix_filters
        assert any(
            pf.base == "203.0.113.0/24" and pf.le == 32
            for pf in p.entries[0].prefix_filters
        )

    def test_junos_policy_parses(self) -> None:
        p = ConfigParser("juniper_junos", JUNOS_GOOD_POLICY).parse()
        actions = [e.action for e in p.entries]
        assert "reject" in actions and "accept" in actions

    def test_validate_syntax_junos_balanced(self) -> None:
        assert validate_syntax("juniper_junos", JUNOS_GOOD_POLICY) == []

    def test_validate_syntax_cisco_iosxr_clean(self) -> None:
        assert validate_syntax("cisco_iosxr", CISCO_IOSXR_ROGUE_GUARD) == []
        legacy = "\nroute-map RM-A\n deny 10\n  match as-path 65000\n permit 100\n"
        assert validate_syntax("cisco_iosxr", legacy)

    def test_engine_reports_l1_prefilter(
        self, verifier: BatfishDigitalTwinVerifier
    ) -> None:
        assert verifier.engine_in_use() == "L1-prefilter"

        unreachable_l1 = BatfishDigitalTwinVerifier(
            TopologyManager(), use_pybatfish=False, port=1
        )
        assert unreachable_l1.engine_in_use() == "L1-prefilter"
        assert unreachable_l1.is_pybatfish_available() is False

        unreachable_l12 = BatfishDigitalTwinVerifier(
            TopologyManager(), mode="L1+L2", port=1, timeout=0.5
        )
        assert unreachable_l12.is_pybatfish_available() is False
        # L1 prefilter rejects bad syntax immediately without touching coordinator.
        syntax_res = unreachable_l12.verify(
            "routellm-unreach",
            _mk("routellm-unreach", "cisco_iosxr", "prefix_list", CISCO_IOSXR_BAD_CIDR),
            "enterprise_edge",
        )
        assert syntax_res.passed is False
        assert "[SYNTAX]" in (syntax_res.simulation_traceback or "")


# --------------------------------------------------------------------------- #
# 8. Non-vacuous incident-scoped routes, benign verification, and IOS-XR splice
# --------------------------------------------------------------------------- #
class TestNonVacuousIncidentsAndSplicing:
    def test_prefix_only_iosxr_fails_collateral_blast(
        self, verifier: BatfishDigitalTwinVerifier
    ) -> None:
        prefix_only_iosxr = """
prefix-set PS-TARGET
  198.18.0.0/24
end-set
route-policy RP-TARGET-GUARD
  if destination in PS-TARGET then
    drop
  else
    pass
  endif
end-policy
"""
        r = verifier.verify(
            "routellm-pfx-only-xr",
            _mk("routellm-pfx-only-xr", "cisco_iosxr", "route_map", prefix_only_iosxr),
            "enterprise_edge",
            rogue_prefix="198.18.0.0/24",
            rogue_as=65999,
            rogue_as_path=[65010, 65999],
        )
        assert r.passed is False
        assert r.reachability_preserved is False
        assert r.collateral_blast_radius_pct > 0.0
        assert any("legitimate sibling AS-PATH" in b for b in r.blackholed_prefixes)
        assert r.simulation_traceback is not None
        assert "COLLATERAL BLAST RADIUS" in r.simulation_traceback

    def test_prefix_only_junos_fails_collateral_blast(
        self, verifier: BatfishDigitalTwinVerifier
    ) -> None:
        prefix_only_junos = """
policy-options {
  route-filter-list RF-TARGET {
    198.18.0.0/24 exact;
  }
  policy-statement IMPORT-TARGET-GUARD {
    term deny-prefix {
      from {
        route-filter-list RF-TARGET;
      }
      then reject;
    }
    term accept {
      then accept;
    }
  }
}
"""
        r = verifier.verify(
            "routellm-pfx-only-ju",
            _mk(
                "routellm-pfx-only-ju",
                "juniper_junos",
                "prefix_list",
                prefix_only_junos,
            ),
            "tier2_transit",
            rogue_prefix="198.18.0.0/24",
            rogue_as=65999,
            rogue_as_path=[65010, 65999],
        )
        assert r.passed is False
        assert r.reachability_preserved is False
        assert r.collateral_blast_radius_pct > 0.0
        assert any("legitimate sibling AS-PATH" in b for b in r.blackholed_prefixes)

    def test_expect_benign_allow_verifies_noop_and_rejects_drop(
        self, verifier: BatfishDigitalTwinVerifier
    ) -> None:
        ok = verifier.verify(
            "routellm-benign-ok",
            _mk("routellm-benign-ok", "cisco_iosxr", "route_map", CISCO_IOSXR_NOOP),
            "enterprise_edge",
            rogue_prefix="198.18.0.0/24",
            rogue_as=65999,
            rogue_as_path=[65010, 65999],
            expect_benign_allow=True,
        )
        assert ok.passed is True
        assert ok.reachability_preserved is True
        assert ok.loop_free is True

        blocked = verifier.verify(
            "routellm-benign-drop",
            _mk(
                "routellm-benign-drop",
                "cisco_iosxr",
                "route_map",
                CISCO_IOSXR_ROGUE_GUARD,
            ),
            "enterprise_edge",
            rogue_prefix="203.0.113.0/24",
            rogue_as=65999,
            rogue_as_path=[65010, 65999],
            expect_benign_allow=True,
        )
        assert blocked.passed is False
        assert blocked.simulation_traceback is not None
        assert "BENIGN ROUTE BLOCKED" in blocked.simulation_traceback

    def test_merge_iosxr_splices_standalone_guard_into_inbound_policies(self) -> None:
        baseline = TopologyManager().load_config("enterprise_edge")
        cand = _mk(
            "routellm-splice", "cisco_iosxr", "route_map", CISCO_IOSXR_ROGUE_GUARD
        )
        merged, meta = (
            BatfishDigitalTwinVerifier._merge_candidate_into_baseline_detailed(
                baseline, "cisco_iosxr", cand
            )
        )
        assert meta.standalone_guards == ["RP-ROGUE-GUARD"]
        assert meta.attached_in_policies == ["RP-IN-ISP1", "RP-IN-ISP2"]
        assert "if apply RP-ROGUE-GUARD then" in merged
        assert merged.count("if apply RP-ROGUE-GUARD then") == 2


# --------------------------------------------------------------------------- #
# 9. JunOS spliced per-neighbor import policies (collateral-broadening helper)
# --------------------------------------------------------------------------- #
class TestJunOSSplicedImportPolicies:
    """Unit tests for :func:`_junos_spliced_import_policies`.

    This is the pure string-level helper that identifies every neighbor whose
    ``import`` chain a candidate guard policy was spliced ahead of, returning
    the synthesized ``~BGP_PEER_IMPORT_POLICY:default:<ip>/32~`` names that
    Batfish uses for the per-neighbor import evaluation. It underpins the
    collateral blackholing loop broadened in ``_verify_pybatfish`` (Item 5)
    and is verified offline against the real tier2_transit baseline merge.
    """

    ANCHOR = "~BGP_PEER_IMPORT_POLICY:default:203.0.113.1/32~"
    TRANSIT2 = "~BGP_PEER_IMPORT_POLICY:default:198.51.100.1/32~"
    PEERS = "~BGP_PEER_IMPORT_POLICY:default:192.0.2.42/32~"

    def test_guard_spliced_across_transit_and_peers_groups(self) -> None:
        # A standalone JunOS guard (no candidate ``protocols``/``bgp`` section)
        # is spliced ahead of every baseline import the merger touches
        # (IMPORT-TRANSIT and IMPORT-PEERS, but not IMPORT-CUSTOMERS). The
        # helper must return the three per-neighbor synthesized policies in
        # ``protocols`` block order (Transit group before Peers).
        baseline = TopologyManager().load_config("tier2_transit")
        cand = _mk(
            "routellm-junos-splice",
            "juniper_junos",
            "route_map",
            JUNOS_GOOD_POLICY,
        )
        merged, meta = (
            BatfishDigitalTwinVerifier._merge_candidate_into_baseline_detailed(
                baseline, "juniper_junos", cand
            )
        )
        new_guards = [
            p
            for p in meta.candidate_policies
            if p not in _BASELINE_INBOUND_POLICIES["juniper_junos"]
            and p not in _BASELINE_OUTBOUND_POLICIES["juniper_junos"]
        ]
        assert new_guards == ["IMPORT-ROGUE-GUARD"]
        spliced = _junos_spliced_import_policies(merged, new_guards)
        assert spliced == [self.ANCHOR, self.TRANSIT2, self.PEERS]

    def test_no_guard_means_no_spliced_policies(self) -> None:
        # A candidate that only modifies an existing baseline policy (no new
        # guard) does not splice any neighbor, so the helper returns [].
        baseline = TopologyManager().load_config("tier2_transit")
        baseline_mod = """
policy-options {
  policy-statement IMPORT-TRANSIT {
    term reject-bogon {
      from {
        route-filter 0.0.0.0/0 exact;
      }
      then reject;
    }
    term accept {
      then accept;
    }
  }
}
"""
        cand = _mk(
            "routellm-junos-nosplice",
            "juniper_junos",
            "route_map",
            baseline_mod,
        )
        merged, _meta = (
            BatfishDigitalTwinVerifier._merge_candidate_into_baseline_detailed(
                baseline, "juniper_junos", cand
            )
        )
        assert _junos_spliced_import_policies(merged, []) == []
        # The guard set is empty and no import list contains a guard name, so
        # even passing the guard list yields no spliced neighbor.
        assert _junos_spliced_import_policies(merged, ["IMPORT-ROGUE-GUARD"]) == []

    def test_explicit_bgp_section_splice_is_detected(self) -> None:
        # A candidate that supplies its own ``protocols { bgp { ... } }``
        # attachment splices the guard only into the named group (Transit),
        # not the Peers group, which retains the bare IMPORT-PEERS.
        baseline = TopologyManager().load_config("tier2_transit")
        cand = _mk(
            "routellm-junos-explicit-bgp",
            "juniper_junos",
            "route_map",
            JUNOS_GOOD_POLICY + "protocols {\n  bgp {\n    group Transit {\n"
            "      import [ IMPORT-ROGUE-GUARD IMPORT-TRANSIT ];\n"
            "    }\n  }\n}\n",
        )
        merged, meta = (
            BatfishDigitalTwinVerifier._merge_candidate_into_baseline_detailed(
                baseline, "juniper_junos", cand
            )
        )
        new_guards = [
            p
            for p in meta.candidate_policies
            if p not in _BASELINE_INBOUND_POLICIES["juniper_junos"]
            and p not in _BASELINE_OUTBOUND_POLICIES["juniper_junos"]
        ]
        spliced = _junos_spliced_import_policies(merged, new_guards)
        # The merger's first-occurrence ``replace`` splices only the first
        # Transit neighbor (the anchor); the second Transit neighbor and
        # Peers stay bare.
        assert spliced == [self.ANCHOR]
        assert self.TRANSIT2 not in spliced
        assert self.PEERS not in spliced
