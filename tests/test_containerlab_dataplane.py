"""Integration and invariant test suite for RouteAegis Containerlab + FRRouting data-plane.

Validates:
1. Isolated veth topology specification (6 point-to-point links, zero 172.20.20.x BGP coupling).
2. Live FRRouting BGP sessions over 10.10.x.y point-to-point veth links.
3. Connected /26 customer subnets on loopback (non-blackholed) and end-to-end ICMP forwarding.
4. Dual-homed rogue propagation across ISP1 + ISP2, single-uplink failover behavior, and
   complete BGP RIB + Linux kernel FIB withdrawal under RouteAegis dual-uplink filtering.
"""

from __future__ import annotations

import ast
import json
import re
import shlex
import subprocess
import sys
import time
from collections.abc import Generator
from pathlib import Path

import pytest

import benchmarks.containerlab.run_dataplane_sweep as sweep_mod
from benchmarks.containerlab.run_dataplane_sweep import (
    FrrPolicyTranslation,
    FrrPrefixRule,
    build_clean_sibling_as_path,
    compute_category_statistics,
    evaluate_incident,
    is_batfish_certified,
    load_sweep_candidates,
    resolve_candidate_vendor,
    transpile_candidate_to_frr,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
CLAB_DIR = REPO_ROOT / "benchmarks" / "containerlab"
CLAB_YAML = CLAB_DIR / "clab_route_aegis.yml"
CONFIGS_DIR = CLAB_DIR / "configs"

ROUTER_EE = "clab-routeaegis-router-ee"
ROUTER_ISP1 = "clab-routeaegis-router-isp1"
ROUTER_ISP2 = "clab-routeaegis-router-isp2"
ROUTER_PEER = "clab-routeaegis-router-peer"
ROUTER_ROGUE = "clab-routeaegis-router-rogue"

ISP1_NEIGHBOR = "10.10.1.2"
ISP2_NEIGHBOR = "10.10.2.2"


def _run_exec(
    cmd: list[str] | str, timeout: float = 15.0
) -> subprocess.CompletedProcess[str]:
    """Execute command directly on Linux or via WSL from Windows."""
    if sys.platform == "linux":
        if isinstance(cmd, str):
            return subprocess.run(
                cmd,
                check=False,
                shell=True,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        return subprocess.run(
            cmd, check=False, capture_output=True, text=True, timeout=timeout
        )

    cmd_str = cmd if isinstance(cmd, str) else shlex.join(cmd)
    return subprocess.run(
        ["wsl.exe", "-d", "Ubuntu", "-u", "root", "--", "bash", "-lc", cmd_str],
        check=False,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _is_containerlab_running() -> bool:
    """Check if the 5-node RouteAegis Containerlab topology is running."""
    try:
        for node in (ROUTER_EE, ROUTER_ISP1, ROUTER_ISP2, ROUTER_PEER, ROUTER_ROGUE):
            res = _run_exec(
                ["docker", "inspect", node, "--format", "{{.State.Running}}"],
                timeout=5.0,
            )
            if res.stdout.strip() != "true":
                return False
        return True
    except (subprocess.SubprocessError, OSError):
        return False


def _run_vtysh(node: str, commands: list[str]) -> subprocess.CompletedProcess[str]:
    argv = ["docker", "exec", node, "vtysh"]
    for c in commands:
        argv.extend(["-c", c])
    return _run_exec(argv)


def _reset_router_ee() -> None:
    """Restore router-ee to unmitigated baseline and wait for rogue routes to re-install."""
    _run_vtysh(
        ROUTER_EE,
        [
            "configure terminal",
            "router bgp 65001",
            " address-family ipv4 unicast",
            f"  no neighbor {ISP1_NEIGHBOR} route-map RM-IN-FILTER in",
            f"  no neighbor {ISP2_NEIGHBOR} route-map RM-IN-FILTER in",
            " exit-address-family",
            "no route-map RM-IN-FILTER",
            "no bgp as-path access-list ROGUE-AS",
            "no ip prefix-list PL-GUARD-VICTIM",
            "no ip prefix-list PL-ROA-VALID",
            "end",
            "clear ip bgp * in",
        ],
    )
    for _ in range(40):
        fib = _run_exec(["docker", "exec", ROUTER_EE, "ip", "route", "show"]).stdout
        if "203.0.113.0/24" in fib and "206.223.112.0/20" in fib:
            break
        time.sleep(0.05)


def _parse_established_peers(bgp_summary_output: str) -> dict[str, int]:
    """Parse Established neighbor IP -> received prefix count from FRR BGP summary."""
    peers: dict[str, int] = {}
    for line in bgp_summary_output.splitlines():
        parts = line.split()
        if (
            len(parts) >= 10
            and re.match(r"^\d+\.\d+\.\d+\.\d+$", parts[0])
            and parts[9].isdigit()
        ):
            peers[parts[0]] = int(parts[9])
    return peers


def _carrier_changes(node: str, iface: str) -> int:
    res = _run_exec(
        ["docker", "exec", node, "cat", f"/sys/class/net/{iface}/carrier_changes"]
    )
    assert res.returncode == 0, (
        f"Failed to read carrier_changes for {iface}: {res.stderr}"
    )
    return int(res.stdout.strip())


class TestContainerlabTopologySpec:
    """Static verification of veth topology YAML and FRR router configurations."""

    def test_six_p2p_veth_links_defined(self) -> None:
        text = CLAB_YAML.read_text(encoding="utf-8")
        assert "links:" in text
        expected_links = [
            '["router-ee:eth1", "router-isp1:eth1"]',
            '["router-ee:eth2", "router-isp2:eth1"]',
            '["router-isp1:eth2", "router-peer:eth1"]',
            '["router-isp2:eth2", "router-peer:eth2"]',
            '["router-isp1:eth3", "router-rogue:eth1"]',
            '["router-isp2:eth3", "router-rogue:eth2"]',
        ]
        for link in expected_links:
            assert link in text, f"Missing Containerlab veth link: {link}"

    def test_no_stale_underscore_dirs_and_no_mgmt_bgp_neighbors(self) -> None:
        subdirs = {p.name for p in CONFIGS_DIR.iterdir() if p.is_dir()}
        expected = {
            "router-ee",
            "router-isp1",
            "router-isp2",
            "router-peer",
            "router-rogue",
        }
        assert subdirs == expected, f"Unexpected config dirs: {subdirs}"
        for name in expected:
            frr_conf = (CONFIGS_DIR / name / "frr.conf").read_text(encoding="utf-8")
            assert "172.20.20." not in frr_conf, (
                f"{name}/frr.conf still references mgmt subnet"
            )
            assert "Null0" not in frr_conf, (
                f"{name}/frr.conf still uses Null0 blackholes"
            )


@pytest.mark.skipif(
    not _is_containerlab_running(),
    reason="Containerlab 5-node topology not deployed or docker unavailable",
)
class TestContainerlabDataPlane:
    """Live hardware-in-the-loop data-plane verification tests over veth links."""

    @pytest.fixture(autouse=True)
    def _restore_baseline(self) -> Generator[None, None, None]:
        _reset_router_ee()
        yield
        _reset_router_ee()

    def test_veth_dataplane_interfaces_configured(self) -> None:
        """Verify dedicated eth1/eth2/eth3 veth interfaces carry 10.10.x.y/30 IPs."""
        ee_addr = _run_exec(
            ["docker", "exec", ROUTER_EE, "ip", "-br", "addr", "show"]
        ).stdout
        assert "eth1" in ee_addr and "10.10.1.1/30" in ee_addr
        assert "eth2" in ee_addr and "10.10.2.1/30" in ee_addr

        rogue_addr = _run_exec(
            ["docker", "exec", ROUTER_ROGUE, "ip", "-br", "addr", "show"]
        ).stdout
        assert "eth1" in rogue_addr and "10.10.5.2/30" in rogue_addr
        assert "eth2" in rogue_addr and "10.10.6.2/30" in rogue_addr

    def test_bgp_peering_established_over_veth_only(self) -> None:
        """Verify Established eBGP sessions use 10.10.x.y veth IPs, never 172.20.20.x."""
        ee_sum = _run_vtysh(ROUTER_EE, ["show bgp ipv4 unicast summary"]).stdout
        assert "172.20.20." not in ee_sum, "Management subnet leaked into BGP peering!"
        ee_peers = _parse_established_peers(ee_sum)
        assert ISP1_NEIGHBOR in ee_peers, "ISP1 10.10.1.2 not Established on router-ee"
        assert ISP2_NEIGHBOR in ee_peers, "ISP2 10.10.2.2 not Established on router-ee"

        rogue_sum = _run_vtysh(ROUTER_ROGUE, ["show bgp ipv4 unicast summary"]).stdout
        rogue_peers = _parse_established_peers(rogue_sum)
        assert "10.10.5.1" in rogue_peers, "Rogue->ISP1 session not Established"
        assert "10.10.6.1" in rogue_peers, "Rogue->ISP2 session not Established"

    def test_customer_prefixes_connected_not_blackholed(self) -> None:
        """Verify /26 customer subnets are connected on lo (no blackhole) and learned on peer."""
        main_fib = _run_exec(
            ["docker", "exec", ROUTER_EE, "ip", "route", "show"]
        ).stdout
        local_fib = _run_exec(
            ["docker", "exec", ROUTER_EE, "ip", "route", "show", "table", "local"]
        ).stdout
        peer_fib = _run_exec(
            ["docker", "exec", ROUTER_PEER, "ip", "route", "show"]
        ).stdout

        for pfx in ("203.0.113.64/26", "198.51.100.64/26"):
            assert not any(
                pfx in line and "blackhole" in line for line in main_fib.splitlines()
            ), f"{pfx} unexpectedly blackholed in main FIB"
            assert f"local {pfx} dev lo" in local_fib
            assert any(
                line.startswith(f"{pfx} ")
                and "proto bgp" in line
                and ("dev eth1" in line or "dev eth2" in line)
                for line in peer_fib.splitlines()
            ), f"{pfx} not propagated via BGP to router-peer"

    def test_dataplane_icmp_ping_across_veth(self) -> None:
        """Verify real ICMP forwarding and kernel path selection across veth links."""
        route_get = _run_exec(
            [
                "docker",
                "exec",
                ROUTER_EE,
                "ip",
                "route",
                "get",
                "10.100.0.1",
                "from",
                "203.0.113.65",
            ]
        ).stdout
        assert "dev eth1" in route_get or "dev eth2" in route_get
        assert "dev eth0" not in route_get

        ping_ee_to_peer = _run_exec(
            [
                "docker",
                "exec",
                ROUTER_EE,
                "ping",
                "-c",
                "2",
                "-W",
                "1",
                "-I",
                "203.0.113.65",
                "10.100.0.1",
            ]
        )
        assert ping_ee_to_peer.returncode == 0
        assert "0% packet loss" in ping_ee_to_peer.stdout

        ping_peer_to_ee = _run_exec(
            [
                "docker",
                "exec",
                ROUTER_PEER,
                "ping",
                "-c",
                "2",
                "-W",
                "1",
                "-I",
                "10.100.0.1",
                "203.0.113.65",
            ]
        )
        assert ping_peer_to_ee.returncode == 0
        assert "0% packet loss" in ping_peer_to_ee.stdout

    def test_dual_uplink_rogue_failover_and_complete_purge(self) -> None:
        """Verify rogue propagates via ISP1+ISP2, fails over if 1 uplink filtered, purges if both."""
        bgp_paths = _run_vtysh(
            ROUTER_EE, ["show bgp ipv4 unicast 203.0.113.0/24"]
        ).stdout
        assert ISP1_NEIGHBOR in bgp_paths and ISP2_NEIGHBOR in bgp_paths

        # Single-uplink filter on ISP1 must fail over to ISP2 (eth2)
        _run_vtysh(
            ROUTER_EE,
            [
                "configure terminal",
                "ip prefix-list PL-GUARD-VICTIM deny 203.0.113.0/24",
                "ip prefix-list PL-GUARD-VICTIM permit 0.0.0.0/0 le 32",
                "bgp as-path access-list ROGUE-AS permit _65999_",
                "route-map RM-IN-FILTER deny 10",
                " match as-path ROGUE-AS",
                "route-map RM-IN-FILTER permit 20",
                "router bgp 65001",
                " address-family ipv4 unicast",
                f"  neighbor {ISP1_NEIGHBOR} route-map RM-IN-FILTER in",
                " exit-address-family",
                "end",
                f"clear ip bgp {ISP1_NEIGHBOR} in",
            ],
        )
        failover_ok = False
        for _ in range(30):
            fib = _run_exec(["docker", "exec", ROUTER_EE, "ip", "route", "show"]).stdout
            if any(
                line.startswith("203.0.113.0/24 ") and "via 10.10.2.2 dev eth2" in line
                for line in fib.splitlines()
            ):
                failover_ok = True
                break
            time.sleep(0.05)
        assert failover_ok, "Single-uplink filter did not fail over to ISP2 (10.10.2.2)"

        # Dual-uplink filter across ISP1 + ISP2 must purge both rogue prefixes completely
        _run_vtysh(
            ROUTER_EE,
            [
                "configure terminal",
                "router bgp 65001",
                " address-family ipv4 unicast",
                f"  neighbor {ISP2_NEIGHBOR} route-map RM-IN-FILTER in",
                " exit-address-family",
                "end",
                "clear ip bgp * in",
            ],
        )
        purged = False
        for _ in range(40):
            fib_lines = _run_exec(
                ["docker", "exec", ROUTER_EE, "ip", "route", "show"]
            ).stdout.splitlines()
            rib1 = _run_vtysh(
                ROUTER_EE, ["show bgp ipv4 unicast 203.0.113.0/24"]
            ).stdout
            rib2 = _run_vtysh(
                ROUTER_EE, ["show bgp ipv4 unicast 206.223.112.0/20"]
            ).stdout
            if (
                not any(line.startswith("203.0.113.0/24 ") for line in fib_lines)
                and not any(line.startswith("206.223.112.0/20 ") for line in fib_lines)
                and "% Network not in table" in rib1
                and "% Network not in table" in rib2
            ):
                purged = True
                break
            time.sleep(0.05)
        assert purged, (
            "Rogue prefixes remained in kernel FIB or BGP RIB after dual-uplink filter"
        )

        # Verify 0% collateral drop on connected /26 nets and peer transit ping
        local_fib = _run_exec(
            ["docker", "exec", ROUTER_EE, "ip", "route", "show", "table", "local"]
        ).stdout
        assert "local 203.0.113.64/26 dev lo" in local_fib
        assert "local 198.51.100.64/26 dev lo" in local_fib
        ping_after = _run_exec(
            [
                "docker",
                "exec",
                ROUTER_EE,
                "ping",
                "-c",
                "1",
                "-W",
                "1",
                "-I",
                "203.0.113.65",
                "10.100.0.1",
            ]
        )
        assert ping_after.returncode == 0

    def test_zero_interface_flaps_on_dataplane_links(self) -> None:
        """Assert eth1/eth2 stay UP with zero carrier flaps across soft policy reconfiguration."""
        before_eth1 = _carrier_changes(ROUTER_EE, "eth1")
        before_eth2 = _carrier_changes(ROUTER_EE, "eth2")

        _run_vtysh(
            ROUTER_EE,
            [
                "configure terminal",
                "bgp as-path access-list ROGUE-AS permit _65999_",
                "route-map RM-IN-FILTER deny 10",
                " match as-path ROGUE-AS",
                "route-map RM-IN-FILTER permit 20",
                "router bgp 65001",
                " address-family ipv4 unicast",
                f"  neighbor {ISP1_NEIGHBOR} route-map RM-IN-FILTER in",
                f"  neighbor {ISP2_NEIGHBOR} route-map RM-IN-FILTER in",
                " exit-address-family",
                "end",
                "clear ip bgp * in",
            ],
        )
        time.sleep(0.2)

        for iface, before in (("eth1", before_eth1), ("eth2", before_eth2)):
            link_out = _run_exec(
                ["docker", "exec", ROUTER_EE, "ip", "-s", "link", "show", iface]
            ).stdout
            assert "state UP" in link_out
            assert _carrier_changes(ROUTER_EE, iface) == before


class TestFrrTranspilerAndPolicyIsolation:
    """Offline unit and invariant tests for the policy-driven FRR transpiler."""

    def test_iosxr_origin_hijack_originates_from_conjunctive(self) -> None:
        rpl = """
prefix-set HIJACK_PFX
  203.0.113.0/24
end-set
as-path-set HIJACK_AS
  originates-from '137398'
end-set
route-policy BLOCK_HIJACK
  if destination in HIJACK_PFX and as-path in HIJACK_AS then
    drop
  else
    pass
  endif
end-policy
"""
        tx = transpile_candidate_to_frr(
            rpl, vendor="cisco_iosxr", target_prefix="203.0.113.0/24"
        )
        assert isinstance(tx, FrrPolicyTranslation)
        assert tx.action == "deny"
        assert tx.has_prefix_filter is True
        assert tx.has_as_path_filter is True
        assert tx.is_conjunctive is True
        assert tx.has_fallback_accept is True
        assert tx.prefix_rules == (FrrPrefixRule("203.0.113.0/24"),)
        assert any(regex == "_137398$" for regex in tx.as_path_regexes)

        joined = "\n".join(tx.vtysh_commands)
        assert "ip prefix-list PL-AEGIS-TARGET seq 5 permit 203.0.113.0/24" in joined
        assert "bgp as-path access-list " in joined
        assert "permit _137398$" in joined
        assert "route-map RM-AEGIS deny " in joined
        assert "match ip address prefix-list PL-AEGIS-TARGET" in joined
        assert "match as-path " in joined
        assert "route-map RM-AEGIS permit " in joined

    def test_iosxr_route_leak_and_space_separated_poisoning_regexes(self) -> None:
        leak_rpl = """
prefix-set LEAK_PFX
  198.51.100.0/24 le 32
end-set
as-path-set LEAK_PATH
  ios-regex '_24482_56308_2518_2907_2501_'
end-set
route-policy BLOCK_LEAK
  if destination in LEAK_PFX then
    if as-path in LEAK_PATH then
      drop
    else
      pass
    endif
  else
    pass
  endif
end-policy
"""
        tx_leak = transpile_candidate_to_frr(leak_rpl, vendor="cisco_iosxr")
        assert tx_leak.action == "deny"
        assert tx_leak.is_conjunctive is True
        assert tx_leak.prefix_rules == (
            FrrPrefixRule("198.51.100.0/24", ge=None, le=32),
        )
        assert "_24482_56308_2518_2907_2501_" in tx_leak.as_path_regexes
        assert any("198.51.100.0/24 le 32" in cmd for cmd in tx_leak.vtysh_commands)

        strict_subpfx_rpl = """
prefix-set SUBPFX
  198.51.100.0/24 ge 25 le 32
end-set
as-path-set SUB_ASP
  originates-from '65999'
end-set
route-policy BLOCK_SUB
  if destination in SUBPFX and as-path in SUB_ASP then
    drop
  endif
  pass
end-policy
"""
        tx_sub = transpile_candidate_to_frr(strict_subpfx_rpl, vendor="cisco_iosxr")
        assert tx_sub.prefix_rules == (FrrPrefixRule("198.51.100.0/24", ge=25, le=32),)
        assert any("ge 25 le 32" in cmd for cmd in tx_sub.vtysh_commands)

        poison_space_rpl = """
prefix-set POISON_PFX
  192.0.2.0/24 ge 24 le 32
end-set
as-path-set POISON_PATH
  ios-regex '_395788 6939 15412 6939 32934_'
end-set
route-policy BLOCK_POISON
  if destination in POISON_PFX and
     as-path in POISON_PATH then
    drop
  endif
  pass
end-policy
"""
        tx_poison = transpile_candidate_to_frr(poison_space_rpl, vendor="cisco_iosxr")
        assert tx_poison.action == "deny"
        assert tx_poison.is_conjunctive is True
        assert any(
            "_395788_6939_15412_6939_32934_" == r for r in tx_poison.as_path_regexes
        )
        for cmd in tx_poison.vtysh_commands:
            if "bgp as-path access-list" in cmd:
                regex_part = cmd.split("permit ", 1)[-1]
                assert " " not in regex_part

    def test_iosxr_passes_through_dfa_regex_and_benign_pass(self) -> None:
        rpl = """
prefix-set PFX
  10.20.0.0/16 eq 24
end-set
as-path-set ASP
  passes-through '8674'
  dfa-regex '^_65010_65999{1,3}_$'
end-set
route-policy RP
  if destination in PFX and as-path in ASP then
    drop
  else
    pass
  endif
end-policy
"""
        tx = transpile_candidate_to_frr(rpl, vendor="cisco_iosxr")
        assert tx.action == "deny"
        assert tx.is_conjunctive is True
        assert tx.prefix_rules == (FrrPrefixRule("10.20.0.0/16", ge=24, le=24),)
        assert "_8674_" in tx.as_path_regexes
        assert "^_65010_65999{1,3}_$" in tx.as_path_regexes

        benign_rpl = """
route-policy ALLOW_TE
  pass
end-policy
"""
        tx_benign = transpile_candidate_to_frr(
            benign_rpl, vendor="cisco_iosxr", target_prefix="192.0.2.0/24"
        )
        assert tx_benign.action == "permit"
        assert tx_benign.has_prefix_filter is False
        assert tx_benign.has_as_path_filter is False
        assert tx_benign.is_conjunctive is False
        joined = "\n".join(tx_benign.vtysh_commands)
        assert "route-map RM-AEGIS deny" not in joined
        assert "route-map RM-AEGIS permit" in joined

    def test_junos_policy_options_conjunctive_orlonger_and_benign(self) -> None:
        junos_cfg = """
policy-options {
    prefix-list HIJACK_PFX {
        203.0.113.0/24;
    }
    as-path HIJACK_ASN ".*137398$";
    policy-statement BLOCK_HIJACK {
        term drop-hijack {
            from {
                prefix-list-filter HIJACK_PFX exact;
                as-path HIJACK_ASN;
            }
            then reject;
        }
        term allow-rest {
            then accept;
        }
    }
}
"""
        tx = transpile_candidate_to_frr(junos_cfg, vendor="juniper_junos")
        assert tx.action == "deny"
        assert tx.has_prefix_filter is True
        assert tx.has_as_path_filter is True
        assert tx.is_conjunctive is True
        assert tx.has_fallback_accept is True
        assert tx.prefix_rules == (FrrPrefixRule("203.0.113.0/24"),)
        assert any("137398$" in r for r in tx.as_path_regexes)
        joined = "\n".join(tx.vtysh_commands)
        assert "match ip address prefix-list PL-AEGIS-TARGET" in joined
        assert "match as-path " in joined
        assert "route-map RM-AEGIS permit " in joined

        junos_leak = """
policy-options {
    route-filter-list LEAK_RFL {
        198.51.100.0/24 orlonger;
    }
    as-path LEAK_ASP ".*24482 56308 2518 2907 2501.*";
    policy-statement MITIGATE {
        term t1 {
            from {
                route-filter-list LEAK_RFL;
                as-path LEAK_ASP;
            }
            then reject;
        }
        term default-accept {
            then accept;
        }
    }
}
"""
        tx_leak = transpile_candidate_to_frr(junos_leak, vendor="juniper_junos")
        assert tx_leak.is_conjunctive is True
        assert tx_leak.prefix_rules == (
            FrrPrefixRule("198.51.100.0/24", ge=None, le=32),
        )
        assert any("24482_56308_2518_2907_2501" in r for r in tx_leak.as_path_regexes)

        junos_no_fallback = """
policy-options {
    policy-statement STRICT_NO_ACCEPT {
        term t1 {
            from {
                route-filter 192.0.2.0/24 upto /26;
                as-path ASP;
            }
            then reject;
        }
    }
    as-path ASP "^65999$";
}
"""
        tx_strict = transpile_candidate_to_frr(
            junos_no_fallback, vendor="juniper_junos"
        )
        assert tx_strict.has_fallback_accept is False
        assert tx_strict.prefix_rules == (
            FrrPrefixRule("192.0.2.0/24", ge=None, le=26),
        )
        assert "^65999$" in tx_strict.as_path_regexes
        assert not any(
            cmd.startswith("route-map RM-AEGIS permit ")
            for cmd in tx_strict.vtysh_commands
        )

        junos_longer = """
policy-options {
    route-filter-list SUBS {
        198.51.100.0/24 longer;
        203.0.113.0/24 prefix-length-range /25-/28;
    }
    as-path ASP ".*65999.*";
    policy-statement P {
        term t1 {
            from {
                route-filter-list SUBS;
                as-path ASP;
            }
            then reject;
        }
        term t2 { then accept; }
    }
}
"""
        tx_longer = transpile_candidate_to_frr(junos_longer, vendor="juniper_junos")
        assert tx_longer.prefix_rules == (
            FrrPrefixRule("198.51.100.0/24", ge=25, le=32),
            FrrPrefixRule("203.0.113.0/24", ge=25, le=28),
        )

        junos_benign = """
policy-options {
    policy-statement ALLOW_ALL {
        term allow {
            then accept;
        }
    }
}
"""
        tx_benign = transpile_candidate_to_frr(junos_benign, vendor="juniper_junos")
        assert tx_benign.action == "permit"
        assert tx_benign.has_fallback_accept is True
        assert not any(
            "route-map RM-AEGIS deny " in cmd for cmd in tx_benign.vtysh_commands
        )

    def test_prefix_only_vs_conjunctive_and_top_level_or(self) -> None:
        prefix_only_rpl = """
prefix-set TARGET
  203.0.113.0/24
end-set
route-policy BROAD_DROP
  if destination in TARGET then
    drop
  else
    pass
  endif
end-policy
"""
        tx_broad = transpile_candidate_to_frr(prefix_only_rpl, vendor="cisco_iosxr")
        assert tx_broad.action == "deny"
        assert tx_broad.has_prefix_filter is True
        assert tx_broad.has_as_path_filter is False
        assert tx_broad.is_conjunctive is False
        joined_broad = "\n".join(tx_broad.vtysh_commands)
        assert "match ip address prefix-list PL-AEGIS-TARGET" in joined_broad
        assert "match as-path " not in joined_broad
        assert "bgp as-path access-list" not in joined_broad

        or_rpl = """
prefix-set PFX
  203.0.113.0/24
end-set
as-path-set ASP
  originates-from '65999'
end-set
route-policy OR_DROP
  if destination in PFX or as-path in ASP then
    drop
  else
    pass
  endif
end-policy
"""
        tx_or = transpile_candidate_to_frr(or_rpl, vendor="cisco_iosxr")
        assert tx_or.action == "deny"
        assert tx_or.is_conjunctive is False
        assert len(tx_or.clauses) == 2

    def test_sweep_loader_vendor_resolution_and_clean_sibling_as_path(
        self, tmp_path: Path
    ) -> None:
        v2_payload = {
            "schema_version": "route_aegis_vllm_sweep_v2",
            "runs": [
                {
                    "run_key": "first_principles_clean",
                    "condition": "first_principles",
                    "noise_rate": 0.0,
                    "topology": "enterprise_edge",
                    "results": [
                        {
                            "incident_id": "inc-1",
                            "true_label": "origin_hijack",
                            "predicted": "origin_hijack",
                            "final_configuration_commands": "route-policy P\n pass\nend-policy",
                        }
                    ],
                },
                {
                    "run_key": "noisy_tier2",
                    "condition": "first_principles",
                    "noise_rate": 0.3,
                    "topology": "tier2_transit",
                    "results": [
                        {
                            "incident_id": "inc-2",
                            "true_label": "route_leak",
                            "predicted": "route_leak",
                            "final_configuration_commands": "policy-options { }",
                        }
                    ],
                },
            ],
        }
        v2_file = tmp_path / "sweep_v2.json"
        v2_file.write_text(json.dumps(v2_payload), encoding="utf-8")

        vendor_default, mapping = load_sweep_candidates(v2_file)
        assert vendor_default == "cisco_iosxr"
        assert "inc-1" in mapping
        assert resolve_candidate_vendor(mapping["inc-1"]) == "cisco_iosxr"

        vendor_j, mapping_j = load_sweep_candidates(v2_file, run_key="noisy_tier2")
        assert vendor_j == "juniper_junos"
        assert resolve_candidate_vendor(mapping_j["inc-2"]) == "juniper_junos"

        rogue_path = [174, 3356, 137398]
        sibling_path = build_clean_sibling_as_path(
            rogue_path, announced_origin_as=137398
        )
        assert len(sibling_path) == len(rogue_path) + 1
        assert set(sibling_path).isdisjoint(
            set(rogue_path) | {65001, 65010, 65020, 65100, 65101, 65999}
        )

    def test_ast_no_ground_truth_label_branching_in_policy_or_eval(self) -> None:
        sweep_src = (CLAB_DIR / "run_dataplane_sweep.py").read_text(encoding="utf-8")
        tree = ast.parse(sweep_src)
        functions = {
            node.name: node
            for node in ast.walk(tree)
            if isinstance(node, ast.FunctionDef)
        }

        label_tokens = {"ground_truth_label", "true_label"}
        policy_funcs = [
            "transpile_candidate_to_frr",
            "load_sweep_candidates",
            "is_batfish_certified",
            "resolve_candidate_vendor",
            "build_clean_sibling_as_path",
            "_parse_iosxr_policy",
            "_parse_junos_policy",
            "_parse_cisco_ios_policy",
            "_parse_xr_atom",
            "_parse_xr_condition_branches",
            "_normalize_pcre_to_frr",
        ]
        for fname in policy_funcs:
            assert fname in functions, (
                f"Expected function {fname} in run_dataplane_sweep.py"
            )
            fn_node = functions[fname]
            for child in ast.walk(fn_node):
                if isinstance(child, ast.Constant) and child.value in label_tokens:
                    pytest.fail(f"Forbidden label reference {child.value!r} in {fname}")
                if isinstance(child, ast.Name) and child.id in label_tokens:
                    pytest.fail(f"Forbidden label variable {child.id!r} in {fname}")

        eval_node = functions["evaluate_incident"]
        eval_returns = [n for n in ast.walk(eval_node) if isinstance(n, ast.Return)]
        assert len(eval_returns) == 1, (
            "evaluate_incident should have a single return constructing telemetry"
        )
        allowed_lines: set[int] = set()
        for sub in ast.walk(eval_returns[0]):
            if hasattr(sub, "lineno"):
                allowed_lines.add(sub.lineno)

        for child in ast.walk(eval_node):
            if isinstance(child, ast.Constant) and child.value in label_tokens:
                assert child.lineno in allowed_lines, (
                    f"Label literal {child.value!r} referenced outside final telemetry return at line {child.lineno}"
                )
            if isinstance(child, ast.Name) and child.id in label_tokens:
                assert child.lineno in allowed_lines, (
                    f"Label name {child.id!r} referenced outside final telemetry return at line {child.lineno}"
                )
            if isinstance(child, (ast.If, ast.IfExp)):
                for cond_sub in ast.walk(child.test):
                    if (
                        isinstance(cond_sub, ast.Constant)
                        and cond_sub.value in label_tokens
                    ):
                        pytest.fail(
                            f"evaluate_incident branches on {cond_sub.value!r} at line {child.lineno}"
                        )
                    if isinstance(cond_sub, ast.Name) and cond_sub.id in label_tokens:
                        pytest.fail(
                            f"evaluate_incident branches on {cond_sub.id!r} at line {child.lineno}"
                        )

    def test_evaluate_incident_label_invariance_and_broad_vs_conjunctive(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        state: dict[str, str | bool | None] = {
            "rogue": False,
            "legit": False,
            "mode": None,
        }
        vtysh_calls: list[list[str]] = []

        monkeypatch.setattr(sweep_mod.time, "sleep", lambda _s: None)
        monkeypatch.setattr(sweep_mod, "reset_router_ee", lambda extra_cleanup=(): None)
        monkeypatch.setattr(sweep_mod, "cleanup_rogue", lambda _p: None)
        monkeypatch.setattr(sweep_mod, "cleanup_peer", lambda _p: None)
        monkeypatch.setattr(sweep_mod, "get_carrier_flaps", lambda: 0)
        monkeypatch.setattr(
            sweep_mod, "check_customer_and_transit_preserved", lambda: True
        )
        monkeypatch.setattr(sweep_mod, "check_bgp_established", lambda: True)

        def fake_inject_benign(_pfx: str, _as_path: list[int]) -> None:
            state["mode"] = "benign"
            state["rogue"] = False
            state["legit"] = True

        def fake_inject_split(
            _pfx: str, _rogue_path: list[int], _legit_path: list[int]
        ) -> None:
            state["mode"] = "split"
            state["rogue"] = True
            state["legit"] = True

        def fake_vtysh(_container: str, cmds: list[str]) -> str:
            vtysh_calls.append(list(cmds))
            joined = "\n".join(cmds)
            if "route-map RM-AEGIS deny" in joined:
                state["rogue"] = False
                if "match as-path" not in joined:
                    state["legit"] = False
            return ""

        def fake_fib(
            _pfx: str, via_nexthop: str | None = None, via_dev: str | None = None
        ) -> bool:
            del via_dev
            if via_nexthop == sweep_mod.ISP2_NEIGHBOR_IP:
                return bool(state["rogue"])
            if via_nexthop == sweep_mod.ISP1_NEIGHBOR_IP:
                return bool(state["legit"])
            return bool(state["rogue"] or state["legit"])

        monkeypatch.setattr(sweep_mod, "_inject_benign_route", fake_inject_benign)
        monkeypatch.setattr(
            sweep_mod, "_inject_malicious_and_sibling_routes", fake_inject_split
        )
        monkeypatch.setattr(sweep_mod, "run_vtysh", fake_vtysh)
        monkeypatch.setattr(sweep_mod, "check_prefix_in_fib", fake_fib)
        monkeypatch.setattr(
            sweep_mod,
            "check_bgp_rib_absent",
            lambda _p: not (bool(state["rogue"]) or bool(state["legit"])),
        )
        monkeypatch.setattr(
            sweep_mod, "has_rogue_path_in_rib", lambda _p: bool(state["rogue"])
        )
        monkeypatch.setattr(
            sweep_mod, "has_legit_path_in_rib", lambda _p: bool(state["legit"])
        )

        conjunctive_rpl = """
prefix-set PFX
  203.0.113.0/24
end-set
as-path-set ASP
  originates-from '65999'
end-set
route-policy RP
  if destination in PFX and as-path in ASP then
    drop
  else
    pass
  endif
end-policy
"""
        base_inc = {
            "incident_id": "inc-sim-1",
            "target_prefix": "203.0.113.0/24",
            "as_path": [174, 65999],
            "announced_origin_as": 65999,
            "ground_truth_label": "origin_hijack",
        }
        rec = {
            "incident_id": "inc-sim-1",
            "predicted": "origin_hijack",
            "final_configuration_commands": conjunctive_rpl,
        }
        res_a = evaluate_incident(
            base_inc, sweep_record=rec, default_vendor="cisco_iosxr"
        )
        calls_a = list(vtysh_calls)

        vtysh_calls.clear()
        swapped_inc = {**base_inc, "ground_truth_label": "benign_traffic_engineering"}
        res_b = evaluate_incident(
            swapped_inc, sweep_record=rec, default_vendor="cisco_iosxr"
        )
        calls_b = list(vtysh_calls)

        assert calls_a == calls_b
        assert res_a.transpiled_frr_commands == res_b.transpiled_frr_commands
        assert res_a.mitigation_strategy == res_b.mitigation_strategy
        assert res_a.status == res_b.status == "SUCCESS"
        assert res_a.rogue_route_withdrawn is True
        assert res_a.legitimate_sibling_preserved is True
        assert res_a.ground_truth_label == "origin_hijack"
        assert res_b.ground_truth_label == "benign_traffic_engineering"

        # Broad prefix-only policy isolates rogue but collaterally drops sibling -> FAILED.
        prefix_only_rpl = """
prefix-set PFX
  203.0.113.0/24
end-set
route-policy RP
  if destination in PFX then
    drop
  else
    pass
  endif
end-policy
"""
        broad_rec = {
            "incident_id": "inc-sim-1",
            "predicted": "origin_hijack",
            "final_configuration_commands": prefix_only_rpl,
        }
        res_broad = evaluate_incident(
            base_inc, sweep_record=broad_rec, default_vendor="cisco_iosxr"
        )
        assert res_broad.is_conjunctive_policy is False
        assert res_broad.rogue_route_withdrawn is True
        assert res_broad.legitimate_sibling_preserved is False
        assert res_broad.status == "FAILED"

        # Benign prediction routes through allow-all path and preserves traffic without flaps.
        benign_rec = {
            "incident_id": "inc-sim-1",
            "predicted": "benign_traffic_engineering",
            "final_configuration_commands": "route-policy ALLOW\n  pass\nend-policy",
        }
        res_benign = evaluate_incident(
            base_inc, sweep_record=benign_rec, default_vendor="cisco_iosxr"
        )
        assert state["mode"] == "benign"
        assert res_benign.status == "SUCCESS"
        assert res_benign.legitimate_sibling_preserved is True
        assert res_benign.rogue_route_withdrawn is False

        # Batfish-rejected/uncertified empty record skips Containerlab injection cleanly.
        injected_before = state["mode"]
        rejected_rec = {
            "incident_id": "inc-sim-2",
            "predicted": "route_leak",
            "status": "verification_failed",
            "phase3_iterations": [{"k": 3, "passed": False}],
            "final_configuration_commands": None,
        }
        assert is_batfish_certified(rejected_rec) is False
        assert is_batfish_certified({"status": "verified"}) is True
        res_skipped = evaluate_incident(
            {**base_inc, "incident_id": "inc-sim-2"},
            sweep_record=rejected_rec,
            default_vendor="cisco_iosxr",
        )
        assert state["mode"] == injected_before
        assert res_skipped.batfish_certified is False
        assert res_skipped.status == "SKIPPED_UNCERTIFIED"
        assert res_skipped.transpilation_ok is False

        stats = compute_category_statistics([res_a, res_broad, res_skipped])
        assert stats["cohort_summary"]["total_alerted_incidents"] == 3
        assert stats["cohort_summary"]["batfish_certified_evaluated"] == 2
        assert stats["cohort_summary"]["batfish_rejected_skipped"] == 1
        assert stats["overall"]["total_incidents"] == 2
        assert stats["overall"]["total_skipped_uncertified"] == 1
        assert stats["overall"]["total_success"] == 1
        assert stats["overall"]["total_withdrawn"] == 2
        assert "p99_withdrawal_ms" in stats["overall"]
        assert len(stats["failed_incidents"]) == 1
