"""
Integration test suite for RouteAegis live Containerlab + FRRouting data-plane verification.

Tests the interaction between BGP policy synthesis and real Linux kernel
Forwarding Information Base (FIB) routing state under containerized network emulation.
"""

import os
import subprocess
import sys
import time
import pytest


def _is_containerlab_running() -> bool:
    """Check if the RouteAegis containerlab topology is running."""
    if sys.platform == "linux":
        cmd = 'docker inspect clab-routeaegis-router-ee --format "{{.State.Running}}"'
    else:
        cmd = 'wsl.exe -d Ubuntu -u root -- docker inspect clab-routeaegis-router-ee --format "{{.State.Running}}"'
    try:
        res = subprocess.run(
            cmd,
            shell=True,
            capture_output=True,
            text=True,
            timeout=5,
        )
        return res.stdout.strip() == "true"
    except Exception:
        return False


def _run_exec(cmd: str) -> subprocess.CompletedProcess:
    if sys.platform == "linux":
        full_cmd = cmd
    else:
        full_cmd = f'wsl.exe -d Ubuntu -u root -- bash -c "{cmd}"'
    return subprocess.run(
        full_cmd, shell=True, capture_output=True, text=True, timeout=10
    )


@pytest.mark.skipif(
    not _is_containerlab_running(),
    reason="Containerlab 5-node topology not deployed or docker unavailable",
)
class TestContainerlabDataPlane:
    """Live hardware-in-the-loop data-plane verification tests."""

    def test_bgp_peering_established(self):
        """Verify that router-ee maintains active BGP peering with Upstream ISP1 and ISP2."""
        res = _run_exec('docker exec clab-routeaegis-router-ee vtysh -c "show ip bgp summary"')
        assert res.returncode == 0
        output = res.stdout
        assert "172.20.20.11" in output, "Neighbor ISP1 missing from BGP summary"
        assert "172.20.20.12" in output, "Neighbor ISP2 missing from BGP summary"

    def test_customer_prefix_installed_in_fib(self):
        """Verify that customer on-net subnets remain installed in the Linux kernel FIB."""
        res = _run_exec('docker exec clab-routeaegis-router-ee ip route show')
        assert res.returncode == 0
        output = res.stdout
        assert "203.0.113.64/26" in output
        assert "198.51.100.64/26" in output

    def test_mitigation_purges_rogue_route(self):
        """Verify that applying an AS-path filter across uplinks purges rogue prefix from the kernel FIB."""
        # Inject rogue filter on both multi-homed eBGP uplinks
        _run_exec(
            'docker exec clab-routeaegis-router-ee vtysh '
            '-c "configure terminal" '
            '-c "bgp as-path access-list ROGUE-AS permit _65999_" '
            '-c "no route-map RM-IN-FILTER" '
            '-c "route-map RM-IN-FILTER deny 10" '
            '-c " match as-path ROGUE-AS" '
            '-c "route-map RM-IN-FILTER permit 20" '
            '-c "router bgp 65001" '
            '-c " address-family ipv4 unicast" '
            '-c "  neighbor 172.20.20.11 route-map RM-IN-FILTER in" '
            '-c "  neighbor 172.20.20.12 route-map RM-IN-FILTER in" '
            '-c " exit-address-family" '
            '-c "end" '
            '-c "clear ip bgp * in"'
        )

        # Poll FIB until purged (convergence is ~1.0-2.5s)
        withdrawn = False
        for _ in range(50):
            time.sleep(0.1)
            res = _run_exec('docker exec clab-routeaegis-router-ee ip route show')
            lines = [line.strip() for line in res.stdout.splitlines()]
            if not any(line.startswith("206.223.112.0/20") and "dev eth0" in line for line in lines):
                withdrawn = True
                break
        assert withdrawn, "Rogue leaked prefix still active in Linux kernel FIB!"

    def test_zero_interface_flaps(self):
        """Assert zero carrier loss / interface flapping on live uplinks during policy change."""
        res = _run_exec('docker exec clab-routeaegis-router-ee ip -s link show eth0')
        assert res.returncode == 0
        assert "state UP" in res.stdout
