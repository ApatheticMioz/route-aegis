#!/usr/bin/env python3
"""Generate Containerlab topology and FRRouting configs for RouteAegis data-plane emulation.

Topology: 5-Node Autonomous System Fabric with isolated veth point-to-point data-plane links
(completely decoupled from Docker management bridge 172.20.20.0/24):
- router-ee    (AS 65001, Enterprise Edge, mgmt 172.20.20.10)
- router-isp1  (AS 65010, Upstream ISP1,   mgmt 172.20.20.11)
- router-isp2  (AS 65020, Upstream ISP2,   mgmt 172.20.20.12)
- router-peer  (AS 65100, Tier-2 Transit,  mgmt 172.20.20.13)
- router-rogue (AS 65999, Dual-Homed Rogue, mgmt 172.20.20.14)

Data-Plane Point-to-Point Links (/30):
- router-ee:eth1   (10.10.1.1/30) <-> router-isp1:eth1  (10.10.1.2/30)
- router-ee:eth2   (10.10.2.1/30) <-> router-isp2:eth1  (10.10.2.2/30)
- router-isp1:eth2 (10.10.3.1/30) <-> router-peer:eth1  (10.10.3.2/30)
- router-isp2:eth2 (10.10.4.1/30) <-> router-peer:eth2  (10.10.4.2/30)
- router-isp1:eth3 (10.10.5.1/30) <-> router-rogue:eth1 (10.10.5.2/30)
- router-isp2:eth3 (10.10.6.1/30) <-> router-rogue:eth2 (10.10.6.2/30)
"""

from __future__ import annotations

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
CONFIGS_DIR = BASE_DIR / "configs"
FRR_VERSION = "8.4_git"

DAEMONS_CONTENT = """zebra=yes
bgpd=yes
ospfd=no
ospf6d=no
ripd=no
ripngd=no
isisd=no
pimd=no
ldpd=no
nhrpd=no
eigrpd=no
babeld=no
sharpd=no
pbrd=no
bfdd=no
fabricd=no
vrrpd=no
"""

ROUTER_CONFIGS: dict[str, str] = {
    "router-ee": f"""frr version {FRR_VERSION}
frr defaults traditional
hostname clab-routeaegis-router-ee
service integrated-vtysh-config
!
interface lo
 ip address 10.0.0.1/32
 ip address 203.0.113.65/26
 ip address 198.51.100.65/26
!
interface eth1
 description Link to Upstream-ISP1 (AS65010)
 ip address 10.10.1.1/30
!
interface eth2
 description Link to Upstream-ISP2 (AS65020)
 ip address 10.10.2.1/30
!
router bgp 65001
 bgp router-id 10.0.0.1
 no bgp ebgp-requires-policy
 neighbor 10.10.1.2 remote-as 65010
 neighbor 10.10.1.2 description Upstream-ISP1
 neighbor 10.10.2.2 remote-as 65020
 neighbor 10.10.2.2 description Upstream-ISP2
 !
 address-family ipv4 unicast
  network 203.0.113.64/26
  network 198.51.100.64/26
  neighbor 10.10.1.2 activate
  neighbor 10.10.2.2 activate
 exit-address-family
!
line vty
!
""",
    "router-isp1": f"""frr version {FRR_VERSION}
frr defaults traditional
hostname clab-routeaegis-router-isp1
service integrated-vtysh-config
!
interface lo
 ip address 10.0.10.1/32
 ip address 192.168.10.1/24
!
interface eth1
 description Link to Enterprise-Edge (AS65001)
 ip address 10.10.1.2/30
!
interface eth2
 description Link to Peer-Transit (AS65100)
 ip address 10.10.3.1/30
!
interface eth3
 description Link to Rogue-Adversary (AS65999)
 ip address 10.10.5.1/30
!
router bgp 65010
 bgp router-id 10.0.10.1
 no bgp ebgp-requires-policy
 neighbor 10.10.1.1 remote-as 65001
 neighbor 10.10.1.1 description Cust-EnterpriseEdge
 neighbor 10.10.3.2 remote-as 65100
 neighbor 10.10.3.2 description Peer-Transit
 neighbor 10.10.5.2 remote-as 65999
 neighbor 10.10.5.2 description Adversary-Rogue
 !
 address-family ipv4 unicast
  network 192.168.10.0/24
  neighbor 10.10.1.1 activate
  neighbor 10.10.1.1 next-hop-self
  neighbor 10.10.3.2 activate
  neighbor 10.10.5.2 activate
 exit-address-family
!
line vty
!
""",
    "router-isp2": f"""frr version {FRR_VERSION}
frr defaults traditional
hostname clab-routeaegis-router-isp2
service integrated-vtysh-config
!
interface lo
 ip address 10.0.20.1/32
 ip address 192.168.20.1/24
!
interface eth1
 description Link to Enterprise-Edge (AS65001)
 ip address 10.10.2.2/30
!
interface eth2
 description Link to Peer-Transit (AS65100)
 ip address 10.10.4.1/30
!
interface eth3
 description Link to Rogue-Adversary (AS65999)
 ip address 10.10.6.1/30
!
router bgp 65020
 bgp router-id 10.0.20.1
 no bgp ebgp-requires-policy
 neighbor 10.10.2.1 remote-as 65001
 neighbor 10.10.2.1 description Cust-EnterpriseEdge
 neighbor 10.10.4.2 remote-as 65100
 neighbor 10.10.4.2 description Peer-Transit
 neighbor 10.10.6.2 remote-as 65999
 neighbor 10.10.6.2 description Adversary-Rogue
 !
 address-family ipv4 unicast
  network 192.168.20.0/24
  neighbor 10.10.2.1 activate
  neighbor 10.10.2.1 next-hop-self
  neighbor 10.10.4.2 activate
  neighbor 10.10.6.2 activate
 exit-address-family
!
line vty
!
""",
    "router-peer": f"""frr version {FRR_VERSION}
frr defaults traditional
hostname clab-routeaegis-router-peer
service integrated-vtysh-config
!
interface lo
 ip address 10.0.100.1/32
 ip address 10.100.0.1/24
!
interface eth1
 description Link to Upstream-ISP1 (AS65010)
 ip address 10.10.3.2/30
!
interface eth2
 description Link to Upstream-ISP2 (AS65020)
 ip address 10.10.4.2/30
!
router bgp 65100
 bgp router-id 10.0.100.1
 no bgp ebgp-requires-policy
 neighbor 10.10.3.1 remote-as 65010
 neighbor 10.10.3.1 description Peer-ISP1
 neighbor 10.10.4.1 remote-as 65020
 neighbor 10.10.4.1 description Peer-ISP2
 !
 address-family ipv4 unicast
  network 10.100.0.0/24
  neighbor 10.10.3.1 activate
  neighbor 10.10.4.1 activate
 exit-address-family
!
line vty
!
""",
    "router-rogue": f"""frr version {FRR_VERSION}
frr defaults traditional
hostname clab-routeaegis-router-rogue
service integrated-vtysh-config
!
interface lo
 ip address 10.0.99.1/32
 ip address 206.223.112.1/20
 ip address 203.0.113.1/24
!
interface eth1
 description Link to Upstream-ISP1 (AS65010)
 ip address 10.10.5.2/30
!
interface eth2
 description Link to Upstream-ISP2 (AS65020)
 ip address 10.10.6.2/30
!
router bgp 65999
 bgp router-id 10.0.99.1
 no bgp ebgp-requires-policy
 neighbor 10.10.5.1 remote-as 65010
 neighbor 10.10.5.1 description Upstream-ISP1
 neighbor 10.10.6.1 remote-as 65020
 neighbor 10.10.6.1 description Upstream-ISP2
 !
 address-family ipv4 unicast
  network 206.223.112.0/20
  network 203.0.113.0/24
  neighbor 10.10.5.1 activate
  neighbor 10.10.6.1 activate
 exit-address-family
!
line vty
!
""",
}

CLAB_TOPOLOGY_YAML = """name: routeaegis

mgmt:
  network: clab-routeaegis-net
  ipv4-subnet: 172.20.20.0/24

topology:
  nodes:
    router-ee:
      kind: linux
      image: frrouting/frr:latest
      mgmt-ipv4: 172.20.20.10
      binds:
        - configs/router-ee/daemons:/etc/frr/daemons
        - configs/router-ee/frr.conf:/etc/frr/frr.conf

    router-isp1:
      kind: linux
      image: frrouting/frr:latest
      mgmt-ipv4: 172.20.20.11
      binds:
        - configs/router-isp1/daemons:/etc/frr/daemons
        - configs/router-isp1/frr.conf:/etc/frr/frr.conf

    router-isp2:
      kind: linux
      image: frrouting/frr:latest
      mgmt-ipv4: 172.20.20.12
      binds:
        - configs/router-isp2/daemons:/etc/frr/daemons
        - configs/router-isp2/frr.conf:/etc/frr/frr.conf

    router-peer:
      kind: linux
      image: frrouting/frr:latest
      mgmt-ipv4: 172.20.20.13
      binds:
        - configs/router-peer/daemons:/etc/frr/daemons
        - configs/router-peer/frr.conf:/etc/frr/frr.conf

    router-rogue:
      kind: linux
      image: frrouting/frr:latest
      mgmt-ipv4: 172.20.20.14
      binds:
        - configs/router-rogue/daemons:/etc/frr/daemons
        - configs/router-rogue/frr.conf:/etc/frr/frr.conf

  links:
    - endpoints: ["router-ee:eth1", "router-isp1:eth1"]
    - endpoints: ["router-ee:eth2", "router-isp2:eth1"]
    - endpoints: ["router-isp1:eth2", "router-peer:eth1"]
    - endpoints: ["router-isp2:eth2", "router-peer:eth2"]
    - endpoints: ["router-isp1:eth3", "router-rogue:eth1"]
    - endpoints: ["router-isp2:eth3", "router-rogue:eth2"]
"""


def main() -> None:
    """Generate FRR configs and Containerlab topology YAML."""
    CONFIGS_DIR.mkdir(parents=True, exist_ok=True)
    for router_name, conf in ROUTER_CONFIGS.items():
        r_dir = CONFIGS_DIR / router_name
        r_dir.mkdir(parents=True, exist_ok=True)
        (r_dir / "daemons").write_text(DAEMONS_CONTENT, encoding="utf-8", newline="\n")
        (r_dir / "frr.conf").write_text(conf, encoding="utf-8", newline="\n")
        print(f"Generated configs for {router_name}")

    topo_file = BASE_DIR / "clab_route_aegis.yml"
    topo_file.write_text(CLAB_TOPOLOGY_YAML, encoding="utf-8", newline="\n")
    print(f"Generated Containerlab topology at {topo_file}")


if __name__ == "__main__":
    main()
