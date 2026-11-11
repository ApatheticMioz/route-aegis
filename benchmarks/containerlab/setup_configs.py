#!/usr/bin/env python3
"""
Generates Containerlab configuration files for RouteAegis data-plane emulation.

Topology: 5-Node Autonomous System Fabric
- router-ee    (AS 65001, Enterprise Edge, IP: 172.20.20.10)
- router-isp1  (AS 65010, Upstream ISP1,    IP: 172.20.20.11)
- router-isp2  (AS 65020, Upstream ISP2,    IP: 172.20.20.12)
- router-peer  (AS 65100, Tier-2 Transit,   IP: 172.20.20.13)
- router-rogue (AS 65999, Rogue Adversary,  IP: 172.20.20.14)
"""

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
CONFIGS_DIR = BASE_DIR / "configs"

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

ROUTER_CONFIGS = {
    "router-ee": """frr version 10.0
frr defaults traditional
hostname clab-routeaegis-router-ee
service integrated-vtysh-config
!
interface lo
 ip address 10.0.0.1/32
!
ip route 203.0.113.64/26 Null0
ip route 198.51.100.64/26 Null0
!
router bgp 65001
 bgp router-id 10.0.0.1
 no bgp ebgp-requires-policy
 neighbor 172.20.20.11 remote-as 65010
 neighbor 172.20.20.11 description Upstream-ISP1
 neighbor 172.20.20.12 remote-as 65020
 neighbor 172.20.20.12 description Upstream-ISP2
 !
 address-family ipv4 unicast
  network 203.0.113.64/26
  network 198.51.100.64/26
  neighbor 172.20.20.11 activate
  neighbor 172.20.20.12 activate
 exit-address-family
!
line vty
!
""",
    "router-isp1": """frr version 10.0
frr defaults traditional
hostname clab-routeaegis-router-isp1
service integrated-vtysh-config
!
interface lo
 ip address 10.0.10.1/32
!
ip route 192.168.10.0/24 Null0
!
router bgp 65010
 bgp router-id 10.0.10.1
 no bgp ebgp-requires-policy
 neighbor 172.20.20.10 remote-as 65001
 neighbor 172.20.20.10 description Cust-EnterpriseEdge
 neighbor 172.20.20.13 remote-as 65100
 neighbor 172.20.20.13 description Peer-Transit
 neighbor 172.20.20.14 remote-as 65999
 neighbor 172.20.20.14 description Adversary-Rogue
 !
 address-family ipv4 unicast
  network 192.168.10.0/24
  neighbor 172.20.20.10 activate
  neighbor 172.20.20.10 next-hop-self
  neighbor 172.20.20.13 activate
  neighbor 172.20.20.14 activate
 exit-address-family
!
line vty
!
""",
    "router-isp2": """frr version 10.0
frr defaults traditional
hostname clab-routeaegis-router-isp2
service integrated-vtysh-config
!
interface lo
 ip address 10.0.20.1/32
!
ip route 192.168.20.0/24 Null0
!
router bgp 65020
 bgp router-id 10.0.20.1
 no bgp ebgp-requires-policy
 neighbor 172.20.20.10 remote-as 65001
 neighbor 172.20.20.10 description Cust-EnterpriseEdge
 neighbor 172.20.20.13 remote-as 65100
 neighbor 172.20.20.13 description Peer-Transit
 !
 address-family ipv4 unicast
  network 192.168.20.0/24
  neighbor 172.20.20.10 activate
  neighbor 172.20.20.10 next-hop-self
  neighbor 172.20.20.13 activate
 exit-address-family
!
line vty
!
""",
    "router-peer": """frr version 10.0
frr defaults traditional
hostname clab-routeaegis-router-peer
service integrated-vtysh-config
!
interface lo
 ip address 10.0.100.1/32
!
ip route 10.100.0.0/24 Null0
!
router bgp 65100
 bgp router-id 10.0.100.1
 no bgp ebgp-requires-policy
 neighbor 172.20.20.11 remote-as 65010
 neighbor 172.20.20.11 description Peer-ISP1
 neighbor 172.20.20.12 remote-as 65020
 neighbor 172.20.20.12 description Peer-ISP2
 !
 address-family ipv4 unicast
  network 10.100.0.0/24
  neighbor 172.20.20.11 activate
  neighbor 172.20.20.12 activate
 exit-address-family
!
line vty
!
""",
    "router-rogue": """frr version 10.0
frr defaults traditional
hostname clab-routeaegis-router-rogue
service integrated-vtysh-config
!
interface lo
 ip address 10.0.99.1/32
!
ip route 206.223.112.0/20 Null0
ip route 203.0.113.0/24 Null0
!
router bgp 65999
 bgp router-id 10.0.99.1
 no bgp ebgp-requires-policy
 neighbor 172.20.20.11 remote-as 65010
 neighbor 172.20.20.11 description Upstream-ISP1
 !
 address-family ipv4 unicast
  network 206.223.112.0/20
  network 203.0.113.0/24
  neighbor 172.20.20.11 activate
 exit-address-family
!
line vty
!
"""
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
"""


def main():
    CONFIGS_DIR.mkdir(parents=True, exist_ok=True)
    for router_name, conf in ROUTER_CONFIGS.items():
        r_dir = CONFIGS_DIR / router_name
        r_dir.mkdir(parents=True, exist_ok=True)
        (r_dir / "daemons").write_text(DAEMONS_CONTENT, encoding="utf-8")
        (r_dir / "frr.conf").write_text(conf, encoding="utf-8")
        print(f"Generated configs for {router_name}")

    topo_file = BASE_DIR / "clab_route_aegis.yml"
    topo_file.write_text(CLAB_TOPOLOGY_YAML, encoding="utf-8")
    print(f"Generated Containerlab topology at {topo_file}")


if __name__ == "__main__":
    main()
