"""
PeeringDB interconnection-intent grounding tool.

``PeeringDBTool`` reports the commercial peering/intent metadata for an ASN and
optionally whether it mutually peers with a second ASN. Like the other tools it
has a live and a deterministic offline back-end:

1. **Live** (optional): ``httpx`` against the PeeringDB REST API
   (``https://www.peeringdb.com/api/net?asn=...`` and ``/api/netpeer?...``)
   when a network is reachable.
2. **Offline** (deterministic default): metadata drawn from the curated ASN
   registry plus the digital-twin ``asn_peering_map`` in
   ``benchmarks/topologies/manifest.json`` and the RouteLLM 232-incident
   relationship annotations.
"""

from __future__ import annotations

from typing import Optional

import httpx
import numpy as np

from core.schema import PeeringDBFact
from agentic_triage import ground_truth
from benchmarks.routellm_232.loader import RouteLLMBenchmark
from benchmarks.topologies.loader import TopologyManager

PEERINGDB_NET_URL = "https://www.peeringdb.com/api/net?asn="
PEERINGDB_NETPEER_URL = "https://www.peeringdb.com/api/netpeer?net1=&net2="


class PeeringDBTool:
    """Deterministic PeeringDB interconnection-intent tool."""

    def __init__(
        self,
        use_live: bool = False,
        timeout: float = 3.0,
        noise_rate: float = 0.0,
        seed: Optional[int] = None,
    ) -> None:
        self.use_live = use_live
        self.timeout = timeout
        self.noise_rate = float(noise_rate)
        self._rng = np.random.default_rng(seed) if (seed is not None or noise_rate > 0.0) else None
        self._topos = TopologyManager()

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #
    def query(self, asn: int, peer_asn: Optional[int] = None) -> PeeringDBFact:
        """Return a :class:`~core.schema.PeeringDBFact` for ``asn``.

        If ``peer_asn`` is supplied, ``has_mutual_peering`` reflects whether
        the two ASNs have a settlement-free (mutual) peering relationship in
        the offline registry.
        """
        if self.use_live:
            fact = self._query_live(asn, peer_asn)
            if fact is None:
                meta = ground_truth.as_metadata(asn)
                fact = PeeringDBFact(
                    asn=asn,
                    name=str(meta["name"]),
                    org_id=meta["org_id"],  # type: ignore[arg-type]
                    info_type=meta["info_type"],  # type: ignore[arg-type]
                    policy_general=meta["policy"],  # type: ignore[arg-type]
                    has_mutual_peering=self._mutual_peering(asn, peer_asn),
                )
        else:
            meta = ground_truth.as_metadata(asn)
            fact = PeeringDBFact(
                asn=asn,
                name=str(meta["name"]),
                org_id=meta["org_id"],  # type: ignore[arg-type]
                info_type=meta["info_type"],  # type: ignore[arg-type]
                policy_general=meta["policy"],  # type: ignore[arg-type]
                has_mutual_peering=self._mutual_peering(asn, peer_asn),
            )

        if self.noise_rate > 0.0 and self._rng is not None:
            if self._rng.random() < self.noise_rate:
                # Telemetry degradation: simulate missing PeeringDB record / unlisted ASN
                return PeeringDBFact(
                    asn=asn,
                    name=fact.name,
                    org_id=fact.org_id,
                    info_type=None,
                    policy_general=None,
                    has_mutual_peering=False,
                )
        return fact

    # Convenience alias matching the proposal tool signature
    # ``query_peeringdb(asn_a, asn_b)``.
    query_peeringdb = query

    # ------------------------------------------------------------------ #
    # Live back-end (best-effort, non-fatal)
    # ------------------------------------------------------------------ #
    def _query_live(
        self, asn: int, peer_asn: Optional[int]
    ) -> Optional[PeeringDBFact]:
        if not ground_truth.live_endpoint_reachable(PEERINGDB_NET_URL + str(asn), self.timeout):
            return None
        try:
            with httpx.Client(timeout=self.timeout) as client:
                resp = client.get(
                    PEERINGDB_NET_URL + str(asn), headers={"Accept": "application/json"}
                )
                resp.raise_for_status()
                data = resp.json()
            nets = data.get("data", {}).get("nets", [])
            if not nets:
                return None
            net = nets[0]
            return PeeringDBFact(
                asn=asn,
                name=net.get("name", f"AS{asn}"),
                org_id=net.get("org_id"),
                info_type=net.get("info_type"),
                policy_general=net.get("policy_general"),
                has_mutual_peering=self._mutual_peering(asn, peer_asn),
            )
        except Exception:  # noqa: BLE001 - any live failure -> offline fallback
            return None

    # ------------------------------------------------------------------ #
    # Deterministic offline mutual-peering derivation
    # ------------------------------------------------------------------ #
    def _mutual_peering(self, asn: int, peer_asn: Optional[int]) -> bool:
        """Determine whether ``asn`` and ``peer_asn`` mutually peer.

        Consults, in order: (a) the digital-twin ``asn_peering_map`` (a
        relationship of exactly ``"peer"`` == mutual), (b) the RouteLLM
        registry relationship annotations.
        """
        if peer_asn is None:
            return False
        if asn == peer_asn:
            return False

        # (a) digital-twin topology peering map
        try:
            pmap = self._topos.load_manifest()["asn_peering_map"]
        except Exception:  # noqa: BLE001
            pmap = {}
        a, b = str(asn), str(peer_asn)
        if a in pmap and b in pmap[a].get("peers", {}):
            if pmap[a]["peers"][b].get("relation") == "peer":
                return True
        if b in pmap and a in pmap[b].get("peers", {}):
            if pmap[b]["peers"][a].get("relation") == "peer":
                return True

        # (b) RouteLLM registry relationship annotations (mutual flag)
        for rec in self._registry_mutual():
            pair = {rec["announced_origin_as"], rec["legitimate_origin_as"]}
            if pair == {asn, peer_asn} and rec["expected_peering_relation"].get("mutual_peering"):
                return True
        return False

    def _registry_mutual(self) -> list:
        if not hasattr(self, "_mutual_cache"):
            self._mutual_cache = [
                r
                for r in RouteLLMBenchmark().load_all()
                if r["expected_peering_relation"].get("mutual_peering")
            ]
        return self._mutual_cache  # type: ignore[attr-defined]


if __name__ == "__main__":
    tool = PeeringDBTool()
    print(tool.query(65001))
    print(tool.query(65100, peer_asn=65200))  # IXP mutual peer
    print(tool.query(15169, peer_asn=209))
