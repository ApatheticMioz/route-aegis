"""PeeringDB interconnection-intent & CAIDA AS-relationship grounding tool.

``PeeringDBTool`` reports neutral commercial metadata for an ASN and evaluates
interconnection relationships against real CAIDA ``as-rel2`` data and
``benchmarks/routellm_232/as_metadata.json``:

1. **Live** (``use_live=True``): queries the PeeringDB public REST API
   (``https://www.peeringdb.com/api/net?asn=...``) and raises an explicit
   error on unreachable, HTTP, or malformed responses.
2. **Local dataset evaluation** (``use_live=False``, deterministic default):
   queries ``as_metadata.json``, lazily cached CAIDA ``CAIDARelationships``
   (``20261101.as-rel2.txt.bz2``), and digital-twin
   ``benchmarks/topologies/manifest.json`` peering maps.

Supports deterministic telemetry-degradation injection via ``noise_rate`` and
``noise_seed`` (scrubbing metadata fields without leaking attack labels).
"""

from __future__ import annotations

import threading
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

from agentic_triage.tools import (
    DEFAULT_BENCHMARK_DIR,
    DEFAULT_CAIDA_PATH,
    deterministic_rng,
    fetch_live_json,
    live_endpoint_reachable,
    load_json_cached,
    require_json_dict,
    require_json_list,
    validate_noise_rate,
)
from benchmarks.topologies.loader import TopologyManager
from cnet_engine.telemetry.mrt_reader import CAIDARelationships
from core.schema import PeeringDBFact

PEERINGDB_NET_URL = "https://www.peeringdb.com/api/net"
DEFAULT_AS_METADATA_PATH = DEFAULT_BENCHMARK_DIR / "as_metadata.json"

EdgeRelation = Literal["c2p", "p2c", "p2p", "unknown"]

_CAIDA_LOCK = threading.Lock()
_CAIDA_CACHE: dict[Path, CAIDARelationships | None] = {}


def _get_caida_cached(path: Path) -> CAIDARelationships | None:
    resolved = path.resolve()
    with _CAIDA_LOCK:
        if resolved in _CAIDA_CACHE:
            return _CAIDA_CACHE[resolved]
    loaded: CAIDARelationships | None
    if resolved.exists():
        try:
            loaded = CAIDARelationships.from_file(resolved)
        except Exception:  # noqa: BLE001 - skip unreadable archive; metadata/topology datasets remain available
            loaded = None
    else:
        loaded = None
    with _CAIDA_LOCK:
        _CAIDA_CACHE.setdefault(resolved, loaded)
        return _CAIDA_CACHE[resolved]


@lru_cache(maxsize=4)
def _load_as_metadata(path: Path) -> dict[str, dict[str, Any]]:
    raw = load_json_cached(path)
    if not isinstance(raw, dict):
        return {}
    return {str(k): v for k, v in raw.items() if isinstance(v, dict)}


def _caida_structural_profile(caida: CAIDARelationships, asn: int) -> tuple[str, str]:
    """Derive neutral info_type and policy_general from CAIDA topology degree."""
    tier = caida.tier_of(asn)
    if tier == "tier1":
        return "NSP", "Selective"
    if tier == "transit":
        cust_count = len(caida.customers_of(asn))
        peer_count = len(caida.peers_of(asn))
        info_type = "NSP" if cust_count >= 20 else "Cable/DSL/ISP"
        policy_general = "Open" if peer_count >= 50 else "Selective"
        return info_type, policy_general
    return "Enterprise", "Restrictive"


def _topology_profile(entry: dict[str, Any]) -> tuple[str, str]:
    peers = entry.get("peers", {})
    if not isinstance(peers, dict) or not peers:
        return "Enterprise", "Restrictive"
    rels = {str(v.get("relation", "")) for v in peers.values() if isinstance(v, dict)}
    if "provider-customer" in rels:
        return "NSP", "Open" if "peer" in rels else "Selective"
    if rels == {"peer"}:
        return "IXP", "Open"
    return "Enterprise", "Restrictive"


def _map_topology_relation(raw_relation: str, reverse: bool = False) -> EdgeRelation:
    if raw_relation == "peer":
        return "p2p"
    if raw_relation == "customer-provider":
        return "p2c" if reverse else "c2p"
    if raw_relation == "provider-customer":
        return "c2p" if reverse else "p2c"
    return "unknown"


class PeeringDBTool:
    """CAIDA- and PeeringDB-grounded interconnection-intent tool."""

    def __init__(
        self,
        use_live: bool = False,
        timeout: float = 3.0,
        noise_rate: float = 0.0,
        noise_seed: int | None = None,
        metadata_path: str | Path | None = None,
        caida_path: str | Path | None = None,
    ) -> None:
        self.use_live = use_live
        self.timeout = float(timeout)
        self.noise_rate = validate_noise_rate(noise_rate, "noise_rate")
        self.noise_seed = noise_seed
        self.metadata_path = (
            Path(metadata_path).resolve()
            if metadata_path is not None
            else DEFAULT_AS_METADATA_PATH.resolve()
        )
        self.caida_path = (
            Path(caida_path).resolve()
            if caida_path is not None
            else DEFAULT_CAIDA_PATH.resolve()
        )
        self._topos = TopologyManager()
        self._topo_map_cache: dict[str, Any] | None = None

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #
    def query(self, asn: int, peer_asn: int | None = None) -> PeeringDBFact:
        """Return a :class:`~core.schema.PeeringDBFact` for ``asn``."""
        fact = (
            self._query_live(asn, peer_asn)
            if self.use_live
            else self._query_local(asn, peer_asn)
        )

        if self._should_degrade(asn, peer_asn):
            return PeeringDBFact(
                asn=asn,
                name=f"AS{asn}",
                org_id=None,
                info_type=None,
                policy_general=None,
                has_mutual_peering=False,
            )
        return fact

    query_peeringdb = query

    def relationship_with(self, asn: int, peer_asn: int) -> EdgeRelation:
        """Return the directed CAIDA/PeeringDB relation from ``asn`` to ``peer_asn``.

        Returns one of ``"c2p"`` (``asn`` is customer of ``peer_asn``),
        ``"p2c"`` (``asn`` is provider of ``peer_asn``), ``"p2p"``
        (settlement-free mutual peers), or ``"unknown"``. Masks to
        ``"unknown"`` deterministically at probability ``self.noise_rate``.
        """
        if asn == peer_asn or self._should_degrade_edge(asn, peer_asn):
            return "unknown"
        return self._relationship_with_raw(asn, peer_asn)

    def _relationship_with_raw(self, asn: int, peer_asn: int) -> EdgeRelation:
        if asn == peer_asn:
            return "unknown"

        caida = self._get_caida()
        if caida is not None:
            rel = caida.edge_direction(asn, peer_asn)
            if rel != "unknown":
                return rel

        meta = _load_as_metadata(self.metadata_path)
        rec = meta.get(str(asn))
        peer_rec = meta.get(str(peer_asn))
        if rec is not None:
            if peer_asn in rec.get("providers", ()):
                return "c2p"
            if peer_asn in rec.get("customers_sample", ()):
                return "p2c"
            if peer_asn in rec.get("peers_sample", ()):
                return "p2p"
        if peer_rec is not None:
            if asn in peer_rec.get("customers_sample", ()):
                return "c2p"
            if asn in peer_rec.get("providers", ()):
                return "p2c"
            if asn in peer_rec.get("peers_sample", ()):
                return "p2p"

        pmap = self._topology_peering_map()
        a, b = str(asn), str(peer_asn)
        if a in pmap and isinstance(pmap[a], dict):
            peers_a = pmap[a].get("peers", {})
            if (
                isinstance(peers_a, dict)
                and b in peers_a
                and isinstance(peers_a[b], dict)
            ):
                rel_ab = _map_topology_relation(str(peers_a[b].get("relation", "")))
                if rel_ab != "unknown":
                    return rel_ab
        if b in pmap and isinstance(pmap[b], dict):
            peers_b = pmap[b].get("peers", {})
            if (
                isinstance(peers_b, dict)
                and a in peers_b
                and isinstance(peers_b[a], dict)
            ):
                rel_ba = _map_topology_relation(
                    str(peers_b[a].get("relation", "")), reverse=True
                )
                if rel_ba != "unknown":
                    return rel_ba

        return "unknown"

    # ------------------------------------------------------------------ #
    # Live back-end (PeeringDB REST API; explicit errors)
    # ------------------------------------------------------------------ #
    def _query_live(self, asn: int, peer_asn: int | None) -> PeeringDBFact:
        url = f"{PEERINGDB_NET_URL}?asn={asn}"
        payload = fetch_live_json(
            url,
            service_name="PeeringDB",
            timeout=self.timeout,
            reachability_fn=live_endpoint_reachable,
        )
        raw_data = payload.get("data")
        raw_nets: Any = (
            raw_data
            if isinstance(raw_data, list)
            else require_json_dict(
                raw_data, "Malformed live PeeringDB payload: missing 'data'"
            ).get("nets", [])
        )
        nets = require_json_list(
            raw_nets, "Malformed live PeeringDB payload: invalid 'nets' list"
        )
        if not nets:
            return PeeringDBFact(
                asn=asn,
                name=f"AS{asn}",
                org_id=None,
                info_type=None,
                policy_general=None,
                has_mutual_peering=self._mutual_peering(asn, peer_asn),
            )
        net = require_json_dict(
            nets[0],
            "Malformed live PeeringDB payload: network entry is not an object",
        )

        raw_org = net.get("org_id")
        org_id = int(raw_org) if raw_org is not None else None
        raw_info = net.get("info_type")
        info_type = str(raw_info).strip() if raw_info else None
        raw_policy = net.get("policy_general")
        policy_general = str(raw_policy).strip() if raw_policy else None
        raw_name = net.get("name")
        name = str(raw_name).strip() if raw_name else f"AS{asn}"

        return PeeringDBFact(
            asn=asn,
            name=name,
            org_id=org_id,
            info_type=info_type,
            policy_general=policy_general,
            has_mutual_peering=self._mutual_peering(asn, peer_asn),
        )

    # ------------------------------------------------------------------ #
    # Local dataset metadata & relationship helpers
    # ------------------------------------------------------------------ #
    def _query_local(self, asn: int, peer_asn: int | None) -> PeeringDBFact:
        meta = _load_as_metadata(self.metadata_path)
        rec = meta.get(str(asn))

        name = f"AS{asn}"
        org_id: int | None = None
        info_type: str | None = None
        policy_general: str | None = None

        if rec is not None:
            raw_org = rec.get("org_id")
            org_id = int(raw_org) if raw_org is not None else None
            raw_info = rec.get("info_type")
            info_type = str(raw_info) if raw_info is not None else None
            raw_policy = rec.get("policy_general")
            policy_general = str(raw_policy) if raw_policy is not None else None
        else:
            caida = self._get_caida()
            if caida is not None and asn in caida.all_asns:
                info_type, policy_general = _caida_structural_profile(caida, asn)
            else:
                topo_entry = self._topology_peering_map().get(str(asn))
                if isinstance(topo_entry, dict):
                    raw_topo_name = topo_entry.get("name")
                    if raw_topo_name:
                        name = str(raw_topo_name)
                    info_type, policy_general = _topology_profile(topo_entry)

        return PeeringDBFact(
            asn=asn,
            name=name,
            org_id=org_id,
            info_type=info_type,
            policy_general=policy_general,
            has_mutual_peering=self._mutual_peering(asn, peer_asn),
        )

    def _mutual_peering(self, asn: int, peer_asn: int | None) -> bool:
        if peer_asn is None or asn == peer_asn:
            return False
        # query() already applies observation-level noise before calling here.
        return self._relationship_with_raw(asn, peer_asn) == "p2p"

    def _get_caida(self) -> CAIDARelationships | None:
        return _get_caida_cached(self.caida_path)

    def _topology_peering_map(self) -> dict[str, Any]:
        if self._topo_map_cache is None:
            try:
                manifest = self._topos.load_manifest()
                raw = manifest.get("asn_peering_map", {})
                self._topo_map_cache = raw if isinstance(raw, dict) else {}
            except Exception:  # noqa: BLE001 - missing manifest falls back empty
                self._topo_map_cache = {}
        return self._topo_map_cache

    def _should_degrade(self, asn: int, peer_asn: int | None) -> bool:
        if self.noise_rate <= 0.0:
            return False
        if self.noise_rate >= 1.0:
            return True
        rng = deterministic_rng(self.noise_seed, "peeringdb", asn, peer_asn)
        return rng.random() < self.noise_rate

    def _should_degrade_edge(self, asn: int, peer_asn: int) -> bool:
        if self.noise_rate <= 0.0:
            return False
        if self.noise_rate >= 1.0:
            return True
        lo, hi = (asn, peer_asn) if asn <= peer_asn else (peer_asn, asn)
        rng = deterministic_rng(self.noise_seed, "peeringdb_rel", lo, hi)
        return rng.random() < self.noise_rate


__all__ = [
    "DEFAULT_AS_METADATA_PATH",
    "PEERINGDB_NET_URL",
    "PeeringDBTool",
]


if __name__ == "__main__":
    tool = PeeringDBTool()
    print(tool.query(15169))
    print(tool.query(65100, peer_asn=65200))
    print("rel 65001->65010:", tool.relationship_with(65001, 65010))
