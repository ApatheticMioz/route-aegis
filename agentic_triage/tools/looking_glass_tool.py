"""RIPEstat / RIS looking-glass route-propagation grounding tool.

``LookingGlassTool`` measures collector visibility and AS-path length bounds
for an announced prefix:

1. **Live** (``use_live=True``): queries the RIPEstat looking-glass REST API
   (``https://stat.ripe.net/data/looking-glass/data.json``) and raises an
   explicit error on unreachable, HTTP, or structurally missing responses,
   while an empty (reachable) RRC set yields a zero-visibility fact.
2. **Local dataset evaluation** (``use_live=False``, deterministic default):
   indexes standalone, unlabeled collector records from
   ``benchmarks/routellm_232/rib_baseline.json`` (matching the exact prefix
   or longest covering supernet, combined consistently with an optionally
   supplied observed ``as_path``).

Supports deterministic collector-noise injection via ``noise_rate`` and
``noise_seed`` (partial collector visibility drop / Gaussian perturbation
clamped to ``[0, 100]`` and reduced ``total_peers_seeing``).
"""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from agentic_triage.tools import (
    DEFAULT_BENCHMARK_DIR,
    IPNetwork,
    deterministic_rng,
    fetch_live_json,
    is_subnet_of,
    live_endpoint_reachable,
    load_json_cached,
    require_json_dict,
    require_json_list,
    validate_noise_rate,
)
from core.schema import LookingGlassFact

RIPESTAT_LOOKING_GLASS_URL = "https://stat.ripe.net/data/looking-glass/data.json"
RIPESTAT_BGPIPSET_URL = RIPESTAT_LOOKING_GLASS_URL
DEFAULT_RIB_PATH = DEFAULT_BENCHMARK_DIR / "rib_baseline.json"

_DEFAULT_RIS_COLLECTORS = 24


@dataclass(frozen=True)
class _RIBRow:
    prefix: str
    collector: str
    peer_asn: int | None
    origin_as: int | None
    as_path: tuple[int, ...]
    as_path_len: int


@dataclass(frozen=True)
class _RIBIndex:
    all_collectors: frozenset[str]
    by_prefix: dict[str, tuple[_RIBRow, ...]]
    networks: tuple[tuple[IPNetwork, str], ...]


@lru_cache(maxsize=4)
def _load_rib_index(path: Path) -> _RIBIndex:
    raw = load_json_cached(path)
    if not isinstance(raw, list):
        return _RIBIndex(all_collectors=frozenset(), by_prefix={}, networks=())

    collectors: set[str] = set()
    grouped: dict[str, list[_RIBRow]] = defaultdict(list)
    net_map: dict[str, IPNetwork] = {}

    for row in raw:
        if not isinstance(row, dict):
            continue
        raw_pfx = row.get("prefix")
        if not raw_pfx:
            continue
        try:
            net = ipaddress.ip_network(str(raw_pfx), strict=False)
        except (ValueError, TypeError):
            continue
        norm_pfx = str(net)
        collector = str(row.get("collector", "")).strip()
        if collector:
            collectors.add(collector)
        raw_peer = row.get("peer_asn")
        peer_asn = int(raw_peer) if raw_peer is not None else None
        raw_path = row.get("as_path")
        parsed_path: tuple[int, ...] = (
            tuple(int(a) for a in raw_path) if isinstance(raw_path, list) else ()
        )
        path_len = len(parsed_path)
        raw_origin = row.get("origin_as")
        if raw_origin is not None:
            origin_as: int | None = int(raw_origin)
        elif parsed_path:
            origin_as = int(parsed_path[-1])
        else:
            origin_as = None
        grouped[norm_pfx].append(
            _RIBRow(
                prefix=norm_pfx,
                collector=collector,
                peer_asn=peer_asn,
                origin_as=origin_as,
                as_path=parsed_path,
                as_path_len=path_len,
            )
        )
        net_map.setdefault(norm_pfx, net)

    by_prefix = {k: tuple(v) for k, v in grouped.items()}
    networks = tuple((net, pfx) for pfx, net in net_map.items())
    return _RIBIndex(
        all_collectors=frozenset(collectors),
        by_prefix=by_prefix,
        networks=networks,
    )


def _parse_live_path_len(raw_path: Any) -> int:
    if isinstance(raw_path, list):
        return len(raw_path)
    if isinstance(raw_path, str):
        tokens = [tok for tok in raw_path.strip().split() if tok]
        return len(tokens)
    return 0


class LookingGlassTool:
    """RIPEstat / RIB-baseline looking-glass route-propagation tool."""

    def __init__(
        self,
        use_live: bool = False,
        timeout: float = 3.0,
        noise_rate: float = 0.0,
        noise_seed: int | None = None,
        rib_path: str | Path | None = None,
    ) -> None:
        self.use_live = use_live
        self.timeout = float(timeout)
        self.noise_rate = validate_noise_rate(noise_rate, "noise_rate")
        self.noise_seed = noise_seed
        self.rib_path = (
            Path(rib_path).resolve()
            if rib_path is not None
            else DEFAULT_RIB_PATH.resolve()
        )

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #
    def query(
        self,
        prefix: str,
        as_path: Sequence[int] | None = None,
    ) -> LookingGlassFact:
        """Return a :class:`~core.schema.LookingGlassFact` for ``prefix``."""
        fact = (
            self._query_live(prefix, as_path=as_path)
            if self.use_live
            else self._query_local(prefix, as_path=as_path)
        )
        return self._apply_noise(fact, as_path=as_path)

    query_looking_glass = query

    # ------------------------------------------------------------------ #
    # Live back-end (RIPEstat looking-glass REST API; explicit errors)
    # ------------------------------------------------------------------ #
    def _query_live(
        self,
        prefix: str,
        as_path: Sequence[int] | None = None,
    ) -> LookingGlassFact:
        payload = fetch_live_json(
            RIPESTAT_LOOKING_GLASS_URL,
            service_name="LookingGlass",
            params={"resource": prefix},
            timeout=self.timeout,
            reachability_fn=live_endpoint_reachable,
        )
        data = require_json_dict(
            payload.get("data"),
            "Malformed live LookingGlass payload: missing 'data' object",
        )
        raw_rrcs = data.get("rrcs")
        rrc_values = (
            list(raw_rrcs.values())
            if isinstance(raw_rrcs, dict)
            else require_json_list(
                raw_rrcs, "Malformed live LookingGlass payload: missing 'rrcs'"
            )
        )
        rrc_entries = [v for v in rrc_values if isinstance(v, dict)]

        if not rrc_entries:
            # Graceful empty-coverage fact: the RIPEstat service is reachable
            # but returned no RRC entries, so the prefix is treated as unseen
            # (same shape as the no-seeing-peers branch below).
            obs_len = len(as_path) if as_path else 0
            return LookingGlassFact(
                prefix=prefix,
                visibility_percentage=0.0,
                total_peers_seeing=0,
                longest_as_path_len=obs_len,
                shortest_as_path_len=obs_len,
                exact_prefix_seen=False,
                observed_origin_asns=[],
            )

        active_rrcs = 0
        seeing_peers: set[str] = set()
        observed_origins: set[int] = set()
        path_lens: list[int] = []
        for rrc in rrc_entries:
            peers = rrc.get("peers")
            if not isinstance(peers, list) or not peers:
                continue
            active_rrcs += 1
            for peer in peers:
                if not isinstance(peer, dict):
                    continue
                peer_id = peer.get("peer") or peer.get("asn_origin")
                if peer_id is not None:
                    seeing_peers.add(str(peer_id))
                raw_origin = peer.get("asn_origin")
                if raw_origin is not None:
                    try:
                        observed_origins.add(int(raw_origin))
                    except (ValueError, TypeError):
                        pass
                plen = _parse_live_path_len(peer.get("as_path"))
                if plen > 0:
                    path_lens.append(plen)

        if not seeing_peers:
            obs_len = len(as_path) if as_path else 0
            return LookingGlassFact(
                prefix=prefix,
                visibility_percentage=0.0,
                total_peers_seeing=0,
                longest_as_path_len=obs_len,
                shortest_as_path_len=obs_len,
                exact_prefix_seen=False,
                observed_origin_asns=[],
            )

        if as_path:
            path_lens.append(len(as_path))

        denom = max(len(rrc_entries), _DEFAULT_RIS_COLLECTORS)
        vis_pct = round(min(100.0, 100.0 * active_rrcs / denom), 2)
        return LookingGlassFact(
            prefix=prefix,
            visibility_percentage=vis_pct,
            total_peers_seeing=len(seeing_peers),
            longest_as_path_len=max(path_lens) if path_lens else 0,
            shortest_as_path_len=min(path_lens) if path_lens else 0,
            exact_prefix_seen=True,
            observed_origin_asns=sorted(observed_origins),
        )

    # ------------------------------------------------------------------ #
    # Deterministic local dataset back-end (rib_baseline.json)
    # ------------------------------------------------------------------ #
    def observed_baseline_paths(
        self,
        prefix: str,
        lg_fact: LookingGlassFact | None = None,
    ) -> list[tuple[int, ...]]:
        """Return baseline RIB AS-paths for exact ``prefix`` when unmasked."""
        if self.noise_rate >= 1.0:
            return []
        if lg_fact is not None and (
            not lg_fact.exact_prefix_seen or not lg_fact.observed_origin_asns
        ):
            return []
        try:
            norm_pfx = str(ipaddress.ip_network(prefix, strict=False))
        except (ValueError, TypeError):
            return []
        idx = _load_rib_index(self.rib_path)
        exact_rows = idx.by_prefix.get(norm_pfx, ())
        return sorted({r.as_path for r in exact_rows if r.as_path})

    def _query_local(
        self,
        prefix: str,
        as_path: Sequence[int] | None = None,
    ) -> LookingGlassFact:
        obs_len = len(as_path) if as_path else 0
        try:
            query_net = ipaddress.ip_network(prefix, strict=False)
        except (ValueError, TypeError):
            return LookingGlassFact(
                prefix=prefix,
                visibility_percentage=0.0,
                total_peers_seeing=0,
                longest_as_path_len=obs_len,
                shortest_as_path_len=obs_len,
                exact_prefix_seen=False,
                observed_origin_asns=[],
                covering_prefix=None,
                covering_origin_asns=[],
            )

        idx = _load_rib_index(self.rib_path)
        norm_pfx = str(query_net)
        exact_rows = idx.by_prefix.get(norm_pfx, ())

        covering_prefix: str | None = None
        covering_origin_asns: list[int] = []
        covering = [
            (net, pfx)
            for net, pfx in idx.networks
            if net.prefixlen < query_net.prefixlen and is_subnet_of(query_net, net)
        ]
        if covering:
            max_plen = max(net.prefixlen for net, _ in covering)
            covering_prefixes = sorted(
                pfx for net, pfx in covering if net.prefixlen == max_plen
            )
            covering_prefix = covering_prefixes[0]
            covering_rows: list[_RIBRow] = []
            for pfx in covering_prefixes:
                covering_rows.extend(idx.by_prefix.get(pfx, ()))
            covering_origin_asns = sorted(
                {r.origin_as for r in covering_rows if r.origin_as is not None}
            )

        if not exact_rows:
            return LookingGlassFact(
                prefix=prefix,
                visibility_percentage=0.0,
                total_peers_seeing=0,
                longest_as_path_len=obs_len,
                shortest_as_path_len=obs_len,
                exact_prefix_seen=False,
                observed_origin_asns=[],
                covering_prefix=covering_prefix,
                covering_origin_asns=covering_origin_asns,
            )

        collectors = {r.collector for r in exact_rows if r.collector}
        peers = {r.peer_asn for r in exact_rows if r.peer_asn is not None}
        observed_origins = sorted(
            {r.origin_as for r in exact_rows if r.origin_as is not None}
        )
        lens = [r.as_path_len for r in exact_rows if r.as_path_len > 0]
        if obs_len > 0:
            lens.append(obs_len)

        total_collectors = max(1, len(idx.all_collectors))
        vis = round(min(100.0, 100.0 * len(collectors) / total_collectors), 2)
        return LookingGlassFact(
            prefix=prefix,
            visibility_percentage=vis,
            total_peers_seeing=len(peers),
            longest_as_path_len=max(lens) if lens else 0,
            shortest_as_path_len=min(lens) if lens else 0,
            exact_prefix_seen=True,
            observed_origin_asns=observed_origins,
            covering_prefix=covering_prefix,
            covering_origin_asns=covering_origin_asns,
        )

    def _apply_noise(
        self,
        fact: LookingGlassFact,
        as_path: Sequence[int] | None = None,
    ) -> LookingGlassFact:
        if self.noise_rate <= 0.0:
            return fact

        path_key = tuple(int(a) for a in as_path) if as_path else ()
        rng = deterministic_rng(self.noise_seed, "looking_glass", fact.prefix, path_key)
        if self.noise_rate < 1.0 and rng.random() >= self.noise_rate:
            return fact

        if fact.total_peers_seeing <= 0 and fact.visibility_percentage <= 0.0:
            if (
                not fact.exact_prefix_seen
                and not fact.observed_origin_asns
                and fact.covering_prefix is None
                and not fact.covering_origin_asns
            ):
                return fact
            return LookingGlassFact(
                prefix=fact.prefix,
                visibility_percentage=0.0,
                total_peers_seeing=0,
                longest_as_path_len=fact.longest_as_path_len,
                shortest_as_path_len=fact.shortest_as_path_len,
                exact_prefix_seen=False,
                observed_origin_asns=[],
                covering_prefix=None,
                covering_origin_asns=[],
            )

        # Simulate noisy partial collector visibility drop with Gaussian perturbation.
        drop_frac = min(0.85, max(0.15, abs(rng.gauss(0.40, 0.15))))
        jitter = rng.gauss(0.0, 3.0)
        noisy_vis = round(
            max(
                0.0, min(100.0, fact.visibility_percentage * (1.0 - drop_frac) + jitter)
            ),
            2,
        )
        if fact.visibility_percentage > 0.0 and noisy_vis >= fact.visibility_percentage:
            noisy_vis = round(
                max(0.0, fact.visibility_percentage * (1.0 - drop_frac)), 2
            )

        if fact.total_peers_seeing > 1:
            scale = (
                noisy_vis / fact.visibility_percentage
                if fact.visibility_percentage > 0.0
                else (1.0 - drop_frac)
            )
            min_peers = 1 if noisy_vis > 0.0 else 0
            noisy_peers = max(
                min_peers,
                min(
                    fact.total_peers_seeing - 1, round(fact.total_peers_seeing * scale)
                ),
            )
        elif fact.total_peers_seeing == 1:
            noisy_peers = 1 if noisy_vis > 0.0 else 0
        else:
            noisy_peers = 0

        if noisy_peers == 0:
            noisy_vis = 0.0

        return LookingGlassFact(
            prefix=fact.prefix,
            visibility_percentage=noisy_vis,
            total_peers_seeing=noisy_peers,
            longest_as_path_len=fact.longest_as_path_len,
            shortest_as_path_len=fact.shortest_as_path_len,
            exact_prefix_seen=False if noisy_peers == 0 else fact.exact_prefix_seen,
            observed_origin_asns=[],
            covering_prefix=None,
            covering_origin_asns=[],
        )


__all__ = [
    "DEFAULT_RIB_PATH",
    "RIPESTAT_BGPIPSET_URL",
    "RIPESTAT_LOOKING_GLASS_URL",
    "LookingGlassTool",
]


if __name__ == "__main__":
    tool = LookingGlassTool()
    for pfx in ["193.0.16.0/20", "206.157.80.0/21", "142.250.64.0/18"]:
        print(pfx, "->", tool.query(pfx))
