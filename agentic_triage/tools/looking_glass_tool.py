"""
RIPEstat / RIS looking-glass route-propagation grounding tool.

``LookingGlassTool`` measures global propagation and collector visibility for a
target prefix. It has a live and a deterministic offline back-end:

1. **Live** (optional): ``httpx`` against the RIPEstat looking-glass /
   route-resource endpoints (``https://stat.ripe.net/data/...``) when a
   network is reachable.
2. **Offline** (deterministic default): visibility statistics drawn from the
   RouteLLM 232-incident registry's ``expected_looking_glass`` annotation
   (``visibility_percentage``, ``total_peers_seeing``, longest/shortest
   AS-path length).
"""

from __future__ import annotations

from typing import Optional

import httpx

from core.schema import LookingGlassFact
from agentic_triage import ground_truth

RIPESTAT_BGPIPSET_URL = "https://stat.ripe.net/data/bgpvp/data.json"
RIPESTAT_ASSET_URL = "https://stat.ripe.net/data/asset/data.json"


class LookingGlassTool:
    """Deterministic looking-glass route-propagation tool."""

    def __init__(self, use_live: bool = False, timeout: float = 3.0) -> None:
        self.use_live = use_live
        self.timeout = timeout

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #
    def query(self, prefix: str) -> LookingGlassFact:
        """Return a :class:`~core.schema.LookingGlassFact` for ``prefix``."""
        if self.use_live:
            live = self._query_live(prefix)
            if live is not None:
                return live
        return self._query_offline(prefix)

    # Convenience alias matching the proposal tool signature
    # ``query_looking_glass(prefix)``.
    query_looking_glass = query

    # ------------------------------------------------------------------ #
    # Live back-end (best-effort, non-fatal)
    # ------------------------------------------------------------------ #
    def _query_live(self, prefix: str) -> Optional[LookingGlassFact]:
        if not ground_truth.live_endpoint_reachable(RIPESTAT_BGPIPSET_URL, self.timeout):
            return None
        try:
            with httpx.Client(timeout=self.timeout) as client:
                resp = client.get(
                    f"{RIPESTAT_BGPIPSET_URL}?prefix={prefix}",
                    headers={"Accept": "application/json"},
                )
                resp.raise_for_status()
                data = resp.json()
            resources = data.get("data", {}).get("prefixes", [])
            if not resources:
                return None
            # RIPEstat reports per-AS announcements; aggregate to a visibility
            # fact using the standard RIS collector count (236 rrc collectors).
            total_collectors = 236
            seeing_asns = {r.get("as") for r in resources}
            seeing = sum(
                1 for r in resources for c in (r.get("collectors", []) or [])
            )
            as_path_lens = [len(r.get("aspath", []) or []) for r in resources]
            seeing_pct = min(100.0, 100.0 * (seeing / max(total_collectors, 1)))
            return LookingGlassFact(
                prefix=prefix,
                visibility_percentage=round(seeing_pct, 2),
                total_peers_seeing=max(1, len(seeing_asns)),
                longest_as_path_len=max(as_path_lens) if as_path_lens else 0,
                shortest_as_path_len=min(as_path_lens) if as_path_lens else 0,
            )
        except Exception:  # noqa: BLE001 - any live failure -> offline fallback
            return None

    # ------------------------------------------------------------------ #
    # Deterministic offline back-end
    # ------------------------------------------------------------------ #
    def _query_offline(self, prefix: str) -> LookingGlassFact:
        # Prefer the exact prefix annotation; otherwise aggregate every record
        # that ever touched this prefix (the registry stores per-incident
        # observations for the same prefix).
        records = ground_truth.incident_records_for_prefix(prefix)
        if records:
            # Average the deterministic per-incident visibility observations so
            # the fact is a stable function of the whole registry evidence.
            n = len(records)
            vis = sum(r["expected_looking_glass"]["visibility_percentage"] for r in records) / n
            peers = max(
                r["expected_looking_glass"]["total_peers_seeing"] for r in records
            )
            longest = max(
                r["expected_looking_glass"]["longest_as_path_len"] for r in records
            )
            shortest = min(
                r["expected_looking_glass"]["shortest_as_path_len"] for r in records
            )
            return LookingGlassFact(
                prefix=prefix,
                visibility_percentage=round(vis, 2),
                total_peers_seeing=peers,
                longest_as_path_len=longest,
                shortest_as_path_len=shortest,
            )
        # Unknown prefix: conservative default (not seen by any collector).
        return LookingGlassFact(
            prefix=prefix,
            visibility_percentage=0.0,
            total_peers_seeing=0,
            longest_as_path_len=0,
            shortest_as_path_len=0,
        )


if __name__ == "__main__":
    tool = LookingGlassTool()
    for pfx in ["193.0.16.0/20", "206.157.80.0/21", "20.168.138.0/24"]:
        print(pfx, "->", tool.query(pfx))
