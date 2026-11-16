"""RPKI Route-Origin Authorization (ROA) grounding tool (RFC 6811).

``RPKITool`` validates a ``(prefix, origin_as)`` announcement against Route
Origin Authorization records using genuine RFC 6811 longest/covering-prefix
matching:

1. **Live** (``use_live=True``): queries the RIPEstat RPKI validation REST API
   (``https://stat.ripe.net/data/rpki-validation/data.json``) and raises an
   explicit error on unreachable, HTTP, or malformed responses.
2. **Local dataset evaluation** (``use_live=False``, deterministic default):
   loads standalone, unlabeled ROA records from
   ``benchmarks/routellm_232/roa_table.json`` and evaluates RFC 6811
   prefix-containment and ``maxLength`` rules.

Supports deterministic partial-deployment ROA-dropout injection via
``noise_rate`` / ``roa_dropout_rate`` and ``noise_seed``.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

from agentic_triage.tools import (
    DEFAULT_BENCHMARK_DIR,
    IPNetwork,
    deterministic_rng,
    fetch_live_json,
    is_subnet_of,
    live_endpoint_reachable,
    load_json_cached,
    require_json_dict,
    validate_noise_rate,
)
from core.schema import RPKIValidationFact

RIPESTAT_RPKI_VALIDATION_URL = "https://stat.ripe.net/data/rpki-validation/data.json"
RIPESTAT_ROA_URL = RIPESTAT_RPKI_VALIDATION_URL
CLOUDFLARE_RPKI_URL = "https://rpki.cloudflare.com/gql"
DEFAULT_ROA_PATH = DEFAULT_BENCHMARK_DIR / "roa_table.json"

RPKIStatus = Literal["VALID", "INVALID", "NOT_FOUND"]


@dataclass(frozen=True)
class _ROAEntry:
    raw_prefix: str
    network: IPNetwork
    max_length: int
    asn: int


def _parse_asn(value: Any) -> int:
    text = str(value).strip().upper().removeprefix("AS")
    return int(text)


def _parse_roa_entry(row: Any) -> _ROAEntry | None:
    if not isinstance(row, dict):
        return None
    raw_pfx = row.get("prefix")
    raw_asn = row.get("origin", row.get("asn", row.get("asNumber")))
    if raw_pfx is None or raw_asn is None:
        return None
    try:
        net = ipaddress.ip_network(str(raw_pfx), strict=False)
        asn = _parse_asn(raw_asn)
        raw_max = row.get("max_length")
        if raw_max is None:
            raw_max = row.get("maxLength")
        max_len = (
            max(int(raw_max), net.prefixlen) if raw_max is not None else net.prefixlen
        )
    except (ValueError, TypeError):
        return None
    return _ROAEntry(
        raw_prefix=str(net),
        network=net,
        max_length=max_len,
        asn=asn,
    )


@lru_cache(maxsize=4)
def _load_roa_entries(path: Path) -> tuple[_ROAEntry, ...]:
    raw = load_json_cached(path)
    if not isinstance(raw, list):
        return ()
    entries = [_parse_roa_entry(row) for row in raw]
    return tuple(e for e in entries if e is not None)


class RPKITool:
    """RFC 6811 RPKI ROA validation tool (live API or local dataset evaluation)."""

    def __init__(
        self,
        use_live: bool = False,
        timeout: float = 3.0,
        noise_rate: float = 0.0,
        noise_seed: int | None = None,
        roa_dropout_rate: float | None = None,
        roa_path: str | Path | None = None,
    ) -> None:
        base_noise = validate_noise_rate(noise_rate, "noise_rate")
        if roa_dropout_rate is not None:
            dropout = validate_noise_rate(roa_dropout_rate, "roa_dropout_rate")
            if noise_rate != 0.0 and dropout != base_noise:
                raise ValueError(
                    "Conflicting noise_rate and roa_dropout_rate arguments."
                )
            effective_noise = dropout
        else:
            effective_noise = base_noise

        self.use_live = use_live
        self.timeout = float(timeout)
        self.noise_rate = effective_noise
        self.roa_dropout_rate = effective_noise
        self.noise_seed = noise_seed
        self.roa_path = (
            Path(roa_path).resolve()
            if roa_path is not None
            else DEFAULT_ROA_PATH.resolve()
        )

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #
    def validate(self, prefix: str, origin_as: int) -> RPKIValidationFact:
        """Return an RFC 6811 :class:`~core.schema.RPKIValidationFact`."""
        if self.use_live:
            return self._query_live(prefix, origin_as)
        return self._validate_local(prefix, origin_as)

    query_rpki_validator = validate

    # ------------------------------------------------------------------ #
    # Live back-end (RIPEstat RPKI validation REST API; explicit errors)
    # ------------------------------------------------------------------ #
    def _query_live(self, prefix: str, origin_as: int) -> RPKIValidationFact:
        payload = fetch_live_json(
            RIPESTAT_RPKI_VALIDATION_URL,
            service_name="RPKI",
            params={"resource": str(origin_as), "prefix": prefix},
            timeout=self.timeout,
            reachability_fn=live_endpoint_reachable,
        )
        data = require_json_dict(
            payload.get("data"),
            "Malformed live RPKI payload: missing 'data' object",
        )

        raw_roas = data.get("validating_roas") or data.get("roas") or []
        parsed_roas = self._parse_live_roas(raw_roas)
        if parsed_roas:
            try:
                query_net = ipaddress.ip_network(prefix, strict=False)
            except (ValueError, TypeError):
                return RPKIValidationFact(
                    prefix=prefix,
                    origin_as=origin_as,
                    status="NOT_FOUND",
                )
            return self._evaluate_roas(prefix, origin_as, query_net, parsed_roas)

        raw_status = str(data.get("status", "")).strip().lower()
        if raw_status == "valid":
            status: RPKIStatus = "VALID"
        elif raw_status in {"invalid", "invalid_asn", "invalid_length"}:
            status = "INVALID"
        elif raw_status in {"unknown", "not_found"}:
            status = "NOT_FOUND"
        else:
            raise RuntimeError(
                f"Unrecognized live RPKI validation status: {raw_status!r}"
            )

        if status != "NOT_FOUND" and self._is_query_dropped(prefix, origin_as):
            return RPKIValidationFact(
                prefix=prefix,
                origin_as=origin_as,
                status="NOT_FOUND",
                authorized_max_length=None,
                authorized_asn=None,
            )
        return RPKIValidationFact(
            prefix=prefix,
            origin_as=origin_as,
            status=status,
            authorized_max_length=None,
            authorized_asn=None,
        )

    @staticmethod
    def _parse_live_roas(raw_roas: Any) -> tuple[_ROAEntry, ...]:
        if not isinstance(raw_roas, list):
            return ()
        entries = [_parse_roa_entry(row) for row in raw_roas]
        return tuple(e for e in entries if e is not None)

    # ------------------------------------------------------------------ #
    # Deterministic local dataset back-end (RFC 6811 over roa_table.json)
    # ------------------------------------------------------------------ #
    def _validate_local(self, prefix: str, origin_as: int) -> RPKIValidationFact:
        try:
            query_net = ipaddress.ip_network(prefix, strict=False)
        except (ValueError, TypeError):
            return RPKIValidationFact(
                prefix=prefix,
                origin_as=origin_as,
                status="NOT_FOUND",
                authorized_max_length=None,
                authorized_asn=None,
            )

        if self.noise_rate >= 1.0:
            return RPKIValidationFact(
                prefix=prefix,
                origin_as=origin_as,
                status="NOT_FOUND",
                authorized_max_length=None,
                authorized_asn=None,
            )

        entries = _load_roa_entries(self.roa_path)
        return self._evaluate_roas(prefix, origin_as, query_net, entries)

    def _evaluate_roas(
        self,
        prefix: str,
        origin_as: int,
        query_net: IPNetwork,
        entries: Sequence[_ROAEntry],
    ) -> RPKIValidationFact:
        if self.noise_rate >= 1.0:
            return RPKIValidationFact(
                prefix=prefix,
                origin_as=origin_as,
                status="NOT_FOUND",
                authorized_max_length=None,
                authorized_asn=None,
            )

        covering: list[_ROAEntry] = []
        for entry in entries:
            if not is_subnet_of(query_net, entry.network):
                continue
            if self.noise_rate > 0.0 and self._is_roa_dropped(entry):
                continue
            covering.append(entry)

        if not covering:
            return RPKIValidationFact(
                prefix=prefix,
                origin_as=origin_as,
                status="NOT_FOUND",
                authorized_max_length=None,
                authorized_asn=None,
            )

        # Longest covering prefix first; deterministic tie-break on (asn, max_length).
        covering.sort(key=lambda e: (-e.network.prefixlen, e.asn, e.max_length))

        for entry in covering:
            if entry.asn == origin_as and query_net.prefixlen <= entry.max_length:
                return RPKIValidationFact(
                    prefix=prefix,
                    origin_as=origin_as,
                    status="VALID",
                    authorized_max_length=entry.max_length,
                    authorized_asn=entry.asn,
                )

        # Prefer a covering ROA matching origin_as (maxLength failure) if present,
        # otherwise report the most-specific covering ROA.
        same_origin = [e for e in covering if e.asn == origin_as]
        representative = same_origin[0] if same_origin else covering[0]
        return RPKIValidationFact(
            prefix=prefix,
            origin_as=origin_as,
            status="INVALID",
            authorized_max_length=representative.max_length,
            authorized_asn=representative.asn,
        )

    def _is_roa_dropped(self, entry: _ROAEntry) -> bool:
        if self.noise_rate <= 0.0:
            return False
        if self.noise_rate >= 1.0:
            return True
        rng = deterministic_rng(
            self.noise_seed,
            "rpki_roa_drop",
            entry.raw_prefix,
            entry.max_length,
            entry.asn,
        )
        return rng.random() < self.noise_rate

    def _is_query_dropped(self, prefix: str, origin_as: int) -> bool:
        if self.noise_rate <= 0.0:
            return False
        if self.noise_rate >= 1.0:
            return True
        rng = deterministic_rng(
            self.noise_seed,
            "rpki_query_drop",
            prefix,
            origin_as,
        )
        return rng.random() < self.noise_rate


__all__ = [
    "CLOUDFLARE_RPKI_URL",
    "DEFAULT_ROA_PATH",
    "RIPESTAT_ROA_URL",
    "RIPESTAT_RPKI_VALIDATION_URL",
    "RPKITool",
]


if __name__ == "__main__":
    tool = RPKITool()
    for pfx, asn, expected_note in [
        ("142.250.64.0/18", 15169, "VALID"),
        ("209.85.128.0/19", 29075, "INVALID"),
        ("54.240.0.0/18", 16509, "NOT_FOUND"),
    ]:
        print(expected_note, "->", tool.validate(pfx, asn))
