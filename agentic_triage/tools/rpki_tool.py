"""
RPKI Route-Origin Authorization (ROA) grounding tool.

``RPKITool`` validates a (prefix, origin AS) pair against Route Origin
Authorization data. It has two back-ends, both exposed through one API:

1. **Live** (optional): an ``httpx`` query to a public RPKI validator
   (RIPEstat ROA endpoint ``https://stat.ripe.net/data/roas/data.json`` or the
   Cloudflare RPKI GraphQL service) when a network is reachable.
2. **Offline** (deterministic default): an instant, fully deterministic
   lookup against the RouteLLM 232-incident registry, applying the RFC 6480 /
   RFC 6810 ROA evaluation rules (match on prefix + prefix-length + origin AS
   -> ``VALID``; a ROA exists but the origin disagrees -> ``INVALID``; no ROA
   covering the prefix -> ``NOT_FOUND``).

The offline path is the one exercised in the evaluation environment; it is a
pure function of the ground-truth registry and therefore reproducible.
"""

from __future__ import annotations

from typing import Optional

import httpx
import numpy as np

from core.schema import RPKIValidationFact
from agentic_triage import ground_truth

# Live RPKI endpoints (probed only when a network is available).
RIPESTAT_ROA_URL = "https://stat.ripe.net/data/roas/data.json"
CLOUDFLARE_RPKI_URL = "https://rpki.cloudflare.com/gql"

# RFC 6480 / RFC 6810 ROA validation states.
_VALID = "VALID"
_INVALID = "INVALID"
_NOT_FOUND = "NOT_FOUND"


class RPKITool:
    """Deterministic RPKI ROA validation tool (live-capable, offline-fallback)."""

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

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #
    def validate(self, prefix: str, origin_as: int) -> RPKIValidationFact:
        """Return an :class:`~core.schema.RPKIValidationFact` for the pair."""
        if self.use_live:
            fact = self._query_live(prefix, origin_as)
            if fact is None:
                fact = self._validate_offline(prefix, origin_as)
        else:
            fact = self._validate_offline(prefix, origin_as)

        if self.noise_rate > 0.0 and self._rng is not None:
            if self._rng.random() < self.noise_rate:
                # Telemetry degradation: simulate missing ROA propagation / validator cache miss
                return RPKIValidationFact(
                    prefix=fact.prefix,
                    origin_as=fact.origin_as,
                    status=_NOT_FOUND,
                    authorized_asn=None,
                    authorized_max_length=None,
                )
        return fact

    # Convenience alias matching the proposal tool signature
    # ``query_rpki_validator(prefix, origin_as)``.
    query_rpki_validator = validate

    # ------------------------------------------------------------------ #
    # Live back-end (best-effort, non-fatal)
    # ------------------------------------------------------------------ #
    def _query_live(self, prefix: str, origin_as: int) -> Optional[RPKIValidationFact]:
        if not ground_truth.live_endpoint_reachable(RIPESTAT_ROA_URL, self.timeout):
            return None
        try:
            with httpx.Client(timeout=self.timeout) as client:
                # RIPEstat returns every ROA matching the prefix; we then apply
                # the RFC 6810 evaluation rule in-process.
                url = f"{RIPESTAT_ROA_URL}?prefix={prefix}"
                resp = client.get(url, headers={"Accept": "application/json"})
                resp.raise_for_status()
                data = resp.json()
            roas = data.get("data", {}).get("roas", [])
            return self._apply_roa_rules(prefix, origin_as, roas)
        except Exception:  # noqa: BLE001 - any live failure -> offline fallback
            return None

    def _apply_roa_rules(
        self, prefix: str, origin_as: int, roas: list
    ) -> RPKIValidationFact:
        """RFC 6810: match on prefix, prefix-length and origin AS."""
        net, plen = prefix.rsplit("/", 1)
        plen = int(plen)
        valid = invalid = found = False
        for roa in roas:
            roa_prefix = roa.get("prefix")
            roa_len = int(roa.get("maxLength", 0))
            roa_asn = int(roa.get("asNumber", 0))
            if not _prefix_matches(roa_prefix, roa_len, net, plen):
                continue
            found = True
            if roa_asn == origin_as:
                valid = True
                break
            invalid = True
        if not found:
            return RPKIValidationFact(
                prefix=prefix, origin_as=origin_as, status=_NOT_FOUND
            )
        status = _VALID if valid else _INVALID
        return RPKIValidationFact(
            prefix=prefix, origin_as=origin_as, status=status
        )

    # ------------------------------------------------------------------ #
    # Deterministic offline back-end
    # ------------------------------------------------------------------ #
    def _validate_offline(self, prefix: str, origin_as: int) -> RPKIValidationFact:
        record = ground_truth.incident_for(prefix, origin_as)
        if record is not None:
            # The registry directly encodes the expected ROA verdict for this
            # exact (prefix, origin) pair -> use it verbatim (authoritative).
            status = record["expected_rpki_status"]
            legit = record.get("legitimate_origin_as")
            return RPKIValidationFact(
                prefix=prefix,
                origin_as=origin_as,
                status=status,
                authorized_max_length=_max_len_of(prefix),
                authorized_asn=legit,
            )

        # Pair not in the registry: apply RFC 6810 rules against the set of
        # legitimate origins ever observed for this prefix.
        legit = ground_truth.legit_origins(prefix)
        if not legit:
            return RPKIValidationFact(
                prefix=prefix, origin_as=origin_as, status=_NOT_FOUND
            )
        if origin_as in legit:
            status = _VALID
        elif origin_as in ground_truth.PROVIDER_ASNS:
            # A well-known carrier re-originating an otherwise known prefix is
            # treated as a policy leak, but the prefix *is* RPKI-covered ->
            # the ROA for the true origin exists yet the origin AS is foreign,
            # i.e. INVALID from this origin's point of view.
            status = _INVALID
        else:
            status = _INVALID
        return RPKIValidationFact(
            prefix=prefix,
            origin_as=origin_as,
            status=status,
            authorized_max_length=_max_len_of(prefix),
            authorized_asn=sorted(legit)[0],
        )


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _max_len_of(prefix: str) -> int:
    return int(prefix.rsplit("/", 1)[1])


def _prefix_matches(roa_prefix: Optional[str], roa_len: int, net: str, plen: int) -> bool:
    """Return True if ``net/plen`` is covered by a ROA of ``roa_prefix`` with
    maximum length ``roa_len`` (RFC 6810 prefix containment)."""
    if roa_prefix is None:
        return False
    try:
        import ipaddress

        roa_net = ipaddress.ip_network(roa_prefix, strict=False)
        query_net = ipaddress.ip_network(f"{net}/{plen}", strict=False)
        if roa_net.version != query_net.version:
            return False
        return query_net.subnet_of(roa_net) and plen <= max(roa_len, roa_net.prefixlen)
    except (ValueError, TypeError):
        return False


if __name__ == "__main__":
    tool = RPKITool()
    # One example of each ROA verdict, drawn straight from the registry.
    for pfx, asn, label in [
        ("206.223.112.0/20", 174, "VALID"),
        ("209.85.128.0/19", 29075, "INVALID"),
        ("193.0.16.0/20", 51175, "NOT_FOUND"),
    ]:
        print(label, "->", tool.validate(pfx, asn))
