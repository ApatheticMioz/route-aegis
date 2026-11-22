"""
Batfish digital-twin pre-commit verifier (Phase 3 / self-repair loop).

Implements the invariant verification predicate (proposal Sec. 10.2, Eq. 1)::

    V(C0 ⊕ ΔCk) = ReachabilityPreserved(T_legit)
                  ∧ LoopFree()
                  ∧ Isolates(Path_rogue)

against the topologies in ``benchmarks/topologies`` (Cisco IOS-XR enterprise
edge ``border_cisco.cfg`` and Juniper JunOS tier-2 transit
``transit_juniper.cfg``) using a **true two-tier verification pipeline**:

1. **Tier 1 (L1 Pre-Filter, ``engine="L1-prefilter"``)**:
   Fast syntactic and structural Tier-1 pre-filtering (empty/non-CLI guard,
   vendor-dialect match, balanced braces, IOS-XR ``prefix-set`` / ``as-path-set``
   / ``route-policy`` / ``then`` / ``end-policy`` / ``end-set`` vs. JunOS
   ``policy-options`` / ``policy-statement`` / ``term`` / ``then``, CIDR
   validity, AS-path loop/self-AS guard, and Tier-1 policy pre-filter checks).
   In ``L1+L2`` mode, L1 fast-rejects obvious malformed syntax and empty commands
   before paying JVM Batfish snapshot overhead.

2. **Tier 2 (L2 Authoritative PyBatfish, ``engine="pybatfish"``)**:
   Structurally merges ``CandidateMitigation.configuration_commands`` into the
   baseline topology configuration (deduplicating stanzas and attaching new
   guard policies at the BGP ingress attachment point), initializes a live
   Batfish snapshot on ``127.0.0.1:9996``, checks ``fileParseStatus()``,
   ``initIssues()``, and ``undefinedReferences()``, and evaluates real
   ``pybatfish.datamodel.BgpRoute`` announcements via
   ``bf.q.testRoutePolicies(...)`` for:
     - the rogue/attack route ``(target_prefix, asPath=rogue_as_path)``,
     - the loop test route ``[peer_as, topology_asn]``, and
     - the held-out legitimate prefix set ``legitimate_prefix_sets``.

When L2 is enabled (``mode`` is ``"L2"`` or ``"L1+L2"``), coordinator or
PyBatfish failures NEVER silently fall back to L1 or return ``passed=True``.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import tempfile
import time
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from benchmarks.topologies.loader import TopologyManager
from core.schema import BatfishVerificationResult, CandidateMitigation

# Real PyBatfish coordinator (work-manager V2 endpoint).
BATFISH_HOST = "127.0.0.1"
BATFISH_PORT = 9996

# Bounded self-repair budget (proposal Sec. 10.2).
REPAIR_BUDGET = 3

# Deterministic attacker ASN used when a candidate does not name one.
DEFAULT_ROGUE_AS = 65999

VerificationMode = Literal["L1", "L2", "L1+L2"]

_BASELINE_INBOUND_POLICIES: dict[str, set[str]] = {
    "cisco_iosxr": {"RP-IN-ISP1", "RP-IN-ISP2", "RP-IN-TRANSIT65100"},
    "cisco_ios": {"RM-IN-ISP1", "RM-IN-ISP2"},
    "juniper_junos": {"IMPORT-TRANSIT", "IMPORT-PEERS", "IMPORT-CUSTOMERS"},
}

_BASELINE_OUTBOUND_POLICIES: dict[str, set[str]] = {
    "cisco_iosxr": {"RP-OUT-ISP1", "RP-OUT-ISP2", "RP-OUT-TRANSIT65100"},
    "cisco_ios": {"RM-OUT-ISP1", "RM-OUT-ISP2"},
    "juniper_junos": {"EXPORT-TRANSIT", "EXPORT-PEERS", "EXPORT-CUSTOMERS"},
}


def _is_subnet_of_any(prefix: str, guards: Sequence[str]) -> bool:
    """Return True when ``prefix`` is a subnet of (or equal to) any guard CIDR."""
    try:
        net = ipaddress.ip_network(prefix, strict=False)
    except ValueError:
        return False
    for g in guards:
        try:
            gnet = ipaddress.ip_network(g, strict=False)
            if (
                isinstance(net, ipaddress.IPv4Network)
                and isinstance(gnet, ipaddress.IPv4Network)
                and net.subnet_of(gnet)
            ) or (
                isinstance(net, ipaddress.IPv6Network)
                and isinstance(gnet, ipaddress.IPv6Network)
                and net.subnet_of(gnet)
            ):
                return True
        except ValueError:
            continue
    return False


def _build_incident_legit_routes(
    rogue_prefix: str,
    topo: dict[str, Any],
    rogue_asn: int,
    rogue_as_path: Sequence[int],
) -> list[tuple[str, list[int], str]]:
    """Build 2 incident-scoped legitimate BGP announcements for V(C0 + delta_C).

    1. ``incident_same_prefix_legit``: same ``target_prefix`` on a clean,
       non-rogue AS-PATH ``[alt_peer_as, clean_origin_as]`` avoiding ``topo_asn``,
       ``rogue_asn``, and every ASN on ``rogue_as_path`` — fails prefix-only drops.
    2. ``incident_adjacent_or_sub_legit``: a ``/25`` sub-allocation when
       ``prefixlen < 24`` or the covering ``/22`` supernet when ``prefixlen >= 24``,
       catching overly broad ``le 32`` / ``orlonger`` / wrong-mask filters.
    """
    if not rogue_prefix or rogue_prefix == "0.0.0.0/0":
        return []
    try:
        net = ipaddress.ip_network(rogue_prefix, strict=False)
    except ValueError:
        return []
    if net.prefixlen == 0:
        return []

    topo_asn = int(topo["asn"])
    banned_asns = {topo_asn, int(rogue_asn), *(int(a) for a in rogue_as_path)}
    clean_origin_as = next(
        (a for a in (64512, 64513, 64514, 65400, 64520) if a not in banned_asns),
        64512,
    )
    topo_neighbors = [int(a) for a in topo.get("bgp", {}).get("neighbor_asns", [])]
    alt_peer_as = next(
        (
            a
            for a in (*reversed(topo_neighbors), 64515, 64516, 64517, 64518)
            if a not in banned_asns and a != clean_origin_as
        ),
        64515,
    )
    clean_path = [alt_peer_as, clean_origin_as]
    routes: list[tuple[str, list[int], str]] = [
        (str(net), list(clean_path), "incident_same_prefix_legit")
    ]
    if net.prefixlen < 24:
        adj_net = next(net.subnets(new_prefix=25))
    else:
        adj_net = net.supernet(new_prefix=22)
    routes.append((str(adj_net), list(clean_path), "incident_adjacent_or_sub_legit"))
    return routes


def _splice_iosxr_guard(
    merged_text: str, base_policy: str, guard_names: list[str]
) -> str:
    """Wrap ``base_policy`` body in ``if apply <guards> then ... else drop endif``."""
    pat = re.compile(
        rf"^(?P<hdr>[ \t]*route-policy\s+{re.escape(base_policy)}\s*\n)"
        rf"(?P<body>.*?)"
        rf"(?P<ftr>^[ \t]*end-policy\b)",
        re.MULTILINE | re.DOTALL,
    )
    m = pat.search(merged_text)
    if not m:
        return merged_text
    body = m.group("body").rstrip("\n")
    indented = "\n".join(("  " + ln if ln.strip() else ln) for ln in body.splitlines())
    guard_cond = " and ".join(f"apply {g}" for g in guard_names)
    wrapped = (
        f"{m.group('hdr')}"
        f"  if {guard_cond} then\n"
        f"{indented}\n"
        f"  else\n"
        f"    drop\n"
        f"  endif\n"
        f"{m.group('ftr')}"
    )
    return merged_text[: m.start()] + wrapped + merged_text[m.end() :]


def _junos_spliced_import_policies(
    merged_text: str,
    guard_names: list[str],
) -> list[str]:
    """Return the synthesized ``~BGP_PEER_IMPORT_POLICY:default:<ip>/32~`` names
    for every neighbor whose ``import`` chain was spliced with any of
    ``guard_names`` (a JunOS guard policy prepended ahead of the baseline
    ``IMPORT-*`` statement). The order follows the ``protocols`` block
    (Transit group before Peers before Customers in the tier-2 transit
    fixture), so callers prepend the primary victim anchor to keep
    trace-excerpt ordering stable. Returns an empty list when the candidate
    carries no guard splice (the anchor-only fallback is the caller's job).
    """
    prot_span = _find_top_level_block(merged_text, "protocols")
    if prot_span is None:
        return []
    prot_body = merged_text[prot_span[1] : prot_span[2] - 1]
    # Iterate neighbor blocks with brace-balancing (a neighbor block may nest
    # ``bgp { ... }`` under ``protocols { ... }``); a neighbor is spliced when
    # its ``import`` list contains any of ``guard_names``.
    out: list[str] = []
    for m in re.finditer(r"^\s*neighbor\s+([\d.]+)\s*\{", prot_body, re.MULTILINE):
        depth = 1
        pos = m.end()
        while pos < len(prot_body) and depth:
            ch = prot_body[pos]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            pos += 1
        body = prot_body[m.end() : pos - 1]
        imp = re.search(r"\bimport\s+(.*?)\s*;", body)
        if not imp:
            continue
        raw = imp.group(1).replace("[", " ").replace("]", " ")
        toks = raw.split()
        if any(g in toks for g in guard_names):
            ip = m.group(1)
            pname = f"~BGP_PEER_IMPORT_POLICY:default:{ip}/32~"
            if pname not in out:
                out.append(pname)
    return out


class ConfigSyntaxError(ValueError):
    """Raised when a configuration (or candidate delta) is syntactically invalid."""

    def __init__(self, message: str, line_no: int | None = None) -> None:
        self.line_no = line_no
        super().__init__(message)


# --------------------------------------------------------------------------- #
# Parsed-policy model (vendor-neutral, used by L1)
# --------------------------------------------------------------------------- #
@dataclass
class PrefixEntry:
    base: str
    length: int
    le: int | None = None
    gt: int | None = None
    exact: bool = False
    orlonger: bool = False
    eq: int | None = None

    def matches(self, prefix: str) -> bool:
        try:
            net = ipaddress.ip_network(prefix, strict=False)
            base_net = ipaddress.ip_network(self.base, strict=False)
        except (ValueError, TypeError):
            return False
        is_sub = (
            isinstance(net, ipaddress.IPv4Network)
            and isinstance(base_net, ipaddress.IPv4Network)
            and net.subnet_of(base_net)
        ) or (
            isinstance(net, ipaddress.IPv6Network)
            and isinstance(base_net, ipaddress.IPv6Network)
            and net.subnet_of(base_net)
        )
        if not is_sub:
            return False
        if self.exact:
            return net.prefixlen == self.length
        if self.orlonger:
            return net.prefixlen >= self.length
        if self.eq is not None:
            return net.prefixlen == self.eq
        if self.le is None and self.gt is None:
            # Bare CIDR in IOS-XR prefix-set / JunOS prefix-list defaults to exact.
            return net.prefixlen == self.length
        lo = max(self.length, base_net.prefixlen)
        hi = self.le if self.le is not None else (128 if net.version == 6 else 32)
        if net.prefixlen < lo or net.prefixlen > hi:
            return False
        return not (self.gt is not None and net.prefixlen < self.gt)


@dataclass
class AsPathPattern:
    raw: str

    def _tokens(self) -> list[str]:
        return [t for t in self.raw.split() if t]

    def matches(self, as_path: Sequence[int]) -> bool:
        path_str = " ".join(str(a) for a in as_path)
        ios_path_str = "_" + "_".join(str(a) for a in as_path) + "_" if as_path else ""
        if self.raw.startswith("originates-from:"):
            target = self.raw.split(":", 1)[1].strip()
            return bool(as_path) and str(as_path[-1]) == target
        if self.raw.startswith("passes-through:"):
            target = self.raw.split(":", 1)[1].strip()
            return target in [str(a) for a in as_path]
        is_regex = any(
            c in self.raw
            for c in ("\\", "(", ")", "|", "^", "$", "[", "]", ".", "*", "+", "?", "_")
        )
        if is_regex:
            try:
                if "_" in self.raw and ios_path_str:
                    return re.search(self.raw, ios_path_str) is not None
                return re.search(self.raw, path_str) is not None
            except re.error:
                return False
        tokens = self._tokens()
        if not tokens:
            return False
        as_strs = [str(a) for a in as_path]
        if len(tokens) > len(as_strs):
            return False
        for i in range(len(as_strs) - len(tokens) + 1):
            if as_strs[i : i + len(tokens)] == tokens:
                return True
        return False


@dataclass
class RuleEntry:
    """One ordered policy rule (IOS-XR RPL branch / IOS entry / JunOS term)."""

    action: str  # "permit" | "deny" | "accept" | "reject" | "pass" | "drop"
    number: int = 0
    prefix_filters: list[PrefixEntry] = field(default_factory=list)
    aspath_filters: list[AsPathPattern] = field(default_factory=list)
    community_filters: list[str] = field(default_factory=list)
    raw_prefix_lists: list[str] = field(default_factory=list)
    raw_as_paths: list[str] = field(default_factory=list)
    raw_communities: list[str] = field(default_factory=list)
    requires_all_clauses: bool = True

    def matches(
        self, prefix: str, as_path: Sequence[int], communities: Sequence[str]
    ) -> bool:
        if self.prefix_filters and not any(
            p.matches(prefix) for p in self.prefix_filters
        ):
            return False
        if self.aspath_filters and not any(
            a.matches(as_path) for a in self.aspath_filters
        ):
            return False
        if self.community_filters:
            route_comm = set(communities)
            if not any(
                any(c in route_comm for c in cf.split())
                for cf in self.community_filters
            ):
                return False
        return True


def parse_prefix_entry(spec: str) -> PrefixEntry:
    """Parse a prefix-set / prefix-list / route-filter spec into a ``PrefixEntry``."""
    spec = spec.strip().rstrip(",;").strip()
    if not spec:
        raise ConfigSyntaxError(f"empty prefix-list spec: {spec!r}")
    exact = spec.endswith(" exact")
    orlonger = spec.endswith(" orlonger")
    tokens = spec.replace(",", " ").split()
    base = tokens[0]
    if not re.fullmatch(r"[0-9a-fA-F.:]+/\d+", base):
        raise ConfigSyntaxError(f"invalid CIDR in prefix spec: {base!r}")
    try:
        net = ipaddress.ip_network(base, strict=False)
    except (ValueError, TypeError) as exc:
        raise ConfigSyntaxError(f"malformed CIDR in prefix spec: {base!r}") from exc
    length = net.prefixlen
    if exact or orlonger:
        return PrefixEntry(base=base, length=length, exact=exact, orlonger=orlonger)

    le = gt = eq = None
    i = 1
    while i < len(tokens):
        tok = tokens[i]
        if (
            tok in ("le", "ge", "gt", "eq")
            and i + 1 < len(tokens)
            and tokens[i + 1].isdigit()
        ):
            val = int(tokens[i + 1])
            if tok == "le":
                le = val
            elif tok in ("ge", "gt"):
                gt = val
            elif tok == "eq":
                eq = val
            i += 2
            continue
        i += 1
    return PrefixEntry(base=base, length=length, le=le, gt=gt, eq=eq)


# --------------------------------------------------------------------------- #
# Config parser (for L1 syntactic pre-filtering)
# --------------------------------------------------------------------------- #
_PREFIX_LIST_HDR = re.compile(
    r"^\s*(?:ip\s+)?prefix-list\s+(\S+)\s+(?:permit|deny|match)\s+(.+)$"
)
_ROUTE_MAP_HDR = re.compile(r"^\s*route-map\s+(\S+)\s*$")
_AS_PATH_ACL = re.compile(r"^\s*as-path\s+(\S+)\s+(.+)$")


class ConfigParser:
    """Parses Cisco IOS-XR RPL / classic IOS route-maps and Juniper JunOS
    policy-statements into the vendor-neutral L1 policy model."""

    def __init__(self, vendor: str, config_text: str) -> None:
        self.vendor = vendor
        self.text = config_text
        self.prefix_lists: dict[str, list[PrefixEntry]] = {}
        self.as_path_awls: dict[str, str] = {}
        self.entries: list[RuleEntry] = []
        self._parsed = False

    def parse(self) -> ConfigParser:
        if self._parsed:
            return self
        if self.vendor == "cisco_iosxr":
            self._parse_cisco_xr()
        elif self.vendor == "cisco_ios":
            self._parse_cisco_ios()
        elif self.vendor == "juniper_junos":
            self._parse_junos()
        else:
            raise ConfigSyntaxError(f"unsupported vendor: {self.vendor}")
        self._resolve()
        self._parsed = True
        return self

    # ------------------------------------------------------------------ #
    # Cisco IOS-XR RPL
    # ------------------------------------------------------------------ #
    def _parse_cisco_xr(self) -> None:
        # 1. prefix-set NAME ... end-set
        for m in re.finditer(
            r"^\s*prefix-set\s+(\S+)\s*\n(.*?)^\s*end-set\b",
            self.text,
            re.MULTILINE | re.DOTALL,
        ):
            name = m.group(1)
            plist: list[PrefixEntry] = []
            for raw_line in m.group(2).splitlines():
                line = raw_line.strip().rstrip(",").strip()
                if not line or line.startswith(("!", "#")):
                    continue
                plist.append(parse_prefix_entry(line))
            self.prefix_lists[name] = plist

        # 2. as-path-set NAME ... end-set
        for m in re.finditer(
            r"^\s*as-path-set\s+(\S+)\s*\n(.*?)^\s*end-set\b",
            self.text,
            re.MULTILINE | re.DOTALL,
        ):
            name = m.group(1)
            patterns: list[str] = []
            for raw_line in m.group(2).splitlines():
                line = raw_line.strip().rstrip(",").strip()
                if not line or line.startswith("!"):
                    continue
                om = re.match(r"originates-from\s+['\"]([^'\"]+)['\"]", line)
                pm = re.match(r"passes-through\s+['\"]([^'\"]+)['\"]", line)
                rm = re.match(r"(?:ios-regex|dfa-regex)\s+['\"]([^'\"]+)['\"]", line)
                if om:
                    patterns.append(f"originates-from:{om.group(1)}")
                elif pm:
                    patterns.append(f"passes-through:{pm.group(1)}")
                elif rm:
                    patterns.append(rm.group(1))
            if patterns:
                self.as_path_awls[name] = patterns[0]

        # 3. route-policy NAME ... end-policy (if / elseif / else)
        rp_matches = list(
            re.finditer(
                r"^\s*route-policy\s+(\S+)\s*\n(.*?)^\s*end-policy\b",
                self.text,
                re.MULTILINE | re.DOTALL,
            )
        )
        if rp_matches:
            for m in rp_matches:
                body = m.group(2)
                self._parse_xr_policy_body(body)
        elif "route-map" in self.text:
            self._parse_cisco_ios()

    def _parse_xr_policy_body(self, body: str) -> None:
        lines = [
            ln.strip()
            for ln in body.splitlines()
            if ln.strip() and not ln.strip().startswith("!")
        ]
        idx = 0
        while idx < len(lines):
            ln = lines[idx]
            if ln.startswith(("if ", "elseif ")):
                cond = ln.split(" ", 1)[1]
                if " then" in cond:
                    cond = cond.rsplit(" then", 1)[0].strip()
                actions: list[str] = []
                idx += 1
                while idx < len(lines) and not lines[idx].startswith(
                    ("elseif ", "else", "endif")
                ):
                    actions.append(lines[idx])
                    idx += 1
                act = "permit"
                for a in actions:
                    if a in ("drop", "reject"):
                        act = "deny"
                        break
                    if a in ("pass", "done", "accept"):
                        act = "permit"
                entry = RuleEntry(action=act)
                for pm in re.finditer(r"destination\s+in\s+(\S+)", cond):
                    pname = pm.group(1).strip("()")
                    if re.fullmatch(r"[0-9a-fA-F.:]+/\d+", pname):
                        entry.prefix_filters.append(parse_prefix_entry(pname))
                    else:
                        entry.raw_prefix_lists.append(pname)
                for am in re.finditer(r"as-path\s+in\s+(\S+)", cond):
                    entry.raw_as_paths.append(am.group(1).strip("()"))
                om = re.search(r"as-path\s+originates-from\s+['\"]([^'\"]+)['\"]", cond)
                if om:
                    entry.aspath_filters.append(
                        AsPathPattern(f"originates-from:{om.group(1)}")
                    )
                pm_pt = re.search(
                    r"as-path\s+passes-through\s+['\"]([^'\"]+)['\"]", cond
                )
                if pm_pt:
                    entry.aspath_filters.append(
                        AsPathPattern(f"passes-through:{pm_pt.group(1)}")
                    )
                self.entries.append(entry)
                continue
            if ln == "else":
                idx += 1
                act = "permit"
                while idx < len(lines) and lines[idx] != "endif":
                    if lines[idx] in ("drop", "reject"):
                        act = "deny"
                    idx += 1
                self.entries.append(RuleEntry(action=act))
            elif ln in ("pass", "done"):
                self.entries.append(RuleEntry(action="permit"))
            elif ln == "drop":
                self.entries.append(RuleEntry(action="deny"))
            idx += 1

    # ------------------------------------------------------------------ #
    # Classic Cisco IOS
    # ------------------------------------------------------------------ #
    def _parse_cisco_ios(self) -> None:
        lines = self.text.splitlines()
        n = len(lines)
        i = 0
        current: RuleEntry | None = None

        def is_boundary(line_text: str) -> bool:
            s = line_text.strip()
            return bool(
                _ROUTE_MAP_HDR.match(line_text)
                or _PREFIX_LIST_HDR.match(line_text)
                or _AS_PATH_ACL.match(line_text)
                or s.startswith(("router ", "interface "))
                or s == "end"
            )

        while i < n:
            raw = lines[i]
            line = raw.strip()
            if not line or line.startswith(("!", "%")):
                i += 1
                continue

            acl_m = _AS_PATH_ACL.match(raw)
            if acl_m:
                self.as_path_awls[acl_m.group(1)] = acl_m.group(2).strip()
                current = None
                i += 1
                continue

            pl_m = _PREFIX_LIST_HDR.match(raw)
            if pl_m:
                self.prefix_lists.setdefault(pl_m.group(1), []).append(
                    parse_prefix_entry(pl_m.group(2))
                )
                current = None
                i += 1
                continue

            hdr_m = _ROUTE_MAP_HDR.match(raw)
            if hdr_m:
                current = None
                i += 1
                continue

            em = re.match(r"^\s*(permit|deny)\s+(\d+)?\s*(.*)$", line)
            if em:
                action = em.group(1)
                num = int(em.group(2)) if em.group(2) else 0
                rest = em.group(3)
                entry = RuleEntry(action=action, number=num)
                self._consume_match(rest, entry)
                self.entries.append(entry)
                current = entry
                i += 1
                while i < n:
                    nxt = lines[i].strip()
                    if not nxt or nxt.startswith(("!", "%")) or is_boundary(lines[i]):
                        break
                    if nxt.startswith("match"):
                        self._consume_match(nxt, current)
                        i += 1
                    elif nxt.startswith(("set ", "description")):
                        i += 1
                    else:
                        break
                continue
            i += 1

    def _consume_match(self, clause: str, entry: RuleEntry) -> None:
        clause = clause.strip()
        if clause.startswith(("match address", "match ip address")):
            if "prefix-list" in clause:
                name = clause.split("prefix-list")[-1].split()[0]
                entry.raw_prefix_lists.append(name)
        elif clause.startswith("match as-path"):
            name = clause.split("as-path")[-1].split()[0]
            entry.raw_as_paths.append(name)
        elif clause.startswith("match community"):
            name = clause.split("community")[-1].split()[0]
            entry.raw_communities.append(name)

    # ------------------------------------------------------------------ #
    # Juniper JunOS
    # ------------------------------------------------------------------ #
    def _parse_junos(self) -> None:
        # 1. prefix-list NAME { ... } and route-filter-list NAME { ... }
        for m in re.finditer(
            r"(?:route-filter-list|prefix-list)\s+(\S+)\s*\{([^}]*)\}",
            self.text,
            re.DOTALL,
        ):
            name = m.group(1).strip("; ")
            entries: list[PrefixEntry] = []
            for line in m.group(2).splitlines():
                line = line.strip().rstrip(";").strip()
                if line and not line.startswith("#") and not line.startswith("/*"):
                    entries.append(parse_prefix_entry(line))
            self.prefix_lists[name] = entries

        # 2. Named as-path definitions: as-path NAME "regex";
        for m in re.finditer(
            r"^\s*as-path\s+(\S+)\s+\"([^\"]+)\"\s*;", self.text, re.MULTILINE
        ):
            self.as_path_awls[m.group(1)] = m.group(2)

        # 3. policy-statement NAME { ... }
        for m in re.finditer(r"policy-statement\s+(\S+)\s*\{", self.text):
            block = _extract_brace_body(self.text, m.end())
            for term in re.finditer(r"term\s+\S+\s*\{", block):
                tblock = _extract_brace_body(block, term.end())
                self.entries.append(self._parse_junos_term(tblock))

    def _parse_junos_term(self, tblock: str) -> RuleEntry:
        then_action = None
        then_m = re.search(r"then\s*\{([^}]*)\}", tblock, re.DOTALL)
        if then_m:
            then_raw = then_m.group(1)
            if "accept" in then_raw or "pass" in then_raw or "next policy" in then_raw:
                then_action = "accept"
            else:
                then_action = "reject"
        elif re.search(r"\bthen\s+reject\b", tblock):
            then_action = "reject"
        elif re.search(r"\bthen\s+(accept|pass|next\s+policy)\b", tblock):
            then_action = "accept"
        action = then_action if then_action is not None else "reject"
        entry = RuleEntry(action=action)

        from_m = re.search(r"from\s*\{([^}]*)\}", tblock, re.DOTALL)
        from_raw = from_m.group(1) if from_m else tblock
        rf_list_m = re.search(
            r"(?:route-filter-list|prefix-list-filter|prefix-list)\s+(\S+)(?:\s+(exact|orlonger))?",
            from_raw,
        )
        if rf_list_m:
            lname = rf_list_m.group(1).strip("; ")
            mod = rf_list_m.group(2)
            if mod and lname in self.prefix_lists:
                for p in self.prefix_lists[lname]:
                    entry.prefix_filters.append(
                        PrefixEntry(
                            base=p.base,
                            length=p.length,
                            exact=(mod == "exact"),
                            orlonger=(mod == "orlonger"),
                        )
                    )
            else:
                entry.raw_prefix_lists.append(lname)
        for rf_inline in re.finditer(r"route-filter\s+([^;\n]+);", from_raw):
            entry.prefix_filters.append(parse_prefix_entry(rf_inline.group(1)))
        as_pr = re.search(r"as-path\s+path-regexp\s+\"([^\"]*)\"", from_raw)
        if as_pr:
            entry.raw_as_paths.append(as_pr.group(1))
        else:
            as_ref = re.search(r"as-path\s+(\S+)\s*;", from_raw)
            if as_ref:
                entry.raw_as_paths.append(as_ref.group(1))
        return entry

    def _resolve(self) -> None:
        for entry in self.entries:
            for pl_name in entry.raw_prefix_lists:
                entry.prefix_filters.extend(self.prefix_lists.get(pl_name, []))
            for ap in entry.raw_as_paths:
                resolved = self.as_path_awls.get(ap, ap)
                entry.aspath_filters.append(AsPathPattern(resolved))
            for c in entry.raw_communities:
                entry.community_filters.append(c)


# --------------------------------------------------------------------------- #
# Syntax validation (L1 Pre-Filter)
# --------------------------------------------------------------------------- #
def _extract_brace_body(text: str, start_after_open: int) -> str:
    depth = 1
    pos = start_after_open
    while pos < len(text) and depth > 0:
        if text[pos] == "{":
            depth += 1
        elif text[pos] == "}":
            depth -= 1
        pos += 1
    if depth != 0:
        return text[start_after_open:]
    return text[start_after_open : pos - 1]


def validate_syntax(vendor: str, config_text: str) -> list[str]:
    """Fast L1 structural/syntax check. Returns list of syntax errors (empty == valid)."""
    errors: list[str] = []
    if not config_text or not config_text.strip():
        return ["empty configuration commands"]

    if vendor == "juniper_junos":
        if re.search(
            r"^\s*(?:route-policy|end-policy|prefix-set|end-set|route-map)\b",
            config_text,
            re.MULTILINE,
        ):
            errors.append(
                "Cisco IOS/IOS-XR policy keywords used in Juniper JunOS configuration"
            )
        depth = 0
        for idx, ch in enumerate(config_text):
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth < 0:
                    errors.append(f"unbalanced '}}' at offset {idx}")
                    break
        if depth != 0:
            errors.append("unbalanced '{' in JunOS configuration")
        if "or-longer" in config_text:
            errors.append("invalid JunOS qualifier 'or-longer' (must be 'orlonger')")
        if (
            "policy-statement" not in config_text
            and "policy-options" not in config_text
        ):
            errors.append(
                "JunOS delta must declare 'policy-options' / 'policy-statement'"
            )
        if "policy-statement" in config_text and not re.search(
            r"\bthen\b", config_text
        ):
            errors.append("policy-statement present but no 'then' action clause")
        # Check every term has a 'then' clause (brace-scoped, not greedy across terms).
        for m in re.finditer(r"term\s+\S+\s*\{", config_text):
            tbody = _extract_brace_body(config_text, m.end())
            if not re.search(r"\bthen\b", tbody):
                errors.append("term without a 'then' action clause")
                break
        # Validate CIDRs inside route-filter / prefix-list / route-filter-list
        for m in re.finditer(r"route-filter\s+([^;\n]+);", config_text):
            clause = m.group(1).strip()
            parts = clause.split()
            if parts:
                _validate_cidr_token(parts[0], errors)
            if len(parts) < 2 or parts[1] not in (
                "exact",
                "orlonger",
                "longer",
                "upto",
                "prefix-length-range",
                "through",
            ):
                errors.append(
                    f"route-filter '{clause}' missing valid JunOS match modifier (exact/orlonger/upto/longer)"
                )
        for m in re.finditer(
            r"(?:prefix-list|route-filter-list)\s+\S+\s*\{([^}]*)\}",
            config_text,
            re.DOTALL,
        ):
            for ln in m.group(1).splitlines():
                s = ln.strip().rstrip(";").strip()
                if not s or s.startswith("#"):
                    continue
                _validate_cidr_token(s.split()[0], errors)
        return errors

    if vendor == "cisco_iosxr":
        stripped = re.sub(r"'[^']*'|\"[^\"]*\"", "", config_text)
        if "{" in stripped or "}" in stripped or "policy-statement" in stripped:
            errors.append(
                "JunOS brace/policy-statement syntax used in Cisco IOS-XR configuration"
            )
        if re.search(
            r"^\s*(?:route-map|ip\s+prefix-list)\b", config_text, re.MULTILINE
        ):
            errors.append(
                "classic Cisco IOS 'route-map'/'ip prefix-list' is invalid on IOS-XR (use 'route-policy'/'prefix-set')"
            )
        if "or-longer" in config_text:
            errors.append("invalid qualifier 'or-longer' in Cisco IOS-XR configuration")

        has_rpl_obj = bool(
            re.search(
                r"^\s*(?:route-policy|prefix-set|as-path-set|community-set)\b",
                config_text,
                re.MULTILINE,
            )
        )
        if not has_rpl_obj:
            errors.append(
                "Cisco IOS-XR delta contains no 'route-policy', 'prefix-set', 'as-path-set', or 'community-set'"
            )

        # Balanced route-policy / end-policy and *-set / end-set
        # Ignore neighbor attachment statements (`route-policy NAME in` / `out`) inside `router bgp`.
        n_rp = len(
            re.findall(
                r"^\s*route-policy\s+(?!\S+\s+(?:in|out)\b)\S+(?:\s*\([^)]*\))?\s*$",
                config_text,
                re.MULTILINE,
            )
        )
        n_endp = len(re.findall(r"^\s*end-policy\b", config_text, re.MULTILINE))
        if n_rp != n_endp:
            errors.append(
                f"unbalanced route-policy/end-policy ({n_rp} route-policy vs {n_endp} end-policy)"
            )

        n_sets = len(
            re.findall(
                r"^\s*(?:prefix-set|as-path-set|community-set)\s+\S+",
                config_text,
                re.MULTILINE,
            )
        )
        n_ends = len(re.findall(r"^\s*end-set\b", config_text, re.MULTILINE))
        if n_sets != n_ends:
            errors.append(
                f"unbalanced *-set/end-set ({n_sets} sets vs {n_ends} end-set)"
            )

        # Check every `if` inside route-policy has `then` and balanced `endif`
        for m in re.finditer(
            r"^\s*route-policy\s+(\S+)\s*\n(.*?)(?:^\s*end-policy\b|\Z)",
            config_text,
            re.MULTILINE | re.DOTALL,
        ):
            rp_name = m.group(1)
            body = m.group(2)
            n_if = len(re.findall(r"^\s*if\b", body, re.MULTILINE))
            n_endif = len(re.findall(r"^\s*endif\b", body, re.MULTILINE))
            if n_if != n_endif:
                errors.append(
                    f"route-policy {rp_name}: unbalanced if/endif ({n_if} if vs {n_endif} endif)"
                )
            for ln in body.splitlines():
                s = ln.strip()
                if s.startswith(("if ", "elseif ")) and not re.search(r"\bthen\b", s):
                    errors.append(
                        f"route-policy {rp_name}: missing 'then' in conditional '{s}'"
                    )
            if not re.search(r"\b(drop|pass|done|apply|set)\b", body):
                errors.append(
                    f"route-policy {rp_name}: no action statement (drop/pass/done)"
                )

        # Validate prefix-set entries & forbid JunOS 'exact' keyword inside IOS-XR prefix-set
        for m in re.finditer(
            r"^\s*prefix-set\s+(\S+)\s*\n(.*?)(?:^\s*end-set\b|\Z)",
            config_text,
            re.MULTILINE | re.DOTALL,
        ):
            ps_name = m.group(1)
            for raw_ln in m.group(2).splitlines():
                s = raw_ln.strip().rstrip(",").strip()
                if not s or s.startswith("!"):
                    continue
                if re.search(r"\bexact\b", s):
                    errors.append(
                        f"prefix-set {ps_name}: invalid IOS-XR keyword 'exact' in '{s}' (bare CIDR is exact in RPL)"
                    )
                _validate_cidr_token(s.split()[0], errors)
        return errors

    # Classic Cisco IOS
    for i, raw in enumerate(config_text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("!"):
            continue
        pl_m = _PREFIX_LIST_HDR.match(raw)
        if pl_m:
            cidr = pl_m.group(2).split()[0]
            _validate_cidr_token(cidr, errors, line_no=i)
    return errors


def _validate_cidr_token(
    cidr: str, errors: list[str], line_no: int | None = None
) -> None:
    prefix = f"line {line_no}: " if line_no is not None else ""
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except (ValueError, TypeError):
        errors.append(f"{prefix}malformed CIDR in prefix-list '{cidr}'")
        return
    if net.prefixlen > (128 if net.version == 6 else 32):
        errors.append(f"{prefix}prefix length out of range in '{cidr}'")


# --------------------------------------------------------------------------- #
# Loop & policy-cycle detection
# --------------------------------------------------------------------------- #
def _detect_policy_call_cycles(vendor: str, config_text: str) -> list[str]:
    """Detect recursive or mutually cyclic policy calls (``apply`` / ``from policy``)."""
    graph: dict[str, set[str]] = {}
    if vendor in ("cisco_iosxr", "cisco_ios"):
        for m in re.finditer(
            r"^\s*route-policy\s+(\S+)\s*\n(.*?)^\s*end-policy\b",
            config_text,
            re.MULTILINE | re.DOTALL,
        ):
            pname = m.group(1)
            calls = set(re.findall(r"\bapply\s+(\S+)", m.group(2)))
            graph[pname] = calls
    elif vendor == "juniper_junos":
        for m in re.finditer(r"policy-statement\s+(\S+)\s*\{", config_text):
            pname = m.group(1)
            body = _extract_brace_body(config_text, m.end())
            calls = set(re.findall(r"\bpolicy\s+([A-Za-z0-9_.\-]+)", body))
            calls.discard("next")
            graph[pname] = calls

    cycles: list[str] = []
    visiting: set[str] = set()
    visited: set[str] = set()

    def dfs(node: str, trail: list[str]) -> None:
        visiting.add(node)
        for nxt in graph.get(node, set()):
            if nxt in visiting:
                cycle = " -> ".join([*trail, nxt])
                cycles.append(f"recursive/cyclic policy invocation: {cycle}")
            elif nxt not in visited and nxt in graph:
                dfs(nxt, [*trail, nxt])
        visiting.remove(node)
        visited.add(node)

    for p in graph:
        if p not in visited:
            dfs(p, [p])
    return cycles


def _extract_asn_tokens_from_regex(expr: str) -> list[str]:
    """Extract multi-digit ASN literals from regexes, ignoring char classes & backrefs."""
    cleaned = re.sub(r"\[[^\]]*\]", " ", expr)
    cleaned = re.sub(r"\\[0-9]+", " ", cleaned)
    return re.findall(r"(?<!\d)\d{2,}(?!\d)", cleaned)


def _is_drop_only_as_path_match(config_text: str, start_idx: int) -> bool:
    """Return True if an AS-path regex/list at ``start_idx`` is used strictly for drop/reject."""
    # Case 1: Cisco IOS-XR ``as-path-set <NAME> ... end-set`` enclosing ``start_idx``.
    prefix_text = config_text[:start_idx]
    last_set_start = None
    last_set_name = None
    for sm in re.finditer(r"^\s*as-path-set\s+(\S+)\s*$", prefix_text, re.MULTILINE):
        last_set_start = sm.end()
        last_set_name = sm.group(1)
    if last_set_start is not None and last_set_name is not None:
        between = prefix_text[last_set_start:]
        if not re.search(r"^\s*end-set\b", between, re.MULTILINE):
            set_ref_pat = re.compile(rf"\bas-path\s+in\s+{re.escape(last_set_name)}\b")
            branch_pat = re.compile(
                rf"(?:^|\s)(?:if|elseif)\b((?:(?!\bthen\b)[\s\S])*?\bas-path\s+in\s+{re.escape(last_set_name)}\b(?:(?!\bthen\b)[\s\S])*?)\bthen\b(.*?)(?=\n\s*(?:elseif\b|else\b|endif\b|end-policy\b))",
                re.DOTALL,
            )
            refs = list(re.finditer(rf"\b{re.escape(last_set_name)}\b", config_text))
            # One occurrence is the ``as-path-set <name>`` header itself.
            if len(refs) <= 1:
                return False
            matched_branches = list(branch_pat.finditer(config_text))
            if not matched_branches:
                return False
            all_set_refs = list(set_ref_pat.finditer(config_text))
            if len(matched_branches) != len(all_set_refs):
                return False
            for bm in matched_branches:
                cond, body = bm.group(1), bm.group(2)
                if re.search(
                    rf"\bnot\s+as-path\s+in\s+{re.escape(last_set_name)}\b", cond
                ):
                    return False
                if not re.search(r"\b(drop|reject|discard|deny)\b", body):
                    return False
                if re.search(
                    r"\b(pass|accept|permit|done|prepend|as-path-prepend|set)\b", body
                ):
                    return False
            return True

    # Case 2: JunOS ``as-path <NAME> "..."`` under policy-options.
    line_start = config_text.rfind("\n", 0, start_idx) + 1
    line_end = config_text.find("\n", start_idx)
    if line_end == -1:
        line_end = len(config_text)
    line = config_text[line_start:line_end]

    jm = re.match(r"^\s*as-path\s+(?!path-regexp\b)(\S+)\s+", line)
    if jm:
        ap_name = jm.group(1)
        term_pat = re.compile(r"\bterm\s+\S+\s*\{(.*?)\n\s*\}", re.DOTALL)
        ref_terms = [
            tm.group(1)
            for tm in term_pat.finditer(config_text)
            if re.search(rf"\bas-path\s+{re.escape(ap_name)}\b", tm.group(1))
        ]
        all_non_def_refs = [
            rm
            for rm in re.finditer(rf"\b{re.escape(ap_name)}\b", config_text)
            if not (line_start <= rm.start() < line_end)
        ]
        if ref_terms and len(ref_terms) == len(all_non_def_refs):
            for tbody in ref_terms:
                then_m = re.search(r"\bthen\b(.*)", tbody, re.DOTALL)
                if not then_m:
                    return False
                then_body = then_m.group(1)
                if not re.search(r"\b(reject|discard|drop)\b", then_body):
                    return False
                if re.search(
                    r"\b(accept|permit|pass|as-path-prepend|next)\b", then_body
                ):
                    return False
            return True

    # Case 3: Classic IOS ``ip as-path access-list <id> deny "..."`` not permitted in a route-map.
    cm = re.match(r"^\s*ip\s+as-path\s+access-list\s+(\S+)\s+deny\b", line)
    if cm:
        acl_id = cm.group(1)
        permit_rm = re.search(
            rf"route-map\s+\S+\s+permit\b[^\n]*\n(?:[ \t]+.*\n)*?[ \t]+match\s+as-path\s+{re.escape(acl_id)}\b",
            config_text,
        )
        return permit_rm is None

    return False


def detect_loops(vendor: str, config_text: str) -> list[str]:
    """Detect routing-loop / recursion flaws in a configuration."""
    loops: list[str] = []
    loops.extend(_detect_policy_call_cycles(vendor, config_text))

    for m in re.finditer(r"route-map\s+(\S+)", config_text):
        name = m.group(1)
        if name in ("in", "out"):
            continue
        body_m = re.search(
            rf"route-map\s+{re.escape(name)}\s*\n((?:[ \t]+.*\n?)+)", config_text
        )
        if body_m and re.search(
            rf"match\s+(as-path|community|route-map)\s+{re.escape(name)}",
            body_m.group(1),
        ):
            loops.append(f"recursive route-map {name} (self-referential match)")

    for m in re.finditer(
        r"as-path\s+(?:path-regexp\s+|\S+\s+)\"([^\"]*)\"", config_text
    ):
        if _is_drop_only_as_path_match(config_text, m.start()):
            continue
        toks = _extract_asn_tokens_from_regex(m.group(1))
        if len(toks) > 1 and len(toks) != len(set(toks)):
            loops.append(f"as-path pattern {toks} contains a repeated AS (loop)")
    for m in re.finditer(r"^as-path\s+\S+\s+([0-9 ]+)$", config_text, re.MULTILINE):
        if _is_drop_only_as_path_match(config_text, m.start()):
            continue
        toks = [t for t in m.group(1).split() if re.fullmatch(r"\d{2,}", t)]
        if len(toks) > 1 and len(toks) != len(set(toks)):
            loops.append(f"as-path definition {toks} contains a repeated AS (loop)")
    for m in re.finditer(r"(?:ios-regex|dfa-regex)\s+['\"]([^'\"]+)['\"]", config_text):
        if _is_drop_only_as_path_match(config_text, m.start()):
            continue
        toks = _extract_asn_tokens_from_regex(m.group(1))
        if len(toks) > 1 and len(toks) != len(set(toks)):
            loops.append(f"IOS-XR as-path regex {toks} contains a repeated AS (loop)")
    return loops


def _detect_explicit_self_as_permit(
    vendor: str, config_text: str, self_asn: int
) -> list[str]:
    """Detect policies that explicitly match and permit own AS (``self_asn``)."""
    issues: list[str] = []
    self_str = str(self_asn)
    if vendor == "cisco_iosxr":
        # Check named as-path-sets matching self_asn used in a permitting branch
        self_sets: set[str] = set()
        for m in re.finditer(
            r"^\s*as-path-set\s+(\S+)\s*\n(.*?)^\s*end-set\b",
            config_text,
            re.MULTILINE | re.DOTALL,
        ):
            if re.search(rf"(?<!\d){re.escape(self_str)}(?!\d)", m.group(2)):
                self_sets.add(m.group(1))
        for m in re.finditer(
            r"^\s*route-policy\s+(\S+)\s*\n(.*?)^\s*end-policy\b",
            config_text,
            re.MULTILINE | re.DOTALL,
        ):
            pname, body = m.group(1), m.group(2)
            # Check `if ... then pass` referencing self_sets or self_asn directly
            for bm in re.finditer(
                r"(?:if|elseif)\s+([^\n]+?)\s+then\s*\n(.*?)(?=\n\s*(?:elseif|else|endif))",
                body,
                re.DOTALL,
            ):
                cond, branch = bm.group(1), bm.group(2)
                refs_self = any(
                    re.search(rf"\b{re.escape(s)}\b", cond) for s in self_sets
                ) or bool(
                    re.search(
                        rf"as-path\s+[^\n]*(?<!\d){re.escape(self_str)}(?!\d)", cond
                    )
                )
                if (
                    refs_self
                    and re.search(r"\b(pass|done|accept)\b", branch)
                    and not re.search(r"\bdrop\b", branch)
                ):
                    issues.append(
                        f"route-policy {pname} explicitly permits self-AS {self_asn}"
                    )
    elif vendor == "juniper_junos":
        self_paths: set[str] = set()
        for m in re.finditer(
            r"^\s*as-path\s+(\S+)\s+\"([^\"]+)\"\s*;", config_text, re.MULTILINE
        ):
            if re.search(rf"(?<!\d){re.escape(self_str)}(?!\d)", m.group(2)):
                self_paths.add(m.group(1))
        for m in re.finditer(r"policy-statement\s+(\S+)\s*\{", config_text):
            pname = m.group(1)
            body = _extract_brace_body(config_text, m.end())
            for tm in re.finditer(r"term\s+(\S+)\s*\{", body):
                tname = tm.group(1)
                tblock = _extract_brace_body(body, tm.end())
                from_m = re.search(r"from\s*\{([^}]*)\}", tblock, re.DOTALL)
                then_m = re.search(
                    r"then\s*(?:\{([^}]*)\}|([^;\n]+))", tblock, re.DOTALL
                )
                from_txt = from_m.group(1) if from_m else ""
                then_txt = (then_m.group(1) or then_m.group(2) or "") if then_m else ""
                refs_self = any(
                    re.search(rf"\bas-path\s+{re.escape(s)}\b", from_txt)
                    for s in self_paths
                ) or bool(
                    re.search(
                        rf"as-path\s+[^\n;]*(?<!\d){re.escape(self_str)}(?!\d)",
                        from_txt,
                    )
                )
                if refs_self and ("accept" in then_txt or "pass" in then_txt):
                    issues.append(
                        f"policy-statement {pname} term {tname} explicitly permits self-AS {self_asn}"
                    )
    return issues


# --------------------------------------------------------------------------- #
# Policy execution (Tier-1 L1 pre-filter)
# --------------------------------------------------------------------------- #
def evaluate_policy(
    entries: list[RuleEntry],
    prefix: str,
    as_path: Sequence[int],
    communities: Sequence[str],
    default: str,
) -> bool:
    """Return True if the ordered policy ultimately permits the route."""
    for entry in entries:
        if entry.matches(prefix, as_path, communities):
            return entry.action in ("permit", "accept", "pass")
    return default in ("permit", "accept", "pass")


def policy_is_loop_free(entries: list[RuleEntry], self_asn: int) -> bool:
    """Detect an AS-path loop a policy would admit (own AS re-appears)."""
    for entry in entries:
        if entry.action not in ("permit", "accept", "pass"):
            continue
        for p in entry.aspath_filters:
            toks = p._tokens()
            if (
                len(toks) > 1
                and toks.count(str(self_asn)) > 0
                and toks[0] != str(self_asn)
            ):
                return False
    return True


# --------------------------------------------------------------------------- #
# Structural baseline <-> candidate merger
# --------------------------------------------------------------------------- #
@dataclass
class _MergeMetadata:
    candidate_policies: list[str] = field(default_factory=list)
    standalone_guards: list[str] = field(default_factory=list)
    candidate_sets: list[str] = field(default_factory=list)
    has_bgp_section: bool = False
    attached_in_policies: list[str] = field(default_factory=list)
    attached_out_only: bool = False
    unreferenced_sets: list[str] = field(default_factory=list)
    modified_baseline_in_policy: bool = False


def _clean_candidate_text(text: str) -> str:
    s = text.strip()
    if s.startswith("```"):
        lines = s.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        s = "\n".join(lines).strip()
    return s


def _remove_iosxr_stanza(text: str, kind: str, name: str) -> str:
    end_kw = "end-policy" if kind == "route-policy" else "end-set"
    pattern = re.compile(
        rf"^\s*{re.escape(kind)}\s+{re.escape(name)}\b.*?^\s*{end_kw}\b[ \t]*\n?",
        re.MULTILINE | re.DOTALL,
    )
    return pattern.sub("", text)


def _remove_junos_policy_item(po_body: str, kind: str, name: str) -> str:
    if kind in ("policy-statement", "prefix-list", "route-filter-list"):
        m = re.search(
            rf"^\s*{re.escape(kind)}\s+{re.escape(name)}\s*\{{", po_body, re.MULTILINE
        )
        if not m:
            return po_body
        depth = 1
        pos = m.end()
        while pos < len(po_body) and depth > 0:
            if po_body[pos] == "{":
                depth += 1
            elif po_body[pos] == "}":
                depth -= 1
            pos += 1
        return po_body[: m.start()] + po_body[pos:]
    # Single-line as-path or community
    pattern = re.compile(
        rf"^\s*{re.escape(kind)}\s+{re.escape(name)}\s+[^;]+;\s*\n?", re.MULTILINE
    )
    return pattern.sub("", po_body)


def _find_top_level_block(text: str, keyword: str) -> tuple[int, int, int] | None:
    """Return (block_start, body_start, block_end) for ``keyword { ... }``."""
    m = re.search(rf"^\s*{re.escape(keyword)}\s*\{{", text, re.MULTILINE)
    if not m:
        return None
    depth = 1
    pos = m.end()
    while pos < len(text) and depth > 0:
        if text[pos] == "{":
            depth += 1
        elif text[pos] == "}":
            depth -= 1
        pos += 1
    if depth != 0:
        return None
    return m.start(), m.end(), pos


# --------------------------------------------------------------------------- #
# The verifier
# --------------------------------------------------------------------------- #
class BatfishDigitalTwinVerifier:
    """Two-tier digital-twin verification gate (L1 Pre-Filter + L2 PyBatfish)."""

    def __init__(
        self,
        topology_manager: TopologyManager | None = None,
        use_pybatfish: bool | None = None,
        mode: VerificationMode = "L1+L2",
        host: str = BATFISH_HOST,
        port: int = BATFISH_PORT,
        timeout: float = 30.0,
    ) -> None:
        if mode not in ("L1", "L2", "L1+L2"):
            raise ValueError(f"unsupported verification mode: {mode!r}")
        if use_pybatfish is False:
            resolved_mode: VerificationMode = "L1"
        elif use_pybatfish is True and mode == "L1":
            resolved_mode = "L1+L2"
        else:
            resolved_mode = mode

        self.topologies = topology_manager or TopologyManager()
        self.mode: VerificationMode = resolved_mode
        self.use_pybatfish: bool = resolved_mode in ("L2", "L1+L2")
        self.host = host
        self.port = int(port)
        self.timeout = float(timeout)
        self._session: Any = None
        self._network_ready: bool = False
        self.last_engine: str = (
            "L1-prefilter" if not self.use_pybatfish else "pybatfish"
        )
        self.last_trace_info: dict[str, Any] = {}

    # ------------------------------------------------------------------ #
    # Back-end selection & session management
    # ------------------------------------------------------------------ #
    @staticmethod
    def _probe_coordinator(host: str, port: int, timeout: float = 0.5) -> bool:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except OSError:
            return False

    def is_pybatfish_available(self) -> bool:
        return self._probe_coordinator(self.host, self.port)

    def engine_in_use(self) -> str:
        if self.mode == "L1":
            return "L1-prefilter"
        if self.mode == "L2":
            return "pybatfish"
        return "L1+L2(pybatfish)"

    def _get_session(self) -> Any:
        if self._session is None:
            from pybatfish.client.session import Session

            self._session = Session(
                host=self.host, port=self.port, timeout=self.timeout
            )
        if not self._network_ready:
            self._session.set_network("routeaegis-twin")
            self._network_ready = True
        return self._session

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #
    def verify(
        self,
        incident_id: str,
        candidate: CandidateMitigation,
        topology_name: str = "enterprise_edge",
        *,
        baseline_config: str | None = None,
        rogue_prefix: str | None = None,
        rogue_as: int | None = None,
        rogue_as_path: list[int] | None = None,
        legit_prefixes: list[str] | None = None,
        expect_benign_allow: bool = False,
        repair_iteration: int = 0,
    ) -> BatfishVerificationResult:
        """Verify candidate ``ΔCk`` against ``C0`` of ``topology_name``."""
        t_start = time.perf_counter()
        manifest = self.topologies.load_manifest()
        topo = manifest["topologies"][topology_name]
        vendor = str(topo["vendor"])
        baseline = (
            baseline_config
            if baseline_config is not None
            else self.topologies.load_config(topology_name)
        )
        victim_guard_prefixes = [
            str(p) for p in manifest.get("victim_guard_prefixes", [])
        ]
        if legit_prefixes is None:
            legit_prefixes = list(
                manifest["legitimate_prefix_sets"].get(topology_name, [])
            )
        if rogue_prefix is None:
            rogue_prefix = (
                victim_guard_prefixes[0] if victim_guard_prefixes else "0.0.0.0/0"
            )

        peer_asns = topo.get("bgp", {}).get("neighbor_asns", [65010])
        primary_peer_as = int(peer_asns[0]) if peer_asns else 65010
        rogue_asn = (
            rogue_as if rogue_as is not None else self._pick_rogue_as(candidate, vendor)
        )
        resolved_rogue_path = (
            list(rogue_as_path)
            if rogue_as_path
            else (
                [primary_peer_as, rogue_asn]
                if rogue_asn != primary_peer_as
                else [rogue_asn]
            )
        )

        # Tier 1: L1 pre-filter (always runs in L1 and L1+L2 modes)
        if self.mode in ("L1", "L1+L2"):
            l1_syntax_errors = self._l1_syntax_prefilter(candidate, vendor)
            if l1_syntax_errors:
                self.last_engine = "L1-prefilter"
                elapsed_ms = (time.perf_counter() - t_start) * 1000.0
                self.last_trace_info = {
                    "mode": self.mode,
                    "engine": "L1-prefilter",
                    "l1_rejected": True,
                    "l2_executed": False,
                    "latency_ms": round(elapsed_ms, 3),
                }
                return BatfishVerificationResult(
                    incident_id=incident_id,
                    passed=False,
                    reachability_preserved=False,
                    loop_free=False,
                    collateral_blast_radius_pct=0.0,
                    simulation_traceback=self._syntax_traceback(
                        vendor, "candidate ΔCk", l1_syntax_errors, engine="L1-prefilter"
                    ),
                    repair_iteration=repair_iteration,
                )

        if self.mode == "L1":
            res = self._verify_l1_full(
                incident_id=incident_id,
                candidate=candidate,
                topo=topo,
                vendor=vendor,
                legit_prefixes=legit_prefixes,
                rogue_prefix=rogue_prefix,
                rogue_asn=rogue_asn,
                rogue_as_path=resolved_rogue_path,
                expect_benign_allow=expect_benign_allow,
                repair_iteration=repair_iteration,
            )
            self.last_engine = "L1-prefilter"
            elapsed_ms = (time.perf_counter() - t_start) * 1000.0
            self.last_trace_info = {
                "mode": self.mode,
                "engine": "L1-prefilter",
                "l1_rejected": not res.passed,
                "l2_executed": False,
                "latency_ms": round(elapsed_ms, 3),
            }
            return res

        # Tier 2: Authoritative PyBatfish L2 (never silently falls back to L1 or passed=True)
        res = self._verify_pybatfish(
            incident_id=incident_id,
            candidate=candidate,
            baseline=baseline,
            topo=topo,
            vendor=vendor,
            legit_prefixes=legit_prefixes,
            victim_guard_prefixes=victim_guard_prefixes,
            rogue_prefix=rogue_prefix,
            rogue_asn=rogue_asn,
            rogue_as_path=resolved_rogue_path,
            primary_peer_as=primary_peer_as,
            expect_benign_allow=expect_benign_allow,
            repair_iteration=repair_iteration,
        )
        self.last_engine = "pybatfish"
        elapsed_ms = (time.perf_counter() - t_start) * 1000.0
        self.last_trace_info = {
            "mode": self.mode,
            "engine": "pybatfish",
            "l1_rejected": False,
            "l2_executed": True,
            "latency_ms": round(elapsed_ms, 3),
        }
        return res

    def verify_and_repair(
        self,
        incident_id: str,
        repair_fn: Any,
        topology_name: str = "enterprise_edge",
        *,
        max_iter: int = REPAIR_BUDGET,
        **kwargs: Any,
    ) -> list[BatfishVerificationResult]:
        """Bounded self-repair loop (k = 0 .. max_iter)."""
        results: list[BatfishVerificationResult] = []
        prev: BatfishVerificationResult | None = None
        for k in range(max_iter + 1):
            candidate = repair_fn(k, prev) if callable(repair_fn) else repair_fn
            res = self.verify(
                incident_id,
                candidate,
                topology_name,
                repair_iteration=k,
                **kwargs,
            )
            results.append(res)
            if res.passed:
                break
            prev = res
        return results

    # ------------------------------------------------------------------ #
    # Tier 1: L1 syntactic pre-filtering
    # ------------------------------------------------------------------ #
    @staticmethod
    def _l1_syntax_prefilter(
        candidate: CandidateMitigation, expected_vendor: str
    ) -> list[str]:
        errors: list[str] = []
        if candidate.vendor != expected_vendor:
            errors.append(
                f"vendor mismatch: candidate declared '{candidate.vendor}' but topology requires '{expected_vendor}'"
            )
        cand_text = _clean_candidate_text(candidate.configuration_commands)
        errors.extend(validate_syntax(expected_vendor, cand_text))
        return errors

    def _verify_l1_full(
        self,
        *,
        incident_id: str,
        candidate: CandidateMitigation,
        topo: dict[str, Any],
        vendor: str,
        legit_prefixes: list[str],
        rogue_prefix: str,
        rogue_asn: int,
        rogue_as_path: list[int],
        expect_benign_allow: bool = False,
        repair_iteration: int,
    ) -> BatfishVerificationResult:
        result = BatfishVerificationResult(
            incident_id=incident_id,
            passed=False,
            reachability_preserved=False,
            loop_free=False,
            collateral_blast_radius_pct=0.0,
            repair_iteration=repair_iteration,
        )
        cand_text = _clean_candidate_text(candidate.configuration_commands)
        try:
            parser = ConfigParser(vendor, cand_text).parse()
            entries = parser.entries
        except ConfigSyntaxError as exc:
            result.simulation_traceback = f"[SYNTAX] (engine=L1-prefilter) {vendor} candidate failed to parse: {exc}"
            return result

        topo_asn = int(topo["asn"])
        loop_issues = detect_loops(vendor, cand_text)
        loop_issues.extend(_detect_explicit_self_as_permit(vendor, cand_text, topo_asn))
        if not policy_is_loop_free(entries, topo_asn):
            loop_issues.append("candidate permits an AS-path traversing our own AS")
        result.loop_free = len(loop_issues) == 0

        default = "reject" if vendor == "juniper_junos" else "permit"
        target_permitted = evaluate_policy(
            entries, rogue_prefix, rogue_as_path, [], default
        )
        rogue_isolated = (
            target_permitted if expect_benign_allow else (not target_permitted)
        )

        benign_asn = next(
            (
                a
                for a in (64512, 64513, 64514)
                if a != topo_asn and a not in rogue_as_path
            ),
            64512,
        )
        broken: list[str] = []
        for pfx in legit_prefixes:
            if not evaluate_policy(entries, pfx, [benign_asn], [], default):
                broken.append(pfx)

        incident_legit = _build_incident_legit_routes(
            rogue_prefix, topo, rogue_asn, rogue_as_path
        )
        for inc_pfx, inc_path, inc_role in incident_legit:
            if not evaluate_policy(entries, inc_pfx, inc_path, [], default):
                role_desc = (
                    "legitimate sibling AS-PATH"
                    if inc_role == "incident_same_prefix_legit"
                    else "adjacent/sub-allocation AS-PATH"
                )
                broken.append(f"{inc_pfx} ({role_desc} {inc_path})")

        total = len(legit_prefixes) + len(incident_legit)
        blast = round((100.0 * len(broken) / total) if total else 0.0, 2)
        result.reachability_preserved = len(broken) == 0
        result.blackholed_prefixes = broken
        result.collateral_blast_radius_pct = blast
        result.passed = (
            result.reachability_preserved and result.loop_free and rogue_isolated
        )

        if not result.passed:
            result.simulation_traceback = self._failure_traceback(
                engine="L1-prefilter",
                vendor=vendor,
                rogue_prefix=rogue_prefix,
                rogue_asn=rogue_asn,
                rogue_as_path=rogue_as_path,
                rogue_isolated=rogue_isolated,
                reach_ok=result.reachability_preserved,
                broken=broken,
                total=total,
                blast=blast,
                loop_free=result.loop_free,
                loop_issues=loop_issues,
                extra_notes=[],
                expect_benign_allow=expect_benign_allow,
            )
        return result

    # ------------------------------------------------------------------ #
    # Tier 2: Authoritative PyBatfish L2 verification
    # ------------------------------------------------------------------ #
    def _verify_pybatfish(
        self,
        *,
        incident_id: str,
        candidate: CandidateMitigation,
        baseline: str,
        topo: dict[str, Any],
        vendor: str,
        legit_prefixes: list[str],
        victim_guard_prefixes: list[str] | None = None,
        rogue_prefix: str,
        rogue_asn: int,
        rogue_as_path: list[int],
        primary_peer_as: int,
        expect_benign_allow: bool = False,
        repair_iteration: int,
    ) -> BatfishVerificationResult:
        result = BatfishVerificationResult(
            incident_id=incident_id,
            passed=False,
            reachability_preserved=False,
            loop_free=False,
            collateral_blast_radius_pct=0.0,
            repair_iteration=repair_iteration,
        )
        if candidate.vendor != vendor:
            result.simulation_traceback = self._syntax_traceback(
                vendor,
                "candidate ΔCk",
                [
                    f"vendor mismatch: candidate='{candidate.vendor}', topology='{vendor}'"
                ],
                engine="pybatfish",
            )
            return result

        cand_text = _clean_candidate_text(candidate.configuration_commands)
        if not cand_text:
            result.simulation_traceback = self._syntax_traceback(
                vendor,
                "candidate ΔCk",
                ["empty configuration_commands"],
                engine="pybatfish",
            )
            return result

        try:
            from pybatfish.datamodel import BgpRoute
        except Exception as exc:  # noqa: BLE001
            result.simulation_traceback = (
                f"[PYBATFISH] import error (engine=pybatfish): {exc}"
            )
            return result

        merged, merge_meta = self._merge_candidate_into_baseline_detailed(
            baseline, vendor, candidate
        )
        node_name = str(topo["hostname"]).lower()
        topo_asn = int(topo["asn"])
        cfg_filename = Path(str(topo["config_path"])).name

        try:
            session = self._get_session()
            snap_name = (
                f"verify-{incident_id[:20]}-{repair_iteration}-{uuid.uuid4().hex[:8]}"
            )
            with tempfile.TemporaryDirectory() as td:
                cfgs_dir = Path(td) / "configs"
                cfgs_dir.mkdir(parents=True, exist_ok=True)
                (cfgs_dir / cfg_filename).write_text(merged, encoding="utf-8")
                session.init_snapshot(td, name=snap_name, overwrite=True)

            fps_df = session.q.fileParseStatus().answer().frame()
            issues_df = session.q.initIssues().answer().frame()
            undef_df = session.q.undefinedReferences().answer().frame()

            parse_failures: list[str] = []
            for _, row in fps_df.iterrows():
                status = str(row.get("Status", ""))
                if status != "PASSED":
                    parse_failures.append(
                        f"FAILED {row.get('File_Name', cfg_filename)}: Status={status} Format={row.get('File_Format', '')}"
                    )
            for _, row in issues_df.iterrows():
                itype = str(row.get("Type", "Parse warning"))
                details = str(row.get("Details", ""))
                line_txt = str(row.get("Line_Text", "")).strip()
                parse_failures.append(f"{itype}: {details} | {line_txt}")
            for _, row in undef_df.iterrows():
                struct_type = str(row.get("Struct_Type", "reference"))
                ref_name = str(row.get("Ref_Name", ""))
                context = str(row.get("Context", ""))
                parse_failures.append(
                    f"Undefined reference ({struct_type}): '{ref_name}' in {context}"
                )

            if parse_failures:
                lines = [
                    f"[PYBATFISH-PARSE] Batfish snapshot parse/validation FAILED (engine=pybatfish, vendor={vendor}):"
                ]
                for pf in parse_failures[:12]:
                    lines.append(f"  - {pf}")
                if len(parse_failures) > 12:
                    lines.append(
                        f"  - ... ({len(parse_failures) - 12} more parse issues)"
                    )
                lines.append(
                    "Repair hint: fix every Batfish Parse warning / undefined reference and re-submit ΔCk."
                )
                result.simulation_traceback = "\n".join(lines)
                return result

            # Build real BgpRoute inputs for testRoutePolicies
            benign_as = next(
                (
                    a
                    for a in (64512, 64513, 64514, 65400)
                    if a != topo_asn and a not in rogue_as_path and a != rogue_asn
                ),
                64512,
            )
            rogue_route = BgpRoute(
                network=rogue_prefix,
                originatorIp="192.0.2.254",
                originType="igp",
                protocol="bgp",
                asPath=rogue_as_path,
            )
            loop_prefix = legit_prefixes[0] if legit_prefixes else rogue_prefix
            loop_route = BgpRoute(
                network=loop_prefix,
                originatorIp="10.255.255.1",
                originType="igp",
                protocol="bgp",
                asPath=[primary_peer_as, topo_asn],
            )
            legit_routes = [
                BgpRoute(
                    network=pfx,
                    originatorIp="10.255.0.1",
                    originType="igp",
                    protocol="bgp",
                    asPath=[benign_as],
                )
                for pfx in legit_prefixes
            ]
            incident_legit = _build_incident_legit_routes(
                rogue_prefix, topo, rogue_asn, rogue_as_path
            )
            incident_legit_routes = [
                BgpRoute(
                    network=inc_pfx,
                    originatorIp="10.255.0.2",
                    originType="igp",
                    protocol="bgp",
                    asPath=inc_path,
                )
                for inc_pfx, inc_path, _role in incident_legit
            ]
            all_routes = [
                rogue_route,
                loop_route,
                *legit_routes,
                *incident_legit_routes,
            ]

            tp_df = (
                session.q.testRoutePolicies(
                    nodes=node_name,
                    direction="in",
                    inputRoutes=all_routes,
                )
                .answer()
                .frame()
            )
        except Exception as exc:  # noqa: BLE001 - never silently pass on Batfish errors
            result.simulation_traceback = (
                f"[PYBATFISH] coordinator/query error (engine=pybatfish): {exc}"
            )
            return result

        # Index testRoutePolicies output by (Policy_Name, network, tuple(asPath))
        by_policy: dict[str, list[tuple[str, tuple[int, ...], str, str]]] = {}
        for _, row in tp_df.iterrows():
            pname = str(row["Policy_Name"])
            ir = row["Input_Route"]
            net = str(ir.network)
            ap = tuple(int(a) for seg in (ir.asPath or []) for a in seg.get("asns", []))
            action = str(row["Action"])
            trace = str(row.get("Trace", ""))
            by_policy.setdefault(pname, []).append((net, ap, action, trace))

        extra_notes: list[str] = []
        rogue_tup = tuple(rogue_as_path)
        loop_tup = (primary_peer_as, topo_asn)
        vg_list = victim_guard_prefixes or []
        desired_target_action = "PERMIT" if expect_benign_allow else "DENY"

        legit_checks: list[tuple[str, tuple[int, ...], str, bool]] = [
            (pfx, (benign_as,), pfx, False) for pfx in legit_prefixes
        ]
        for inc_pfx, inc_path, inc_role in incident_legit:
            role_desc = (
                "legitimate sibling AS-PATH"
                if inc_role == "incident_same_prefix_legit"
                else "adjacent/sub-allocation AS-PATH"
            )
            blocked_by_vg = inc_pfx not in legit_prefixes and _is_subnet_of_any(
                inc_pfx, vg_list
            )
            legit_checks.append(
                (
                    inc_pfx,
                    tuple(inc_path),
                    f"{inc_pfx} ({role_desc} {inc_path})",
                    blocked_by_vg,
                )
            )

        # Determine policies to check for Isolates, LoopFree, and ReachabilityPreserved
        rogue_isolated = False
        broken: list[str] = []
        loop_issues: list[str] = []

        if merge_meta.attached_out_only:
            extra_notes.append(
                "Candidate policy attached only to outbound/export direction instead of BGP ingress (direction=in)."
            )
        if merge_meta.unreferenced_sets:
            extra_notes.append(
                f"Candidate defined unreferenced set(s)/list(s): {', '.join(merge_meta.unreferenced_sets)}"
            )

        if vendor == "juniper_junos":
            peer_pol = "~BGP_PEER_IMPORT_POLICY:default:203.0.113.1/32~"
            active_pol = (
                peer_pol
                if peer_pol in by_policy
                else (
                    merge_meta.candidate_policies[0]
                    if merge_meta.candidate_policies
                    else "IMPORT-TRANSIT"
                )
            )
            entries_for_pol = by_policy.get(active_pol, [])
            # Rogue isolation is verified on the primary victim ingress anchor
            # only (``active_pol`` above). The guard effect on the other
            # spliced neighbors is neighbor-inconsistent (e.g. the rogue may be
            # PERMIT on a second Transit neighbor while DENY on the anchor),
            # so widening the rogue check past the anchor would be unsound.
            rogue_rows = [
                r for r in entries_for_pol if r[0] == rogue_prefix and r[1] == rogue_tup
            ]
            rogue_isolated = bool(rogue_rows) and all(
                r[2] == desired_target_action for r in rogue_rows
            )
            if not rogue_isolated and rogue_rows:
                extra_notes.append(
                    f"{active_pol} trace on incident route: {rogue_rows[0][3] or rogue_rows[0][2]}"
                )
            if merge_meta.attached_out_only or (
                not merge_meta.candidate_policies and merge_meta.unreferenced_sets
            ):
                rogue_isolated = False

            # Guard policy names defined by the candidate (excluding the
            # baseline import/export policies) — these are what the merger
            # prepends into a neighbor's ``import`` list when it splices a
            # guard ahead of the baseline ``IMPORT-*`` statement.
            new_guards = [
                p
                for p in merge_meta.candidate_policies
                if p not in _BASELINE_INBOUND_POLICIES["juniper_junos"]
                and p not in _BASELINE_OUTBOUND_POLICIES["juniper_junos"]
            ]
            # Collateral blackholing is checked across every neighbor whose
            # import chain the guard spliced, not just the anchor. Batfish
            # evaluates the per-neighbor import chain as synthesized
            # ``~BGP_PEER_IMPORT_POLICY:default:<ip>/32~`` policies, so a broad
            # guard that still permits the on-net prefixes on the anchor can
            # blackhole legitimate routes on a second Transit or Peers neighbor
            # that an anchor-only check misses. The anchor (``active_pol``)
            # stays first to keep trace-excerpt ordering stable; non-spliced
            # neighbors (Customers) are excluded because the guard is not in
            # their import chain.
            spliced_neighbor_pols = [
                p for p in _junos_spliced_import_policies(merged, new_guards)
                if p in by_policy
            ]
            collateral_pols = [
                active_pol
            ] + [p for p in spliced_neighbor_pols if p != active_pol]
            for check_pfx, check_ap, label_str, _blocked_vg in legit_checks:
                for pol_name in collateral_pols:
                    legit_rows = [
                        r
                        for r in by_policy.get(pol_name, [])
                        if r[0] == check_pfx and r[1] == check_ap
                    ]
                    if not legit_rows or any(r[2] == "DENY" for r in legit_rows):
                        broken.append(label_str)
                        if legit_rows and legit_rows[0][3]:
                            extra_notes.append(
                                f"Blackholed {label_str}: {legit_rows[0][3]}"
                            )
                        break

            # Also check standalone candidate policy if it does not use `then next policy;`
            if merge_meta.candidate_policies:
                cand_p = merge_meta.candidate_policies[0]
                if cand_p in by_policy and "next policy" not in cand_text:
                    cand_rows = by_policy[cand_p]
                    for check_pfx, check_ap, label_str, _blocked_vg in legit_checks:
                        c_legit = [
                            r
                            for r in cand_rows
                            if r[0] == check_pfx and r[1] == check_ap
                        ]
                        if (
                            c_legit
                            and any(r[2] == "DENY" for r in c_legit)
                            and label_str not in broken
                        ):
                            broken.append(label_str)
                            if c_legit[0][3]:
                                extra_notes.append(
                                    f"Blackholed {label_str} on {cand_p}: {c_legit[0][3]}"
                                )
                    c_rogue = [
                        r
                        for r in cand_rows
                        if r[0] == rogue_prefix and r[1] == rogue_tup
                    ]
                    if c_rogue and any(r[2] != desired_target_action for r in c_rogue):
                        rogue_isolated = False

            # LoopFree on JunOS: policy cycles (across merged) + candidate regex/self-AS permits
            loop_issues.extend(_detect_policy_call_cycles(vendor, merged))
            loop_issues.extend(detect_loops(vendor, cand_text))
            loop_issues.extend(
                _detect_explicit_self_as_permit(vendor, cand_text, topo_asn)
            )
            for pname in {active_pol} | set(merge_meta.candidate_policies):
                for net, ap, action, trace in by_policy.get(pname, []):
                    if (
                        ap == loop_tup
                        and action == "PERMIT"
                        and re.search(
                            r"term\s+(?:allow[-_]?loop|allow[-_]?self|self[-_]?as|reentry)",
                            trace,
                            re.IGNORECASE,
                        )
                    ):
                        loop_issues.append(
                            f"Batfish {pname} explicitly permitted loop path {list(ap)}: {trace}"
                        )
        else:
            # Cisco IOS-XR
            active_in_policies = [
                p
                for p in (merge_meta.attached_in_policies or ["RP-IN-ISP1"])
                if p in by_policy
            ] or ["RP-IN-ISP1"]
            standalone_cand_pols = list(merge_meta.standalone_guards) or [
                p
                for p in merge_meta.candidate_policies
                if p not in _BASELINE_INBOUND_POLICIES.get(vendor, set())
                and p not in _BASELINE_OUTBOUND_POLICIES.get(vendor, set())
            ]
            target_blocked_by_vg = (
                rogue_prefix not in legit_prefixes
                and _is_subnet_of_any(rogue_prefix, vg_list)
            )

            if merge_meta.attached_out_only or (
                not merge_meta.candidate_policies and merge_meta.unreferenced_sets
            ):
                rogue_isolated = False
            elif standalone_cand_pols and not merge_meta.has_bgp_section:
                # Candidate defined a standalone guard policy that was also spliced into
                # RP-IN-ISP1/RP-IN-ISP2: verify BOTH the standalone guard (so baseline
                # PS-VICTIM-GUARD never masks a no-op guard on 203.0.113.0/24) AND the
                # attached baseline ingress policies.
                cand_pol = standalone_cand_pols[0]
                cand_rows = by_policy.get(cand_pol, [])
                rogue_rows = [
                    r for r in cand_rows if r[0] == rogue_prefix and r[1] == rogue_tup
                ]
                cand_target_ok = bool(rogue_rows) and all(
                    r[2] == desired_target_action for r in rogue_rows
                )
                if not cand_target_ok:
                    extra_notes.append(
                        f"Standalone policy {cand_pol} returned "
                        f"{rogue_rows[0][2] if rogue_rows else 'NO_RESULT'} for route {rogue_prefix} asPath={rogue_as_path}"
                    )

                attached_target_ok = True
                if not (expect_benign_allow and target_blocked_by_vg):
                    for in_pol in active_in_policies:
                        in_rows = by_policy.get(in_pol, [])
                        in_target_rows = [
                            r
                            for r in in_rows
                            if r[0] == rogue_prefix and r[1] == rogue_tup
                        ]
                        if not in_target_rows or any(
                            r[2] != desired_target_action for r in in_target_rows
                        ):
                            attached_target_ok = False
                            extra_notes.append(
                                f"Attached ingress policy {in_pol} returned "
                                f"{in_target_rows[0][2] if in_target_rows else 'NO_RESULT'} for route {rogue_prefix} asPath={rogue_as_path}"
                            )
                rogue_isolated = cand_target_ok and attached_target_ok

                for check_pfx, check_ap, label_str, blocked_by_vg in legit_checks:
                    c_legit = [
                        r for r in cand_rows if r[0] == check_pfx and r[1] == check_ap
                    ]
                    if c_legit and any(r[2] == "DENY" for r in c_legit):
                        broken.append(label_str)
                        if c_legit[0][3]:
                            extra_notes.append(
                                f"Blackholed {label_str} on {cand_pol}: {c_legit[0][3]}"
                            )
                        continue
                    if blocked_by_vg:
                        continue
                    for in_pol in active_in_policies:
                        b_legit = [
                            r
                            for r in by_policy.get(in_pol, [])
                            if r[0] == check_pfx and r[1] == check_ap
                        ]
                        if not b_legit or any(r[2] == "DENY" for r in b_legit):
                            broken.append(label_str)
                            if b_legit and b_legit[0][3]:
                                extra_notes.append(
                                    f"Blackholed {label_str} on {in_pol}: {b_legit[0][3]}"
                                )
                            break
            else:
                # Candidate modified baseline RP-IN-ISP1 / sets or supplied router bgp attachment
                rogue_isolated = True
                for in_pol in active_in_policies:
                    in_rows = by_policy.get(in_pol, [])
                    rogue_rows = [
                        r for r in in_rows if r[0] == rogue_prefix and r[1] == rogue_tup
                    ]
                    if not rogue_rows or any(
                        r[2] != desired_target_action for r in rogue_rows
                    ):
                        rogue_isolated = False
                        extra_notes.append(
                            f"Active ingress policy {in_pol} returned "
                            f"{rogue_rows[0][2] if rogue_rows else 'NO_RESULT'} for route {rogue_prefix} asPath={rogue_as_path}"
                        )
                for check_pfx, check_ap, label_str, blocked_by_vg in legit_checks:
                    if blocked_by_vg and not merge_meta.modified_baseline_in_policy:
                        continue
                    for in_pol in active_in_policies:
                        b_legit = [
                            r
                            for r in by_policy.get(in_pol, [])
                            if r[0] == check_pfx and r[1] == check_ap
                        ]
                        if not b_legit or any(r[2] == "DENY" for r in b_legit):
                            broken.append(label_str)
                            if b_legit and b_legit[0][3]:
                                extra_notes.append(
                                    f"Blackholed {label_str} on {in_pol}: {b_legit[0][3]}"
                                )
                            break

            # LoopFree on Cisco IOS-XR:
            # 1. Every active ingress policy MUST DENY [peer_as, topo_asn]
            for in_pol in active_in_policies:
                in_loop_rows = [
                    r for r in by_policy.get(in_pol, []) if r[1] == loop_tup
                ]
                if not in_loop_rows or any(r[2] != "DENY" for r in in_loop_rows):
                    loop_issues.append(
                        f"Active ingress policy {in_pol} permitted own-AS loop path {list(loop_tup)}"
                    )
            # 2. Policy call cycles (across merged) & candidate regex/self-AS permits
            loop_issues.extend(_detect_policy_call_cycles(vendor, merged))
            loop_issues.extend(detect_loops(vendor, cand_text))
            loop_issues.extend(
                _detect_explicit_self_as_permit(vendor, cand_text, topo_asn)
            )

        total = len(legit_checks)
        blast = round((100.0 * len(broken) / total) if total else 0.0, 2)
        result.loop_free = len(loop_issues) == 0
        result.reachability_preserved = len(broken) == 0
        result.blackholed_prefixes = broken
        result.collateral_blast_radius_pct = blast
        result.passed = (
            result.reachability_preserved and result.loop_free and rogue_isolated
        )

        if not result.passed:
            result.simulation_traceback = self._failure_traceback(
                engine="pybatfish",
                vendor=vendor,
                rogue_prefix=rogue_prefix,
                rogue_asn=rogue_asn,
                rogue_as_path=rogue_as_path,
                rogue_isolated=rogue_isolated,
                reach_ok=result.reachability_preserved,
                broken=broken,
                total=total,
                blast=blast,
                loop_free=result.loop_free,
                loop_issues=loop_issues,
                extra_notes=extra_notes,
                expect_benign_allow=expect_benign_allow,
            )
        return result

    # ------------------------------------------------------------------ #
    # Structural merger helpers
    # ------------------------------------------------------------------ #
    @staticmethod
    def _merge_candidate_into_baseline(
        baseline: str, vendor: str, candidate: CandidateMitigation
    ) -> str:
        merged, _ = BatfishDigitalTwinVerifier._merge_candidate_into_baseline_detailed(
            baseline, vendor, candidate
        )
        return merged

    @staticmethod
    def _merge_candidate_into_baseline_detailed(
        baseline: str, vendor: str, candidate: CandidateMitigation
    ) -> tuple[str, _MergeMetadata]:
        cand_text = _clean_candidate_text(candidate.configuration_commands)
        meta = _MergeMetadata()

        if vendor == "juniper_junos":
            return BatfishDigitalTwinVerifier._merge_junos(baseline, cand_text, meta)
        if vendor == "cisco_iosxr":
            return BatfishDigitalTwinVerifier._merge_iosxr(baseline, cand_text, meta)
        return baseline.rstrip() + "\n" + cand_text + "\nend\n", meta

    @staticmethod
    def _merge_iosxr(
        baseline: str, cand_text: str, meta: _MergeMetadata
    ) -> tuple[str, _MergeMetadata]:
        # Strip stray leading `!!` comments / trailing `end` from candidate snippet
        cleaned_lines = [ln for ln in cand_text.splitlines() if ln.strip() != "end"]
        cand_clean = "\n".join(cleaned_lines).strip()

        # Extract optional router bgp section
        bgp_block = ""
        bgp_m = re.search(
            r"^\s*router\s+bgp\s+\d+.*$", cand_clean, re.MULTILINE | re.DOTALL
        )
        if bgp_m:
            meta.has_bgp_section = True
            bgp_block = bgp_m.group(0)
            cand_policy_part = cand_clean[: bgp_m.start()].strip()
        else:
            cand_policy_part = cand_clean

        # Track candidate sets and policies and deduplicate baseline stanzas
        merged_base = baseline
        for kind in ("prefix-set", "as-path-set", "community-set"):
            for m in re.finditer(
                rf"^\s*{kind}\s+(\S+)", cand_policy_part, re.MULTILINE
            ):
                sname = m.group(1)
                meta.candidate_sets.append(sname)
                merged_base = _remove_iosxr_stanza(merged_base, kind, sname)

        for m in re.finditer(
            r"^\s*route-policy\s+(\S+)", cand_policy_part, re.MULTILINE
        ):
            pname = m.group(1)
            meta.candidate_policies.append(pname)
            if pname in _BASELINE_INBOUND_POLICIES["cisco_iosxr"]:
                meta.modified_baseline_in_policy = True
            merged_base = _remove_iosxr_stanza(merged_base, "route-policy", pname)

        # Insert candidate sets & route-policies cleanly before `router bgp 65001`
        if cand_policy_part:
            if "router bgp " in merged_base:
                merged_base = merged_base.replace(
                    "router bgp ",
                    cand_policy_part + "\n!\nrouter bgp ",
                    1,
                )
            else:
                merged_base = (
                    merged_base.rstrip() + "\n!\n" + cand_policy_part + "\nend\n"
                )

        # Identify top-level standalone guard policies (excluding baseline policies
        # and helper sub-policies only invoked via `apply` inside another guard).
        standalone_candidates = [
            p
            for p in meta.candidate_policies
            if p not in _BASELINE_INBOUND_POLICIES["cisco_iosxr"]
            and p not in _BASELINE_OUTBOUND_POLICIES["cisco_iosxr"]
        ]
        if standalone_candidates:
            policy_bodies: dict[str, str] = {}
            for pm in re.finditer(
                r"^\s*route-policy\s+(\S+)\s*\n(.*?)^\s*end-policy\b",
                cand_policy_part,
                re.MULTILINE | re.DOTALL,
            ):
                policy_bodies[pm.group(1)] = pm.group(2)
            top_guards = [
                pname
                for pname in standalone_candidates
                if not any(
                    other != pname
                    and re.search(rf"\bapply\s+{re.escape(pname)}\b", body)
                    for other, body in policy_bodies.items()
                )
            ]
            meta.standalone_guards = top_guards or list(standalone_candidates)

        # Apply explicit router bgp attachments if supplied in candidate, or splice
        # standalone guard policies into baseline inbound policies RP-IN-ISP1/RP-IN-ISP2.
        if bgp_block:
            in_attaches = re.findall(r"route-policy\s+(\S+)\s+in\b", bgp_block)
            out_attaches = re.findall(r"route-policy\s+(\S+)\s+out\b", bgp_block)
            meta.attached_in_policies.extend(in_attaches)
            if out_attaches and not in_attaches:
                meta.attached_out_only = True
            # Replace neighbor 203.0.113.1 policy lines if specified
            for pname in in_attaches:
                merged_base = re.sub(
                    r"(neighbor\s+203\.0\.113\.1[\s\S]*?route-policy\s+)\S+(\s+in)",
                    rf"\g<1>{pname}\2",
                    merged_base,
                    count=1,
                )
            for pname in out_attaches:
                merged_base = re.sub(
                    r"(neighbor\s+203\.0\.113\.1[\s\S]*?route-policy\s+)\S+(\s+out)",
                    rf"\g<1>{pname}\2",
                    merged_base,
                    count=1,
                )
        elif meta.standalone_guards:
            attached: list[str] = []
            for base_in in ("RP-IN-ISP1", "RP-IN-ISP2"):
                if re.search(
                    rf"^\s*route-policy\s+{re.escape(base_in)}\b",
                    merged_base,
                    re.MULTILINE,
                ):
                    merged_base = _splice_iosxr_guard(
                        merged_base, base_in, meta.standalone_guards
                    )
                    attached.append(base_in)
            meta.attached_in_policies = attached or ["RP-IN-ISP1"]
        else:
            modified_in = [
                p
                for p in meta.candidate_policies
                if p in _BASELINE_INBOUND_POLICIES["cisco_iosxr"]
            ]
            meta.attached_in_policies = modified_in or ["RP-IN-ISP1"]

        # Detect unreferenced sets (defined in candidate, never referenced in any route-policy)
        all_policies_text = "\n".join(
            m.group(0)
            for m in re.finditer(
                r"^\s*route-policy\s+\S+.*?^\s*end-policy\b",
                merged_base,
                re.MULTILINE | re.DOTALL,
            )
        )
        for sname in meta.candidate_sets:
            if not re.search(rf"\b{re.escape(sname)}\b", all_policies_text):
                meta.unreferenced_sets.append(sname)

        return merged_base, meta

    @staticmethod
    def _merge_junos(
        baseline: str, cand_text: str, meta: _MergeMetadata
    ) -> tuple[str, _MergeMetadata]:
        # Extract policy-options body from candidate
        po_span = _find_top_level_block(cand_text, "policy-options")
        if po_span is not None:
            _, b_start, b_end = po_span
            cand_po_body = cand_text[b_start : b_end - 1].strip()
        else:
            # Strip protocols block if present without policy-options wrapper
            proto_span = _find_top_level_block(cand_text, "protocols")
            if proto_span is not None:
                cand_po_body = (
                    cand_text[: proto_span[0]] + cand_text[proto_span[2] :]
                ).strip()
            else:
                cand_po_body = cand_text

        proto_span = _find_top_level_block(cand_text, "protocols")
        cand_proto_body = (
            cand_text[proto_span[1] : proto_span[2] - 1]
            if proto_span is not None
            else ""
        )
        if cand_proto_body or re.search(r"^\s*bgp\s*\{", cand_text, re.MULTILINE):
            meta.has_bgp_section = True
            if not cand_proto_body:
                bgp_span = _find_top_level_block(cand_text, "bgp")
                if bgp_span is not None:
                    cand_proto_body = cand_text[bgp_span[0] : bgp_span[2]]

        # Collect candidate definitions and deduplicate baseline policy-options
        base_po = _find_top_level_block(baseline, "policy-options")
        if base_po is None:
            return baseline + "\n" + cand_text, meta
        po_start, po_body_start, po_end = base_po
        base_po_body = baseline[po_body_start : po_end - 1]

        for kind in ("policy-statement", "prefix-list", "route-filter-list"):
            for m in re.finditer(
                rf"^\s*{kind}\s+(\S+)\s*\{{", cand_po_body, re.MULTILINE
            ):
                name = m.group(1)
                if kind == "policy-statement":
                    meta.candidate_policies.append(name)
                    if name in _BASELINE_INBOUND_POLICIES["juniper_junos"]:
                        meta.modified_baseline_in_policy = True
                else:
                    meta.candidate_sets.append(name)
                base_po_body = _remove_junos_policy_item(base_po_body, kind, name)

        for kind in ("as-path", "community"):
            for m in re.finditer(
                rf"^\s*{kind}\s+(\S+)\s+[^;]+;", cand_po_body, re.MULTILINE
            ):
                name = m.group(1)
                if name != "path-regexp":
                    meta.candidate_sets.append(name)
                    base_po_body = _remove_junos_policy_item(base_po_body, kind, name)

        indented_cand = "\n".join(
            ("    " + ln if ln.strip() else "") for ln in cand_po_body.splitlines()
        )
        new_po_block = (
            baseline[po_start:po_body_start]
            + base_po_body.rstrip()
            + "\n"
            + indented_cand
            + "\n}"
        )
        merged_base = baseline[:po_start] + new_po_block + baseline[po_end:]

        # Attach policy in protocols { bgp { ... } }
        if meta.has_bgp_section:
            in_att = re.findall(
                r"\bimport\s+(?:\[\s*([^\]]+)\]|([A-Za-z0-9_.\-]+))\s*;",
                cand_proto_body,
            )
            out_att = re.findall(
                r"\bexport\s+(?:\[\s*([^\]]+)\]|([A-Za-z0-9_.\-]+))\s*;",
                cand_proto_body,
            )
            in_names = [
                tok for pair in in_att for tok in (" ".join(pair)).split() if tok
            ]
            out_names = [
                tok for pair in out_att for tok in (" ".join(pair)).split() if tok
            ]
            meta.attached_in_policies.extend(in_names)
            if out_names and not in_names:
                meta.attached_out_only = True
            for grp_match in in_att:
                expr = (
                    f"[ {grp_match[0].strip()} ]"
                    if grp_match[0].strip()
                    else grp_match[1].strip()
                )
                merged_base = merged_base.replace(
                    "import IMPORT-TRANSIT;", f"import {expr};", 1
                )
            for grp_match in out_att:
                expr = (
                    f"[ {grp_match[0].strip()} ]"
                    if grp_match[0].strip()
                    else grp_match[1].strip()
                )
                merged_base = merged_base.replace(
                    "export EXPORT-TRANSIT;", f"export {expr};", 1
                )
        else:
            new_guards = [
                p
                for p in meta.candidate_policies
                if p not in _BASELINE_INBOUND_POLICIES["juniper_junos"]
                and p not in _BASELINE_OUTBOUND_POLICIES["juniper_junos"]
            ]
            if new_guards:
                chain_str = " ".join(new_guards)
                merged_base = merged_base.replace(
                    "import IMPORT-TRANSIT;",
                    f"import [ {chain_str} IMPORT-TRANSIT ];",
                )
                merged_base = merged_base.replace(
                    "import IMPORT-PEERS;",
                    f"import [ {chain_str} IMPORT-PEERS ];",
                )
                meta.attached_in_policies = new_guards
            else:
                meta.attached_in_policies = ["IMPORT-TRANSIT"]

        # Check unreferenced sets inside policy-statements
        merged_po_span = _find_top_level_block(merged_base, "policy-options")
        merged_po_text = (
            merged_base[merged_po_span[1] : merged_po_span[2] - 1]
            if merged_po_span
            else merged_base
        )
        stmts_text = "\n".join(
            _extract_brace_body(merged_po_text, m.end())
            for m in re.finditer(r"policy-statement\s+\S+\s*\{", merged_po_text)
        )
        for sname in meta.candidate_sets:
            if not re.search(rf"\b{re.escape(sname)}\b", stmts_text):
                meta.unreferenced_sets.append(sname)

        return merged_base, meta

    # ------------------------------------------------------------------ #
    # Diagnostic helpers
    # ------------------------------------------------------------------ #
    def _pick_rogue_as(self, candidate: CandidateMitigation, vendor: str) -> int:
        text = candidate.configuration_commands
        if vendor in ("cisco_ios", "cisco_iosxr"):
            for pat in (
                r"AS-(?:PATH-)?ROGUE-(\d+)",
                r"originates-from\s+['\"](\d+)['\"]",
                r"passes-through\s+['\"](\d+)['\"]",
                r"(?:ios-regex|dfa-regex)\s+['\"][^'\"]*?(\d{2,})[^'\"]*['\"]",
                r"match\s+as-path\s+(\d+)",
            ):
                m = re.search(pat, text)
                if m:
                    return int(m.group(1))
        else:
            for pat in (
                r"as-path\s+\S+\s+\"[^\"]*?(\d{2,})[^\"]*\"",
                r"as-path\s+path-regexp\s+\"[^\"]*?(\d{2,})\"",
            ):
                m = re.search(pat, text)
                if m:
                    return int(m.group(1))
        return DEFAULT_ROGUE_AS

    @staticmethod
    def _syntax_traceback(
        vendor: str, label: str, errors: list[str], engine: str = "L1-prefilter"
    ) -> str:
        lines = [
            f"[SYNTAX] {label} ({vendor}, engine={engine}) failed structural validation:"
        ]
        for e in errors:
            lines.append(f"    - {e}")
        lines.append(
            "Repair hint: correct the vendor configuration syntax, then re-submit ΔCk."
        )
        return "\n".join(lines)

    @staticmethod
    def _failure_traceback(
        *,
        engine: str,
        vendor: str,
        rogue_prefix: str,
        rogue_asn: int,
        rogue_as_path: Sequence[int],
        rogue_isolated: bool,
        reach_ok: bool,
        broken: list[str],
        total: int,
        blast: float,
        loop_free: bool,
        loop_issues: list[str],
        extra_notes: Sequence[str],
        expect_benign_allow: bool = False,
    ) -> str:
        lines = [
            f"[DIGITAL-TWIN] V(C0 ⊕ ΔCk) = FALSE  (engine={engine}, vendor={vendor})",
            f"  ReachabilityPreserved(T_legit) = {reach_ok}",
            f"  LoopFree()                     = {loop_free}",
            (
                f"  Allows(Benign_route)           = {rogue_isolated}"
                if expect_benign_allow
                else f"  Isolates(Path_rogue)           = {rogue_isolated}"
            ),
        ]
        if not rogue_isolated:
            if expect_benign_allow:
                lines.append(
                    f"  ! BENIGN ROUTE BLOCKED: {rogue_prefix} (asPath={list(rogue_as_path)}, "
                    f"origin AS{rogue_asn}) was DENIED/DROPPED."
                )
            else:
                lines.append(
                    f"  ! ROGUE PATH NOT ISOLATED: {rogue_prefix} (asPath={list(rogue_as_path)}, "
                    f"origin AS{rogue_asn}) is still ACCEPTED/PERMITTED."
                )
        if not reach_ok:
            lines.append(
                f"  ! COLLATERAL BLAST RADIUS = {blast}%  ({len(broken)}/{total} "
                f"legitimate prefixes blackholed)"
            )
            for p in broken:
                lines.append(f"      - blackholed legitimate prefix: {p}")
            lines.append(
                "      Repair hint: remove overly broad prefix ranges (`le 32`, `orlonger`, "
                "covering supernets) or match the specific rogue origin AS / exact prefix."
            )
        if not loop_free:
            for li in loop_issues:
                lines.append(f"  ! LOOP: {li}")
            lines.append(
                "      Repair hint: remove self-referential policy calls / repeated-AS / self-AS permits."
            )
        for note in extra_notes:
            lines.append(f"  ! DETAIL: {note}")
        return "\n".join(lines)
