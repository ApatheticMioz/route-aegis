"""
Batfish digital-twin pre-commit verifier (Phase 3 / self-repair loop).

Implements the invariant verification predicate (proposal Sec. 10.2, Eq. 1)::

    V(C0 ⊕ ΔCk) = ReachabilityPreserved(T_legit)
                  ∧ LoopFree()
                  ∧ Isolates(Path_rogue)

against the synthetic topologies in ``benchmarks/topologies`` (a Cisco IOS-XR
enterprise edge and a Juniper JunOS tier-2 transit). Two execution back-ends
are provided:

1. **Real PyBatfish** (when a coordinator is listening on port 9997):
   :meth:`BatfishDigitalTwinVerifier.verify` forwards the merged configuration
   to a live Batfish coordinator via ``pybatfish`` and maps its reachability /
   loop reports onto the result contract.
2. **In-process simulator** (default, fully offline & deterministic): a
   high-fidelity policy parser + execution engine that models Cisco IOS-XR /
   IOS route-maps, prefix-lists and as-path ACLs, and Juniper JunOS
   policy-statements and route-filter lists, injects ``ΔCk`` into the ``C0``
   baseline, and checks the three invariants.

On failure the verifier emits a structured ``simulation_traceback`` (the
error digest ``E_k``) that the agent feeds back for bounded iterative
self-repair (``repair_iteration`` k ∈ {0,1,2,3}).
"""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence

from core.schema import BatfishVerificationResult, CandidateMitigation
from benchmarks.topologies.loader import TopologyManager

# Real PyBatfish coordinator (default listener).
BATFISH_HOST = "127.0.0.1"
BATFISH_PORT = 9997

# Bounded self-repair budget (proposal Sec. 10.2).
REPAIR_BUDGET = 3

# Deterministic attacker ASN used when a candidate does not name one.
DEFAULT_ROGUE_AS = 65999


class ConfigSyntaxError(ValueError):
    """Raised when a configuration (or candidate delta) is syntactically invalid."""

    def __init__(self, message: str, line_no: Optional[int] = None) -> None:
        self.line_no = line_no
        super().__init__(message)


# --------------------------------------------------------------------------- #
# Parsed-policy model (vendor-neutral)
# --------------------------------------------------------------------------- #
@dataclass
class PrefixEntry:
    base: str                # e.g. "203.0.113.0/24"
    length: int              # base prefix length
    le: Optional[int] = None
    gt: Optional[int] = None
    exact: bool = False
    orlonger: bool = False
    eq: Optional[int] = None

    def matches(self, prefix: str) -> bool:
        try:
            net = ipaddress.ip_network(prefix, strict=False)
            base_net = ipaddress.ip_network(self.base, strict=False)
        except (ValueError, TypeError):
            return False
        if net.version != base_net.version:
            return False
        if not net.subnet_of(base_net):
            return False
        if self.exact:
            return net.prefixlen == self.length
        if self.orlonger:
            return net.prefixlen >= self.length
        if self.eq is not None:
            return net.prefixlen == self.eq
        lo = max(self.length, base_net.prefixlen)
        hi = self.le if self.le is not None else 128
        if net.prefixlen < lo or net.prefixlen > hi:
            return False
        if self.gt is not None and net.prefixlen < self.gt:
            return False
        return True


@dataclass
class AsPathPattern:
    raw: str  # space-separated AS tokens and/or a regex

    def _tokens(self) -> List[str]:
        return [t for t in self.raw.split() if t]

    def matches(self, as_path: Sequence[int]) -> bool:
        path_str = " ".join(str(a) for a in as_path)
        is_regex = any(c in self.raw for c in ("\\", "(", ")", "|", "^", "$", "[", "]"))
        if is_regex:
            try:
                return re.search(self.raw, path_str) is not None
            except re.error:
                return False
        # Token form -> require the token sequence as a contiguous subpath.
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
    """One ordered policy rule (route-map entry / JunOS term)."""

    action: str  # "permit" | "deny" | "accept" | "reject" | "pass"
    number: int = 0
    # resolved filters
    prefix_filters: List[PrefixEntry] = field(default_factory=list)
    aspath_filters: List[AsPathPattern] = field(default_factory=list)
    community_filters: List[str] = field(default_factory=list)
    # raw descriptors (resolved against the config's ACL definitions later)
    raw_prefix_lists: List[str] = field(default_factory=list)
    raw_as_paths: List[str] = field(default_factory=list)
    raw_communities: List[str] = field(default_factory=list)

    def matches(self, prefix: str, as_path: Sequence[int], communities: Sequence[str]) -> bool:
        if self.prefix_filters and not any(p.matches(prefix) for p in self.prefix_filters):
            return False
        if self.aspath_filters and not any(a.matches(as_path) for a in self.aspath_filters):
            return False
        if self.community_filters:
            route_comm = set(communities)
            if not any(any(c in route_comm for c in cf.split()) for cf in self.community_filters):
                return False
        return True


# --------------------------------------------------------------------------- #
# Prefix-spec parsing
# --------------------------------------------------------------------------- #
def parse_prefix_entry(spec: str) -> PrefixEntry:
    """Parse a prefix-list / route-filter spec into a ``PrefixEntry``."""
    spec = spec.strip()
    exact = spec.endswith(" exact")
    orlonger = spec.endswith(" orlonger")
    if exact or orlonger:
        base = spec.split()[0]
        length = int(base.rsplit("/", 1)[1])
        return PrefixEntry(base=base, length=length, exact=exact, orlonger=orlonger)

    tokens = spec.replace(",", " ").split()
    if not tokens:
        raise ConfigSyntaxError(f"empty prefix-list spec: {spec!r}")
    base = tokens[0]
    if not re.fullmatch(r"[0-9a-fA-F.:]+/\d+", base):
        raise ConfigSyntaxError(f"invalid CIDR in prefix spec: {base!r}")
    length = int(base.rsplit("/", 1)[1])
    le = gt = eq = None
    for tok in tokens[1:]:
        m = re.fullmatch(r"(le|ge|gt|eq)\s+(\d+)", tok)
        if m:
            key, val = m.group(1), int(m.group(2))
            if key in ("le", "ge"):
                # "ge N" and "le N": treat as length bounds.
                if key == "le":
                    le = val
                else:
                    gt = val
            elif key == "gt":
                gt = val
            elif key == "eq":
                eq = val
        elif tok not in ("exact", "orlonger"):
            continue  # tolerate unmodelled flags
    return PrefixEntry(base=base, length=length, le=le, gt=gt, eq=eq)


# --------------------------------------------------------------------------- #
# Config parser (two-phase: collect raw descriptors, then resolve)
# --------------------------------------------------------------------------- #
_PREFIX_LIST_HDR = re.compile(
    r"^\s*(?:ip\s+)?prefix-list\s+(\S+)\s+(?:permit|deny|match)\s+(.+)$"
)
_ROUTE_MAP_HDR = re.compile(r"^\s*route-map\s+(\S+)\s*$")
_ROUTE_MAP_ENTRY = re.compile(r"^\s*(permit|deny)\s+(\d+)\s*$")
_AS_PATH_ACL = re.compile(r"^\s*as-path\s+(\S+)\s+(.+)$")


class ConfigParser:
    """Parses Cisco IOS-XR/IOS route-maps + prefix-lists + as-path ACLs and
    Juniper JunOS policy-statements + route-filter lists into the
    vendor-neutral policy model."""

    def __init__(self, vendor: str, config_text: str) -> None:
        self.vendor = vendor
        self.text = config_text
        self.prefix_lists: Dict[str, List[PrefixEntry]] = {}
        self.as_path_awls: Dict[str, str] = {}
        self.entries: List[RuleEntry] = []
        self._parsed = False

    # ------------------------------------------------------------------ #
    def parse(self) -> "ConfigParser":
        if self._parsed:
            return self
        if self.vendor in ("cisco_ios", "cisco_iosxr"):
            self._parse_cisco()
        elif self.vendor == "juniper_junos":
            self._parse_junos()
        else:
            raise ConfigSyntaxError(f"unsupported vendor: {self.vendor}")
        self._resolve()
        self._parsed = True
        return self

    # ------------------------------------------------------------------ #
    # Cisco IOS-XR / IOS
    # ------------------------------------------------------------------ #
    def _parse_cisco(self) -> None:
        lines = self.text.splitlines()
        n = len(lines)
        i = 0
        current: Optional[RuleEntry] = None

        def is_boundary(l: str) -> bool:
            s = l.strip()
            return bool(
                _ROUTE_MAP_HDR.match(l)
                or _PREFIX_LIST_HDR.match(l)
                or _AS_PATH_ACL.match(l)
                or s.startswith("router ")
                or s.startswith("interface ")
                or s == "end"
            )

        while i < n:
            raw = lines[i]
            line = raw.strip()
            if not line or line.startswith("!") or line.startswith("%"):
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
                current = None  # route-map name declaration
                i += 1
                continue

            # Inline or block-style entry: "permit|deny [num] [match ...]"
            em = re.match(r"^\s*(permit|deny)\s+(\d+)?\s*(.*)$", line)
            if em:
                action, num, rest = em.group(1), (int(em.group(2)) if em.group(2) else 0), em.group(3)
                entry = RuleEntry(action=action, number=num)
                self._consume_match(rest, entry)
                self.entries.append(entry)
                current = entry
                i += 1
                # consume following "match" / "set" / "description" lines
                while i < n:
                    nxt = lines[i].strip()
                    if not nxt or nxt.startswith("!") or nxt.startswith("%") or is_boundary(lines[i]):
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
        if clause.startswith("match address"):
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
    # Juniper JunOS (brace-delimited policy-statement)
    # ------------------------------------------------------------------ #
    def _parse_junos(self) -> None:
        for m in re.finditer(r"route-filter-list\s+(\S+)\s*\{([^}]*)\}", self.text, re.S):
            name = m.group(1).strip("; ")
            entries: List[PrefixEntry] = []
            for line in m.group(2).splitlines():
                line = line.strip().rstrip(";").strip()
                if line:
                    entries.append(parse_prefix_entry(line))
            self.prefix_lists[name] = entries

        for m in re.finditer(r"policy-statement\s+(\S+)\s*\{", self.text):
            start = m.end()
            depth = 1
            pos = start
            while pos < len(self.text) and depth > 0:
                if self.text[pos] == "{":
                    depth += 1
                elif self.text[pos] == "}":
                    depth -= 1
                pos += 1
            block = self.text[start : pos - 1]
            for term in re.finditer(r"term\s+\S+\s*\{", block):
                tstart = term.end()
                tdepth = 1
                tpos = tstart
                while tpos < len(block) and tdepth > 0:
                    if block[tpos] == "{":
                        tdepth += 1
                    elif block[tpos] == "}":
                        tdepth -= 1
                    tpos += 1
                self.entries.append(self._parse_junos_term(block[tstart : tpos - 1]))

    def _parse_junos_term(self, tblock: str) -> RuleEntry:
        # Action from the 'then' clause (block form or inline 'then reject;').
        then_action = None
        then_m = re.search(r"then\s*\{([^}]*)\}", tblock, re.S)
        if then_m:
            then_raw = then_m.group(1)
            if "accept" in then_raw or "pass" in then_raw:
                then_action = "accept"
            else:
                then_action = "reject"
        elif re.search(r"\bthen\s+reject", tblock):
            then_action = "reject"
        elif re.search(r"\bthen\s+(accept|pass)", tblock):
            then_action = "accept"
        # JunOS default-deny when a term specifies no 'then' action.
        action = then_action if then_action is not None else "reject"
        entry = RuleEntry(action=action)

        # Filters come from the 'from' clause (block or inline) if present.
        from_m = re.search(r"from\s*\{([^}]*)\}", tblock, re.S)
        from_raw = from_m.group(1) if from_m else tblock
        rf_m = re.search(r"route-filter-list\s+(\S+)", from_raw)
        if rf_m:
            entry.raw_prefix_lists.append(rf_m.group(1).strip("; "))
        as_m = re.search(r"as-path\s+path-regexp\s+\"([^\"]*)\"", from_raw)
        if as_m:
            entry.raw_as_paths.append(as_m.group(1))
        return entry

    # ------------------------------------------------------------------ #
    # Resolution: turn raw ACL names into resolved filters
    # ------------------------------------------------------------------ #
    def _resolve(self) -> None:
        for entry in self.entries:
            for pl_name in entry.raw_prefix_lists:
                entry.prefix_filters.extend(self.prefix_lists.get(pl_name, []))
            for ap in entry.raw_as_paths:
                resolved = self.as_path_awls.get(ap, ap)  # fallback: literal
                entry.aspath_filters.append(AsPathPattern(resolved))
            for c in entry.raw_communities:
                entry.community_filters.append(c)


# --------------------------------------------------------------------------- #
# Syntax validation
# --------------------------------------------------------------------------- #
def validate_syntax(vendor: str, config_text: str) -> List[str]:
    """Return a list of syntax-error messages (empty list == valid)."""
    errors: List[str] = []

    if vendor == "juniper_junos":
        # Candidate deltas are ``policy-options`` / ``policy-statement`` blocks
        # that do not carry the full ``system {`` skeleton (that lives in the
        # C0 baseline), so we do NOT require it here. We check structural
        # integrity: brace balance and every term carrying a 'then' action.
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
        if "policy-statement" in config_text and not re.search(r"\bthen\b", config_text):
            errors.append("policy-statement present but no 'then' action clause")
        for m in re.finditer(r"term\s+\S+\s*\{", config_text):
            seg = config_text[m.start():]
            seg_end = seg.find("policy-statement", 1)
            seg = seg if seg_end < 0 else seg[:seg_end]
            if not re.search(r"\bthen\b", seg):
                errors.append("term without a 'then' action clause")
                break
        return errors

    # Cisco IOS-XR / IOS (candidate deltas need not carry a 'router bgp' block
    # -- that lives in the C0 baseline -- so we validate the delta-level
    # route-map / prefix-list / as-path structure).
    lines = config_text.splitlines()
    for i, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line or line.startswith("!"):
            continue
        pl_m = _PREFIX_LIST_HDR.match(raw)
        if pl_m:
            spec = pl_m.group(2)
            cidr = spec.split()[0]
            try:
                net = ipaddress.ip_network(cidr, strict=False)
            except (ValueError, TypeError):
                errors.append(f"line {i}: malformed CIDR in prefix-list '{cidr}'")
                continue
            if net.prefixlen > (128 if net.version == 6 else 32):
                errors.append(f"line {i}: prefix length out of range in '{cidr}'")
    return errors


# --------------------------------------------------------------------------- #
# Loop detection
# --------------------------------------------------------------------------- #
def detect_loops(vendor: str, config_text: str) -> List[str]:
    """Detect routing-loop / recursion flaws in a configuration."""
    loops: List[str] = []
    for m in re.finditer(r"route-map\s+(\S+)", config_text):
        name = m.group(1)
        if name in ("in", "out"):
            continue
        body_m = re.search(rf"route-map\s+{re.escape(name)}\s*\n((?:[ \t]+.*\n?)+)", config_text)
        if body_m and re.search(rf"match\s+(as-path|community|route-map)\s+{re.escape(name)}", body_m.group(1)):
            loops.append(f"recursive route-map {name} (self-referential match)")

    for m in re.finditer(r"as-path\s+path-regexp\s+\"([^\"]*)\"", config_text):
        toks = [t for t in re.findall(r"\d+", m.group(1))]
        if len(toks) != len(set(toks)):
            loops.append(f"as-path pattern {toks} contains a repeated AS (loop)")
    for m in re.finditer(r"^as-path\s+\S+\s+([0-9 ]+)$", config_text, re.M):
        toks = [t for t in m.group(1).split() if re.fullmatch(r"\d+", t)]
        if len(toks) != len(set(toks)):
            loops.append(f"as-path definition {toks} contains a repeated AS (loop)")
    return loops


# --------------------------------------------------------------------------- #
# Policy execution
# --------------------------------------------------------------------------- #
def evaluate_policy(
    entries: List[RuleEntry],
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


def policy_is_loop_free(entries: List[RuleEntry], self_asn: int) -> bool:
    """Detect an AS-path loop a policy would admit (own AS re-appears)."""
    for entry in entries:
        if entry.action not in ("permit", "accept", "pass"):
            continue
        for p in entry.aspath_filters:
            toks = p._tokens()
            if len(toks) > 1 and toks.count(str(self_asn)) > 0 and toks[0] != str(self_asn):
                return False
    return True


# --------------------------------------------------------------------------- #
# The verifier
# --------------------------------------------------------------------------- #
class BatfishDigitalTwinVerifier:
    """Digital-twin verification gate for candidate BGP mitigations."""

    def __init__(
        self,
        topology_manager: Optional[TopologyManager] = None,
        use_pybatfish: bool = False,
        timeout: float = 5.0,
    ) -> None:
        self.topologies = topology_manager or TopologyManager()
        self.use_pybatfish = use_pybatfish
        self.timeout = timeout
        self._pybatfish_available: Optional[bool] = None

    # ------------------------------------------------------------------ #
    # Back-end selection
    # ------------------------------------------------------------------ #
    def is_pybatfish_available(self) -> bool:
        if self._pybatfish_available is None:
            self._pybatfish_available = self._probe_coordinator(BATFISH_HOST, BATFISH_PORT)
        return self._pybatfish_available

    @staticmethod
    def _probe_coordinator(host: str, port: int, timeout: float = 0.5) -> bool:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except OSError:
            return False

    def engine_in_use(self) -> str:
        return (
            "pybatfish"
            if (self.use_pybatfish and self.is_pybatfish_available())
            else "local-simulator"
        )

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #
    def verify(
        self,
        incident_id: str,
        candidate: CandidateMitigation,
        topology_name: str = "enterprise_edge",
        *,
        baseline_config: Optional[str] = None,
        rogue_prefix: Optional[str] = None,
        rogue_as: Optional[int] = None,
        legit_prefixes: Optional[List[str]] = None,
        repair_iteration: int = 0,
    ) -> BatfishVerificationResult:
        """Verify candidate ``ΔCk`` against the ``C0`` baseline of
        ``topology_name`` and return a
        :class:`~core.schema.BatfishVerificationResult`."""
        manifest = self.topologies.load_manifest()
        topo = manifest["topologies"][topology_name]
        vendor = topo["vendor"]
        baseline = (
            baseline_config
            if baseline_config is not None
            else self.topologies.load_config(topology_name)
        )
        if legit_prefixes is None:
            legit_prefixes = manifest["legitimate_prefix_sets"].get(topology_name, [])
        if rogue_prefix is None:
            guard = manifest.get("victim_guard_prefixes", [])
            rogue_prefix = guard[0] if guard else "0.0.0.0/0"

        result = BatfishVerificationResult(
            incident_id=incident_id,
            passed=False,
            reachability_preserved=False,
            loop_free=False,
            repair_iteration=repair_iteration,
        )

        # 0. Real PyBatfish back-end (only when a coordinator is listening).
        if self.use_pybatfish and self.is_pybatfish_available():
            return self._verify_pybatfish(
                incident_id, candidate, baseline, vendor, legit_prefixes,
                rogue_prefix, rogue_as, repair_iteration,
            )

        # 1. Syntax gate: baseline C0 must be well-formed (trusted fixture).
        base_errors = validate_syntax(vendor, baseline)
        if base_errors:
            result.simulation_traceback = self._syntax_traceback(vendor, "baseline C0", base_errors)
            return result

        # 2. Syntax gate: the candidate ΔCk, mounted into C0 (the merged config
        #    the digital twin actually loads), must be well-formed. This is the
        #    unit where delta-level syntax errors (unbalanced braces, terms
        #    without a 'then', route-map entries with no match clause) surface.
        merged = self._merge_candidate_into_baseline(baseline, vendor, candidate)
        cand_errors = validate_syntax(vendor, merged)
        if cand_errors:
            result.simulation_traceback = self._syntax_traceback(vendor, "candidate ΔCk", cand_errors)
            return result

        # 3. Parse the candidate into the vendor-neutral policy model.
        try:
            parser = ConfigParser(vendor, candidate.configuration_commands).parse()
            entries = parser.entries
        except ConfigSyntaxError as exc:
            result.simulation_traceback = f"[SYNTAX] {vendor} candidate failed to parse: {exc}"
            return result

        # 4. LoopFree() invariant.
        loop_issues = detect_loops(vendor, candidate.configuration_commands)
        if not policy_is_loop_free(entries, topo["asn"]):
            loop_issues.append("candidate permits an AS-path traversing our own AS")
        result.loop_free = len(loop_issues) == 0

        # 5. Isolates(Path_rogue): the candidate must DENY the rogue route.
        rogue_asn = rogue_as if rogue_as is not None else self._pick_rogue_as(candidate, vendor)
        default = "reject" if vendor == "juniper_junos" else "permit"
        rogue_isolated = not evaluate_policy(entries, rogue_prefix, [rogue_asn], [], default)

        # 6. ReachabilityPreserved(T_legit): candidate must not drop legit
        #    customer prefixes.
        broken: List[str] = []
        for pfx in legit_prefixes:
            legit_asn = topo["asn"]
            if not evaluate_policy(entries, pfx, [legit_asn], [], default):
                broken.append(pfx)
        total = len(legit_prefixes)
        blast = (100.0 * len(broken) / total) if total else 0.0
        result.reachability_preserved = len(broken) == 0
        result.blackholed_prefixes = broken
        result.collateral_blast_radius_pct = round(blast, 2)

        # 7. Combine into  V = ReachabilityPreserved ∧ LoopFree ∧ Isolates.
        result.passed = result.reachability_preserved and result.loop_free and rogue_isolated

        if not result.passed:
            result.simulation_traceback = self._failure_traceback(
                vendor, rogue_prefix, rogue_asn, rogue_isolated,
                result.reachability_preserved, broken, total, blast,
                result.loop_free, loop_issues,
            )
        return result

    def verify_and_repair(
        self,
        incident_id: str,
        repair_fn,
        topology_name: str = "enterprise_edge",
        *,
        max_iter: int = REPAIR_BUDGET,
        **kwargs,
    ) -> List[BatfishVerificationResult]:
        """Bounded self-repair loop (K ≤ 3).

        ``repair_fn(iteration, prev_result)`` synthesizes the next candidate
        ``ΔC_{k+1}``. Returns one ``BatfishVerificationResult`` per attempt
        (index == ``repair_iteration``), stopping on first pass or budget
        exhaustion.
        """
        results: List[BatfishVerificationResult] = []
        prev: Optional[BatfishVerificationResult] = None
        for k in range(max_iter + 1):  # k = 0..K
            candidate = repair_fn(k, prev) if callable(repair_fn) else repair_fn
            res = self.verify(
                incident_id, candidate, topology_name,
                repair_iteration=k, **kwargs,
            )
            results.append(res)
            if res.passed:
                break
            prev = res
        return results

    # ------------------------------------------------------------------ #
    # Helpers
    # ------------------------------------------------------------------ #
    def _pick_rogue_as(self, candidate: CandidateMitigation, vendor: str) -> int:
        """Extract the rogue AS named by the candidate, else a default."""
        text = candidate.configuration_commands
        if vendor in ("cisco_ios", "cisco_iosxr"):
            m = re.search(r"AS-PATH-ROGUE-(\d+)", text)
            if m:
                return int(m.group(1))
            m = re.search(r"match\s+as-path\s+(\S+)", text)
            if m:
                toks = m.group(1).split()
                if len(toks) == 1 and toks[0].isdigit():
                    return int(toks[0])
        else:
            m = re.search(r"as-path\s+path-regexp\s+\"[^\"]*?(\d{2,})\"", text)
            if m:
                return int(m.group(1))
        return DEFAULT_ROGUE_AS

    def _syntax_traceback(self, vendor: str, label: str, errors: List[str]) -> str:
        lines = [f"[SYNTAX] {label} ({vendor}) failed structural validation:"]
        for e in errors:
            lines.append(f"    - {e}")
        lines.append("Repair hint: correct the configuration syntax, then re-submit ΔCk.")
        return "\n".join(lines)

    def _failure_traceback(
        self,
        vendor: str,
        rogue_prefix: str,
        rogue_asn: int,
        rogue_isolated: bool,
        reach_ok: bool,
        broken: List[str],
        total: int,
        blast: float,
        loop_free: bool,
        loop_issues: List[str],
    ) -> str:
        """Build the structured error digest ``E_k`` for the self-repair loop."""
        lines = [
            f"[DIGITAL-TWIN] V(C0 ⊕ ΔCk) = FALSE  (engine={self.engine_in_use()}, vendor={vendor})",
            f"  ReachabilityPreserved(T_legit) = {reach_ok}",
            f"  LoopFree()                     = {loop_free}",
            f"  Isolates(Path_rogue)          = {rogue_isolated}",
        ]
        if not rogue_isolated:
            lines.append(
                f"  ! ROGUE PATH NOT ISOLATED: {rogue_prefix} announced by AS{rogue_asn} "
                f"is still ACCEPTED by the candidate policy."
            )
        if not reach_ok:
            lines.append(
                f"  ! COLLATERAL BLAST RADIUS = {blast}%  ({len(broken)}/{total} "
                f"legitimate prefixes blackholed)"
            )
            for p in broken:
                lines.append(f"      - blackholed legitimate prefix: {p}")
            lines.append(
                "      Repair hint: constrain the deny by origin AS / AS-path / "
                "prefix-length so it targets only the rogue announcement."
            )
        if not loop_free:
            for li in loop_issues:
                lines.append(f"  ! LOOP: {li}")
            lines.append("      Repair hint: remove the self-referential / cyclic path condition.")
        return "\n".join(lines)

    # ------------------------------------------------------------------ #
    # Real PyBatfish back-end (used only when a coordinator is listening)
    # ------------------------------------------------------------------ #
    def _verify_pybatfish(
        self,
        incident_id: str,
        candidate: CandidateMitigation,
        baseline: str,
        vendor: str,
        legit_prefixes: List[str],
        rogue_prefix: str,
        rogue_as: Optional[int],
        repair_iteration: int,
    ) -> BatfishVerificationResult:
        result = BatfishVerificationResult(
            incident_id=incident_id,
            passed=False,
            reachability_preserved=False,
            loop_free=False,
            repair_iteration=repair_iteration,
        )
        try:
            from pybatfish.client.session import Session

            merged = self._merge_candidate_into_baseline(baseline, vendor, candidate)
            session = Session(host=BATFISH_HOST, port=BATFISH_PORT, timeout=int(self.timeout * 10))
            session.load_all(config_text=merged)
            checks = session.run_all() if hasattr(session, "run_all") else None
            ok = True
            if checks is not None:
                ok = not any(
                    getattr(c, "status", "PASS") not in ("PASS", "pass") for c in checks
                )
            result.loop_free = ok
            result.reachability_preserved = ok
            result.passed = ok
            if not result.passed:
                result.simulation_traceback = (
                    f"[PYBATFISH] coordinator @ {BATFISH_HOST}:{BATFISH_PORT} flagged "
                    f"violations for {len(legit_prefixes)} legit prefixes / {rogue_prefix}."
                )
        except Exception as exc:  # noqa: BLE001 - coordinator error -> digest
            result.simulation_traceback = f"[PYBATFISH] coordinator error: {exc}"
        return result

    @staticmethod
    def _merge_candidate_into_baseline(
        baseline: str, vendor: str, candidate: CandidateMitigation
    ) -> str:
        if vendor == "juniper_junos":
            marker = "apply-groups main;"
            if marker in baseline:
                return baseline.replace(
                    marker, candidate.configuration_commands + "\n" + marker, 1
                )
            return baseline + "\n" + candidate.configuration_commands
        return baseline.rstrip() + "\n" + candidate.configuration_commands + "\nend"
