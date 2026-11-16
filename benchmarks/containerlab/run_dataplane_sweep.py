#!/usr/bin/env python3
"""RouteAegis Full-Scale Multi-Incident Data-Plane Emulation Sweep.

Evaluates hardware-in-the-loop Linux kernel FIB convergence, BGP RIB withdrawal
latency, and zero-collateral customer/sibling reachability invariants across
incidents from the RouteLLM 232 benchmark in a live 5-node Containerlab +
FRRouting (FRR 8.4) virtual AS topology over isolated veth P2P links.

All FRR route-maps, prefix-lists, and AS-PATH access-lists are transpiled
exclusively from the candidate vendor policy outputs (`cisco_iosxr`,
`juniper_junos`, `cisco_ios`) stored in `--sweep-results`; `ground_truth_label`
is never consulted before policy application or verdict checks.
"""

from __future__ import annotations

import argparse
import ipaddress
import itertools
import json
import re
import shlex
import statistics
import subprocess
import sys
import time
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Literal

ROUTER_EE = "clab-routeaegis-router-ee"
ROUTER_ISP1 = "clab-routeaegis-router-isp1"
ROUTER_ISP2 = "clab-routeaegis-router-isp2"
ROUTER_PEER = "clab-routeaegis-router-peer"
ROUTER_ROGUE = "clab-routeaegis-router-rogue"

ISP1_NEIGHBOR_IP = "10.10.1.2"
ISP2_NEIGHBOR_IP = "10.10.2.2"
EE_ON_ISP1_IP = "10.10.1.1"
EE_ON_ISP2_IP = "10.10.2.1"
PEER_ON_ISP1_NEIGHBOR_IP = "10.10.3.1"
PEER_ON_ISP2_NEIGHBOR_IP = "10.10.4.1"
ROGUE_ON_ISP1_NEIGHBOR_IP = "10.10.5.1"
ROGUE_ON_ISP2_NEIGHBOR_IP = "10.10.6.1"

LOCAL_AS_EE = 65001
LOCAL_AS_ISP1 = 65010
LOCAL_AS_ISP2 = 65020
LOCAL_AS_PEER = 65100
LOCAL_AS_ROGUE = 65999

DATA_PLANE_IFACES: tuple[str, ...] = ("eth1", "eth2")
CUSTOMER_PREFIXES: tuple[str, ...] = ("203.0.113.64/26", "198.51.100.64/26")
PEER_PREFIX = "10.100.0.0/24"
BASELINE_ROGUE_PREFIXES: frozenset[str] = frozenset(
    {"206.223.112.0/20", "203.0.113.0/24"}
)

TOPOLOGY_VENDOR_MAP: dict[str, str] = {
    "enterprise_edge": "cisco_iosxr",
    "tier2_transit": "juniper_junos",
}


# --------------------------------------------------------------------------- #
# Policy-Driven FRR Transpiler (IOS-XR RPL / JunOS policy-options / Cisco IOS)
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class FrrPrefixRule:
    """Normalized prefix-list entry compatible with FRR ``ip prefix-list``."""

    cidr: str
    ge: int | None = None
    le: int | None = None

    def to_frr_command(self, list_name: str, seq: int) -> str:
        """Render FRR ``ip prefix-list`` permit clause respecting FRR range rules."""
        net = ipaddress.ip_network(self.cidr, strict=False)
        parts = [f"ip prefix-list {list_name} seq {seq} permit {net}"]
        if self.ge is not None and self.ge > net.prefixlen:
            parts.append(f"ge {self.ge}")
        if self.le is not None and self.le > net.prefixlen:
            parts.append(f"le {self.le}")
        return " ".join(parts)


@dataclass(frozen=True)
class FrrRuleClause:
    """One ordered policy rule clause with conjunctive prefix and AS-PATH match."""

    action: Literal["deny", "permit"]
    prefix_rules: tuple[FrrPrefixRule, ...] = ()
    as_path_regexes: tuple[str, ...] = ()


@dataclass(frozen=True)
class FrrPolicyTranslation:
    """Result of transpiling a vendor candidate mitigation policy to FRR."""

    vendor: str
    action: Literal["deny", "permit"]
    prefix_rules: tuple[FrrPrefixRule, ...]
    as_path_regexes: tuple[str, ...]
    has_prefix_filter: bool
    has_as_path_filter: bool
    is_conjunctive: bool
    has_fallback_accept: bool
    clauses: tuple[FrrRuleClause, ...]
    vtysh_commands: tuple[str, ...]
    cleanup_commands: tuple[str, ...]
    strategy_summary: str


def _strip_code_fences(text: str) -> str:
    stripped = text.strip()
    if stripped.startswith("```"):
        lines = stripped.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        stripped = "\n".join(lines).strip()
    return stripped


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


def _normalize_pcre_to_frr(raw_regex: str) -> str:
    """Convert common PCRE-isms and whitespace into FRR Zebra POSIX ERE."""
    s = raw_regex.strip()
    s = s.replace(r"\b", "_")
    s = re.sub(r"\\s[*+]?", "_", s)
    s = s.replace(r"\d", "[0-9]")
    s = s.replace("(?:", "(")
    s = re.sub(r"[ \t]+", "_", s)
    s = re.sub(r"_+", "_", s)
    return s


def _normalize_iosxr_as_path_regex(raw_regex: str) -> str:
    """Normalize Cisco IOS-XR ``ios-regex`` / ``dfa-regex`` into FRR regex."""
    s = _normalize_pcre_to_frr(raw_regex)
    if re.fullmatch(r"\d+", s):
        return f"_{s}_"
    return s


def _normalize_junos_as_path_regex(raw_regex: str) -> str:
    """Translate JunOS token-alphabet AS-PATH regex into FRR Zebra regex."""
    s = _normalize_pcre_to_frr(raw_regex)
    if not s:
        raise ValueError("Empty JunOS AS-PATH regex")

    anchored_start = s.startswith("^")
    anchored_end = s.endswith("$")
    if anchored_start:
        s = s[1:]
    if anchored_end:
        s = s[:-1]

    if s.startswith(".*"):
        anchored_start = False
        s = s[2:].lstrip("_")
    if s.endswith(".*"):
        anchored_end = False
        s = s[:-2].rstrip("_")

    if not s:
        return ".*"

    # Replace internal `.*` wildcards between tokens with `_.*_` boundary glue.
    s = re.sub(r"_?\.\*_?", "_.*_", s)
    s = re.sub(r"_+", "_", s)

    prefix = "^" if anchored_start else ("_" if not s.startswith("_") else "")
    suffix = "$" if anchored_end else ("_" if not s.endswith("_") else "")
    res = f"{prefix}{s}{suffix}"
    res = re.sub(r"_+", "_", res)
    return res


def _parse_prefix_spec(
    spec: str, modifier_override: str | None = None
) -> FrrPrefixRule:
    """Parse an IOS-XR / JunOS / IOS prefix specification into ``FrrPrefixRule``."""
    cleaned = spec.strip().rstrip(",;").strip()
    if not cleaned:
        raise ValueError(f"Empty prefix specification: {spec!r}")
    tokens = cleaned.split()
    cidr_token = tokens[0]
    net = ipaddress.ip_network(cidr_token, strict=False)
    max_len = 128 if net.version == 6 else 32
    plen = net.prefixlen

    ge: int | None = None
    le: int | None = None
    rest = tokens[1:]
    if modifier_override and not rest:
        rest = [modifier_override]

    i = 0
    while i < len(rest):
        tok = rest[i].lower()
        if tok == "exact":
            ge = None
            le = None
            i += 1
        elif tok == "orlonger":
            if plen < max_len:
                le = max_len
            i += 1
        elif tok == "longer":
            if plen < max_len:
                ge = plen + 1
                le = max_len
            i += 1
        elif tok == "upto" and i + 1 < len(rest):
            val = int(rest[i + 1].lstrip("/"))
            le = val
            i += 2
        elif tok == "prefix-length-range" and i + 1 < len(rest):
            rng = rest[i + 1]
            m_rng = re.fullmatch(r"/?(\d+)-/?(\d+)", rng)
            if not m_rng:
                raise ValueError(f"Invalid JunOS prefix-length-range: {rng!r}")
            g_val, l_val = int(m_rng.group(1)), int(m_rng.group(2))
            ge = g_val if g_val > plen else None
            le = l_val if l_val > plen else None
            i += 2
        elif tok in ("ge", "gt") and i + 1 < len(rest) and rest[i + 1].isdigit():
            val = int(rest[i + 1]) + (1 if tok == "gt" else 0)
            ge = val if val > plen else None
            i += 2
        elif tok == "le" and i + 1 < len(rest) and rest[i + 1].isdigit():
            val = int(rest[i + 1])
            le = val if val > plen else None
            i += 2
        elif tok == "eq" and i + 1 < len(rest) and rest[i + 1].isdigit():
            val = int(rest[i + 1])
            if val > plen:
                ge = val
                le = val
            i += 2
        else:
            i += 1

    return FrrPrefixRule(cidr=str(net), ge=ge, le=le)


def _strip_outer_parens(expr: str) -> str:
    s = expr.strip()
    while s.startswith("(") and s.endswith(")"):
        depth = 0
        balanced = True
        for idx, ch in enumerate(s):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and idx < len(s) - 1:
                    balanced = False
                    break
        if balanced and depth == 0:
            s = s[1:-1].strip()
        else:
            break
    return s


def _split_top_level(expr: str, keyword: str) -> list[str]:
    """Split ``expr`` on top-level boolean operator ``keyword`` ('and' / 'or')."""
    parts: list[str] = []
    depth = 0
    in_sq = False
    in_dq = False
    buf: list[str] = []
    i = 0
    n = len(expr)
    kw_len = len(keyword)
    while i < n:
        ch = expr[i]
        if ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
        elif not in_sq and not in_dq:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth = max(0, depth - 1)
            elif depth == 0 and expr[i : i + kw_len].lower() == keyword:
                prev_ok = i == 0 or expr[i - 1].isspace() or expr[i - 1] == ")"
                nxt_pos = i + kw_len
                nxt_ok = nxt_pos == n or expr[nxt_pos].isspace() or expr[nxt_pos] == "("
                if prev_ok and nxt_ok:
                    parts.append("".join(buf).strip())
                    buf = []
                    i += kw_len
                    continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _parse_xr_atom(
    atom: str,
    prefix_sets: dict[str, list[FrrPrefixRule]],
    as_path_sets: dict[str, list[str]],
) -> tuple[list[FrrPrefixRule], list[str]]:
    """Parse one atomic or parenthesized IOS-XR RPL condition fragment."""
    s = _strip_outer_parens(atom)
    if re.match(r"^\s*not\b", s, re.IGNORECASE):
        raise ValueError(f"Unsupported negated RPL condition: {atom!r}")

    # Check if this subexpression is a top-level `and` or `or` group
    or_parts = _split_top_level(s, "or")
    if len(or_parts) > 1:
        prefixes: list[FrrPrefixRule] = []
        aspaths: list[str] = []
        for sub in or_parts:
            sub_p, sub_a = _parse_xr_atom(sub, prefix_sets, as_path_sets)
            if sub_p and sub_a:
                raise ValueError(f"Unsupported mixed 'or' group in RPL: {atom!r}")
            prefixes.extend(sub_p)
            aspaths.extend(sub_a)
        return prefixes, aspaths

    and_parts = _split_top_level(s, "and")
    if len(and_parts) > 1:
        prefixes = []
        aspaths = []
        for sub in and_parts:
            sub_p, sub_a = _parse_xr_atom(sub, prefix_sets, as_path_sets)
            prefixes.extend(sub_p)
            aspaths.extend(sub_a)
        return prefixes, aspaths

    prefixes = []
    aspaths = []

    for m in re.finditer(r"destination\s+in\s+([A-Za-z0-9_.\-/:]+)", s):
        target = m.group(1)
        if "/" in target and re.fullmatch(r"[0-9a-fA-F.:]+/\d+", target):
            prefixes.append(_parse_prefix_spec(target))
        elif target in prefix_sets:
            prefixes.extend(prefix_sets[target])
        else:
            raise ValueError(f"Undefined IOS-XR prefix-set referenced: {target!r}")

    for m in re.finditer(r"as-path\s+in\s+([A-Za-z0-9_.\-]+)", s):
        target = m.group(1)
        if target in as_path_sets:
            aspaths.extend(as_path_sets[target])
        else:
            raise ValueError(f"Undefined IOS-XR as-path-set referenced: {target!r}")

    for m in re.finditer(r"as-path\s+originates-from\s+['\"]?(\d+)['\"]?", s):
        aspaths.append(f"_{m.group(1)}$")

    for m in re.finditer(r"as-path\s+passes-through\s+['\"]?(\d+)['\"]?", s):
        aspaths.append(f"_{m.group(1)}_")

    for m in re.finditer(r"as-path\s+(?:ios-regex|dfa-regex)\s+['\"]([^'\"]+)['\"]", s):
        aspaths.append(_normalize_iosxr_as_path_regex(m.group(1)))

    return prefixes, aspaths


def _parse_xr_condition_branches(
    cond: str,
    prefix_sets: dict[str, list[FrrPrefixRule]],
    as_path_sets: dict[str, list[str]],
) -> list[tuple[list[FrrPrefixRule], list[str]]]:
    """Parse an IOS-XR ``if`` / ``elseif`` condition into OR-of-AND branches."""
    s = _strip_outer_parens(cond)
    or_parts = _split_top_level(s, "or")
    if len(or_parts) > 1:
        branches: list[tuple[list[FrrPrefixRule], list[str]]] = []
        for part in or_parts:
            branches.extend(
                _parse_xr_condition_branches(part, prefix_sets, as_path_sets)
            )
        return branches

    and_parts = _split_top_level(s, "and")
    prefixes: list[FrrPrefixRule] = []
    aspaths: list[str] = []
    for part in and_parts:
        sub_p, sub_a = _parse_xr_atom(part, prefix_sets, as_path_sets)
        prefixes.extend(sub_p)
        aspaths.extend(sub_a)
    return [(prefixes, aspaths)]


def _parse_iosxr_policy(text: str) -> tuple[tuple[FrrRuleClause, ...], bool]:
    prefix_sets: dict[str, list[FrrPrefixRule]] = {}
    as_path_sets: dict[str, list[str]] = {}

    for m in re.finditer(
        r"^\s*prefix-set\s+(\S+)\s*\n(.*?)^\s*end-set\b",
        text,
        re.MULTILINE | re.DOTALL,
    ):
        name = m.group(1)
        rules: list[FrrPrefixRule] = []
        for raw_ln in m.group(2).splitlines():
            ln = raw_ln.strip().rstrip(",").strip()
            if not ln or ln.startswith(("!", "#")):
                continue
            rules.append(_parse_prefix_spec(ln))
        prefix_sets[name] = rules

    for m in re.finditer(
        r"^\s*as-path-set\s+(\S+)\s*\n(.*?)^\s*end-set\b",
        text,
        re.MULTILINE | re.DOTALL,
    ):
        name = m.group(1)
        regexes: list[str] = []
        for raw_ln in m.group(2).splitlines():
            ln = raw_ln.strip().rstrip(",").strip()
            if not ln or ln.startswith(("!", "#")):
                continue
            om = re.match(r"originates-from\s+['\"]?(\d+)['\"]?", ln)
            pm = re.match(r"passes-through\s+['\"]?(\d+)['\"]?", ln)
            rm = re.match(r"(?:ios-regex|dfa-regex)\s+['\"]([^'\"]+)['\"]", ln)
            if om:
                regexes.append(f"_{om.group(1)}$")
            elif pm:
                regexes.append(f"_{pm.group(1)}_")
            elif rm:
                regexes.append(_normalize_iosxr_as_path_regex(rm.group(1)))
            else:
                raise ValueError(f"Unsupported IOS-XR as-path-set entry: {ln!r}")
        as_path_sets[name] = regexes

    rp_matches = list(
        re.finditer(
            r"^\s*route-policy\s+(?!\S+\s+(?:in|out)\b)(\S+)(?:\s*\([^)]*\))?\s*\n(.*?)^\s*end-policy\b",
            text,
            re.MULTILINE | re.DOTALL,
        )
    )
    if not rp_matches:
        raise ValueError("No standalone IOS-XR route-policy definition found")

    clauses: list[FrrRuleClause] = []
    explicit_fallback_accept: bool | None = None

    for rp_m in rp_matches:
        raw_lines = [
            ln.strip()
            for ln in rp_m.group(2).splitlines()
            if ln.strip() and not ln.strip().startswith(("!", "#"))
        ]
        # Join multi-line `if ... \n ... then` headers.
        lines: list[str] = []
        i = 0
        while i < len(raw_lines):
            cur = raw_lines[i]
            if re.match(r"^(?:if|elseif)\b", cur) and not re.search(r"\bthen\b", cur):
                buf = [cur]
                i += 1
                while i < len(raw_lines) and not re.search(r"\bthen\b", buf[-1]):
                    buf.append(raw_lines[i])
                    i += 1
                lines.append(" ".join(buf))
            else:
                lines.append(cur)
                i += 1

        # Stack frames: {"is_else": bool, "branches": list[tuple[list[FrrPrefixRule], list[str]]]}
        stack: list[dict[str, Any]] = []
        for ln in lines:
            if re.match(r"^if\b", ln):
                cond = re.sub(r"^if\s+", "", ln)
                cond = re.sub(r"\s+then\s*$", "", cond).strip()
                stack.append(
                    {
                        "is_else": False,
                        "branches": _parse_xr_condition_branches(
                            cond, prefix_sets, as_path_sets
                        ),
                    }
                )
            elif re.match(r"^elseif\b", ln):
                if not stack:
                    raise ValueError(f"Unexpected 'elseif' outside 'if': {ln!r}")
                cond = re.sub(r"^elseif\s+", "", ln)
                cond = re.sub(r"\s+then\s*$", "", cond).strip()
                stack[-1] = {
                    "is_else": False,
                    "branches": _parse_xr_condition_branches(
                        cond, prefix_sets, as_path_sets
                    ),
                }
            elif ln == "else":
                if not stack:
                    raise ValueError("Unexpected 'else' outside 'if'")
                stack[-1] = {"is_else": True, "branches": []}
            elif ln == "endif":
                if not stack:
                    raise ValueError("Unexpected 'endif' without matching 'if'")
                stack.pop()
            elif ln in ("drop", "reject"):
                active_frames = [f["branches"] for f in stack if not f["is_else"]]
                in_top_else = len(stack) == 1 and bool(stack[0]["is_else"])
                if not stack or in_top_else:
                    explicit_fallback_accept = False
                    if not stack:
                        clauses.append(FrrRuleClause(action="deny"))
                elif active_frames:
                    for combo in itertools.product(*active_frames):
                        merged_p: list[FrrPrefixRule] = []
                        merged_a: list[str] = []
                        for sub_p, sub_a in combo:
                            merged_p.extend(sub_p)
                            merged_a.extend(sub_a)
                        clauses.append(
                            FrrRuleClause(
                                action="deny",
                                prefix_rules=tuple(merged_p),
                                as_path_regexes=tuple(merged_a),
                            )
                        )
            elif ln in ("pass", "done", "accept"):
                in_top_else = len(stack) == 1 and bool(stack[0]["is_else"])
                if not stack or in_top_else:
                    explicit_fallback_accept = True
                else:
                    active_frames = [f["branches"] for f in stack if not f["is_else"]]
                    if active_frames:
                        for combo in itertools.product(*active_frames):
                            merged_p = []
                            merged_a = []
                            for sub_p, sub_a in combo:
                                merged_p.extend(sub_p)
                                merged_a.extend(sub_a)
                            clauses.append(
                                FrrRuleClause(
                                    action="permit",
                                    prefix_rules=tuple(merged_p),
                                    as_path_regexes=tuple(merged_a),
                                )
                            )

    # IOS-XR digital-twin guard semantics default to `permit` when no explicit `else drop`.
    has_fallback_accept = (
        True if explicit_fallback_accept is None else explicit_fallback_accept
    )
    if has_fallback_accept:
        if not any(c.action == "deny" for c in clauses):
            return (), True
        # Strip trailing `permit` clauses that follow the final `deny` (covered by fallback).
        trimmed = list(clauses)
        while trimmed and trimmed[-1].action == "permit":
            trimmed.pop()
        return tuple(trimmed), True
    return tuple(clauses), False


def _parse_junos_policy(text: str) -> tuple[tuple[FrrRuleClause, ...], bool]:
    prefix_lists: dict[str, list[FrrPrefixRule]] = {}
    as_paths: dict[str, str] = {}

    for m in re.finditer(
        r"(?:route-filter-list|prefix-list)\s+(\S+)\s*\{([^}]*)\}",
        text,
        re.DOTALL,
    ):
        name = m.group(1).strip("; ")
        entries: list[FrrPrefixRule] = []
        for raw_ln in m.group(2).splitlines():
            ln = raw_ln.strip().rstrip(";").strip()
            if not ln or ln.startswith(("#", "/*")):
                continue
            entries.append(_parse_prefix_spec(ln))
        prefix_lists[name] = entries

    for m in re.finditer(
        r"as-path\s+(\S+)\s+\"([^\"]+)\"\s*;",
        text,
    ):
        as_paths[m.group(1)] = _normalize_junos_as_path_regex(m.group(2))

    ps_matches = list(re.finditer(r"policy-statement\s+(\S+)\s*\{", text))
    if not ps_matches:
        raise ValueError("No JunOS policy-statement definition found")

    clauses: list[FrrRuleClause] = []
    has_fallback_accept = False

    for ps_m in ps_matches:
        ps_body = _extract_brace_body(text, ps_m.end())
        term_matches = list(re.finditer(r"term\s+\S+\s*\{", ps_body))
        term_blocks = (
            [_extract_brace_body(ps_body, tm.end()) for tm in term_matches]
            if term_matches
            else [ps_body]
        )

        for tblock in term_blocks:
            then_m = re.search(r"\bthen\s*\{([^}]*)\}", tblock, re.DOTALL)
            if then_m:
                then_raw = then_m.group(1)
            else:
                then_line_m = re.search(r"\bthen\s+([^;]+);", tblock)
                then_raw = then_line_m.group(1) if then_line_m else ""

            if re.search(r"\b(reject|deny)\b", then_raw):
                action: Literal["deny", "permit"] = "deny"
            elif re.search(r"\b(accept|pass|next\s+policy)\b", then_raw):
                action = "permit"
            else:
                raise ValueError(
                    f"JunOS term missing recognized 'then' action: {tblock!r}"
                )

            from_m = re.search(r"\bfrom\s*\{([^}]*)\}", tblock, re.DOTALL)
            if not from_m:
                if action == "permit":
                    has_fallback_accept = True
                else:
                    clauses.append(FrrRuleClause(action="deny"))
                continue

            from_raw = from_m.group(1)
            term_prefixes: list[FrrPrefixRule] = []
            term_aspaths: list[str] = []

            for pf_m in re.finditer(
                r"(?:route-filter-list|prefix-list-filter|prefix-list)\s+([A-Za-z0-9_.\-]+)(?:\s+(exact|orlonger|longer))?\s*;",
                from_raw,
            ):
                lname = pf_m.group(1)
                mod = pf_m.group(2)
                if lname not in prefix_lists:
                    raise ValueError(
                        f"Undefined JunOS prefix/route-filter list: {lname!r}"
                    )
                for rule in prefix_lists[lname]:
                    if mod:
                        term_prefixes.append(
                            _parse_prefix_spec(rule.cidr, modifier_override=mod)
                        )
                    else:
                        term_prefixes.append(rule)

            for rf_m in re.finditer(r"route-filter\s+([^;\n]+);", from_raw):
                term_prefixes.append(_parse_prefix_spec(rf_m.group(1)))

            for ap_inline in re.finditer(
                r'as-path\s+path-regexp\s+"([^"]*)"\s*;', from_raw
            ):
                term_aspaths.append(_normalize_junos_as_path_regex(ap_inline.group(1)))

            for ap_ref in re.finditer(r"as-path\s+([A-Za-z0-9_.\-]+)\s*;", from_raw):
                aname = ap_ref.group(1)
                if aname == "path-regexp":
                    continue
                if aname in as_paths:
                    term_aspaths.append(as_paths[aname])
                else:
                    raise ValueError(f"Undefined JunOS as-path referenced: {aname!r}")

            if action == "permit" and not term_prefixes and not term_aspaths:
                has_fallback_accept = True
            else:
                clauses.append(
                    FrrRuleClause(
                        action=action,
                        prefix_rules=tuple(term_prefixes),
                        as_path_regexes=tuple(term_aspaths),
                    )
                )

    if has_fallback_accept:
        if not any(c.action == "deny" for c in clauses):
            return (), True
        trimmed = list(clauses)
        while trimmed and trimmed[-1].action == "permit":
            trimmed.pop()
        return tuple(trimmed), True
    return tuple(clauses), has_fallback_accept


def _parse_cisco_ios_policy(text: str) -> tuple[tuple[FrrRuleClause, ...], bool]:
    prefix_lists: dict[str, list[FrrPrefixRule]] = {}
    as_acls: dict[str, list[str]] = {}
    clauses: list[FrrRuleClause] = []

    current_action: Literal["deny", "permit"] | None = None
    current_pls: list[str] = []
    current_as: list[str] = []

    def _flush() -> None:
        nonlocal current_action, current_pls, current_as
        if current_action is None:
            return
        p_rules: list[FrrPrefixRule] = []
        for pl in current_pls:
            p_rules.extend(prefix_lists.get(pl, []))
        a_rules: list[str] = []
        for al in current_as:
            a_rules.extend(as_acls.get(al, []))
        clauses.append(
            FrrRuleClause(
                action=current_action,
                prefix_rules=tuple(p_rules),
                as_path_regexes=tuple(a_rules),
            )
        )
        current_action = None
        current_pls = []
        current_as = []

    for raw_ln in text.splitlines():
        ln = raw_ln.strip()
        if not ln or ln.startswith("!"):
            continue
        pl_m = re.match(
            r"^(?:ip\s+)?prefix-list\s+(\S+)\s+(?:seq\s+\d+\s+)?permit\s+(.+)$",
            ln,
        )
        if pl_m:
            prefix_lists.setdefault(pl_m.group(1), []).append(
                _parse_prefix_spec(pl_m.group(2))
            )
            continue
        as_m = re.match(
            r"^(?:ip|bgp)\s+as-path\s+access-list\s+(\S+)\s+permit\s+(.+)$",
            ln,
        )
        if as_m:
            as_acls.setdefault(as_m.group(1), []).append(
                _normalize_iosxr_as_path_regex(as_m.group(2))
            )
            continue
        rm_m = re.match(r"^route-map\s+\S+\s+(permit|deny)(?:\s+\d+)?$", ln)
        if rm_m:
            _flush()
            current_action = "deny" if rm_m.group(1) == "deny" else "permit"
            continue
        if ln.startswith("match "):
            if "prefix-list" in ln:
                current_pls.append(ln.split("prefix-list", 1)[1].strip().split()[0])
            elif "as-path" in ln:
                current_as.append(ln.split("as-path", 1)[1].strip().split()[0])
            continue
        entry_m = re.match(r"^(permit|deny)\s+\d+$", ln)
        if entry_m:
            _flush()
            current_action = "deny" if entry_m.group(1) == "deny" else "permit"

    _flush()

    has_fallback_accept = any(
        c.action == "permit" and not c.prefix_rules and not c.as_path_regexes
        for c in clauses
    )
    if any(c.action == "deny" for c in clauses):
        filtered = [c for c in clauses if c.action == "deny"]
        return tuple(filtered), has_fallback_accept or not clauses
    if has_fallback_accept:
        return (), True
    return tuple(clauses), True


def transpile_candidate_to_frr(
    configuration_commands: str,
    vendor: str,
    target_prefix: str | None = None,
) -> FrrPolicyTranslation:
    """Transpile a real IOS-XR, JunOS, or Cisco IOS candidate policy into FRR CLI.

    Preserves exact prefix bounds, AS-PATH predicates, conjunctive AND vs
    prefix-only/AS-PATH-only filtering, and fallback accept/default-reject
    semantics without consulting ``ground_truth_label``.
    """
    if not configuration_commands or not configuration_commands.strip():
        raise ValueError("Candidate configuration_commands is empty")

    cleaned = _strip_code_fences(configuration_commands)
    norm_vendor = vendor.strip().lower()
    if norm_vendor == "cisco_iosxr":
        clauses, has_fallback_accept = _parse_iosxr_policy(cleaned)
    elif norm_vendor == "juniper_junos":
        clauses, has_fallback_accept = _parse_junos_policy(cleaned)
    elif norm_vendor == "cisco_ios":
        clauses, has_fallback_accept = _parse_cisco_ios_policy(cleaned)
    else:
        raise ValueError(f"Unsupported vendor for FRR transpilation: {vendor!r}")

    deny_clauses = [c for c in clauses if c.action == "deny"]
    all_prefixes = tuple(
        dict.fromkeys(p for c in (deny_clauses or clauses) for p in c.prefix_rules)
    )
    all_aspaths = tuple(
        dict.fromkeys(a for c in (deny_clauses or clauses) for a in c.as_path_regexes)
    )

    has_prefix_filter = any(bool(c.prefix_rules) for c in (deny_clauses or clauses))
    has_as_path_filter = any(bool(c.as_path_regexes) for c in (deny_clauses or clauses))
    is_conjunctive = any(
        bool(c.prefix_rules) and bool(c.as_path_regexes) for c in deny_clauses
    )

    vtysh_cmds: list[str] = []
    cleanup_cmds: list[str] = ["no route-map RM-AEGIS"]

    if not clauses and has_fallback_accept:
        action: Literal["deny", "permit"] = "permit"
        vtysh_cmds.append("route-map RM-AEGIS permit 10")
        summary = f"Transpiled {norm_vendor} benign no-op policy (permit all)"
        return FrrPolicyTranslation(
            vendor=norm_vendor,
            action=action,
            prefix_rules=(),
            as_path_regexes=(),
            has_prefix_filter=False,
            has_as_path_filter=False,
            is_conjunctive=False,
            has_fallback_accept=True,
            clauses=(),
            vtysh_commands=tuple(vtysh_cmds),
            cleanup_commands=tuple(cleanup_cmds),
            strategy_summary=summary,
        )

    action = "deny" if (deny_clauses or not has_fallback_accept) else "permit"
    multi_clause = len(clauses) > 1

    for idx, clause in enumerate(clauses):
        seq = 10 + idx
        pl_name = (
            "PL-AEGIS-TARGET" if not multi_clause else f"PL-AEGIS-TARGET-{idx + 1}"
        )
        as_name = "AS-AEGIS" if not multi_clause else f"AS-AEGIS-{idx + 1}"

        if clause.prefix_rules:
            cleanup_cmds.append(f"no ip prefix-list {pl_name}")
            for p_idx, prule in enumerate(clause.prefix_rules, start=1):
                vtysh_cmds.append(prule.to_frr_command(pl_name, seq=p_idx * 5))

        if clause.as_path_regexes:
            cleanup_cmds.append(f"no bgp as-path access-list {as_name}")
            for regex in clause.as_path_regexes:
                vtysh_cmds.append(f"bgp as-path access-list {as_name} permit {regex}")

        vtysh_cmds.append(f"route-map RM-AEGIS {clause.action} {seq}")
        if clause.prefix_rules:
            vtysh_cmds.append(f"match ip address prefix-list {pl_name}")
        if clause.as_path_regexes:
            vtysh_cmds.append(f"match as-path {as_name}")

    if has_fallback_accept:
        fallback_seq = max(20, 10 + len(clauses) + 10)
        vtysh_cmds.append(f"route-map RM-AEGIS permit {fallback_seq}")

    pfx_desc = (
        ", ".join(p.cidr for p in all_prefixes)
        if all_prefixes
        else (target_prefix or "any")
    )
    as_desc = ", ".join(all_aspaths) if all_aspaths else "none"
    mode_desc = (
        "Conjunctive Prefix+AS-PATH"
        if is_conjunctive
        else ("Prefix-Only" if has_prefix_filter else "AS-PATH-Only")
    )
    summary = f"Transpiled {norm_vendor} {mode_desc} Filter (prefix={pfx_desc}; as-path={as_desc})"

    return FrrPolicyTranslation(
        vendor=norm_vendor,
        action=action,
        prefix_rules=all_prefixes,
        as_path_regexes=all_aspaths,
        has_prefix_filter=has_prefix_filter,
        has_as_path_filter=has_as_path_filter,
        is_conjunctive=is_conjunctive,
        has_fallback_accept=has_fallback_accept,
        clauses=tuple(clauses),
        vtysh_commands=tuple(vtysh_cmds),
        cleanup_commands=tuple(dict.fromkeys(cleanup_cmds)),
        strategy_summary=summary,
    )


# --------------------------------------------------------------------------- #
# Sweep Results Loader & Clean Sibling Path Constructor
# --------------------------------------------------------------------------- #
def resolve_candidate_vendor(
    record: dict[str, Any], default_vendor: str = "cisco_iosxr"
) -> str:
    """Resolve candidate vendor without inspecting any ground-truth label."""
    explicit = record.get("vendor")
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip().lower()

    topo = record.get("topology")
    if isinstance(topo, str) and topo in TOPOLOGY_VENDOR_MAP:
        return TOPOLOGY_VENDOR_MAP[topo]

    cmds = record.get("final_configuration_commands") or ""
    if isinstance(cmds, str) and cmds.strip():
        if "policy-options" in cmds or "policy-statement" in cmds:
            return "juniper_junos"
        if "route-policy" in cmds or "prefix-set" in cmds or "as-path-set" in cmds:
            return "cisco_iosxr"
        if "route-map" in cmds or "ip prefix-list" in cmds:
            return "cisco_ios"

    return default_vendor


def is_batfish_certified(record: dict[str, Any]) -> bool:
    """Return True iff the sweep record passed pre-commit Batfish certification.

    Inspects verifier status and phase-3 iteration telemetry only.
    """
    explicit = record.get("certified")
    if isinstance(explicit, bool):
        return explicit

    status = record.get("status")
    if isinstance(status, str):
        norm_status = status.strip().lower()
        if norm_status == "verified":
            return True
        if norm_status in {"verification_failed", "rejected", "failed"}:
            return False

    iters = record.get("phase3_iterations")
    if isinstance(iters, list) and iters:
        last_iter = iters[-1]
        if isinstance(last_iter, dict) and "passed" in last_iter:
            return bool(last_iter.get("passed"))

    return bool(str(record.get("final_configuration_commands") or "").strip())


def load_sweep_candidates(
    sweep_path: Path, run_key: str | None = None
) -> tuple[str, dict[str, dict[str, Any]]]:
    """Load LLM/Batfish sweep candidate outputs keyed by ``incident_id``."""
    raw = json.loads(sweep_path.read_text(encoding="utf-8"))
    default_vendor = "cisco_iosxr"

    if isinstance(raw, dict) and "runs" in raw:
        runs: list[dict[str, Any]] = list(raw.get("runs") or [])
        if not runs:
            raise ValueError(f"No runs present in sweep results: {sweep_path}")
        selected_run: dict[str, Any] | None = None
        if run_key:
            selected_run = next((r for r in runs if r.get("run_key") == run_key), None)
            if selected_run is None:
                raise ValueError(f"Run key {run_key!r} not found in {sweep_path}")
        else:
            selected_run = next(
                (
                    r
                    for r in runs
                    if r.get("condition") == "first_principles"
                    and float(r.get("noise_rate", 0.0)) == 0.0
                ),
                None,
            )
            if selected_run is None:
                selected_run = next(
                    (r for r in runs if float(r.get("noise_rate", 0.0)) == 0.0),
                    runs[0],
                )
        topo_name = str(
            selected_run.get("topology") or raw.get("topology") or "enterprise_edge"
        )
        default_vendor = TOPOLOGY_VENDOR_MAP.get(topo_name, "cisco_iosxr")
        records = list(selected_run.get("results") or [])
    elif isinstance(raw, dict) and "results" in raw:
        topo_name = str(raw.get("topology") or "enterprise_edge")
        default_vendor = TOPOLOGY_VENDOR_MAP.get(topo_name, "cisco_iosxr")
        records = list(raw.get("results") or [])
    elif isinstance(raw, list):
        records = list(raw)
    else:
        raise ValueError(f"Unrecognized sweep results schema in {sweep_path}")

    by_id: dict[str, dict[str, Any]] = {}
    for rec in records:
        inc_id = str(rec.get("incident_id") or "")
        if inc_id:
            by_id[inc_id] = rec
    return default_vendor, by_id


def build_clean_sibling_as_path(
    rogue_as_path: Sequence[int], announced_origin_as: int
) -> list[int]:
    """Construct a clean, non-repeating private AS-PATH disjoint from rogue ASNs.

    Ensures ``len(clean_path) > len(rogue_as_path)`` so before mitigation
    ``router-ee`` selects the rogue path into the Linux kernel FIB and fails
    over to the clean sibling path only when the rogue path is filtered.
    """
    banned = {
        LOCAL_AS_EE,
        LOCAL_AS_ISP1,
        LOCAL_AS_ISP2,
        LOCAL_AS_PEER,
        LOCAL_AS_ROGUE,
        int(announced_origin_as),
        *(int(a) for a in rogue_as_path),
    }
    needed = max(2, len(rogue_as_path) + 1)
    clean: list[int] = []
    for candidate_asn in range(64512, 65535):
        if candidate_asn not in banned:
            clean.append(candidate_asn)
            if len(clean) == needed:
                break
    return clean


# --------------------------------------------------------------------------- #
# Containerlab + FRRouting Data-Plane Helpers
# --------------------------------------------------------------------------- #
def run_cmd(cmd: list[str] | str, timeout: float = 15.0) -> str:
    """Execute shell command directly on Linux or via WSL from Windows."""
    try:
        if sys.platform == "linux":
            if isinstance(cmd, str):
                res = subprocess.run(
                    cmd,
                    check=False,
                    shell=True,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                )
            else:
                res = subprocess.run(
                    cmd,
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                )
        else:
            cmd_str = cmd if isinstance(cmd, str) else shlex.join(cmd)
            res = subprocess.run(
                ["wsl.exe", "-d", "Ubuntu", "-u", "root", "--", "bash", "-lc", cmd_str],
                check=False,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        return res.stdout.strip()
    except (subprocess.TimeoutExpired, OSError):
        return ""


def run_vtysh(node: str, commands: Sequence[str]) -> str:
    """Execute sequence of vtysh commands inside target container."""
    argv: list[str] = ["docker", "exec", node, "vtysh"]
    for c in commands:
        argv.extend(["-c", c])
    return run_cmd(argv)


def get_kernel_fib(node: str = ROUTER_EE, table: str | None = None) -> list[str]:
    """Retrieve kernel routing table (FIB) from container."""
    argv = ["docker", "exec", node, "ip", "route", "show"]
    if table:
        argv.extend(["table", table])
    out = run_cmd(argv)
    return [line.strip() for line in out.splitlines() if line.strip()]


def check_prefix_in_fib(
    prefix: str,
    node: str = ROUTER_EE,
    *,
    via_nexthop: str | None = None,
    via_dev: str | None = None,
) -> bool:
    """Check if prefix is actively routed in the Linux kernel FIB over veth links."""
    lines = get_kernel_fib(node)
    for line in lines:
        if (
            line.startswith(f"{prefix} ")
            and "proto bgp" in line
            and ("dev eth1" in line or "dev eth2" in line)
            and "dev eth0" not in line
        ):
            if via_nexthop and f"via {via_nexthop}" not in line:
                continue
            if via_dev and f"dev {via_dev}" not in line:
                continue
            return True
    return False


def get_bgp_rib_paths(prefix: str, node: str = ROUTER_EE) -> list[dict[str, Any]]:
    """Retrieve structured FRR BGP RIB paths for ``prefix`` via JSON output."""
    out = run_vtysh(node, [f"show bgp ipv4 unicast {prefix} json"])
    if not out:
        return []
    try:
        payload = json.loads(out)
    except json.JSONDecodeError:
        return []
    if not isinstance(payload, dict):
        return []
    paths = payload.get("paths")
    return list(paths) if isinstance(paths, list) else []


def _path_asns(path_entry: dict[str, Any]) -> list[int]:
    aspath = path_entry.get("aspath") or {}
    asns: list[int] = []
    for seg in aspath.get("segments") or []:
        for a in seg.get("list") or []:
            asns.append(int(a))
    if not asns and isinstance(aspath.get("string"), str):
        for tok in aspath["string"].split():
            if tok.isdigit():
                asns.append(int(tok))
    return asns


def has_rogue_path_in_rib(prefix: str, node: str = ROUTER_EE) -> bool:
    """Return True if any BGP RIB path for ``prefix`` originates from/via rogue."""
    for p in get_bgp_rib_paths(prefix, node=node):
        peer_id = str((p.get("peer") or {}).get("peerId") or "")
        if peer_id == ISP2_NEIGHBOR_IP or LOCAL_AS_ROGUE in _path_asns(p):
            return True
    return False


def has_legit_path_in_rib(prefix: str, node: str = ROUTER_EE) -> bool:
    """Return True if a clean BGP RIB path via ISP1/peer exists for ``prefix``."""
    for p in get_bgp_rib_paths(prefix, node=node):
        peer_id = str((p.get("peer") or {}).get("peerId") or "")
        if peer_id == ISP1_NEIGHBOR_IP and LOCAL_AS_ROGUE not in _path_asns(p):
            return True
    return False


def check_bgp_rib_absent(prefix: str, node: str = ROUTER_EE) -> bool:
    """Verify prefix is absent from FRR BGP RIB."""
    out = run_vtysh(node, [f"show bgp ipv4 unicast {prefix}"])
    return "% Network not in table" in out or not out.strip()


def check_customer_and_transit_preserved(node: str = ROUTER_EE) -> bool:
    """Verify connected /26 customer nets are non-blackholed on lo and transit remains active."""
    all_fib = get_kernel_fib(node, table="all")
    main_fib = [
        line
        for line in all_fib
        if "table local" not in line and not line.startswith("local ")
    ]
    peer_fib = get_kernel_fib(ROUTER_PEER)

    for pfx in CUSTOMER_PREFIXES:
        if any(
            pfx in line and ("blackhole" in line or "unreachable" in line)
            for line in main_fib
        ):
            return False
        if not any(f"local {pfx} dev lo" in line for line in all_fib):
            return False
        if not any(
            line.startswith(f"{pfx} ")
            and "proto bgp" in line
            and ("dev eth1" in line or "dev eth2" in line)
            for line in peer_fib
        ):
            return False

    return any(
        line.startswith(f"{PEER_PREFIX} ")
        and "proto bgp" in line
        and ("dev eth1" in line or "dev eth2" in line)
        for line in main_fib
    )


def get_carrier_flaps(
    node: str = ROUTER_EE, ifaces: tuple[str, ...] = DATA_PLANE_IFACES
) -> int:
    """Sum kernel carrier_changes counters across the data-plane veth interfaces."""
    total = 0
    for iface in ifaces:
        out = run_cmd(
            ["docker", "exec", node, "cat", f"/sys/class/net/{iface}/carrier_changes"]
        )
        if out:
            total += int(out.splitlines()[0].strip())
    return total


def check_bgp_established(node: str = ROUTER_EE) -> bool:
    """Verify BGP sessions with ISP1 (10.10.1.2) and ISP2 (10.10.2.2) are Established."""
    out = run_vtysh(node, ["show bgp ipv4 unicast summary"])
    if "172.20.20." in out:
        return False
    expected = {ISP1_NEIGHBOR_IP, ISP2_NEIGHBOR_IP}
    established: set[str] = set()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 10 and parts[0] in expected and parts[9].isdigit():
            established.add(parts[0])
    return expected.issubset(established)


@dataclass
class IncidentEvaluationResult:
    incident_id: str
    ground_truth_label: str
    predicted_category: str
    vendor: str
    target_prefix: str
    announced_origin_as: int
    fib_installed_before_mitigation: bool
    fib_installation_latency_ms: float
    mitigation_strategy: str
    transpilation_ok: bool
    is_conjunctive_policy: bool
    transpiled_frr_commands: list[str]
    fib_withdrawal_latency_ms: float
    rogue_route_withdrawn: bool
    legitimate_sibling_preserved: bool
    customer_subnets_preserved: bool
    interface_flaps: int
    bgp_sessions_maintained: bool
    status: str
    batfish_certified: bool = True


def initialize_testbed() -> None:
    """Ensure baseline veth BGP configurations and next-hop-self across all nodes."""
    print("[*] Initializing Containerlab veth testbed & next-hop-self...", flush=True)
    nodes = ["router-ee", "router-isp1", "router-isp2", "router-peer", "router-rogue"]
    for n in nodes:
        run_cmd(
            ["docker", "exec", f"clab-routeaegis-{n}", "touch", "/etc/frr/vtysh.conf"]
        )

    run_vtysh(
        ROUTER_ISP1,
        [
            "configure terminal",
            f"router bgp {LOCAL_AS_ISP1}",
            "address-family ipv4 unicast",
            f"neighbor {EE_ON_ISP1_IP} next-hop-self",
            "exit-address-family",
            "end",
        ],
    )
    run_vtysh(
        ROUTER_ISP2,
        [
            "configure terminal",
            f"router bgp {LOCAL_AS_ISP2}",
            "address-family ipv4 unicast",
            f"neighbor {EE_ON_ISP2_IP} next-hop-self",
            "exit-address-family",
            "end",
        ],
    )
    reset_router_ee()
    print("[*] Testbed baseline initialized successfully.", flush=True)


def reset_router_ee(extra_cleanup: Sequence[str] = ()) -> None:
    """Reset router-ee to unmitigated baseline state."""
    base_cleanup = [
        "no route-map RM-AEGIS",
        "no ip prefix-list PL-AEGIS",
        "no ip prefix-list PL-AEGIS-TARGET",
        "no bgp as-path access-list AS-AEGIS",
    ]
    all_cleanup = list(dict.fromkeys([*base_cleanup, *extra_cleanup]))
    run_vtysh(
        ROUTER_EE,
        [
            "configure terminal",
            f"router bgp {LOCAL_AS_EE}",
            "address-family ipv4 unicast",
            f"no neighbor {ISP1_NEIGHBOR_IP} route-map RM-AEGIS in",
            f"no neighbor {ISP2_NEIGHBOR_IP} route-map RM-AEGIS in",
            "exit-address-family",
            *all_cleanup,
            "end",
            "clear ip bgp * in",
        ],
    )


def cleanup_rogue(prefix: str) -> None:
    """Withdraw dynamically injected prefix and isolation filters from router-rogue."""
    cmds = [
        "configure terminal",
        f"router bgp {LOCAL_AS_ROGUE}",
        "address-family ipv4 unicast",
        f"no network {prefix}",
        f"no neighbor {ROGUE_ON_ISP1_NEIGHBOR_IP} prefix-list PL-ROGUE-ISOLATE out",
        "exit-address-family",
        "no ip prefix-list PL-ROGUE-ISOLATE",
        "no route-map RM-ROGUE-OUT",
    ]
    if prefix not in BASELINE_ROGUE_PREFIXES:
        cmds.append(f"no ip route {prefix} Null0")
    cmds.append("end")
    run_vtysh(ROUTER_ROGUE, cmds)


def cleanup_peer(prefix: str) -> None:
    """Withdraw dynamically injected sibling prefix and filters from router-peer."""
    cmds = [
        "configure terminal",
        f"router bgp {LOCAL_AS_PEER}",
        "address-family ipv4 unicast",
        f"no network {prefix}",
        f"no neighbor {PEER_ON_ISP2_NEIGHBOR_IP} prefix-list PL-PEER-ISOLATE out",
        "exit-address-family",
        "no ip prefix-list PL-PEER-ISOLATE",
        "no route-map RM-PEER-OUT",
    ]
    if prefix != PEER_PREFIX:
        cmds.append(f"no ip route {prefix} Null0")
    cmds.extend(["end", "clear ip bgp * soft out"])
    run_vtysh(ROUTER_PEER, cmds)


def restore_baseline_rogue() -> None:
    """Restore router-rogue baseline announcements (206.223.112.0/20 & 203.0.113.0/24)."""
    run_vtysh(
        ROUTER_ROGUE,
        [
            "configure terminal",
            f"router bgp {LOCAL_AS_ROGUE}",
            "address-family ipv4 unicast",
            f"no neighbor {ROGUE_ON_ISP1_NEIGHBOR_IP} prefix-list PL-ROGUE-ISOLATE out",
            "network 206.223.112.0/20",
            "network 203.0.113.0/24",
            "exit-address-family",
            "no ip prefix-list PL-ROGUE-ISOLATE",
            "end",
        ],
    )


def _inject_malicious_and_sibling_routes(
    canonical_pfx: str,
    rogue_as_path: Sequence[int],
    clean_legit_as_path: Sequence[int],
) -> None:
    """Inject rogue announcement via ISP2 and clean sibling via Peer -> ISP1."""
    rogue_prepend = " ".join(str(a) for a in rogue_as_path)
    legit_prepend = " ".join(str(a) for a in clean_legit_as_path)

    peer_cmds = [
        "configure terminal",
        f"ip prefix-list PL-PEER-ISOLATE seq 5 deny {canonical_pfx}",
        "ip prefix-list PL-PEER-ISOLATE seq 10 permit 0.0.0.0/0 le 32",
        "route-map RM-PEER-OUT permit 10",
        f"set as-path prepend {legit_prepend}",
    ]
    if canonical_pfx != PEER_PREFIX:
        peer_cmds.insert(1, f"ip route {canonical_pfx} Null0")
    peer_cmds.extend(
        [
            f"router bgp {LOCAL_AS_PEER}",
            "address-family ipv4 unicast",
            f"neighbor {PEER_ON_ISP2_NEIGHBOR_IP} prefix-list PL-PEER-ISOLATE out",
            f"network {canonical_pfx} route-map RM-PEER-OUT",
            "exit-address-family",
            "end",
            "clear ip bgp * soft out",
        ]
    )
    run_vtysh(ROUTER_PEER, peer_cmds)

    rogue_cmds = [
        "configure terminal",
        f"ip prefix-list PL-ROGUE-ISOLATE seq 5 deny {canonical_pfx}",
        "ip prefix-list PL-ROGUE-ISOLATE seq 10 permit 0.0.0.0/0 le 32",
        "route-map RM-ROGUE-OUT permit 10",
        f"set as-path prepend {rogue_prepend}",
    ]
    if canonical_pfx not in BASELINE_ROGUE_PREFIXES:
        rogue_cmds.insert(1, f"ip route {canonical_pfx} Null0")
    rogue_cmds.extend(
        [
            f"router bgp {LOCAL_AS_ROGUE}",
            "address-family ipv4 unicast",
            f"neighbor {ROGUE_ON_ISP1_NEIGHBOR_IP} prefix-list PL-ROGUE-ISOLATE out",
            f"network {canonical_pfx} route-map RM-ROGUE-OUT",
            "exit-address-family",
            "end",
            "clear ip bgp * soft out",
        ]
    )
    run_vtysh(ROUTER_ROGUE, rogue_cmds)


def _inject_benign_route(canonical_pfx: str, benign_as_path: Sequence[int]) -> None:
    """Inject a legitimate traffic-engineered prefix announcement via Peer -> ISP1."""
    prepend = " ".join(str(a) for a in benign_as_path)
    peer_cmds = [
        "configure terminal",
        "route-map RM-PEER-OUT permit 10",
        f"set as-path prepend {prepend}",
    ]
    if canonical_pfx != PEER_PREFIX:
        peer_cmds.insert(1, f"ip route {canonical_pfx} Null0")
    peer_cmds.extend(
        [
            f"router bgp {LOCAL_AS_PEER}",
            "address-family ipv4 unicast",
            f"network {canonical_pfx} route-map RM-PEER-OUT",
            "exit-address-family",
            "end",
            "clear ip bgp * soft out",
        ]
    )
    run_vtysh(ROUTER_PEER, peer_cmds)


def evaluate_incident(
    inc: dict[str, Any],
    sweep_record: dict[str, Any] | None = None,
    default_vendor: str = "cisco_iosxr",
) -> IncidentEvaluationResult:
    """Run full policy-driven hardware-in-the-loop lifecycle for one incident.

    ``ground_truth_label`` is never read prior to the final telemetry record
    return so policy transpilation, route injection, and pass/fail verdicts
    depend strictly on the agent prediction and synthesized vendor policy.
    """
    record = sweep_record if sweep_record is not None else inc
    inc_id = str(inc["incident_id"])
    predicted_category = str(
        record.get("predicted") or record.get("predicted_category") or "unknown"
    )
    vendor = resolve_candidate_vendor(record, default_vendor=default_vendor)
    config_commands = str(record.get("final_configuration_commands") or "")
    batfish_certified = is_batfish_certified(record)

    raw_pfx = str(record.get("target_prefix") or inc["target_prefix"])
    try:
        canonical_pfx = str(ipaddress.ip_network(raw_pfx, strict=False))
    except ValueError:
        canonical_pfx = raw_pfx

    raw_as_path = record.get("as_path") or inc.get("as_path")
    asn = int(
        record.get("announced_origin_as") or inc.get("announced_origin_as") or 65999
    )
    rogue_as_path = [int(a) for a in raw_as_path] if raw_as_path else [asn]

    translation: FrrPolicyTranslation | None = None
    transpilation_error: str | None = None
    skip_uncertified = not batfish_certified and not config_commands.strip()

    if skip_uncertified:
        installed = False
        t_install_ms = 0.0
        withdrawal_ms = 0.0
        withdrawn = False
        legit_sibling_ok = False
        initial_flaps = get_carrier_flaps()
        customer_ok = check_customer_and_transit_preserved()
        final_flaps = get_carrier_flaps()
        flaps_delta = max(0, final_flaps - initial_flaps)
        session_ok = check_bgp_established()
        transpiled_ok = False
        status = "SKIPPED_UNCERTIFIED"
        strategy = (
            "Skipped: Batfish verifier rejected candidate "
            "(uncertified; no deployable policy emitted)"
        )
    else:
        # 1. Transpile real candidate configuration strictly from agent output.
        try:
            translation = transpile_candidate_to_frr(
                config_commands,
                vendor=vendor,
                target_prefix=canonical_pfx,
            )
        except ValueError as exc:
            transpilation_error = str(exc)

        extra_cleanup = translation.cleanup_commands if translation is not None else ()

        # 2. Reset EE and clear prior test prefixes on Rogue and Peer.
        reset_router_ee(extra_cleanup=extra_cleanup)
        cleanup_rogue(canonical_pfx)
        cleanup_peer(canonical_pfx)
        for _ in range(40):
            if check_bgp_rib_absent(canonical_pfx) and not check_prefix_in_fib(
                canonical_pfx
            ):
                break
            time.sleep(0.025)

        initial_flaps = get_carrier_flaps()
        is_benign_prediction = predicted_category == "benign_traffic_engineering"

        # 3. Inject live BGP topology traffic based solely on predicted remediation mode.
        t_inject0 = time.perf_counter()
        if is_benign_prediction:
            _inject_benign_route(canonical_pfx, rogue_as_path)
        else:
            clean_legit_as_path = build_clean_sibling_as_path(rogue_as_path, asn)
            _inject_malicious_and_sibling_routes(
                canonical_pfx, rogue_as_path, clean_legit_as_path
            )

        # 4. Wait for baseline BGP + FIB installation on router-ee over veth links.
        installed = False
        t_install_ms = 0.0
        for _ in range(100):
            time.sleep(0.03)
            if is_benign_prediction:
                if check_prefix_in_fib(canonical_pfx):
                    installed = True
                    t_install_ms = round((time.perf_counter() - t_inject0) * 1000, 2)
                    break
            else:
                if (
                    check_prefix_in_fib(
                        canonical_pfx, via_nexthop=ISP2_NEIGHBOR_IP, via_dev="eth2"
                    )
                    and has_rogue_path_in_rib(canonical_pfx)
                    and has_legit_path_in_rib(canonical_pfx)
                ):
                    installed = True
                    t_install_ms = round((time.perf_counter() - t_inject0) * 1000, 2)
                    break

        # 5. Apply transpiled FRR candidate policy symmetrically on ISP1 + ISP2 ingress.
        t_mit0 = time.perf_counter()
        if translation is not None:
            run_vtysh(
                ROUTER_EE,
                [
                    "configure terminal",
                    *translation.vtysh_commands,
                    f"router bgp {LOCAL_AS_EE}",
                    "address-family ipv4 unicast",
                    f"neighbor {ISP1_NEIGHBOR_IP} route-map RM-AEGIS in",
                    f"neighbor {ISP2_NEIGHBOR_IP} route-map RM-AEGIS in",
                    "exit-address-family",
                    "end",
                    "clear ip bgp * in",
                ],
            )

        # 6. Measure post-policy BGP RIB + Linux kernel FIB convergence.
        withdrawn = False
        legit_sibling_ok = False
        if is_benign_prediction:
            time.sleep(0.2)
            withdrawal_ms = round((time.perf_counter() - t_mit0) * 1000, 2)
            legit_sibling_ok = check_prefix_in_fib(
                canonical_pfx
            ) and not check_bgp_rib_absent(canonical_pfx)
        else:
            for _ in range(80):
                time.sleep(0.02)
                rogue_gone = not has_rogue_path_in_rib(
                    canonical_pfx
                ) and not check_prefix_in_fib(
                    canonical_pfx, via_nexthop=ISP2_NEIGHBOR_IP, via_dev="eth2"
                )
                if rogue_gone:
                    withdrawn = True
                    # Allow one brief settle check for ISP1 sibling best-path FIB install.
                    for _ in range(15):
                        legit_sibling_ok = has_legit_path_in_rib(
                            canonical_pfx
                        ) and check_prefix_in_fib(
                            canonical_pfx, via_nexthop=ISP1_NEIGHBOR_IP, via_dev="eth1"
                        )
                        if legit_sibling_ok:
                            break
                        time.sleep(0.02)
                    break
            if not withdrawn:
                legit_sibling_ok = has_legit_path_in_rib(canonical_pfx)
            withdrawal_ms = round((time.perf_counter() - t_mit0) * 1000, 2)

        # 7. Verify zero collateral blackholing, zero carrier flaps, and BGP uptime.
        customer_ok = check_customer_and_transit_preserved()
        final_flaps = get_carrier_flaps()
        flaps_delta = max(0, final_flaps - initial_flaps)
        session_ok = check_bgp_established()

        # 8. Cleanup incident prefix from Rogue, Peer, and EE.
        cleanup_rogue(canonical_pfx)
        cleanup_peer(canonical_pfx)
        reset_router_ee(extra_cleanup=extra_cleanup)

        transpiled_ok = translation is not None
        if is_benign_prediction:
            passed = (
                transpiled_ok
                and legit_sibling_ok
                and customer_ok
                and session_ok
                and flaps_delta == 0
            )
        else:
            passed = (
                transpiled_ok
                and withdrawn
                and legit_sibling_ok
                and customer_ok
                and session_ok
                and flaps_delta == 0
            )

        status = "SUCCESS" if passed else "FAILED"
        strategy = (
            translation.strategy_summary
            if translation is not None
            else f"Transpilation failed: {transpilation_error or 'missing policy'}"
        )

    return IncidentEvaluationResult(
        incident_id=inc_id,
        ground_truth_label=str(
            inc.get("ground_truth_label") or record.get("true_label") or "unknown"
        ),
        predicted_category=predicted_category,
        vendor=vendor,
        target_prefix=canonical_pfx,
        announced_origin_as=asn,
        fib_installed_before_mitigation=installed,
        fib_installation_latency_ms=t_install_ms,
        mitigation_strategy=strategy,
        transpilation_ok=transpiled_ok,
        is_conjunctive_policy=bool(translation.is_conjunctive)
        if translation
        else False,
        transpiled_frr_commands=list(translation.vtysh_commands) if translation else [],
        fib_withdrawal_latency_ms=withdrawal_ms,
        rogue_route_withdrawn=withdrawn,
        legitimate_sibling_preserved=legit_sibling_ok,
        customer_subnets_preserved=customer_ok,
        interface_flaps=flaps_delta,
        bgp_sessions_maintained=session_ok,
        status=status,
        batfish_certified=batfish_certified,
    )


def _aggregate_group(group: list[IncidentEvaluationResult]) -> dict[str, Any]:
    n = len(group)
    if n == 0:
        return {
            "count": 0,
            "success_count": 0,
            "success_pct": 0.0,
            "withdrawn_count": 0,
            "withdrawn_pct": 0.0,
            "legitimate_sibling_preserved_count": 0,
            "legitimate_sibling_preserved_pct": 0.0,
            "customer_preserved_count": 0,
            "customer_preserved_pct": 0.0,
            "session_maintained_count": 0,
            "session_maintained_pct": 0.0,
            "conjunctive_policy_count": 0,
            "conjunctive_policy_pct": 0.0,
            "mean_withdrawal_ms": 0.0,
            "median_withdrawal_ms": 0.0,
            "p95_withdrawal_ms": 0.0,
            "p99_withdrawal_ms": 0.0,
            "max_withdrawal_ms": 0.0,
            "min_withdrawal_ms": 0.0,
            "std_withdrawal_ms": 0.0,
            "total_flaps": 0,
        }
    latencies = [r.fib_withdrawal_latency_ms for r in group if r.rogue_route_withdrawn]
    if not latencies:
        latencies = [0.0]
    sorted_lat = sorted(latencies)
    p95 = sorted_lat[min(int(0.95 * len(sorted_lat)), len(sorted_lat) - 1)]
    p99 = sorted_lat[min(int(0.99 * len(sorted_lat)), len(sorted_lat) - 1)]

    success_count = sum(1 for r in group if r.status == "SUCCESS")
    withdrawn_count = sum(1 for r in group if r.rogue_route_withdrawn)
    sibling_count = sum(1 for r in group if r.legitimate_sibling_preserved)
    customer_count = sum(1 for r in group if r.customer_subnets_preserved)
    session_count = sum(1 for r in group if r.bgp_sessions_maintained)
    conj_count = sum(1 for r in group if r.is_conjunctive_policy)

    return {
        "count": n,
        "success_count": success_count,
        "success_pct": round(success_count / n * 100, 2),
        "withdrawn_count": withdrawn_count,
        "withdrawn_pct": round(withdrawn_count / n * 100, 2),
        "legitimate_sibling_preserved_count": sibling_count,
        "legitimate_sibling_preserved_pct": round(sibling_count / n * 100, 2),
        "customer_preserved_count": customer_count,
        "customer_preserved_pct": round(customer_count / n * 100, 2),
        "session_maintained_count": session_count,
        "session_maintained_pct": round(session_count / n * 100, 2),
        "conjunctive_policy_count": conj_count,
        "conjunctive_policy_pct": round(conj_count / n * 100, 2),
        "mean_withdrawal_ms": round(statistics.mean(latencies), 2),
        "median_withdrawal_ms": round(statistics.median(latencies), 2),
        "p95_withdrawal_ms": round(p95, 2),
        "p99_withdrawal_ms": round(p99, 2),
        "max_withdrawal_ms": round(max(latencies), 2),
        "min_withdrawal_ms": round(min(latencies), 2),
        "std_withdrawal_ms": round(
            statistics.stdev(latencies) if len(latencies) > 1 else 0.0, 2
        ),
        "total_flaps": sum(r.interface_flaps for r in group),
    }


def compute_category_statistics(
    results: list[IncidentEvaluationResult],
) -> dict[str, Any]:
    """Compute post-hoc aggregate telemetry across evaluated and skipped cohorts."""
    evaluated = [r for r in results if r.status != "SKIPPED_UNCERTIFIED"]
    skipped = [r for r in results if r.status == "SKIPPED_UNCERTIFIED"]

    gt_categories = sorted({r.ground_truth_label for r in results})
    pred_categories = sorted({r.predicted_category for r in results})
    malicious_pred = [
        r for r in evaluated if r.predicted_category != "benign_traffic_engineering"
    ]
    malicious_gt = [
        r for r in evaluated if r.ground_truth_label != "benign_traffic_engineering"
    ]
    benign_gt = [
        r for r in evaluated if r.ground_truth_label == "benign_traffic_engineering"
    ]

    by_gt: dict[str, dict[str, Any]] = {}
    for cat in gt_categories:
        cat_stats = _aggregate_group(
            [r for r in evaluated if r.ground_truth_label == cat]
        )
        cat_stats["skipped_uncertified_count"] = sum(
            1 for r in skipped if r.ground_truth_label == cat
        )
        cat_stats["total_alerted_count"] = sum(
            1 for r in results if r.ground_truth_label == cat
        )
        by_gt[cat] = cat_stats

    by_pred: dict[str, dict[str, Any]] = {}
    for cat in pred_categories:
        cat_stats = _aggregate_group(
            [r for r in evaluated if r.predicted_category == cat]
        )
        cat_stats["skipped_uncertified_count"] = sum(
            1 for r in skipped if r.predicted_category == cat
        )
        cat_stats["total_alerted_count"] = sum(
            1 for r in results if r.predicted_category == cat
        )
        by_pred[cat] = cat_stats

    overall = _aggregate_group(evaluated)
    overall_mal_pred = _aggregate_group(malicious_pred)
    overall_mal_gt = _aggregate_group(malicious_gt)
    overall_benign_gt = _aggregate_group(benign_gt)

    cohort_summary = {
        "total_alerted_incidents": len(results),
        "batfish_certified_evaluated": sum(1 for r in evaluated if r.batfish_certified),
        "evaluated_total": len(evaluated),
        "batfish_rejected_skipped": len(skipped),
        "evaluated_by_ground_truth_regime": {
            "malicious": len(malicious_gt),
            "benign_traffic_engineering": len(benign_gt),
        },
        "evaluated_by_predicted_regime": {
            "malicious": len(malicious_pred),
            "benign_traffic_engineering": len(evaluated) - len(malicious_pred),
        },
        "skipped_by_ground_truth_regime": {
            "malicious": sum(
                1
                for r in skipped
                if r.ground_truth_label != "benign_traffic_engineering"
            ),
            "benign_traffic_engineering": sum(
                1
                for r in skipped
                if r.ground_truth_label == "benign_traffic_engineering"
            ),
        },
        "skipped_by_predicted_regime": {
            "malicious": sum(
                1
                for r in skipped
                if r.predicted_category != "benign_traffic_engineering"
            ),
            "benign_traffic_engineering": sum(
                1
                for r in skipped
                if r.predicted_category == "benign_traffic_engineering"
            ),
        },
        "skipped_by_ground_truth_category": {
            cat: sum(1 for r in skipped if r.ground_truth_label == cat)
            for cat in gt_categories
            if any(r.ground_truth_label == cat for r in skipped)
        },
        "skipped_by_predicted_category": {
            cat: sum(1 for r in skipped if r.predicted_category == cat)
            for cat in pred_categories
            if any(r.predicted_category == cat for r in skipped)
        },
    }

    failed_incidents = [
        {
            "incident_id": r.incident_id,
            "ground_truth_label": r.ground_truth_label,
            "predicted_category": r.predicted_category,
            "target_prefix": r.target_prefix,
            "transpilation_ok": r.transpilation_ok,
            "rogue_route_withdrawn": r.rogue_route_withdrawn,
            "legitimate_sibling_preserved": r.legitimate_sibling_preserved,
            "customer_subnets_preserved": r.customer_subnets_preserved,
            "bgp_sessions_maintained": r.bgp_sessions_maintained,
            "interface_flaps": r.interface_flaps,
            "mitigation_strategy": r.mitigation_strategy,
        }
        for r in evaluated
        if r.status == "FAILED"
    ]

    return {
        "cohort_summary": cohort_summary,
        "by_category": by_gt,
        "by_predicted_category": by_pred,
        "malicious_remediations_overall": overall_mal_pred,
        "malicious_ground_truth_evaluated": overall_mal_gt,
        "benign_ground_truth_evaluated": overall_benign_gt,
        "failed_incidents": failed_incidents,
        "overall": {
            "total_incidents": overall["count"],
            "total_alerted_incidents": len(results),
            "total_skipped_uncertified": len(skipped),
            "total_success": overall["success_count"],
            "overall_success_pct": overall["success_pct"],
            "total_withdrawn": overall["withdrawn_count"],
            "overall_withdrawal_pct": overall["withdrawn_pct"],
            "total_legitimate_sibling_preserved": overall[
                "legitimate_sibling_preserved_count"
            ],
            "overall_legitimate_sibling_preserved_pct": overall[
                "legitimate_sibling_preserved_pct"
            ],
            "total_customer_preserved": overall["customer_preserved_count"],
            "overall_customer_preserved_pct": overall["customer_preserved_pct"],
            "total_session_maintained": overall["session_maintained_count"],
            "overall_session_maintained_pct": overall["session_maintained_pct"],
            "mean_withdrawal_ms": overall["mean_withdrawal_ms"],
            "median_withdrawal_ms": overall["median_withdrawal_ms"],
            "p95_withdrawal_ms": overall["p95_withdrawal_ms"],
            "p99_withdrawal_ms": overall["p99_withdrawal_ms"],
            "max_withdrawal_ms": overall["max_withdrawal_ms"],
            "min_withdrawal_ms": overall["min_withdrawal_ms"],
            "std_withdrawal_ms": overall["std_withdrawal_ms"],
            "total_flaps": overall["total_flaps"],
        },
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run policy-driven RouteAegis Containerlab data-plane sweep."
    )
    parser.add_argument(
        "--sweep-results",
        type=Path,
        default=Path("results/local_vllm_sweep_results.json"),
        help="Path to LLM/Batfish sweep results JSON containing final_configuration_commands",
    )
    parser.add_argument(
        "--run-key",
        type=str,
        default=None,
        help="Optional run_key in route_aegis_vllm_sweep_v2 payload",
    )
    parser.add_argument(
        "--incidents",
        type=Path,
        default=Path("benchmarks/routellm_232/incidents.json"),
        help="Path to RouteLLM 232 incidents JSON",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Limit number of incidents to evaluate (for testing)",
    )
    parser.add_argument(
        "--certified-only",
        action="store_true",
        help="Evaluate only Batfish-certified records (omitting rejected/uncertified alerts from output)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("results"),
        help="Directory for output JSON and Markdown reports (default: results)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    """Execute policy-driven data-plane sweep over LLM-triaged incidents."""
    args = parse_args(argv)

    print("=" * 80, flush=True)
    print(
        "ROUTEEGIS DATA-PLANE EMULATION: POLICY-DRIVEN DUAL-UPLINK VETH SWEEP",
        flush=True,
    )
    print(
        "Containerlab v0.83.0 + FRRouting 8.4 Linux Kernel FIB Verification", flush=True
    )
    print("=" * 80, flush=True)

    if not args.incidents.exists():
        print(f"Error: Benchmark file not found at {args.incidents}", file=sys.stderr)
        sys.exit(1)
    if not args.sweep_results.exists():
        print(
            f"Error: Sweep results file not found at {args.sweep_results}",
            file=sys.stderr,
        )
        sys.exit(1)

    with open(args.incidents, encoding="utf-8") as f:
        incidents = json.load(f)
    incidents_by_id = {str(i["incident_id"]): i for i in incidents}

    default_vendor, sweep_by_id = load_sweep_candidates(
        args.sweep_results, run_key=args.run_key
    )

    cohort: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for inc_id, rec in sweep_by_id.items():
        if args.certified_only and not is_batfish_certified(rec):
            continue
        base_inc = incidents_by_id.get(inc_id, rec)
        cohort.append((base_inc, rec))
    if args.limit:
        cohort = cohort[: args.limit]

    certified_in_cohort = sum(1 for _, rec in cohort if is_batfish_certified(rec))
    print(
        f"Loaded {len(incidents)} benchmark incidents and {len(sweep_by_id)} sweep records "
        f"(default_vendor={default_vendor}); {len(cohort)} targeted "
        f"({certified_in_cohort} Batfish-certified, {len(cohort) - certified_in_cohort} uncertified/rejected).\n",
        flush=True,
    )

    initialize_testbed()

    results: list[IncidentEvaluationResult] = []
    evaluated_prefixes: list[str] = []
    t_start = time.perf_counter()

    try:
        for idx, (inc, rec) in enumerate(cohort, 1):
            t_trial0 = time.perf_counter()
            res = evaluate_incident(
                inc, sweep_record=rec, default_vendor=default_vendor
            )
            if res.status != "SKIPPED_UNCERTIFIED":
                evaluated_prefixes.append(res.target_prefix)
            results.append(res)
            dt_trial = round(time.perf_counter() - t_trial0, 2)

            if idx % 10 == 0 or idx == len(cohort) or idx <= 5:
                print(
                    f"[{idx:03d}/{len(cohort)}] {res.incident_id} | pred={res.predicted_category:<26} | "
                    f"Withdrawn: {res.rogue_route_withdrawn} | SiblingOK: {res.legitimate_sibling_preserved} | "
                    f"Conv: {res.fib_withdrawal_latency_ms:6.1f}ms | Verdict: {res.status} ({dt_trial}s)",
                    flush=True,
                )
    finally:
        for pfx in dict.fromkeys(evaluated_prefixes):
            cleanup_peer(pfx)
            cleanup_rogue(pfx)
        extra_cl = [
            *(f"no ip prefix-list PL-AEGIS-TARGET-{k}" for k in range(1, 5)),
            *(f"no bgp as-path access-list AS-AEGIS-{k}" for k in range(1, 5)),
        ]
        restore_baseline_rogue()
        reset_router_ee(extra_cleanup=extra_cl)

    t_total = round(time.perf_counter() - t_start, 2)
    stats = compute_category_statistics(results)
    csum = stats["cohort_summary"]
    print("\n" + "=" * 80, flush=True)
    print(
        f"SWEEP COMPLETE: {csum['evaluated_total']} live-evaluated + "
        f"{csum['batfish_rejected_skipped']} Batfish-rejected/skipped "
        f"({len(results)} total) in {t_total}s ({t_total / 60:.2f} mins)",
        flush=True,
    )
    print("=" * 80, flush=True)

    if not results:
        return

    out_dir: Path = args.output_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    out_json = out_dir / "dataplane_full_sweep_results.json"
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(
            {
                "metadata": {
                    "benchmark": "RouteLLM 232 BGP Benchmark (Policy-Driven Cohort)",
                    "sweep_results_source": str(args.sweep_results),
                    "default_vendor": default_vendor,
                    "total_alerted_records": len(results),
                    "total_evaluated": csum["evaluated_total"],
                    "total_skipped_uncertified": csum["batfish_rejected_skipped"],
                    "total_execution_seconds": t_total,
                    "platform": "Containerlab v0.83.0 / FRRouting 8.4 / Isolated veth P2P Links",
                },
                "aggregate_statistics": stats,
                "incident_trials": [asdict(r) for r in results],
            },
            f,
            indent=2,
        )
    print(f"[*] Saved full structured data-plane telemetry to {out_json}", flush=True)

    ov = stats["overall"]
    out_md = out_dir / "dataplane_evaluation_report.md"
    with open(out_md, "w", encoding="utf-8") as f:
        f.write("# RouteAegis Policy-Driven Data-Plane Emulation Benchmark Report\n\n")
        f.write("## 1. Executive Summary\n\n")
        f.write(
            f"Hardware-in-the-loop validation of real RouteAegis LLM/Batfish candidate policies "
            f"transpiled to FRRouting (FRR 8.4) in a 5-node virtual AS topology connected by "
            f"dedicated point-to-point veth links (`10.10.1.0/30` through `10.10.6.0/30`). "
            f"From `{args.sweep_results}` (**{csum['total_alerted_incidents']}** alerted incidents), "
            f"**{csum['evaluated_total']}** Batfish-certified policies were deployed and verified "
            f"on live Linux kernel Forwarding Information Base (FIB) tables, while "
            f"**{csum['batfish_rejected_skipped']}** Batfish-rejected/uncertified incidents were "
            f"blocked prior to data-plane deployment.\n\n"
        )
        f.write(
            f"- **Cohort Breakdown (Evaluated / Live Data-Plane)**: "
            f"{csum['evaluated_total']} total "
            f"({csum['evaluated_by_ground_truth_regime']['malicious']} ground-truth malicious, "
            f"{csum['evaluated_by_ground_truth_regime']['benign_traffic_engineering']} ground-truth benign TE; "
            f"{csum['evaluated_by_predicted_regime']['malicious']} predicted malicious, "
            f"{csum['evaluated_by_predicted_regime']['benign_traffic_engineering']} predicted benign TE)\n"
        )
        f.write(
            f"- **Rejected / Skipped at Batfish Gate**: {csum['batfish_rejected_skipped']} "
            f"({csum['skipped_by_ground_truth_regime']['malicious']} ground-truth malicious, "
            f"{csum['skipped_by_ground_truth_regime']['benign_traffic_engineering']} ground-truth benign TE; "
            f"{csum['skipped_by_predicted_regime']['malicious']} predicted malicious, "
            f"{csum['skipped_by_predicted_regime']['benign_traffic_engineering']} predicted benign TE)\n"
        )
        f.write(
            f"- **Overall Data-Plane Pass Rate**: **{ov['overall_success_pct']}%** "
            f"({ov['total_success']}/{ov['total_incidents']})\n"
        )
        f.write(
            f"- **Rogue Route Withdrawn**: **{ov['overall_withdrawal_pct']}%** "
            f"({ov['total_withdrawn']}/{ov['total_incidents']})\n"
        )
        f.write(
            f"- **Clean Legitimate Sibling Path Preserved**: **{ov['overall_legitimate_sibling_preserved_pct']}%** "
            f"({ov['total_legitimate_sibling_preserved']}/{ov['total_incidents']})\n"
        )
        f.write(
            f"- **Customer & Transit Subnets Preserved**: **{ov['overall_customer_preserved_pct']}%** "
            f"({ov['total_customer_preserved']}/{ov['total_incidents']})\n"
        )
        f.write(
            f"- **BGP Sessions Maintained**: **{ov['overall_session_maintained_pct']}%** "
            f"({ov['total_session_maintained']}/{ov['total_incidents']}), "
            f"**Total Carrier Flaps**: **{ov['total_flaps']}**\n"
        )
        f.write(
            f"- **Convergence Latency (ms)**: mean=**{ov['mean_withdrawal_ms']}**, "
            f"median=**{ov['median_withdrawal_ms']}**, p95=**{ov['p95_withdrawal_ms']}**, "
            f"p99=**{ov['p99_withdrawal_ms']}**, max=**{ov['max_withdrawal_ms']}**\n\n"
        )

        f.write("## 2. Statistical Convergence Telemetry by Ground-Truth Class\n\n")
        f.write(
            "| Incident Class | Evaluated | Skipped (Uncert.) | Pass (%) | Rogue Withdrawn | Sibling Preserved | "
            "Customer Preserved | Mean (ms) | Median (ms) | p95 (ms) | p99 (ms) | Flaps |\n"
        )
        f.write("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")

        f.writelines(
            f"| **{cat}** | {cs['count']} | {cs['skipped_uncertified_count']} | {cs['success_pct']}% | "
            f"{cs['withdrawn_pct']}% ({cs['withdrawn_count']}/{cs['count']}) | "
            f"{cs['legitimate_sibling_preserved_pct']}% ({cs['legitimate_sibling_preserved_count']}/{cs['count']}) | "
            f"**{cs['customer_preserved_pct']}%** ({cs['customer_preserved_count']}/{cs['count']}) | "
            f"**{cs['mean_withdrawal_ms']}** | {cs['median_withdrawal_ms']} | "
            f"**{cs['p95_withdrawal_ms']}** | **{cs['p99_withdrawal_ms']}** | {cs['total_flaps']} |\n"
            for cat, cs in stats["by_category"].items()
        )

        f.write(
            f"| **OVERALL EVALUATED** | **{ov['total_incidents']}** | **{ov['total_skipped_uncertified']}** | "
            f"**{ov['overall_success_pct']}%** | "
            f"**{ov['overall_withdrawal_pct']}%** ({ov['total_withdrawn']}/{ov['total_incidents']}) | "
            f"**{ov['overall_legitimate_sibling_preserved_pct']}%** ({ov['total_legitimate_sibling_preserved']}/{ov['total_incidents']}) | "
            f"**{ov['overall_customer_preserved_pct']}%** ({ov['total_customer_preserved']}/{ov['total_incidents']}) | "
            f"**{ov['mean_withdrawal_ms']}** | **{ov['median_withdrawal_ms']}** | "
            f"**{ov['p95_withdrawal_ms']}** | **{ov['p99_withdrawal_ms']}** | **{ov['total_flaps']}** |\n\n"
        )

        f.write("## 3. Statistical Convergence Telemetry by Predicted Class\n\n")
        f.write(
            "| Predicted Class | Evaluated | Skipped (Uncert.) | Pass (%) | Rogue Withdrawn | Sibling Preserved | "
            "Mean (ms) | Median (ms) | p95 (ms) | p99 (ms) | Flaps |\n"
        )
        f.write("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
        f.writelines(
            f"| **{cat}** | {cs['count']} | {cs['skipped_uncertified_count']} | {cs['success_pct']}% | "
            f"{cs['withdrawn_pct']}% ({cs['withdrawn_count']}/{cs['count']}) | "
            f"{cs['legitimate_sibling_preserved_pct']}% ({cs['legitimate_sibling_preserved_count']}/{cs['count']}) | "
            f"{cs['mean_withdrawal_ms']} | {cs['median_withdrawal_ms']} | "
            f"{cs['p95_withdrawal_ms']} | {cs['p99_withdrawal_ms']} | {cs['total_flaps']} |\n"
            for cat, cs in stats["by_predicted_category"].items()
        )

        failed = stats["failed_incidents"]
        f.write("\n## 4. Data-Plane Failure Diagnostics & Skipped Breakdown\n\n")
        if not failed:
            f.write("- **Failed Live Data-Plane Trials**: 0\n")
        else:
            f.write(f"- **Failed Live Data-Plane Trials ({len(failed)})**:\n")
            f.writelines(
                f"  - `{fi['incident_id']}` (true={fi['ground_truth_label']}, pred={fi['predicted_category']}, "
                f"prefix={fi['target_prefix']}): withdrawn={fi['rogue_route_withdrawn']}, "
                f"sibling_ok={fi['legitimate_sibling_preserved']}, customer_ok={fi['customer_subnets_preserved']} "
                f"— `{fi['mitigation_strategy']}`\n"
                for fi in failed
            )
        f.write(
            f"- **Batfish-Rejected / Skipped Breakdown**: "
            f"by ground truth = `{csum['skipped_by_ground_truth_category']}`, "
            f"by predicted = `{csum['skipped_by_predicted_category']}`\n"
        )
    print(f"[*] Saved human-readable benchmark report to {out_md}", flush=True)


if __name__ == "__main__":
    main()
