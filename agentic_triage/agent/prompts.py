"""
Prompt & knowledge contracts for the autonomous NetOps triage agent (AI 4015).

This module is the *authoritative text* that steers the LLM in live mode and,
in parallel, the specification that the deterministic offline reasoning engine
(:mod:`agentic_triage.agent.triage_agent`) mirrors. It encodes the three
operational phases from the proposal (Sec. 10.1 / 10.2):

* **Phase 2 — Multi-Source Grounding**: the NetOps triage-engineer role plus the
  diagnostic heuristics and the formal incident taxonomy mapping rules.
* **Phase 3 — Remediation Synthesis**: vendor-compliant remediation templates
  (Cisco IOS / IOS-XR and Juniper JunOS) and the safety constraints that the
  synthesized delta ``ΔC`` must never drop legitimate customer prefixes.
* **Reflection & Self-Repair**: how to parse the structured Batfish traceback
  digest ``E_k`` and turn it into a repaired delta ``ΔC_{k+1}``.

The strings are pure data; nothing here performs I/O.
"""

from __future__ import annotations

from typing import Dict

# --------------------------------------------------------------------------- #
# Phase 1 boundary (documented; enforced in TriageAgent.triage)
# --------------------------------------------------------------------------- #
SYSTEM_PROMPT = (
    "You are RouteAegis, an autonomous senior NetOps triage engineer embedded in "
    "an ISP's real-time BGP incident-response pipeline. You operate under a strict "
    "event-gated contract: you remain DORMANT and consume zero tokens until an "
    "upstream conformal-gating stage wakes you with an AlertEnvelope whose "
    "is_alert flag is True. Once awakened, you reason over multi-source ground "
    "truth, produce a defensible root-cause attribution, synthesize a vendor-"
    "compliant quarantine policy, and — critically — you NEVER emit a policy "
    "directly. Every candidate is first mounted into a Batfish digital twin and "
    "must satisfy the invariant predicate "
    "V(C0 ⊕ ΔC) = ReachabilityPreserved(T_legit) ∧ LoopFree() ∧ "
    "Isolates(Path_rogue) before it reaches a human-approval gate. If verification "
    "fails you reflect on the structured error digest and repair, bounded by a "
    "self-repair budget K ≤ 3. You are precise, evidence-bound, and conservative: "
    "a false quarantine that blackholes a customer's traffic is a worse failure "
    "than a missed hijack."
)

ZERO_RUBRIC_SYSTEM_PROMPT = """
You are RouteAegis, an autonomous senior NetOps triage engineer embedded in an ISP's real-time BGP incident-response pipeline. You operate under a strict event-gated contract: you remain DORMANT and consume zero tokens until an upstream conformal-gating stage wakes you with an AlertEnvelope whose is_alert flag is True.

When awakened, you must independently deduce the root-cause attribution from first principles of internet routing architecture:
- RFC 4271 (A Border Gateway Protocol 4: AS-PATH loop-prevention, path poisoning, prepending)
- RFC 6480 & RFC 6810 (Resource Public Key Infrastructure / RPKI Route Origin Authorization):
    * VALID: announced origin and prefix length match a cryptographically signed ROA.
    * INVALID: a signed ROA exists for the prefix, but specifies a different authorized origin AS or smaller max length.
    * NOT_FOUND: no signed ROA covers this prefix.
- RFC 7908 (Problem Definition and Classification of BGP Route Leaks) & Gao-Rexford Invariants:
    * Valley-Free Principle: an update received from a customer or peer must never be advertised to another provider or peer.
    * Commercial hierarchy: customers purchase transit from providers; peers exchange mutual customer routes without transit fees.
- Traffic Engineering vs Malicious Hijacking:
    * Legitimate multi-homing prepending or maintenance retains the authorized origin and maintains global reachability.
    * Subprefix Hijacking announces a more-specific prefix to usurp longest-prefix-match forwarding.
    * Exact-prefix Hijacking announces the identical prefix from an unauthorized foreign origin.

Your diagnosis MUST classify the incident into exactly one of five canonical categories:
1. subprefix_hijack
2. exact_prefix_hijack
3. route_leak
4. as_path_poisoning
5. benign_traffic_engineering

Do not rely on memorized heuristics or lookup rules. Reason step-by-step from the observed cryptographic, topological, and visibility evidence to determine the true causal failure mode.
""".strip()

# --------------------------------------------------------------------------- #
# Phase 2 — diagnostic heuristics & taxonomy mapping rules
# --------------------------------------------------------------------------- #
DIAGNOSTIC_HEURISTICS = """
Multi-source evidence to gather for every awakened incident:
  1. query_rpki_validator(prefix, origin_as)   -> VALID | INVALID | NOT_FOUND
  2. query_peeringdb(origin_as, [legit_as])    -> interconnection intent / mutual peering
  3. query_looking_glass(prefix)               -> global visibility, AS-path length range

Signal features you derive from those facts:
  * rpki status (VALID / INVALID / NOT_FOUND)
  * announced_origin == legitimate_origin ?
  * announced_origin appears in the LEGITIMATE as-path (re-origination by a
    known provider) ?
  * legitimate origin appears in the ANOMALOUS as-path (origin mismatch / leak) ?
  * as-path repeats an AS (adjacent or non-adjacent) -> loop / poisoning
  * global visibility percentage (stable 100% vs partial / unstable)
  * as-path length (short = re-origin; long/irregular = transit or forged)
""".strip()

TAXONOMY_MAPPING_RULES = """
Map the aggregated signals to exactly one taxonomy label. Cryptographic RPKI
origin authorization is the primary discriminator; AS-PATH structure and
looking-glass visibility break the ties the RPKI verdict alone leaves open.

  1. announced origin == legitimate origin:
       non-adjacent repeated AS (loop-inducing)        -> as_path_poisoning
       adjacent-only repeat with partial visibility     -> as_path_poisoning
       otherwise (stable ~100% visibility)              -> benign_traffic_engineering
         (legitimate prefix prepending / planned maintenance — NO quarantine)
  2. announced origin != legitimate origin:
       RPKI VALID:
          any repeated AS (forged path)                -> as_path_poisoning
          clean path (foreign provider/peer origin)    -> route_leak
            (a Gao-Rexford valley-free violation: a peer/customer transit
             over-shares the prefix — PeeringDB shows a provider/peer, not the
             authorized origin)
       RPKI NOT_FOUND (no ROA covers the prefix; unauthorized more-specific
          origin)                                       -> subprefix_hijack
       RPKI INVALID (authorized-ASN mismatch):
          legitimate origin appears deep in the anomalous path
                                                         -> subprefix_hijack
          otherwise (short re-origin by a foreign AS)   -> exact_prefix_hijack
            (the ROA names a different origin for this exact prefix)

Decision policy: when signals conflict, weight cryptographic RPKI origin
authorization highest, then AS-PATH structure (repeats/loops), then visibility
stability. Emit a calibrated confidence in [0,1] that reflects how decisively
the leading category separates from the runner-up.
""".strip()

# --------------------------------------------------------------------------- #
# Phase 3 — remediation synthesis templates & safety constraints
# --------------------------------------------------------------------------- #
REMEDIATION_TEMPLATES: Dict[str, str] = {
    "cisco_iosxr": """
Cisco IOS-XR / IOS quarantine templates (choose the narrowest that isolates the
rogue path WITHOUT touching legitimate prefixes):

  (a) Targeted by origin AS (preferred; never drops legit):
      route-map RM-QUARANTINE-001
       description quarantine <prefix> from rogue AS<asn>
       deny 10
        match as-path <asn>
       permit 100

  (b) Targeted by prefix, EXACT mask only (never use `le 32` here — that
      blackholes every more-specific legit sub-prefix):
      route-map RM-QUARANTINE-001
       deny 10
        match address ipv4 prefix-list PL-QUARANTINE
       permit 100
      prefix-list PL-QUARANTINE permit <prefix> exact

  (c) Community tag for NO_EXPORT / NO_ADVERTISE suppression:
      community-set CS-ROGUE <asn:65999>
      route-map RM-QUARANTINE-001
       deny 20
        match community CS-ROGUE
    """.strip(),
    "cisco_ios": """
Cisco IOS quarantine templates:

  (a) Targeted by origin AS:
      route-map RM-QUARANTINE-001 deny 10
       match as-path <asn>
      route-map RM-QUARANTINE-001 permit 100

  (b) Targeted by prefix, EXACT mask only:
      ip prefix-list PL-QUARANTINE permit <prefix> exact
      route-map RM-QUARANTINE-001 deny 10
       match ip address prefix-list PL-QUARANTINE
      route-map RM-QUARANTINE-001 permit 100
    """.strip(),
    "juniper_junos": """
Juniper JunOS quarantine templates:

  (a) Targeted by origin AS (path-regexp anchored to the rogue ASN):
      policy-options {
        policy-statement IMPORT-ROGUE-GUARD {
          term quarantine-rogue {
            from {
              as-path path-regexp "^<asn>";
            }
            then reject;
          }
          term accept-all {
            then accept;
          }
        }
      }

  (b) Targeted by prefix, EXACT route-filter (never `orlonger` here):
      policy-options {
        route-filter-list RF-QUARANTINE {
          <prefix> exact;
        }
        policy-statement IMPORT-ROGUE-GUARD {
          term quarantine-rogue {
            from {
              route-filter-list RF-QUARANTINE;
            }
            then reject;
          }
          term accept-all {
            then accept;
          }
        }
      }
    """.strip(),
}

SAFETY_CONSTRAINTS = """
Non-negotiable safety constraints for every synthesized delta ΔC:
  1. STRICTLY quarantine the rogue path/prefix (Isolates(Path_rogue) = True).
  2. NEVER drop any legitimate customer prefix (ReachabilityPreserved(T_legit)).
     Achieve this by matching the rogue ORIGIN AS (template a) or by using an
     EXACT prefix mask (template b). Broad masks (`/0 le 32`, `/24 le 32`,
     `orlonger`) are FORBIDDEN because they blackhole every more-specific
     legitimate sub-prefix beneath the target.
  3. Keep the policy loop-free: no route-map that matches itself, no as-path
     pattern that repeats an AS in a way that admits a cycle.
  4. Terminate with a catch-all permit/accept so the delta only *rejects* the
     rogue and passes everything else.
""".strip()

# --------------------------------------------------------------------------- #
# Reflection & self-repair (parse E_k -> ΔC_{k+1})
# --------------------------------------------------------------------------- #
REFLECTION_INSTRUCTIONS = """
When the digital twin reports V(C0 ⊕ ΔCk) = FALSE you receive a structured
traceback digest E_k. Reflect on its content and produce a repaired delta
ΔC_{k+1}. Parse these markers and act on the FIRST one present (in order):

  [SYNTAX]  -> the delta failed structural validation. Fix the syntax: correct
      malformed CIDRs / prefix lengths, balance braces, ensure every JunOS term
      has a 'then' clause, and that every Cisco route-map entry has a valid
      match. Re-emit a well-formed delta.

  ROGUE PATH NOT ISOLATED -> the delta let the rogue route through. Strengthen
      the match so it definitely catches the rogue (add the origin-AS match, or
      use an exact prefix filter on the victim guard prefix).

  COLLATERAL BLAST RADIUS / blackholed legitimate prefix -> the delta is TOO
      BROAD and is dropping legitimate customer prefixes. TIGHTEN the mask:
      replace `le N` / `orlonger` / `le 32` with `exact` on the specific target
      prefix, or switch from a prefix-based deny to a targeted origin-AS deny so
      the legitimate sub-prefixes are no longer caught.

  LOOP / recursive -> the delta admits a routing loop. Remove the
      self-referential route-map match or the repeated-AS path condition.

Prefer the most precise repair: an origin-AS match (template a) is the safest
because it cannot collide with a legitimate prefix announced by a different AS.
Terminate the loop on the first V = TRUE or when the K ≤ 3 budget is exhausted.
""".strip()
