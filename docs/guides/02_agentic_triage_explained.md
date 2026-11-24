# Wing 2 Deep Dive (AI 4015): Understanding `agentic_triage` & Data-Plane Verification

> **Goal of this guide:** Give you a complete, crystal-clear breakdown of **Wing 2 (`agentic_triage/` + `benchmarks/containerlab/`)** — how the event-gated LLM wakes up on an `AlertEnvelope`, grounds itself in 3 deterministic tools, avoids blackholing customer prefixes via a two-tier **PyBatfish digital twin**, repairs broken configs in $K \le 3$ tries, and proves real packet-level safety inside **Containerlab + FRRouting 8.4**.

---

## 1. The Big Idea: Why You Can't Just Prompt an LLM and Push to a Router

If you hand a raw BGP alert straight to an LLM and ask it to push a router config, **three things go wrong**:
1. **Parametric Hallucination:** An LLM's training weights don't know *who owns `131.107.0.0/16` today* or *whether AS 52468 is a customer of AS 12956*. Without live lookup tools, `qwen3.8-27b` gets only **`30.00%` accuracy**!
2. **Collateral Blackholing ("Blast Radius"):** An LLM trying to stop an attack on prefix `P` often writes a lazy filter like *"drop all routes to `P`"* or *"drop `P orlonger`"*. That blocks the attacker, **and also disconnects legitimate customers and siblings**!
3. **Syntax & Loop Bugs:** On its very first attempt ($k = 0$), even a strong 27B reasoning model only passes full digital-twin verification **`22.16%`** of the time (`39/176`)!

RouteAegis turns this risky open-loop guess into a **3-phase closed-loop engineering pipeline**:

**Phases 1 & 2 — Zero-Token Gating + Grounded Diagnosis**

```mermaid
flowchart LR
    ENV["AlertEnvelope<br/>from Wing 1"] --> P1{"Phase 1:<br/>is_alert == True?"}
    P1 -->|"False"| DORMANT["Exit immediately<br/>0 tokens, 0 tools"]
    P1 -->|"True"| P2["Phase 2: Query 3 Tools<br/>RPKI + PeeringDB + LG"]
    P2 --> DIAG["qwen3.8-27b<br/>TriageDiagnosis (5 classes)"]
    DIAG --> BEN{"Benign TE?"}
    BEN -->|"Yes"| NOOP["VerifyNoOpBenign"]
    BEN -->|"No"| P3["Proceed to Phase 3<br/>Policy Synthesis"]
```

**Phase 3 — Two-Tier Digital Twin + Bounded Self-Repair ($K \le 3$)**

```mermaid
flowchart LR
    SYNTH["Synthesize Policy<br/>IOS-XR RPL / JunOS"] --> L1{"Tier L1 Prefilter<br/>~4.4 ms syntax/loop"}
    L1 -->|"Fail (25% pruned)"| TRACE["Error Digest E_{k+1}"]
    L1 -->|"Pass"| L2{"Tier L2 PyBatfish<br/>Spliced + probes"}
    L2 -->|"Fail"| TRACE
    TRACE -->|"k < 3"| SYNTH
    TRACE -->|"k == 3"| ESC["Escalate to Human"]
    L2 -->|"PASS"| CLAB["Deploy to Containerlab<br/>FRRouting 8.4"]
```

---

## 2. Phase 1 — Event-Gated Dormancy (`TriageAgent.triage`)

When `CNetPipeline` passes an `AlertEnvelope` to `TriageAgent.triage(envelope, topology_name)`:
- Line 632 of [`agentic_triage/agent/triage_agent.py`](../../agentic_triage/agent/triage_agent.py) checks `if not envelope.is_alert:`.
- If `False`, it sets `self.telemetry.zero_token_gate = True`, logs `"dormant_zero_token"`, and immediately returns `(None, None, None)`.
- **Measured RQ4 Savings (`RouteLLM-232`):** Out of 232 incidents, 56 benign updates stay dormant $\implies$ **3,043,108** metered tokens (`528` tool calls) vs **4,011,370** continuous tokens (`696` tool calls) = **`24.14%` savings**! On the 120k real `rrc00` stream where `98.39%` of churn is suppressed, continuous LLM inference would be ~62x more expensive.

---

## 3. Phase 2 — Deterministic Grounding & Attribution (`agentic_triage/tools/`)

When `is_alert == True`, the agent never trusts its own memory. It queries **three deterministic, read-only tools** (all supporting both live APIs `use_live=True` and reproducible local datasets `use_live=False`, plus controllable `noise_rate` stress testing):

| Tool | Code Module | Data Source (Local / Live) | What Question It Answers |
|---|---|---|---|
| **1. `RPKITool`** | [`rpki_tool.py`](../../agentic_triage/tools/rpki_tool.py) | `roa_table.json` / RIPEstat RPKI REST API | Does a cryptographic ROA authorize `origin_as` for `prefix` (and is `prefixlen <= maxLength`)? Returns `VALID`, `INVALID`, or `NOT_FOUND`. |
| **2. `PeeringDBTool`** | [`peeringdb_tool.py`](../../agentic_triage/tools/peeringdb_tool.py) | `as_metadata.json` + CAIDA `as-rel2` + `manifest.json` / PeeringDB API | What type of network is each AS (`NSP`, `Enterprise`, `IXP`), what is its peering policy (`Open`, `Selective`, `Restrictive`), and what is the directed relationship (`c2p`, `p2p`, `p2c`) along every hop? |
| **3. `LookingGlassTool`** | [`looking_glass_tool.py`](../../agentic_triage/tools/looking_glass_tool.py) | `rib_baseline.json` / RIPEstat Looking Glass API | Was this exact prefix seen before (`exact_prefix_seen`)? Who normally originates it (`observed_origin_asns`) or its covering supernet (`covering_prefix`, `covering_origin_asns`)? What do normal baseline paths look like? |

> [!TIP]
> **Notice the anti-leakage firewall (`ground_truth.py`):**
> `GroundTruthRegistry` is strictly quarantined for offline evaluation scripts (`scripts/run_evaluation.py`). Tools and `TriageAgent` **never** import `ground_truth.py` or read `ground_truth_label`!

### 3.1 The 5 Target Diagnosis Classes (`TriageDiagnosis`)
Using those facts, `qwen3.8-27b` (local vLLM Thinking Mode, `temperature=1.0`, `top_p=0.95`, `top_k=20`) classifies the incident into one of 5 classes:
1. **`subprefix_hijack`**: A more-specific prefix (e.g. `/24` under a `/20`) announced by an unauthorized origin or violating ROA `maxLength` (LPM steals all traffic!).
2. **`exact_prefix_hijack`**: Same prefix as the victim, announced by an unauthorized origin AS.
3. **`route_leak`**: Origin is **legitimate** (`RPKI == VALID` or matches baseline!), **but** an intermediate AS broke Gao–Rexford economics (`p2c -> c2p`, `p2c -> p2p`, `p2p -> c2p`, or `p2p -> p2p`).
4. **`as_path_poisoning`**: Path contains forged/non-contiguous repeated ASNs (an ASN appears, leaves, and re-appears).
5. **`benign_traffic_engineering`**: Legitimate owner doing contiguous AS-path prepending, valid sub-allocation, or multi-homing failover.

### 3.2 Why Prompt Design & Tool Grounding Matter (Matched Ablation, $n = 30$)
In [`agentic_triage/agent/prompts.py`](../../agentic_triage/agent/prompts.py), RouteAegis tests **three prompting regimes**:
- **`first_principles` (Primary):** Teaches BGP physics (RFC 4271 LPM & loops, RFC 6811 ROAs, Gao–Rexford economics, vendor syntax) with **zero decision trees or canned CLI templates**.
- **`guided_rubric`:** Adds an explicit 5-step checklist with pre-computed boolean telemetry flags.
- **`no_tools`:** Gives only raw `AlertEnvelope` JSON without RPKI, PeeringDB, or Looking-Glass facts.

Look at the causal proof from [`results/ablation_vllm_sweep_results.json`](../../results/ablation_vllm_sweep_results.json):

| Condition | Tool Noise | Accuracy | Macro-$F_1$ | Pass@3 | Takeaway |
|---|---:|---:|---:|---:|---|
| **`first_principles`** | `0.00` | **`90.00%`** | **`87.48%`** | **`80.0%`** | Best overall: raw protocol physics generalizes cleanly |
| `guided_rubric` | `0.00` | `86.67%` | `74.64%` | `76.7%` | Rigid checklists over-trigger on edge cases (`-12.84 pp` F1!) |
| `no_tools` | `0.00` | `30.00%` | `22.38%` | `66.7%` | **-60.0 pp collapse!** LLMs cannot diagnose BGP from weights alone |
| `first_principles` | `0.20` | `83.33%` | `78.24%` | `56.7%` | Graceful degradation under 20% missing/corrupted tools |
| `first_principles` | `0.40` | `80.00%` | `75.31%` | `63.3%` | Still `+50.0 pp` better than `no_tools` even with 40% noise! |

And on the **full `n = 176` sweep** (`first_principles`, `noise = 0.0`):
- **Overall Accuracy:** **`94.32%`** (`166/176`), **Macro-$F_1$:** **`86.79%`**, **0 LLM errors**.
- **Per-class $F_1$:** `subprefix_hijack = 1.000`, `route_leak = 0.961`, `exact_prefix_hijack = 0.930`, `as_path_poisoning = 0.877` (7 cases confused with exact-hijack/leak when an unrecognized origin overshadowed the repeated ASN), `benign_traffic_engineering = 0.571` (`n = 4` Stream-1 FPs).

---

## 4. Phase 3 — Two-Tier Digital-Twin Verification (`batfish_verifier.py`)

If the diagnosis is malicious, `qwen3.8-27b` synthesizes a vendor policy $\Delta\mathcal{C}_k$ (**Cisco IOS-XR RPL** for `enterprise_edge` AS 65001, or **Juniper JunOS `policy-options`** for `tier2_transit` AS 65100).

Before any config is trusted, it must pass the **safety predicate** on the merged router config $\mathcal{C}_k = \mathcal{C}_0 \oplus \Delta\mathcal{C}_k$:

$$\mathcal{V}(\mathcal{C}_k) = I_{\text{LF}}(\mathcal{C}_k) \;\land\; I_{\text{RP}}(\mathcal{C}_k) \;\land\; I_{\text{ISO}}(\mathcal{C}_k)$$

| Invariant | Formal Meaning | What It Rejects |
|---|---|---|
| **$I_{\text{LF}}$ (`loop_free`)** | No recursive policy calls (`apply` / `policy` cycles), no explicit self-AS permits, and loop probes `[peer_as, local_asn]` are not accepted. | Configs that cause forwarding/policy loops or accept own-AS loops. |
| **$I_{\text{RP}}$ (`reachability_preserved`)** | **0.0% collateral blast radius** (`len(blackholed_prefixes) == 0`) across both static protected customer subnets and dynamic legitimate probes. | Prefix-only drops (`drop 131.107.0.0/16` without checking AS-path!), `le 32` / `orlonger`, or missing `else pass endif` / `then accept;`. |
| **$I_{\text{ISO}}$ (`Isolates`)** | Both the standalone guard policy AND the spliced inbound BGP policy return **`DENY`** for the rogue route `(target_prefix, rogue_as_path)`. | Policies attached outbound-only, wrong regexes (`^ASN$` failing multi-hop paths), or unreferenced sets. |

### 4.1 Why Two Tiers (`L1` + `L2`) Instead of Just Linting or Just Batfish?
Initializing a full PyBatfish JVM snapshot takes **`~802 ms`** per candidate. So [`agentic_triage/verifier/batfish_verifier.py`](../../agentic_triage/verifier/batfish_verifier.py) puts a fast **`L1` structural prefilter (`4.44 ms`)** in front of **live `L2` PyBatfish**:
- **Tier `L1` (4.44 ms):** Catches empty strings, cross-vendor keyword leakage (e.g. `route-map` inside IOS-XR or `route-filter-list` in JunOS), unbalanced braces/`end-policy`, missing `then`, bad CIDRs, and static policy cycles.
  - *Why `L1` alone is NOT enough:* In the 48-case verifier benchmark (`results/batfish_tier_benchmark.json`), `L1` alone only catches **`58.33%`** of subtle semantic defects and **`83.33%`** of loops (`85.42%` accuracy)!
- **Tier `L2` (Live PyBatfish on `127.0.0.1:9996`):**
  1. **Non-Vacuous Splicing:** Structurally merges $\Delta\mathcal{C}_k$ into the real router baseline (`border_cisco.cfg` or `transit_juniper.cfg`) and **splices** the candidate guard ahead of active inbound policies (`RP-IN-ISP1`, `RP-IN-ISP2` on IOS-XR; `IMPORT-TRANSIT`, `IMPORT-PEERS` on JunOS). *An unattached policy can never sneak past!*
  2. **Parse & Reference Audits:** Calls `fileParseStatus()`, `initIssues()`, and `undefinedReferences()`.
  3. **Real `testRoutePolicies` Simulation:** Tests the rogue route, loop route, static customer prefixes, **plus 2 incident-scoped legitimate `BgpRoute` probes** (`_build_incident_legit_routes`):
     - `incident_same_prefix_legit`: Exact same `target_prefix` over a clean disjoint AS-path `[alt_peer_as, clean_origin_as]` $\implies$ **instantly kills lazy prefix-only drops!**
     - `incident_adjacent_or_sub_legit`: A `/25` subnet (if `plen < 24`) or `/22` supernet (if `plen >= 24`) $\implies$ **instantly kills overly wide `le 32` / `orlonger` filters!**
- **Combined `L1 + L2` Cascade (`48` cases):** **`100.0%` accuracy (`1.0000` F1)**, **`100.0%` subtle & loop catch**, **`25.0%` bad candidates pruned at `L1`**, cutting mean latency by **`26.8%`** (`801.99 ms -> 587.43 ms`). *And L2 failures NEVER silently fall back to L1!*

---

## 5. Bounded Self-Repair Loop ($K \le 3$)

When $\mathcal{V}(\mathcal{C}_0 \oplus \Delta\mathcal{C}_k) = \text{False}$, the verifier generates a structured **traceback digest $\mathcal{E}_{k+1}$** (exact Batfish parse warning, list of `blackholed_prefixes`, `collateral_blast_radius_pct`, or the trace showing why the rogue path was still `PERMIT`ted) and feeds $(\Delta\mathcal{C}_k,\; \mathcal{E}_{k+1})$ back to `qwen3.8-27b` for up to $K = 3$ retries:

| Metric (`n = 176`, `enterprise_edge`) | `k = 0` (First Shot) | `k = 1` | `k = 2` | `k = 3` (Final) |
|---|---:|---:|---:|---:|
| **Cumulative Pass Rate (`Pass@k`)** | **`22.16%`** (`39/176`) | **`65.91%`** (`116/176`) | **`76.14%`** (`134/176`) | **`82.95%`** (`146/176` repair / `147` verified*) |
| **Mean Collateral Blast Radius** | **`5.68%`** | — | — | **`4.55%`** (`-20.0%` rel.; malicious `-25.0%`: `4.65% -> 3.49%`) |

*(Note: 124 of the `k=0` failures are caught immediately by `L1` syntax/structural checks, 9 violate PyBatfish reachability, 2 fail isolation, and 2 fail parsing. Across the full sweep, `147/176` end with `status == "verified"` including 1 benign no-op, while `29` uncertified configs are explicitly blocked from deployment!)*

### Concrete Example: `routellm-092` (Telekom Malaysia Route Leak)
- **At $k = 0$:** The LLM's initial policy blackholed all 5 legitimate test prefixes (`100.0%` blast radius) $\rightarrow$ **rejected by PyBatfish**.
- **At $k = 2$:** Using PyBatfish's traceback, the LLM emitted a clean **conjunctive IOS-XR RPL guard** that drops *only* when **both** exact prefix `131.107.0.0/16` **and** AS-path `.*_52468_271929_12956_8075.*` match, with `else pass endif` $\rightarrow$ **`0.0%` blast radius, certified!**

---

## 6. Hardware-in-the-Loop Data Plane: Containerlab + FRRouting 8.4 (`benchmarks/containerlab/`)

Even after PyBatfish certifies a control-plane snapshot, does the policy actually withdraw the hijacked route in a **real Linux routing stack** without dropping BGP sessions or sibling paths?

[`benchmarks/containerlab/run_dataplane_sweep.py`](../../benchmarks/containerlab/run_dataplane_sweep.py) builds a **5-node Containerlab (`v0.83.0`) + FRRouting (`8.4`) fabric** connected by six isolated `/30` veth point-to-point links (`10.10.1.0/30` – `10.10.6.0/30`):

```mermaid
flowchart LR
    EE["router-ee (AS 65001)<br/>Protected Edge"]
    ISP1["router-isp1 (AS 65010)<br/>Upstream ISP1"]
    ISP2["router-isp2 (AS 65020)<br/>Upstream ISP2"]
    PEER["router-peer (AS 65100)<br/>Clean Transit"]
    ROGUE["router-rogue (AS 65999)<br/>Adversary"]

    EE <-->|"10.10.1.0/30"| ISP1
    EE <-->|"10.10.2.0/30"| ISP2
    ISP1 <-->|"10.10.3.0/30"| PEER
    ISP2 <-->|"10.10.4.0/30"| PEER
    ISP1 <-->|"10.10.5.0/30"| ROGUE
    ISP2 <-->|"10.10.6.0/30"| ROGUE
```

### How the Data-Plane Sweep Works
1. **Gate Enforcement:** Only the **147 Batfish-certified** policies from `local_vllm_sweep_results.json` are deployed; the **29 uncertified** ones are strictly withheld.
2. **Policy Transpilation:** The verified Cisco IOS-XR `prefix-set` + `as-path-set` + `route-policy` is automatically transpiled into live **FRRouting 8.4** `ip prefix-list`, `bgp as-path access-list`, and `route-map` commands via `vtysh`.
3. **Live Linux FIB Verification** ([`results/dataplane_evaluation_report.md`](../../results/dataplane_evaluation_report.md)):
   - **Overall Pass Rate & Rogue Route Withdrawal:** **`98.64%`** (`145/147` — `100.0%` on subprefix hijack `50/50`, exact-prefix hijack `39/39`, and AS-path poisoning `27/27`; `93.33%` on route leak `28/30`).
   - **Zero Collateral Damage:** **`100.0%` (`147/147`)** sibling path preservation, **`100.0%` (`147/147`)** customer subnet preservation, **`100.0%`** BGP session uptime, **`0`** carrier flaps!
   - **Convergence Latency:** Mean **`384.96 ms`**, median **`384.31 ms`**, p95 **`394.17 ms`**, p99 **`399.36 ms`**.
   - **Why the 2 Failures (`routellm-100`, `routellm-111`) Happened:** In both cases, the LLM wrote a start-anchored AS-path regex (`^198930_...$`). It passed single-hop PyBatfish probes, but in live multi-hop FRR eBGP propagation, an upstream ISP prepended its ASN to the front of the path, breaking the `^` start anchor! That real-world discovery directly motivates adding synthetic transit prepending to future Batfish probes.

---

## 7. Quick Mental-Model Recap (Wing 2 Cheat Sheet)

1. **Gate:** `is_alert == False` $\implies$ stay asleep (`0` tokens, `-24.14%` cost on RouteLLM-232).
2. **Ground:** Query `RPKITool`, `PeeringDBTool`, `LookingGlassTool` (`+60.0 pp` accuracy boost over weights-only!).
3. **Reason:** `qwen3.8-27b` with `first_principles` physics achieves **`94.32%`** accuracy (`n=176`).
4. **Verify:** `L1` prefilter (`4.44 ms`) + `L2` non-vacuous spliced PyBatfish (`587.43 ms` cascade) enforces `LoopFree ∧ ReachabilityPreserved ∧ Isolates` (`100%` soundness).
5. **Self-Repair:** Up to $K=3$ digest-guided retries lift certification **`22.16% -> 82.95%`** and cut blast radius **`5.68% -> 4.55%`**.
6. **Prove in Real Routers:** FRR 8.4 on Containerlab withdraws **`98.64%`** of rogue routes in **`384.96 ms`** with **`100%`** customer safety and **`0`** flaps.
