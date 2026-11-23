# RouteAegis Study Guide (Part 1): Every Term, Tool & Concept from Scratch

This guide explains **every single term, acronym, tool, metric, and concept** used in `papers/ai4015_agentic/paper_agentic.tex` and `RouteAegis_Conference_Presentation.pptx`—starting from zero assumed background.

> **Important Rule for Your Presentation**: Treat the upstream alert gate strictly as an **external, black-box alert trigger** that sends an `AlertEnvelope` JSON (`is_alert = true/false`). Never discuss *how* the upstream detector computes its score—that belongs to the separate networking stream and would invite *"so what is this detection you're talking about?"*

---

## 1. Networking & BGP Fundamentals

| Term | Plain-English Explanation |
|---|---|
| **BGP / BGP-4 (RFC 4271)** | **Border Gateway Protocol**—the routing protocol of the Internet. Networks use it to announce which IP addresses they can reach. Built on mutual trust, with no built-in cryptographic path check. |
| **AS / ASN** | **Autonomous System / Autonomous System Number**—a single independently operated network (e.g., an ISP, cloud provider, or university) identified by a number like `AS65001` or `AS8075`. The global Internet has ~81,600 ASNs. |
| **IP Prefix / CIDR** | A block of IP addresses written as `address/length`, e.g., `131.107.0.0/16`. The `/16` is the prefix length. **Bigger number = smaller, more specific block** (`/24` or `/25` is smaller than `/16` or `/22`). |
| **Subprefix vs. Covering Prefix (Supernet)** | If `131.107.0.0/16` is the **covering prefix (supernet)**, then `131.107.5.0/24` is a **subprefix** inside it. |
| **Longest-Prefix Match (LPM)** | Fundamental IP forwarding rule: routers *always* prefer the most specific (longest `/N`) prefix, before checking any other BGP tie-breaker. That is why a `/24` hijack steals traffic from a `/16` owner. |
| **AS-PATH** | The ordered list of ASNs a BGP announcement traveled through, e.g., `[next_hop_peer_as, ..., origin_as]`. |
| **Origin AS** | The **rightmost ASN** in the `AS-PATH`—the network claiming to own and originate the IP prefix. |
| **AS-PATH Prepending** | A legitimate traffic-engineering trick where a network repeats its *own* ASN **contiguously** (e.g., `[A, B, B, C]`) to make a path look longer and less preferred. |
| **Non-Contiguous Repeated ASN** | When an ASN appears, transitions through other ASNs, and **re-appears later** in the same path (e.g., `[A, B, C, B, D]`). Violates loop-free propagation and signals **AS-path poisoning**. |
| **Transit Prepending (Multi-Hop)** | When an upstream transit ISP prepends an ASN at the front of an `AS-PATH` as routes cross multiple hops. This breaks naive start-anchored regexes (`^...$`). |
| **Multi-Homing** | When an organization connects to two or more upstream ISPs (e.g., `ISP1` and `ISP2`) for redundancy or load balancing. |
| **Traffic Engineering (TE)** | Legitimate adjustments to BGP announcements (e.g., prepending, shifting prefixes between upstreams) to control how traffic enters or leaves a network. |
| **RIB vs. Kernel FIB** | **RIB (Routing Information Base)** is the BGP control-plane table of learned routes inside the router daemon. **FIB (Forwarding Information Base)** is the actual Linux kernel table that forwards live packets. |
| **eBGP** | **External BGP**—BGP peering sessions between *different* ASes. |
| **`veth` P2P Links** | Virtual Ethernet point-to-point cables connecting Linux containers in Containerlab (here using `/30` subnets `10.10.1.0/30` through `10.10.6.0/30`). |
| **Carrier Flap / Session Flap** | When a BGP peering session drops and reconnects—disruptive in production. RouteAegis achieves **0 carrier flaps**. |
| **On-Net Customer Subnets & Clean Sibling Paths** | Legitimate IP blocks belonging to your own customers (`203.0.113.64/26`, `198.51.100.64/26`) and clean alternate routes from healthy peers (`10.100.0.0/24`) that must **never** be dropped by a security filter. |

---

## 2. The 5 BGP Incident Classes

1. **`subprefix_hijack` (Malicious)**: Attacker announces a more-specific subprefix (e.g., `/24`) inside a victim's covering supernet (e.g., `/16`), stealing traffic via Longest-Prefix Match.
2. **`exact_prefix_hijack` (Malicious)**: Attacker announces the exact same prefix as the victim, claiming to be the origin AS.
3. **`route_leak` (Malicious / Misconfiguration, RFC 7908)**: An AS violates **Gao–Rexford valley-free export economics**:
   - **Customer-to-Provider (`c2p`)**: Customer routes can be exported anywhere (to customers, peers, providers).
   - **Peer-to-Peer (`p2p`)** and **Provider-to-Customer (`p2c`)**: Must **only** be exported downward to customers (`p2c`). Re-announcing a `p2c` or `p2p` route upward to a provider (`c2p`) or laterally to another peer (`p2p`) creates an illegal "valley" (`p2c -> c2p`, `p2c -> p2p`, `p2p -> c2p`, `p2p -> p2p`).
4. **`as_path_poisoning` (Malicious)**: Attacker injects forged or non-contiguous repeated ASNs into the `AS-PATH` to manipulate path selection or evade filters.
5. **`benign_traffic_engineering` (Benign)**: Normal routing changes (contiguous prepending, multi-homing, owner-originated sub-allocation) that should *not* be blocked.

---

## 3. External Grounding Tools & Registries

| Term | Plain-English Explanation |
|---|---|
| **RPKI (RFC 6480) & ROV (RFC 6811)** | **Resource Public Key Infrastructure** and **Route Origin Validation**—a cryptographic system that lets IP owners sign **ROAs (Route Origin Authorizations)** stating which ASN may announce a prefix and up to what `maxLength`. |
| **RPKI-RTR (RFC 6810)** | The standard protocol routers use to fetch validated ROA caches. |
| **ROA Statuses** | **`VALID`** (prefix, length $\le$ `maxLength`, and origin AS match ROA), **`INVALID`** (origin conflicts or prefix is more specific than `maxLength`), **`NOT_FOUND`** (no ROA exists—very common in the real world; our benchmark omits ROAs on 30% of subprefix victims and 15% of benign-TE prefixes). |
| **PeeringDB** | Public registry where networks publish their commercial role (`NSP`, `Enterprise`, `Content`) and peering policy (`Open`, `Selective`, `Restrictive`). |
| **CAIDA `as-rel2` Graph** | Research dataset mapping commercial relationships (`c2p`, `p2c`, `p2p`, `unknown`) across the Internet (Nov 2026 snapshot: **81.6K ASNs, 680K edges**). |
| **Looking Glass / RIS / RouteViews / RIPEstat** | Global BGP collector networks that show how widely a prefix is seen (`visibility_percentage`), exact vs. covering prefix sightings, and historical baseline origin ASNs/paths. |
| **Deterministic Offline Snapshots** | Frozen Nov 2026 copies of RPKI, PeeringDB/CAIDA, and Looking Glass used during experiments so rate limits, outages, and daily drift don't corrupt ablation comparisons. Live REST clients exist in code for production. |

---

## 4. LLM, Prompting & Agentic Terms

| Term | Plain-English Explanation |
|---|---|
| **On-Premises Open-Weight Model (`qwen3.8-27b`)** | A 27-billion-parameter open-weight LLM running **locally on your own GPU server** (zero cloud APIs like OpenAI/Anthropic). |
| **vLLM** | High-throughput local LLM inference server. Served at `127.0.0.1:18020/v1` with **concurrency $C = 4$** (4 requests in parallel). |
| **Thinking Mode & Sampling Params** | The model generates internal Chain-of-Thought (CoT) reasoning before its final JSON (`temperature=1.0`, `top_p=0.95`, `top_k=20`). |
| **Parametric Weights / Memory** | Knowledge baked into the LLM during pre-training—goes stale fast for live BGP ownership and peering. |
| **`AlertEnvelope`** | The 4-field JSON contract (`raw_anomaly_score`, `conformal_p_value`, `fdr_threshold`, `is_alert`) from an external monitor. When `is_alert == False`, the agent stays **dormant at zero LLM tokens**. |
| **Metered Tokens (Prompt vs. Completion)** | Actual tokens counted by the vLLM server (`estimated=False`): **Prompt tokens** (inputs sent to LLM) + **Completion tokens** (LLM reasoning + JSON output). |
| **`first_principles` Prompt** | Gives the LLM only BGP protocol physics (RFC 4271, 6811, 7908, Gao–Rexford) + vendor grammar + raw tool outputs. **Zero hardcoded decision trees** (prevents prompt leakage). |
| **`guided_rubric` Prompt** | Adds a rigid 5-step precedence checklist with pre-computed boolean flags (ablation arm—performs *worse* in Macro-$F_1$ because checklists over-trigger on edge cases). |
| **`no_tools` Prompt** | Strips out RPKI, PeeringDB, and Looking Glass so the LLM must guess from its weights + raw `AlertEnvelope` alone. |
| **Tool Corruption / Injected Noise (20%, 40%)** | Stress test where 20% or 40% of external tool outputs are deliberately corrupted to test robustness. |
| **Parse Error vs. LLM Error** | **LLM Error**: HTTP/timeout failure from vLLM. **Parse Error**: LLM output couldn't be parsed into valid JSON. |

---

## 5. Router Configs, Digital-Twin Verification & Data Plane

| Term | Plain-English Explanation |
|---|---|
| **Cisco IOS-XR (`RPL`)** | Cisco's router OS using Route Policy Language (`prefix-set`, `as-path-set`, `route-policy ... then ... end-policy`, `end-set`). Topology: `enterprise_edge` (`AS65001`, inbound policies `RP-IN-ISP1`, `RP-IN-ISP2`). |
| **Juniper JunOS** | Juniper's router OS (`policy-options`, `policy-statement`, `term`, `then`, `route-filter`). Topology: `tier2_transit` (`AS65100`, inbound policies `IMPORT-TRANSIT`, `IMPORT-PEERS`). |
| **FRRouting (FRR 8.4)** | Open-source Linux routing suite used in live data-plane tests (`route-map`, `ip prefix-list`, `bgp as-path access-list`). |
| **Symmetric Transpilation** | Converting a Batfish-certified Cisco IOS-XR policy into an equivalent FRR 8.4 `route-map` without consulting ground-truth labels. |
| **Containerlab (v0.83.0)** | Tool that spins up Docker-based virtual router topologies (`router-ee`, `ISP1`, `ISP2`, `router-peer`, `router-rogue`) with real Linux kernel FIBs (**hardware-in-the-loop**). |
| **$\mathcal{C}_0$, $\Delta\mathcal{C}_k$, $\mathcal{C}_0 \oplus \Delta\mathcal{C}_k$** | $\mathcal{C}_0$ is the baseline router config; $\Delta\mathcal{C}_k$ is the LLM's candidate policy delta at step $k$; $\oplus$ merges them into a complete candidate config $\mathcal{C}_k$. |
| **Two-Tier Verifier (`L1 + L2`)** | **`L1` (4.4 ms)**: Fast Python syntax/structure pre-filter (catches empty outputs, cross-vendor keywords, unbalanced blocks, missing `then`, bad CIDRs, static cycles). **`L2` (802 ms)**: Live **PyBatfish** JVM digital twin that parses the merged config and simulates BGP route propagation (`testRoutePolicies`). |
| **Non-Vacuous Splicing** | Attaching the LLM's guard policy directly *ahead* of active BGP inbound policies (`RP-IN-ISP1`/`2`, `IMPORT-TRANSIT`/`PEERS`) so it can't pass "vacuously" by sitting unattached. |
| **Safety Predicate $\mathcal{V}(\mathcal{C}_k)$** | Requires all 3 invariants: **$I_{\text{LF}}$** (Loop-Freedom), **$I_{\text{RP}}$** (Reachability Preservation / 0% blast radius across static customer prefixes + 2 incident-scoped legitimate `BgpRoute` probes: exact-prefix disjoint path + `/25` or `/22` adjacent/covering prefix), and **$I_{\text{ISO}}$** (Rogue Isolation = `DENY` on the attack path). |
| **Collateral Blast Radius** | Percentage of *legitimate* prefixes accidentally blackholed (dropped) by a candidate policy. |
| **Diagnostic Digest ($\mathcal{E}_{k+1}$)** | Structured error report from `L1` or `L2` (naming broken invariant, syntax error, blackholed prefixes, blast radius %) fed back to the LLM. |
| **Bounded Self-Repair ($K \le 3$)** | The LLM gets up to 3 repair tries ($k=1, 2, 3$) using digests. If $k=3$ still fails, RouteAegis aborts commit and **escalates to human operators ($\bot$)**. |

---

## 6. Metrics & Evaluation Terms

| Term | Plain-English Explanation |
|---|---|
| **Precision / Recall / $F_1$** | **Precision**: Of all alerts labeled class $X$, how many really are $X$? **Recall**: Of all true $X$ incidents, how many did we catch? **$F_1$**: Harmonic mean of Precision & Recall. |
| **Macro-$F_1$ vs. Accuracy** | **Accuracy** = total correct / total (dominated by big classes). **Macro-$F_1$** averages $F_1$ equally across all 5 classes (so the tiny $n=4$ Benign TE class pulls Macro-$F_1$ down to 86.79% even when accuracy is 94.32%). |
| **Support** | Number of true incidents in each class (e.g., 50 subprefix hijacks, 4 benign-TE FPs). |
| **Pass@0, Pass@1, Pass@2, Pass@3** | Cumulative % of incidents whose policy passes `L1+L2` Batfish verification on the 1st try ($k=0$) or within $k \le 1, 2, 3$ repair rounds. |
| **Mean vs. $p_{95}$ / $p_{99}$ Latency** | **Mean** = average time. **$p_{95}$ / $p_{99}$** = 95th/99th percentile (worst-case tail latency excluding the top 5% or 1%). |
| **Percentage Points (`pp`) vs. `%`** | Moving from 30% to 90% accuracy is **+60.0 pp** (absolute points). Dropping blast radius from 5.68% to 4.55% is **-20.0% relative** reduction. |
| **Causal Ablation & Stratified Cohort** | Holding everything else fixed (same 30 incidents balanced across all 5 classes, `seed 42`) and changing *one* thing (e.g., removing tools) to prove cause and effect. |
| **Verifier Soundness (100%)** | Zero unsafe/defective policies are falsely marked `passed=True` by the verifier. |
| **Defect $F_1$, Subtle Catch, Loop Catch, L1 Prune** | On the 48-case verifier benchmark: **Defect $F_1$** = accuracy catching bad policies; **Subtle Catch** = catching semantic bugs (e.g., `le 32` blackholing); **Loop Catch** = catching loop-inducing policies; **L1 Prune** = % of bad drafts rejected fast at `L1` without waking `L2`. |

---

## 7. Related Work & Baselines (Slide 3 & Section VI)

| System | Category | Limitation vs. RouteAegis |
|---|---|---|
| **BEAM** (USENIX Sec '24), **BGPShield** ('25), **RouteLLM** (ICNP '26) | BGP Anomaly Detectors | Open-loop: only raise alerts; no remediation or verification. |
| **NetLLM** (SIGCOMM '24), **Tele-LLMs** ('26), **RCACopilot** ('25), **NIKA** (CoNEXT '25) | NetOps LLM Copilots | Advisory / human-in-the-loop only; unstructured grounding; no automated commit. |
| **INTA** (ICNP '25), **Ciri** (ICSE '25) | Config Translators / Validators | Check syntax/linting only—not forwarding behavior or collateral blast radius. |
| **Batfish** (NSDI '15 / SIGCOMM '23), **Cornetto** ('26) | Formal Control-Plane Verifiers | Require humans to manually write every candidate policy; not paired with an autonomous agent. |
