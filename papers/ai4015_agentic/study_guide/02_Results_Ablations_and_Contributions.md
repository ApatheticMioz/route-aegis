# RouteAegis Study Guide (Part 2): Results, Ablations, Failure Modes & Contributions

This guide explains **every number, experiment, improvement, failure case, and research contribution** in RouteAegis (`paper_agentic.tex` Sections V–VII and `results/*.md`).

---

## 1. The 4 Research Questions (Paper Section I & Updated Slides)

- **RQ1 (Grounding — Evidence-Backed Attribution)**: How much causal diagnosis accuracy do external routing registries add over parametric weights?
- **RQ2 (Self-Repair — Digital-Twin Self-Repair)**: Can structured PyBatfish error digests auto-repair unsafe router policies within $K \le 3$ tries, and how much do they cut collateral blast radius?
- **RQ3 (Verification — Two-Tier Verifier Cascade)**: What accuracy–latency tradeoff does an `L1+L2` verifier give across Cisco IOS-XR and Juniper JunOS?
- **RQ4 (Data Plane — Live Router Enforcement)**: Do Batfish-certified policies purge hijacked routes on live FRRouting 8.4 kernels with zero customer drops?

---

## 2. Benchmark & Testbed Setup (Slide 6)

- **Benchmark**: **232-incident CAIDA-grounded BGP benchmark** (built at the corpus scale of RouteLLM, grounded on the **November 2026 CAIDA AS-relationship graph**: 81.6K ASNs, 680K edges, including 26 historical anchor incidents like Telekom Malaysia 2015).
  - `subprefix_hijack`: **50**
  - `exact_prefix_hijack`: **40**
  - `route_leak`: **50**
  - `as_path_poisoning`: **32**
  - `benign_traffic_engineering`: **60**
- **External Alert Gate Outcome**:
  - **176** incidents arrive with `is_alert = True` and wake up the LLM agent (**172** malicious + **4** benign-TE false positives).
  - **56** benign incidents arrive with `is_alert = False` and stay **dormant at zero LLM token cost**.
- **Local LLM Stack**: On-premises `qwen3.8-27b` served via vLLM in Thinking Mode (concurrency $C = 4$). Zero cloud APIs.

---

## 3. Result 1: Attribution & Causal Ablation (Slide 7, Appendix A1 & A2)

### Full 176-Alert Live Sweep (`first_principles`, noise = 0.00)
- **Overall Accuracy**: **94.32%** (166 / 176)
- **Macro-$F_1$ (5 classes)**: **86.79%** (0.868)
- **Zero Stage-1 LLM or parse failures**.
- **Per-Class Breakdown (Appendix A1)**:
  - `subprefix_hijack` ($n=50$): **1.000 Precision · 1.000 Recall · 1.000 $F_1$**
  - `route_leak` ($n=50$): **0.942 Precision · 0.980 Recall · 0.961 $F_1$**
  - `exact_prefix_hijack` ($n=40$): **0.870 Precision · 1.000 Recall · 0.930 $F_1$**
  - `as_path_poisoning` ($n=32$): **1.000 Precision · 0.781 Recall · 0.877 $F_1$**
  - `benign_traffic_engineering` (Gate FP, $n=4$): **0.667 Precision · 0.500 Recall · 0.571 $F_1$**

**Where were the 10 misclassifications?**
- **7 of 32** `as_path_poisoning` cases were mislabeled as `exact_prefix_hijack` (5) or `route_leak` (2) because an unrecognized origin ASN distracted the model from noticing the non-contiguous repeated ASN in the path.
- **2 of 4** `benign_traffic_engineering` gate FPs were mislabeled as malicious.
- **1 of 50** `route_leak` cases was mislabeled as benign.
- **0 false negatives** on `subprefix_hijack` or `exact_prefix_hijack` (100% recall on both!).

### Matched 30-Incident Stratified Causal Ablation (Appendix A2)
To isolate tool grounding, prompt style, and tool noise on an exact matched cohort ($n=30$, seed 42):

| Condition | Noise | Acc (%) | Macro-$F_1$ (%) | Pass@0 → Pass@3 | Mean Tokens |
|---|---:|---:|---:|---:|---:|
| **`first_principles`** | 0% | **90.00%** | **87.48%** | 20.0% → **80.0%** | 16,452 |
| `guided_rubric` | 0% | 86.67% | 74.64% | 30.0% → 76.7% | 15,483 |
| `no_tools` | 0% | 30.00% | 22.38% | 6.7% → 66.7% | 14,256 |
| `first_principles` | 20% | 83.33% | 78.24% | 16.7% → 56.7% | 17,481 |
| `first_principles` | 40% | 80.00% | 75.31% | 13.3% → 63.3% | 17,428 |

**Key Insights**:
1. **+60.0 pp Causal Grounding Gain**: Dropping the 3 external tools (`no_tools`) collapses accuracy from **90.00% → 30.00%** and Macro-$F_1$ from **87.48% → 22.38%**. Parametric weights alone cannot diagnose live routing.
2. **First-Principles Physics Beats Checklists (+12.8 pp Macro-$F_1$)**: `first_principles` beats `guided_rubric` (87.48% vs. 74.64% Macro-$F_1$, 80.0% vs. 76.7% Pass@3) because rigid checklists over-trigger on edge cases.
3. **Graceful Degradation Under Tool Noise**: Even with **40% corrupted tool outputs**, `first_principles` holds **80.00% accuracy**—still **+50.0 pp** above `no_tools`.
4. **Safety Decouples from Attribution**: `no_tools` still reaches **66.7% Pass@3** because PyBatfish certifies *control-plane safety* (loop freedom, zero customer drops, blocking the rogue path) regardless of whether the root-cause label was right.

---

## 4. Result 2: Verification & Bounded Self-Repair (Slide 8, Appendix A3)

### Closed-Loop Self-Repair ($n = 176$, Cisco IOS-XR)
- **First-shot ($k=0$) is unsafe**: Only **22.16% (39/176)** of initial LLM policy drafts pass `L1+L2` PyBatfish.
  - `L1` catches **124 broken syntax drafts** (missing `then`, unbalanced `end-set` blocks), and `L2` catches **9 $I_{\text{RP}}$ reachability drops**, **2 $I_{\text{ISO}}$ isolation misses**, and **2 parse errors**.
- **Diagnostic Digests Drive Rapid Convergence**:
  - $k=0$: **22.16%** (39/176)
  - $k=1$: **65.91%** (triples in 1 repair step)
  - $k=2$: **76.14%**
  - $k=3$: **82.95%** (146/176 overall; **84.88%** on the 172 malicious alerts)
  - **Mean repair iterations**: **1.0205**
- **Collateral Blast Radius Reduction**:
  - Overall: **5.68% → 4.55%** (**-20.0% relative reduction**)
  - Malicious alerts: **4.65% → 3.49%** (**-25.0% relative reduction**)
- **Safe Escalation**: Out of 30 uncertified records, Batfish explicitly blocks **29** before deployment.

### Case Study: Telekom Malaysia Anchor (`routellm-092`)
- Reconstruction of the June 2015 Telekom Malaysia `AS4788` global route leak (leaked prefix `131.107.0.0/16` with origin `AS8075`).
- At $k=0$, the LLM's draft **blackholed all 5 legitimate test prefixes** in PyBatfish (**100.0% blast radius**).
- Using PyBatfish's diagnostic digest, the LLM repaired it by $k=2$ into a conjunctive guard matching prefix `131.107.0.0/16` + AS-PATH regex `.*_52468_271929_12956_8075.*`—certifying at **0.0% blast radius** and withdrawing the leak in live FRR in **389.47 ms**.

### Dual-Tier Verifier Ablation ($n = 48$ curated IOS-XR + JunOS cases, Appendix A3)

| Mode | Accuracy | Defect $F_1$ | Subtle Semantic Catch | Loop Catch | L1 Prune | Mean Latency |
|---|---:|---:|---:|---:|---:|---:|
| `L1` only | 85.42% | 0.8923 | 58.33% | 83.33% | 0.0% | **4.44 ms** |
| `L2` (PyBatfish) | **100.0%** | **1.0000** | **100.0%** | **100.0%** | 0.0% | 801.99 ms |
| **`L1+L2` Cascade** | **100.0%** | **1.0000** | **100.0%** | **100.0%** | **25.0%** | **587.43 ms** (-26.8%) |

---

## 5. Result 3: Live Containerlab + FRR 8.4 Data-Plane Sweep (Slide 9)

All **147** Batfish-certified IOS-XR policies (146 malicious + 1 benign-TE FP `routellm-230` that cleared `L1+L2` structural checks) were transpiled into FRR 8.4 `route-map` rules and pushed to `router-ee` (`AS65001`) in a live 5-node Containerlab v0.83.0 fabric (the 29 uncertified policies were blocked).

| Ground-Truth Class | Evaluated / Skipped | Rogue Withdrawn | Sibling & Customer OK | Mean / $p_{95}$ Latency |
|---|---:|---:|---:|---:|
| Subprefix Hijack | 50 / 0 | **100.0%** (50/50) | 100.0% | 385.12 / 394.40 ms |
| Exact-Prefix Hijack | 39 / 1 | **100.0%** (39/39) | 100.0% | 384.87 / 399.36 ms |
| AS-Path Poisoning | 27 / 5 | **100.0%** (27/27) | 100.0% | 386.18 / 395.87 ms |
| Route Leak | 30 / 20 | **93.33%** (28/30) | 100.0% | 383.85 / 392.46 ms |
| Benign TE (Misclass. FP) | 1 / 3 | **100.0%** (1/1) | 100.0% | 379.12 / 379.12 ms |
| **Overall Evaluated** | **147 / 29** | **98.64% (145/147)** | **100.0% (0 flaps)** | **384.96 / 394.17 ms** |

**What happened in the 2 Route Leak timeouts (`routellm-100` & `routellm-111`)?**
- Both used **start-anchored AS-PATH regexes** (`^...$`).
- They passed single-hop PyBatfish probes, but in live multi-hop FRR, **upstream eBGP transit prepending** added an ASN at the front of the path, breaking the `^` anchor and causing a ~6.2 s FIB polling timeout.

---

## 6. Compute & Latency Accounting (Paper Section V-C)

- Across all 176 awakened alerts, the closed-loop run used **3,043,108** total tokens (1,527,296 prompt + 1,515,812 completion) across **528** tool calls at **183.49 s** mean latency per alert.
- The 56 benign updates (`is_alert = False`) stayed dormant at zero LLM token cost behind the `AlertEnvelope` boundary.

---

## 7. Core Contributions & Future Work (Slide 11)

1. **Registry-Grounded First-Principles Triage**: 3 deterministic snapshot tools + BGP protocol physics deliver **94.32% accuracy** (**+60.0 pp** causal grounding gain over `no_tools`).
2. **Two-Tier Digital Twin & Bounded Self-Repair**: `L1+L2` PyBatfish lifts certification from **22.16% → 82.95%** in **1.02** avg tries, cuts malicious blast radius by **25%**, and maintains **100% soundness** at **-26.8%** latency.
3. **Live Data-Plane Enforcement**: **98.64%** (145/147) of Batfish-certified policies purge rogue routes in live FRR 8.4 in **384.96 ms** mean latency with **100% customer preservation** and **0 carrier flaps**.
4. **Next Steps**: Multi-hop transit-prepending twin probes (to close the `^...$` gap), live JunOS data-plane sweeps, and live RIPEstat/PeeringDB API integration.
