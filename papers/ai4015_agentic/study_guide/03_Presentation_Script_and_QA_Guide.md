# RouteAegis Study Guide (Part 3): Your Presentation Script & Q&A Coach (Slides 6–14)

In `RouteAegis_Conference_Presentation.pptx`:
- **Slides 1–5** are **Abdullah Ali's** part (ending on **Slide 5: System Architecture / Diagram**, which is the handoff slide).
- **Slides 6–11** are **YOUR part (Muddassir Asghar)**, starting right after the diagram slide (~3:20 to 7:00, about **3.5 minutes**).
- **Slides 12–14** are your **Appendix Q&A Backup slides**.

> **Golden Rule**: Never explain *how* the upstream detector works. Refer to it strictly as *"the external alert trigger (`AlertEnvelope`)"* so you never invite *"so what is this detection you're talking about?"*

---

## The Handoff (End of Slide 5 → Start of Slide 6)
Abdullah finishes Slide 5 by saying:
> *"I'll now hand over to Muddassir to walk through our testbed and empirical results."*

You step in smoothly:
> *"Thanks, Abdullah. Now let's look at how we built and evaluated this entire closed-loop stack on-premises..."*

---

## Slide-by-Slide Script (Slides 6–11)

### Slide 6: Implementation & Testbed (~40 sec | 3:20–4:00)
- **What's on the slide**: 6 cards showing your local stack—`qwen3.8-27b` on vLLM, 232-incident CAIDA benchmark, 3 deterministic tools, first-principles prompting, two-tier PyBatfish twin (`L1+L2`), and 5-node Containerlab + FRR 8.4.
- **What to say**:
  1. *"Every component in RouteAegis runs completely on-premises with zero cloud API dependencies, using pinned snapshots so every ablation is 100% repeatable."*
  2. *"We test a locally served 27B open-weight model—`qwen3.8-27b` via vLLM in Thinking Mode—on a 232-incident benchmark grounded in the real November 2026 CAIDA graph of 81.6K ASNs and 680K edges, including realistic missing RPKI ROAs."*
  3. *"Notice our anti-leakage discipline: the prompt only gives the model BGP protocol physics—RFC 4271, 6811, 7908, and Gao–Rexford economics—never hardcoded decision trees."*
  4. *"Finally, every policy certified by our two-tier PyBatfish twin is transpiled and tested live on a 5-node Containerlab and FRRouting 8.4 fabric."*

### Slide 7: Results · Attribution & Causal Ablation (~45 sec | 4:00–4:45)
- **What's on the slide**: Big KPI callouts (**94.32%** full-sweep accuracy, **+60.0 pp** causal grounding gain, **+12.8 pp** rules beat checklists) + Figure 4 (matched ablation chart).
- **What to say**:
  1. *"Turning to Stage 1 attribution: across all 176 awakened alerts in our live sweep, RouteAegis reaches **94.32% accuracy**—including a **1.000 F1** on subprefix hijacks and **0.961** on route leaks."*
  2. *"To prove why external tools are mandatory, we ran a matched 30-incident causal ablation. Removing the three registry tools collapses accuracy by **60 percentage points**, from 90% down to 30%, because model weights alone cannot know live AS ownership."*
  3. *"We also found that teaching first-principles BGP physics beats rigid five-step checklists by **+12.8 points Macro-F1**, since checklists over-trigger on edge cases."*
  4. *"And even when we corrupt 40% of tool outputs with noise, RouteAegis still holds **80% accuracy**—50 points above no-tools."*

### Slide 8: Results · Verification & Self-Repair (~45 sec | 4:45–5:30)
- **What's on the slide**: **-25%** malicious blast cut, **100.0%** L1+L2 verifier soundness, **-26.8%** verifier latency saved, Telekom Malaysia anchor callout, and Figure 2 (pass rate & blast radius curves).
- **What to say**:
  1. *"Next, Stage 2 proves why you cannot trust one-shot LLM policy synthesis: at `k=0`, only **22.2%** of initial drafts pass PyBatfish—most fail due to syntax bugs or over-broad drops."*
  2. *"Feeding structured PyBatfish error digests back to the model triples certification to **65.9%** in a single repair step, reaching **83.0%** by `k=3` in just **1.02** repair tries on average, while cutting malicious blast radius by **25%**."*
  3. *"For example, on the Telekom Malaysia route-leak anchor, the model's initial `k=0` draft blackholed 100% of legitimate test prefixes. PyBatfish caught it before commit and guided a surgical **0%-loss** fix by `k=2`."*
  4. *"And by cascading a 4.4-millisecond L1 syntax pre-filter ahead of L2 PyBatfish, we keep **100% verifier soundness** while pruning 25% of bad drafts early and cutting mean latency by **26.8%**."*

### Slide 9: Results · Live Data-Plane Enforcement (~35 sec | 5:30–6:05)
- **What's on the slide**: Table showing all 147 Batfish-certified policies evaluated on live Containerlab + FRR 8.4 (**98.64%** rogue purged = 145/147, **100.0%** customer/sibling OK, **0 flaps**, **385.0 ms** mean / **394.2 ms** p95 latency).
- **What to say**:
  1. *"To verify that control-plane certification actually holds on real router kernels, we transpiled all 147 Batfish-certified IOS-XR policies into FRRouting 8.4 route-maps and held back the 29 uncertified ones."*
  2. *"Across 147 live trials, we achieved **100% rogue withdrawal** on subprefix hijacks, exact-prefix hijacks, and AS-path poisoning, and **98.64% overall** (145 out of 147)."*
  3. *"Mean Linux kernel FIB convergence was **385 milliseconds** with **100% customer and sibling route preservation** and **zero BGP carrier flaps**."*

### Slide 10: Interpretation of Findings (~30 sec | 6:05–6:35)
- **What's on the slide**: 4 takeaways (**100%** `L1+L2` soundness / -26.8% latency, **94.3%** physics beats rubrics / +60 pp vs. no-tools, **1.02** mean repair tries / 22.2% → 83.0% certified, **100%** customer preservation / 98.64% rogue purge in 385 ms) + Core Insight box.
- **What to say**:
  1. *"Stepping back, four systems principles emerge from our evaluation:"*
  2. *"First, cascading a fast L1 syntax filter ahead of L2 PyBatfish preserves **100% soundness** while cutting verifier latency by **26.8%**."*
  3. *"Second, ground reasoning in deterministic registries and protocol physics rather than brittle checklists (**+60 pp** over no-tools)."*
  4. *"Third, structured digital-twin error digests make self-repair converge fast—from **22.2% to 83.0%** in **1.02 tries** on average."*
  5. *"And fourth, never commit unverified policies—treating the LLM as an untrusted synthesizer inside a deterministic verification loop gave us **100% customer uptime** and **98.64% rogue withdrawal in 385 ms**."*

### Slide 11: Contributions & Future Directions (~25 sec | 6:35–7:00)
- **What's on the slide**: 3 numbered contributions + 4th box (Next Steps) + Thank You.
- **What to say**:
  1. *"To wrap up, RouteAegis delivers three core contributions: **registry-grounded triage** reaching 94.32% accuracy, a **two-tier PyBatfish twin with bounded self-repair** lifting certification from 22.2% to 83.0% at 100% soundness, and **live FRR 8.4 enforcement** purging 98.64% of rogue routes in 385 ms with zero customer drops."*
  2. *"Looking ahead, our next steps are adding multi-hop transit-prepending probes to the Batfish twin, running live JunOS data-plane sweeps, and enabling live RIPEstat and PeeringDB APIs."*
  3. *"Thank you—we'd be happy to take your questions."*

---

## Tough Q&A Cheat Sheet (Use Appendix Slides 12–14!)

1. **Q: Why did 2 out of 30 route-leak policies fail/time out in live FRR?**
   - **A:** *"In `routellm-100` and `routellm-111`, the LLM generated start-anchored AS-PATH regexes (`^...$`). Those passed single-hop PyBatfish probes, but in our multi-hop Containerlab topology, upstream eBGP transit prepending added an ASN at the front of the path, breaking the `^` anchor. That's why our #1 future step is adding synthetic multi-hop prepending probes to PyBatfish."*
2. **Q: Where did the 10 attribution errors happen? (Pull up Appendix A1 / Slide 12)**
   - **A:** *"7 of the 10 were `as_path_poisoning` cases where an unrecognized origin ASN distracted the model from the non-contiguous repeated ASN in the path. 2 were from the 4 benign-TE false positives, and 1 was a route leak. Importantly, we had **zero false negatives** on subprefix and exact-prefix hijacks."*
3. **Q: Why did `no_tools` still reach 66.7% Pass@3 in the ablation? (Pull up Appendix A2 / Slide 13)**
   - **A:** *"Because attribution and control-plane safety partially decouple. Even when `no_tools` misclassifies the root cause (30% accuracy), PyBatfish still enforces loop-freedom, zero customer drops, and rogue-path blocking on the synthesized filter."*
4. **Q: Isn't 800 ms JVM Batfish too slow, or why not just use regex/linting? (Pull up Appendix A3 / Slide 14)**
   - **A:** *"On our 48-case multi-vendor benchmark, L1 static linting alone runs in 4.4 ms but misses over 40% of subtle semantic bugs (58.3% catch) and 16.7% of loops. Cascading L1 ahead of L2 PyBatfish preserves **100% soundness** while pruning 25% of bad drafts early and cutting mean latency by **26.8%** to 587 ms."*
5. **Q: Why use offline snapshots instead of live RIPEstat / PeeringDB APIs?**
   - **A:** *"For exact scientific repeatability across all ablation arms—live APIs rate-limit and drift daily. Live REST clients for RIPEstat and PeeringDB are already implemented in `agentic_triage/tools/` and ready to toggle on for production."*
6. **Q: What happened to the 30 policies that didn't certify by `k=3`?**
   - **A:** *"Safety-first escalation: 29 were explicitly blocked by Batfish before ever touching FRR, and the trace is escalated to human NOC operators."*
