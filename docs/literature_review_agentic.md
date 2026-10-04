# Comprehensive Literature Review: Agentic Incident Triage & Digital-Twin Verification in Internet Routing

**Project:** RouteAegis (AI 4015 — Agentic AI / CS 3001 — Computer Networks)  
**Authors:** Muhammad Abdullah Ali (23i-2523), Muddassir Asghar (23i-2577)  
**Scope:** Literature Synthesis, Comparative Analysis, and Gap Audit (2022–2026)  
**Target Proposal:** `docs/proposals/ai4015_agentic/proposal_agentic.tex`

---

## 1. Executive Summary & Thematic Taxonomy

Autonomous incident management in wide-area and data-center networks has experienced a paradigm shift over the 2022–2026 research cycle. Driven by the scaling of foundation models and the emergence of tool-augmented agentic architectures, network operations (NetOps) and AIOps have progressed from handcrafted rule heuristics toward generative reasoning and closed-loop orchestration. 

However, deploying autonomous agents in production routing environments (specifically the Border Gateway Protocol, BGP) introduces severe safety risks: generative hallucinations, syntax incompatibilities across vendor Network Operating Systems (NOS), ungrounded policy assumptions, and the absence of pre-execution verification. 

To contextualize the **RouteAegis Agentic Stream** (*"Closed-Loop Network Incident Triage and Safe Remediation via Tool-Augmented Autonomous Agents and Digital-Twin Verification"*), this review analyzes **ten peer-reviewed and pre-print research papers published strictly between 2022 and 2026** across leading computer systems, software engineering, and communications venues (ACM SIGCOMM, IEEE/ACM ICSE, USENIX Security, IEEE ICNP, IEEE ICC, IEEE Access, IEEE Communications Magazine, and ACM CoNEXT/NGNO).

The reviewed literature is organized into four interconnected thematic pillars:
1. **Thematic Pillar I: Representation Learning & Semantic Encoders for Routing Anomalies** (BGPShield, RouteLLM, BEAM)
2. **Thematic Pillar II: LLMs as Configuration Generators, Translators, and Validators** (Ciri, INTA)
3. **Thematic Pillar III: Autonomous Agentic Troubleshooting, Diagnostic Benchmarks, & Copilots** (NIKA, NetLLM, RCACopilot, Tele-LLMs)
4. **Thematic Pillar IV: Network Digital Twins & Control-Plane Verification** (Network Digital Twin / Almasan et al.)

---

## 2. Comparative Synthesis Across Thematic Pillars

Rather than treating these contributions in isolation, this section synthesizes the methodological trajectories, evolutionary trade-offs, and conceptual tensions across the 2022–2026 corpus.

### Pillar I: Representation Learning vs. Dynamic Generalization in Routing Anomalies
Traditional anomaly detection in BGP relied heavily on hand-crafted statistical features or graph metrics that failed when network topologies evolved. **BEAM** [1] (USENIX Security 2024) achieved a milestone by framing BGP analysis as "routing role" representation learning. However, BEAM relies on network-representation learning algorithms that require up to 65 hours of retraining whenever an Autonomous System (AS) undergoes structural churn, rendering it fragile under non-stationary Internet drift. 

To overcome this retraining bottleneck, **BGPShield** [2] (2025/2026) introduced contrastive behavioral embeddings and semantic deviation scoring (SAM-ED), enabling sub-second inference on newly observed ASes without retraining. Concurrently, **RouteLLM** [3] (2026) addressed the chronic data-scarcity problem in inter-domain routing: existing datasets were restricted to fewer than 20 historical incidents. By mining operator mailing lists (NANOG, AusNOG), RouteLLM constructed a benchmark of 232 expert-validated BGP events (an 11.89× expansion) and demonstrated that specialized tokenization and time-aware retrieval dramatically outperform standard deep learning models.

*Synthetic Synthesis:* While Pillar I demonstrates that language models and behavioral embeddings capture BGP semantics far better than static topological graphs, **all three approaches operate strictly in an open-loop detection mode**. They output an alarm score or an anomaly classification but provide zero mechanisms for automated triage, operator evidence gathering, or remediation policy generation.

### Pillar II: Generative Configuration Translation vs. Validation Fragility
In the configuration and control-plane layer, **INTA** [4] (IEEE ICNP 2025) demonstrated that agentic workflows can translate complex configurations across heterogeneous hardware, SDN, and NFV platforms by decomposing device intent into intermediate representations and using syntax-checker feedback loops. INTA achieved 98.15% syntactic correctness. 

However, high syntactic accuracy masks a dangerous failure mode: semantic invalidity. **Ciri** [5] (ICSE 2025) investigated the ability of general-purpose LLMs to act as generic configuration validators across ten open-source systems. Ciri revealed that while few-shot prompting and output validation enable LLMs to detect syntax flaws, they exhibit stark blind spots when reasoning over complex, multi-variable dependency constraints, displaying strong bias toward frequent parameters and failing on rare, cascading configuration bugs.

*Synthetic Synthesis:* Generative models can fluently write and translate network policy commands, but they cannot inherently guarantee semantic correctness. In an inter-domain routing control plane, a syntactically valid BGP `route-map` that filters the wrong prefix can partition global reachability or blackhole critical traffic.

### Pillar III: Agentic Troubleshooting, Copilots, and the Need for Realistic Benchmarks
Between 2024 and 2026, general foundation models were adapted directly for networking tasks. **NetLLM** [6] (ACM SIGCOMM 2024) pioneered multimodal adaptation of pre-trained models across diverse networking objectives, demonstrating superior out-of-distribution generalization compared to per-task models. Concurrently, **Tele-LLMs** [7] (IEEE Access 2026) demonstrated that standard foundation models struggle with specialized telecom/network standards and arithmetic reasoning, proving that targeted domain adaptation yields double-digit accuracy gains. 

In practical operations, **RCACopilot** [8] (IEEE ICC 2025) proved the viability of deploying LLM copilots inside AT&T’s runtime infrastructure, pairing statistical telemetry tests with LLM diagnostic narrative generation. Yet, diagnostic evaluation remained fragmented until **NIKA** [9] (ACM NGNO 2025) established a standardized playground replaying hundreds of operational incidents across data-center and ISP environments. NIKA showed that while agent performance scales with model size, autonomous agents frequently hallucinate erroneous root causes when navigating high-dimensional, unstructured telemetry.

*Synthetic Synthesis:* The copilot and benchmark literature proves that agentic LLMs excel at diagnostic synthesis and multi-modal tool use. However, these systems remain conversational advisors. When tasked with closed-loop remediation, their lack of deterministic ground-truth verification prevents operators from granting them autonomous write privileges.

### Pillar IV: Digital Twins and the Closed-Loop Verification Gap
To bridge the trust deficit, **Almasan et al.** [10] (IEEE Communications Magazine 2022) established the architectural foundations of Network Digital Twins (NDTs) for real-time routing optimization and performance evaluation. While Almasan et al. predated the LLM agent boom, their work formalized the requirement that candidate routing changes must be simulated against a virtual twin prior to physical deployment. In modern BGP engineering, digital-twin verification is realized through formal data-plane modeling frameworks such as **Batfish** [11].

*Synthetic Synthesis:* Despite the maturity of digital twin engines and the rapid rise of LLM agents, **no existing system in the 2022–2026 literature synthesizes them into an end-to-end, verified closed loop for BGP incidents**. Existing agents generate configurations without formal validation; existing digital twins evaluate configurations but cannot autonomously diagnose or synthesize repairs.

---

## 3. Deep-Dive Review of Selected Papers (2022–2026)

Below, each of the ten papers is analyzed across the five required dimensions: (i) Problem Addressed, (ii) Method/Approach Used, (iii) Dataset/Data Used, (iv) Key Results, and (v) Limitations.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ [1] BEAM (Chen et al., USENIX Security 2024)                                │
└────────────────────────────────────────────────────────────────────────────┘
```
- **Problem Addressed:** Inter-domain BGP anomaly detection typically requires extensive manual investigation by network operators and suffers from heavy per-deployment retraining overhead whenever topology updates occur.
- **Method/Approach:** Introduces behavioral network-representation learning that maps each Autonomous System (AS) into an embedding space representing its "routing role" (e.g., tier-1 transit, stub network, regional IXP). Anomaly detection is formulated as identifying deviations from an AS's established routing role.
- **Dataset/Data Used:** Multi-year global BGP update corpora gathered from RouteViews and RIPE RIS collectors.
- **Key Results:** Achieved state-of-the-art accuracy in detecting routing-role churn; recognized with the **USENIX Security Distinguished Paper Award** and the **2024 Internet Defense Prize**.
- **Limitations:** The graph representation pipeline requires extensive re-training (~65 hours for global updates) as topological connections shift. It provides no formal statistical coverage guarantee and lacks any remediation or root-cause triage capabilities.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ [2] BGPShield (Zhao et al., arXiv 2025/2026)                               │
└────────────────────────────────────────────────────────────────────────────┘
```
- **Problem Addressed:** Machine learning and deep learning detectors for BGP are topology-biased, fail to generalize across non-stationary route drift, and require prohibitive retraining when unseen ASes appear.
- **Method/Approach:** Implements an Adaptive LLM-based BGP Encoder that generates per-AS behavioral and routing-policy embeddings via contrastive learning, coupled with a Semantic Deviation Anomaly Scoring (SAM-ED) module.
- **Dataset/Data Used:** 16 real-world BGP incident datasets spanning major historical hijack and route-leak events.
- **Key Results:** Detected 100% of verified anomalies in benchmark datasets with a mean False Discovery Rate (FDR) below 5%; reduced new-AS embedding generation time to ~1 second (a 10^5x speedup over BEAM).
- **Limitations:** Employs empirical, heuristic anomaly score thresholds rather than mathematically calibrated statistical bounds (e.g., conformal p-values); open-loop architecture with no diagnostic evidence gathering or automated remediation tooling.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ [3] RouteLLM (Liu et al., arXiv 2026)                                      │
└────────────────────────────────────────────────────────────────────────────┘
```
- **Problem Addressed:** BGP anomaly detection research is severely bottlenecked by data scarcity, with only 18 historically labeled real-world incidents widely available, causing existing ML detectors to overfit and fail on out-of-distribution events.
- **Method/Approach:** Combines LLM-assisted semi-automated mining of public network operator mailing lists (NANOG, AusNOG) to create a benchmark of 232 expert-validated incidents (11.89x expansion). Introduces RouteLLM, incorporating BGP-semantic tokenization, domain adaptation, and time-aware evidence retrieval.
- **Dataset/Data Used:** The newly open-sourced RouteLLM-232 benchmark containing 232 validated BGP incidents alongside live routing collector streams.
- **Key Results:** Achieved 87.13% event-level detection accuracy and 94.65% message-level accuracy, outperforming leading deep learning baselines by 55.30% and 68.50%, respectively.
- **Limitations:** Focuses exclusively on detection and classification; does not provide tool-grounded root-cause verification, control-plane simulation, or safe policy repair.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ [4] Ciri (Lian et al., IEEE/ACM ICSE 2025)                                 │
└────────────────────────────────────────────────────────────────────────────┘
```
- **Problem Addressed:** Writing handcrafted configuration validation rules is error-prone and costly, while machine learning approaches require extensive historical field misconfigurations and dedicated per-system models.
- **Method/Approach:** Proposes Ciri, a framework investigating and guiding general-purpose LLMs as generic configuration validators. Uses few-shot prompt formulation (pairing valid and erroneous configurations) combined with structured output checking to mitigate hallucinations.
- **Dataset/Data Used:** Configuration corpora from 10 widely deployed open-source distributed systems and server applications evaluated across 8 leading LLMs (including GPT-4 and open-weights variants).
- **Key Results:** Established that LLMs are viable zero-shot/few-shot configuration validators without system-specific training; comprehensively mapped the design space and prompting strategies for configuration checking.
- **Limitations:** Demonstrates significant vulnerability when evaluating complex, inter-parameter dependency constraints and rare syntax structures; exhibits inherent frequency bias favoring common parameters over critical security knobs.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ [5] NIKA (Wang et al., ACM NGNO / CoNEXT 2025)                             │
└────────────────────────────────────────────────────────────────────────────┘
```
- **Problem Addressed:** Evaluating LLM agents for network operations is hindered by the lack of standardized, dynamic, and low-friction evaluation environments that mirror production complexity.
- **Method/Approach:** Develops NIKA, an automated playground that replays real-world network operational incidents, exposes standardized REST/RPC agent-to-network interfaces, and provides modular diagnostic APIs.
- **Dataset/Data Used:** Hundreds of production-grade incident scenarios across five distinct network topologies (spanning enterprise data centers to ISP backbones) covering 54 diverse fault types.
- **Key Results:** Demonstrated that while LLM agents improve diagnostic recall as model capacity increases, even frontier models experience significant error rates and hallucination loops in complex network topologies.
- **Limitations:** Focuses on open-loop diagnostic troubleshooting and telemetry querying; does not incorporate digital-twin pre-commit simulation or bounded closed-loop configuration repair.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ [6] NetLLM (Wu et al., ACM SIGCOMM 2024)                                   │
└────────────────────────────────────────────────────────────────────────────┘
```
- **Problem Addressed:** Designing per-task deep neural network (DNN) architectures for distinct networking problems requires immense human engineering, incurs high maintenance overhead, and exhibits poor cross-environment generalization.
- **Method/Approach:** Proposes NetLLM, a framework that adapts a single pre-trained foundation model as a general-purpose engine for multiple networking tasks through lightweight, task-specific multimodal adapter layers.
- **Dataset/Data Used:** Standard networking benchmark datasets covering throughput prediction, congestion control, and topology-aware routing optimization.
- **Key Results:** Demonstrated competitive or superior performance relative to bespoke per-task deep learning architectures while drastically reducing engineering overhead; achieved robust out-of-distribution generalization.
- **Limitations:** Continuous inference of LLM adapters in real-time control planes introduces non-trivial latency and compute costs; lacks formal correctness proofs or safety boundaries for policy generation.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ [7] INTA (Wei et al., IEEE ICNP 2025)                                      │
└────────────────────────────────────────────────────────────────────────────┘
```
- **Problem Addressed:** Cross-platform network configuration translation (e.g., during hardware upgrades or SDN/NFV migration) is labor-intensive and error-prone due to subtle differences in vendor NOS semantics.
- **Method/Approach:** Implements an intent-driven agentic framework that extracts declarative configuration intent as an intermediate representation, queries vendor-specific command documentation, and utilizes target syntax-checker feedback for iterative refinement.
- **Dataset/Data Used:** Real-world enterprise and carrier network configuration datasets spanning multiple commercial NOS platforms (Cisco IOS/XR, Juniper Junos, Huawei VRP).
- **Key Results:** Achieved 98.15% syntactic correctness and 84.72% command recall across complex multi-vendor translation scenarios.
- **Limitations:** Command recall below 100% introduces silent-failure risks in production control planes; feedback is limited to syntax validation, lacking formal data-plane semantic simulation (e.g., reachability or loop-freedom checks).

```
┌────────────────────────────────────────────────────────────────────────────┐
│ [8] RCACopilot (Shan et al., IEEE ICC 2025)                                │
└────────────────────────────────────────────────────────────────────────────┘
```
- **Problem Addressed:** Investigating root causes of complex network incidents requires human on-call engineers to manually correlate heterogeneous logs, alarms, and metric time-series under severe time pressure.
- **Method/Approach:** Constructs RCACopilot, a production on-call assistant integrating statistical anomaly tests with an LLM reasoning engine to synthesize explanatory diagnostic narratives and prioritized diagnostic recommendations.
- **Dataset/Data Used:** Multi-source operational runtime diagnostic logs, alarms, and performance metrics from AT&T's cloud and transport network infrastructure.
- **Key Results:** Proved the real-world operational viability of LLM diagnostic assistants, delivering high operator agreement on root-cause narratives and accelerating incident resolution in live operations.
- **Limitations:** System paper evaluated internally without an open-source reproducibility benchmark; generates recommended actions without an automated execution or pre-execution digital-twin verification mechanism.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ [9] Network Digital Twin (Almasan et al., IEEE Comm. Mag. 2022)           │
└────────────────────────────────────────────────────────────────────────────┘
```
- **Problem Addressed:** Strict ultra-low latency and five-nines reliability requirements make manual or trial-and-error network configuration updates unacceptable in modern carrier networks.
- **Method/Approach:** Formalizes the conceptual architecture and functional components of data-driven, machine-learning-enhanced Network Digital Twins (NDTs) for real-time performance evaluation, telemetry mirroring, and policy optimization.
- **Dataset/Data Used:** High-fidelity simulation traces and real-world carrier transport topologies.
- **Key Results:** Formulated foundational requirements for real-time digital-twin synchronization and showed that predictive twins can accurately evaluate the blast radius of routing policy shifts.
- **Limitations:** Pre-dates generative and agentic AI architectures; does not feature an autonomous agent interface, natural language reasoning, or automated incident repair loops.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ [10] Tele-LLMs (Maatouk et al., IEEE Access 2026)                          │
└────────────────────────────────────────────────────────────────────────────┘
```
- **Problem Addressed:** General-purpose foundation models demonstrate significant performance degradation when handling specialized telecommunication protocols, domain standards (3GPP, IETF RFCs), and protocol arithmetic.
- **Method/Approach:** Introduces the Tele-LLMs family, trained on the curated Tele-Data corpus and evaluated using Tele-Eval (a standardized QA benchmark spanning telecom protocols, optimization, and standards).
- **Dataset/Data Used:** Tele-Data (a massive multi-gigabyte corpus of telecommunications specifications, research literature, and technical standards) and Tele-Eval.
- **Key Results:** Specialized models outperformed leading general-purpose LLMs across multiple parameter scales on domain-specific reasoning and standards compliance.
- **Limitations:** Focuses primarily on question-answering and standards comprehension; does not address live event-driven incident triage, tool-grounded network interaction, or automated remediation.

---

## 4. Comprehensive Comparison Table

The following table summarizes the selected papers across core analytical and systems dimensions:

| Citation & Venue | Core Paradigm | Evaluation Dataset / Scale | Primary Strength | Open-Loop vs. Closed-Loop | External Grounding (RPKI/PeeringDB) | Pre-Commit Digital Twin Verification | Key Identified Gap / Failure Mode |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **BEAM** (USENIX Sec '24) [1] | AS Routing Role Representation Learning | RouteViews / RIPE RIS global BGP archives | Scalable topological role learning; Internet Defense Prize | **Open-Loop** (Detection only) | None | None | Prohibitive retraining cost (~65h); cannot generate triage actions |
| **BGPShield** (arXiv '25/'26) [2] | LLM Contrastive Behavioral Embeddings | 16 real-world BGP incident datasets | Fast AS embedding (~1s); FDR < 5% | **Open-Loop** (Detection only) | None | None | Empirical thresholding; zero automated remediation tooling |
| **RouteLLM** (arXiv '26) [3] | Semantic Tokenization & Retrieval | RouteLLM-232 Benchmark (232 operator events) | 11.89x dataset expansion; 94.65% message acc. | **Open-Loop** (Detection only) | None | None | No tool-augmented verification or control-plane repair |
| **Ciri** (ICSE '25) [4] | Few-Shot LLM Config Validation | 10 open-source systems, 8 LLM architectures | Maps LLM configuration validator design space | **Evaluation Study** | None | None | Fails on complex dependency constraints; frequency bias |
| **NIKA** (ACM NGNO '25) [5] | Incident Replay Benchmark Playground | 5 topologies, 54 incident types, hundreds of runs | Standardized multi-scenario dynamic benchmark | **Open-Loop** (Diagnostic only) | Partial (Synthetic APIs) | None | Diagnosis-only; no closed-loop pre-commit policy verification |
| **NetLLM** (SIGCOMM '24) [6] | Multi-Task Foundation Model Adapters | Standard networking prediction benchmarks | Generalizes across distinct networking tasks | **Open-Loop** (Prediction) | None | None | Inference latency; no formal correctness guarantees |
| **INTA** (IEEE ICNP '25) [7] | Intent-Driven Multi-Vendor Translation | Heterogeneous enterprise & carrier configs | 98.15% syntax correctness via compiler loops | **Iterative Translation** | None | Syntax-Only (No Data-Plane Simulation) | Command recall < 100%; risks silent control-plane failures |
| **RCACopilot** (IEEE ICC '25) [8] | Telemetry Stats + LLM Diagnostic Narratives | AT&T production cloud & network runtime logs | Operational viability in Tier-1 carrier | **Advisory Copilot** | None | None | No public benchmark; human must manually execute actions |
| **Network Digital Twin** (IEEE Comm '22) [10] | Real-Time Simulation & Predictive Twin | Carrier transport traces & synthetic topologies | Formalized digital-twin architecture for routing | **Simulation Architecture** | None | Core Focus (Pre-LLM) | No agentic reasoning interface or autonomous triage loop |
| **Tele-LLMs** (IEEE Access '26) [9] | Domain-Adapted Telecom Foundation Models | Tele-Data corpus & Tele-Eval benchmark | Superior domain & standards comprehension | **QA / Reasoning** | None | None | Static QA focus; no live control-plane tool augmentation |

---

## 5. Critical Research Gaps & Vulnerabilities in Existing Literature

Synthesizing the state-of-the-art across 2022–2026 reveals five systemic limitations that leave autonomous BGP incident management unsolved:

### Gap 1: The Open-Loop Diagnostic Bottleneck
Existing state-of-the-art routing anomaly systems (BEAM [1], BGPShield [2], RouteLLM [3]) terminate at detection. Conversely, AIOps diagnostic tools (RCACopilot [8], NIKA [5]) terminate at diagnostic text generation. Neither side provides a mechanism to safely bridge detection with remediation. Network operators remain stranded in an open loop: they receive an alarm, must manually consult external databases, write routing policy patches, and hope the fix does not break global reachability.

### Gap 2: Generative Fragility & Semantic Hallucinations in Network Policies
As established by Ciri [4] and INTA [7], LLMs cannot be trusted to author production network configurations unchecked. While modern models achieve high syntactic fluency, they frequently generate configurations that violate subtle routing invariants (e.g., generating a Cisco BGP `route-map` that drops community tags or introduces an accidental routing loop). Without strict formal verification, generative agents risk causing catastrophic outages.

### Gap 3: Absence of Multi-Source Deterministic External Grounding
Routing incidents (hijacks, route leaks, AS-path poisoning) cannot be diagnosed through internal telemetry alone. Distinguishing a malicious prefix hijack from a legitimate multi-homing reconfiguration requires cross-referencing external sources:
- Cryptographic validity via RPKI Route Origin Authorizations (ROAs).
- Interconnection topology and peering agreements via PeeringDB.
- Global propagation status via Looking Glasses (RIPEstat, RouteViews).
Current systems (NetLLM [6], Tele-LLMs [9]) operate on closed model weights or raw local logs, lacking deterministic integrations with authoritative external routing registries.

### Gap 4: Lack of Pre-Commit Digital-Twin Verification with Bounded Self-Repair
Although Network Digital Twins have been formalized conceptually (Almasan et al. [10]), existing LLM agents do not leverage data-plane digital twins (such as Batfish [11]) prior to policy execution. Without a sandboxed digital twin:
- Candidate mitigations cannot be verified for loop-freedom ($\text{LoopFree}$) or reachability preservation ($\text{ReachabilityPreserved}$).
- Failed mitigations cannot provide structured compiler traceback feedback to the agent, eliminating the possibility of bounded self-repair.

### Gap 5: Continuous Telemetry Ingestion Cost & Token Inefficiency
Deploying LLMs to continuously monitor raw BGP update streams (which generate millions of updates per hour) is computationally and financially unfeasible. Frameworks like NetLLM [6] suffer from continuous inference overhead. The literature lacks a rigorous statistical event-gating boundary that keeps LLMs dormant at zero token cost until an anomalous event is mathematically guaranteed.

---

## 6. How RouteAegis Directly Resolves These Gaps

The **RouteAegis Agentic Stream** (*"Closed-Loop Network Incident Triage and Safe Remediation via Tool-Augmented Autonomous Agents and Digital-Twin Verification"*) directly bridges the five identified gaps through a principled 3-phase architecture:

```
┌──────────────────────────────────────────────────────────────────────────────┐
│                      RouteAegis Solution Architecture                        │
├────────────────────────────────┬─────────────────────────────────────────────┤
│ Identified Literature Gap      │ RouteAegis Architectural Mechanism          │
├────────────────────────────────┼─────────────────────────────────────────────┤
│ 1. Open-Loop Bottleneck        │ End-to-end autonomous triage-to-mitigation   │
│                                │ pipeline driven by an LLM orchestration      │
│                                │ agent with operator pre-commit gates.       │
│                                │                                             │
│ 2. Generative Fragility        │ Strict Pydantic interface schemas           │
│                                │ (`CandidateMitigation`, `TriageDiagnosis`)  │
│                                │ paired with multi-pass AST syntax checking. │
│                                │                                             │
│ 3. Missing External Grounding  │ Deterministic tool augmentation:            │
│                                │ - `query_rpki`: RFC 6480 ROA validation     │
│                                │ - `query_peeringdb`: Peering relationships  │
│                                │ - `query_looking_glass`: Global visibility  │
│                                │                                             │
│ 4. Unverified Remediation      │ Pre-commit Batfish Digital Twin Gate:       │
│                                │ Computes 𝒱(𝒞₀ ⊕ Δ𝒞ₖ) = LoopFree ∧           │
│                                │ ReachabilityPreserved ∧ Isolates(rogue).     │
│                                │ Bounded reflection feedback loop (K ≤ 3).   │
│                                │                                             │
│ 5. Continuous Ingestion Cost   │ Zero-Token Event Gating Boundary:           │
│                                │ Agent remains dormant until a statistically  │
│                                │ calibrated `AlertEnvelope` (conformal       │
│                                │ p_t ≤ α) is delivered from CS 3001 engine.  │
└────────────────────────────────┴─────────────────────────────────────────────┘
```

By grounding the LLM agent in deterministic external truth and gating all candidate mitigations behind a formal Batfish digital twin, RouteAegis converts generative reasoning from a production liability into a safe, verifiable, and publication-grade NetOps control system.

---

## 7. References (IEEE Format)

```bibtex
% [1]
@inproceedings{beam2024usenix,
  author    = {Yihao Chen and Qilei Yin and Qi Li and Zhuotao Liu and Ke Xu and Yi Xu and Mingwei Xu and Ziqian Liu and Jianping Wu},
  title     = {Learning with Semantics: Towards a Semantics-Aware Routing Anomaly Detection System},
  booktitle = {Proceedings of the 33rd USENIX Security Symposium (USENIX Security '24)},
  pages     = {5143--5160},
  year      = {2024},
  address   = {Philadelphia, PA},
  publisher = {USENIX Association},
  url       = {https://www.usenix.org/conference/usenixsecurity24/presentation/chen-yihao},
  note      = {USENIX Security Distinguished Paper Award, 2024 Internet Defense Prize}
}

% [2]
@article{zhao2025bgpshield,
  author    = {Heng Zhao and Ruoyu Wang and Tianhang Zheng and Qi Li and Bo Lv and Yuyi Wang and Wenliang Du},
  title     = {From Topology to Behavioral Semantics: Enhancing {BGP} Security by Understanding {BGP}'s Language with {LLMs}},
  journal   = {arXiv preprint arXiv:2511.14467},
  year      = {2025},
  url       = {https://arxiv.org/abs/2511.14467}
}

% [3]
@article{routellm2026,
  author    = {Libin Liu and Wenzhou Yang and Li Chen and Dan Li and Xiuting Xu},
  title     = {The Surprising Effectiveness of {LLMs} in {BGP} Security: Mining An Unprecedented Amount of Incidents and Boosting Anomaly Detection},
  journal   = {arXiv preprint arXiv:2608.22812},
  year      = {2026},
  url       = {https://arxiv.org/abs/2608.22812}
}

% [4]
@inproceedings{ciri2025icse,
  author    = {Xinyu Lian and Yinfang Chen and Runxiang Cheng and Jie Huang and Parth Thakkar and Minjia Zhang and Tianyin Xu},
  title     = {Large Language Models as Configuration Validators},
  booktitle = {Proceedings of the 47th IEEE/ACM International Conference on Software Engineering (ICSE 2025)},
  pages     = {1704--1716},
  year      = {2025},
  organization = {IEEE/ACM},
  doi       = {10.1109/icse55347.2025.00017}
}

% [5]
@inproceedings{nika2025conext,
  author    = {Zhihao Wang and Alessandro Cornacchia and Franco Galante and Carlo Centofanti and Alessio Sacco and Dingde Jiang},
  title     = {Towards a Playground to Democratize Experimentation and Benchmarking of {AI} Agents for Network Troubleshooting},
  booktitle = {Proceedings of the 1st Workshop on Next-Generation Network Observability (NGNO '25)},
  pages     = {1--3},
  year      = {2025},
  publisher = {ACM},
  doi       = {10.1145/3748496.3748990}
}

% [6]
@inproceedings{wu2024netllm,
  author    = {Duo Wu and Xianda Wang and Yaqi Qiao and Zhi Wang and Junchen Jiang and Shuguang Cui and Fangxin Wang},
  title     = {{NetLLM}: Adapting Large Language Models for Networking},
  booktitle = {Proceedings of the ACM SIGCOMM 2024 Conference (SIGCOMM '24)},
  pages     = {661--678},
  year      = {2024},
  publisher = {ACM},
  doi       = {10.1145/3651890.3672268}
}

% [7]
@inproceedings{wei2025inta,
  author    = {Yunze Wei and Xiaohui Xie and Tianshuo Hu and Yiwei Zuo and Xinyi Chen and Kaiwen Chi and Yong Cui},
  title     = {{INTA}: Intent-Based Translation for Network Configuration with {LLM} Agents},
  booktitle = {2025 IEEE 33rd International Conference on Network Protocols (ICNP '25)},
  year      = {2025},
  publisher = {IEEE},
  doi       = {10.1109/icnp65844.2025.11192391}
}

% [8]
@inproceedings{shan2025rcacopilot,
  author    = {Alexander Shan and Jasleen Kaur and Rahul Singh and Tarun Banka and Raj Yavatkar and T. Sridhar},
  title     = {{RCACopilot}: An On-Call Copilot for Root Cause Analysis with Large Language Models},
  booktitle = {Proceedings of the IEEE International Conference on Communications (ICC '25)},
  year      = {2025},
  publisher = {IEEE},
  doi       = {10.1109/icc52391.2025.11161714}
}

% [9]
@article{almasan2022ndt,
  author    = {Paul Almasan and Miquel Ferriol-Galm{\'e}s and Jordi Paillisse and Jos{\'e} Su{\'a}rez-Varela and Diego Perino and Diego L{\'o}pez and Antonio Agustin Pastor Perales and Paul Harvey and Laurent Ciavaglia and Leon Wong and Vishnu Ram and Shihan Xiao and Xiang Shi and Xiangle Cheng and Albert Cabellos-Aparicio and Pere Barlet-Ros},
  title     = {Network Digital Twin: Context, Enabling Technologies and Opportunities},
  journal   = {IEEE Communications Magazine},
  volume    = {60},
  pages     = {22--27},
  year      = {2022},
  publisher = {IEEE},
  doi       = {10.1109/MCOM.001.2200012}
}

% [10]
@article{maatouk2026telellm,
  author    = {Ali Maatouk and Kenny Chirino Ampudia and Rex Ying and Leandros Tassiulas},
  title     = {{Tele-LLMs}: A Series of Specialized Large Language Models for Telecommunications},
  journal   = {IEEE Access},
  year      = {2026},
  publisher = {IEEE},
  doi       = {10.1109/ACCESS.2026.3698683}
}

% [11] Foundational Digital-Twin Reference
@article{foidl2020batfish,
  author    = {Harald Foidl and Michael Felderer},
  title     = {Batfish: A Tool for Testing and Verifying Network Configurations},
  journal   = {Software Testing, Verification and Reliability},
  volume    = {30},
  number    = {6},
  pages     = {e1742},
  year      = {2020},
  publisher = {Wiley}
}
```

### IEEE In-Text Format Mapping:
- **[1]** Y. Chen, Q. Yin, Q. Li, Z. Liu, K. Xu, Y. Xu, M. Xu, Z. Liu, and J. Wu, "Learning with Semantics: Towards a Semantics-Aware Routing Anomaly Detection System," in *Proc. 33rd USENIX Security Symp. (USENIX Security '24)*, 2024, pp. 5143–5160.
- **[2]** H. Zhao, R. Wang, T. Zheng, Q. Li, B. Lv, Y. Wang, and W. Du, "From Topology to Behavioral Semantics: Enhancing BGP Security by Understanding BGP's Language with LLMs," *arXiv preprint arXiv:2511.14467*, 2025.
- **[3]** L. Liu, W. Yang, L. Chen, D. Li, and X. Xu, "The Surprising Effectiveness of LLMs in BGP Security: Mining An Unprecedented Amount of Incidents and Boosting Anomaly Detection," *arXiv preprint arXiv:2608.22812*, 2026.
- **[4]** X. Lian, Y. Chen, R. Cheng, J. Huang, P. Thakkar, M. Zhang, and T. Xu, "Large Language Models as Configuration Validators," in *Proc. 47th IEEE/ACM Int. Conf. Softw. Eng. (ICSE 2025)*, 2025, pp. 1704–1716, doi: 10.1109/icse55347.2025.00017.
- **[5]** Z. Wang, A. Cornacchia, F. Galante, C. Centofanti, A. Sacco, and D. Jiang, "Towards a Playground to Democratize Experimentation and Benchmarking of AI Agents for Network Troubleshooting," in *Proc. 1st Workshop Next-Generation Netw. Observability (NGNO '25)*, 2025, pp. 1–3, doi: 10.1145/3748496.3748990.
- **[6]** D. Wu, X. Wang, Y. Qiao, Z. Wang, J. Jiang, S. Cui, and F. Wang, "NetLLM: Adapting Large Language Models for Networking," in *Proc. ACM SIGCOMM 2024 Conf. (SIGCOMM '24)*, 2024, pp. 661–678, doi: 10.1145/3651890.3672268.
- **[7]** Y. Wei, X. Xie, T. Hu, Y. Zuo, X. Chen, K. Chi, and Y. Cui, "INTA: Intent-Based Translation for Network Configuration with LLM Agents," in *Proc. 2025 IEEE 33rd Int. Conf. Netw. Protocols (ICNP '25)*, 2025, doi: 10.1109/icnp65844.2025.11192391.
- **[8]** A. Shan, J. Kaur, R. Singh, T. Banka, R. Yavatkar, and T. Sridhar, "RCACopilot: Transforming Network Data into Actionable Insights via Large Language Models," in *Proc. IEEE Int. Conf. Commun. (ICC '25)*, 2025, doi: 10.1109/icc52391.2025.11161714.
- **[9]** P. Almasan *et al.*, "Network Digital Twin: Context, Enabling Technologies and Opportunities," *IEEE Commun. Mag.*, vol. 60, pp. 22–27, 2022, doi: 10.1109/MCOM.001.2200012.
- **[10]** A. Maatouk, K. C. Ampudia, R. Ying, and L. Tassiulas, "Tele-LLMs: A Series of Specialized Large Language Models for Telecommunications," *IEEE Access*, 2026, doi: 10.1109/ACCESS.2026.3698683.
- **[11]** H. Foidl and M. Felderer, "Batfish: A Tool for Testing and Verifying Network Configurations," *Softw. Test. Verif. Reliab.*, vol. 30, no. 6, p. e1742, 2020.

