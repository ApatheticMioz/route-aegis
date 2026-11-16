# RouteAegis: Conformal Anomaly Gating & Batfish-Verified Agentic BGP Triage

**FAST-NUCES Islamabad · Department of Data Science · Fall 2026**  
**Authors:** Muhammad Abdullah Ali (`23i-2523`) · Muddassir Asghar (`23i-2577`)  
**Course Alignment:** Dual-Stream R&D Monorepo for **CS 3001 (Computer Networks)** and **AI 4015 (Agentic AI)**

---

## 1. Dual-Stream Architecture

RouteAegis bridges line-rate BGP control-plane measurement with verified autonomous incident remediation across a strict **zero-token event gating boundary** defined in [`core/schema.py`](core/schema.py):

```mermaid
flowchart TD
    subgraph DataPlane ["Internet Routing & Telemetry"]
        CAIDA["CAIDA AS-Relationships<br/>(20261101.as-rel2: 81,623 ASNs / 680,178 edges)"]
        MRT["RIPE RIS rrc00 MRT Archives (2021-2026)<br/>+ RouteLLM-232 Benchmark"]
    end

    subgraph Stream1 ["Stream 1 — CS 3001: cnet_engine/"]
        EMB["O(L) SplitMix64 Behavioral Projection (R^128)<br/>+ Gao-Rexford Zero-Valley & LPM Origin Scoring"]
        QACI["Quarantined Adaptive Conformal Inference (Q-ACI)<br/>+ Bounded Drift Promotion & Closed-Loop Admission"]
        BH["Batched Benjamini-Hochberg FDR Control (alpha = 0.01)"]
        CAIDA --> EMB
        MRT --> EMB --> QACI --> BH
    end

    subgraph Boundary ["Zero-Token Event Gating Boundary (core/schema.py)"]
        ENV["AlertEnvelope JSON<br/>Fires downstream ONLY when p_t <= (k/m)*alpha"]
        BH -->|is_alert == True| ENV
    end

    subgraph Stream2 ["Stream 2 — AI 4015: agentic_triage/ & Containerlab"]
        AGENT["Event-Gated Triage Agent (qwen3.8-27b via vLLM)"]
        TOOLS["Deterministic Grounding Tools:<br/>RPKI ROA · PeeringDB/CAIDA · Looking Glass"]
        BATFISH["PyBatfish L1+L2 Digital-Twin Gate<br/>(Cisco IOS-XR & Juniper JunOS)"]
        REPAIR["Bounded Self-Repair Loop (K <= 3)"]
        CLAB["Policy-Driven Containerlab + FRRouting 8.4<br/>5-Node Virtual AS Fabric (Isolated /30 veth Links)"]

        ENV --> AGENT
        AGENT <--> TOOLS
        AGENT -->|Candidate Vendor Policy| BATFISH
        BATFISH -->|Traceback E_k| REPAIR
        REPAIR -->|Revised Policy| BATFISH
        BATFISH -->|Batfish-Certified Only| CLAB
    end
```

### Stream Decoupling & Contracts

- **Shared Inter-Stream Interface ([`core/schema.py`](core/schema.py)):** Defines `BGPUpdate`, `AnomalyScore`, `AlertEnvelope`, `RPKIValidationFact`, `PeeringDBFact`, `LookingGlassFact`, `TriageDiagnosis`, `CandidateMitigation`, and `BatfishVerificationResult`. `AlertEnvelope` is the sole boundary crossing between Stream 1 and Stream 2.
- **Stream 1 — CS 3001 ([`cnet_engine/`](cnet_engine/)):**
  - `cnet_engine/embeddings/`: Deterministic $\mathcal{O}(L)$ SplitMix64 behavioral projection into $\mathbb{R}^{128}$ with CAIDA Gao–Rexford commercial-relationship validation (`c2p`, `p2p`, `p2c`).
  - `cnet_engine/scoring/`: Non-conformity scoring combining embedding distance, zero-valley Gao–Rexford policy violations, and unlabeled Longest-Prefix-Match (LPM) origin tracking.
  - `cnet_engine/conformal/` & `cnet_engine/drift.py`: **Quarantined Adaptive Conformal Inference (Q-ACI)** isolating tail alarms from the calibration window to prevent burst poisoning, tracking benign covariate drift via bounded drift promotion and closed-loop zero-violation structural admission, paired with Benjamini–Hochberg step-up FDR control.
  - `cnet_engine/telemetry/`: Streaming MRT binary parser (`mrtparse`, RFC 6396 / RFC 6793).
- **Stream 2 — AI 4015 ([`agentic_triage/`](agentic_triage/)):**
  - `agentic_triage/agent/`: Event-gated LLM triage and remediation synthesis (`TriageAgent`, supporting local OpenAI-compatible vLLM and cloud OpenAI/Anthropic SDK clients) under `first_principles` (non-leaked raw telemetry), `guided_rubric`, and `no_tools` conditions.
  - `agentic_triage/tools/`: Deterministic multi-source grounding tools (`RPKITool`, `PeeringDBTool`, `LookingGlassTool`) with configurable deterministic degradation testing (`noise_rate`).
  - `agentic_triage/verifier/`: Two-tier `L1+L2` digital-twin verifier (`BatfishDigitalTwinVerifier`) combining an `L1` syntactic/structural prefilter with `L2` live PyBatfish control/data-plane simulation over Cisco IOS-XR (`enterprise_edge`) and Juniper JunOS (`tier2_transit`), driving bounded self-repair ($K \le 3$).
- **Hardware-in-the-Loop Data Plane ([`benchmarks/containerlab/`](benchmarks/containerlab/)):** Transpiles Batfish-certified vendor policies (`cisco_iosxr`, `juniper_junos`, `cisco_ios`) directly into FRRouting (`FRR 8.4`) `prefix-list`, `bgp as-path access-list`, and `route-map` commands, enforcing Linux kernel FIB convergence and zero-collateral sibling/customer reachability across a 5-node Containerlab fabric (`router-ee` AS 65001, `router-isp1` AS 65010, `router-isp2` AS 65020, `router-peer` AS 65100, `router-rogue` AS 65999) interconnected by six `/30` veth point-to-point links (`10.10.1.0/30`–`10.10.6.0/30`).

---

## 2. Real Data & Testbed Stack

| Component | Artifact / Runtime | Scale & Specification |
|---|---|---|
| **AS Topology Graph** | `benchmarks/data/20261101.as-rel2.txt.bz2` (+ `2021`–`2025` `as-rel2`) | **81,623 ASNs**, **680,178 directed edges** (CAIDA AS-Relationships) |
| **Live MRT Streams** | `benchmarks/data/updates.{2021..2026}*.gz` | Genuine RIPE RIS `rrc00` MRT updates across 2021–2026 |
| **Incident Benchmark** | [`benchmarks/routellm_232/`](benchmarks/routellm_232/) | **232 incidents** (`50` subprefix hijack, `40` exact-prefix hijack, `50` route leak, `32` AS-PATH poisoning, `60` benign TE) + decoupled `roa_table.json`, `rib_baseline.json`, `as_metadata.json` |
| **Reasoning LLM** | Local vLLM OpenAI-compatible server (`http://127.0.0.1:18020/v1`) | **`qwen3.8-27b`** (full sweep & matched stratified ablation with metered token accounting) |
| **Digital Twin** | [`docker-compose.yml`](docker-compose.yml) + [`benchmarks/topologies/`](benchmarks/topologies/) | `batfish/allinone:latest` (`127.0.0.1:9996`, PyBatfish V2 API) modeling `enterprise_edge` (IOS-XR) & `tier2_transit` (JunOS) |
| **Data-Plane Fabric** | [`benchmarks/containerlab/clab_route_aegis.yml`](benchmarks/containerlab/clab_route_aegis.yml) | Containerlab `v0.83.0` + **FRRouting `8.4`** over isolated `/30` veth links |

---

## 3. Repository Layout

```text
.
├── core/                   # Shared Pydantic boundary & verification contracts (AlertEnvelope, BGPUpdate, ...)
├── cnet_engine/            # [CS 3001] SplitMix64 embeddings, Gao-Rexford scorer, Q-ACI + BH, MRT parser
├── agentic_triage/         # [AI 4015] Event-gated TriageAgent, RPKI/PeeringDB/LG tools, PyBatfish L1+L2 verifier
├── benchmarks/
│   ├── data/               # CAIDA as-rel2 (2021-2026) & RIPE RIS rrc00 MRT archives
│   ├── routellm_232/       # 232-incident benchmark + decoupled ROA, RIB baseline, and AS metadata
│   ├── topologies/         # Cisco IOS-XR (enterprise_edge) & Juniper JunOS (tier2_transit) fixtures
│   └── containerlab/       # 5-node FRRouting 8.4 topology, setup_configs.py, run_dataplane_sweep.py
├── scripts/                # Evaluation runners, vLLM sweeps, MRT/Batfish benchmarks, figure generator
├── results/                # Finalized JSON benchmarks & Markdown evaluation reports
├── papers/
│   ├── cs3001_cnet/        # CS 3001 manuscript (paper_cnet.tex, paper_cnet.pdf, references.bib, figures/)
│   └── ai4015_agentic/     # AI 4015 manuscript (paper_agentic.tex, paper_agentic.pdf, references.bib, figures/)
├── docs/                   # Sister proposals (docs/proposals/), literature review, citation audit ledger
├── tests/                  # Unit, invariant, AST anti-leakage, MRT, and Containerlab data-plane tests
├── docker-compose.yml      # Local Batfish digital-twin service
└── pyproject.toml          # Dependencies and ruff/mypy/pytest configuration
```

---

## 4. Verified Headline Metrics

All metrics below match the finalized JSON artifacts under [`results/`](results/).

### Stream 1 — Statistical Gating, Quarantine & Drift Control (CS 3001)

| Experiment | Source Artifact | Headline Result |
|---|---|---|
| **RouteLLM-232 Gate** (`α = 0.01`, `W = 1000`) | [`results/local_vllm_sweep_results.json`](results/local_vllm_sweep_results.json), [`results/full_scale_evaluation_report.json`](results/full_scale_evaluation_report.json) | **176/232 alerts**, **56 dormant benign** (`TP = 172`, `FP = 4`, `TN = 56`, `FN = 0`), **100.0%** malicious recall, **93.33%** benign suppression, empirical FDR = **0.0227**; Gao–Rexford mean score **0.5486** (`route_leak`) vs. **0.2324** (`benign_traffic_engineering`) |
| **Multi-Epoch Step-Shift** (`2,400` updates) | [`results/full_scale_evaluation_report.json`](results/full_scale_evaluation_report.json) | Static cutoff (`0.3150`) degrades from FDR **0.0178** to **0.7071** (**99.82%** FPR); Q-ACI bounds peak FDR to **0.0551** (**0.0410** in Epoch 2) |
| **RIPE RIS `rrc00` 2026 Continuous Stream** | [`results/mrt_stream_benchmark.json`](results/mrt_stream_benchmark.json) | **120,000 updates** streamed (**115,161** evaluated announcements) at **7,786.4 announcements/s** (**49,872.4 updates/s** parse), mean score **0.1797**, **1,858** Q-ACI alerts (**1.61%** alert rate, **98.39%** churn suppressed) |
| **Sustained 500-Attack Burst Quarantine** (`n = 1,550`) | [`results/mrt_stream_benchmark.json`](results/mrt_stream_benchmark.json) | Q-ACI: **100.0%** burst recall, **100.0%** post-probe recall, **0.9883** F1 (**0.0231** FDR) vs. Naive ACI collapsing to **4.6%** burst recall (**0.0954** F1) |
| **Combined `rrc00` Drift + 500-Attack Burst** (`n = 2,050`) | [`results/mrt_stream_benchmark.json`](results/mrt_stream_benchmark.json) | Closed-loop Q-ACI: **0.9795** F1 (**1.8%** drift FPR, **100.0%** burst & probe recall, **0.0401** FDR); Open-loop Q-ACI: **0.9743** F1 (**2.3%** drift FPR, **100.0%** burst recall) vs. Static Conformal (**21.0%** drift FPR, **0.7880** F1) & Gaussian $4\sigma$ (**81.6%** burst recall, **0.9022** F1) |
| **Multi-Year 2021–2026 CAIDA + `rrc00` Drift** (`51,000` updates) | [`results/mrt_stream_benchmark.json`](results/mrt_stream_benchmark.json) | Highest recall across all baselines: Q-ACI **0.8550** recall (**0.7794** F1) vs. Static Conformal **0.8490** (**0.6204** F1), Gaussian $4\sigma$ **0.4840** (**0.4511** F1), Isolation Forest **0.3230** (**0.3464** F1), LOF **0.2610** (**0.3222** F1) |

### Stream 2 — Agentic Triage, PyBatfish Verification & Containerlab Data Plane (AI 4015)

| Experiment / Cohort | Source Artifact | Key Metrics |
|---|---|---|
| **Full Live Sweep** (`qwen3.8-27b`, `enterprise_edge`, `L1+L2`, `n = 176`) | [`results/local_vllm_sweep_results.json`](results/local_vllm_sweep_results.json) | **94.32%** accuracy (`166/176`), **86.79%** macro-F1; repair `Pass@k=0..3` = **22.16% → 65.91% → 76.14% → 82.95%** (`146/176` in `repair_metrics`; `147/176` final `status == "verified"`); blast radius **5.68% → 4.55%** (**20.0%** rel. reduction; malicious-only **4.65% → 3.49%**, **25.0%** rel. reduction) |
| **RQ4 Event-Gated Token Efficiency** (`232` incidents) | [`results/local_vllm_sweep_results.json`](results/local_vllm_sweep_results.json), [`results/full_scale_evaluation_report.json`](results/full_scale_evaluation_report.json) | **3,043,108** metered tokens (**1,527,296** prompt + **1,515,812** completion; **528** tool calls) vs. **4,011,370** continuous tokens (**696** tool calls) → **24.14%** token & tool-call savings (`56` updates at zero token cost) |
| **Stratified Ablation** (`n = 30`, seed `42`) | [`results/ablation_vllm_sweep_results.json`](results/ablation_vllm_sweep_results.json) | `first_principles__noise_0.00`: **90.00%** acc / **87.48%** macro-F1 / **80.00%** `Pass@k<=3`<br>`guided_rubric__noise_0.00`: **86.67%** acc / **74.64%** macro-F1 / **76.67%** `Pass@k<=3`<br>`no_tools__noise_0.00`: **30.00%** acc / **22.38%** macro-F1 / **66.67%** `Pass@k<=3`<br>`first_principles__noise_0.20`: **83.33%** acc / **78.24%** macro-F1 / **56.67%** `Pass@k<=3`<br>`first_principles__noise_0.40`: **80.00%** acc / **75.31%** macro-F1 / **63.33%** `Pass@k<=3` |
| **PyBatfish Tier Benchmark** (`48` cases) | [`results/batfish_tier_benchmark.json`](results/batfish_tier_benchmark.json) | `L1`: **85.42%** acc (**0.8923** F1, **58.33%** subtle semantic, **4.44 ms** mean)<br>`L2`: **100.0%** acc (**1.0000** F1, **100.0%** subtle & loop, **801.99 ms** mean)<br>`L1+L2`: **100.0%** acc (**1.0000** F1, **25.0%** L1 prune fraction, **587.43 ms** mean) |
| **Containerlab + FRR 8.4 Data-Plane Sweep** (`147` certified / `29` blocked) | [`results/dataplane_full_sweep_results.json`](results/dataplane_full_sweep_results.json) | **98.64%** (`145/147`) pass rate & rogue route withdrawal (`100.0%` hijack/poisoning, `93.33%` route leak), **100.0%** (`147/147`) sibling & customer preservation, **100.0%** BGP session uptime, **0** carrier flaps; convergence **384.96 ms** mean / **384.31 ms** median / **394.17 ms** p95 / **399.36 ms** p99 |

---

## 5. Reproducible Evaluation & Test Commands

### Environment & Digital-Twin Setup

```bash
# 1. Start the Batfish digital-twin container (V2 work-manager API on 127.0.0.1:9996)
docker compose up -d

# 2. Install package and development toolchain (example using .venv-wsl)
python3 -m venv .venv-wsl
.venv-wsl/bin/pip install -e ".[dev]"
```

### Live Benchmarks, Sweeps, Figures, & Test Suite

```bash
# Stream 1: CAIDA + RIPE RIS rrc00 continuous MRT, burst, & multi-year drift benchmark
.venv-wsl/bin/python scripts/run_mrt_stream_benchmark.py

# Stream 2: Full live local-vLLM (qwen3.8-27b) + PyBatfish L1+L2 sweep (n = 176 alerted)
.venv-wsl/bin/python scripts/run_local_vllm_sweep.py \
  --condition first_principles --noise-rate 0.0 \
  --out results/local_vllm_sweep_results.json

# Stream 2: Matched stratified ablation (Conditions A/B/C + noise 0.20 / 0.40, n = 30)
.venv-wsl/bin/python scripts/run_local_vllm_sweep.py \
  --condition all --noise-rates 0.0,0.2,0.4 --stratified-limit 30 \
  --out results/ablation_vllm_sweep_results.json

# Stream 2: PyBatfish L1 vs L2 vs L1+L2 verification tier benchmark (48 cases)
.venv-wsl/bin/python scripts/run_batfish_tier_benchmark.py

# Data plane: Policy-driven Containerlab + FRRouting 8.4 sweep (147 Batfish-certified policies)
.venv-wsl/bin/python benchmarks/containerlab/run_dataplane_sweep.py \
  --sweep-results results/local_vllm_sweep_results.json --output-dir results
# Or via wrapper script:
./benchmarks/containerlab/run_eval.sh \
  --sweep-results results/local_vllm_sweep_results.json --output-dir results

# Unified end-to-end evaluation report (ingests sweep & benchmark artifacts)
.venv-wsl/bin/python scripts/run_evaluation.py --skip-vllm

# Regenerate publication PDF figures for both papers
.venv-wsl/bin/python scripts/generate_paper_figures.py

# Run full pytest suite
.venv-wsl/bin/pytest -q
```

---

## 6. Manuscripts & Governance Documents

- **CS 3001 Manuscript:** *Semantics Meets Statistics: Conformally Calibrated Behavioral Embeddings for Robust Anomaly Detection in Internet Routing* — [PDF](papers/cs3001_cnet/paper_cnet.pdf) · [LaTeX Source](papers/cs3001_cnet/paper_cnet.tex) · [BibTeX](papers/cs3001_cnet/references.bib)
- **AI 4015 Manuscript:** *Closed-Loop Network Incident Triage and Safe Remediation via Tool-Augmented Autonomous Agents and Digital-Twin Verification* — [PDF](papers/ai4015_agentic/paper_agentic.pdf) · [LaTeX Source](papers/ai4015_agentic/paper_agentic.tex) · [BibTeX](papers/ai4015_agentic/references.bib)
- **Sister Proposals & Shared References:** [`docs/proposals/cs3001_cnet/proposal_cnet.pdf`](docs/proposals/cs3001_cnet/proposal_cnet.pdf) · [`docs/proposals/ai4015_agentic/proposal_agentic.pdf`](docs/proposals/ai4015_agentic/proposal_agentic.pdf) · [`docs/proposals/references.bib`](docs/proposals/references.bib)
- **Engineering Charter:** [`AGENTS.md`](AGENTS.md)
