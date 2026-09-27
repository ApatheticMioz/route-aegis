# Internet-Scale BGP Reliability: Conformal Anomaly Gating & Batfish-Verified Agentic Triage

**FAST-NUCES (Islamabad) · Department of Data Science · Fall 2026**  
**Authors:** Muhammad Abdullah Ali (23i-2523) | Muddassir Asghar (23i-2577)  
**Academic Alignment:** Dual Research Projects for **Computer Networks (CS 3001)** and **Agentic AI (AI 4015)**.

---

## 1. Executive Architecture

This repository hosts a unified research infrastructure bridging statistical internet measurement with autonomous control-plane remediation. The architecture is strictly decoupled across an explicit zero-token event boundary:

```mermaid
graph TD
    subgraph DataIngestion ["Data Plane & Internet Measurement"]
        MRT["CAIDA / RouteViews / RIPE RIS MRT Stream<br/>(Billions of Updates/Day)"]
    end

    subgraph CNetStream ["CS 3001: Statistical Calibration Engine"]
        direction TB
        Embedder["AS Semantic Behavioral Encoder<br/>(Policy Profiles + PeeringDB Metadata)"]
        Scorer["Deviation Scorer<br/>(Non-conformity Score S_t)"]
        Conformal["Online Conformal Prediction Layer<br/>(Drift-Adaptive Thresholds, FDR ≤ α)"]
        
        MRT --> Embedder --> Scorer --> Conformal
    end

    subgraph ZeroTokenBoundary ["The Zero-Token Event Interface"]
        Envelope["AlertEnvelope JSON<br/>{prefix, origin_as, as_path, p_value, score}"]
        Conformal -->|Fires ONLY when p_t ≤ α| Envelope
    end

    subgraph AgenticStream ["AI 4015: Safe Autonomous Remediation"]
        direction TB
        Agent["Autonomous NOC Triage Agent<br/>(LLM Investigator)"]
        Tools["Grounding Tools:<br/>• RPKI ROA Validator<br/>• PeeringDB Interconnect Graph<br/>• RIPEstat Looking Glass"]
        Batfish["Batfish Digital-Twin Sandbox<br/>(Control & Data-Plane Simulation)"]
        Repair["Bounded Iterative Self-Repair<br/>(K ≤ 3 Retry Loop)"]

        Envelope --> Agent
        Agent <--> Tools
        Agent -->|Synthesized Route-Map| Batfish
        Batfish -->|Violation Trace| Repair
        Repair --> Batfish
        Batfish -->|Verified Safe| Operator["Operator Pre-Commit Gate"]
    end
```

---

## 2. Dual Sister Proposals

The project yields two independent, domain-specialized academic proposals in the 6–8 page formal format:

1. **CS 3001 (Computer Networks):**  
   *Title:* *Semantics Meets Statistics: Conformally Calibrated Behavioral Embeddings for Robust Anomaly Detection in Internet Routing*  
   *Focus:* Internet routing fragility, BGP prefix hijacking/leaks, non-stationary temporal drift, and distribution-free False Discovery Rate ($\mathrm{FDR} \le \alpha$) mathematical guarantees.  
   *Location:* `docs/proposals/cs3001_cnet/proposal_cnet.tex`

2. **AI 4015 (Agentic AI):**  
   *Title:* *Closed-Loop Network Incident Triage and Safe Remediation via Tool-Augmented Autonomous Agents and Digital-Twin Verification*  
   *Focus:* LLM operational safety in production control planes, zero-token event gating, multi-source deterministic grounding, pre-commit Batfish verification, and bounded self-repair ($K \le 3$).  
   *Location:* `docs/proposals/ai4015_agentic/proposal_agentic.tex`

---

## 3. Directory Layout

```text
.
├── core/                  # Shared Pydantic contracts (AlertEnvelope, BGPUpdate, BatfishResult)
├── cnet_engine/           # [CS 3001] Embeddings, anomaly scoring, and online conformal prediction
├── agentic_triage/        # [AI 4015] RPKI/PeeringDB tools, triage agent, and Batfish verification
├── benchmarks/            # RouteLLM 232 verified real-world incident dataset & Batfish topologies
├── docs/proposals/        # LaTeX sister proposals, BibTeX citations, and audit notes
├── docker-compose.yml     # Local Batfish network simulation container
└── pyproject.toml         # Pinned Python package dependencies
```

---

## 4. Quickstart

### 1. Launch Batfish Digital-Twin Engine
```bash
docker compose up -d
```
Batfish coordinator runs on `localhost:9997`.

### 2. Environment Setup
```bash
python -m venv .venv
source .venv/bin/activate  # Or .venv\Scripts\Activate.ps1 on Windows
pip install -e .
```
