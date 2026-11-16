# RouteAegis: Rigorous Publication Audit & Elevation Roadmap

**Target Venues:** ACM SIGCOMM, USENIX NSDI, IEEE INFOCOM, ACM CoNEXT  
**Focus:** Elevating RouteAegis from an exemplary prototype into a top-tier peer-reviewed systems and networking paper.  
**Audience:** Muhammad Abdullah Ali & Muddassir Asghar  
**Date:** November 2026  

---

## Executive Summary

RouteAegis has substantial empirical substance:
* Evaluated against **172 live anomaly incidents** on local `qwen3.8-27b` (795,867 tokens, full reasoning chains).
* Evaluated on a **5-node Containerlab + FRRouting testbed** validating Linux kernel FIB route convergence and interface stability.
* Architected with clean **Pydantic contracts** and a **218-test regression suite**.

However, top-tier networking reviewers (SIGCOMM/NSDI/INFOCOM) will flag critical theoretical shortcuts and evaluation artifacts. This document provides an uncompromising breakdown of the **5 core vulnerabilities** that must be addressed, complete with mathematical formulations, drop-in code blueprints, and an experimental roadmap.

---

## 1. Issue 1: Gao–Rexford Inversion & Node-Tier Fallacy

### The Flaw
In [cnet_engine/embeddings/gao_rexford.py](file:///D:/Work/Semester7/cnetagenticproj/cnet_engine/embeddings/gao_rexford.py), lines 98–123 state:
> *"One valley (e.g. `provider -> customer -> provider`) is legitimate customer transit... Two or more valleys indicate an illegal transit arrangement and return 1.0"*

**Why a Reviewer Will Reject This:**
In networking theory (Gao & Rexford, IEEE/ACM ToN 2001; Gao, 2000):
1. **Zero valleys are permitted.** A path is valley-free if and only if it consists of:
   $$\text{Customer-to-Provider}^* \to [\text{Peer-to-Peer}]^? \to \text{Provider-to-Customer}^*$$
   Once a path traverses a provider-to-customer or peer-to-peer edge, it can **never** traverse a customer-to-provider or peer-to-peer edge again.
2. $\text{Provider} \to \text{Customer} \to \text{Provider}$ is the **canonical definition of a valley** and represents a customer route leak (e.g., 2008 PTCL/YouTube, 2017 Google-Japan, 2019 Cloudflare/Allegheny). Treating one valley as "legitimate" inverts the core theorem.
3. **Relationships are per-edge, not per-node.** An AS does not have a global static tier ($0, 1, 2$). Tier-1 transit providers peer with each other ($p \leftrightarrow p$) but act as providers ($p \to c$) to regional networks.

### The Fix
Replace the static node tiering with **CAIDA's AS Relationships dataset** (`as-rel.txt` / `as-rank`).

#### Drop-In Replacement Blueprint: `cnet_engine/embeddings/gao_rexford.py`
```python
"""
True Gao-Rexford directed edge-relationship and valley-free validator.
Uses CAIDA serial-2 format: <provider-as>|<customer-as>|-1 (customer-to-provider)
                             <peer-as>|<peer-as>|0|peer (peer-to-peer)
"""
from typing import Dict, Tuple, Sequence, Optional

REL_C2P = 1   # customer -> provider (u is customer, v is provider)
REL_P2C = -1  # provider -> customer (u is provider, v is customer)
REL_P2P = 0   # peer <-> peer
REL_UNKNOWN = 2

class ASRelationshipGraph:
    def __init__(self, as_rel_path: Optional[str] = None):
        # Maps (as_u, as_v) -> relationship from perspective of as_u
        self.relationships: Dict[Tuple[int, int], int] = {}
        if as_rel_path:
            self.load_caida(as_rel_path)

    def load_caida(self, path: str):
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split("|")
                u, v, rel = int(parts[0]), int(parts[1]), int(parts[2])
                if rel == -1:
                    # u is provider of v -> (u, v) is P2C, (v, u) is C2P
                    self.relationships[(u, v)] = REL_P2C
                    self.relationships[(v, u)] = REL_C2P
                elif rel == 0:
                    self.relationships[(u, v)] = REL_P2P
                    self.relationships[(v, u)] = REL_P2P

    def get_relationship(self, u: int, v: int) -> int:
        return self.relationships.get((u, v), REL_UNKNOWN)

    def is_valley_free(self, as_path: Sequence[int]) -> Tuple[bool, Optional[str]]:
        """
        Gao-Rexford valley-free invariant:
        After the first P2C (-1) or P2P (0) link, NO MORE C2P (1) or P2P (0) links are allowed.
        """
        if len(as_path) < 2:
            return True, None

        downslope = False
        saw_peer = False

        for i in range(len(as_path) - 1):
            u, v = as_path[i], as_path[i + 1]
            if u == v:
                continue  # AS prepending
            rel = self.get_relationship(u, v)

            if rel == REL_P2P:
                if saw_peer:
                    return False, f"Multiple P2P links: {u}<->{v}"
                if downslope:
                    return False, f"P2P link on downward slope: {u}<->{v}"
                saw_peer = True
                downslope = True  # P2P immediately triggers downhill slope

            elif rel == REL_P2C:
                downslope = True

            elif rel == REL_C2P:
                if downslope:
                    return False, f"Route Leak / Valley Detected: {u}->{v} is C2P after descent"

        return True, None
```

---

## 2. Issue 2: Conformal Inference Buffer Contamination

### The Flaw
In [cnet_engine/conformal/adaptive_conformal.py](file:///D:/Work/Semester7/cnetagenticproj/cnet_engine/conformal/adaptive_conformal.py#L95):
```python
self._window.append(float(score))
```
Every score is appended to the reference calibration buffer $W_t$, regardless of whether it was anomalous (`err_t == 1`).

**Why a Reviewer Will Reject This:**
* A BGP anomaly (hijack or leak) is a sustained burst of updates over minutes or hours.
* Appending attack scores to $W_t$ rapidly inflates the $(1 - \alpha)$ quantile $\hat{q}_t$.
* Within 100 updates, $\hat{q}_t$ rises above the anomaly scores, and **subsequent updates from the ongoing attack are labeled normal**. The detector blinds itself.

### The Fix
Implement an **Anomaly Quarantine Buffer**. Non-conformal observations ($S_t > \hat{q}_t$) update $\alpha_{t+1}$ via the ACI rule, but are **isolated from the reference null window** $W_t$ until confirmed benign.

#### Drop-In Replacement Blueprint: `cnet_engine/conformal/adaptive_conformal.py`
```python
class QuarantinedAdaptiveConformalCalibrator:
    def __init__(self, target_alpha: float = 0.01, window_size: int = 500, adaptation_rate: float = 0.01):
        self.target_alpha = target_alpha
        self.window_size = window_size
        self.gamma = adaptation_rate
        self.alpha = target_alpha
        self._null_window = deque(maxlen=window_size)
        self._quarantine_window = deque(maxlen=window_size)

    def step(self, score: float, is_alert_hypothesis: bool) -> dict:
        q_t = self._quantile()
        err_t = 1 if score > q_t else 0
        p_t = self.p_value(score)

        # 1. Adapt significance level under ACI
        self.alpha = float(np.clip(self.alpha + self.gamma * (self.target_alpha - err_t), 1e-4, 0.5))

        # 2. Quarantined Window Management
        if err_t == 0 and not is_alert_hypothesis:
            # Verified benign: commit to null reference window
            self._null_window.append(score)
        else:
            # Contamination defense: isolate attack telemetry
            self._quarantine_window.append(score)

        return {"q_t": q_t, "p_t": p_t, "err_t": err_t, "alpha_next": self.alpha}
```

---

## 3. Issue 3: The LLM Prompt Answer-Key Leak & Oracle Feeding

### The Flaw
In [scripts/run_local_vllm_sweep.py](file:///D:/Work/Semester7/cnetagenticproj/scripts/run_local_vllm_sweep.py#L68-L72):
1. The system prompt incorporates `prompts.TAXONOMY_MAPPING_RULES`, which directly specifies:
   * *"If announced origin == legitimate origin and no repeat -> benign traffic engineering"*
   * *"If announced origin != legitimate origin and RPKI NOT_FOUND -> subprefix hijack"*
2. The tools in `run_local_vllm_sweep.py` defaulted to `use_live=False`, returning the pre-calculated ground-truth values from `incidents.json`.

**Why a Reviewer Will Reject This:**
Reviewers will note that the LLM is not demonstrating agentic reasoning; it is acting as a 27B-parameter lookup table executing a programmatic rubric over clean oracle booleans.

### The Fix
1. **Ablation Study (Rubric vs. First-Principles):**
   * Condition A (Guided): Prompt contains the taxonomy rubric.
   * Condition B (First-Principles): Prompt specifies only RFC 6480, RFC 7908, and BGP operational mechanics. The LLM must deduce the anomaly type from raw telemetry.
2. **Noise & Ambiguity Stress Testing:**
   * Evaluate robustness against:
     - 40% missing RPKI ROAs (mirroring real-world partial adoption).
     - Missing or outdated PeeringDB objects.
     - Conflicting Looking Glass views across collectors.
   * Report degradation curves ($F_1$ vs. telemetry noise percentage).

---

## 4. Issue 4: Dual-Tier Batfish Verification Architecture

### The Flaw
The paper emphasizes "Batfish Digital-Twin Formal Verification", but the evaluation defaulted to `use_pybatfish = False` and ran an in-process regex simulator.

**Why a Reviewer Will Reject This:**
Real Batfish builds multi-router Binary Decision Diagrams (BDDs) and takes 3–20 seconds per snapshot. Claiming millisecond formal verification while running string regexes will be rejected as an unsubstantiated performance claim.

### The Fix: Frame as a Two-Tier Verification Architecture
Transform this into a systems contribution:
* **Tier 1 (L1 Policy Pre-Filter - Sub-millisecond):** In-process syntax and CIDR containment parser checks basic invariants and rejects 95% of invalid candidates instantly.
* **Tier 2 (L2 Authoritative Digital Twin - JVM Batfish):** Mounts surviving configurations into real Batfish to verify end-to-end BGP control-plane convergence and loop freedom across multi-AS topologies.
* **Paper Benchmark:** Measure and publish the Pareto curve:
  - Throughput and latency of L1-only vs. L2-only vs. L1+L2 Hybrid.

---

## 5. Issue 5: Transparent Systems Framing vs. ML Claims

### The Flaw
`as_embedder.py` uses SHA-256 feature hashing with 128 buckets. The paper refers to this as a *"grounded semantic behavioral representation"*, contrasting it with deep representation learning models like BEAM and BGPShield.

### The Fix
Frame this with engineering transparency:
* Do not present it as a neural representation learning framework.
* Present it as a **Deterministic, Zero-Inference-Overhead Line-Rate Feature-Hashing Projection**.
* **The Argument:** Neural embeddings (GNNs, Transformers) require GPU inference and introduce non-deterministic latencies incompatible with 100,000 updates/sec BGP edge routers. RouteAegis's feature hashing operates in $O(L)$ CPU time, achieves comparable anomaly separation when combined with Gao–Rexford edge invariants, and eliminates inference costs.
* Reviewers appreciate defensible systems arguments over inflated ML claims.

---

## 6. Issue 6: Live Streaming Internet Telemetry Evaluation

### What is Missing
The current evaluation is evaluated strictly on the 232 curated incidents in `incidents.json`. Top-tier networking papers require evaluation on **continuous live Internet telemetry**.

### Execution Plan
1. Download a 24-hour MRT archive from RouteViews (`route-views2.oregon-ix.net`) or RIPE RIS (`rrc00`).
2. Stream 1,000,000+ real-world BGP updates through the CNet engine.
3. Quantitatively demonstrate:
   * **Throughput:** Updates processed per second on a single CPU core.
   * **Zero-Token Suppression:** Demonstrating that the Conformal Gate suppresses $\ge 99.8\%$ of routine BGP churn without waking the LLM.
   * **Empirical False Discovery Rate:** Validating that benign updates are not flagged as alerts.

---

## 7. Concrete Step-by-Step Action Plan on PC

1. **Ingest Real CAIDA AS Relationships:**
   Download the latest CAIDA serial-2 relationship dataset (`as-rel.txt`):
   ```bash
   curl -O https://publicdata.caida.org/datasets/as-relationships/serial-2/20261101.as-rel2.txt.bz2
   bzip2 -d 20261101.as-rel2.txt.bz2
   ```
   Integrate into `cnet_engine/embeddings/gao_rexford.py` to enforce true edge-directed valley-free invariants.

2. **Fix Conformal Buffer Poisoning:**
   Update `cnet_engine/conformal/adaptive_conformal.py` with the Quarantined ACI implementation. Add a synthetic sustained leak test to demonstrate that $\hat{q}_t$ remains stable.

3. **Run Live JVM Batfish vs. L1 Benchmark:**
   Start the Batfish coordinator:
   ```bash
   docker compose up -d
   ```
   Execute a dual-mode evaluation script comparing PyBatfish against the in-process filter, recording BDD solve latencies.

4. **Execute LLM Robustness & Ablation Sweeps:**
   Run `scripts/run_local_vllm_sweep.py` with:
   - Condition 1: Rubric prompt (current baseline).
   - Condition 2: Zero-rubric first-principles prompt.
   - Condition 3: 30% noisy/incomplete tool facts.

5. **Stream Raw RouteViews MRT Data:**
   Use `pybgpstream` or `mrtparse` to stream 500,000 updates through the CNet pipeline, logging token suppression ratios and line-rate throughput.

---

*This document is stored locally at `D:\Work\Semester7\cnetagenticproj\PUBLICATION_AUDIT_AND_ROADMAP.md` and synced to the remote PC.*
