# RouteAegis — Full-Scale End-to-End Evaluation Report

Evaluation of the RouteLLM 232-incident benchmark and real RIPE RIS MRT drift stream across the CNet conformal-gating stream and the Batfish-verified agentic triage stream.

*Generated: `2026-11-16T08:36:31Z` · execution mode: `vllm_sweep_backed` · RQ1 source: `live_local_vllm_sweep` · local LLM: `qwen3.8-27b` @ `http://127.0.0.1:18020/v1` (available)*

## Abstract

Passing all **232** benchmarked incidents through the unlabeled-baseline-fitted ``CNetPipeline`` (α = 0.01) yields **176** alerts and **56** zero-token-gated non-alerts (TP = 172, FP = 4, TN = 56, FN = 0, empirical FDR = 0.0227). Under `live_local_vllm_sweep`, attribution attains **86.79% macro-F1** (94.32% overall accuracy over 176 alerted incidents). Within budget K ≤ 3, self-repair certifies **83.0%** of evaluated incidents on `enterprise_edge` (never-certified = 30), reducing mean collateral blast radius from **5.68%** to **4.55%**. Event gating yields **24.1%** metered token savings (and **24.1%** tool-call savings) relative to continuous streaming.

## 1. Experimental Setup

The evaluation corpus is the **RouteLLM 232-incident** suite (shuffled deterministically with seed 42), spanning five categories:

| Category | Count | Regime |
|---|---:|---|
| `subprefix_hijack` | 50 | malicious (alert) |
| `exact_prefix_hijack` | 40 | malicious (alert) |
| `route_leak` | 50 | malicious (alert) |
| `as_path_poisoning` | 32 | malicious (alert) |
| `benign_traffic_engineering` | 60 | benign (non-alert) |

Digital-twin topology scope: **`enterprise_edge`** (cisco_iosxr). The CNet gate uses ``fdr_alpha = 0.01`` with an ACI window size of 1000 updates fitted solely on unlabeled `rib_baseline.json`.

## 2. CNet Conformal-Gating Stage (CS 3001)

Each incident ``i`` is materialized into a `BGPUpdate`, scored against the unlabeled RIB baseline via CAIDA-grounded Gao–Rexford / AS embeddings, calibrated with online Quarantined Adaptive Conformal Inference, and controlled by Benjamini-Hochberg at α = 0.01.

Table 1. Detection outcome of the CNet gate (``α = 0.01``).

| Metric | Value |
|---|---:|
| Incidents processed | 232 |
| Alerts emitted (BH-rejected) | 176 |
| Zero-token non-alerts | 56 |
| True positives | 172 |
| False positives | 4 |
| True negatives | 56 |
| False negatives | 0 |
| Empirical FDR | 0.0227 |
| ACI window size (final) | 1000 |
| ACI α_t (final) | 0.0001 |

Table 2. Raw behavioral non-conformity score ``S_t`` per category.

| Category | n | ``min(S_t)`` | ``mean(S_t)`` | ``max(S_t)`` |
|---|---:|---:|---:|---:|
| `subprefix_hijack` | 50 | 0.5662 | 0.6066 | 0.6338 |
| `exact_prefix_hijack` | 40 | 0.5962 | 0.6092 | 0.6274 |
| `route_leak` | 50 | 0.5257 | 0.5486 | 0.5687 |
| `as_path_poisoning` | 32 | 0.5529 | 0.7759 | 0.9474 |
| `benign_traffic_engineering` | 60 | 0.1469 | 0.2324 | 0.6155 |

**Gao--Rexford Separation.** Incorporating hierarchical CAIDA commercial-relationship constraints (RFC 7908) yields measured mean scores of $S_t = 0.5486$ for ``route_leak`` vs. $S_t = 0.2324$ for ``benign_traffic_engineering`` (empirical mean margin $\Delta = 0.3162$).

### 2a. Multi-Epoch Real-MRT Conformal Drift — Q-ACI vs. Frozen Static Cutoff (CS 3001)

Evaluated on real RIPE RIS ``rrc00`` MRT streams paired with contemporaneous CAIDA ``as-rel2`` topologies (``ripe_ris_rrc00_mrt_with_caida_as_rel2``), a frozen static cutoff (``D_thresh = 0.2576``) exhibits empirical FDR progression 0.0123, 0.1304, 0.3651, whereas Open-Loop Q-ACI limits max FDR to **0.0909** and Closed-Loop Q-ACI bounds max FDR at **0.0361** against target **0.01**.

Table 2b. Multi-epoch real-MRT empirical FDR (seed `20260105`, window `500`, adaptation rate `0.05`).

| Epoch | Regime | Method | n_discovered | FP | TP | Empirical FDR |
|---|---|---|---:|---:|---:|---:|
| epoch_0_2024_baseline | Epoch 0: 2024 Baseline (AS24482) | static cutoff | 81 | 1 | 80 | **0.0123** |
| epoch_0_2024_baseline | Epoch 0: 2024 Baseline (AS24482) | Q-ACI (open-loop) | 80 | 0 | 80 | **0.0000** |
| epoch_0_2024_baseline | Epoch 0: 2024 Baseline (AS24482) | Q-ACI (closed-loop) | 80 | 0 | 80 | **0.0000** |
| epoch_1_2025_temporal_shift | Epoch 1: 2025 Temporal Shift (AS24482) | static cutoff | 92 | 12 | 80 | **0.1304** |
| epoch_1_2025_temporal_shift | Epoch 1: 2025 Temporal Shift (AS24482) | Q-ACI (open-loop) | 83 | 3 | 80 | **0.0361** |
| epoch_1_2025_temporal_shift | Epoch 1: 2025 Temporal Shift (AS24482) | Q-ACI (closed-loop) | 83 | 3 | 80 | **0.0361** |
| epoch_2_2026_peer_regime_shift | Epoch 2: 2026 Multi-Peer Shift (rrc00) | static cutoff | 126 | 46 | 80 | **0.3651** |
| epoch_2_2026_peer_regime_shift | Epoch 2: 2026 Multi-Peer Shift (rrc00) | Q-ACI (open-loop) | 88 | 8 | 80 | **0.0909** |
| epoch_2_2026_peer_regime_shift | Epoch 2: 2026 Multi-Peer Shift (rrc00) | Q-ACI (closed-loop) | 83 | 3 | 80 | **0.0361** |

**Headline.** Static max FDR = **0.3651** (degrades); Q-ACI max FDR = **0.0909** (exceeds target); Closed-Loop Q-ACI max FDR = **0.0361**; quantile trace = [0.251397, 0.26762, 0.270987].

### 2b. Continuous MRT Stream & Multi-Year CAIDA Drift Benchmark

Evaluated against the live CAIDA graph (81,623 ASNs, 680,178 edges):

| Method | TP | FP | FN | Precision | Recall | FDR | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| `quarantined_aci` | 855 | 339 | 145 | 0.7161 | 0.8550 | 0.2839 | 0.7794 |
| `naive_aci` | 766 | 156 | 234 | 0.8308 | 0.7660 | 0.1692 | 0.7971 |
| `static_conformal` | 849 | 888 | 151 | 0.4888 | 0.8490 | 0.5112 | 0.6204 |
| `gaussian_4sigma` | 484 | 662 | 516 | 0.4223 | 0.4840 | 0.5777 | 0.4511 |
| `isolation_forest` | 323 | 542 | 677 | 0.3734 | 0.3230 | 0.6266 | 0.3464 |
| `lof` | 261 | 359 | 739 | 0.4210 | 0.2610 | 0.5790 | 0.3222 |

Continuous MRT stream: **120,000** updates at **7,786.4** announcements/sec (mean score = 0.1797).

## 3. RQ1 — Attribution Fidelity

Attribution is evaluated over **176** in-scope alerted incidents (source: `live_local_vllm_sweep`; 56 non-alerts remain dormant at the zero-token boundary).

Table 3. Five-class confusion matrix (rows = ground truth, columns = predicted).

| **True \ Pred** | `subprefix_hijack` | `exact_prefix_hijack` | `route_leak` | `as_path_poisoning` | `benign_traffic_engineering` |
|---:|---:|---:|---:|---:|---:|
| `subprefix_hijack` | 50 | 0 | 0 | 0 | 0 |
| `exact_prefix_hijack` | 0 | 40 | 0 | 0 | 0 |
| `route_leak` | 0 | 0 | 49 | 0 | 1 |
| `as_path_poisoning` | 0 | 5 | 2 | 25 | 0 |
| `benign_traffic_engineering` | 0 | 1 | 1 | 0 | 2 |

Table 4. Per-class and macro-averaged precision / recall / F1.

| Class | Precision | Recall | F1 | Support |
|---|---:|---:|---:|---:|
| `subprefix_hijack` | 1.0000 | 1.0000 | 1.0000 | 50 |
| `exact_prefix_hijack` | 0.8696 | 1.0000 | 0.9302 | 40 |
| `route_leak` | 0.9423 | 0.9800 | 0.9608 | 50 |
| `as_path_poisoning` | 1.0000 | 0.7812 | 0.8772 | 32 |
| `benign_traffic_engineering` | 0.6667 | 0.5000 | 0.5714 | 4 |
| **Macro (all 5)** | 0.8957 | 0.8522 | **0.8679** | — |
| **Macro (present classes)** | 0.8957 | 0.8522 | **0.8679** | 176 |

**Discussion.** Under `live_local_vllm_sweep`, overall attribution accuracy is **94.32%** across 176 in-scope alerts, and macro-F1 over present classes is **86.79%** (below the 90% target).

### 3b. Live Local-vLLM Primary Full Sweep

| Run Key | Condition | Noise | n | Acc | Macro-F1 (present) | Pass@k=0 | Pass@k=1 | Pass@k=2 | Pass@k<=3 | Never Cert | Blast Before→After (%) | Mean Tokens | Mean / p95 Latency (s) | Errors (LLM/Parse) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|
| `first_principles__noise_0.00` | `first_principles` | 0.00 | 176 | 94.32% | 86.79% | 22.2% | 65.9% | 76.1% | 83.0% | 30 | 5.68→4.55 | 17,290.4 | 183.49 / 344.40 | 0/3 |

- `first_principles__noise_0.00` totals: prompt=1,527,296 · completion=1,515,812 · total=3,043,108 tokens · wall=5461.2s.

### 3c. Matched Stratified Ablation (Conditions A/B/C & Tool-Noise Sweep)

Evaluated over the exact matched stratified subset (`n = 30`, seed `42`, by_category={'subprefix_hijack': 7, 'exact_prefix_hijack': 7, 'route_leak': 6, 'as_path_poisoning': 6, 'benign_traffic_engineering': 4}).

| Run Key | Condition | Noise | n | Acc | Macro-F1 (present) | Pass@k=0 | Pass@k=1 | Pass@k=2 | Pass@k<=3 | Never Cert | Blast Before→After (%) | Mean Tokens | Mean / p95 Latency (s) | Errors (LLM/Parse) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|
| `first_principles__noise_0.00` | `first_principles` | 0.00 | 30 | 90.00% | 87.48% | 20.0% | 60.0% | 73.3% | 80.0% | 6 | 10.00→6.67 | 16,451.9 | 173.60 / 333.63 | 0/1 |
| `guided_rubric__noise_0.00` | `guided_rubric` | 0.00 | 30 | 86.67% | 74.64% | 30.0% | 70.0% | 73.3% | 76.7% | 7 | 0.00→10.00 | 15,482.8 | 160.08 / 349.85 | 0/1 |
| `no_tools__noise_0.00` | `no_tools` | 0.00 | 30 | 30.00% | 22.38% | 6.7% | 53.3% | 63.3% | 66.7% | 10 | 10.00→10.00 | 14,256.1 | 149.31 / 226.71 | 0/0 |
| `first_principles__noise_0.20` | `first_principles` | 0.20 | 30 | 83.33% | 78.24% | 16.7% | 50.0% | 53.3% | 56.7% | 13 | 16.67→16.67 | 17,480.6 | 186.68 / 407.25 | 0/0 |
| `first_principles__noise_0.40` | `first_principles` | 0.40 | 30 | 80.00% | 75.31% | 13.3% | 56.7% | 60.0% | 63.3% | 11 | 10.00→13.33 | 17,428.3 | 184.94 / 373.38 | 0/1 |

## 4. RQ2 — Self-Repair Convergence

``PassRate(k)`` is the fraction of awakened incidents whose mitigation is certified by Batfish invariant ``V(C_0 ⊕ ΔC_k)`` at repair iteration ``k`` (budget ``K ≤ 3``).

Table 5. ``PassRate(k)`` across evaluated topologies.

| Topology | Vendor | k=0 | k=1 | k=2 | k=3 | Mean iters | Never certified |
|---|---|---:|---:|---:|---:|---:|---:|
| `enterprise_edge` | `cisco_iosxr` | 22.2% | 65.9% | 76.1% | 83.0% | 1.02 | 30 |

**Discussion.** On `enterprise_edge`, initial unverified synthesis (`k = 0`) certifies **22.2%**, rising under Batfish reflection to **65.9%** at `k = 1` and **83.0%** by `k = 3` (mean iterations = 1.02, never-certified = 30).

## 5. RQ3 — Blast-Radius Minimization

The collateral blast radius is the percentage of *legitimate* prefixes blackholed by a candidate policy before (``k = 0``) vs. after verification/repair.

Table 6. Mean collateral blast radius (before → after) by topology.

| Topology | Vendor | Before (%) | After (%) | Abs. reduction | Rel. reduction |
|---|---|---:|---:|---:|---:|
| `enterprise_edge` | `cisco_iosxr` | 5.68 | 4.55 | 1.14 | 20.0% |

**Discussion.** On `enterprise_edge`, initial synthesis incurs **5.68%** mean collateral blast radius at `k = 0`, dropping to **4.55%** post-repair (relative reduction = **20.0%**).

### 5b. Batfish L1 / L2 / L1+L2 Pre-Filter Ablation

Evaluated over **48** hand-crafted cases:

| Mode | Accuracy | Defect F1 | Subtle Semantic Catch | Loop Catch | L1 Prune | Mean ms | p95 ms |
|---|---:|---:|---:|---:|---:|---:|---:|
| `L1` | 85.4% | 0.8923 | 58.3% | 83.3% | 0.0% | 4.44 | 4.77 |
| `L2` | 100.0% | 1.0000 | 100.0% | 100.0% | 0.0% | 801.99 | 908.51 |
| `L1+L2` | 100.0% | 1.0000 | 100.0% | 100.0% | 25.0% | 587.43 | 903.50 |

### 5c. Policy-Driven Containerlab + FRR Data-Plane Sweep

Platform: `Containerlab v0.83.0 / FRRouting 8.4 / Isolated veth P2P Links` — **147** Batfish-certified policies evaluated (**29** Batfish-rejected/blocked out of 176 alerted): rogue route withdrawn = **98.64%** (145/147), sibling preserved = **100.0%**, customer preserved = **100.0%**, mean convergence = **384.96 ms** (p95 = 394.17 ms), carrier flaps = **0**.

| Category | Evaluated | Skipped (Batfish) | Withdrawn (%) | Sibling OK (%) | Customer OK (%) | Mean ms | p95 ms | Flaps |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `subprefix_hijack` | 50 | 0 | 100.00% | 100.0% | 100.0% | 385.12 | 394.40 | 0 |
| `exact_prefix_hijack` | 39 | 1 | 100.00% | 100.0% | 100.0% | 384.87 | 399.36 | 0 |
| `route_leak` | 30 | 20 | 93.33% | 100.0% | 100.0% | 383.85 | 392.46 | 0 |
| `as_path_poisoning` | 27 | 5 | 100.00% | 100.0% | 100.0% | 386.18 | 395.87 | 0 |
| `benign_traffic_engineering` | 1 | 3 | 100.00% | 100.0% | 100.0% | 379.12 | 379.12 | 0 |

## 6. RQ4 — Token & Compute Efficiency

Table 7. Event-gated wakeup vs. continuous-streaming baseline.

| Metric | Event-Gated (RouteAegis) | Continuous Baseline | Savings |
|---|---:|---:|---:|
| Awakened incidents | 176 | 232 | — |
| Zero-token gated (benign) | 56 | 0 | — |
| Prompt tokens | 1,527,296 | 2,013,254 | 24.1% |
| Completion tokens | 1,515,812 | 1,998,116 | 24.1% |
| Total LLM tokens | 3,043,109 | 4,011,370 | **24.1%** |
| Tool calls | 528 | 696 | 24.1% |

Per-call token accounting (source: `live_local_vllm_sweep_metered`, estimated=False): **8,677.8** prompt + **8,612.6** completion tokens/alert across 176 awakened alerts (with 56 benign updates suppressed at zero cost), saving **24.1%** of tool calls and **24.1%** of metered LLM tokens.

## 7. Live LLM Connectivity Probe

Live connectivity **verified** against **groq** (`openai/gpt-oss-20b`): response *"OK"* in **0.56s**, using 78 prompt / 32 completion tokens.

<details><summary>Per-provider probe detail</summary>

```
{
  "groq": {
    "provider": "groq",
    "model": "openai/gpt-oss-20b",
    "latency_s": 0.556,
    "text": "OK",
    "prompt_tokens": 78,
    "completion_tokens": 32
  }
}
```
</details>

## 7b. Local vLLM Live Reasoning Probe

Live connectivity **verified** against the locally served **qwen3.8-27b** at `http://127.0.0.1:18020/v1` via :class:`LocalVLLMClient`: classified in **12.993s** using 812 prompt / 1392 completion tokens.

**Model classification (content).**

```json


{"classification": "benign_traffic_engineering", "confidence_score": 0.95, "rationale": "The RPKI ROA validates cleanly: the announced origin AS 39146 matches the authorized origin AS, the prefix /20 matches the authorized max length, and the status is VALID, ruling out both exact-prefix and subprefix hijacking. The AS path (39146 → 57866 → 215724 → 8434 → 2906 → 40271 → 6939) follows a perfectly logical topological hierarchy: the small enterprise customer (39146, PeeringDB 'Enterprise' with 'Restrictive' policy, no mutual peering) feeds its provider (57866) via a c2p link, which then propagates through a chain of p2p peering relationships among transit/IX networks before reaching the collector's provider (6939) via another c2p link—no peer-to-peer misadvertisement or customer-to-customer leak is present. The looking-glass shows 100 % visibility with a single observed origin AS (39146), no covering or more-specific prefixes, and AS-path lengths (4–7) consistent with normal multi-hop transit for a /20 from a small enterprise AS. No anomalies in origin, prefix, path composition, or relationships are detected; this is a normal, legitimately originated route announcement."}
```

## 8. Conclusion

Across 232 RouteLLM incidents: **Stream 1** gates 176 alerts with 56 dormant updates (TP=172, FP=4, FN=0, empirical FDR=0.0227). **RQ1** (`live_local_vllm_sweep`): **86.79%** present-class macro-F1 and **94.32%** overall accuracy. **RQ2** (`enterprise_edge`): **83.0%** certification within K ≤ 3 (never-certified = 30; PassRate(0)=22.2% -> PassRate(1)=65.9%). **RQ3** (`enterprise_edge`): blast radius drops from 5.68% to 4.55% (20.0% relative reduction). **RQ4** (`live_local_vllm_sweep_metered`): **24.1%** token savings and **24.1%** tool-call savings.
