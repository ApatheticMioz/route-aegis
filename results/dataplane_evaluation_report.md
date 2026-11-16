# RouteAegis Policy-Driven Data-Plane Emulation Benchmark Report

## 1. Executive Summary

Hardware-in-the-loop validation of real RouteAegis LLM/Batfish candidate policies transpiled to FRRouting (FRR 8.4) in a 5-node virtual AS topology connected by dedicated point-to-point veth links (`10.10.1.0/30` through `10.10.6.0/30`). From `results/local_vllm_sweep_results.json` (**176** alerted incidents), **147** Batfish-certified policies were deployed and verified on live Linux kernel Forwarding Information Base (FIB) tables, while **29** Batfish-rejected/uncertified incidents were blocked prior to data-plane deployment.

- **Cohort Breakdown (Evaluated / Live Data-Plane)**: 147 total (146 ground-truth malicious, 1 ground-truth benign TE; 147 predicted malicious, 0 predicted benign TE)
- **Rejected / Skipped at Batfish Gate**: 29 (26 ground-truth malicious, 3 ground-truth benign TE; 26 predicted malicious, 3 predicted benign TE)
- **Overall Data-Plane Pass Rate**: **98.64%** (145/147)
- **Rogue Route Withdrawn**: **98.64%** (145/147)
- **Clean Legitimate Sibling Path Preserved**: **100.0%** (147/147)
- **Customer & Transit Subnets Preserved**: **100.0%** (147/147)
- **BGP Sessions Maintained**: **100.0%** (147/147), **Total Carrier Flaps**: **0**
- **Convergence Latency (ms)**: mean=**384.96**, median=**384.31**, p95=**394.17**, p99=**399.36**, max=**447.09**

## 2. Statistical Convergence Telemetry by Ground-Truth Class

| Incident Class | Evaluated | Skipped (Uncert.) | Pass (%) | Rogue Withdrawn | Sibling Preserved | Customer Preserved | Mean (ms) | Median (ms) | p95 (ms) | p99 (ms) | Flaps |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **as_path_poisoning** | 27 | 5 | 100.0% | 100.0% (27/27) | 100.0% (27/27) | **100.0%** (27/27) | **386.18** | 386.16 | **395.87** | **398.13** | 0 |
| **benign_traffic_engineering** | 1 | 3 | 100.0% | 100.0% (1/1) | 100.0% (1/1) | **100.0%** (1/1) | **379.12** | 379.12 | **379.12** | **379.12** | 0 |
| **exact_prefix_hijack** | 39 | 1 | 100.0% | 100.0% (39/39) | 100.0% (39/39) | **100.0%** (39/39) | **384.87** | 383.67 | **399.36** | **447.09** | 0 |
| **route_leak** | 30 | 20 | 93.33% | 93.33% (28/30) | 100.0% (30/30) | **100.0%** (30/30) | **383.85** | 382.93 | **392.46** | **393.6** | 0 |
| **subprefix_hijack** | 50 | 0 | 100.0% | 100.0% (50/50) | 100.0% (50/50) | **100.0%** (50/50) | **385.12** | 385.09 | **394.4** | **398.28** | 0 |
| **OVERALL EVALUATED** | **147** | **29** | **98.64%** | **98.64%** (145/147) | **100.0%** (147/147) | **100.0%** (147/147) | **384.96** | **384.31** | **394.17** | **399.36** | **0** |

## 3. Statistical Convergence Telemetry by Predicted Class

| Predicted Class | Evaluated | Skipped (Uncert.) | Pass (%) | Rogue Withdrawn | Sibling Preserved | Mean (ms) | Median (ms) | p95 (ms) | p99 (ms) | Flaps |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **as_path_poisoning** | 20 | 5 | 100.0% | 100.0% (20/20) | 100.0% (20/20) | 387.34 | 387.62 | 398.13 | 398.13 | 0 |
| **benign_traffic_engineering** | 0 | 3 | 0.0% | 0.0% (0/0) | 0.0% (0/0) | 0.0 | 0.0 | 0.0 | 0.0 | 0 |
| **exact_prefix_hijack** | 45 | 1 | 100.0% | 100.0% (45/45) | 100.0% (45/45) | 384.52 | 383.5 | 393.98 | 447.09 | 0 |
| **route_leak** | 32 | 20 | 93.75% | 93.75% (30/32) | 100.0% (32/32) | 383.79 | 382.93 | 392.46 | 393.6 | 0 |
| **subprefix_hijack** | 50 | 0 | 100.0% | 100.0% (50/50) | 100.0% (50/50) | 385.12 | 385.09 | 394.4 | 398.28 | 0 |

## 4. Data-Plane Failure Diagnostics & Skipped Breakdown

- **Failed Live Data-Plane Trials (2)**:
  - `routellm-111` (true=route_leak, pred=route_leak, prefix=45.2.1.0/24): withdrawn=False, sibling_ok=True, customer_ok=True — `Transpiled cisco_iosxr Conjunctive Prefix+AS-PATH Filter (prefix=45.2.1.0/24; as-path=^25091_208444_51873_293_11956_3477$)`
  - `routellm-100` (true=route_leak, pred=route_leak, prefix=45.1.192.0/21): withdrawn=False, sibling_ok=True, customer_ok=True — `Transpiled cisco_iosxr Conjunctive Prefix+AS-PATH Filter (prefix=45.1.192.0/21; as-path=^198930_38880_202224_5713_3491_4780$)`
- **Batfish-Rejected / Skipped Breakdown**: by ground truth = `{'as_path_poisoning': 5, 'benign_traffic_engineering': 3, 'exact_prefix_hijack': 1, 'route_leak': 20}`, by predicted = `{'as_path_poisoning': 5, 'benign_traffic_engineering': 3, 'exact_prefix_hijack': 1, 'route_leak': 20}`
