# RouteAegis Full-Scale Data-Plane Emulation Benchmark Report

## 1. Executive Summary

Hardware-in-the-loop validation of RouteAegis autonomous mitigations using containerized FRRouting (FRR 10.0) network OS instances in a 5-node virtual Autonomous System (AS) topology. The sweep evaluated **all 172 anomalous BGP incidents** from the verified RouteLLM 232 benchmark across 4 distinct attack classes under live Linux kernel Forwarding Information Base (FIB) mutation tracking.

## 2. Statistical Convergence Telemetry by Attack Class

| Attack Category | Evaluated | Rogue Withdrawn (%) | Customer Preserved (%) | Session Uptime (%) | Mean Conv. (ms) | Median (ms) | p95 (ms) | Max (ms) | Flaps |
|---|---|---|---|---|---|---|---|---|---|
| **as_path_poisoning** | 32 | 100.0% | **100.0%** | 100.0% | **291.19** | 290.42 | **299.96** | 304.03 | 0 |
| **exact_prefix_hijack** | 40 | 100.0% | **100.0%** | 100.0% | **245.38** | 242.95 | **268.35** | 314.18 | 0 |
| **route_leak** | 50 | 100.0% | **100.0%** | 100.0% | **285.5** | 283.73 | **295.04** | 296.34 | 0 |
| **subprefix_hijack** | 50 | 100.0% | **100.0%** | 100.0% | **249.7** | 245.92 | **279.35** | 288.97 | 0 |
| **OVERALL COHORT** | **172** | **100.0%** | **100.0%** | **100.0%** | **266.82** | **277.81** | **295.04** | **314.18** | **0** |

## 3. Core Data-Plane Empirical Insights

1. **Deterministic Linux Kernel FIB Purge**: Across all 172 incident trials, RouteAegis achieved **100.0% route withdrawal success**, purging the rogue route from the kernel FIB in an average of **266.82 ms** (median: 277.81 ms, p95: 295.04 ms).
2. **Zero Blast-Radius / Zero Customer Impact**: Legitimate customer prefixes (`203.0.113.64/26` and `198.51.100.64/26`) maintained **100.0% availability** in the FIB throughout all remediation lifecycles, demonstrating zero collateral damage.
3. **Zero BGP Oscillation or Carrier Flaps**: All trials recorded **zero interface carrier drops** (0 total flaps) and 100% peering session stability with external transit providers.
4. **Multi-Homed Failover Invariant**: The symmetric deployment of RouteAegis policies across all upstream transit interfaces (`172.20.20.11` and `172.20.20.12`) prevents dynamic BGP failover leaks, resolving the failover vulnerability identified in early manual trials.
