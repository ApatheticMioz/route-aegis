# RouteAegis: PC Orchestrator Dispatch & Worker Unblock Guide

**Target Audience:** PC Antigravity Orchestrator (`session: 05bf2d62-eaab-494a-a9e1-8446e3d51441`)  
**Active Branch:** `refactor/route-aegis-honest-overhaul`  
**Date:** November 15, 2026 (20:53 PKT)  

---

## 1. Overall Status Check

The refactoring direction is **solid and on-track**:
* **Docker Batfish**: Container `batfish_digital_twin` is **UP and HEALTHY** on ports 9996/9997 with Grizzly V2 work-manager API enabled.
* **Topologies**: `border_cisco.cfg` has been converted from classical IOS to true Cisco IOS-XR RPL syntax (`prefix-set`, `route-policy`, `end-policy`).
* **Telemetry Data**: CAIDA 680k-link relationship file (`20261101.as-rel2.txt.bz2`) and MRT archives (`updates.*.gz`) are mounted in `benchmarks/data/`.
* **vLLM Engine**: Serving `qwen3.8-27b` on port 18020 with MTP speculative decoding (PID 844).

However, **two Castor worker tasks are currently stuck in avoidable loops**. Below are the exact root causes and copy-pasteable directives to unblock them.

---

## 2. Worker 1 Unblock: MRT Streamer 30-Second Timeout Loop

### Task Details
* **Session ID**: `castor_session_1794755098963`
* **Task ID**: `task_implement_real_c_20261115_150458_963_0011000e`
* **Current Turn**: 56+

### Root Cause
The worker successfully decoded the framing differences between IPv4 (20-byte peer block, marker at offset 32) and IPv6 (44-byte peer block, marker at offset 56). However, in its validation script, it is trying to decompress and linear-scan all 5 `.gz` files (over 200 MB uncompressed) in a single bash command:
```python
for name in ["updates.20211101.0000.gz", ..., "updates.20261115.1200.gz"]:
    raw = gzip.open(f"benchmarks/data/{name}").read()
    # byte-by-byte scan ...
```
This takes >30 seconds, exceeding Castor's command timeout (`exit code 124: [Command timed out after 30000ms]`). The worker is burning tokens repeatedly retrying this command.

### Direct Instructions to Send to Worker 1
> **Directive for Worker 1 (`task_implement_real_c`):**
> 1. Stop scanning all 5 files in a single execution.
> 2. Test your `stream_mrt_updates` generator using a streaming iterator with `max_updates=1000` on a single file (`updates.20211101.0000.gz`).
> 3. Stream in chunks using `gzip.GzipFile` rather than `gzip.open().read()` into a giant in-memory bytearray.
> 4. Once 1,000 updates yield cleanly into `BGPUpdate` objects, commit `cnet_engine/telemetry/__init__.py` and `cnet_engine/telemetry/mrt_reader.py`.

---

## 3. Worker 2 Unblock: PyBatfish `testRoutePolicies` HTTP 400 Error

### Task Details
* **Session ID**: `castor_session_1794756735115`
* **Task ID**: `task_diagnose_and_com_20261115_153215_116_00110010`
* **Current Turn**: 54+

### Root Cause
The worker converted `border_cisco.cfg` to IOS-XR, initialized snapshot `ee` on port 9996, and attempted to verify policies with:
```python
s.q.testRoutePolicies(policies=pol, direction=dirn, inputRoutes=routes).answer(snapshot="ee")
```
This threw:
```text
HTTPError: 400 Client Error: Bad Request for url: http://127.0.0.1:9996/v2/networks/trp4/questions/__testRoutePolicies_...
Invalid question trp4/__testRoutePolicies...
```
In PyBatfish, `testRoutePolicies` **requires the `nodes` parameter**. Without specifying which router node in the snapshot owns the policy, Batfish rejects the question as malformed.

### Fix
Pass `nodes="BorderCisco-EE-01"` (matching the hostname defined in `border_cisco.cfg`):
```python
# Working PyBatfish invocation:
answer = s.q.testRoutePolicies(
    nodes="BorderCisco-EE-01",
    policies="RP-OUT-ISP1",
    direction="out",
    inputRoutes=routes
).answer(snapshot="ee")
```

### Direct Instructions to Send to Worker 2
> **Directive for Worker 2 (`task_diagnose_and_com`):**
> In PyBatfish `testRoutePolicies`, pass `nodes="BorderCisco-EE-01"` along with `policies="RP-OUT-ISP1"`. Without the `nodes` argument, the Batfish coordinator returns HTTP 400 `Invalid question`.

---

## 4. Next Steps for the Orchestrator

Once Workers 1 and 2 land their respective PRs/diffs:

1. **Verify CAIDA Integration**:
   Confirm that `cnet_engine/embeddings/gao_rexford.py` consumes the loaded CAIDA relationship graph to enforce edge-directed valley-free rules ($P2C \to C2P$ strictly forbidden).
2. **Quarantine ACI Calibration**:
   Update `cnet_engine/conformal/adaptive_conformal.py` so that anomaly scores ($S_t > \hat{q}_t$) update $\alpha_{t+1}$ but are **isolated from the reference null window** to prevent threshold explosion during sustained incidents.
3. **Run Real PyBatfish Validation Suite**:
   Execute the live Batfish regression across `enterprise_edge` and `tier2_transit`, confirming that verified mitigations preserve customer reachability and eliminate rogue routes in real control-plane simulation.
