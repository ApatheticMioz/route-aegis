# RouteAegis Study Guide (Part 4): Agentic Codebase Architecture Guide

This guide maps **only the agentic side** of the repository—how the code in `core/`, `agentic_triage/`, `benchmarks/`, and `scripts/` actually implements the closed-loop pipeline.

---

## 1. High-Level Agentic Directory Map

```text
core/
  └── schema.py                        # Shared Pydantic contracts (AlertEnvelope -> VerifierResult)
agentic_triage/
  ├── agent/
  │   ├── triage_agent.py              # TriageAgent: 3-phase loop, vLLM client, JSON parser, K<=3 repair
  │   └── prompts.py                   # FIRST_PRINCIPLES_PROMPT, GUIDED_RUBRIC_PROMPT, NO_TOOL_PROMPT
  ├── tools/
  │   ├── rpki_tool.py                 # RPKITool (RFC 6811 ROA lookup: snapshot or RIPEstat)
  │   ├── peeringdb_tool.py            # PeeringDBTool (CAIDA as-rel2 + as_metadata.json or live API)
  │   └── looking_glass_tool.py        # LookingGlassTool (rib_baseline.json or RIPEstat)
  ├── verifier/
  │   └── batfish_verifier.py          # BatfishDigitalTwinVerifier (L1 pre-filter + L2 PyBatfish)
  └── ground_truth.py                  # GroundTruthRegistry (strictly quarantined for offline scoring)
benchmarks/
  ├── topologies/
  │   ├── loader.py                    # TopologyManager (loads border_cisco.cfg & transit_juniper.cfg)
  │   ├── enterprise_edge/configs/border_cisco.cfg
  │   └── tier2_transit/configs/transit_juniper.cfg
  └── containerlab/
      ├── clab_route_aegis.yml         # 5-node Containerlab topology definition
      └── run_dataplane_sweep.py       # IOS-XR/JunOS -> FRR 8.4 transpiler + live FIB convergence sweep
```

---

## 2. Data Contracts: [core/schema.py](file:///d:/Work/Semester7/cnetagenticproj/core/schema.py)

Every stage communicates through strict **Pydantic** models:
1. **`AlertEnvelope`** *(Input to the agent)*:
   - Contains `incident_id`, `timestamp`, `target_prefix`, `announced_origin_as`, `as_path`, `collector`, `raw_anomaly_score`, `conformal_p_value`, `fdr_threshold`, and `is_alert: bool`.
   - **Rule**: If `is_alert == False`, `TriageAgent` returns immediately with **0 LLM calls and 0 tool calls**.
2. **Tool Fact Models**:
   - `RPKIValidationFact`: `prefix`, `origin_as`, `status` (`VALID` | `INVALID` | `NOT_FOUND`), `authorized_max_length`, `authorized_asn`.
   - `PeeringDBFact`: `asn`, `name`, `info_type`, `policy_general`, `has_mutual_peering`.
   - `LookingGlassFact`: `prefix`, `visibility_percentage`, `total_peers_seeing`, `longest_as_path_len`, `shortest_as_path_len`, `exact_prefix_seen`, `observed_origin_asns`, `covering_prefix`, `covering_origin_asns`.
3. **`TriageDiagnosis`**:
   - `classification` (one of the 5 labels), `confidence_score` ($[0, 1]$), `evidence_summary`, `facts_consulted`, `rationale`.
4. **`CandidateMitigation`**:
   - `vendor` (`cisco_ios` | `cisco_iosxr` | `juniper_junos`), `policy_type` (`route_map` | `prefix_list` | `community_filter`), `configuration_commands`, `intended_action`.
5. **`BatfishVerificationResult`**:
   - `passed: bool`, `reachability_preserved: bool`, `loop_free: bool`, `blackholed_prefixes`, `collateral_blast_radius_pct`, `simulation_traceback`, `repair_iteration` ($0 \dots 3$).

---

## 3. Stage 1: The Triage Agent & Tools

### [triage_agent.py](file:///d:/Work/Semester7/cnetagenticproj/agentic_triage/agent/triage_agent.py) (`TriageAgent`)
Executes the 3-phase loop per `AlertEnvelope`:
- **Phase 1 (Dormancy)**: Checks `if not envelope.is_alert: return` immediately.
- **Phase 2 (Grounding & Attribution)**:
  - Unless `prompt_mode == "no_tools"`, calls `RPKITool`, `PeeringDBTool`, and `LookingGlassTool`.
  - Calls the local vLLM OpenAI-compatible HTTP endpoint (`httpx`) running `qwen3.8-27b` in Thinking Mode.
  - Uses `_extract_balanced_json_candidates` and `_parse_json_object` to robustly extract JSON even when Thinking Mode outputs reasoning text or JunOS `{...}` braces.
- **Phase 3 (Synthesis & $K \le 3$ Self-Repair)**:
  - At $k = 0$, prompts the LLM to synthesize `CandidateMitigation.configuration_commands` from first principles and neutral baseline topology metadata.
  - Passes the candidate to `BatfishDigitalTwinVerifier`.
  - If `passed == False` and $k < 3$, feeds the full `BatfishVerificationResult` (traceback, blackholed prefixes, blast radius %) back to the LLM for iterations $k = 1, 2, 3$.

### [prompts.py](file:///d:/Work/Semester7/cnetagenticproj/agentic_triage/agent/prompts.py)
Defines the 3 ablation prompts:
- `FIRST_PRINCIPLES_PROMPT`: Pure RFC 4271, RFC 6811, RFC 7908 / Gao–Rexford economics, and collector semantics. Zero decision trees.
- `GUIDED_RUBRIC_PROMPT`: 5-step precedence checklist (`Step 1: Non-Contiguous Loop` $\to$ `Step 2: RPKI/Prefix` $\to$ `Step 3: Valley-Free` $\to$ `Step 4: Benign TE` $\to$ `Step 5: JSON`).
- `NO_TOOL_PROMPT`: Telemetry-only prompt with no external tool facts.

### Deterministic Tools (`agentic_triage/tools/`)
Each tool supports `use_live=False` (default deterministic benchmark snapshots) and `use_live=True` (live REST APIs), plus `noise_rate` & `noise_seed` for the 20%/40% noise ablations:
- **`rpki_tool.py` (`RPKITool`)**: Reads `benchmarks/routellm_232/roa_table.json` (or RIPEstat `rpki-validation` API) and runs RFC 6811 longest/covering-prefix + `maxLength` matching.
- **`peeringdb_tool.py` (`PeeringDBTool`)**: Reads `as_metadata.json`, CAIDA `20261101.as-rel2.txt.bz2`, and `benchmarks/topologies/manifest.json` (or PeeringDB REST API) to return AS profiles and directed `c2p`/`p2p`/`p2c`/`unknown` edges.
- **`looking_glass_tool.py` (`LookingGlassTool`)**: Indexes `benchmarks/routellm_232/rib_baseline.json` (or RIPEstat `looking-glass` API) for collector visibility and covering supernets.

### [ground_truth.py](file:///d:/Work/Semester7/cnetagenticproj/agentic_triage/ground_truth.py)
- Strictly quarantined for **offline evaluation scripts only**. Inference-time tools and `TriageAgent` never import it.

---

## 4. Stage 2: Two-Tier Digital Twin ([batfish_verifier.py](file:///d:/Work/Semester7/cnetagenticproj/agentic_triage/verifier/batfish_verifier.py))

Implements `BatfishDigitalTwinVerifier` (`mode` in `{"L1", "L2", "L1+L2"}`, `REPAIR_BUDGET = 3`):

1. **Tier 1 (`L1` Pre-Filter)**:
   - Sub-5 ms Python structural checks: non-empty commands, no cross-vendor keyword leakage (e.g., JunOS tokens in IOS-XR), balanced braces, required IOS-XR (`prefix-set`/`as-path-set`/`route-policy`/`then`/`end-policy`/`end-set`) or JunOS (`policy-options`/`policy-statement`/`term`/`then`) blocks, valid CIDRs, and static cycle/self-AS checks.
   - In `L1+L2` mode, rejects malformed drafts immediately without calling PyBatfish.
2. **Tier 2 (`L2` Authoritative PyBatfish)**:
   - Connects to the local Batfish coordinator on `127.0.0.1:9996` (started via `docker-compose.yml`).
   - Loads baseline config via `TopologyManager` (`enterprise_edge` Cisco IOS-XR or `tier2_transit` Juniper JunOS).
   - **Splicing**: Merges `CandidateMitigation` into the baseline config and attaches the new guard policy directly ahead of active inbound BGP policies (`RP-IN-ISP1`, `RP-IN-ISP2` on IOS-XR; `IMPORT-TRANSIT`, `IMPORT-PEERS` on JunOS).
   - Initializes a Batfish snapshot, checks `fileParseStatus()`, `initIssues()`, and `undefinedReferences()`.
   - Runs `bf.q.testRoutePolicies(...)` against:
     - The **rogue route** (`target_prefix`, `rogue_as_path`) $\to$ must `DENY` ($I_{\text{ISO}}$).
     - The **loop test route** (`[peer_as, topology_asn]`) $\to$ must `DENY` ($I_{\text{LF}}$).
     - **Static customer prefixes + 2 incident-scoped legitimate routes** (`_build_incident_legit_routes`: same prefix on a clean disjoint path + adjacent `/25` or covering `/22` supernet) $\to$ must `PERMIT` with **0.0% blast radius** ($I_{\text{RP}}$).
   - Never silently falls back to `L1` if PyBatfish fails.

---

## 5. Stage 3: Live Data Plane & Evaluation Scripts

- **[benchmarks/containerlab/clab_route_aegis.yml](file:///d:/Work/Semester7/cnetagenticproj/benchmarks/containerlab/clab_route_aegis.yml)**: Defines the 5-node FRRouting 8.4 topology (`router-ee` AS65001, `router-isp1` AS65010, `router-isp2` AS65020, `router-peer` AS65100, `router-rogue` AS65999).
- **[benchmarks/containerlab/run_dataplane_sweep.py](file:///d:/Work/Semester7/cnetagenticproj/benchmarks/containerlab/run_dataplane_sweep.py)**:
  - Reads Batfish-certified policies from `results/local_vllm_sweep_results.json` (never reads `ground_truth_label` before enforcement).
  - Transpiles IOS-XR/JunOS/IOS policies into FRR `ip prefix-list`, `bgp as-path access-list`, and `route-map` commands (`FrrPrefixRule`, etc.).
  - Applies them to `router-ee` and polls both the FRR BGP RIB and Linux kernel FIB to verify rogue withdrawal latency, customer/sibling preservation, and 0 carrier flaps.
- **Key Agentic Runner Scripts (`scripts/`)**:
  - `scripts/run_local_vllm_sweep.py`: Runs the live vLLM `qwen3.8-27b` 176-alert full sweep and 30-incident causal ablation (`results/local_vllm_sweep_results.json`, `results/ablation_vllm_sweep_results.json`).
  - `scripts/run_batfish_tier_benchmark.py`: Runs the 48-case `L1` vs `L2` vs `L1+L2` verifier benchmark (`results/batfish_tier_benchmark.json`).
