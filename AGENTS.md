# AGENTS.md — RouteAegis Research & Engineering Charter

> **Audience**: AI Coding Agents (Lead Architect, Local Coworkers, Autonomous Tools) and Human Contributors.
> **Role**: Master `CONTRIBUTING.md` and behavioral contract for the **RouteAegis (cnetagenticproj) Research Repository (2026–2027)**. Every agent must strictly adhere to the standards, engineering invariants, and governance established herein.

---

## 0. Project Identity & Dual-Paper Structure

**RouteAegis: Conformal Anomaly Gating & Batfish-Verified Agentic BGP Triage** is a **dual-course academic R&D project** under the **Department of Data Science, School of Computing, FAST-NUCES Islamabad** (Fall 2026). Authors: Muhammad Abdullah Ali (23i-2523) and Muddassir Asghar (23i-2577).

The monorepo `route-aegis` is a single Python codebase split across an **explicit zero-token event boundary** into two decoupled, domain-specialized research streams that each produce an independent peer-reviewed manuscript:

```
┌──────────────────────────────────────────────────────────────────────────┐
│  CS 3001 (Computer Networks)  ───  [cnet_engine/]  ───  statistical       │
│  "Semantics Meets Statistics: Conformally Calibrated Behavioral           │
│   Embeddings for Robust Anomaly Detection in Internet Routing"           │
│  Focus: AS behavioral embeddings, deviation scoring, online Adaptive      │
│         Conformal Inference (ACI), distribution-free FDR ≤ α guarantees   │
│         under non-stationary BGP drift.                                  │
│                                                                          │
│        ↓  [AlertEnvelope JSON: fires ONLY when conformal p_t ≤ α]        │
│              — The Zero-Token Event Gating Boundary —                    │
│                                                                          │
│  AI 4015 (Agentic AI)  ───  [agentic_triage/]  ───  agentic              │
│  "Closed-Loop Network Incident Triage and Safe Remediation via           │
│   Tool-Augmented Autonomous Agents and Digital-Twin Verification"        │
│  Focus: event-gated LLM triage agent, deterministic multi-source tool    │
│         grounding (RPKI/PeeringDB/Looking-Glass), pre-commit Batfish      │
│         digital-twin verification, bounded self-repair (K ≤ 3).          │
└──────────────────────────────────────────────────────────────────────────┘
```

**Shared contract layer:** `core/schema.py` defines the Pydantic inter-stream interfaces (`BGPUpdate`, `AnomalyScore`, `AlertEnvelope`, `RPKIValidationFact`, `PeeringDBFact`, `LookingGlassFact`, `TriageDiagnosis`, `CandidateMitigation`, `BatfishVerificationResult`). `AlertEnvelope` is the **sole** data object crossing the CS3001→AI4015 boundary; all cross-stream coupling must flow through it.

**Repository layout (ground truth):**

```
.
├── core/                 # Shared Pydantic contracts (zero-token boundary, telemetry, verification)
├── cnet_engine/          # [CS 3001] embeddings/, scoring/, conformal/  (statistical calibration)
├── agentic_triage/       # [AI 4015] agent/, tools/, verifier/  (LLM triage + Batfish gate)
├── benchmarks/           # routellm_232/ (232 real-world BGP incidents) & topologies/ (Batfish)
├── docs/
│   ├── proposals/            # Milestone 1: LaTeX Sister Proposals + references.bib + citation audit
│   │   ├── cs3001_cnet/proposal_cnet.{tex,pdf}
│   │   ├── ai4015_agentic/proposal_agentic.{tex,pdf}
│   │   ├── shared/           # (reserved for shared LaTeX preamble / figures)
│   │   ├── references.bib    # single shared BibTeX registry for BOTH papers
│   │   └── notes/citation_validation_audit.md
│   └── literature_review/    # Milestone 2: Formal Literature Reviews (7-page IEEE format)
│       └── literature_review_agentic.{tex,pdf,md}
├── docker-compose.yml        # Local Batfish coordinator (localhost:9997)
└── pyproject.toml            # Pinned dependencies (pydantic, torch, pybatfish, pytest, ...)
```

> **Dual-Paper Invariants:**
> 1. The two papers are **independent academic deliverables** — each must stand alone, defend its own problem statement, and cite the shared `references.bib`.
> 2. **Boundary Integrity:** The CS3001 side produces the statistical alarm; the AI4015 side consumes `AlertEnvelope`. No agent may couple the streams by any path other than `AlertEnvelope` (preserving the zero-token, cost-isolation property central to RQ4).
> 3. **Ownership:** Changes to `cnet_engine/` serve the CS3001 thesis; changes to `agentic_triage/` serve the AI4015 thesis; changes to `core/` affect **both** and require the strictest scrutiny.

---

## 1. Core Philosophy: Publication-Grade R&D

RouteAegis is an **academic R&D project** whose two course deliverables are designed to graduate into peer-reviewed publications in top-tier venues — CS3001 into a networks/systems venue and AI4015 into an AIOps/agentic-systems venue (e.g., IEEE TNSM, ACM CoNEXT, ICSE, FSE, ASE, ISSTA).

### Non-Negotiable Invariants:
1. **Zero Tolerance for Heuristic Duct Tape**:
   - Ad-hoc band-aids, subjective intuition, and undocumented magic numbers (e.g., arbitrary $+50$ score boosts, fixed non-conformity cutoffs, hand-tuned penalty multipliers) are **strictly forbidden**.
   - Algorithmic choices must be **mathematically principled, scale-free, and grounded in peer-reviewed literature**. In particular, every detection/verification threshold must trace to a formal guarantee: conformal p-values ($p_t \le \alpha$), FDR control (Benjamini–Hochberg), or an explicit invariant predicate (e.g., Batfish $\mathcal{V}(\mathcal{C}_0 \oplus \Delta\mathcal{C}_k)$ loop-freedom / reachability-preservation), never to a tuned scalar.
2. **Rejection of the "Zero-Dependencies" Dogma**:
   - Embrace robust, well-maintained Open Source Software (OSS) libraries already declared in `pyproject.toml` (e.g., `numpy`, `scipy`, `pandas`, `torch`, `sentence-transformers`, `pybatfish`, `httpx`, `pydantic`, `pytest`).
   - Hand-rolling numerical routines, embedding pipelines, or Batfish/REST clients under a false premise of "zero dependencies" is an anti-pattern.
   - All third-party libraries and external network APIs (RPKI GraphQL, PeeringDB REST, RIPEstat) must be disclosed transparently via the **GenAI / External Tool / API Disclosure** deliverable and registered in the deployment document (see §7).

---

## 2. Source-of-Truth Hierarchy

When requirements, documentation, or architectural decisions appear to conflict, agents must resolve disputes using the following strict priority order:

```
┌──────────────────────────────────────────────────────────────────────────┐
│ 1. Institutional Governance & Academic Handbook                         │
│    • FAST FYP / course-project (CS 3001, AI 4015) selection guides       │
├──────────────────────────────────────────────────────────────────────────┤
│ 2. Primary Ground-Truth Literature (Externally Verified)                │
│    • Resolvable Q1 / High-IF peer-reviewed publications                 │
│    • docs/proposals/notes/citation_validation_audit.md is a working     │
│      reference ledger (proof-by-contradiction); every citation within   │
│      requires independent re-verification per §4                        │
├──────────────────────────────────────────────────────────────────────────┤
│ 3. The LaTeX Proposal Specifications (the committed scope)              │
│    • docs/proposals/cs3001_cnet/proposal_cnet.tex                       │
│    • docs/proposals/ai4015_agentic/proposal_agentic.tex                 │
│    • The RQs, objectives, methodology, and metrics stated here are the  │
│      binding definition of "done" for each paper                        │
├──────────────────────────────────────────────────────────────────────────┤
│ 4. Live Code & Compiler/Test Diagnostics                               │
│    • core/, cnet_engine/, agentic_triage/ and their test suites are the  │
│      runtime ground truth; stale notes yield to active code             │
└──────────────────────────────────────────────────────────────────────────┘
```

> [!CAUTION]
> ### ⚠️ STRICT EXCLUSION: UNVERIFIED PROTOTYPES ARE QUARANTINED
> The `.scratch/` directory contains throwaway experiments and exploratory notebooks constructed **solely** for idea exploration and initial demonstrations.
> **AGENTS MUST NEVER READ, PARSE, OR DERIVE PRODUCTION CODE/INSPIRATION FROM `.scratch/`.**
> All active research implementations reside exclusively in `core/`, `cnet_engine/`, and `agentic_triage/`, with tests co-located under `tests/`.

---

## 3. The Citation Threshold: Claims vs. Conventions

To maintain academic rigor without cargo-cult bureaucracy, agents apply a sharp decision boundary:

- **Citation Mandatory (Research Claims)**:
  - Required when a decision is load-bearing for a novel research claim in either paper, introduces an algorithmic formulation, or attributes a specific parameter/metric to an external source (e.g., Adaptive Conformal Inference $\alpha_t$ update: *Gibbs & Candès, NeurIPS 2021*; Benjamini–Hochberg FDR control: *Benjamini & Hochberg, 1995*; RPKI/RFC 6480; the 232-incident RouteLLM benchmark: *Zheng et al., 2026*; Ciri's LLM-configuration F1≈0.3 finding: *Tang et al., ICSE 2025*; Batfish invariant verification: *Foidl & Felderer, 2020*).
  - Must pass the **Four-Stage Verification Protocol** below and be registered in the shared `docs/proposals/references.bib`.
- **Convention Driven (Standard SWE Practice)**:
  - Standard, uncontroversial software engineering practices (e.g., Git feature branching, mutation testing, pytest fixtures, boundary value analysis, Pydantic validation, containerized Batfish via docker-compose) do not require academic citations. Follow established OSS industry standards.

---

## 4. Anti-Hallucination Citation Verification Protocol

Hallucinated papers, synthetic DOIs/arXiv IDs, misattributed findings, and unverified citations constitute **severe academic misconduct** in a publication-bound project. Before citing any academic literature, execute:

1. **Stage 1: Programmatic DOI/arXiv Resolution**:
   - The DOI (`https://doi.org/<doi>`) or arXiv ID must resolve to an authentic publisher landing page (ACM, IEEE Xplore, Springer, Elsevier, USENIX, ACL, arXiv). HTTP 404 or redirect failures immediately disqualify the citation.
2. **Stage 2: Metadata Triangulation**:
   - Confirm that registered publisher metadata (title, complete author list, publication venue, year, volume, page range) matches the reference citation exactly.
3. **Stage 3: Primary Text Corroboration**:
   - The specific mathematical formula, theorem, or empirical parameter attributed to the paper must exist directly within the primary text, tables, or equations of the verified document.
4. **Stage 4: Working Ledger Governance (Proof-by-Contradiction)**:
   - Citations in working documents (e.g., `docs/proposals/notes/citation_validation_audit.md`) remain provisional until Stages 1–3 are verified. The repo's adopted method is **adversarial validation by contradiction**: for each candidate citation, formulate the null hypothesis $H_0$ ("this citation is invalid, hallucinated, misattributed, or misrepresents the venue/claims"), then attempt to falsify it against live bibliographic registries (arXiv, IEEE Xplore, USENIX, ACM DL, DBLP). A citation is accepted only when $H_0$ is **empirically rejected**. Unverified references must never justify production algorithms.

---

## 5. Version Control & Professional SWE Hygiene

Agents must practice disciplined, industry-standard Git hygiene:

### 1. Branch Isolation
- **Never commit directly to protected branches (`main`)**.
- All development occurs on dedicated topic branches named by intent:
  - `feat/<scope>`: New capabilities or pipeline stages.
  - `fix/<scope>`: Bug fixes and defect resolutions.
  - `refactor/<scope>`: Structural or algorithmic restructuring without behavior drift.
  - `test/<scope>`: Test suite additions and benchmark harnesses.
  - `docs/<scope>`: Institutional deliverables and proposal/spec updates.
- **Stream-scoped prefixes** (preferred for clarity of paper ownership):
  - `feat/cnet-<scope>`, `fix/cnet-<scope>` → CS 3001 / `cnet_engine/` work.
  - `feat/agentic-<scope>`, `fix/agentic-<scope>` → AI 4015 / `agentic_triage/` work.
  - `feat/core-<scope>` → `core/` shared-contract changes (affects **both** papers; highest scrutiny).

### 2. Mandatory Pull Request (PR) Gates
Every PR or milestone merge must satisfy four verifiable gates:
1. **Hypothesis / Mechanism Statement**: A concise statement explaining the causal mechanism of the change (which RQ or research objective it advances and why the mechanism is expected to work).
2. **Red-to-Green Discriminator Evidence**: Proof that new tests fail on the parent commit and pass on the PR branch (preventing tautological tests).
3. **Automated Quality Gate Pass**:
   - Type checking: `mypy` (dev tool) → 0 errors.
   - Linting: `ruff check` → 0 lint errors (no unprincipled `# noqa` suppressions).
   - Formatting: `ruff format --check` (or `black --check`) → clean formatting.
   - Tests: `pytest` → 100% pass rate, with the test suite exercising the `AlertEnvelope` boundary and the Batfish verification path.
4. **Peer Review Alignment**: Review and consensus between the Lead Architect and the Autonomous Coworker, with explicit confirmation of which paper (CS3001 / AI4015 / shared) the change belongs to.

### 3. Remote Synchronization Tracking
- Constantly monitor upstream tracking branches (`git fetch origin`).
- Prevent divergent histories: rebase feature branches against the latest integration head; do not clutter history with merge commits.
- **Never force-push shared tracking branches**.
- Check `git status` before and immediately following all file modifications.

### 4. Issue Hierarchy & Tracking Abstraction
- **Master Roadmap Issue**:
  - Executive milestone tracker across the two papers' phases (proposal → calibration engine → agentic harness → joint evaluation) and their evaluation gates.
  - Enforce uniform milestone granularity: exactly one high-level checkbox and acceptance anchor per milestone, delegating task-level tracking to per-paper component issues.
  - Micro-task checklists must never pollute the master roadmap.
- **Component Module Issues** (one per stream, e.g., `#1` for CS3001/cnet_engine, `#2` for AI4015/agentic_triage):
  - Dedicated technical execution ledgers for a single subsystem.
  - Maintain granular task checklists, specific module/coordinate references (e.g., `cnet_engine/conformal/...`, `agentic_triage/verifier/...`), empirical before/after telemetry tables, failure analyses, and unit-test links.
  - A module issue remains OPEN until all milestone acceptance gates and the **inter-stream contract test** (CS3001 → `AlertEnvelope` → AI4015) pass.

---

## 6. Testing Rigor: Breaking the System vs. "Green-for-Green"

Tests must actively attempt to invalidate and break implementations, not merely provide a comforting green checkmark:

1. **Adequacy via Mutation Testing** (*Jorgensen, 1989; Ammann & Offutt, 2008; Jia & Harman, IEEE TSE 2011*):
   - A test suite is adequate only if it kills a high fraction of non-equivalent mutants. A suite that passes 100% of unit tests but fails to detect fault injections (e.g., a corrupted conformal threshold, an inverted `is_alert`, or a silently accepted loop in a Batfish result) is inadequate.
2. **Tests as Discriminators** (*Beck, 2002; Bosch, Di Penta & Robbes, ICSE 2014*):
   - Regression and unit tests must be discriminators: they must fail on faulty code and pass on correct code. Tests that pass regardless of underlying defect status are **tautological test smells** and are strictly prohibited.
3. **Boundary Value Analysis (BVA)** (*Myers, 1979*):
   - Every conditional branch, guard clause, or threshold comparison must be tested at its exact boundary values. Project-critical boundaries include: `is_alert` at `p_t == α` (and just above), FDR control at the Benjamini–Hochberg $(k/m)\cdot\alpha$ cutoff, the self-repair budget at $K = 1, 2, 3$ (and the $K=3$ termination edge), empty/`None` AS-PATH and prefix inputs, and `BatfishVerificationResult.passed` at the `loop_free`/`reachability_preserved` flip.
4. **Test Oracle Provenance** (*Weyuker, ACM TOPLAS 1982*):
   - Expected test outputs must trace back to primary ground truth — the verified **RouteLLM 232-incident benchmark** (`benchmarks/routellm_232/`) with its `ground_truth_label` field, the peer-reviewed specifications, and the invariants in `docs/proposals/notes/citation_validation_audit.md` — never to the output generated by the current (potentially defective) implementation.
5. **Cross-Boundary Contract Testing**:
   - The `AlertEnvelope` JSON contract between `cnet_engine/` and `agentic_triage/` must be covered by a dedicated integration test: a CS3001 alarm serialized to `AlertEnvelope` must deserialise losslessly into the AI4015 agent, and the agent must remain dormant for `is_alert == False` envelopes (validating the zero-token gating property).
6. **Combating Test & CI Rot**:
   - **Behavioral Assertions**: Test observable input/output invariants (alert fires, policy is loop-free, repair converges by iteration $k$) rather than private internal implementation details that break during refactoring.
   - **Audit Against Tautologies**: Ban assertions that restate tautologies (`assert True`, trivial self-comparisons).
   - **Periodic Mutant Audits**: Periodically inject artificial mutations (e.g., break the FDR threshold, invert a Batfish invariant) to verify that the test/CI layer fails reliably.

---

## 7. Documentation Integrity: The "As-Is" Principle

1. **Executable Specifications, Not Stories**:
   - Documentation in `docs/` must represent an **"as-is" executable specification** of the active codebase and verifiable artifacts.
   - Historical diaries, retrospectives of discarded prototypes (e.g., contents of `.scratch/`), and conversational narratives are forbidden.
2. **Separation of Concerns**:
   - Architectural Decision Records (ADRs) with mathematical justifications (conformal calibration math, FDR control, the Batfish invariant predicate $\mathcal{V}$, the self-repair budget) reside in the project design/specification document.
   - Iteration tracking and task state reside **exclusively in GitHub Issues**.
3. **Atomic Institutional Synchronization**:
   Deliverables under `docs/` must be synchronized atomically with the functional commits they describe:
   - **`srs.md`** (or equivalent): Software Requirements Specification — prioritized FRs/NFRs with measurable thresholds (FDR $\le \alpha$, macro-F1 > 90% attribution, repair convergence by $K \le 3$, token-efficiency RQ4).
   - **`sds.md`** (or equivalent): Software Design Specification — the two-stream architecture, the zero-token `AlertEnvelope` boundary, the Batfish reflection loop, sequence diagrams, and failure handling.
   - **`traceability.md`**: Requirements-to-code traceability matrix across `cnet_engine/`, `agentic_triage/`, and `core/`.
   - **`deployment.md`**: Deployment topology and the **External Tool / API / GenAI Disclosure** register — mandatory disclosure of all third-party OSS (`torch`, `pybatfish`, `sentence-transformers`, …) and live external network APIs (Cloudflare/RIPE RPKI GraphQL, PeeringDB REST, RIPEstat/RouteViews looking glass), plus any GenAI/LLM provider usage.
   - **`ai-usage-log.md`**: Disclosure sheet of all GenAI/AI tooling used during development, per institutional Form-13-equivalent requirements.
4. **Proposal Fidelity**:
   The LaTeX proposals in `docs/proposals/` are the committed definitions of scope. Any material change to an RQ, objective, method, or metric must be reflected **atomically** in the corresponding `.tex`, the shared `references.bib`, and the affected ADR — never silently in code alone.
