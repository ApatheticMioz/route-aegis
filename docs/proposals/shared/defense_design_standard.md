# 5-Minute Defense Design Standard — RouteAegis (IEEE / SIGCOMM / FAST-NUCES)

**As-is executable specification** for every 5-minute (300 s) defense deliverable produced by this repository: the AI 4015 agentic-triage paper, the CS 3001 conformal-gating paper, and any joint dual-stream defense. Complies with `AGENTS.md` §7 ("as-is" principle) and the source-of-truth hierarchy: every number below is traceable to `results/full_scale_evaluation_report.json` or the paper `.tex` files; every external claim is annotated with its verified source.

---

## 1. Framework: Assertion–Evidence vs. Bullet Decks

### 1.1 What each school mandates

**Assertion–Evidence (Michael Alley, Penn State; *The Craft of Scientific Presentations*, 2nd ed., Springer 2013).**
Every slide is two objects (Alley, "How to Create an Assertion–Evidence Presentation," Penn State; assertion-evidence.com):

1. **Assertion** — a complete *sentence* headline (a claim, not a topic phrase) that states the slide's entire message.
2. **Evidence** — one visual (chart, diagram, photo, short video) that *proves* the assertion. **Bulleted lists have no place** in the format.

Supporting empirical basis: Garner & Alley, *"How the Design of Presentation Slides Affects Audience Comprehension: A Case for the Assertion-Evidence Approach,"* International Journal of Engineering Education, 2013 (verified via OpenAlex, 41 citations): 110 engineering students viewed a technical talk whose slides either **integrated** or **violated** six of Mayer's multimedia-learning principles; the assertion–evidence condition showed **superior comprehension, fewer misconceptions, lower perceived cognitive load, and better delayed recall**. The six principles (Mayer & Fiorella) are: *coherence, signaling, spatial contiguity, temporal contiguity, redundancy, modality*.

**Trees, Maps, Theorems (Jean-luc Doumont, Principiae 2009).** The book's official summary for oral presentations (principiae.be/pdfs/TM&Th-3.0-summary.pdf, fetched 2026-06-25) prescribes:

- A five-stage process: **Plan → Design → Create slides → Deliver → Answer questions**.
- Planning answers: *Why (purpose) / Who (audience) / What (content) / When (time) / Where (space)*.
- A fixed talk skeleton: **Attention-getter → Need → Task → Main message → Preview (a map of the body, ideally 3 points, max 5) → Body (Point 1…Point N, each with transitions) → Review → Conclusion (interpretation: what it means for the audience) → Close.**
- Design: a **hierarchy — main message → main points → subpoints — with each subpoint conveyed by exactly one slide**.
- Slide creation rules: *"With each slide, convey one message (only). State the message verbally, then develop it visually. Create slides that make sense on their own so they are effectively redundant with what you say."* Slides are **optional** — first plan, design, and rehearse.
- The three laws of communication: **adapt to the audience; maximize signal-to-noise ratio; use effective redundancy.**

**Typical bullet-point deck (the counterfactual).** Topic-phrase title + 4–7 noun-phrase bullets (e.g., "BGP incident triage pipeline"). This format (a) forces the *audience* to reconstruct the message from fragments — the presenter does the thinking twice, once for slides and again for speech, and the two copies are often redundant (Mayer's **redundancy principle** violation: narration + on-screen text of the same words splits visual and verbal channels); (b) hides the logical relations (which point supports which claim — the tree is invisible); (c) overloads working memory, because the audience must simultaneously read, decode, and integrate an unstructured list while listening.

### 1.2 Why assertion–evidence wins specifically in a 5-minute talk

Cognitive-load accounting (the mechanism, not a slogan):

1. **Working-memory capacity.** The audience can hold roughly 4 chunks (±1) in active memory (the classic chunking bound behind Doumont's "map of the body: ideally three points, max five"). A 5-minute defense must therefore contain **one main message, 3–5 main points, and ≤ 1 subpoint per main point** — which is exactly a 5–6 slide deck. Bullet decks typically carry 8–12 bullets *per slide*, i.e., 40–120 fragments in 300 seconds: structurally guaranteed overload.
2. **Assertion offloads the "gist" channel.** The sentence headline is the **main point** of the tree; the audience gets the logical skeleton for free by reading the headlines, in order. Evidence slides then only carry *why to believe* — no new proposition. In a bullet deck the proposition is *not* given; the audience must synthesize it, an essential-processing cost the 5-minute budget cannot pay.
3. **One visual evidence = one integrated model.** Mayer's **spatial contiguity** (graphic next to its explanation) and **temporal contiguity** (explain it while shown) plus the **modality** principle (narration to the verbal channel, visual to the spatial channel) mean a single well-chosen figure is processed in parallel, not queued behind text.
4. **Signal-to-noise (Doumont's second law).** Bullets are the noise: redundant words, decorative logos, stock imagery, full paragraphs of equations. Coherence (Mayer) requires deleting anything not in service of the single message. In 300 seconds there is no budget for 10% of the airtime to be filler.
5. **Effective redundancy (third law).** Each slide must stand alone (Alley: slides "make sense on their own"), so a confused listener can re-derive the message from the slide without replaying the talk — this is redundancy in the *good* sense: the visual and verbal channels carry the same message through different codes, which is precisely what the Garner & Alley experiment measured as lower load and better delayed recall.
6. **Confidence and defensibility.** The assertion is a falsifiable claim; an examiner cannot argue with a visual proof the way they can re-litigate a list of bullets. The headline itself is the answer to "what is your contribution?" — it forces the presenter to know it.

### 1.3 Standing rules for RouteAegis slides

| # | Rule | Source of the rule |
|---|------|--------------------|
| R1 | Headline = one complete sentence with a subject, a verb, and a *result* (number or decision). Never a topic phrase. | Alley assertion |
| R2 | Exactly **one** visual evidence block per content slide; it must contain the load-bearing numbers. | Alley evidence; Mayer modality |
| R3 | **Zero** bullets on content slides. Substructure is expressed spatially (arrows, tiers, panels), never as a list. | Alley; Doumont |
| R4 | Every number spoken must be printed on the slide in matching font size (≥ 24 pt). Numbers that are not on the slide must not be spoken. | Mayer temporal + spatial contiguity; Doumont effective redundancy |
| R5 | The main message is stated in the **first** sentence of the talk and appears as the title-slide assertion. The preview is 3–5 items, never more. | Doumont map; Garner & Alley |
| R6 | One slide per subpoint; a slide that would need > 90 s of speech is split. | §2 pacing |
| R7 | No equations on slides except at most one, rendered as an *object* (the conformal update rule), with every symbol defined in the spoken track. Equations belong to the handout. | Doumont (concision); 5-s rule §4 |
| R8 | Slides are designed to be stand-alone artifacts: printed, they still tell the story. Defense day artifacts must pass this test. | Alley; Doumont |

---

## 2. The 5-Minute Pacing Formula

### 2.1 Word budget

- Defensible speaking rate for a *prepared* technical talk to a mixed technical audience: **120–140 wpm**; plan the script at **125 wpm**.
- 300 s × 125 wpm ÷ 60 = **625 words total** (range 600–700; draft at **550–600 words** so that rehearsal, pauses, and slide changes fit in 300 s — the practice literature converges on 500–750 words for a 5-minute slot at 125–150 wpm).
- **Hard cap: 625 words.** A script over 625 words is rejected at review; cut content, not words-per-minute.
- Pauses and transitions consume ~10% of the wall clock (5 slide changes + 2 deliberate beats), i.e., ~30 s; the speaking budget is therefore ≈ 270 s of voice.

### 2.2 Slide count and per-slide budget

**Standard: 6 slides** (title + 4 evidence + closing). A 5-slide variant exists for a single-stream-only defense (drop one RQ slide); never 7 in a 5-minute slot.

| Slide | Role (Doumont skeleton) | Seconds | Word budget | Headline length |
|:---:|---|:---:|:---:|:---:|
| 1 | Title / main message | 15 | 20–25 | the assertion itself |
| 2 | Need → Task (problem + architecture map) | 45 | 55–70 | 12–16 words |
| 3 | Evidence A (first half of RQs) | 60 | 70–85 | 12–16 words |
| 4 | Evidence B (second half of RQs) | 60 | 70–85 | 12–16 words |
| 5 | The guarantee / live-demo proof | 60 | 70–85 | 12–16 words |
| 6 | Conclusion: main message + implication + close | 45 | 55–70 | 12–16 words |
| — | **Total** | **285 + 15 s buffer** | **≈ 350–420 words** | — |

The **15-second buffer** absorbs: the opening beat, slide-change time, and the examiner's first question. The word budget totals ~400 spoken words — well under the 625 cap — because every evidence slide spends ~30 of its 60 seconds in silence while the audience reads the one number that matters. **That silence is the design, not a gap**: it is the 5-second read window (per the Garner & Alley load mechanism and the Cleveland–McGill reading times below).

**Ratios to memorize** (per content slide): 60 s = 20 s say the headline → 10 s say what the figure shows → **30 s silence while the audience reads the one number** → 10 s say the consequence ("so we can …"). The headline is always said *word for word* (Doumont: "state the message verbally, then develop it visually").

### 2.3 Rehearsal gate (non-negotiable, before any defense)

1. Script word count ≤ 625 (verified with `wc -w`).
2. **Full timed rehearsal ≥ 5 times** (Alley's rule: practice time = 5 × talk time = 25 min) — logged in the issue ledger, each run with a timestamped duration.
3. Every run must land in **285–300 s**; a run < 280 s means over-cut (add one number), > 300 s means cut.
4. **4-s read test**: on each evidence slide, a second person must read off (a) the key number and (b) which line/panel it sits on, in ≤ 4 s, without asking the presenter anything. Fails → fix the figure, not the speech.
5. One run in front of a *non-project* technical audience; their one-sentence recall of the main message is recorded and must match the title-slide assertion.

---

## 3. Slide-by-Slide Sequence for the RouteAegis Defense

**Main message (the one sentence the audience must keep):**
*"An FDR-certified statistical gate plus a Batfish digital twin turns a 27B LLM into an autonomous NetOps agent that never blackholes legitimate traffic — 96.1% attribution F1, zero collateral, 25.9% cheaper."*

### 3.1 AI 4015 (agentic) defense — 6 slides, 300 s

**S1 — Title / main message (15 s, ~25 words).**
Headline: *"RouteAegis: the LLM that files a route fix only after a certified digital twin says it is safe."*
Visual: one-line pipeline strip — BGP stream → conformal gate → LLM triage → Batfish twin → certified commit (the dual-stream boundary drawn as a gate, not a wall).
Say: name, course, the main message verbatim, and the preview: "I will show you the architecture, the four research results, and the safety guarantee — in four minutes."

**S2 — Need + task: "Unsafe LLMs, one architecture" (45 s, ~65 words).**
Headline: *"Unconstrained LLMs misdiagnose routing incidents (F1 ≈ 0.3) and can drop customer traffic — RouteAegis interposes evidence, a twin, and a budget."*
Visual: three mechanism boxes with icons — (i) deterministic grounding (RPKI / PeeringDB / looking-glass), (ii) pre-commit Batfish invariants I₁ loop-freedom ∧ I₂ reachability preservation ∧ I₃ rogue isolation, (iii) bounded reflection K ≤ 3. The conformal gate sits upstream with a "0 tokens" tag. No bullets: the boxes *are* the map.
Say: the F1 ≈ 0.3 baseline (Tang et al., ICSE 2025), the hallucinated-filter risk, then the three mechanisms named once each — this is the Doumont map; every later slide is a subpoint of one box.

**S3 — RQ1 + RQ2: "It attributes, and it repairs itself" (60 s, ~80 words).**
Headline: *"Grounded attribution reaches 96.1% macro-F1, and every invalid fix is repaired by one twin-driven iteration."*
Visual: **two panels** — (left) the confusion heatmap of `papers/ai4015_agentic/figures/fig1_confusion_heatmap.pdf` with a single diagonal-dominant highlight and the macro-F1 callout; (right) the convergence curve from `fig2_repair_blast_radius.pdf` (left panel) with the k=0→k=1 jump annotated.
Say: "172 real incidents, five classes — the heatmap is the diagonal, 95.9% correct, and the residual 7 are RPKI-ambiguous subprefix/exact-prefix cases." [30 s silence.] "Seeded with a deliberately overbroad filter, the first pass fails 0%; the twin's structured error digest fixes 100% of them in exactly one iteration, inside the K = 3 budget."

**S4 — RQ3: "The twin is a hard gate, not a linter" (60 s, ~80 words).**
Headline: *"Before commit, the digital twin turns a 33.3% collateral blackhole into 0.00% — on both vendors."*
Visual: **one paired bar chart** from `fig2_repair_blast_radius.pdf` (right panel): Unverified broad denial 33.3% vs RouteAegis certified 0.00%, duplicated side-by-side for IOS-XR and JunOS; a red 33.3% → green 0.00% arrow; "100% reduction" as the only label.
Say: name the invariant I₂ (reachability preservation) once; "this is the number a network operator would care about most"; [30 s silence on the 33.3→0.00 arrow]; "no policy that blackholes legitimate traffic can leave this pipeline."

**S5 — RQ4 + live proof: "It is cheap, and it runs here" (60 s, ~80 words).**
Headline: *"The conformal gate suppresses 60 of 232 incidents at zero tokens, saving 25.9% — and the 27B model reasons on-premises in 11 s."*
Visual: the token Pareto from `fig3_token_pareto.pdf` with the single operating point (α = 0.01, 25.9% savings, 100% recall) circled; beside it a terminal strip showing the live Qwen 27B classification of incident #091 (Global Crossing/UUNET 2004 leak) → `route_leak, 0.95` in 11.3 s.
Say: "Only conformally certified alerts wake the LLM"; [30 s on the circled point]; "and this was a live on-prem 27B model, not a cloud call."

**S6 — Conclusion: main message + implication + close (45 s, ~60 words).**
Headline: *"Statistical certification upstream and twin verification downstream make autonomous NetOps safe to deploy."*
Visual: the pipeline strip again, now with the four result numbers (96.1% / k=1 / 0.00% / 25.9%) under each stage — the same figure family as S1, so the closing is a *review* (Doumont: recap leading into conclusion).
Say: the main message again, the implication for production operators, "Thank you — I will now answer your questions." Do **not** introduce new results here.

### 3.2 CS 3001 (conformal-gating) defense — 6 slides, 300 s

Same skeleton; the map changes to *static thresholds fail → Gao–Rexford embeddings → adaptive conformal FDR control → certified detection under drift*.

- **S1 (15 s):** "RouteAegis: a BGP alarm whose false-discovery rate is provably ≤ 1%, even as the Internet drifts." Visual: BGP stream → embeddings → ACI + BH gate → AlertEnvelope.
- **S2 (45 s):** "A frozen BGPShield-style cutoff explodes to 77.2% FDR under multi-year policy drift." Visual: **one panel** of `papers/cs3001_cnet/figures/fig2_multiepoch_drift.pdf` — the FDR trace: static line jumping 3% → 77%, RouteAegis flat at ≤ 1% against the α = 1% target line. (The score-stream panel is cut — it costs 30 s of explanation for 0 s of decision value.)
- **S3 (60 s):** "AS-behavior embeddings with a Gao–Rexford valley penalty separate route leaks from benign traffic engineering (margin Δ = 0.429)." Visual: `fig1_score_distribution.pdf` with the separation-margin bracket as the single highlight.
- **S4 (60 s):** "Adaptive conformal inference re-estimates the alarm quantile online and holds empirical FDR at 0.0% across all three drift epochs." Visual: the *top* panel of `fig2_multiepoch_drift.pdf` (moving quantile ĝq_t tracking the anomaly mass), with the three epoch bands tinted; the α_t update rule shown once as an object: α_{t+1} = clip(α_t + γ(α − err_t)).
- **S5 (60 s):** "On the 232-incident RouteLLM benchmark the gate certifies all 172 true anomalies with zero false alarms — and suppresses 60 benign events at zero LLM cost." Visual: a single **dual-bar** figure: 172 TP / 0 FP / 0 FN vs 60 zero-token suppressions (derived from `results/full_scale_evaluation_report.json`, Table 1).
- **S6 (45 s):** "Distribution-free FDR control is the missing safety layer between routing telemetry and autonomous response." Visual: the pipeline strip with FDR ≤ α as the only callout; implication: this gate is exactly what makes the AI 4015 agent affordable (foreshadow, one sentence, no new numbers).

### 3.3 Joint dual-stream defense (if the panel asks for both papers in one slot)

Keep S1/S6 shared; S2 = the zero-token **AlertEnvelope** boundary as the hero figure (the boundary *is* the architecture); S3 = CS 3001 FDR trace; S4 = AI 4015 heatmap + convergence; S5 = blast-radius elimination; RQ4 is compressed into S5's caption line ("…and 25.9% cheaper"). This is the only variant allowed to run slightly over 290 s; it must still not exceed 300 s.

---

## 4. The 5-Second Rule: Benchmark Visuals That Read Instantly

### 4.1 The perceptual basis

Cleveland & McGill (1984, *Graphical Perception: Theory, Experimentation, and Application to the Development of Graphical Methods*) rank visual encodings by decoding accuracy: **position (common scale) > position (unaligned) > length > angle > area > volume > color-hue/saturation**. Consequences for defense figures:

1. **The load-bearing number is a position/length judgment, never an angle or hue judgment.** The 33.3% → 0.00% story must be read off a bar length (position on a common scale), not a colored cell or a pie slice.
2. **Hue is a grouping tool, not a data channel.** Color may separate *series* (static vs ACI) and mark *state* (violation vs certified), but it must never carry the value. (Heatmaps are the one sanctioned exception: they are 2-D position maps with hue as the *redundant* value channel — see 4.3.)
3. **Pre-attentive highlighting.** One element per figure gets the visual accent (bold, saturated, circled, or annotated arrow); everything else is grayed. The audience's eye lands on the highlighted element in < 1 s; the 5-second budget is then spent reading one number and one short label.
4. **≤ 3 data series, ≤ 12 labeled marks per figure.** Beyond that, reading time grows super-linearly (each mark costs ~0.25–0.5 s of attention at lecture scale) and the figure fails the 4-s read test (§2.3).
5. **In-chart annotation beats axis reading.** Print the value *at* the mark ("33.3%", "0.00% (Certified)") in ≥ 24 pt; axis ticks are for the handout, not the slide.

### 4.2 Per-figure standard (RouteAegis figures as-is)

**Confusion heatmap (RQ1 — `fig1_confusion_heatmap.pdf`).**
- Keep: row-normalized color (hue *redundant* with the printed %), cell counts, the "Macro-F1 = 96.1%" corner callout.
- For the slide, render **4×4 only** (the benign row/column is gated upstream and reads as "0 0 0 0" — a distraction that costs 10 s of apology; the report's Table 3 shows why: no alerted incident was misclassified as benign).
- Add exactly one highlight: a semi-transparent frame around the diagonal with the text "95.9% correct (165/172)". Everything off-diagonal stays visible but muted — the 7 off-diagonal cells *are* the honest error story, and hiding them would violate the as-is principle.
- Read path (5 s): diagonal frame → "95.9%" corner → done. The "7 RPKI-ambiguous cases" explanation is spoken, not printed.

**Repair-convergence + blast radius (RQ2/RQ3 — `fig2_repair_blast_radius.pdf`).**
- The **left** panel (PassRate(k) vs k) is a step/line chart: the single readable fact is the **0% → 100% jump at k = 1**. Slide version: keep only the broad-denial curve (the targeted-origin baseline at 100% from k = 0 is a flat line — say it in one clause, don't plot it); annotate the jump with a vertical "1 reflection" arrow; drop the per-vendor line distinction to a caption tag ("IOS-XR ≡ JunOS").
- The **right** panel is the hero: two bars, 33.3% (red, "Unverified broad denial") vs 0.00% (green, "RouteAegis certified"), the reduction arrow between them, and "100% reduction" as the only other text. This is the figure the panel will remember; it must be legible from the back row (bar height difference ≥ 25% of figure height, value labels ≥ 28 pt).
- Never present the five-cell PassRate table (k = 0…3 × 2 strategies × 2 topologies = 12 cells) on a slide. It exists in `results/full_scale_evaluation_report.json` and the paper; the slide carries the two curves.

**Token Pareto (RQ4 — `fig3_token_pareto.pdf`).**
- The full α-sweep curve is *context*; the defense shows **one operating point**: a dot at (α = 0.01, 25.9% savings, 100% recall) on a lightly drawn frontier, circled, with the label "25.9% saved · 100% recall · α = 0.01". The "> 90% on >99% benign production streams" fact is a single caption line, not a second curve.
- If the panel is cost-sensitive, the alternate 5-second encoding is a **two-bar cost chart** (continuous 282,634 tokens vs gated 209,539 tokens; −25.9%): bars beat a frontier for a single comparison, per the position-over-precision hierarchy, whenever only one decision point matters.

**Multi-epoch drift FDR trace (CS 3001 — `fig2_multiepoch_drift.pdf`, bottom panel).**
- The single readable fact: **static cutoff 3% → 77% FDR vs RouteAegis ≤ 1% for all t**. Slide version: one FDR-vs-time line plot, two series, the α = 1% target as a dashed horizontal line; the 77.2% peak annotated; the three epoch bands tinted (color = regime grouping, not value).
- The top panel (score stream + moving quantile) is cut from the defense: it is a mechanism figure, not an evidence figure — it explains *how* ACI works, which the 45-s S2/S4 speech already states in words; keeping it would spend 2 of the 6 slide-slots on mechanism in a slot bought for evidence.

**Score-separation density (CS 3001 — `fig1_score_distribution.pdf`).**
- Keep only if a slide slot is available (it is S3 in the CS 3001 sequence). The highlight is the **Δ = 0.429 margin bracket** between the benign-TE and route-leak modes; the four per-class densities are drawn at low opacity. If the joint variant removes the slot, the margin number moves into S5's caption.

### 4.3 Figure QA checklist (run before every rehearsal)

- [ ] One accent element; everything else neutral gray/low opacity.
- [ ] The key number printed in the figure in ≥ 24 pt, matching the spoken number exactly (R4).
- [ ] ≤ 3 series, ≤ 12 labeled marks; all labels fit at 24 pt without shrinking.
- [ ] Readable from 5 m: the 4-s read test passes with a fresh reader.
- [ ] Stand-alone: the figure + its headline tells the true result without the speaker (R8).
- [ ] Honest: no truncated axis that flatters the delta without labeling it; benign-class omissions labeled where they occur (as-is principle).

---

## 5. Number Integrity — Corrections Required Before Building Slides

Verified against `results/full_scale_evaluation_report.json` (ground truth per AGENTS.md §2) on 2026-06-25:

1. **`papers/ai4015_agentic/paper_agentic.tex`, §RQ1, RQ1 discussion:** "95.9% (168/172 correct)" is **inconsistent with its own confusion matrix** (47 + 40 + 47 + 31 = **165/172 = 0.9593**). The JSON stores `overall_accuracy = 0.9593`. Fix the .tex to "165/172". The slide headline must read 95.9% / 165/172 accordingly.
2. **Macro-F1 rounding:** the report's per-class macro over present classes is **0.9607** (JSON `macro_f1_present_classes`); the paper/abstract rounds it to **96.1%**. Defensible as a one-decimal rounding, but the slide must use exactly the same one decimal (96.1%) in every appearance — never mix 96.07 and 96.1 within one deck.
3. **Token savings:** 25.86% → reported as **25.9%** everywhere; the JSON `token_savings_pct = 25.8621` is the source. The "> 90%" production-stream claim is a *projection* (from the 60/232 = 25.9% suppression at benchmark mix) and must always be spoken/captioned as ">90% on streams > 99% benign", never as a measured benchmark number.
4. **FDR:** static worst case **77.2%** (0.7715, Epoch 2); ACI empirical max **0.000**, guarantee FDR ≤ 0.01. Do not say "77.1%".
5. **Blast radius:** 33.33% → **33.3% → 0.00%**, both vendors, n = 172; the "100% reduction" is relative.
6. **Live demo:** Qwen 27B (vLLM) classified incident #091 in **11.27 s** (241 prompt / 1024 completion tokens). The groq 0.66 s probe is a *connectivity* probe, not an attribution run — never quote 0.66 s as inference latency.

Any slide deck that departs from these numbers fails review (AGENTS.md proposal-fidelity: RQ/metric changes must be atomic across .tex, bib, and ADR — the same applies to defense artifacts).

---

## 6. Delivery Protocol (the "deliver" stage — Doumont stage 4)

1. Say each headline **verbatim**, then develop visually. No "so, um, the point of this slide is…" — the headline is the point.
2. Eye contact during the 30-s read windows; do not narrate what the audience is already reading (redundancy principle).
3. Transitions are *logical*, not temporal: "the gate decided; now the agent must act" — never "next slide".
4. Close with the main message, then stop speaking cleanly at 300 s. The close is not a summary of slides; it is the interpretation: what the result means for the person in the room (Doumont: "what the above means to the audience in the end").
5. Questions: answer with the same assertion–evidence shape — one sentence claim, one figure/number — even for off-deck questions; if a question needs a table, say "it's in the report at Table N" and show it after the session, not from a stash deck.

---

## 7. Verification Gate (run before the defense is declared ready)

```
1. wc -w < script>              → ≤ 625
2. timed rehearsal x5 (recorded) → each run ∈ [285 s, 300 s]
3. 4-s read test per figure      → all pass (fresh reader)
4. recall test (non-project listener) → one-sentence recall == title-slide assertion
5. cross-check every number on every slide against results/full_scale_evaluation_report.json
6. figure QA checklist §4.3      → all boxes ticked
7. slide count                   → 6 (or 5 for single-stream)
```

A defense that fails any item is not ready; the failing item is fixed, re-rehearsed, and re-verified before the next attempt.

---

## References

1. Alley, M. (2013). *The Craft of Scientific Presentations: Critical Steps to Succeed and Critical Errors to Avoid* (2nd ed.). Springer.
2. Alley, M. "How to Create an Assertion–Evidence Presentation." Penn State. (assertion-evidence.com)
3. Garner, J., & Alley, M. (2013). "How the Design of Presentation Slides Affects Audience Comprehension: A Case for the Assertion-Evidence Approach." *International Journal of Engineering Education*. (Verified via OpenAlex, 41 citations.)
4. Doumont, J.-L. (2009). *Trees, Maps, and Theorems: Effective Communication for Rational Minds*. Principiae. — incl. official summary "Effective oral presentations" (principiae.be/pdfs/TM&Th-3.0-summary.pdf) and "Creating slides: checklist" (TM&Th-3.3-checklist.pdf).
5. Mayer, R. E., & Fiorella, C. "Principles for Reducing Extraneous Processing in Multimedia Learning: Coherence, Signaling, Redundancy, Spatial Contiguity, and Temporal Contiguity." *The Cambridge Handbook of Multimedia Learning*.
6. Cleveland, W. S., & McGill, R. (1984). "Graphical Perception: Theory, Experimentation, and Application to the Development of Graphical Methods." *Journal of the American Statistical Association, 79*(386), 531–542.
7. Project ground truth: `results/full_scale_evaluation_report.json`, `papers/ai4015_agentic/paper_agentic.tex`, `papers/cs3001_cnet/paper_cnet.tex` (RouteAegis, Fall 2026, FAST-NUCES).
