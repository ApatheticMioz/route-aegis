# Wing 1 Deep Dive (CS 3001): Understanding `cnet_engine` from Zero to Math

> **Goal of this guide:** Make the entire **CS 3001 (`cnet_engine/`)** side of RouteAegis feel completely intuitive — even if you've never seen **SplitMix64 hashing**, **Gao–Rexford valleys**, **Conformal Prediction**, or **Adaptive Conformal Inference (ACI)** before.
>
> Every section follows the same 3-part pattern:
> 1. **Plain-English Intuition** (no jargon)
> 2. **The Exact Math + A Tiny Worked Example**
> 3. **Where It Lives in Code** (exact files, classes, and constants)

---

## 1. The Big Idea in 60 Seconds

Suppose you run a border router watching **100,000+ BGP route announcements**. Almost all of them are boring normal routing churn, and a tiny fraction are real attacks (hijacks, route leaks, path poisoning).

You want a **lightweight CPU gatekeeper** that answers one question for every incoming `BGPUpdate`:

> *"How statistically weird is this route compared to normal Internet behavior — and should I wake up the expensive LLM?"*

To do that **without GPUs, without training a neural network, and without peeking at ground-truth labels**, `cnet_engine` runs a 5-stage assembly line:

```mermaid
flowchart LR
    U["1. BGPUpdate<br/>(mrt_reader.py)"] --> E["2. 128-D Vector e_t<br/>(as_embedder.py)"]
    E --> S["3. Score S_t in [0, 1]<br/>(scorer.py + gao_rexford.py)"]
    S --> Q["4. Conformal p_t + Q-ACI<br/>(adaptive_conformal.py)"]
    Q --> BH["5. Batch BH-FDR Gate<br/>(pipeline.py)"]
    BH -->|"p_t <= (k/m)*alpha"| ENV["AlertEnvelope<br/>(is_alert = True)"]
```

Let's unpack each of the 5 stages one by one.

---

## 2. Stage 1 — Reading BGP Updates & Commercial Maps (`mrt_reader.py`)

### 2.1 What is inside a `BGPUpdate`?
A BGP announcement (`update_type == "A"`) says:
- **`prefix`**: Which IP block is being advertised, e.g. `142.250.64.0/18`.
- **`as_path`**: The list of Autonomous System Numbers (ASNs) the announcement traveled through from the **origin** on the right (`as_path[-1]`) to the **collector peer** on the left (`as_path[0]`), e.g. `[3333, 1299, 15169]`.
- **`origin_as`**: The AS claiming to own that prefix (must equal `as_path[-1]` under RFC 4271).
- **`update_type`**: `"A"` (Announcement) or `"W"` (Withdrawal — withdrawals always get `score = 0.0`, `is_alert = False`).

> [!NOTE]
> **Prepending vs. Loops — A Crucial Distinction:**
> - **AS-Path Prepending (`[3333, 1299, 15169, 15169, 15169]`):** Repeating the *same* ASN back-to-back is a **completely normal** traffic-engineering trick to make a path look longer so less traffic picks it. `collapse_consecutive_prepends()` turns it into `[3333, 1299, 15169]`.
> - **Non-Contiguous Loop (`[3333, 15169, 1299, 15169]`):** An ASN appears, leaves to another AS, and then **re-appears later**. After collapsing consecutive duplicates, `len(set(collapsed)) < len(collapsed)` $\implies$ `has_non_contiguous_loop()` returns `True`! That is illegal in BGP and signals **AS-path poisoning**.

### 2.2 The Internet's Business Graph (`CAIDARelationships`)
The Internet isn't a flat graph — ASes have **business relationships** recorded in CAIDA's `as-rel2` dataset (`20261101.as-rel2.txt.bz2`: **81,623 ASNs** and **680,178 directed edges**). Every known link between `sender_as` and `receiver_as` is one of three commercial directions:

| Code | Meaning | Who Pays Whom? |
|---|---|---|
| **`c2p`** | Customer-to-Provider | `sender_as` is a **customer** paying `receiver_as` (its upstream **provider**). |
| **`p2p`** | Peer-to-Peer | Settlement-free equals exchanging traffic only for themselves and their customers. |
| **`p2c`** | Provider-to-Customer | `sender_as` is the **provider** sending a route down to its paying **customer** `receiver_as`. |
| **`unknown`** | Missing edge | Not present in CAIDA's dataset (tracked explicitly, never guessed!). |

CAIDA also lets `tier_of(asn)` classify every AS into three tiers:
- **`tier1`**: Has **0 providers**, and either $\ge 3$ peers or $\ge 50$ customers (the backbone core).
- **`transit`**: Has customers (`len(customers) > 0`).
- **`stub`**: Buys transit and has 0 customers (edge universities, companies, etc.).

**Where in code:** [`cnet_engine/telemetry/mrt_reader.py`](../../cnet_engine/telemetry/mrt_reader.py) (`stream_mrt_updates`, `CAIDARelationships`, `collapse_consecutive_prepends`, `has_non_contiguous_loop`).

---

## 3. Stage 2 — Turning an AS-Path into a 128-D Fingerprint Without a Neural Network (`as_embedder.py`)

### 3.1 Plain-English Intuition: Why Not a Neural Network?
Earlier BGP papers (like BEAM or BGPShield) train Graph Neural Networks or LLMs to turn ASNs into vectors. The catch? BEAM takes **~65 hours** to retrain when the graph changes, and requires GPUs.

`ASEmbedder` asks: *"What if we use a super-fast deterministic mathematical hash function (**SplitMix64**) to give every AS a fixed random-looking 128-dimensional fingerprint in **microseconds**, and blend in its CAIDA structural role?"*

Because of high-dimensional geometry (Johnson–Lindenstrauss / random projections):
- Two **different** ASNs get nearly orthogonal (perpendicular) 128-D vectors.
- Two paths that share **the same origin and similar hops** have vectors pointing in a **similar direction** (small distance).
- A hijack or strange detour changes the hops near the origin, swinging the vector away (large distance).

### 3.2 Exact Math (3 Steps)

#### Step A: Per-AS Vector $\mathbf{v}(a) \in \mathbb{R}^{128}$
For each ASN $a$:
1. **Identity Vector $\mathbf{v}_{\text{id}}(a)$:** Feed `(a + 1) * 0x9E3779B97F4A7C15` into `SplitMix64` to generate 128 pseudo-random bits, mapping `1 -> +1/√128` and `0 -> -1/√128` (**Rademacher vector**). Notice: same ASN always gives the exact same vector, cached in RAM!
2. **Structural Vector $\mathbf{v}_{\text{struct}}(a)$:** Quantize the AS's topology role into 4 integers:
   $$\boldsymbol{\tau}(a) = \big(\text{tier}(a),\; \lfloor\log_2(\text{deg}(a) + 1)\rfloor,\; \lfloor\log_2(|\text{providers}(a)| + 1)\rfloor,\; \lfloor\log_2(|\text{customers}(a)| + 1)\rfloor\big)$$
   Hash $\boldsymbol{\tau}(a)$ into another 128-D Rademacher vector. (So two small stub ASes share structural similarity even if their ASNs differ!)
3. **Blend & Normalize ($w_s = 0.25$):**
   $$\mathbf{v}(a) = \mathrm{norm}\!\Big(0.75\,\mathbf{v}_{\text{id}}(a) + 0.25\,\mathbf{v}_{\text{struct}}(a)\Big)$$

#### Step B: Origin-Anchored Exponential Weights
First collapse consecutive prepends: $\tilde{\mathbf{a}} = [a_1, a_2, \dots, a_L]$, where $a_L$ is the **origin AS** and $a_1$ is the **collector peer**.
We care **most** about who originates and transits near the origin, and **less** about hops near the distant collector. So hop $k \in \{1, \dots, L\}$ (at distance $d = L - k$ from the origin) gets weight:
$$w_k = \frac{e^{-0.15\,(L - k)}}{\sum_{j=1}^{L} e^{-0.15\,(L - j)}}$$

**Quick Worked Example ($L = 3$, path `[Peer, Transit, Origin]`):**
- Distances from origin: `[2, 1, 0]`
- Unnormalized weights: $e^{-0.30} = 0.7408$, $e^{-0.15} = 0.8607$, $e^{0} = 1.0000$ (sum $= 2.6015$)
- Normalized weights: **`[0.285, 0.331, 0.384]`** $\rightarrow$ Origin gets `38.4%`, middle hop `33.1%`, collector peer `28.5%`!

#### Step C: Add Commercial Edge Transition Hashes ($w_e = 0.20$)
For each hop $(a_k \to a_{k-1})$ walking from origin toward collector, look up its CAIDA edge direction $d_k \in \{\text{c2p}, \text{p2p}, \text{p2c}, \text{unknown}\}$ and hash `(sender, receiver, dir_code)` into $\mathbf{h}_{\text{edge}}$:
$$\mathbf{e}(\tilde{\mathbf{a}}) = \mathrm{norm}\!\left(\sum_{k=1}^{L} w_k \mathbf{v}(a_k) \;+\; \frac{0.20}{L - 1} \sum_{k=2}^{L} \mathbf{h}_{\text{edge}}(a_k, a_{k-1}, d_k)\right)$$

**Result:** A unit-norm vector $\mathbf{e}_t \in \mathbb{R}^{128}$ ($\|\mathbf{e}_t\|_2 = 1$) computed in $\mathcal{O}(L)$ arithmetic — zero matrix multiplies, zero GPUs!

**Where in code:** [`cnet_engine/embeddings/as_embedder.py`](../../cnet_engine/embeddings/as_embedder.py) (`ASEmbedder`, `_splitmix64`, `_hashed_dense_vector`, `embed_as`, `embed_path`, `embed_update`).

---

## 4. Stage 3 — The Gao–Rexford "No-Valleys" Rule (`gao_rexford.py`)

### 4.1 Plain-English Intuition: Follow the Money!
Why is a **route leak** detectable even when the origin AS is 100% real (so RPKI says `VALID`)?

Think about how ISPs make money:
- You only carry traffic for free if **somebody along the chain is paying you**.
- A route traveling from **Origin $\to$ Collector** can:
  1. Climb **uphill** from customers to providers (`c2p*`),
  2. Cross **at most once** laterally between equals (`p2p?`), and then
  3. Roll **downhill** from providers to customers (`p2c*`).

Once a route goes **lateral (`p2p`)** or **downhill (`p2c`)**, it is **forbidden** to climb back uphill (`c2p`) or jump to another peer (`p2p`). Why? Because that would turn a customer or peer into a free transit backbone carrying someone else's traffic without getting paid — a **"valley"**!

```mermaid
flowchart LR
    UP["Phase: uphill<br/>(c2p* allowed)"] -->|"c2p"| UP
    UP -->|"p2p"| LAT["Phase: lateral<br/>(max one p2p)"]
    UP -->|"p2c"| DOWN["Phase: downhill<br/>(p2c* only)"]
    LAT -->|"p2c"| DOWN
    LAT -->|"c2p or p2p"| VIOL["VALLEY VIOLATION!<br/>v_valley = 1.0"]
    DOWN -->|"c2p or p2p"| VIOL
    DOWN -->|"p2c"| DOWN
```

### 4.2 Exact State Machine in `validate_valley_free`
Starting at `origin = collapsed[-1]` and walking backward to `peer = collapsed[0]`:
- Start in `phase = "uphill"`.
- If `direction == "unknown"`: increment `unknown_edges` and **keep current phase** (missing CAIDA data never creates fake violations!).
- Otherwise, transition according to the diagram above. Any `p2p -> c2p`, `p2p -> p2p`, `p2c -> c2p`, or `p2c -> p2p` increments `valley_count`.
- **Strict 0-valley rule:** `v_valley = 1.0` if `valley_count >= 1`, else `0.0`.
- *(If no CAIDA graph is provided, `_tier_valley_fallback` checks tier-rank monotonicity `stub=0 < transit=1 < tier1=2`.)*

**Where in code:** [`cnet_engine/embeddings/gao_rexford.py`](../../cnet_engine/embeddings/gao_rexford.py) (`validate_valley_free`, `ValleyFreeReport`, `valley_free_violation`).

---

## 5. Stage 4 — The Non-Conformity Score $S_t \in [0, 1]$ (`scorer.py`)

### 5.1 Plain-English Intuition
Before streaming live traffic, `NonConformityScorer.fit_baseline(clean_updates)` builds an unlabeled memory bank from clean routes (e.g. `rib_baseline.json`):
- For every seen prefix $P$ (and every origin AS), it stores the **average unit-norm embedding** (**centroid** $\hat{\boldsymbol{\mu}}(P)$) and the set of **previously seen origin ASNs** $\mathcal{O}(P)$.
- Using bitwise IPv4/IPv6 masks, `_lookup_prefix_or_supernet()` also does **Longest-Prefix Match (LPM)** in $\mathcal{O}(\text{prefixlen})$: if a brand-new `/24` subprefix appears under an existing `/20` supernet, it checks the `/20`'s centroid and origins! *(That catches subprefix hijacks without ever reading RPKI ROAs!)*

Then for every incoming `BGPUpdate`, `score_components()` computes **four numbers**, each in $[0, 1]$:

| Component | Range | What It Measures | Which Attacks It Catches |
|---|---|---|---|
| **$d_{\text{shift}}$** | $[0, 1]$ | $\min\!\big(1,\; \frac{1}{2}\|\mathbf{e}_t - \hat{\boldsymbol{\mu}}(P_{\text{ref}})\|_2\big)$ (distance from historical path centroid; divided by 2 since max L2 distance between two unit vectors is $2$) | Unusual transit paths, detours, new peers |
| **$v_{\text{origin}}$** | $\{0, 1\}$ | `1.0` if `origin_as != as_path[-1]` OR `origin` is not in the baseline prefix/supernet's known origins $\mathcal{O}(P_{\text{ref}})$ | **Subprefix hijacks** & **Exact-prefix hijacks** |
| **$v_{\text{valley}}$** | $\{0, 1\}$ | `1.0` if `validate_valley_free(as_path, caida)` finds $\ge 1$ valley | **Route leaks** (even when origin is valid!) |
| **$v_{\text{loop}}$** | $\{0, 1\}$ | `1.0` if `has_non_contiguous_loop(as_path)` is True OR path contains a bogon/reserved ASN (`0`, `23456`, `65535`, `4294967295`, RFC 5398 doc ASNs) | **AS-path poisoning** |

### 5.2 Combining Them into $S_t \in [0, 1]$
$$S_t = \frac{1}{2}\sqrt{d_{\text{shift}}^2 + v_{\text{origin}}^2 + v_{\text{valley}}^2 + v_{\text{loop}}^2}$$

Why the $\frac{1}{2}$? Because each of the 4 terms is at most $1$, so $\sqrt{1^2 + 1^2 + 1^2 + 1^2} = \sqrt{4} = 2$, and dividing by $2$ guarantees **$S_t \in [0.0, 1.0]$ always**!

Look at the real measured separation on **RouteLLM-232** (`results/full_scale_evaluation_report.json`):
- **Benign TE** ($v_{\text{origin}}=v_{\text{valley}}=v_{\text{loop}}=0$, only small $d_{\text{shift}}$): **mean $S_t = 0.2324$** (highest dormant benign $= 0.2982$).
- **Route Leak** ($v_{\text{valley}}=1 \implies S_t \ge 0.50$): **mean $S_t = 0.5486$** (min $= 0.5257$).
- **Subprefix Hijack** ($v_{\text{origin}}=1$): **mean $S_t = 0.6066$** (min $= 0.5662$).
- **Exact-Prefix Hijack** ($v_{\text{origin}}=1$): **mean $S_t = 0.6092$** (min $= 0.5962$).
- **AS-Path Poisoning** ($v_{\text{loop}}=1$, often + valley): **mean $S_t = 0.7759$** (min $= 0.5529$, max $= 0.9474$).

Notice the huge **$\Delta = 0.2275$ gap** between the highest suppressed benign score (`0.2982`) and the lowest malicious score (`0.5257`)!

**Where in code:** [`cnet_engine/scoring/scorer.py`](../../cnet_engine/scoring/scorer.py) (`NonConformityScorer`, `ScoreBreakdown`, `fit_baseline`, `score_components`).

---

## 6. Stage 5 — Conformal Prediction & Why Static Thresholds Break

Now we have a score $S_t \in [0, 1]$. How do we decide whether $S_t$ is high enough to trigger an alert?

### 6.1 Plain-English Intuition: Rank Against a Clean Reference Window
Instead of guessing a magic number like *"alert if $S_t > 0.40$"*, **Conformal Prediction** keeps a sliding window $\mathcal{W}_{\text{clean}}$ of the last $N \le W$ ($W = 1000$) **clean** scores, kept sorted in memory.

When a new score $S_t$ arrives, we ask: *"What fraction of clean historical updates were at least as weird as $S_t$?"*

$$p_t = \frac{1 + \sum_{\tau \in \mathcal{W}_{\text{clean}}} \mathbb{I}(S_\tau \ge S_t)}{N + 1}$$

**Tiny Worked Example ($N = 99$, $\alpha = 0.01$):**
- Suppose our clean window has $99$ normal scores, all between $0.10$ and $0.30$.
- **Normal update ($S_t = 0.22$):** Suppose $30$ clean scores are $\ge 0.22$. Then $p_t = \frac{1 + 30}{99 + 1} = 0.31$. Since $0.31 > 0.01$, **no alert**!
- **Hijack ($S_t = 0.60$):** $0$ clean scores are $\ge 0.60$. Then $p_t = \frac{1 + 0}{99 + 1} = 0.01 \le 0.01 \implies$ **ALERT!**
- **Speed:** Because `_sorted_clean` is maintained sorted via `bisect.insort`, computing $p_t$ takes **$\mathcal{O}(\log W)$** ($\sim 10$ comparisons for $W = 1000$)!

### 6.2 Why Frozen Thresholds Break Under Real Internet Drift
Suppose you calibrate a **static cutoff** $D_{\text{thresh}} = 0.2576$ on 2024 data (`AS24482`, where benign mean score is `0.1377`).
Now fast-forward to 2025 (benign mean `0.2105`) and 2026 multi-peer traffic (benign mean `0.2271`): normal traffic naturally shifts slightly upward because peers and paths change!
- A frozen 2024 cutoff suddenly mistakes **46 normal 2026 routes** for attacks $\implies$ empirical FDR explodes from **`1.23%` $\to$ `13.04%` $\to$ `36.51%`**!

---

## 7. Stage 6 — Adaptive Conformal Inference (ACI) & The "Burst Poisoning" Trap

### 7.1 What Standard (Naive) ACI Does
To handle shifting streams, **Gibbs & Candès (NeurIPS 2021)** introduced **ACI**: treat the significance level $\alpha_t$ like a **thermostat**!
- Let $\hat{q}_t = \text{Quantile}_{1-\alpha_t}(\mathcal{W}_{\text{clean}})$ be the current threshold.
- Check if today's score exceeded it: $\text{err}_t = \mathbb{I}(S_t > \hat{q}_t) \in \{0, 1\}$.
- Update $\alpha_t$ toward target $\alpha = 0.01$ (with step size $\gamma = 0.05$, clipped to $[10^{-4}, 0.5]$):

$$\alpha_{t+1} = \mathrm{clip}\!\Big(\alpha_t + \gamma(\alpha - \text{err}_t),\; 10^{-4},\; 0.5\Big)$$

**Think of the thermostat:**
- If **too many** updates exceed $\hat{q}_t$ ($\text{err}_t = 1$), $\alpha_t$ shrinks (making $1 - \alpha_t$ higher, raising the bar slightly).
- If updates stay calmly below $\hat{q}_t$ ($\text{err}_t = 0$), $\alpha_t$ gently drifts back up.

### 7.2 Why Naive ACI Collapses During an Attack Burst!
Standard Naive ACI blindly appends **every** new score $S_t$ (even an attack!) into its sliding window $\mathcal{W}_t$.
Now imagine a **500-attack BGP hijack burst** hits the router (`S_t ≈ 0.60` for 500 steps in a row):
1. Naive ACI dumps all 500 attack scores into $\mathcal{W}_t$ (out of $W = 1000$).
2. Now **50% of the "clean" reference window is actually attacks**!
3. The 99th percentile $\hat{q}_t$ shoots up into the attack range (`~0.60`), so Naive ACI starts thinking `0.60` is **normal**!
4. Result in `results/mrt_stream_benchmark.json`: **Naive ACI's recall collapses to `4.60%`** (F1 = `0.0954`) — it goes completely blind during the attack and right after it!

---

## 8. Stage 7 — Quarantined ACI (Q-ACI): RouteAegis's Secret Sauce (`adaptive_conformal.py`)

How do you adapt to **real benign drift** while staying **100% immune to attack bursts** — **without any ground-truth labels**?

`QuarantinedAdaptiveConformalCalibrator` solves this with **three interlocking, label-free mechanisms**:

**A. Tail Quarantine + Closed-Loop Structural Admission**

```mermaid
flowchart LR
    IN["Score S_t"] --> COMP["Compute p_t, q_t, err_t<br/>Update alpha_{t+1}"]
    COMP --> QCHK{"Extreme outlier?<br/>alert/err_t=1 AND<br/>S_t > tail_ref + 0.5*IQR"}
    QCHK -->|"NO"| CLEAN["Insert into<br/>_clean_window"]
    QCHK -->|"YES"| QUAR["Isolate in<br/>_quarantine_buffer"]
    QUAR --> CL{"Closed-loop AND<br/>v_origin=v_valley=v_loop=0?"}
    CL -->|"YES (Benign shift)"| READMIT["admit_verified_benign<br/>Move to _clean_window"]
    CL -->|"NO"| STAY["Stay quarantined"]
```

**B. Bounded Moderate-Drift Promotion (Open-Loop Adaptation)**

```mermaid
flowchart LR
    OBS["Normal or mild-drift<br/>observation S_t"] --> MOD{"Bounded moderate shift?<br/>S_t - med <= 4.5*IQR<br/>S_t <= 1.85*q_tgt"}
    MOD -->|"YES"| CAND["Add to _drift_candidates<br/>(maxlen = 32)"]
    CAND --> PROM{"Coherent shift?<br/>>=3/16 exceed, >=65% shifted,<br/>cand_IQR <= 2*scale"}
    PROM -->|"YES"| DO_PROM["Trim _clean_window to max(min_samples, W/5)<br/>Promote cluster + 40-step settling + cooldown"]
```

Let's understand each of the 3 mechanisms in plain English:

### Mechanism 1: Tail Quarantine (`_quarantine_buffer`)
When `S_t` triggers an alert or exceedance **and** sits clearly above the baseline tail anchor (`val > max(q_tgt, _baseline_tail_anchor) + 0.5 * IQR`, outside settling), Q-ACI **refuses** to put `S_t` into `_clean_window`. Instead, it puts `S_t` into `_quarantine_buffer`.
- **Effect:** Even during a **500-attack burst**, `_clean_window` stays 100% unpoisoned! Every single attack (`100.0%` burst recall, `100.0%` post-probe recall) still gets caught!

### Mechanism 2: Bounded Moderate-Drift Promotion (`_maybe_promote_drift`)
Wait — what if the *real Internet* shifts slightly upward (say, a new peer causes benign scores to rise from `0.14` to `0.23`)? If we quarantined those forever, we'd get false alarms!
How does Q-ACI tell **benign covariate drift** apart from an **attack burst** without labels?
- **Attacks** jump way out into the extreme tail ($S_t \ge 0.52$, violating `<= 1.85 * q_tgt` or `<= med + 4.5 * IQR`).
- **Benign drift** forms a **tight, moderate, coherent cluster** just above the old median:
  1. `_is_moderate_drift_point`: `val - med <= 4.5 * scale` AND `val - q_tgt <= 3.0 * scale` AND (`q_tgt <= 0.05` or `val <= 1.85 * q_tgt`).
  2. At least `4` moderate drift candidates in `_drift_candidates` (deque max `32`), at least `3` exceedances in the last `16` steps, $\ge 65\%$ of recent points shifted (`> med + 1.0 * scale`), and tight cluster dispersion (`cand_iqr <= 2.0 * scale`).
- When all those hold, Q-ACI trims stale old history (`_trim_clean_recent(max(min_samples, W // 5))`), promotes the coherent cluster into `_clean_window`, sets a **40-step settling band**, and starts a **cooldown** (`max(120, W // 3)` steps).

### Mechanism 3: Closed-Loop Structural Admission (`admit_verified_benign`)
In **Closed-Loop Q-ACI** (`drift.py`), if an update crosses the alert line (`p_t <= eff_alpha`), we check its three structural invariants:
`v_origin == 0.0 and v_valley == 0.0 and v_loop == 0.0`.
If **all three** structural violations are zero (meaning it only fired due to pure embedding distance `d_shift` from a new benign peer/path!), it is safely moved out of quarantine into `_clean_window` via `admit_verified_benign(score, update_alpha=False)` (without double-stepping $\alpha_t$).
- **Effect:** Across the 2024 $\to$ 2025 $\to$ 2026 peer-regime shift, Closed-Loop Q-ACI adapts immediately across the multi-peer boundary and keeps **max FDR = `3.61%`** (vs `9.09%` open-loop and `36.51%` static cutoff)!

**Where in code:** [`cnet_engine/conformal/adaptive_conformal.py`](../../cnet_engine/conformal/adaptive_conformal.py) (`QuarantinedAdaptiveConformalCalibrator`) and [`cnet_engine/drift.py`](../../cnet_engine/drift.py).

---

## 9. Stage 8 — Benjamini–Hochberg (BH) Batch FDR Gating (`pipeline.py`)

When processing a batch of $m$ updates (`CNetPipeline.process_batch`), running $m$ independent $p_t \le \alpha$ tests can still accumulate multiple false discoveries. So `CNetPipeline` applies **Benjamini–Hochberg (1995) step-up FDR control**:

1. Compute all $m$ conformal $p$-values $p_1, \dots, p_m$.
2. Sort them smallest-to-largest: $p_{(1)} \le p_{(2)} \le \dots \le p_{(m)}$.
3. Find the **largest** rank $k^*$ that still falls under the BH line:
   $$k^* = \max\!\left\{ k \in \{1, \dots, m\} \;:\; p_{(k)} \le \frac{k}{m}\,\alpha \right\}$$
4. Set `is_alert = True` for every update with rank $\le k^*$, and `is_alert = False` for all others!
5. Package every result into an `AlertEnvelope` (`core/schema.py`) — the **sole** object allowed to cross into Wing 2.

On **RouteLLM-232** ($m = 232$, $\alpha = 0.01$):
- BH finds $k^* = 176$ (effective cutoff $\frac{176}{232} \times 0.01 = 0.007586$).
- It alerts on **176** updates (`172/172` malicious = **100.0% recall**, plus `4` benign multi-origin edge cases) and holds **56/60** benign updates dormant (**93.33% suppression**, empirical FDR = **0.0227**).

**Where in code:** [`cnet_engine/pipeline.py`](../../cnet_engine/pipeline.py) (`CNetPipeline.process`, `CNetPipeline.process_batch`, `benjamini_hochberg`).

---

## 10. Every CNet Experiment & Result Decoded

All numbers below come directly from [`results/mrt_stream_benchmark.json`](../../results/mrt_stream_benchmark.json) and [`results/full_scale_evaluation_report.json`](../../results/full_scale_evaluation_report.json):

| Benchmark | What Was Tested | Winner & Numbers | Why It Matters |
|---|---|---|---|
| **RouteLLM-232 Gate** (`α=0.01`, `W=1000`) | 172 attacks + 60 benign TE | **Q-ACI + BH:** `TP=172, FP=4, TN=56, FN=0`, `100.0%` recall, `0.0227` FDR | Zero missed attacks; saves `24.14%` downstream LLM tokens |
| **Multi-Epoch Drift** (`2024->2025->2026`, `2,400` steps) | Real `rrc00` + contemporaneous CAIDA, `10%` attacks | **Closed-Loop Q-ACI:** max FDR `3.61%` (`0.9816` F1) vs **Static Cutoff:** `36.51%` FDR (`0.7767` F1) | Proves static thresholds break under real BGP drift; Q-ACI holds |
| **500-Attack Burst Quarantine** (`1,550` steps) | 500 benign $\to$ 500 attack burst $\to$ 500 benign $\to$ 50 probes | **Q-ACI:** `100.0%` burst & probe recall (`0.9883` F1) vs **Naive ACI:** `4.60%` burst recall (`0.0954` F1) | Proves tail quarantine prevents adversarial window poisoning |
| **Combined Peer Drift + 500-Burst** (`2,050` steps) | `AS24482` $\to$ multi-peer `rrc00` + 500-burst + probes | **Closed-Loop Q-ACI:** `0.9795` F1 (`1.80%` drift FPR, `100%` burst recall) vs **Static:** `21.0%` FPR, **Naive ACI:** `0.1115` F1, **IForest:** `0.0286` F1 | Only Q-ACI survives **both** drift and burst together |
| **120k Continuous `rrc00` Stream** | 120,000 real 2026 `rrc00` MRT updates on 1 CPU | **49,872.4** ups parse, **7,786.4** ann/s score+calibrate, `1,853` closed-loop alerts (`1.61%`, **`98.39%` churn suppressed**) | Wire-speed CPU viability without GPUs |
| **Multi-Year CAIDA + `rrc00`** (`2021–2026`, `51,000` steps) | 5 annual epochs (`2021, 2023, 2024, 2025, 2026`) | **Q-ACI:** **`0.8550` recall** (`0.7794` F1) — highest recall across all 6 baselines (beats IForest `0.3230` & LOF `0.2610`) | Even in 2023 when `AS44393` had `89.67%` valley violations, Q-ACI keeps `77.0%` recall while IForest drops to `0.0000` F1 |

---

## 11. Quick Mental-Model Recap (Cheat Sheet)

If someone asks you *"How does the CNet wing work?"*, you can explain the whole thing in 5 sentences:
1. **`mrt_reader.py`** streams raw BGP announcements and loads CAIDA's internet business map (`c2p`, `p2p`, `p2c`).
2. **`as_embedder.py`** hashes each AS-path into a 128-D vector in $\mathcal{O}(L)$ using SplitMix64 (no neural net/GPU), weighting hops near the origin most heavily.
3. **`gao_rexford.py` & `scorer.py`** turn 4 signals — embedding shift $d_{\text{shift}}$, LPM origin mismatch $v_{\text{origin}}$, business valley violation $v_{\text{valley}}$, and non-contiguous loop/bogon $v_{\text{loop}}$ — into one bounded score $S_t \in [0, 1]$.
4. **`adaptive_conformal.py` (Q-ACI)** converts $S_t$ into a conformal $p$-value against a clean sliding window, **quarantines** extreme outliers so attack bursts can't poison the window, and **adapts** smoothly to normal Internet drift.
5. **`pipeline.py`** runs Benjamini–Hochberg FDR gating over batches and emits an `AlertEnvelope` only when $p_t \le \frac{k^*}{m}\alpha$ — keeping benign churn at **zero LLM token cost**.
