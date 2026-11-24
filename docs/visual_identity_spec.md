# SieveBGP — Unified Visual Identity & Poster/Standee Architectural Specification

> **Target Deliverables**:
> 1. **Product 1**: A3 Landscape Academic Research Poster ($420 \times 297\text{ mm}$, aspect ratio $\sqrt{2} \approx 1.414:1$).
> 2. **Product 2**: 2.5 ft $\times$ 5 ft Vertical Roll-Up Standee ($30 \times 60\text{ in} = 762 \times 1524\text{ mm}$, aspect ratio $1:2$).
> **Author Roles**: `@author-poster`, `@author-standee`, `@fig-architect`, `@adversary`, `@coordinator`.

---

## 1. Audit of Poster Examples (`poster_examples/`)

Five real-world peer-reviewed conference artifacts were analyzed (`198813122-*.png`, `30947.png`, `32959.png`, `35211.png`, `CXR_Align_Standee_2.5x5in.pdf`).

| Example File | Venue & Aspect Ratio | Grid Structure | Key Strengths | Flaws to Avoid |
| :--- | :--- | :--- | :--- | :--- |
| **`198813122-*.png`** (NLNet) | IEEE MMSP 2022<br>5:3 (~1.67:1) | 3-column symmetric (24% / 50% / 26%) | Center stage dedicated to large GNN architecture; clear numbered bullets with bold red leading phrases. | Dense bottom tables with microscopic font unreadable from >1.5m; cramped vertical margins. |
| **`30947.png`** (ProS) | CVPR 2024<br>16:9 (1.78:1) | Asymmetric 2-tier card grid (Left 27% col; Right 73% spanning Methodology + Experiments) | Dark navy card header bars (`#0F4471`); crisp white canvas; clean geometric bullet glyphs (`➤`); prominent 4-code QR strip. | High visual weight on top header; slightly tight horizontal gutters between tables. |
| **`32959.png`** (CXR-Align Poster) | CVPR 2025<br>2:1 Panoramic | 3-column asymmetric (Left 28%, Center/Right top 72% Methodology, Center bottom 48% Experiments, Right bottom 24% Future/QR) | Superb visual hierarchy; mathematical formulation split into 4 numbered cards; bold keyword highlights in crimson. | Multiple tables compress font size in experimental section. |
| **`CXR_Align_Standee_2.5x5in.pdf`** | CVPR 2025<br>1:2 Vertical (Standee) | 1-column vertical stack (Header + 6 stacked cards) | **Direct sister to `32959.png`**. Radical reduction in text density (~140 words total!); massive hero metric card ("34.4 vs 23.3") taking 15% vertical height. | None; this is the gold standard for transforming a 2:1 paper into a 1:2 standee. |
| **`35211.png`** (PosterO) | CVPR 2025<br>2:1 Panoramic | 4-quadrant layout with Roman numerals (I, II, III, IV) | Peking Crimson header pills (`#8B1B1B`); clean section modularity; bold inline lead-ins (`Problem:`, `Goal:`). | Heavy borders in some subfigures reduce whitespace. |

### Architectural Invariants Extracted:
1. **The Dual-Format Translation Rule**: A standee is **not** a scaled-down poster; it is a **vertical billboard** designed for a 10-second glance from 3–5 meters. While the landscape poster carries the full technical narrative (~600–800 words, 3 columns, detailed architecture + tables), the standee strips away dense tables and isolates **one hero architecture diagram**, **four clean focal points**, and $\le 180$ words.
2. **Card Geometry & Alignment**: Card containers must feature solid header bars or pill badges with crisp white titles, a 1pt subtle border (`#E2E8F0`), 4–8pt rounded corners, and uniform internal padding (10pt on A3, 30pt on Standee). Heights across parallel columns must be visually balanced with zero ragged bottoms.
3. **Information Density & Chunking**: Zero unchunked paragraphs. All explanations must be formatted as bold-lead bullet points or numbered operational steps (e.g., **Step 1: Fast Hashing**, **Step 2: Policy Invariants**, **Step 3: Conformal Gate**).

---

## 2. Academic Rigor, Literature Synthesis & Zero-Slop Rules

### 2.1 Theoretical Frameworks & Rigorous Language
- **Edward Tufte's Data-Ink Ratio**: Maximize $\frac{\text{Data-Ink}}{\text{Total Ink}}$. Erase non-data ink (eliminate decorative 3D shading, artificial gradients, and heavy gridlines). Let negative space separate content. Use thin muted axis lines (`#CBD5E1`) and direct data labels.
- **Mike Morrison's Generation 2 BetterPoster**:
  - *The Hook*: Prominent headline finding readable from 10 feet.
  - *The Three Tiers*: 10-second passerby (hero metrics + title), 2-minute scanner (system pipeline diagram), 10-minute reader (method details & empirical tables).
  - *The Ammo Bar*: Dense ablation statistics consolidated in a neat corner/bottom evidence card.
- **Rigorous Academic Terminology Mandatory**:
  - ❌ BANNED: Informal colloquialisms like arbitrary heuristics, ad-hoc score boosts, "bulletproof", "secret sauce".
  - ✅ MANDATORY: "Distribution-Free Conformal Guarantees", "Tukey-Quarantined Calibration", "Scale-Free Non-Conformity Scoring", "Bounded False-Discovery Rate ($q \le \alpha$)".

### 2.2 Strict Anti-"AI Slop" Banned Elements
- 🚫 **Banned Buzzwords**: "Revolutionary", "game-changing", "seamless", "synergy", "next-gen AI", "paradigm-shifting", "holistic".
- 🚫 **Banned Graphics**: Floating glossy 3D icons, glowing circuit boards, generic robot hands, isometric clip-art. Only clean 2D vector diagrams (TikZ / SVG), formal math, and clean matplotlib/seaborn charts.
- 🚫 **Banned Typography & Layout Smells**:
  - Overlapping text boxes or unpadded math equations overflowing containers.
  - Font sizes below 9pt on A3 or below 24pt on Standee.
  - Low-contrast text (must meet WCAG AAA $\ge 7:1$).
  - Repetitive metric recitation (mentioning the exact same stat like "17,697" or "0.987" in 4 different cards is strictly forbidden; each card must have an exclusive focus).

---

## 3. Mathematical Typography & Overflow Prevention

To prevent formula clipping and container overflow:
1. **Dedicated Display Blocks**: Never crowd complex equations into inline text lines. All primary equations must be set in centered display blocks with:
   - Top/bottom margin: `6pt` (A3) / `18pt` (Standee).
   - Dedicated background: `#F8FAFC` (Slate-50) or pure white with `0.5pt` border `#E2E8F0`.
   - Font size: `0.9em` to `0.95em` relative to body text to prevent horizontal overflow.
2. **Formula Line-Breaking Invariant**: Multi-part equations (such as the Tukey outer fence $F_{\text{out}}$ or composite RMS score $S_t$) must be broken across lines at binary operators rather than allowed to span beyond the card's inner width.
3. **Notation Consistency**:
   - $S_t \in [0, 1]$: Composite RMS non-conformity score.
   - $W_t$: Calibration sliding window of size $W$.
   - $\alpha$: Nominal significance / error budget ($\alpha = 0.01$).
   - $F_{\text{out}} = \max(q_t,\, Q_{0.75} + 3\cdot\text{IQR})$: Tukey outer fence.
   - $\mathcal{Q}_t$: Quarantine buffer isolating extreme burst anomalies.
   - $\mathrm{FDR} \le \frac{m_0}{m}\alpha \le \alpha$: Benjamini–Hochberg False Discovery Rate control.

---

## 4. Unified Visual Identity Specification

### 4.1 Color Palette (WCAG AAA Compliant)

| Palette Variable | Hex Code | Role & Application | Contrast on White |
| :--- | :--- | :--- | :--- |
| **`navy-primary`** | `#0F2744` | Main brand, poster banner, major card headers, primary titles | 15.2:1 (AAA) |
| **`navy-dark`** | `#081628` | Standee hero header background, high-contrast dark accents | 18.1:1 (AAA) |
| **`slate-body`** | `#1E293B` | Primary body text, bullet copy, axis labels | 13.1:1 (AAA) |
| **`slate-muted`** | `#475569` | Secondary subtitles, affiliations, figure captions, table headers | 7.1:1 (AAA) |
| **`card-border`** | `#E2E8F0` | Subtle card outlines, divider lines, table horizontal borders | Structural |
| **`canvas-bg`** | `#F8FAFC` | Poster canvas background (ultra-clean off-white, zero glare) | Base |
| **`card-bg`** | `#FFFFFF` | Card background fill (pure white) | Base |
| **`emerald-success`**| `#059669` | SieveBGP calibrated performance, 100% recall badges, safe state | 4.8:1 (AA+ Large) |
| **`emerald-bg`** | `#ECFDF5` | Hero metric badge background fill | Structural |
| **`ruby-alert`** | `#DC2626` | Anomaly alert, burst poisoning failure point (naive ACI), drift | 4.6:1 (AA+ Large) |
| **`ruby-bg`** | `#FEF2F2` | Failure case / alert callout background fill | Structural |
| **`amber-gate`** | `#D97706` | Alert boundary highlight, Q-ACI quarantine buffer | 3.6:1 (Accents) |
| **`amber-bg`** | `#FFFBEB` | Quarantine zone container background fill | Structural |

### 4.2 Typography Scale & Pairings
- **Font Families**:
  - Primary Sans: **Inter** or **Helvetica Neue** / **Arial** (Clean neo-grotesque, wide x-height).
  - Monospace / Keywords: **JetBrains Mono** or **Fira Code** (for `SplitMix64`, `AlertEnvelope`, `p_t <= alpha`, `Q-ACI`).
  - Mathematical Notation: **TeX Gyre Termes Math** or **Computer Modern**.

#### Product 1: A3 Landscape Poster ($420 \times 297\text{ mm} = 1190.5 \times 841.8\text{ pt}$)
- **Poster Title**: 32–36 pt Bold (`#0F2744`)
- **Authors & University**: 12–13 pt Regular / SemiBold (`#334155`)
- **Card Header**: 15–16 pt Bold / Small-Caps (White on `#0F2744` bar or `#0F2744` text)
- **Sub-Headings**: 11–12 pt Bold (`#1E293B`)
- **Body Text**: 10–11 pt Regular (Line-height 1.35, `#1E293B`) — readable at 1m.
- **Hero Metric Big Numbers**: 30–36 pt Extra-Bold (`#059669` or `#0F2744`)
- **Metric Labels / Descriptions**: 9–10 pt Semi-Bold (`#475569`)
- **Captions & Table Numbers**: 8.5–9.5 pt Regular (`#334155`)

#### Product 2: 2.5 ft $\times$ 5 ft Standee ($762 \times 1524\text{ mm} = 2160 \times 4320\text{ pt}$)
- **Standee Main Title**: 84–96 pt Bold (`#FFFFFF` on `#081628` background)
- **Authors & Affiliation**: 32–36 pt Regular (`#CBD5E1`)
- **Card Headers**: 42–48 pt Bold (`#FFFFFF` on `#0F2744` header pills)
- **Giant Hero Numbers**: 110–140 pt Extra-Bold (`#059669` and `#0F2744`) — readable from 10 meters!
- **Hero Number Sub-labels**: 28–34 pt Bold (`#1E293B`)
- **Body Bullet Text**: 26–30 pt Regular (Line-height 1.45, `#1E293B`) — readable from 3–5 meters.
- **Standee Word Budget**: **Strict maximum of 180 words total** across the entire standee!

---

## 5. Non-Redundant Narrative Partitioning & Blueprints

Every section across both deliverables has an exclusive, non-overlapping mandate:

### 5.1 Product 1: A3 Landscape Poster Partitioning ($420 \times 297\text{ mm}$)
```
+---------------------------------------------------------------------------------------------------+
|  [FAST Logo]    SieveBGP: Drift- and Burst-Resilient Inter-Domain Anomaly Gating     [QR Code]   |
|                 M. Abdullah Ali*, Muddassir Asghar* | FAST-NUCES Islamabad, Pakistan              |
+-----------------------------------+-----------------------------------+---------------------------+
| COLUMN 1 (Left: 29%, 118mm)       | COLUMN 2 (Center: 42%, 168mm)     | COLUMN 3 (Right: 29%, 118mm)
| MANDATE: The Threat & The Failure | MANDATE: The Mathematical Solution| MANDATE: Empirical Proof  |
|                                   |                                   |                           |
| [CARD 1: BGP Drift & Burst Poison]| [CARD 3: Orthogonal Architecture] | [CARD 5: Controlled Drift]|
| - Threat model: Churn & stealth   | * Redesigned Vector Pipeline *    | - Sustained 0.987 F1 under |
| - Proposition 1 (ACI Collapse):   | MRT Stream -> SplitMix64/Invars   |   covariate shift + burst |
|   Burst ingestion spikes q_t;     | -> Dual-Branch Q-ACI Gate         | - Comparison bar chart    |
|   recall drops to 3.4%.           | -> Zero-Fatigue Alert Boundary    | - Benjamini-Hochberg FDR  |
|                                   |                                   |                           |
| [CARD 2: Invariant Synthesis]     | [CARD 4: Quarantined ACI (Q-ACI)] | [CARD 6: Real Incidents]  |
| - SplitMix64 harmonic projection  | - Tukey outer fence F_out         | - 100% Route 53 & MainOne |
| - CAIDA Gao-Rexford commercial    | - Quarantine Buffer Q_t           | - 17.2x-31.6x recall boost|
|   valley-free invariants          | - Clean calibration window W_t    |   on Verizon/Rostelecom   |
| - Scale-free composite RMS score  | - Adaptation freeze mechanism     | - 17,697 updates/sec rate |
+-----------------------------------+-----------------------------------+---------------------------+
```

### 5.2 Product 2: Standee Vertical 4-Focal-Point Layout ($762 \times 1524\text{ mm}$)
```
+---------------------------------------------------------------+
|             FOCAL POINT 1: HIGH-IMPACT HEADLINE & HOOK        |
|                  (Height: 12 in / 305 mm)                     |
|                           SieveBGP                            |
|    Drift- and Burst-Resilient Inter-Domain Anomaly Gating     |
|         M. Abdullah Ali & Muddassir Asghar (FAST-NUCES)       |
|  * Resolves the BGP calibration dilemma: neutralizes drift    |
|    inflation and burst poisoning via distribution-free gating |
+---------------------------------------------------------------+
|             FOCAL POINT 2: ORTHOGONAL SYSTEM ARCHITECTURE     |
|                  (Height: 18 in / 457 mm)                     |
|   [ Clean Vector Diagram: MRT -> Invariants -> Q-ACI Gate ]   |
|   - Zero-training SplitMix64 hashing (O(L_t))                 |
|   - CAIDA Gao-Rexford valley-free invariant validation        |
|   - Dual-branch Quarantined ACI (Clean Window vs Quarantine)  |
|   - High-fidelity alert emission strictly when p_t <= alpha   |
+---------------------------------------------------------------+
|             FOCAL POINT 3: QUAD HERO STATISTIC BADGES         |
|                  (Height: 18 in / 457 mm)                     |
|  +-----------------------------+-----------------------------+|
|  |           0.987             |          17,697             ||
|  |      F1 Under Burst         |      Updates / Sec          ||
|  |    (vs 0.069 Naive ACI)     |     (Single Core Latency)   ||
|  +-----------------------------+-----------------------------+|
|  |           100%              |           88.2%             ||
|  |   Real Incident Recall      |    False Alarm Reduction    ||
|  |  (Route 53, Google/MainOne) |  (95.98% Churn Suppressed)  ||
|  +-----------------------------+-----------------------------+|
+---------------------------------------------------------------+
|             FOCAL POINT 4: CASE STUDY SUMMARY & QR GATEWAY    |
|                  (Height: 12 in / 305 mm)                     |
|  - Eliminates operator fatigue: 0 false incident dispatches   |
|  - 17.2x-31.6x recall boost on Verizon & Rostelecom storms    |
|      [ High-Res Vector QR Code ]    Scan for Paper & Code     |
|      Department of Data Science, FAST-NUCES Islamabad         |
+---------------------------------------------------------------+
```

---

## 6. Implementation Guidance for Specialists
- **`@author-poster`**:
  - Enforce uniform card grid geometry: 10pt inner padding, 8pt column gutters, 12pt outer margins.
  - Dedicate display blocks for mathematics with `0.9em` sizing and zero box overflow.
  - Strictly observe narrative partitioning (Card 1: Threat/Proposition 1; Card 2: Invariants; Card 3: Architecture; Card 4: Q-ACI math; Card 5: Benchmark F1; Card 6: Real Incidents).
- **`@author-standee`**:
  - Implement the 4 distinct vertical focal points.
  - Limit total word count to $\le 180$ words.
  - Maintain massive 110–140pt numbers on the 4 hero stat callouts.
- **`@fig-architect`**:
  - Completely redraw `fig_sievebgp_architecture.tex` with clean orthogonal routes, no overlapping nodes, and properly anchored connection points.
  - Eliminate all text collisions and cramped annotations in `fig_burst_trajectory`, `fig_f1_comparison`, and `fig_real_incidents`.
- **`@adversary`**:
  - Perform visual verification using `read_file` on rendered 300 DPI PNG outputs.
  - Verify zero text overflow, zero equation clipping, no repeated metrics across cards, and zero banned terms.
