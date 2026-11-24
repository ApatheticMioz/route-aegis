// SieveBGP: A3 Research Poster (420 x 297 mm, Landscape)
// Lead Author: @author-poster (SieveBGP Research Team)
// Based on: Springer submission (papers/cs3001_cnet/springer_submission/sievebgp_paper.tex)
// Standards: docs/visual_identity_spec.md, Tufte Data-Ink, Morrison BetterPoster Gen 2

#set document(
  title: "SieveBGP: Drift- and Burst-Resilient Inter-Domain Anomaly Gating via Quarantined Adaptive Conformal Inference",
  author: ("M. Abdullah Ali", "Muddassir Asghar"),
)

#set page(
  paper: "a3",
  flipped: true,
  margin: (x: 8mm, top: 6mm, bottom: 6mm),
  fill: rgb("#F8FAFC"), // Ultra-clean canvas off-white
)

#set text(
  font: ("Segoe UI", "Inter", "Arial", "Liberation Sans"),
  fill: rgb("#1E293B"), // Slate-body
  size: 7.6pt,
  spacing: 106%,
)

// Brand Color Palette (WCAG AAA Compliant)
#let c-navy-primary = rgb("#0F2744")
#let c-navy-dark    = rgb("#081628")
#let c-navy-light   = rgb("#1E3A8A")
#let c-slate-body   = rgb("#1E293B")
#let c-slate-muted  = rgb("#475569")
#let c-slate-light  = rgb("#64748B")
#let c-card-border  = rgb("#CBD5E1")
#let c-card-bg      = rgb("#FFFFFF")
#let c-emerald-text = rgb("#047857")
#let c-emerald-bg   = rgb("#ECFDF5")
#let c-emerald-bord = rgb("#A7F3D0")
#let c-ruby-text    = rgb("#B91C1C")
#let c-ruby-bg      = rgb("#FEF2F2")
#let c-ruby-bord    = rgb("#FECACA")
#let c-amber-text   = rgb("#B45309")
#let c-amber-bg     = rgb("#FFFBEB")
#let c-amber-bord   = rgb("#FDE68A")
#let c-blue-text    = rgb("#1D4ED8")
#let c-blue-bg      = rgb("#EFF6FF")
#let c-blue-bord    = rgb("#BFDBFE")

// Card container helper with header bar
#let poster-card(
  title: "",
  tag: "",
  header-bg: c-navy-primary,
  border-color: c-card-border,
  body
) = {
  rect(
    width: 100%,
    radius: 3.5pt,
    inset: 0pt,
    stroke: 0.75pt + border-color,
    fill: c-card-bg,
    [
      #if title != "" [
        #rect(
          width: 100%,
          fill: header-bg,
          inset: (x: 6pt, y: 2.5pt),
          radius: (top: 2.75pt, bottom: 0pt),
          stroke: none,
          [
            #grid(
              columns: (1fr, auto),
              align: (left + horizon, right + horizon),
              text(weight: "bold", size: 8.5pt, fill: rgb("#FFFFFF"))[#title],
              if tag != "" [
                #rect(
                  fill: rgb("#FFFFFF").transparentize(85%),
                  radius: 2pt,
                  inset: (x: 3.5pt, y: 1.2pt),
                  stroke: none,
                  text(size: 6.2pt, weight: "bold", fill: rgb("#FFFFFF"))[#tag]
                )
              ]
            )
          ]
        )
      ]
      #pad(x: 5.2pt, top: 3.2pt, bottom: 3.2pt)[
        #body
      ]
    ]
  )
}

// Hero Stat Callout Card
#let hero-badge(num, label, sublabel: "", text-color: c-emerald-text, bg-color: c-emerald-bg, border-color: c-emerald-bord) = {
  rect(
    width: 100%,
    radius: 3.5pt,
    inset: (x: 4pt, y: 2.2pt),
    fill: bg-color,
    stroke: 0.75pt + border-color,
    [
      #align(center)[
        #text(size: 13pt, weight: "extrabold", fill: text-color)[#num]
        #v(-6pt)
        #text(size: 6.6pt, weight: "bold", fill: c-navy-primary)[#label]
        #if sublabel != "" [
          #v(-4pt)
          #text(size: 5.6pt, fill: c-slate-muted)[#sublabel]
        ]
      ]
    ]
  )
}

// Dedicated math display box helper
#let math-box(body, bg: rgb("#F8FAFC"), border: c-card-border) = {
  align(center)[
    #rect(
      fill: bg,
      stroke: 0.5pt + border,
      radius: 2.5pt,
      inset: (x: 5pt, y: 2pt),
      [#text(size: 7pt)[#body]]
    )
  ]
}

// =====================================================================
// 1. TOP HEADER BANNER
// =====================================================================
#rect(
  width: 100%,
  fill: c-navy-primary,
  radius: 4.5pt,
  inset: (x: 10pt, y: 4.8pt),
  stroke: none,
  [
    #grid(
      columns: (auto, 1fr, auto),
      column-gutter: 12pt,
      align: (left + horizon, center + horizon, right + horizon),
      // Left: University Badge
      [
        #rect(
          fill: rgb("#FFFFFF").transparentize(90%),
          stroke: 0.5pt + rgb("#FFFFFF").transparentize(70%),
          radius: 3pt,
          inset: (x: 5pt, y: 3pt),
          [
            #text(size: 7.5pt, weight: "bold", fill: rgb("#FFFFFF"))[FAST-NUCES]\
            #text(size: 6.2pt, fill: rgb("#93C5FD"))[Dept. Data Science]\
            #text(size: 6.2pt, fill: rgb("#E2E8F0"))[Computer Networks]
          ]
        )
      ],
      // Center: Title & Authors
      [
        #text(size: 15.5pt, weight: "extrabold", fill: rgb("#FFFFFF"))[
          SieveBGP: Drift- and Burst-Resilient BGP Anomaly Gating
        ]\
        #v(-3.5pt)
        #text(size: 9pt, weight: "medium", fill: rgb("#93C5FD"))[
          Quarantined Adaptive Conformal Inference for Safe, Line-Rate Inter-Domain Incident Triage
        ]\
        #v(-2.5pt)
        #text(size: 7.5pt, fill: rgb("#F1F5F9"))[
          #text(weight: "bold", fill: rgb("#FFFFFF"))[M. Abdullah Ali\*] #text(size: 7pt, fill: rgb("#93C5FD"))[(i232523\@isb.nu.edu.pk)]
          #h(8pt)
          #text(weight: "bold", fill: rgb("#FFFFFF"))[Muddassir Asghar\*] #text(size: 7pt, fill: rgb("#93C5FD"))[(i232577\@isb.nu.edu.pk)]
          #h(10pt)
          #text(style: "italic", fill: rgb("#E2E8F0"))[\*Equal Contribution | Supervisor: Faculty of Computing, FAST-NUCES Islamabad]
        ]
      ],
      // Right: Project / Venue Badge
      [
        #rect(
          fill: rgb("#FFFFFF").transparentize(90%),
          stroke: 0.5pt + rgb("#FFFFFF").transparentize(70%),
          radius: 3pt,
          inset: (x: 5pt, y: 3pt),
          [
            #text(size: 7.2pt, weight: "bold", fill: rgb("#38BDF8"))[SieveBGP Project]\
            #text(size: 6.2pt, fill: rgb("#FFFFFF"))[RIPE RIS + CAIDA]\
            #text(size: 6.2pt, fill: rgb("#CBD5E1"))[github.com/ApatheticMioz]
          ]
        )
      ]
    )
  ]
)

#v(1.4mm)

// =====================================================================
// 2. HERO STAT CALLOUT STRIP (5 Key Metrics Across Full Width)
// =====================================================================
#grid(
  columns: (1fr, 1.15fr, 1fr, 1.15fr, 1fr),
  column-gutter: 5pt,
  hero-badge("17,697 ups/s", "End-to-End Line Rate", sublabel: "56.5 µs single-core CPU latency", text-color: c-navy-primary, bg-color: rgb("#F1F5F9"), border-color: c-card-border),
  hero-badge("0.987 F1", "Combined Drift + Burst", sublabel: "100% recall vs 0.069 Naive ACI", text-color: c-emerald-text, bg-color: c-emerald-bg, border-color: c-emerald-bord),
  hero-badge("88.2% Cut", "Drift False Positive Cut", sublabel: "FPR 10.8% → 1.28% (p=0.00195)", text-color: c-blue-text, bg-color: c-blue-bg, border-color: c-blue-bord),
  hero-badge("100% Recall", "Historical Disasters", sublabel: "Route 53 & MainOne (0.0s delay)", text-color: c-emerald-text, bg-color: c-emerald-bg, border-color: c-emerald-bord),
  hero-badge("95.98%", "Noise Churn Filtered", sublabel: "Zero operator alert fatigue", text-color: c-amber-text, bg-color: c-amber-bg, border-color: c-amber-bord),
)

#v(1.4mm)

// =====================================================================
// 3. MAIN 3-COLUMN CONTENT GRID (114mm - 166mm - 114mm)
// =====================================================================
#grid(
  columns: (114mm, 166mm, 114mm),
  column-gutter: 5mm,

  // ===================================================================
  // COLUMN 1: THE BGP THREAT MODEL & THE CALIBRATION DILEMMA
  // ===================================================================
  stack(
    spacing: 4pt,

    // Card 1: Problem & Calibration Dilemma
    poster-card(
      title: "1. Problem Formulation & The Calibration Dilemma",
      tag: "MOTIVATION",
      header-bg: c-navy-primary,
      [
        - #text(weight: "bold")[BGP-4 Implicit Trust]: Inter-domain routing coordinates global reachability without cryptographic origin/path validation. RPKI Route Origin Authorization coverage is only ~56%; ASPA path verification adoption remains negligible.
        - #text(weight: "bold")[Collector Non-Stationarity]: Public collectors (RIPE RIS, RouteViews) ingest 50–500 updates/s nominal, spiking to $>50,000$ updates/s during session resets, dominated by benign churn and topology drift.
        - #text(weight: "bold", fill: c-ruby-text)[The Calibration Dilemma]:
          * *Static Threshold Inflation*: Fixed quantiles ($4sigma$, static conformal $q_{1-alpha}$) accumulate false alarms as peering graphs evolve (Epoch-2 FPR rises to *10.83%*, F1 degrades to *0.674*).
          * *Proposition 1 (Burst Poisoning of Standard ACI)*: Sliding-window Adaptive Conformal Inference (Gibbs & Candès) admits unverified attack updates into reference window $cal(W)_t$. Once $k >= ceil(alpha W)$ burst updates enter window $W$ ($k=10$ at $alpha=0.01, W=1000$):
        #math-box(
          [$k >= ceil(alpha W) ==> p_t >= frac(1+k, W+1) > alpha ==> "Burst Recall Collapses to 3.42%!"$],
          bg: c-ruby-bg,
          border: c-ruby-bord
        )
        - #text(weight: "bold")[Window Poisoning Mechanism]: Admitted attack scores push $q_t$ to $\sim 0.77$, collapsing effective error level $alpha_t$ and blinding the detector to subsequent incident updates and post-burst probes.
        #v(1pt)
        #align(center)[
          #image("figures/fig_burst_trajectory.png", width: 96%)
        ]
        #v(-3pt)
        #align(center)[
          #text(size: 6.1pt, fill: c-slate-muted)[*Fig 1*: Trajectory under 500-burst ($W=1000$): Naive ACI $q_t$ spikes to $\sim 0.77$ while SieveBGP holds flat at 100% recall.]
        ]
      ]
    ),

    // Card 2: Stage 1 Hashing & Invariants
    poster-card(
      title: "2. Stage 1: Invariant Synthesis & Scale-Free Scoring",
      tag: "FEATURE ENGINE",
      header-bg: c-navy-primary,
      [
        - #text(weight: "bold")[SplitMix64 Rademacher Projection ($O(L_t)$)]: Collapses consecutive AS-path prepends into unique forwarding spine $tilde(bold("a"))_t = (tilde(a)_1, dots, tilde(a)_m)$. Projects identity and CAIDA structural tier/degree into $d=128$ unit sphere $SS^(d-1)$ with harmonic weights:
        #math-box(
          [$w_i = frac(1, 1+i), quad bold("e")_t = frac(bold("u")_"path"(tilde(bold("a"))_t) + bold("u")_"edge"(tilde(bold("a"))_t), norm(bold("u")_"path"(tilde(bold("a"))_t) + bold("u")_"edge"(tilde(bold("a"))_t))_2) in SS^(d-1)$]
        )
        - #text(weight: "bold")[Zero-Training Latency]: Encodes unseen ASNs in $22.99$ µs with zero offline graph retraining (eliminating BEAM's 65h retraining overhead).
        - #text(weight: "bold")[CAIDA Gao-Rexford Invariants]: Enforces commercial routing valley-free rules ($"c2p"^* -> "p2p"^? -> "p2c"^*$) via serial-2 AS relationship graphs.
        - #text(weight: "bold")[Scale-Free Composite Non-Conformity Scoring]:
        #math-box(
          [$S_t = sqrt(frac(1, 4) (d_"shift"^2 + v_"origin"^2 + v_"valley"^2 + v_"loop"^2)) in [0, 1]$]
        )
        Harmonizes chordal distance $d_"shift" in [0, 1]$, origin mismatch $v_"origin"$, valley violation $v_"valley"$, and loop/bogon flag $v_"loop"$ without arbitrary heuristic weights.
      ]
    ),
  ),

  // ===================================================================
  // COLUMN 2: SYSTEMS ARCHITECTURE & QUARANTINED ACI (CENTERPIECE)
  // ===================================================================
  stack(
    spacing: 4pt,

    // Card 3: Master Architecture Pipeline
    poster-card(
      title: "3. SieveBGP Tri-Stage Zero-Training Pipeline Architecture",
      tag: "SYSTEM PIPELINE",
      header-bg: c-navy-primary,
      [
        #align(center)[
          #image("figures/fig_sievebgp_architecture.png", width: 100%)
        ]
        #v(-3pt)
        #grid(
          columns: (1fr, 1.05fr, 1.25fr, 1fr),
          column-gutter: 3pt,
          [
            #text(weight: "bold", size: 6.8pt, fill: c-navy-primary)[Zone 0: Telemetry]\
            #text(size: 6.1pt, fill: c-slate-muted)[RFC 6396 MRT live dumps + CAIDA as-rel2 graphs.]
          ],
          [
            #text(weight: "bold", size: 6.8pt, fill: c-navy-primary)[Zone 1: Scoring]\
            #text(size: 6.1pt, fill: c-slate-muted)[SplitMix64 projection + Gao-Rexford $\to$ RMS $S_t$.]
          ],
          [
            #text(weight: "bold", size: 6.8pt, fill: c-navy-primary)[Zone 2: Q-ACI Gate]\
            #text(size: 6.1pt, fill: c-slate-muted)[Tukey outer fence isolates bursts; FIFO tracks drift.]
          ],
          [
            #text(weight: "bold", size: 6.8pt, fill: c-navy-primary)[Zone 3: Alert Gate]\
            #text(size: 6.1pt, fill: c-slate-muted)[FDR control; zero-fatigue alert boundary to NOC.]
          ],
        )
      ]
    ),

    // Card 4: Stage 2 & 3 Q-ACI + FDR Control
    poster-card(
      title: "4. Stage 2 & 3: Two-Branch Quarantined ACI & Online FDR Gating",
      tag: "CORE ALGORITHM",
      header-bg: c-navy-primary,
      border-color: c-blue-bord,
      [
        - #text(weight: "bold")[Upper-Tail Octile Tukey Outer Fence]: BGP zero point mass distorts classical IQR ($Q_(0.75) - Q_(0.25) > 1.0$). We construct the robust upper spread:
        #math-box(
          [
            $s_"up"(cal(W)_t) = min(Q_(0.75) - Q_(0.25), 4(Q_(0.875) - Q_(0.75)))$\
            $F_"out"(cal(W)_t) = max(q_t, q_(1-alpha), Q_(0.75) + 3.0 dot s_"up")$
          ],
          bg: c-blue-bg,
          border: c-blue-bord
        )
        #grid(
          columns: (1fr, 1fr),
          column-gutter: 5pt,
          [
            #rect(fill: c-ruby-bg, stroke: 0.5pt + c-ruby-bord, radius: 2.5pt, inset: (x: 4.5pt, y: 3.5pt), width: 100%)[
              #text(weight: "bold", size: 7.1pt, fill: c-ruby-text)[Branch 1: Strict Quarantine]\
              - Fires if $"err"_t = 1$ and $S_t > F_"out"$.\
              - Routes $S_t$ to quarantine buffer $cal(Q)_t$.\
              - Window $cal(W)_t$ left #text(weight: "bold")[untouched].\
              - Freeze: $alpha_{t+1} = alpha_t$ if $alpha_t <= alpha$.\
              - #text(weight: "bold")[Guarantees burst invariance!]
            ]
          ],
          [
            #rect(fill: c-emerald-bg, stroke: 0.5pt + c-emerald-bord, radius: 2.5pt, inset: (x: 4.5pt, y: 3.5pt), width: 100%)[
              #text(weight: "bold", size: 7.1pt, fill: c-emerald-text)[Branch 2: Strict FIFO Admission]\
              - Nominal updates ($"err"_t = 0$) & moderate shifts ($S_t <= F_"out"$) admitted.\
              - Fixed-size FIFO $cal(W)_t$ ($W=500/1000$).\
              - Two-sided ACI: $alpha_{t+1} = "clip"(alpha_t + gamma(alpha - "err"_t))$.\
              - #text(weight: "bold")[Tracks benign shifts bidirectionally.]
            ]
          ]
        )
        - #text(weight: "bold")[Proposition 2 (Critical Verifier Contamination Limit)]: For external verifier false-negative leak rate $eta$, expected leaked scores equal upper $alpha$-tail window capacity at:
        #math-box(
          [$eta_"crit" = frac(alpha W, N_"burst") = frac(0.01 times 1000, 500) = 0.02$],
          bg: rgb("#F1F5F9")
        )
        Preserves F1 $>0.94$ for $eta <= 0.02$; exhibits sharp phase transition for $eta > 0.05$.
        - #text(weight: "bold")[Stage 3: Online Benjamini-Hochberg (BH) Gating]: Step-up rejection at $k^* = max({k mid(|) p_((k)) <= frac(k, m) alpha})$ bounds empirical FDR. Nominal traffic (*95.98%* of unfiltered live stream) remains strictly dormant, protecting operator queues from alert fatigue.
      ]
    ),

    // Card 4b: Theoretical Guarantees & Operational Impact
    poster-card(
      title: "5. Theoretical Guarantees & Operational Synthesis",
      tag: "THEORETICAL RIGOR",
      header-bg: c-navy-primary,
      [
        #grid(
          columns: (1fr, 1fr),
          column-gutter: 6pt,
          [
            #text(weight: "bold", size: 7.2pt, fill: c-navy-primary)[Distribution-Free Calibration]\
            - Finite-sample conformal validity under exchangeability ($p_t <= alpha$).\
            - Reports empirical FDR and marginal coverage error $|"FPR" - alpha|$ under non-stationary BGP drift.
          ],
          [
            #text(weight: "bold", size: 7.2pt, fill: c-navy-primary)[Downstream NOC Protection]\
            - Suppresses *95.98%* of background churn on 115k live updates.\
            - Zero false dispatches on nominal traffic engineering.\
            - Open source: #text(font: ("Consolas", "Courier New"), weight: "bold")[github.com/ApatheticMioz/route-aegis]
          ]
        )
      ]
    ),
  ),

  // ===================================================================
  // COLUMN 3: EMPIRICAL BENCHMARKS & OPERATIONAL PROFILING
  // ===================================================================
  stack(
    spacing: 4pt,

    // Card 6: Combined Drift & Burst
    poster-card(
      title: "6. Benchmark Dominance: Drift + Sustained Burst",
      tag: "EVALUATION",
      header-bg: c-navy-primary,
      [
        #align(center)[
          #image("figures/fig_f1_comparison.png", width: 95%)
        ]
        #v(-3pt)
        #table(
          columns: (1.5fr, 1fr, 1fr, 1fr, 1.1fr),
          stroke: 0.35pt + c-card-border,
          fill: (col, row) => if row == 0 { rgb("#F1F5F9") } else if row >= 4 { c-emerald-bg } else { c-card-bg },
          align: (left, center, center, center, center),
          inset: 1.8pt,
          table.header(
            [*Method*], [*Drift FPR*], [*Burst Rec*], [*FDR*], [*F1 Score*]
          ),
          [Naive ACI], [1.50%], [2.86%], [42.5%], [0.0694],
          [Isolation Forest], [7.50%], [38.5%], [22.0%], [0.4867],
          [Static Conformal], [21.80%], [*100.0%*], [33.9%], [0.7959],
          [*Q-ACI (Open)*], [*1.10%*], [*100.0%*], [*2.65%*], [*0.9865*],
          [*Q-ACI (Closed)*], [*1.00%*], [*100.0%*], [*2.31%*], [*0.9883*],
        )
        #v(-2pt)
        #text(size: 6.2pt, style: "italic", fill: c-slate-muted)[Paired Wilcoxon signed-rank test vs baselines: p = 0.00195 (10 random seeds).]
      ]
    ),

    // Card 7: Historical Incidents & Profiling
    poster-card(
      title: "7. Historical Disaster Replay & Line-Rate Profiling",
      tag: "INCIDENTS & SPEED",
      header-bg: c-navy-primary,
      [
        #align(center)[
          #image("figures/fig_real_incidents.png", width: 95%)
        ]
        #v(-3pt)
        #table(
          columns: (1.7fr, 1fr, 1.1fr, 1.2fr, 1fr),
          stroke: 0.35pt + c-card-border,
          fill: (col, row) => if row == 0 { rgb("#F1F5F9") } else { c-card-bg },
          align: (left, center, center, center, center),
          inset: 1.8pt,
          table.header(
            [*Incident*], [*Attacks*], [*Q-ACI Rec*], [*Naive ACI*], [*Delay*]
          ),
          [Route 53 (2018)], [10], [*100.0%*], [10.0%], [*0.0 s*],
          [Google/MainOne], [1,267], [*100.0%*], [1.26%], [*0.0 s*],
          [Verizon/CF (2019)], [23,845], [*55.18%*], [3.20% (17×)], [*0.0 s*],
          [Rostelecom (2020)], [82,693], [*37.27%*], [1.18% (32×)], [*0.0 s*],
        )
        #v(1pt)
        #table(
          columns: (2.2fr, 1fr, 1.4fr),
          stroke: 0.35pt + c-card-border,
          fill: (col, row) => if row == 0 { rgb("#F1F5F9") } else if row == 4 { c-emerald-bg } else { c-card-bg },
          align: (left, center, center),
          inset: 1.8pt,
          table.header([*Pipeline Stage*], [*Latency*], [*Throughput*]),
          [MRT Binary Record Decode], [21.08 µs], [49,569 ups/s],
          [SplitMix64 Harmonic Hash], [22.99 µs], [43,497 ups/s],
          [CAIDA Invariant + RMS Score], [9.17 µs], [109,051 ups/s],
          [Q-ACI Two-Branch Conformal], [3.27 µs], [305,810 ups/s],
          [*Total End-to-End Pipeline*], [*56.51 µs*], [*17,697 ups/s*],
        )
        #v(1pt)
        #rect(fill: c-emerald-bg, stroke: 0.5pt + c-emerald-bord, radius: 2.5pt, inset: (x: 4.5pt, y: 2.2pt), width: 100%)[
          #text(size: 6.7pt, weight: "bold", fill: c-emerald-text)[
            Single-Core CPU: 17,697 ups/s > 35× typical collector stream rate. Instant 0.0s incident detection.
          ]
        ]
      ]
    ),
  )
)

#v(1.4mm)

// =====================================================================
// 4. BOTTOM METADATA FOOTER
// =====================================================================
#rect(
  width: 100%,
  fill: c-navy-primary,
  radius: 3pt,
  inset: (x: 8pt, y: 3pt),
  stroke: none,
  [
    #grid(
      columns: (1fr, auto, 1fr),
      align: (left + horizon, center + horizon, right + horizon),
      text(size: 6.4pt, fill: rgb("#93C5FD"))[
        #text(weight: "bold", fill: rgb("#FFFFFF"))[FAST-NUCES Islamabad] · Department of Data Science · Computer Networks (CS 3001) R&D
      ],
      text(size: 6.4pt, fill: rgb("#FFFFFF"), weight: "bold")[
        Statistical Calibration: Zero-Training SplitMix64 Hashing $arrow.r$ CAIDA Invariants $arrow.r$ Quarantined ACI Gate
      ],
      text(size: 6.4pt, fill: rgb("#CBD5E1"))[
        Project Artifacts: #text(weight: "bold", fill: rgb("#FFFFFF"))[github.com/ApatheticMioz/route-aegis] · RIPE RIS rrc00 & CAIDA serial-2 Datasets
      ]
    )
  ]
)
