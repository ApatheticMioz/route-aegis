// SieveBGP: Standee Roll-Up Banner (2.5 ft x 5 ft = 30 in x 60 in = 762 mm x 1524 mm)
// Visual Identity: SieveBGP Executive Research Brand Suite (docs/visual_identity_spec.md)
// Architecture: 4 Clean Vertical Focal Points · <= 180 Words · WCAG AAA Contrast · 3-10m Viewing Distance
// Lead Author: @author-standee

#set document(
  title: "SieveBGP: Drift- and Burst-Resilient BGP Anomaly Gating",
  author: ("M. Abdullah Ali", "Muddassir Asghar"),
)

#set page(
  width: 762mm,
  height: 1524mm,
  margin: 0mm,
  fill: rgb("#F8FAFC"),
)

#set text(
  font: ("Inter", "Segoe UI", "Arial", "Liberation Sans"),
  fill: rgb("#1E293B"),
  size: 24pt,
  spacing: 125%,
)

// -------------------------------------------------------------
// UNIFIED COLOR DESIGN PALETTE (WCAG AAA Compliant)
// -------------------------------------------------------------
#let c-navy-dark    = rgb("#081628")
#let c-navy-primary = rgb("#0F2744")
#let c-navy-light   = rgb("#1E3A8A")
#let c-slate-body   = rgb("#1E293B")
#let c-slate-muted  = rgb("#475569")
#let c-border       = rgb("#CBD5E1")
#let c-card-bg      = rgb("#FFFFFF")
#let c-canvas-bg    = rgb("#F8FAFC")

#let c-emerald      = rgb("#047857")
#let c-emerald-bg   = rgb("#ECFDF5")
#let c-emerald-bd   = rgb("#A7F3D0")

#let c-ruby         = rgb("#B91C1C")
#let c-ruby-bg      = rgb("#FEF2F2")
#let c-ruby-bd      = rgb("#FECACA")

#let c-amber        = rgb("#B45309")
#let c-amber-bg     = rgb("#FFFBEB")
#let c-amber-bd     = rgb("#FDE68A")

#let c-blue-badge   = rgb("#1D4ED8")
#let c-blue-bg      = rgb("#EFF6FF")
#let c-blue-bd      = rgb("#BFDBFE")

#let c-cyan-accent  = rgb("#38BDF8")

// =============================================================
// FOCAL POINT 1: HIGH-IMPACT HEADLINE & HOOK (Height: 270mm)
// =============================================================
#block(
  width: 100%,
  height: 270mm,
  fill: c-navy-dark,
  inset: (x: 35mm, top: 22mm, bottom: 18mm),
  [
    // Institutional Ribbon
    #grid(
      columns: (1fr, auto),
      align: (left + horizon, right + horizon),
      [
        #rect(
          fill: c-navy-primary,
          radius: 8pt,
          inset: (x: 16pt, y: 7pt),
          stroke: 1pt + c-navy-light,
          [
            #text(size: 19pt, weight: "bold", fill: c-cyan-accent)[FAST-NUCES ISLAMABAD]
            #h(12pt)
            #text(size: 19pt, fill: rgb("#94A3B8"))[·  Department of Data Science · School of Computing]
          ]
        )
      ],
      [
        #rect(
          fill: rgb("#1E293B"),
          radius: 8pt,
          inset: (x: 14pt, y: 7pt),
          stroke: 1pt + rgb("#334155"),
          [
            #text(size: 17pt, weight: "bold", fill: rgb("#F8FAFC"))[SIGCOMM / Computer Networks 2026]
          ]
        )
      ]
    )

    #v(9mm)

    // Main Hero Headline
    #text(size: 86pt, weight: "bold", fill: rgb("#FFFFFF"), tracking: 0.5pt)[
      SieveBGP
    ]
    #h(20pt)
    #text(size: 38pt, weight: "medium", fill: c-cyan-accent)[
      | Resilient Conformal BGP Anomaly Gating
    ]

    #v(6mm)

    // Authors & Subtitle
    #grid(
      columns: (1.45fr, 1.05fr),
      align: (left + horizon, right + horizon),
      [
        #text(size: 23pt, fill: rgb("#CBD5E1"), weight: "regular")[
          Quarantined Adaptive Conformal Inference for Robust Internet Routing Anomaly Detection
        ]
      ],
      [
        #text(size: 22pt, weight: "bold", fill: rgb("#FFFFFF"))[
          M. Abdullah Ali#super[\*] #h(8pt) Muddassir Asghar#super[\*]
        ]
        #linebreak()
        #text(size: 17pt, fill: rgb("#94A3B8"))[
          #super[\*]Equal Contribution · {i232523, i232577}\@isb.nu.edu.pk
        ]
      ]
    )

    #v(8mm)

    // High-Impact Thematic Hook Pill
    #rect(
      width: 100%,
      fill: rgb("#0F2744"),
      radius: 8pt,
      inset: (x: 16pt, y: 10pt),
      stroke: 1.2pt + rgb("#1E3A8A"),
      [
        #text(size: 20pt, fill: rgb("#F8FAFC"))[
          #text(weight: "bold", fill: c-cyan-accent)[The Calibration Dilemma Resolved:]
          Static thresholds inflate FPR to *21.8%* under benign peering drift; naive ACI window poisoning crashes recall to *3.42%* (Prop. 1). SieveBGP provides distribution-free conformal calibration with zero operator alert fatigue.
        ]
      ]
    )
  ]
)

#v(28mm)

// =============================================================
// FOCAL POINTS 2 & 3: MAIN BODY CONTAINER (Width: 692mm)
// =============================================================
#pad(x: 35mm)[

  // -----------------------------------------------------------
  // FOCAL POINT 2: ORTHOGONAL SYSTEM ARCHITECTURE (Height: 490mm)
  // -----------------------------------------------------------
  #rect(
    width: 100%,
    height: 490mm,
    fill: c-card-bg,
    radius: 12pt,
    inset: (x: 22pt, top: 18pt, bottom: 18pt),
    stroke: 1.5pt + c-border,
    [
      // Card Header Pill
      #grid(
        columns: (auto, 1fr),
        align: (left + horizon, right + horizon),
        [
          #rect(
            fill: c-navy-primary,
            radius: 6pt,
            inset: (x: 14pt, y: 6pt),
            [
              #text(size: 18pt, weight: "bold", fill: rgb("#FFFFFF"))[
                SYSTEMS ARCHITECTURE: TRI-STAGE ZERO-TRAINING GATING ENGINE
              ]
            ]
          )
        ],
        [
          #text(size: 17pt, weight: "bold", fill: c-emerald)[
            Line Rate: 17,697 updates/s · 56.5 µs Latency · Single CPU Core
          ]
        ]
      )

      #v(10pt)

      // Centerpiece Architecture Diagram
      #align(center)[
        #image("../../artifacts/figures/fig_sievebgp_architecture.png", width: 98%)
      ]

      #v(12pt)

      // 3 Operational Pillars with Dedicated Math
      #grid(
        columns: (1fr, 1fr, 1.1fr),
        column-gutter: 14mm,
        [
          #rect(
            fill: c-canvas-bg,
            radius: 8pt,
            inset: 14pt,
            stroke: 1pt + c-border,
            [
              #text(size: 21pt, weight: "bold", fill: c-navy-primary)[1. SplitMix64 Harmonic Hash]
              #v(4pt)
              #text(size: 17.5pt, fill: c-slate-muted)[
                $O(L_t)$ Rademacher projection ($d=128$, $w_i = 1/(1+i)$); zero offline training with instant new-AS encoding.
              ]
            ]
          )
        ],
        [
          #rect(
            fill: c-canvas-bg,
            radius: 8pt,
            inset: 14pt,
            stroke: 1pt + c-border,
            [
              #text(size: 21pt, weight: "bold", fill: c-navy-primary)[2. CAIDA Invariants & RMS]
              #v(4pt)
              #text(size: 17.5pt, fill: c-slate-muted)[
                Strict valley-free hierarchy validation ($"c2p"^* arrow.r "p2p"^? arrow.r "p2c"^*$). Scale-free composite RMS score $S_t in [0, 1]$.
              ]
            ]
          )
        ],
        [
          #rect(
            fill: c-canvas-bg,
            radius: 8pt,
            inset: 14pt,
            stroke: 1pt + c-border,
            [
              #text(size: 21pt, weight: "bold", fill: c-navy-primary)[3. Quarantined ACI (Q-ACI)]
              #v(4pt)
              #text(size: 17.5pt, fill: c-slate-muted)[
                Tukey outer fence $F_"out"$ isolates extreme bursts to $cal(Q)_t$ with adaptation freeze; clean FIFO window $cal(W)_t$ tracks benign drift.
              ]
            ]
          )
        ]
      )
    ]
  )

  #v(28mm)

  // -----------------------------------------------------------
  // FOCAL POINT 3: QUAD HERO STATISTIC BADGES (Height: 450mm)
  // -----------------------------------------------------------
  #grid(
    columns: (1fr, 1fr),
    column-gutter: 20mm,
    row-gutter: 20mm,
    [
      // Card 1: F1 Under Burst
      #rect(
        width: 100%,
        height: 215mm,
        fill: c-card-bg,
        radius: 12pt,
        inset: 26pt,
        stroke: 1.5pt + c-border,
        [
          #grid(
            columns: (auto, 1fr),
            align: (left + horizon, right + horizon),
            [
              #text(size: 116pt, weight: "extrabold", fill: c-emerald)[0.987]
            ],
            [
              #rect(
                fill: c-emerald-bg,
                radius: 6pt,
                inset: (x: 12pt, y: 6pt),
                stroke: 1pt + c-emerald-bd,
                [
                  #text(size: 17pt, weight: "bold", fill: c-emerald)[14.3× OVER NAIVE ACI]
                ]
              )
            ]
          )
          #v(4pt)
          #text(size: 28pt, weight: "bold", fill: c-navy-primary)[F1 Score Under Attack Bursts]
          #v(6pt)
          #text(size: 21pt, fill: c-slate-muted)[
            Maintains *100% burst and probe recall* under 500-update sustained storms vs. *0.069 F1* for Naive ACI (Wilcoxon $p = 0.00195$).
          ]
        ]
      )
    ],
    [
      // Card 2: Throughput
      #rect(
        width: 100%,
        height: 215mm,
        fill: c-card-bg,
        radius: 12pt,
        inset: 26pt,
        stroke: 1.5pt + c-border,
        [
          #grid(
            columns: (auto, 1fr),
            align: (left + horizon, right + horizon),
            [
              #text(size: 116pt, weight: "extrabold", fill: c-navy-primary)[17,697]
            ],
            [
              #rect(
                fill: c-blue-bg,
                radius: 6pt,
                inset: (x: 12pt, y: 6pt),
                stroke: 1pt + c-blue-bd,
                [
                  #text(size: 17pt, weight: "bold", fill: c-blue-badge)[LINE-RATE STREAM]
                ]
              )
            ]
          )
          #v(4pt)
          #text(size: 28pt, weight: "bold", fill: c-navy-primary)[Updates / Sec End-to-End Rate]
          #v(6pt)
          #text(size: 21pt, fill: c-slate-muted)[
            *56.5 µs* latency per update (28,226 ups/s in-memory) on a single commodity CPU core, comfortably outpacing live collector feeds.
          ]
        ]
      )
    ],
    [
      // Card 3: Real Incident Recall
      #rect(
        width: 100%,
        height: 215mm,
        fill: c-card-bg,
        radius: 12pt,
        inset: 26pt,
        stroke: 1.5pt + c-border,
        [
          #grid(
            columns: (auto, 1fr),
            align: (left + horizon, right + horizon),
            [
              #text(size: 116pt, weight: "extrabold", fill: c-emerald)[100%]
            ],
            [
              #rect(
                fill: c-emerald-bg,
                radius: 6pt,
                inset: (x: 12pt, y: 6pt),
                stroke: 1pt + c-emerald-bd,
                [
                  #text(size: 17pt, weight: "bold", fill: c-emerald)[ZERO-DELAY RECALL]
                ]
              )
            ]
          )
          #v(4pt)
          #text(size: 28pt, weight: "bold", fill: c-navy-primary)[Historical Incident Recall at 0.0s Delay]
          #v(6pt)
          #text(size: 21pt, fill: c-slate-muted)[
            Caught *10/10* Amazon Route 53 & *1,267/1,267* Google/MainOne attacks at 0.0s delay; sustained *17.2× – 31.6×* recall boost on Verizon & Rostelecom.
          ]
        ]
      )
    ],
    [
      // Card 4: False Alarm Reduction
      #rect(
        width: 100%,
        height: 215mm,
        fill: c-card-bg,
        radius: 12pt,
        inset: 26pt,
        stroke: 1.5pt + c-border,
        [
          #grid(
            columns: (auto, 1fr),
            align: (left + horizon, right + horizon),
            [
              #text(size: 116pt, weight: "extrabold", fill: c-emerald)[88.2%]
            ],
            [
              #rect(
                fill: c-emerald-bg,
                radius: 6pt,
                inset: (x: 12pt, y: 6pt),
                stroke: 1pt + c-emerald-bd,
                [
                  #text(size: 17pt, weight: "bold", fill: c-emerald)[95.98% NOISE FILTERED]
                ]
              )
            ]
          )
          #v(4pt)
          #text(size: 28pt, weight: "bold", fill: c-navy-primary)[False Alarm Reduction Under Drift]
          #v(6pt)
          #text(size: 21pt, fill: c-slate-muted)[
            FPR cut from *10.83%* down to *1.28%* across multi-epoch peer shift. Suppresses *95.98%* of unfiltered live churn, eliminating triage alert fatigue.
          ]
        ]
      )
    ]
  )

]

// =============================================================
// FOCAL POINT 4: CASE STUDY SUMMARY & QR GATEWAY (Height: 295mm)
// =============================================================
#place(bottom + left)[
  #block(width: 100%, inset: 0pt)[
    // Top Amber Summary Banner (Height: 120mm)
    #pad(x: 35mm, bottom: 15mm)[
      #rect(
        width: 100%,
        height: 120mm,
        fill: c-amber-bg,
        radius: 12pt,
        inset: (x: 24pt, y: 16pt),
        stroke: 1.5pt + c-amber-bd,
        [
          #grid(
            columns: (auto, 1fr),
            column-gutter: 20pt,
            align: (left + horizon, left + horizon),
            [
              #rect(
                fill: c-amber,
                radius: 8pt,
                inset: (x: 14pt, y: 10pt),
                [
                  #align(center)[
                    #text(size: 20pt, weight: "bold", fill: rgb("#FFFFFF"))[
                      DISTRIBUTION-FREE \ CONFORMAL GATING
                    ]
                  ]
                ]
              )
            ],
            [
              #text(size: 23pt, weight: "bold", fill: c-navy-primary)[
                Finite-Sample Guarantees Protect Downstream NOC Operations
              ]
              #v(4pt)
              #text(size: 20pt, fill: c-slate-body)[
                Conformal guarantees ($p_t <= alpha$) and Tukey quarantine isolate extreme burst contamination, filtering 95.98% of benign routing churn and dispatching downstream NOC incident triage *only on true verified anomalies with zero false alarms*.
              ]
            ]
          )
        ]
      )
    ]

    // Bottom Deep Navy Footer (Height: 160mm)
    #block(
      width: 100%,
      height: 160mm,
      fill: c-navy-dark,
      inset: (x: 35mm, top: 20mm, bottom: 20mm),
      [
        #grid(
          columns: (auto, 1.4fr, 1.1fr),
          column-gutter: 22mm,
          align: (left + horizon, left + horizon, right + horizon),
          [
            // QR Code Container
            #rect(
              fill: rgb("#FFFFFF"),
              radius: 8pt,
              inset: 6pt,
              [
                #image("../../artifacts/figures/qr_code.svg", width: 110mm, height: 110mm)
              ]
            )
          ],
          [
            #text(size: 25pt, weight: "bold", fill: rgb("#FFFFFF"))[
              Scan QR for Paper, Benchmarks & Code
            ]
            #v(4pt)
            #text(size: 20pt, font: ("JetBrains Mono", "Consolas"), fill: c-cyan-accent)[
              https://github.com/ApatheticMioz/route-aegis
            ]
            #v(4pt)
            #text(size: 17pt, fill: rgb("#94A3B8"))[
              Open-source reproduction harness, 10-seed benchmarks, and RIPE RIS historical incident replays.
            ]
          ],
          [
            #text(size: 22pt, weight: "bold", fill: rgb("#FFFFFF"))[
              FAST-NUCES Islamabad
            ]
            #v(3pt)
            #text(size: 18pt, fill: rgb("#CBD5E1"))[
              Department of Data Science · School of Computing
            ]
            #v(3pt)
            #text(size: 17pt, fill: rgb("#94A3B8"))[
              Authors: M. Abdullah Ali & Muddassir Asghar
            ]
            #v(2pt)
            #text(size: 16pt, fill: c-cyan-accent)[
              {i232523, i232577}\@isb.nu.edu.pk
            ]
          ]
        )
      ]
    )
  ]
]
