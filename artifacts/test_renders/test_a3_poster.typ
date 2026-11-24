
#set page(
  paper: "a3",
  flipped: true,
  margin: (x: 15mm, y: 15mm),
  fill: rgb("#0f172a"),
)
#set text(font: "Segoe UI", fill: rgb("#f8fafc"), size: 18pt)

#grid(
  columns: (1fr, 1fr, 1fr),
  column-gutter: 20pt,
  row-gutter: 20pt,
  rect(
    fill: rgb("#1e293b"),
    radius: 8pt,
    inset: 16pt,
    stroke: 1pt + rgb("#334155"),
    [
      #text(weight: "bold", size: 24pt, fill: rgb("#38bdf8"))[SieveBGP Problem]
      #v(8pt)
      BGP lacks cryptographic origin and path verification.
      Noise churn consumes downstream triage tokens.
    ]
  ),
  rect(
    fill: rgb("#1e293b"),
    radius: 8pt,
    inset: 16pt,
    stroke: 1pt + rgb("#334155"),
    [
      #text(weight: "bold", size: 24pt, fill: rgb("#38bdf8"))[Method: Q-ACI]
      #v(8pt)
      Quarantined Adaptive Conformal Inference eliminates burst window poisoning.
      Maintains valid error coverage at alpha = 0.01.
    ]
  ),
  rect(
    fill: rgb("#1e293b"),
    radius: 8pt,
    inset: 16pt,
    stroke: 1pt + rgb("#334155"),
    [
      #text(weight: "bold", size: 24pt, fill: rgb("#38bdf8"))[Empirical Results]
      #v(8pt)
      *0.987 F1* under combined drift + burst.
      *17,697 updates/s* end-to-end throughput.
    ]
  )
)
