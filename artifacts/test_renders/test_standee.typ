
#set page(
  width: 762mm,
  height: 1524mm,
  margin: (x: 30mm, y: 40mm),
  fill: rgb("#090d16"),
)
#set text(font: "Segoe UI", fill: rgb("#f1f5f9"), size: 36pt)

#align(center)[
  #text(size: 64pt, weight: "bold", fill: rgb("#38bdf8"))[SieveBGP]
  #v(10mm)
  #text(size: 42pt, fill: rgb("#94a3b8"))[Resilient Conformal BGP Anomaly Gating]
]

#v(20mm)

#rect(
  width: 100%,
  fill: rgb("#131c2e"),
  radius: 16pt,
  inset: 30pt,
  stroke: 2pt + rgb("#1e293b"),
  [
    #text(size: 48pt, weight: "bold", fill: rgb("#38bdf8"))[17,697 updates/s Throughput]
    #v(10mm)
    Zero-training SplitMix64 hashing with CAIDA Gao-Rexford commercial hierarchy invariants.
  ]
)
