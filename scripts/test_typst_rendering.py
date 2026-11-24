"""
Benchmark and Verification Test for Typst Rendering Pipeline
SieveBGP Research & Engineering Suite
Tests:
1. Product 1: A3 Poster (420 x 297 mm, landscape)
2. Product 2: Standee Banner (762 x 1524 mm, vertical 2.5 x 5 ft)
Both Vector PDF and 300+ DPI PNG generation.
"""

import os
import sys
import time
from pathlib import Path
import fitz  # PyMuPDF
import typst

ARTIFACTS_TEST_DIR = Path("artifacts/test_renders")
ARTIFACTS_TEST_DIR.mkdir(parents=True, exist_ok=True)

A3_TYP_CONTENT = """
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
      Noise churn induces downstream operator fatigue.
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
"""

STANDEE_TYP_CONTENT = """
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
"""

def test_rendering():
    print(f"[1] Testing Typst Python Compilation Engine (version: {typst.__version__})")
    
    # Write sample typst files
    a3_typ_path = ARTIFACTS_TEST_DIR / "test_a3_poster.typ"
    standee_typ_path = ARTIFACTS_TEST_DIR / "test_standee.typ"
    
    a3_typ_path.write_text(A3_TYP_CONTENT, encoding="utf-8")
    standee_typ_path.write_text(STANDEE_TYP_CONTENT, encoding="utf-8")
    
    # 1. Compile A3 to PDF
    t0 = time.time()
    a3_pdf_path = ARTIFACTS_TEST_DIR / "test_a3_poster.pdf"
    typst.compile(str(a3_typ_path), output=str(a3_pdf_path))
    t1 = time.time()
    print(f" -> A3 PDF compiled in {(t1-t0)*1000:.2f} ms: {a3_pdf_path} ({a3_pdf_path.stat().st_size / 1024:.1f} KB)")
    
    # 2. Compile Standee to PDF
    t0 = time.time()
    standee_pdf_path = ARTIFACTS_TEST_DIR / "test_standee.pdf"
    typst.compile(str(standee_typ_path), output=str(standee_pdf_path))
    t1 = time.time()
    print(f" -> Standee PDF compiled in {(t1-t0)*1000:.2f} ms: {standee_pdf_path} ({standee_pdf_path.stat().st_size / 1024:.1f} KB)")
    
    # Verify dimensions with PyMuPDF
    doc_a3 = fitz.open(str(a3_pdf_path))
    page_a3 = doc_a3[0]
    rect_a3 = page_a3.rect
    # 1 pt = 1/72 inch = 25.4 / 72 mm = 0.352778 mm
    w_mm_a3 = rect_a3.width * 25.4 / 72
    h_mm_a3 = rect_a3.height * 25.4 / 72
    print(f" -> A3 verified dimensions: {w_mm_a3:.1f} x {h_mm_a3:.1f} mm (Expected: 420.0 x 297.0 mm)")
    assert abs(w_mm_a3 - 420.0) < 1.0, f"A3 width mismatch: {w_mm_a3}"
    assert abs(h_mm_a3 - 297.0) < 1.0, f"A3 height mismatch: {h_mm_a3}"
    
    doc_st = fitz.open(str(standee_pdf_path))
    page_st = doc_st[0]
    rect_st = page_st.rect
    w_mm_st = rect_st.width * 25.4 / 72
    h_mm_st = rect_st.height * 25.4 / 72
    print(f" -> Standee verified dimensions: {w_mm_st:.1f} x {h_mm_st:.1f} mm (Expected: 762.0 x 1524.0 mm)")
    assert abs(w_mm_st - 762.0) < 1.0, f"Standee width mismatch: {w_mm_st}"
    assert abs(h_mm_st - 1524.0) < 1.0, f"Standee height mismatch: {h_mm_st}"
    
    # 3. Test High-Resolution 300 DPI PNG Rendering via Typst native
    t0 = time.time()
    a3_png_typst = ARTIFACTS_TEST_DIR / "test_a3_poster_300dpi_typst.png"
    typst.compile(str(a3_typ_path), output=str(a3_png_typst), format="png", ppi=300)
    t1 = time.time()
    print(f" -> A3 300 DPI PNG (via Typst native) rendered in {(t1-t0)*1000:.2f} ms: {a3_png_typst} ({a3_png_typst.stat().st_size / (1024*1024):.2f} MB)")
    
    # 4. Test High-Resolution 300 DPI PNG Rendering via PyMuPDF (fitz)
    t0 = time.time()
    a3_png_fitz = ARTIFACTS_TEST_DIR / "test_a3_poster_300dpi_fitz.png"
    pix = page_a3.get_pixmap(dpi=300)
    pix.save(str(a3_png_fitz))
    t1 = time.time()
    print(f" -> A3 300 DPI PNG (via PyMuPDF) rendered in {(t1-t0)*1000:.2f} ms: {a3_png_fitz} ({a3_png_fitz.stat().st_size / (1024*1024):.2f} MB)")
    print(f"    PyMuPDF PNG resolution: {pix.width} x {pix.height} pixels (300 DPI)")
    
    # 5. Standee High-Res PNG (Standee is 30x60 in; at 300 DPI that is 9000 x 18000 pixels!)
    # Let's test PyMuPDF 150 DPI and 300 DPI
    t0 = time.time()
    standee_png_150 = ARTIFACTS_TEST_DIR / "test_standee_150dpi.png"
    pix_st_150 = page_st.get_pixmap(dpi=150)
    pix_st_150.save(str(standee_png_150))
    t1 = time.time()
    print(f" -> Standee 150 DPI preview rendered in {(t1-t0)*1000:.2f} ms: {pix_st_150.width} x {pix_st_150.height} px")
    
    t0 = time.time()
    standee_png_300 = ARTIFACTS_TEST_DIR / "test_standee_300dpi.png"
    pix_st_300 = page_st.get_pixmap(dpi=300)
    pix_st_300.save(str(standee_png_300))
    t1 = time.time()
    print(f" -> Standee 300 DPI full print rendered in {(t1-t0)*1000:.2f} ms: {pix_st_300.width} x {pix_st_300.height} px ({standee_png_300.stat().st_size / (1024*1024):.2f} MB)")
    
    print("\n[SUCCESS] All rendering benchmarks passed with 100% precision!")

if __name__ == "__main__":
    test_rendering()
