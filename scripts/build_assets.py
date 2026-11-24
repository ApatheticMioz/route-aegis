#!/usr/bin/env python3
"""
SieveBGP Visual Artifacts Build System
Compiles Typst source files to:
  - Publication-grade Vector PDF (A3: 420x297mm; Standee: 762x1524mm / 2.5x5ft)
  - Ultra-high-resolution 300 DPI PNG for print production
  - Quick-review 150 DPI PNG for rapid preview
  - Lightweight UI thumbnails (~900-1200px)
  - 300 DPI high-resolution Zone Crops for targeted visual inspection by @adversary
Enforces strict geometry validation (exact mm boundaries and single-page invariant).
"""

import argparse
import sys
import time
from pathlib import Path
import pymupdf  # PyMuPDF 1.28+
import typst

ROOT_DIR = Path(__file__).resolve().parent.parent
POSTER_SRC = ROOT_DIR / "src" / "poster" / "poster.typ"
STANDEE_SRC = ROOT_DIR / "src" / "standee" / "standee.typ"
POSTER_DIST = ROOT_DIR / "artifacts" / "poster"
STANDEE_DIST = ROOT_DIR / "artifacts" / "standee"

TARGETS = {
    "poster": {
        "name": "A3 Research Poster",
        "src": POSTER_SRC,
        "dist": POSTER_DIST,
        "pdf_name": "sievebgp_a3_poster.pdf",
        "expected_w_mm": 420.0,
        "expected_h_mm": 297.0,
        "expected_pages": 1,
        "preview_dpi": 150,
        "print_dpi": 300,
        "crops": [
            ("poster_crop_header", pymupdf.Rect(0, 0, 1190.55, 130)),
            ("poster_crop_col1_problem", pymupdf.Rect(0, 120, 385, 800)),
            ("poster_crop_col2_architecture", pymupdf.Rect(375, 120, 815, 800)),
            ("poster_crop_col3_benchmarks", pymupdf.Rect(805, 120, 1190.55, 800)),
            ("poster_crop_footer", pymupdf.Rect(0, 795, 1190.55, 841.89)),
        ],
    },
    "standee": {
        "name": "2.5x5ft Standee Roll-Up Banner",
        "src": STANDEE_SRC,
        "dist": STANDEE_DIST,
        "pdf_name": "sievebgp_standee.pdf",
        "expected_w_mm": 762.0,
        "expected_h_mm": 1524.0,
        "expected_pages": 1,
        "preview_dpi": 150,
        "print_dpi": 300,
        "crops": [
            ("standee_crop_zone1_header", pymupdf.Rect(0, 0, 2160, 560)),
            ("standee_crop_zone2_motivation", pymupdf.Rect(0, 540, 2160, 1320)),
            ("standee_crop_zone3_architecture", pymupdf.Rect(0, 1300, 2160, 2220)),
            ("standee_crop_zone4_qaci_mechanism", pymupdf.Rect(0, 2200, 2160, 2980)),
            ("standee_crop_zone5_benchmarks", pymupdf.Rect(0, 2960, 2160, 3880)),
            ("standee_crop_zone6_footer", pymupdf.Rect(0, 3860, 2160, 4320)),
        ],
    },
}

def validate_and_render_png(pdf_path: Path, config: dict):
    doc = pymupdf.open(str(pdf_path))
    num_pages = len(doc)
    if num_pages != config["expected_pages"]:
        raise ValueError(
            f"Page overflow detected in {pdf_path.name}! "
            f"Expected {config['expected_pages']} page, found {num_pages}. "
            "Content has spilled over onto additional pages."
        )
    
    page = doc[0]
    rect = page.rect
    w_mm = rect.width * 25.4 / 72.0
    h_mm = rect.height * 25.4 / 72.0
    
    w_tol = abs(w_mm - config["expected_w_mm"])
    h_tol = abs(h_mm - config["expected_h_mm"])
    if w_tol > 1.5 or h_tol > 1.5:
        raise ValueError(
            f"Dimension mismatch in {pdf_path.name}! "
            f"Measured: {w_mm:.1f} x {h_mm:.1f} mm, "
            f"Expected: {config['expected_w_mm']:.1f} x {config['expected_h_mm']:.1f} mm "
            f"(tolerance exceeded: w_diff={w_tol:.2f}mm, h_diff={h_tol:.2f}mm)"
        )
    
    # 1. Quick review PNG (150 DPI)
    preview_png_path = config["dist"] / f"{pdf_path.stem}_preview_150dpi.png"
    pix_preview = page.get_pixmap(dpi=config["preview_dpi"])
    pix_preview.save(str(preview_png_path))
    
    # 2. Print production PNG (300 DPI)
    print_png_path = config["dist"] / f"{pdf_path.stem}_print_300dpi.png"
    pix_print = page.get_pixmap(dpi=config["print_dpi"])
    pix_print.save(str(print_png_path))

    # 3. Lightweight Overview Thumbnail (~900-1200px max)
    thumb_path = config["dist"] / f"{pdf_path.stem}_thumbnail.png"
    thumb_dpi = 72 if config["expected_w_mm"] < 500 else 36
    pix_thumb = page.get_pixmap(dpi=thumb_dpi)
    pix_thumb.save(str(thumb_path))

    # 4. High-Resolution 300 DPI Crops for targeted inspection
    crops_dir = config["dist"] / "crops"
    crops_dir.mkdir(parents=True, exist_ok=True)
    generated_crops = []
    for crop_name, clip_rect in config.get("crops", []):
        # Clip clamped to page rect
        c_rect = clip_rect & rect
        crop_pix = page.get_pixmap(dpi=200 if config["expected_w_mm"] > 500 else 300, clip=c_rect)
        crop_file = crops_dir / f"{crop_name}.png"
        crop_pix.save(str(crop_file))
        generated_crops.append(crop_file)
    
    return {
        "w_mm": w_mm,
        "h_mm": h_mm,
        "pages": num_pages,
        "preview_png": preview_png_path,
        "preview_dim": (pix_preview.width, pix_preview.height),
        "print_png": print_png_path,
        "print_dim": (pix_print.width, pix_print.height),
        "thumbnail_png": thumb_path,
        "crops": generated_crops,
    }

def compile_target(key: str, config: dict):
    print(f"\n=======================================================")
    print(f"Building {config['name']} ({key})")
    print(f"=======================================================")
    
    src_file = config["src"]
    if not src_file.exists():
        print(f"[-] Source file does not exist yet: {src_file}")
        print(f"    Skipping build for {key}.")
        return False
        
    config["dist"].mkdir(parents=True, exist_ok=True)
    out_pdf = config["dist"] / config["pdf_name"]
    
    # Compile Typst to PDF
    t0 = time.time()
    try:
        typst.compile(str(src_file), output=str(out_pdf), root=str(ROOT_DIR))
    except Exception as e:
        print(f"[ERROR] Typst compilation failed: {e}")
        return False
    t_compile = time.time() - t0
    
    # Validate PDF and Render PNGs
    t0 = time.time()
    try:
        report = validate_and_render_png(out_pdf, config)
    except Exception as e:
        print(f"[ERROR] Validation / PNG generation failed: {e}")
        return False
    t_render = time.time() - t0
    
    print(f"[+] PDF Generated: {out_pdf}")
    print(f"    Size: {out_pdf.stat().st_size / 1024:.1f} KB (Compiled in {t_compile*1000:.1f} ms)")
    print(f"[+] Dimensions Verified: {report['w_mm']:.1f} x {report['h_mm']:.1f} mm ({report['pages']} page)")
    print(f"[+] Preview PNG (150 DPI): {report['preview_png']} ({report['preview_dim'][0]}x{report['preview_dim'][1]})")
    print(f"[+] Print PNG (300 DPI): {report['print_png']} ({report['print_dim'][0]}x{report['print_dim'][1]})")
    print(f"[+] Overview Thumbnail: {report['thumbnail_png']}")
    print(f"[+] Generated {len(report['crops'])} inspection crops under: {config['dist'] / 'crops'}")
    print(f"[+] Rasterization completed in {t_render*1000:.1f} ms")
    return True

def main():
    parser = argparse.ArgumentParser(description="Build SieveBGP Visual Artifacts")
    parser.add_argument(
        "--target",
        choices=["poster", "standee", "all"],
        default="all",
        help="Which target to build (default: all)",
    )
    args = parser.parse_args()
    
    targets = ["poster", "standee"] if args.target == "all" else [args.target]
    success_count = 0
    for t in targets:
        if compile_target(t, TARGETS[t]):
            success_count += 1
            
    print(f"\nBuild complete: {success_count}/{len(targets)} targets built successfully.")

if __name__ == "__main__":
    main()
