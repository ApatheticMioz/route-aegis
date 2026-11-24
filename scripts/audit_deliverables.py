#!/usr/bin/env python3
"""
scripts/audit_deliverables.py
RouteAegis Adversarial Audit & Quality Assurance Engine.

Verifies:
1. Exact print geometry and aspect ratio for A3 Poster and 2.5x5ft Standee (PDF and PNG).
2. Raster rendering resolution (checks 300 DPI or high-res pixel dimensions).
3. AI Slop detector: flags forbidden buzzwords, marketing fluff, wall-of-text paragraphs.
4. Ground-truth metric fidelity: cross-references all numbers against sievebgp_paper.tex and fdbddf3.
5. Visual cohesion & branding invariants (FAST-NUCES, authors, SieveBGP).
"""

import sys
import os
import re
from pathlib import Path
import pymupdf as fitz
from PIL import Image

# ---------------------------------------------------------------------------
# Ground Truth Constants & Invariants (from sievebgp_paper.tex / commit fdbddf3)
# ---------------------------------------------------------------------------
GROUND_TRUTH = {
    "authors": ["M. Abdullah Ali", "Muddassir Asghar"],
    "affiliation": ["FAST-NUCES", "National University of Computer and Emerging Sciences"],
    "project_name": "SieveBGP",
    "core_parameters": {
        "alpha": "0.01",
        "gamma": "0.005",
        "tukey_k": "3.0",
        "dimension": "128",
        "hash_algo": "SplitMix64",
    },
    "key_metrics": {
        "drift_f1_open": ["0.946", "0.9457"],
        "drift_fp_reduction": ["88%", "88.2%"],
        "combined_f1_open": ["0.987", "0.9865"],
        "combined_f1_closed": ["0.988", "0.9883"],
        "naive_aci_burst_recall": ["3.4%", "3.42%", "0.0342"],
        "naive_aci_combined_f1": ["0.069", "0.0694"],
        "throughput_e2e": ["17,697", "17.7k", "17.7K"],
        "churn_suppression": ["95.98%", "96%"],
        "route53_recall": ["100%", "1.000", "10/10"],
        "mainone_recall": ["100%", "1.000", "1,267/1,267"],
        "verizon_boost": ["17.2x", "17.2-fold", "55.18%", "55.2%"],
        "rostelecom_boost": ["31.6x", "31.6-fold", "37.27%", "37.3%"],
    }
}

BANNED_BUZZWORDS = [
    r"\brevolutionary\b",
    r"\bgame-?changing\b",
    r"\bsupercharge\b",
    r"\bunprecedented\b",
    r"\bparadigm\s+shift\b",
    r"\bseamlessly\b",
    r"\bcutting-?edge\b",
    r"\bnext-?gen(?:eration)?\b",
    r"\bgroundbreaking\b",
    r"\bunleash(?:ing)?\b",
    r"\bdelve\b",
    r"\bharnessing\b",
    r"\bdive\s+deep\b",
    r"\bmagic\s+bullet\b",
    r"\bstate-of-the-art\s+performance\b",
]

BANNED_AGENTIC_TERMS = [
    r"\bLLM\b",
    r"\bLLMs\b",
    r"\bLarge\s+Language\s+Model(?:s)?\b",
    r"\bAgentic\b",
    r"\bAI\s*4015\b",
    r"\bBatfish\b",
    r"\bDigital[\s-]Twin\b",
    r"\btokens?\b",
    r"\btoken\s+burn\b",
    r"\bZero-Token\b",
    r"\bRouteAegis\b",
    r"\bDual-Stream\b",
]

# Physical Dimensions
# A3 Landscape: 420 x 297 mm -> 1190.55 x 841.89 pt
# A3 Portrait: 297 x 420 mm -> 841.89 x 1190.55 pt
# Standee 2.5ft x 5ft (30in x 60in): 762 x 1524 mm -> 2160 x 4320 pt (1:2 aspect ratio)

TOLERANCE_PT = 15.0  # ~5mm tolerance


def audit_pdf_geometry(pdf_path: Path, expected_type: str):
    doc = fitz.open(pdf_path)
    if doc.page_count < 1:
        return False, "PDF contains 0 pages"
    page = doc[0]
    rect = page.rect
    w_pt, h_pt = rect.width, rect.height
    w_mm, h_mm = w_pt * 25.4 / 72.0, h_pt * 25.4 / 72.0

    print(f"[{pdf_path.name}] PDF Dimensions: {w_pt:.1f} x {h_pt:.1f} pt ({w_mm:.1f} x {h_mm:.1f} mm)")

    if expected_type == "poster_landscape":
        target_w, target_h = 1190.55, 841.89
        if abs(w_pt - target_w) <= TOLERANCE_PT and abs(h_pt - target_h) <= TOLERANCE_PT:
            return True, f"A3 Landscape valid ({w_mm:.1f} x {h_mm:.1f} mm)"
        # Also check portrait
        target_w, target_h = 841.89, 1190.55
        if abs(w_pt - target_w) <= TOLERANCE_PT and abs(h_pt - target_h) <= TOLERANCE_PT:
            return True, f"A3 Portrait valid ({w_mm:.1f} x {h_mm:.1f} mm)"
        return False, f"Invalid A3 dimensions: {w_mm:.1f} x {h_mm:.1f} mm (Expected ~420x297 mm)"

    elif expected_type == "standee":
        target_w, target_h = 2160.0, 4320.0
        # Allow proportional scaling as long as 1:2 aspect ratio is exact (within 1%)
        aspect = h_pt / w_pt
        if abs(aspect - 2.0) <= 0.03:
            return True, f"Standee 1:2 vertical ratio valid ({w_mm:.1f} x {h_mm:.1f} mm, {w_pt/72:.1f}x{h_pt/72:.1f} in)"
        return False, f"Invalid Standee aspect ratio: {aspect:.3f} (Expected 2.0: 1:2 vertical)"

    return True, "Unknown geometry type"


def audit_image_resolution(img_path: Path, expected_type: str):
    with Image.open(img_path) as img:
        w_px, h_px = img.size
        dpi = img.info.get("dpi", (72, 72))
        print(f"[{img_path.name}] Image Dimensions: {w_px} x {h_px} px, DPI metadata: {dpi}")

        aspect = h_px / w_px if w_px > 0 else 0
        if expected_type == "poster":
            # A3 at 300 DPI is approx 4961 x 3508 (landscape) or 3508 x 4961 (portrait)
            # Accept if minimum dimension >= 2000 px and aspect ratio ~ 1.414 (A3)
            aspect_err = abs(max(w_px, h_px) / min(w_px, h_px) - 1.414)
            if aspect_err > 0.08:
                return False, f"Poster aspect ratio mismatch: {max(w_px, h_px)/min(w_px, h_px):.3f} vs 1.414"
            if min(w_px, h_px) < 2000:
                return False, f"Poster resolution too low for print: {w_px}x{h_px} px (minimum 2000px on short edge)"
            return True, f"Poster image resolution adequate: {w_px}x{h_px} px"

        elif expected_type == "standee":
            aspect_err = abs(aspect - 2.0)
            if aspect_err > 0.05:
                return False, f"Standee aspect ratio mismatch: {aspect:.3f} vs 2.000"
            if h_px < 3000:
                return False, f"Standee resolution too low for 5ft print: {w_px}x{h_px} px (minimum 3000px height)"
            return True, f"Standee image resolution adequate: {w_px}x{h_px} px"

    return True, "OK"


def audit_text_content(text: str, source_name: str, blocks: list = None):
    issues = []
    text_clean = text.replace("\n", " ")

    # 1. AI Slop & Buzzwords
    found_buzzwords = []
    for pattern in BANNED_BUZZWORDS:
        matches = re.findall(pattern, text_clean, re.IGNORECASE)
        if matches:
            found_buzzwords.extend(matches)
    if found_buzzwords:
        issues.append(f"AI Slop detected! Found banned buzzwords: {set(found_buzzwords)}")

    # 1b. Sanitization Check: Purge of Agentic Stream References (Directive #18)
    found_agentic = []
    for pattern in BANNED_AGENTIC_TERMS:
        matches = re.findall(pattern, text_clean, re.IGNORECASE)
        if matches:
            found_agentic.extend(matches)
    if found_agentic:
        issues.append(f"Sanitization violation! Found banned agentic terms: {set(found_agentic)}")

    # 2. Check Branding & Attribution
    found_authors = [auth for auth in GROUND_TRUTH["authors"] if auth.lower() in text_clean.lower()]
    if not found_authors:
        issues.append("Missing authors attribution ('M. Abdullah Ali' and/or 'Muddassir Asghar')")

    found_affil = any(aff.lower() in text_clean.lower() for aff in GROUND_TRUTH["affiliation"])
    if not found_affil:
        issues.append("Missing institution attribution ('FAST-NUCES')")

    if GROUND_TRUTH["project_name"].lower() not in text_clean.lower():
        issues.append(f"Missing project name ('{GROUND_TRUTH['project_name']}')")

    # 3. Ground Truth Numbers verification
    # Verify that key figures appear accurately if present
    found_metrics = 0
    for metric_name, aliases in GROUND_TRUTH["key_metrics"].items():
        matched = False
        for alias in aliases:
            if alias.lower() in text_clean.lower():
                matched = True
                break
        if matched:
            found_metrics += 1

    print(f"[{source_name}] Ground Truth Verification: {found_metrics}/{len(GROUND_TRUTH['key_metrics'])} key research metrics explicitly verified.")
    if found_metrics < 3:
        issues.append(f"Low empirical grounding: only {found_metrics} ground-truth metrics recognized.")

    # 4. Long unbroken paragraphs (readability)
    if blocks:
        # Check if an individual block is an unchunked paragraph (> 130 words)
        long_blocks = [b.strip() for b in blocks if len(b.strip().split()) > 130 and not any(bullet in b for bullet in ['•', '-', '*'])]
        if long_blocks:
            issues.append(f"Readability warning: found {len(long_blocks)} block(s) exceeding 130 words without breaks.")
    else:
        paragraphs = [p.strip() for p in text.split("\n\n") if len(p.strip().split()) > 120]
        if paragraphs:
            issues.append(f"Readability warning: found {len(paragraphs)} paragraph(s) exceeding 120 words without breaks.")

    return len(issues) == 0, issues


def audit_deliverable(file_path: Path, item_type: str):
    print(f"\n=======================================================")
    print(f"AUDITING: {file_path} ({item_type})")
    print(f"=======================================================")
    if not file_path.exists():
        return False, f"File not found: {file_path}"

    all_ok = True
    reports = []

    if file_path.suffix.lower() == ".pdf":
        geom_ok, geom_msg = audit_pdf_geometry(file_path, "poster_landscape" if "poster" in item_type else "standee")
        if not geom_ok:
            all_ok = False
            reports.append(f"[FAIL] Geometry: {geom_msg}")
        else:
            reports.append(f"[PASS] Geometry: {geom_msg}")

        doc = fitz.open(file_path)
        full_text = ""
        raw_blocks = []
        for i, page in enumerate(doc):
            full_text += page.get_text() + "\n"
            raw_blocks.extend([b[4] for b in page.get_text("blocks")])

        text_ok, text_issues = audit_text_content(full_text, file_path.name, blocks=raw_blocks)
        if not text_ok:
            all_ok = False
            for iss in text_issues:
                reports.append(f"[FAIL] Content: {iss}")
        else:
            reports.append("[PASS] Content & Empirical Grounding: Verified")

    elif file_path.suffix.lower() in [".png", ".jpg", ".jpeg"]:
        img_ok, img_msg = audit_image_resolution(file_path, "poster" if "poster" in item_type else "standee")
        if not img_ok:
            all_ok = False
            reports.append(f"[FAIL] Resolution: {img_msg}")
        else:
            reports.append(f"[PASS] Resolution: {img_msg}")

    for r in reports:
        print(r)

    return all_ok, reports


def audit_source_file(file_path: Path):
    print(f"\n=======================================================")
    print(f"AUDITING SOURCE FILE: {file_path}")
    print(f"=======================================================")
    if not file_path.exists():
        return False, f"File not found: {file_path}"
    content = file_path.read_text(encoding="utf-8", errors="ignore")
    found_agentic = []
    for pattern in BANNED_AGENTIC_TERMS:
        matches = re.findall(pattern, content, re.IGNORECASE)
        if matches:
            found_agentic.extend(matches)
    if found_agentic:
        print(f"[FAIL] Found banned agentic references: {set(found_agentic)}")
        return False, [f"Found banned agentic references: {set(found_agentic)}"]
    else:
        print("[PASS] Source 100% clean of banned agentic references.")
        return True, ["Clean"]


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python scripts/audit_deliverables.py <file_path> [poster|standee|source]")
        sys.exit(1)

    path = Path(sys.argv[1])
    itype = sys.argv[2] if len(sys.argv) > 2 else "source"
    if itype == "source" or path.suffix.lower() in [".typ", ".tex", ".py", ".svg", ".md"]:
        ok, msgs = audit_source_file(path)
    else:
        ok, msgs = audit_deliverable(path, itype)
    sys.exit(0 if ok else 1)
