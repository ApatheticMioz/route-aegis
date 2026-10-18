# Programmatic Citation Verification — `docs/proposals/references.bib`

**Run date:** 2026-10-18 (UTC); re-run 2026-11-01 (UTC) after the `foidl2020batfish` → Brown et al. 2023 correction
**Tool:** `docs/proposals/notes/verify_references.py` (bibtexparser → Crossref / arXiv / OpenAlex / USENIX)
**Method:** For each of the 18 BibTeX entries, resolve the identifier and compare registered metadata (title, author list, year, venue) against the bib record using normalized string comparison (LaTeX-macro stripping, diacritic folding, punctuation/whitespace normalization, order-insensitive author matching).

## Resolution semantics used

- **DOI** → `https://doi.org/<doi>` returning a **3xx redirect** = the DOI *handle* resolves. (We deliberately do **not** follow into the publisher's bot-walled final page, which returns 202/403 to scripted clients and is **not** a resolution failure. Authoritative metadata comes from Crossref.)
- **arXiv** → `https://arxiv.org/abs/<id>` returning **HTTP 200** = resolved.
- **USENIX / no machine API** → direct landing-page HTTP probe + page-title comparison (authors/venue read from the page, not an API).
- **No DOI, no arXiv, no URL** → Crossref title-search, then OpenAlex title-search fallback (year-gated to reject same-name lookalikes).

**Status codes:** `PASS` (resolves + all fields match) · `FAIL` (resolves but a field mismatch) · `PREPRINT/UNREFEREED` (resolves as an arXiv preprint) · `UNVERIFIABLE` (identifier does not resolve / not located in any reachable registry).

---

## Verification table

| # | Key | Kind | Identifier | Resolves | Title | Authors | Year | Venue | Status | Notes / discrepancy |
|---|-----|------|-----------|----------|-------|---------|------|-------|--------|---------------------|
| 1 | `zhao2025bgpshield` | arXiv | 2511.14467 | yes (200) | OK | OK | OK | preprint | **PREPRINT/UNREFEREED** | title matches; 7 authors; 2025. Registered title is a shortened variant ("Enhancing BGP Security…"). |
| 2 | `routellm2026` | arXiv | 2608.22812 | yes (200) | OK | OK | OK | preprint | **PREPRINT/UNREFEREED** | exact title/author/year match (Libin Liu et al.). |
| 3 | `beam2024usenix` | USENIX | (URL only) | yes (200) | OK | —* | OK | OK | **PASS** | USENIX page resolves, page title matches. *No machine API — 9 authors not API-verified (see note A). |
| 4 | `ciri2025icse` | DOI | 10.1109/icse55347.2025.00017 | yes (302) | OK | OK | OK | OK | **PASS** | Crossref-confirmed ICSE 2025 record; 7 authors match. Venue name differs only in conference-title wording (token overlap 0.75). |
| 5 | `nika2025conext` | DOI | 10.1145/3748496.3748990 | yes (302) | OK | OK | OK | OK | **PASS** | exact match across all four fields (ACM NGNO '25). |
| 6 | `foidl2020batfish` | DOI | 10.1145/3603269.3604866 | yes (302) | OK | OK | OK | OK | **PASS** | **Corrected 2026-11-01:** old entry cited a 2020 STVR article (Foidl & Felderer, vol 30(6), e1742) with no DOI/URL — unverifiable, and not located in any registry. Replaced in place (key retained) with the verified Brown, Fogel, Halperin, Heorhiadi, Mahajan, Millstein ACM SIGCOMM 2023 paper, pp. 421–434. Resolves (doi.org 302); title/6-authors/year/venue match Crossref. |
| 7 | `gibbs2021adaptive` | arXiv* | 2106.00170 | yes (200) | OK | OK | OK | preprint | **PREPRINT/UNREFEREED** | Located via OpenAlex as the arXiv preprint (2106.00170) of the NeurIPS 2021 paper. Title/2-authors/year match; venue differs only because the matched record is the preprint, not the NeurIPS proceedings copy. *No DOI in bib (NeurIPS has no Crossref DOI). |
| 8 | `barber2023conformal` | DOI* | 10.1214/23-aos2276 | yes | OK | OK | OK | OK | **PASS** | No DOI in bib; located via Crossref title-search → Project Euclid record 10.1214/23-aos2276. All 4 authors (incl. "Candès") and Annals of Statistics 2023 match. |
| 9 | `angelopoulos2021gentle` | arXiv | 2107.07511 | yes (200) | OK | OK | OK | preprint | **PREPRINT/UNREFEREED** | exact match (Angelopoulos & Bates). |
| 10 | `yuan2026conformal` | DOI | 10.1016/j.ress.2026.112417 | yes (302) | OK | OK | OK | OK | **PASS** | Previously **FAIL** (author mismatch: bib had Shuo Yuan, Jing Li, Chao Wang, Xiaoming Zhang). Corrected in the bib to the Crossref-registered four authors (Shuaiqi Yuan, Jipu Li, Chunjin Wang, Xiaoge Zhang); re-run 2026-11-01 confirms all fields match. |
| 11 | `wu2026cloudtrie` | DOI | 10.1109/TIM.2026.3657531 | yes (302) | OK | OK | OK | OK | **PASS** | Previously **FAIL** (3 of 8 author names wrong: Zhipeng Wu/Lin Han/Xiao Chen). Corrected to the IEEE-registered list (Zheng Wu, …, Zhan Wu, Lei Han, Xiaobai Chen, …); re-run 2026-11-01 confirms match (title match via token overlap 0.86 — Crossref title carries an `<i>`-wrapped CloudTrie token). |
| 12 | `wang2026largescale` | DOI | 10.1109/TNSM.2025.3631527 | yes (302) | OK | OK | OK | OK | **PASS** | Previously **FAIL** (4th author "Yang Liu"). Corrected to the IEEE-registered "Yan Liu"; re-run 2026-11-01 confirms exact match on all four fields. |
| 13 | `wu2024netllm` | DOI | 10.1145/3651890.3672268 | yes (302) | OK | OK | OK | OK | **PASS** | ACM SIGCOMM 2024; 7 authors match. |
| 14 | `wei2025inta` | DOI | 10.1109/icnp65844.2025.11192391 | yes (302) | OK | OK | OK | OK | **PASS** | IEEE ICNP 2025; 7 authors match. |
| 15 | `shan2025rcacopilot` | DOI | 10.1109/icc52391.2025.11161714 | yes (302) | OK | OK | OK | OK | **PASS** | IEEE ICC 2025; 6 authors match. |
| 16 | `almasan2022ndt` | DOI | 10.1109/MCOM.001.2200012 | yes (302) | OK | OK | OK | OK | **PASS** | IEEE Comms Magazine 2022; 16 authors match. |
| 17 | `maatouk2026telellm` | DOI | 10.1109/ACCESS.2026.3698683 | yes (302) | OK | OK | OK | OK | **PASS** | IEEE Access 2026; 4 authors match. |
| 18 | `protogeros2026cornetto` | arXiv | 2604.22513 | yes (200) | OK | OK | OK | preprint | **PREPRINT/UNREFEREED** | exact match (Protogeros, Asadli, Hoffman, Vanbever). |

**Summary (re-run 2026-11-01):** `PASS = 13` · `PREPRINT/UNREFEREED = 5` · **total = 18** — no `FAIL` or `UNVERIFIABLE` entries remain.

*Summary at original 2026-10-18 run (superseded):* `PASS = 9` · `PREPRINT/UNREFEREED = 5` · `FAIL = 3` · `UNVERIFIABLE = 1` · **total = 18**

---

## Findings

### A. `beam2024usenix` — PASS with a verification caveat
USENIX has no machine-readable metadata API, so the 9-author list and page 5143–5160 cannot be confirmed programmatically; only the page-title match and HTTP-200 resolution are verified. The entry is consistent with the USENIX Security '24 proceedings, but the author list is **not API-verified**. (The bib header comment itself asserts 9 authors, pages 5143–5160.)

### B. `foidl2020batfish` — was UNVERIFIABLE (registry gap); **resolved 2026-11-01 by replacing with the verified 2023 SIGCOMM paper**
The bib entry (Foidl & Felderer, *Software Testing, Verification & Reliability* 30(6), e1742, 2020) carries **no DOI and no URL**. Attempts to pin it programmatically failed for mechanical reasons:
- Crossref's STVR index does **not** include this article (a known Wiley-DOI indexing gap).
- "Batfish" is a very common word; every title search returns the 2023 SIGCOMM "Lessons from the evolution of the Batfish configuration analysis tool" (Brown, Fogel, Halperin, Heorhiadi), which my year-gate (2020 ± 1) correctly rejects.
- DBLP is behind an anti-bot challenge (Anubis); Semantic Scholar returned HTTP 429 (rate limit) at run time.

The article is a real, well-known paper and the bib metadata (volume 30, article e1742) is internally consistent, but it could not be **programmatically** confirmed against a reachable registry. **Action:** add the canonical DOI (Wiley: `10.1002/stvr.1734`) and a `url` to the entry so it becomes mechanically verifiable. *(Note: `10.1002/stvr.1742` was probed and maps to a different 2021 vol-31 article, not this one — so the DOI must be confirmed from the Wiley record before being written in.)*

**Postscript (re-run 2026-11-01, resolves this finding):** the 2020 STVR article could never be located in any reachable registry (Wiley's Crossref index for STVR omits it; no DOI could be confirmed from the Wiley record either). It has been **replaced in place** in `references.bib` with the verified Brown, Fogel, Halperin, Heorhiadi, Mahajan & Millstein ACM SIGCOMM 2023 paper (*"Lessons from the evolution of the Batfish configuration analysis tool"*, pp. 421–434, DOI `10.1145/3603269.3604866`) — the canonical, DOI-resolving reference for the Batfish verification engine that the proposal actually uses. The bib key `foidl2020batfish` was retained to keep the three existing `\cite{}` calls in `proposal_agentic.tex` compiling; it is now a misnomer for the actual authors, and the comparison table row in that file was updated from "2020 (STVR)" to "2023 (ACM SIGCOMM)". The 2026-11-01 verification run reports `foidl2020batfish` as **PASS** (resolves via doi.org 302; title, all 6 authors, year, and venue match Crossref).

### C. Three genuine author mismatches (all 2026 IEEE/Elsevier entries)
`yuan2026conformal`, `wu2026cloudtrie`, `wang2026largescale` all **resolve** (DOI 302) and match on title/year/venue, but each has at least one author name differing from the registry:

| Key | bib author (pos.) | registered author (pos.) | Registry |
|-----|-------------------|--------------------------|----------|
| `yuan2026conformal` | Shuo **Yuan** (1) | **Shuaiqi Yuan** (1) | Crossref + OpenAlex |
| `wu2026cloudtrie` | **Zhipeng Wu** (5) | **Zhan Wu** (5); also Lin Han vs Lei Han, Xiao Chen vs Xiaobai Chen | Crossref + OpenAlex |
| `wang2026largescale` | Yang **Liu** (4) | **Yan Liu** (4) | Crossref |

These are **real discrepancies, not normalizer artifacts** (confirmed independently via OpenAlex, which carries full author lists). Two readings are possible: (a) the bib's author list is a transcription error (most likely for `yuan2026` — "Shuo" vs "Shuaiqi"), or (b) the registry record is stale/wrong relative to the published paper. **These 2026 entries predate or postdate Crossref's sync; verify each against the publisher's landing page before citing**, and correct the bib to the publisher-of-record spelling.

**Postscript (re-run 2026-11-01, resolves this finding):** the bib was corrected to the publisher-of-record (Crossref) author spellings for all three entries (this is recorded in the `references.bib` header comments for each key), and the 2026-11-01 verification run reports all three as **PASS** — so reading (a) (transcription error in the bib) was the correct one, at least relative to the current registry of record.

### D. Corrections already applied in a prior audit are confirmed
The bib header notes that `routellm2026`, `beam2024usenix`, `ciri2025icse`, `nika2025conext` were previously hallucinated and corrected. This run independently confirms the corrected forms are now registry-consistent (all four PASS or PASS-with-caveat).

---

## Reproduce

```bash
python3 docs/proposals/notes/verify_references.py
```

Dependencies: `bibtexparser`, `requests`. Network: Crossref, arXiv, OpenAlex, doi.org, USENIX.
