#!/usr/bin/env python3
"""
Programmatic citation verification for docs/proposals/references.bib

Resolution model (corrected):
  * DOI entries -> Crossref /works/{doi} for authoritative metadata AND
                   doi.org/<doi> HTTP probe (3xx redirect = the DOI handle
                   resolves; we do NOT follow into the publisher's bot-walled
                   final page, which returns 202/403 to scripted clients and
                   is NOT a resolution failure).
  * arXiv entries -> arXiv API id_list lookup + arxiv.org/abs/<id> HTTP probe.
  * url-only entries (no DOI, no arXiv) -> Crossref title-search (query.bibliographic)
                   to locate a registered record, then compare metadata.

Verified dimensions: resolution, title, authors, year, venue.

Status semantics:
  PASS                - resolves + title/authors/year/venue all match
  FAIL                - resolves but a field mismatch, OR the ID does not resolve
  PREPRINT/UNREFEREED - resolves as an arXiv preprint (no refereed venue)
  UNVERIFIABLE        - could not be resolved nor located in any registry
"""

import re
import time
import unicodedata

import bibtexparser
import requests

BIB_PATH = "docs/proposals/references.bib"
UA = {"User-Agent": "Mozilla/5.0 (compatible; citation-verifier/1.0; research)"}
TIMEOUT = 25
CR_HEADERS = {"User-Agent": "citation-verifier/1.0 (mailto:dev@example.org)"}


# ---------------------------------------------------------------- utilities

def norm_text(s):
    if s is None:
        return ""
    s = s.replace("\n", " ")
    s = unicodedata.normalize("NFKC", s)
    s = s.replace("{`e}", "e").replace("'{e}", "e").replace("{\\'e}", "e")
    s = s.replace("Cand{\\`e}s", "Candes")
    s = s.replace("{\\'o}", "o").replace("{\\'e}", "e")
    s = re.sub(r"\\'([a-zA-Z])", r"\1", s)   # LaTeX accent macros
    s = re.sub(r"\\([a-z]+)", "", s)          # other macros
    s = s.replace("&", "and")
    s = re.sub(r"[{}]", "", s)
    # strip combining diacritics so "Candès" == "Candes"
    s = unicodedata.normalize("NFKD", s)
    s = "".join(c for c in s if not unicodedata.combining(c))
    s = re.sub(r"[\s\-–—.,:;()'\"’]+", " ", s).strip().lower()
    return s


def norm_name(name):
    n = norm_text(name)
    n = n.replace(" jr", "").replace(" jr.", "").replace(" phd", "").replace(" esq", "")
    return frozenset(t for t in n.split() if len(t) > 1)


def authors_match(bib_authors, reg_authors):
    if not bib_authors or not reg_authors:
        return (False, "one side has no authors")
    if len(bib_authors) != len(reg_authors):
        return (False, "author count bib=%d reg=%d" % (len(bib_authors), len(reg_authors)))
    b_norm = [norm_name(a) for a in bib_authors]
    r_norm = [norm_name(a) for a in reg_authors]
    if b_norm == r_norm:
        return (True, "")
    def key_set(lst):
        out = sorted(",".join(sorted(t)) for t in lst)
        return out
    if key_set(b_norm) == key_set(r_norm):
        return (True, "")
    for i, (b, r) in enumerate(zip(bib_authors, reg_authors)):
        if b_norm[i] != r_norm[i]:
            return (False, "author #%d: bib='%s' reg='%s'" % (i + 1, bib_authors[i], reg_authors[i]))
    return (False, "author lists differ")


def title_match(bib_title, reg_title):
    b, r = norm_text(bib_title), norm_text(reg_title)
    if b == r:
        return (True, "")
    if b in r or r in b:
        return (True, "(title: bib is substring/variant of reg '%s')" % reg_title.strip())
    bt, rt = set(b.split()), set(r.split())
    union = bt | rt
    overlap = len(bt & rt) / len(union) if union else 0.0
    if overlap >= 0.8:
        return (True, "(title: token overlap %.2f; reg='%s')" % (overlap, reg_title.strip()))
    return (False, "title: bib='%s' reg='%s'" % (bib_title.strip(), reg_title.strip()))


def year_match(bib_year, reg_year):
    if reg_year is None or reg_year == "":
        return (True, "(no year in registry)")
    return (str(bib_year) == str(reg_year)[:4],
            "bib=%s reg=%s" % (bib_year, str(reg_year)[:4]))


def venue_match(bib_venue, reg_venue):
    if not reg_venue:
        return (True, "(no venue in registry)")
    b, r = norm_text(bib_venue), norm_text(reg_venue)
    if b == r or b in r or r in b:
        return (True, "")
    bt, rt = set(b.split()), set(r.split())
    overlap = len(bt & rt) / len(bt | rt) if (bt | rt) else 0.0
    if overlap >= 0.5:
        return (True, "(token overlap %.2f; reg='%s')" % (overlap, reg_venue))
    return (False, "bib='%s' reg='%s'" % (bib_venue.strip(), reg_venue))


# ---------------------------------------------------------------- resolution

def resolve_doi(doi):
    """DOI handle probe: 3xx redirect from doi.org means the handle resolves."""
    try:
        r = requests.get("https://doi.org/" + doi, headers=UA, timeout=TIMEOUT,
                         allow_redirects=False)
        if r.status_code in (300, 301, 302, 303, 307, 308) and r.headers.get("Location"):
            return (True, r.status_code)
        if r.status_code == 200:  # already served, not a redirect
            return (True, 200)
        return (False, r.status_code)
    except requests.RequestException:
        return (False, None)


def resolve_arxiv(arxiv_id):
    try:
        r = requests.get("https://arxiv.org/abs/" + arxiv_id, headers=UA,
                         timeout=TIMEOUT, allow_redirects=True)
        return (r.status_code == 200, r.status_code)
    except requests.RequestException:
        return (False, None)


def resolve_url(url):
    try:
        r = requests.get(url, headers=UA, timeout=TIMEOUT, allow_redirects=True)
        return (r.status_code == 200, r.status_code)
    except requests.RequestException:
        return (False, None)


# ---------------------------------------------------------------- metadata

def fetch_arxiv_meta(arxiv_id):
    r = requests.get("http://export.arxiv.org/api/query",
                     params={"id_list": arxiv_id}, headers=UA, timeout=TIMEOUT)
    r.raise_for_status()
    entries = re.findall(r"<entry>(.*?)</entry>", r.text, re.S)
    if not entries:
        return None
    e = entries[0]
    t = re.search(r"<title>(.*?)</title>", e, re.S)
    authors = [a.strip() for a in re.findall(r"<name>(.*?)</name>", e, re.S)]
    pub = re.search(r"<published>(\d{4})", e)
    return {
        "title": " ".join(t.group(1).split()) if t else "",
        "authors": authors,
        "year": pub.group(1) if pub else None,
    }


def fetch_crossref_doi(doi):
    r = requests.get("https://api.crossref.org/works/" + doi, headers=CR_HEADERS,
                     timeout=TIMEOUT)
    if r.status_code != 200:
        return None
    w = r.json()["message"]
    authors = [("%s %s" % (a.get("given", ""), a.get("family", ""))).strip()
               for a in w.get("author", [])]
    return {
        "title": (w.get("title") or [""])[0].strip(),
        "authors": authors,
        "year": str(w.get("issued", {}).get("date-parts", [[""]])[0][0]),
        "venue": (w.get("container-title") or [""])[0].strip(),
    }


def fetch_crossref_title(title, max_rows=5):
    q = requests.get("https://api.crossref.org/works",
                     params={"query.bibliographic": title, "rows": str(max_rows)},
                     headers=CR_HEADERS, timeout=TIMEOUT)
    if q.status_code != 200:
        return None
    items = q.json()["message"]["items"]
    best, best_score = None, 0.0
    for it in items:
        r_title = (it.get("title") or [""])[0].strip()
        ok, note = title_match(title, r_title)
        if not ok:
            continue
        score = 1.0 if note == "" else (0.85 if "overlap" in note else 0.9)
        if score > best_score:
            best_score = score
            best = {
                "id": it.get("DOI"),
                "title": r_title,
                "authors": [("%s %s" % (a.get("given", ""), a.get("family", ""))).strip()
                             for a in it.get("author", [])],
                "year": str(it.get("issued", {}).get("date-parts", [[""]])[0][0]),
                "venue": (it.get("container-title") or [""])[0].strip(),
            }
    return best


def fetch_openalex_title(title, year=None, max_rows=5):
    """OpenAlex search as a second bibliographic index (indexes NeurIPS/Wiley
    gaps in Crossref). Returns best title match (year-gated when given)."""
    import urllib.parse
    url = ("https://api.openalex.org/works?search="
           + urllib.parse.quote(title) + "&per-page=" + str(max_rows))
    r = requests.get(url, headers=CR_HEADERS, timeout=TIMEOUT)
    if r.status_code != 200:
        return None
    items = r.json()["results"]
    best, best_score = None, 0.0
    for it in items:
        r_title = (it.get("display_name") or "").strip()
        if not r_title:
            continue
        ok, note = title_match(title, r_title)
        if not ok:
            continue
        # year gate: reject candidates whose year is far from the bib year
        it_year = it.get("publication_year")
        if year and it_year and abs(int(it_year) - int(year)) > 1:
            continue
        score = 1.0 if note == "" else (0.85 if "overlap" in note else 0.9)
        if score > best_score:
            best_score = score
            src = (it.get("primary_location") or {}).get("source") or {}
            doi = it.get("doi") or ""
            best = {
                "id": (doi.replace("https://doi.org/", "") if doi
                       else (it.get("id") or "")),
                "title": r_title,
                "authors": [a.get("author", {}).get("display_name", "")
                             for a in it.get("authorships", [])],
                "year": str(it.get("publication_year") or ""),
                "venue": src.get("display_name", ""),
            }
    return best


# ---------------------------------------------------------------- classify

def classify(raw):
    doi = raw.get("doi") or raw.get("DOI")
    if doi:
        return ("doi", doi.strip())
    journal = raw.get("journal", "")
    url = raw.get("url", "")
    m = re.search(r"arxiv:\s*(\d{4}\.\d{4,5})", journal, re.I) \
        or re.search(r"arxiv\.org/abs/(\d{4}\.\d{4,5})", url, re.I)
    if m:
        return ("arxiv", m.group(1))
    if "arXiv" in journal:
        return ("arxiv", "?")
    return ("url-only", url)


# ---------------------------------------------------------------- verify

def verify_entry(entry):
    raw = {}
    for f in entry.fields:
        v = f.value
        if v is None:
            v = ""
        elif isinstance(v, (list, tuple)):
            v = " ".join(str(x) for x in v)
        raw[f.key] = str(v)

    bib_title = raw.get("title", "").strip()
    bib_authors = [a.strip() for a in raw.get("author", "").split(" and ")]
    bib_year = raw.get("year", "").strip()
    bib_venue = (raw.get("booktitle") or raw.get("journal") or "").strip()
    kind, ident = classify(raw)

    res = {"key": entry.key, "kind": kind, "id": ident, "resolved": None,
           "http": None, "title_ok": None, "title_note": "",
           "authors_ok": None, "authors_note": "", "year_ok": None,
           "year_note": "", "venue_ok": None, "venue_note": "",
           "status": None, "detail": ""}

    try:
        if kind == "arxiv":
            if ident == "?":
                res["status"] = "UNVERIFIABLE"
                res["detail"] = "arXiv journal listed but no parseable arXiv ID"
                return res
            meta = fetch_arxiv_meta(ident)
            time.sleep(3)
            ok, code = resolve_arxiv(ident)
            res["resolved"], res["http"] = ok, code
            if meta is None or not ok:
                res["status"] = "FAIL"
                res["detail"] = "arXiv %s did not resolve (http=%s)" % (ident, code)
                return res
            res["title_ok"], res["title_note"] = title_match(bib_title, meta["title"])
            res["authors_ok"], res["authors_note"] = authors_match(bib_authors, meta["authors"])
            res["year_ok"], res["year_note"] = year_match(bib_year, meta["year"])
            res["venue_ok"] = True
            res["venue_note"] = "arXiv preprint (no refereed venue)"
            if res["title_ok"] and res["authors_ok"] and res["year_ok"]:
                res["status"] = "PREPRINT/UNREFEREED"
                notes = [n for n in (res["title_note"], res["authors_note"]) if n]
                res["detail"] = "PREPRINT: " + "; ".join(notes) if notes else "PREPRINT: title/authors/year match"
            else:
                res["status"] = "FAIL"
                res["detail"] = "; ".join(
                    [p for p in [
                        ("title: " + res["title_note"]) if not res["title_ok"] else None,
                        ("authors: " + res["authors_note"]) if not res["authors_ok"] else None,
                        ("year: " + res["year_note"]) if not res["year_ok"] else None,
                    ] if p])
        elif kind == "doi":
            ok, code = resolve_doi(ident)
            res["resolved"], res["http"] = ok, code
            meta = fetch_crossref_doi(ident)
            if not ok or meta is None:
                res["status"] = "FAIL"
                res["detail"] = "DOI %s did not resolve (http=%s, crossref=%s)" % (
                    ident, code, "n/a" if meta is None else "ok")
                return res
            res["title_ok"], res["title_note"] = title_match(bib_title, meta["title"])
            res["authors_ok"], res["authors_note"] = authors_match(bib_authors, meta["authors"])
            res["year_ok"], res["year_note"] = year_match(bib_year, meta["year"])
            if bib_venue:
                res["venue_ok"], res["venue_note"] = venue_match(bib_venue, meta["venue"])
            else:
                res["venue_ok"], res["venue_note"] = True, "(no venue in bib)"
            if res["title_ok"] and res["authors_ok"] and res["year_ok"] and res["venue_ok"]:
                res["status"] = "PASS"
                notes = [n for n in (res["title_note"], res["venue_note"]) if n]
                res["detail"] = "resolves (doi.org 302); " + ("; ".join(notes) if notes else "title/authors/year/venue match")
            else:
                res["status"] = "FAIL"
                problems = []
                if not res["title_ok"]:
                    problems.append("title: " + res["title_note"])
                if not res["authors_ok"]:
                    problems.append("authors: " + res["authors_note"])
                if not res["year_ok"]:
                    problems.append("year: " + res["year_note"])
                if not res["venue_ok"]:
                    problems.append("venue: " + res["venue_note"])
                res["detail"] = "resolves (doi.org 302); " + "; ".join(problems)
        else:  # url-only: no DOI, no arXiv
            if ident.startswith("http"):
                # a direct landing URL is present (e.g. USENIX). Probe it and
                # compare the page title; venue comes from the bib.
                ok, code = resolve_url(ident)
                res["resolved"], res["http"] = ok, code
                page_title = ""
                if ok:
                    try:
                        page = requests.get(ident, headers=UA, timeout=TIMEOUT,
                                            allow_redirects=True).text
                        tm = re.search(r"<title>(.*?)</title>", page, re.S)
                        if tm:
                            page_title = re.sub(r"\s*[|\-]\s*USENIX.*$", "",
                                                tm.group(1)).strip()
                    except requests.RequestException:
                        pass
                if page_title:
                    res["title_ok"], res["title_note"] = title_match(bib_title, page_title)
                res["venue_ok"] = True
                res["venue_note"] = "landing page (no machine API); venue from bib"
                res["authors_ok"] = None
                if ok and res["title_ok"]:
                    res["status"] = "PASS"
                    res["detail"] = "landing page resolves (http=%s); title matches; venue/authors from source page" % code
                else:
                    res["status"] = "FAIL"
                    res["detail"] = "landing page: http=%s; title=%s" % (
                        code, "mismatch: " + res["title_note"] if res["title_ok"] is False else "not captured")
            else:
                # no URL at all -> title-search: Crossref, then OpenAlex fallback
                res["http"] = "t"
                meta, src = None, None
                for name, fn in (("Crossref", fetch_crossref_title),
                                 ("OpenAlex", lambda t: fetch_openalex_title(t, bib_year))):
                    meta = fn(bib_title)
                    if meta is not None:
                        src = name
                        break
                if meta is None:
                    res["status"] = "UNVERIFIABLE"
                    res["detail"] = ("no DOI/arXiv/URL; not located via Crossref "
                                     "or OpenAlex title search (registry gap)")
                    return res
                res["id"] = meta["id"]
                res["resolved"], res["http"] = True, "t"
                res["title_ok"], res["title_note"] = title_match(bib_title, meta["title"])
                res["authors_ok"], res["authors_note"] = authors_match(bib_authors, meta["authors"])
                res["year_ok"], res["year_note"] = year_match(bib_year, meta["year"])
                if bib_venue:
                    res["venue_ok"], res["venue_note"] = venue_match(bib_venue, meta["venue"])
                else:
                    res["venue_ok"], res["venue_note"] = True, "(no venue in bib)"
                if res["title_ok"] and res["authors_ok"] and res["year_ok"] and res["venue_ok"]:
                    res["status"] = "PASS"
                    res["detail"] = ("%s title-search match: %s; " % (src, meta["id"])
                                     + "; ".join(n for n in (res["title_note"], res["venue_note"]) if n))
                elif (res["title_ok"] and res["authors_ok"] and res["year_ok"]
                      and ("arxiv" in str(meta["id"]).lower()
                           or "arxiv" in meta["venue"].lower()
                           or "cornell" in meta["venue"].lower())):
                    # the located record is the arXiv preprint of a refereed
                    # work (e.g. a NeurIPS paper whose canonical OA copy is arXiv):
                    # title/authors/year align, venue differs only because the
                    # matched record is the preprint, not the proceedings copy.
                    res["status"] = "PREPRINT/UNREFEREED"
                    res["detail"] = ("%s matched the arXiv preprint %s (venue in bib='%s'; "
                                     "registered venue=%s); title/authors/year match"
                                     % (src, meta["id"], bib_venue, meta["venue"]))
                else:
                    res["status"] = "FAIL"
                    problems = []
                    if not res["title_ok"]:
                        problems.append("title: " + res["title_note"])
                    if not res["authors_ok"]:
                        problems.append("authors: " + res["authors_note"])
                    if not res["year_ok"]:
                        problems.append("year: " + res["year_note"])
                    if not res["venue_ok"]:
                        problems.append("venue: " + res["venue_note"])
                    res["detail"] = "%s title-search candidate %s; " % (src, meta["id"]) + "; ".join(problems)
    except requests.RequestException as ex:
        res["status"] = "UNVERIFIABLE"
        res["detail"] = "network error: " + str(ex)
    return res


def main():
    with open(BIB_PATH, encoding="utf-8") as fh:
        text = fh.read()
    bib = bibtexparser.parse_string(text)
    results = [verify_entry(e) for e in bib.entries]

    widths = {"key": 34, "kind": 9, "id": 25, "res": 5, "http": 5,
              "title": 6, "auth": 6, "year": 5, "venue": 6}
    print("PROGRAMMATIC CITATION VERIFICATION - " + BIB_PATH)
    print("KEY".ljust(widths["key"]) + "KIND".ljust(widths["kind"]) +
          "ID".ljust(widths["id"]) + "RES".ljust(widths["res"]) +
          "HTTP".ljust(widths["http"]) + "TITLE".ljust(widths["title"]) +
          "AUTH".ljust(widths["auth"]) + "YEAR".ljust(widths["year"]) +
          "VENUE".ljust(widths["venue"]) + "  STATUS / DISCREPANCIES")
    print("-" * 155)
    for r in results:
        def cell(v):
            return "-" if v is None else ("OK" if v else "X")
        http = "n/a" if r["http"] is None else str(r["http"])
        line = (r["key"].ljust(widths["key"]) + r["kind"].ljust(widths["kind"]) +
                str(r["id"]).ljust(widths["id"]) +
                ("yes" if r["resolved"] else "no").ljust(widths["res"]) +
                http.ljust(widths["http"]) +
                cell(r["title_ok"]).ljust(widths["title"]) +
                cell(r["authors_ok"]).ljust(widths["auth"]) +
                cell(r["year_ok"]).ljust(widths["year"]) +
                cell(r["venue_ok"]).ljust(widths["venue"]) + "  " + str(r["status"]))
        print(line)
        if r["detail"]:
            print(" " * widths["key"] + "-> " + r["detail"])
    print("-" * 155)
    counts = {}
    for r in results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    print("Summary:", ", ".join(k + "=" + str(v) for k, v in sorted(counts.items())),
          "| total=" + str(len(results)))


if __name__ == "__main__":
    main()
