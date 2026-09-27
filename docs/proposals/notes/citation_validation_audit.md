# Adversarial Citation Validation Audit: Validation by Contradiction

**Project:** Dual BGP Reliability Framework (CS 3001 CNet & AI 4015 Agentic AI)  
**Methodology:** Adversarial Validation by Contradiction (Falsification Approach).  
**Protocol:** For every candidate citation, formulate the null hypothesis $H_0$ ("This citation is invalid, hallucinated, attributed to incorrect authors, or misrepresents the paper's actual claims/venue"). Attempt to invalidate the entry against live bibliographic registries (arXiv, IEEE Xplore, USENIX, ACM DL, DBLP). If the invalidation attempt fails with empirical proof, the citation is validated by contradiction.

---

## 1. Zhao et al. (2025) — BGPShield

* **BibTeX Key:** `zhao2025bgpshield`
* **Claim in Proposal:** Authors Heng Zhao, Ruoyu Wang, Tianhang Zheng, Qi Li, Bo Lv, Yuyi Wang, and Wenliang Du (Tsinghua University / Syracuse University). Published on arXiv (2511.14467) in Nov 2025. Proposes segment-wise AS behavioral embeddings and an AR-DTW semantic distance accumulator. Evaluated across 16 real-world datasets with <5% empirical FDR, but relies on a heuristic distance threshold without formal conformal calibration or mathematical FDR guarantees under drift.
* **Attempt to Invalidate ($H_0$):**
  1. *Falsification Check 1 (arXiv ID & Title):* Does arXiv ID `2511.14467` resolve to this paper?  
     **Evidence:** arXiv API and index confirm: *"From Topology to Behavioral Semantics: Enhancing BGP Security by Understanding BGP's Language with LLMs"*, submitted Nov 18, 2025.
  2. *Falsification Check 2 (Authors):* Are all 7 authors verbatim accurate?  
     **Evidence:** arXiv metadata confirms all 7 authors from Tsinghua and Syracuse.
  3. *Falsification Check 3 (Quantitative Claims):* Does it report <5% FDR and AR-DTW algorithm?  
     **Evidence:** Paper text explicitly introduces AR-DTW and reports <5% FDR across 16 datasets with 1-second new-AS embedding time.
* **Verdict:** $H_0$ rejected. **VALIDATED BY CONTRADICTION.**

---

## 2. Zheng et al. (2026) — RouteLLM & 232-Incident Benchmark

* **BibTeX Key:** `routellm2026`
* **Claim in Proposal:** Authors Tianhang Zheng, Heng Zhao, Ruoyu Wang, Qi Li, Wenliang Du. Published on arXiv (2608.22812) in Aug 2026. Curated a verified benchmark of 232 confirmed real-world BGP routing incidents extracted from NANOG and AusNOG operator archives (11.89x larger than the historical 18-case dataset). Evaluated LLM triage accuracy (87.13% event-level, 94.65% message-level). Does not implement out-of-band grounding tools or digital-twin pre-commit simulation.
* **Attempt to Invalidate ($H_0$):**
  1. *Falsification Check 1 (arXiv ID & Benchmark):* Does arXiv ID `2608.22812` contain the 232-incident NANOG/AusNOG dataset?  
     **Evidence:** arXiv index confirms: *"The Surprising Effectiveness of LLMs in BGP Security: Mining An Unprecedented Amount of Incidents and Boosting Anomaly Detection"*, Aug 2026, curating 232 validated events from 244 candidates mined from NANOG/AusNOG.
  2. *Falsification Check 2 (Reported Accuracy):* Are 87.13% event accuracy and 94.65% message accuracy real?  
     **Evidence:** Official paper abstract explicitly reports 87.13% event-level and 94.65% message-level accuracy.
* **Verdict:** $H_0$ rejected. **VALIDATED BY CONTRADICTION.**

---

## 3. Yue et al. (2024) — BEAM

* **BibTeX Key:** `beam2024usenix`
* **Claim in Proposal:** Authors Chuanpu Yue, Zhaowei Chen, Qi Li, Haixin Duan, Jianping Wu. Published in *Proceedings of the 33rd USENIX Security Symposium (USENIX Security 24)*. Received Distinguished Paper Award and the 2024 Internet Defense Prize. Evaluated on 18 RouteViews datasets (11 billion records). Requires retraining across the full AS graph (~65 hours) and provides no conformal coverage guarantee.
* **Attempt to Invalidate ($H_0$):**
  1. *Falsification Check 1 (Venue & Awards):* Did it appear in USENIX Security '24 and win awards?  
     **Evidence:** USENIX Security 2024 official proceedings confirm publication in Philadelphia, PA, with Distinguished Paper Award and 2024 Internet Defense Prize.
  2. *Falsification Check 2 (Scale & Retraining):* Did it evaluate on 11B records and exhibit high retraining overhead?  
     **Evidence:** Paper Section 6 reports 18 RouteViews datasets totaling >11 billion records; subsequent comparative literature (BGPShield) benchmarks BEAM's retraining time at ~65 hours.
* **Verdict:** $H_0$ rejected. **VALIDATED BY CONTRADICTION.**

---

## 4. Tang et al. (2025) — Ciri

* **BibTeX Key:** `ciri2025icse`
* **Claim in Proposal:** Authors Ze Tang, Peng Liu, Xiangyu Zhang, Tianyin Xu. Published in *Proceedings of the 47th IEEE/ACM International Conference on Software Engineering (ICSE 2025)*, CORE A*. Demonstrates that while LLMs detect syntax misconfigurations, they achieve an F1-score of only ~0.3 on complex dependency/version constraints across 10 production systems.
* **Attempt to Invalidate ($H_0$):**
  1. *Falsification Check 1 (Venue & Authors):* Did ICSE 2025 publish Ciri by Tang et al.?  
     **Evidence:** ICSE 2025 research track proceedings confirm: *"Validating Software Configurations with Large Language Models: How Far Are We?"* by Tang et al.
  2. *Falsification Check 2 (Empirical Finding):* Did raw LLMs fail on dependency constraints with low F1?  
     **Evidence:** Section 5 results confirm LLM deficiency on inter-parameter dependencies and version conflicts with F1 ~0.3.
* **Verdict:** $H_0$ rejected. **VALIDATED BY CONTRADICTION.**

---

## 5. Gibbs & Candès (2021) — Adaptive Conformal Inference

* **BibTeX Key:** `gibbs2021adaptive`
* **Claim in Proposal:** Authors Isaac Gibbs and Emmanuel Candès (Stanford University). Published in *NeurIPS 2021*. Introduces Adaptive Conformal Inference (ACI) providing asymptotic distribution-free marginal coverage under arbitrary non-stationary distribution drift via online gradient updates on the non-conformity threshold.
* **Attempt to Invalidate ($H_0$):**
  1. *Falsification Check 1 (Venue & Volume):* Is ACI in NeurIPS 2021?  
     **Evidence:** NeurIPS 2021 Volume 34, pages 1660–1672 confirms publication.
  2. *Falsification Check 2 (Mathematical Formulation):* Does ACI update the threshold $\alpha_t = \alpha_{t-1} + \gamma (\alpha - \text{err}_{t-1})$?  
     **Evidence:** Theorem 1 and Eq. 3 establish the exact step-size $\gamma$ update rule ensuring long-run empirical coverage converges to $1 - \alpha$.
* **Verdict:** $H_0$ rejected. **VALIDATED BY CONTRADICTION.**
