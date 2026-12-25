# Results and testing

How TALON INVESTIGATOR was tested, every sealed result, and how to run the tests again. The short version is in the [README](../README.md#tested-before-you-trust-it).

All tests below were **preregistered**. The test data was cut and SHA-256 hashed before any model saw it, and each sealed test was run **once**. Nothing was tuned after a sealed result. Every table also reports a **rules-only baseline**: payload rules plus rule-based sessions, as in `eval/rules.py`.

### The final system (v12) at a glance

v12 keeps the v11 models and adds three code fixes. Its regression run on every older test set gives the same numbers as before, so the rows below describe the system the dashboard runs today. The one exception is the first library row: the v10 detector, before any training on that site. Rules = the rules-only baseline on the same rows.

**Attacks caught**

| Test | Rules only | TALON |
|---|---|---|
| Lab, 7 vulnerable apps, attacks from our traffic generator (SQLi, XSS, traversal, command injection, brute force, scans and more) | 0.598 to 0.994 | **0.988 to 1.000** |
| REST API (VAmPI) | 0.598 | **0.988** |
| GraphQL API (DVGA) | 0.692 | **0.995** |
| University library (Biblio-US17), attack families, site never seen in training (v10 detector, sealed) | 0.077 | **0.744** |
| Same library, two later months, after training on its first five months (v11 detector, sealed) | 0.077 | **0.820** |

**False alarms on real traffic**

| Test | Rules only | TALON |
|---|---|---|
| Lab normal users, 7 apps | up to 29 users | **0** |
| ClarkNet, 300,000 requests, site never seen in training | 1.66% | **0.46%** |
| NASA, 300,000 requests, new month | 0.06% | **0.01%** |
| Zanbil online shop, 400,000 requests, unused part | 0.11% | **0.01%** |
| University library, 1,000,000 normal requests | 0 | **0** |
| secrepo.com, 15 sealed days, 4,208 real visitors | 0.90% | **0.00%** (none blocked) |

**Investigation (lab, 7 apps):** attack stage right 0.96 to 1.00 (rules 0.64 to 0.98); block / rate-limit / allow right 0.99 to 1.00 (rules 0.70 to 0.80).

Sources: `results/final_v12/` (sealed test, regression), `results/final_v9/lab_regression/v12/`, `results/final_v11/sealed/`, `results/final_v10/sealed/`, `results/final_v8/run7/`. Each version's own sealed test follows.

### v12 (tag `v12.0-final-test`): real internet traffic, 15 sealed days

v12 = v11 plus three fixes found on real secrepo.com traffic (dev days Nov 2, 12, 17 2026): a broken link in quotes (`%22http://...%22`) is scored again without the link, an IP that changes its browser name on almost every request is one visitor, and known exploit endpoints and HEAD backup-folder guesses count as probes (also when answered 429). No model was retrained. The sealed test is 15 other days of November 2026 of the same site, hashed before anyone opened them; visitors were labelled by hand from the raw lines before any system ran.

| secrepo.com, 15 sealed days | Rules | v11 | v12 |
|---|---|---|---|
| Attacker visitors caught (83) | 0.313 | 0.145 | **0.313** |
| Normal visitors with any alarm (4,208) | 0.0090 (38) | 0.0045 (19) | **0 (0)** |
| Normal visitors blocked | | 19 | **0** |
| Attackers blocked or rate-limited | | 0.133 | **0.301** |

The preregistered rule (caught at least v11 + 0.05, no more normal visitors blocked, normal alarms at most v11 + 0.01) was met: **BETTER**. v12 did this with **no normal visitor alarmed or blocked**, and it caught 70% of the attackers that sent 10 or more requests (post-hoc). Full table: [`results/final_v12/sealed/SEALED-RESULTS.md`](../results/final_v12/sealed/SEALED-RESULTS.md). v12 is the last version (stop rule in the preregistration).

### v11 (tag `v11.0-final-test`): the detector retrained with Biblio-US17

v11 = v10 plus training on [Biblio-US17](#reproducibility), the access log of the University of Seville library (Jan to May 2017). This data has only method, URI, status and size: no client address, browser or body. So v11 changes the **payload detector only**; every other model is the v10 one. The sealed test is June 1 to July 17 2017 of the same server, cut and hashed before anyone opened a file.

| Biblio-US17, Jun-Jul 2017 (sealed) | Rules | v10 (never saw this site) | v11 (trained on Jan-May) |
|---|---|---|---|
| Recall, macro over 567 attack families (headline) | 0.077 | 0.744 | **0.820** |
| False alarms, 1,000,000 normal requests | 0 | 0.00004 | **0** |
| False alarms, requests the signature tools wrongly flagged | 0 | 0.247 | **0.0115** |
| LVL2/3 recall (secondary, never trained on) | 0 | 0.085 | 0.076 |

The preregistered rule ("v11 recall at least v10 + 0.02, no higher false alarms") was met. The v10 row is an **unseen-site** result. The v11 row is a **same-site** result: it shows that v11 learned this site without losing anything elsewhere, not that it is better on new sites. Before the run, v11 also passed every development check: lab sites, SR-BH, zanbil, ClarkNet and USask are unchanged.

Full table: [`results/final_v11/sealed/SEALED-RESULTS.md`](../results/final_v11/sealed/SEALED-RESULTS.md). Post-hoc analysis (analysis only): [`ANALYSIS.md`](../results/final_v11/sealed/ANALYSIS.md). The whole gain comes from `../` (file access) families. About half of the families all three systems missed are requests for known scanner targets, which led to `ml/probes.py` (added **after** the sealed test, development evidence only: May recall 0.560 to 0.737, no false alarms on ClarkNet, USask or zanbil).

### v10 (tag `v10.0-final-test`)

False alarms on real traffic from sites **never used in training or development**:

| Log | Requests | Rules + rule sessions | v10 payload model | v10 + sessions |
|---|---|---|---|---|
| ClarkNet (unseen site) | 300,000 | 0.0166 | 0.0013 | 0.0046 |
| USask (unseen site) | 300,000 | 0.0015 | 0.0006 | 0.0068 |
| NASA Aug 1995 (same site as training) | 300,000 | 0.0006 | 0.0 | 0.0001 |
| zanbil (same site as training) | 400,000 | 0.0011 | 0.0001 | 0.0001 |

Full table: [`results/final_v10/sealed/SEALED-RESULTS.md`](../results/final_v10/sealed/SEALED-RESULTS.md). How to read it: [`READING.md`](../results/final_v10/sealed/READING.md).

There is one caveat. ClarkNet and USask have no user-agent field, so the main v10 change (telling visitors apart by browser) was not exercised by this sealed test. The bigger session gains were measured on development logs only and are optimistic.

### v9 (tag `v9.0-final-test`)

These are whole data sources the model never saw. Full table: [`results/final_v9/sealed/SEALED-RESULTS.md`](../results/final_v9/sealed/SEALED-RESULTS.md).

| Source | Measure | Rules | v8 | v9 |
|---|---|---|---|---|
| WordPress firewall dataset (ModSec-WP) | SQLi recall | 0.948 | 0.988 | 0.984 |
| | XSS recall | 0.947 | 0.968 | 0.951 |
| | RCE recall | 0.548 | 0.907 | 0.683 |
| | False alarms, payload | 0.128 | 0.401 | 0.128 |
| Indonesian web server logs | False alarms, payload | | 0.466 | 0.0004 |
| Glastopf honeypot | Attacker IPs flagged, payload | 0.099 | 0.218 | 0.115 |

Post-hoc analysis: [`results/final_v9/sealed/ANALYSIS.md`](../results/final_v9/sealed/ANALYSIS.md).

### Lab sites and real tools (run7, v8)

The lab covers seven vulnerable apps, plus WebGoat, which was never used in training. Attacks come from real tools: sqlmap, nikto, gobuster, feroxbuster, wfuzz, hydra, medusa and dalfox.

| | ML | Rules |
|---|---|---|
| Attack F1 on the 7 known sites | 0.970 to 0.996 | 0.68 to 0.994 |
| False alarms on normal users | 0 | |

See [`results/final_v8/run7/RUN7-RESULTS.md`](../results/final_v8/run7/RUN7-RESULTS.md).

---

## Reproducibility

- **Frozen versions are git tags.**
  - `v12.0-final-test` is the last version and the app's current one: v11 models plus three code fixes, no retraining. `v11.0-final-test` (v10 + Biblio-US17 detector), `v10.0-final-test`, `v9.0-final-test` and `v8.0-final-test` are earlier ones.
  - Each `results/final_vN/` folder has a `PREREGISTRATION.md` with its amendments, `hashes.txt` (the sealed data), `model_hashes.txt` (the exact models), the sealed results and the development checks.
  - Training and evaluation logs of v10 are in `results/final_v10/logs/`.
- **Sealed data is never opened** before its single run (`data/sealed/`, not committed).
- **Datasets** are not committed (size and licences). They are:
  - CSIC 2010
  - HttpParams
  - SR-BH 2020
  - Glastopf
  - AIT-LDS v1.1
  - ModSec-WP
  - zanbil
  - secrepo
  - NASA
  - ClarkNet
  - USask
  - the Indonesian web server logs
  - Biblio-US17 (University of Seville, CC BY-NC-ND 4.0, research use, doi:10.12795/11441/148254). Its licence asks that these be cited:
    - J. E. Díaz-Verdejo, A. Estepa, R. Estepa, G. Madinabeitia, J. Muñoz-Calle. "A methodology for conducting efficient sanitization of HTTP training datasets." *Future Generation Computer Systems* 109, 67-82, 2020. doi:10.1016/j.future.2020.03.033
    - J. E. Díaz-Verdejo, R. Estepa, A. Estepa, J. Muñoz-Calle, G. Madinabeitia. "Biblio-US17: A large real and labeled URI dataset for website modelling towards anomaly-based intrusion detection systems." (DOI pending)
- **Training (v10)**, from `data/processed/`:

  ```powershell
  python -m ml.train_detector --v10
  python -m ml.train_attack_type --srbh-days <SR-BH dev days>
  python -m ml.train_stage --ait-hosts cup,insect
  python -m ml.train_defense
  python -m ml.train_next_step
  ```

  The context model of v10 is the v9 one (`python -m ml.train_context`). The exact days and amendments are in `results/final_v10/PREREGISTRATION.md`.
- **Training (v11 detector):** `python -m eval.v11_convert` (Biblio-US17 development months), then `python -m ml.train_detector --v11 train,holdout --out models/archive/v11/detector.joblib`. Details in `results/final_v11/PREREGISTRATION.md`.
- **The sealed tests:** v10: `python -m eval.v10_sealed_test convert`, then `run --tag v10`, then `report`. v11: `python -m eval.v11_sealed_test convert`, then `run`. v12: `python -m eval.v12_label` (labels first), then `python -m eval.v12_sealed_test run --tag v12`, then `report`. Each was run once. `convert` checks the hashes first. The steps are in the scripts' docstrings.
