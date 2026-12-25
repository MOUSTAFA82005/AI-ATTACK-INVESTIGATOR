# Development

How to run TALON INVESTIGATOR on your own computer, and how it is built. To put it on a server, see [deploy/vps/DEPLOY.md](../deploy/vps/DEPLOY.md).

1. [Run it on your computer](#run-it-on-your-computer)
2. [Models and code](#models-and-code)
3. [The dashboard](#the-dashboard)
4. [Plans](#plans)
5. [Security of the site](#security-of-the-site)
6. [Repository layout](#repository-layout)
7. [Tests](#tests)

---

## Run it on your computer

The commands are for Windows PowerShell.

You need Python 3.11. Docker Desktop with WSL2 is needed only for the lab.

Clone into a **short path** such as `C:\projects`. Windows refuses very long file paths unless "long paths" is turned on, and `pip` then fails while unpacking some packages.

```powershell
cd C:\projects
git clone https://github.com/MOUSTAFA82005/AI-ATTACK-INVESTIGATOR.git
cd AI-ATTACK-INVESTIGATOR
python -m venv .venv
.venv\Scripts\activate
pip install -r deploy/requirements.txt    # the exact versions the models were trained and tested with
pip install -r requirements.txt           # adds the notebook, plotting and test tools; keeps the pinned versions
```

### 1. Put the models in place

Model files are not in git. Download [`talon-models-v12.zip`](https://github.com/MOUSTAFA82005/AI-ATTACK-INVESTIGATOR/releases/download/v12.0-final-test/talon-models-v12.zip) from the [`v12.0-final-test` release](https://github.com/MOUSTAFA82005/AI-ATTACK-INVESTIGATOR/releases/tag/v12.0-final-test) and unpack it in the project folder; the files land in `models/`:

```powershell
Expand-Archive talon-models-v12.zip -DestinationPath . -Force
```

The zip holds these files, plus `model_hashes.txt` to check them. v12 retrained nothing: the app's `detector.joblib` is the v11 detector, and the other files are the frozen v10 set.

- `detector.joblib`
- `context.joblib`
- `attack_type.joblib`
- `stage.joblib`
- `block_rules.joblib`
- `next_step.json`

You can also train them yourself (see [Reproducibility](RESULTS.md#reproducibility)). Their SHA-256 hashes are in `results/final_v12/model_hashes.txt`, the exact files used by the v12 sealed test. Without the models the site still starts, but an upload answers 503.

### 2. E-mail settings (optional on your own laptop)

Login and sign-up codes are sent by e-mail. Copy `deploy/mail.env.example` to `config/mail.env` and fill it in. For Gmail, use an **App Password** (16 letters), not your normal password. `config/` is never committed.

To set the password without typing it into a file:

```powershell
python -m backend.app.mailer --set-password          # asks for the password, saves it to config/mail.env
python -m backend.app.mailer you@example.com         # sends a test e-mail
```

Without any e-mail settings the server runs in **console mode**: codes are printed in the server window instead of being sent. This is meant for local testing only. Behind a proxy (`AAI_BEHIND_PROXY=1`), console mode is refused.

### 3. Start the server

```powershell
.venv\Scripts\python.exe -m uvicorn backend.app.main:app
```

- Open http://127.0.0.1:8000, then sign up. The first account works as soon as its e-mail is confirmed.
- http://127.0.0.1:8000/health shows `"model_loaded": true` when the models were found.

### 4. Manage accounts from the server

```powershell
python -m backend.app.auth --help    # create, list, approve, disable, enable, reset-password, set-email, rename, delete
```

Set `AAI_SIGNUP_APPROVAL=1` if new accounts must be approved: `python -m backend.app.auth approve <email>`.

Every account has a **plan** (see [Plans](#plans)). New accounts start on Free; accounts made before plans existed become Pro. Change a plan with:

```powershell
python -m backend.app.auth set-plan <user name or e-mail> pro      # free, pro, max or ultra
```

### 5. The lab (only for producing new training or test traffic)

```powershell
cd lab
docker compose up -d                                         # Juice Shop behind Nginx on 127.0.0.1:8080
docker compose -f docker-compose.yml -f docker-compose.extra.yml up -d   # + DVWA, bWAPP, DVNA, VAmPI, DVGA, Mutillidae, WebGoat
```

Access logs are written to `lab/logs/`, which is not committed.

### 6. Log request bodies (recommended for your own server)

Most access logs do not record what a form or API call sent, so attacks inside POST bodies cannot be seen. TALON reads the body whenever the log has it. On Nginx (as a reverse proxy, where it reads the body), add one field at the end of the usual combined line:

```nginx
http {
    log_format combined_body escape=json
        '$remote_addr - - [$time_local] "$request" $status $body_bytes_sent '
        '"$http_referer" "$http_user_agent" "$request_body"';
    access_log /var/log/nginx/access.log combined_body;
}
```

This is the format of the lab (`lab/nginx/`). JSON logs work too: put the body in a `request_body` (or `body`) key. Bodies can hold passwords. TALON replaces them with `***` in its results, but the log file on the server still has them, so keep it readable by administrators only.

---

## Models and code

| Step | Model | Code |
|---|---|---|
| Read the log | Detects the format by itself: combined, vhost, common, W3C/IIS, AWS ALB, JSON lines. UTF-8 or UTF-16, plain or `.gz`. | `backend/app/log_parser.py`, `backend/app/unpack.py` |
| Is this request an attack? | XGBoost (binary) on hand-made, site-independent features of method, path, query and body. Threshold 0.7 ("sensitive", preregistered) or 0.8 ("quiet"). | `ml/detector.py`, `ml/features.py` |
| Known scanner targets | A list of files scanners look for (backups, dumps, config and version-control files), counted only when the site answered 403/404/410. It marks a scan in the session layer, never a payload attack. | `ml/probes.py` |
| What is this visitor doing? | XGBoost (normal, brute force, enumeration, scan) on per-visitor behaviour. A visitor is an IP plus a browser with the digits removed, with gaps under 30 minutes. | `ml/context_model.py`, `ml/sessions.py` |
| Attack type | XGBoost (SQLi, XSS, traversal, command injection, SSTI, SSRF, XXE, ...) | `ml/attack_type.py` |
| Attack stage | XGBoost (recon, intrusion, exploitation, data theft) | `ml/stage.py` |
| Next step | Markov chain over attack steps | `ml/next_step.py` |
| Action | Decision tree (block, rate limit, allow), plus one fixed rule: a critical session is always blocked | `ml/defense.py` |
| Fix | k-NN (TF-IDF) over a 24-entry knowledge base (OWASP / CWE) | `ml/knowledge_base.py` |
| Review mark | Isolation Forest (unsupervised). It flags unusual requests and never changes a verdict. | `ml/outliers.py` |
| Why? | The features that pushed the detector, in plain sentences | `ml/explain.py` |

Secrets in the results are replaced with `***` after the models have run, so detection is not affected. That covers passwords, tokens, session ids, card numbers and similar fields (`backend/app/privacy.py`).

---

## The dashboard

The site has these pages:

- **Overview:** totals, trend, top attackers.
- **New investigation:** upload a log and choose the sensitive or quiet mode.
- **Investigations:** every saved result, with Summary, Visitors, Requests and Fixes tabs. The Summary also shows any **distributed campaign**: many addresses that send only probe requests with the same browser name (a botnet spread over many addresses), with one-click block rules for all of them (`backend/app/campaigns.py`).
  Requests the detector was close to calling attacks (score from 0.5 up to the threshold) get a **Needs a look** mark and their own filter; it is a review mark only and never changes a verdict.
- **Attackers:** attackers seen across all logs.
- **Recent.**
- **Notifications.**
- **Search:** press `/` to open it.
- **Account:** password change, and **Trusted addresses** (your own IPs or networks, such as an office NAT or your proxy). Visitors from them are still scored and shown but never blocked or rate-limited; detection itself does not change (`backend/app/trusted.py`).

A result can be saved as JSON and opened again later.

---

## Plans

Plans live in `backend/app/plans.py` and are enforced by the server. A plan is changed with the `set-plan` command above. Every plan runs the same models with the same thresholds; plans decide what the report shows and keeps, never what is detected.

Paid plans have no limit on analyses and nothing that resets by time, so an account under attack can always check its next log. Free has 10 analyses per calendar month (UTC), counted again on the 1st.

Paid plans are coming soon: there is no payment yet, every new account starts on Free, and TALON is free during the beta. The site shows the paid plans with a quiet "Coming soon" instead of a buy button, and the server's lock message says the same (`plans.upgrade_text`). Until payments exist, the owner can move an account with `set-plan`.

| Plan | Price | Analyses | Largest log | Saved | Opens |
|---|---|---|---|---|---|
| Free | $0 | 10 a month | 10 MB | nothing | attacks, attack types, attackers in the log |
| Pro | $20 a month ($220 a year) | unlimited | 50 MB | unlimited | + how to fix each attack, stages and next step, block rules in every format (Nginx, Apache, iptables, ModSecurity), trusted addresses, download as JSON |
| Max | $80 a month ($880 a year) | unlimited | 100 MB | unlimited | + Attackers page across logs, priority support |
| Ultra | $200 a month ($2,200 a year) | unlimited | 200 MB | unlimited | + first in line when the server is busy, priority support, 20% reseller discount, early access to new models |

The server takes the parts a plan does not open out of every result it sends (`plans.gate`, 402 on the trusted-list API), so they cannot be read through the API either; saved results are kept whole and shown as the current plan allows. Old `partner` accounts became `ultra`. Fair use instead of limits: one analysis at a time per account (a second one waits for its turn), and an account sending more than 10 logs a minute is slowed down and logged, never refused. 200 MB logs still need a load test on the real server.

---

## Security of the site

**Accounts and login**
- Every account has a user name, an e-mail and a password.
- Logging in takes the password plus a 6-digit code sent by e-mail. The code works once, for 10 minutes, with at most 5 tries.
- Passwords are stored only as salted scrypt hashes. A new password needs 12+ characters, upper and lower case, a number and a symbol, and must not be common or contain the user name.

**Sessions**
- The session cookie is a random token marked `HttpOnly` and `SameSite=Strict`. It is `Secure` over HTTPS.
- A session ends after 8 hours, or after 2 hours without any request.

**Rate limits**
- Per address: 5 failed attempts per minute.
- Per account: 10 failed attempts per 15 minutes, counted from any address.
- At most 5 e-mails to one address per hour.

**No account leaks**
- Signing up with an address that already has an account gets the same answer as a new sign-up. The owner gets an e-mail instead, so nobody can test which addresses have accounts.
- Changing the password needs the current password and an e-mailed code. It also logs out every session and sends the owner a notice.

**Browser protection**
- A strict Content Security Policy: only this site's own files, no inline scripts or styles, no CDN. Fonts are bundled.
- `nosniff`, no framing, `no-referrer`.
- Cross-site requests that change something are refused.
- HSTS over HTTPS.
- Results are never cached by the browser.

**Load limits**
- Uploads are limited by the plan. A `.gz` log counts at its unpacked size.
- Analyses run in worker threads: one per account and two in total.
- Each account only sees its own investigations.
- The API description pages (`/docs`, `/openapi.json`) are off. Set `AAI_API_DOCS=1` to turn them on locally.

**Hosting**
- The `Dockerfile` builds the hosted app: the code and the frozen models only, no data.
- Set `AAI_BEHIND_PROXY=1` behind one HTTPS proxy.
- `AAI_ADMIN_EMAIL` and `AAI_ADMIN_PASSWORD` create the first account on a host without a console.

---

## Repository layout

```
backend/app/   FastAPI app: log parser, /investigate and /analyze, accounts, e-mail codes, saved results
frontend/      Landing page, login, dashboard (plain JS + CSS, no build step, no CDN)
ml/            Features, models and their training scripts
eval/          Evaluation scripts: rules baseline, preregistered tests, development checks (index in eval/README.md)
results/       Preregistrations, hashes and results of every frozen version (final_v8 to final_v12)
lab/           Docker lab (vulnerable apps behind Nginx) and the traffic generator
notebooks/models/  One notebook per final model (M1 detector to M9 SHAP): algorithm, chart, evaluation, sealed result
notebooks/     Earlier experiments (CSIC baseline, model comparison, SHAP, ...)
tests/         pytest suite
deploy/        Pinned requirements for the hosted app, e-mail settings template
docs/          Development guide, results and testing, one-page summary
data/, models/, config/, var/   Local only (datasets, model files, settings, accounts database); never committed
```

---

## Tests

```powershell
python -m pytest tests
```

There are 498 tests. They cover:

- the parser on every format;
- the features and every model step;
- the API;
- accounts, codes, sessions and rate limits;
- plans and their limits;
- the security headers;
- the masking of secrets.

The account and API tests need no mail server: e-mails are captured in a list.
