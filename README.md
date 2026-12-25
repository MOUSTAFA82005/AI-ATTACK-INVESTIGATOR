<a href="https://talon-investigator.me"><img src="frontend/static/img/share.png" alt="TALON INVESTIGATOR: find the attacks in your web logs" width="100%"></a>

# TALON INVESTIGATOR

**Upload your web server's access log. See who attacked your site, how far they got, what to block and what to fix.**

**[Open TALON INVESTIGATOR](https://talon-investigator.me)** · [See a sample report](https://talon-investigator.me/sample) · [Guides](https://talon-investigator.me/guides)

Your server already writes every request into a log, attacks included. TALON reads that log for you and turns it into a case file. There is nothing to install and nothing to change on your site.

> TALON is in **beta** and free to use. Features may change and results can be wrong, so review them before you act.

---

## What you get

- **The attacks.** Every request is scored, and each attack gets its type: SQL injection, XSS, path traversal, command injection, web shells, brute force, scanning and more.
- **The attackers.** Requests are grouped by visitor, so you see one person's whole visit instead of thousands of separate lines.
- **How far they got.** Recon, intrusion, exploitation or data theft, and what they are likely to try next.
- **What to do.** Block, rate-limit or allow, with rules for Nginx, Apache, iptables and ModSecurity.
- **How to fix it.** The weakness they went for, with the matching OWASP and CWE entry and the steps that close it.
- **Why.** Every verdict comes with its reasons in plain sentences.

![The summary of a report: 317 attack requests from 8 suspicious visitors](frontend/static/img/docs/report-summary.webp)

What each plan opens is on the [pricing section](https://talon-investigator.me/#pricing). Paid plans are coming soon.

## How to use it

1. **Get your access log.** [Where to find it](https://talon-investigator.me/guides/where-to-find-access-logs) on Nginx, Apache, IIS, Docker, cPanel and AWS.
2. **Upload it.** Nginx and Apache formats, W3C / IIS, AWS load balancer and JSON lines, plain or as `.gz`. The format is detected by itself.
3. **Read the report.** Start with the visitors marked critical, then open Fixes and rules.

No log at hand? The [sample report](https://talon-investigator.me/sample) opens without an account.

## How it works

```
access log ─► every request scored ─► visitors followed ─► attack type and stage ─► action and fix
```

Detection is done by our own trained models, helped by a few written rules. The models look at the shape of what a visitor sends and how the visit behaves, not at the words of one site, so they also work on sites they have never seen. The model behind the site today is called **Peregrine**.

Your log is analysed on our own server. It is not sent to any outside AI service.

## Tested before you trust it

Each version is tested on logs that were locked away first: sealed with a hash, with the pass rule written down in advance, and run once. A plain rules-only detector runs on the same rows, so you can see what the models add.

| Sealed test | Rules only | TALON |
|---|---|---|
| Attacks caught, REST and GraphQL APIs (lab) | 68% | **98%** |
| Attacks caught, a library site it had never seen, average over 567 attack types (an earlier version of the detector) | 7.7% | **74.4%** |
| False alarms, 15 days of a public website, 4,208 real visitors | 0.90% | **0.00%** |
| False alarms, 300,000 requests of a site it had never seen | 1.66% | **0.46%** |

It does not catch everything. On those 15 days it found 31% of the attacking visitors, the same as the rules; most of the ones it missed sent fewer than 10 requests. [What TALON can miss](https://talon-investigator.me/guides/what-talon-can-miss) explains the limits. All results, good and bad, are in [docs/RESULTS.md](docs/RESULTS.md).

## Your data

- The uploaded log is analysed in memory and is not kept.
- Passwords, tokens, session ids and card numbers are masked in the report.
- On Free, reports are not saved on the server. Saved reports belong to your account only, and you can delete them at any time.
- Every login needs a second step: a code sent to your e-mail.
- No ads and no outside trackers or scripts.

Details: [Privacy Policy](https://talon-investigator.me/privacy) · [Terms of Use](https://talon-investigator.me/terms) · [how the site is secured](docs/DEVELOPMENT.md#security-of-the-site)

## For developers

| | |
|---|---|
| [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) | Run it on your computer, how the code is laid out, plans, security, tests |
| [docs/RESULTS.md](docs/RESULTS.md) | Every sealed test, the datasets and how to repeat them |
| [docs/PROJECT-SUMMARY.md](docs/PROJECT-SUMMARY.md) | TALON on one page |
| [deploy/vps/DEPLOY.md](deploy/vps/DEPLOY.md) | Put it on a server |
| [CONTRIBUTING.md](CONTRIBUTING.md) | How to propose a change |

Built with Python, FastAPI, XGBoost and SQLite. The site is plain HTML, CSS and JavaScript, with no build step.

**Use it responsibly.** The attack traffic in this repository was only ever sent to our own lab, vulnerable apps on 127.0.0.1. Never point these scripts at a site that is not yours.

## Rights

© 2026 the owners of TALON INVESTIGATOR. All rights reserved. This is not open source: you can read the code here, but copying it, offering it as a service or using the models, name or logo needs our written permission. See [LICENSE](LICENSE).

---

[talon-investigator.me](https://talon-investigator.me)
