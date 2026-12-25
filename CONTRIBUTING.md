# Contributing to TALON INVESTIGATOR

Found a bug, a missed attack or a false alarm? Tell us from **Account > Feedback** on [talon-investigator.me](https://talon-investigator.me), or propose a change here.

## Propose a change

1. Fork the repository and create a branch from `main`.
2. Set it up with [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).
3. Keep the change to one subject, and add a test for it.
4. Run `python -m pytest tests`.
5. Open a pull request to `main`. Say what changes for the user and how you checked it.

`main` is the version that runs on the site. It is protected and only changes through a pull request. `devlope` follows it.

## Rights

TALON INVESTIGATOR is not open source. You may run a copy on your own computer only to prepare a change for us. By proposing a change you confirm that it is your own work, and you allow the owners to use, change, sell and license it as part of TALON, for ever and without payment. See [LICENSE](LICENSE).

## Rules

- Never commit logs, datasets, model files, `config/` (e-mail password) or `var/` (accounts database). `.gitignore` blocks them.
- Never put a real log line, address, password or token in a pull request. Use made-up ones and documentation addresses such as `203.0.113.0/24`.
- Never edit anything under `results/final_v*/` after its sealed run, and never open `data/sealed/`.
- Code, comments and docs are written in English.
- The site loads no outside scripts, styles or fonts.

## Ethics

All attack scripts run only against our own lab on 127.0.0.1. Never point them at any other site.
