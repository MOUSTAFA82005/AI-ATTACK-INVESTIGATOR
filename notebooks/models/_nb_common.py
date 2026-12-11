"""Shared helpers for the per-model notebooks in notebooks/models (setup, dev data, charts).

Evaluation data = the run7 lab runs (data/raw/<site>_generated_run7.log + data/labels/requests_*run7.csv):
7 lab sites + WebGoat (a site no model was trained on). No ml/train_*.py script reads run7: it was the
v8 final test (results/final_v8/run7) and has been the regression set since (results/final_v9/lab_regression).
It is development data, NOT the v12 sealed test (secrepo, whose data stays in data/sealed and is not read here).
"""
import os
import sys
import time
import warnings
from pathlib import Path

warnings.filterwarnings("ignore")

ROOT = Path(__file__).resolve().parents[2]
os.chdir(ROOT)
sys.path.insert(0, str(ROOT))
os.environ.setdefault("AAI_DB", str(ROOT / "var" / "notebook.db"))   # never the app's real accounts DB

import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

pd.set_option("display.width", 160)
pd.set_option("display.max_colwidth", 70)
plt.rcParams.update({"figure.figsize": (9, 4), "axes.grid": True, "grid.alpha": .3,
                     "axes.spines.top": False, "axes.spines.right": False})

SITES = ["juiceshop", "dvwa", "bwapp", "mutillidae", "dvna", "vampi", "dvga", "webgoat"]
CACHE = ROOT / "var" / "nb_cache" / "run7_dev.pkl"
DEMO_LOG = ROOT.parent / "DEFENCE" / "04_Demo_logs" / "demo_shop_with_body.log"
SEALED_FILE = "results/final_v12/sealed/SEALED-RESULTS.md"

# Numbers copied from results/final_v12/sealed/SEALED-RESULTS.md (v12 sealed test, run once:
# secrepo.com, 15 unseen days of November 2026, 83 attacker visitors, 4208 normal visitors).
SEALED = pd.DataFrame({
    "system": ["rules + rule sessions (baseline)", "v11 (app)", "v12 (app, final)"],
    "attackers caught": [0.313, 0.145, 0.313],
    "normal visitors with alarm": [0.0090, 0.0045, 0.0000],
    "normal visitors blocked": [np.nan, 19, 0],
    "attackers blocked or rate-limited": [np.nan, 0.133, 0.301],
}).set_index("system")
SEALED_BY_SIZE = pd.DataFrame({
    "requests sent by the attacker": ["1", "2", "3-4", "5-9", "10 or more"],
    "attackers": [38, 5, 6, 7, 27], "v12 caught": [2, 0, 3, 2, 19], "rules caught": [1, 0, 3, 2, 20],
}).set_index("requests sent by the attacker")


def run_paths(site, tag="run7"):
    prefix = "" if site == "juiceshop" else site + "_"
    return (ROOT / "data" / "raw" / f"{site}_generated_{tag}.log",
            ROOT / "data" / "labels" / f"requests_{prefix}{tag}.csv",
            ROOT / "data" / "labels" / f"sessions_{prefix}{tag}.csv")


def load_dev():
    """(requests, sessions, next-step table) of the full pipeline on every run7 site, cached in var/."""
    if CACHE.exists():
        return pd.read_pickle(CACHE)
    import eval.final_test as ft
    reqs, sess, nxt = [], [], []
    t0 = time.time()
    for site in SITES:
        log, labels, slabels = run_paths(site)
        if not (log.exists() and labels.exists()):
            print("skipped (not found):", site)
            continue
        req, ses, _ = ft.run(log, labels)
        req, ses = ft.investigate(req, ses)
        ses["true_action"] = ft.true_actions(req, ses).values
        req["site"], ses["site"] = site, site
        reqs.append(req)
        sess.append(ses)
        if slabels.exists():
            s = ft.next_step_summary(req, slabels)
            s["site"] = site
            nxt.append(s)
        print(f"{site:11} {len(req):5} requests  ({time.time() - t0:.0f} s)")
    out = (pd.concat(reqs, ignore_index=True), pd.concat(sess, ignore_index=True), pd.DataFrame(nxt).set_index("site"))
    CACHE.parent.mkdir(parents=True, exist_ok=True)
    pd.to_pickle(out, CACHE)
    return out


def load_demo():
    """The demo log of the presentation (DEFENCE/04_Demo_logs/demo_shop_with_body.log), parsed."""
    from backend.app.log_parser import decode, parse_log_detailed
    rows, skipped, fmt = parse_log_detailed(decode(DEMO_LOG.read_bytes()))
    df = pd.DataFrame(rows)
    print(f"{DEMO_LOG.name}: format {fmt}, {len(df)} requests parsed, {skipped} lines skipped")
    return df


def confusion(y_true, y_pred, labels, title, ax=None):
    """Confusion-matrix chart + precision / recall / F1 table."""
    from sklearn.metrics import ConfusionMatrixDisplay, classification_report
    ax = ax or plt.subplots(figsize=(1.1 * len(labels) + 3, 1.0 * len(labels) + 2.5))[1]
    ConfusionMatrixDisplay.from_predictions(y_true, y_pred, labels=labels, ax=ax, colorbar=False,
                                            cmap="Blues", xticks_rotation=45)
    ax.grid(False)
    ax.set_title(title)
    plt.tight_layout()
    plt.show()
    rep = classification_report(y_true, y_pred, labels=labels, output_dict=True, zero_division=0)
    return pd.DataFrame(rep).T.round(3)


def importance_chart(values, names, title, n=15, color="#72B7B2"):
    s = pd.Series(values, index=names).sort_values().tail(n)
    s.plot.barh(color=color, figsize=(8, 0.32 * len(s) + 1.2), title=title)
    plt.xlabel("importance (XGBoost gain share)")
    plt.tight_layout()
    plt.show()
    return s[::-1].round(3)


def sealed_chart(cols=("attackers caught",), alarm=True, title="v12 sealed test (secrepo, 15 unseen days)"):
    n = 1 + bool(alarm)
    fig, ax = plt.subplots(1, n, figsize=(6.5 * n, 4))
    ax = np.atleast_1d(ax)
    SEALED[list(cols)].plot.bar(ax=ax[0], rot=12, color=["#4C78A8", "#E45756", "#54A24B"][:len(cols)],
                                title="83 attacker visitors (higher is better)")
    ax[0].set_ylim(0, 1)
    for c in ax[0].containers:
        ax[0].bar_label(c, fmt="%.3f", fontsize=8)
    if alarm:
        (SEALED[["normal visitors with alarm"]] * 100).plot.bar(ax=ax[1], rot=12, color="#F58518", legend=False,
                                                                title="4208 normal visitors: % with an alarm (lower is better)")
        for c in ax[1].containers:
            ax[1].bar_label(c, fmt="%.2f%%", fontsize=8)
    fig.suptitle(title + f"  ·  source: {SEALED_FILE}", fontsize=10)
    plt.tight_layout()
    plt.show()
