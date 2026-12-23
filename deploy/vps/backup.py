"""Nightly backup of the TALON SQLite database, run by the `backup` service in docker-compose.yml.

Makes a safe copy of the live database (sqlite3 backup API, fine while the app is writing),
gzips it into /backups, deletes copies older than KEEP_DAYS, then sleeps until the next run.
One copy is also made at start, so you can see at once that backups work.
"""
import datetime as dt
import gzip
import os
import shutil
import sqlite3
import sys
import time
from pathlib import Path

DB = Path(os.environ.get("AAI_DB", "/data/app.db"))
OUT = Path(os.environ.get("BACKUP_DIR", "/backups"))
KEEP_DAYS = int(os.environ.get("KEEP_DAYS", "14"))
AT = os.environ.get("BACKUP_AT", "02:30")  # server time (UTC in the container)


def log(msg):
    print(f"[backup] {dt.datetime.now(dt.timezone.utc):%Y-%m-%d %H:%M:%S}Z {msg}", flush=True)


def backup_once():
    if not DB.exists():
        log(f"no database at {DB} yet")
        return
    OUT.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d_%H%M")
    tmp = OUT / f".app-{stamp}.db"
    src = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
    dst = sqlite3.connect(tmp)
    with dst:
        src.backup(dst)
    src.close()
    dst.close()
    final = OUT / f"app-{stamp}.db.gz"
    with open(tmp, "rb") as f, gzip.open(final, "wb") as g:
        shutil.copyfileobj(f, g)
    tmp.unlink()
    cutoff = time.time() - KEEP_DAYS * 86400
    for old in OUT.glob("app-*.db.gz"):
        if old.stat().st_mtime < cutoff:
            old.unlink()
    kept = len(list(OUT.glob("app-*.db.gz")))
    log(f"wrote {final.name} ({final.stat().st_size} bytes); {kept} copies kept")


def seconds_to_next_run():
    h, m = (int(x) for x in AT.split(":"))
    now = dt.datetime.now(dt.timezone.utc)
    nxt = now.replace(hour=h, minute=m, second=0, microsecond=0)
    if nxt <= now:
        nxt += dt.timedelta(days=1)
    return (nxt - now).total_seconds()


def main():
    os.umask(0o077)  # the copies hold accounts and results: only root on the server may read them
    if "--once" in sys.argv:
        backup_once()
        return
    while True:
        try:
            backup_once()
        except Exception as e:  # keep the service alive; the next night tries again
            log(f"FAILED: {e!r}")
        time.sleep(seconds_to_next_run())


if __name__ == "__main__":
    main()
