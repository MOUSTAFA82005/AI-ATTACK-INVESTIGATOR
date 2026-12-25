"""Compressed uploads: a .gz log gives the same report as the plain one, and its limit is the size of the log inside."""

import gzip
import io
import sys
import tarfile
import time
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
from backend.app import main, plans, unpack  # noqa: E402
from backend.app.auth import COOKIE, get_auth  # noqa: E402
from test_api import COMBINED, client  # noqa: E402,F401  (client is a pytest fixture)

LOG = COMBINED.encode()
MB = 1024 * 1024


def send(client, data, name="access.log.gz", url="/investigate"):
    return client.post(url, files={"file": (name, data, "application/gzip")})


@pytest.mark.parametrize("url", ["/investigate", "/analyze"])
def test_a_gz_log_gives_the_same_report(client, url):
    plain, packed = (send(client, d, n, url).json() for d, n in ((LOG, "access.log"), (gzip.compress(LOG), "access.log.gz")))
    assert packed.pop("filename") == "access.log.gz" and plain.pop("filename") == "access.log"
    for r in (plain, packed):
        for key in ("id", "seconds", "created_at", "analysed_at"):
            r.pop(key, None)
    assert packed == plain


def test_the_name_does_not_matter_and_joined_files_are_read_to_the_end(client):
    half = len(LOG.splitlines(True)) // 2
    lines = LOG.splitlines(True)
    joined = gzip.compress(b"".join(lines[:half])) + gzip.compress(b"".join(lines[half:])) + b"\0" * 512
    assert unpack.unpack(joined, MB) == LOG
    assert send(client, joined, "example.com-Dec-2026").status_code == 200


def test_the_limit_is_for_the_log_inside_and_a_bomb_is_stopped_early(client):
    store = get_auth().store
    me = store.user_by_name("tester")["id"]
    client.cookies.set(COOKIE, get_auth().start_session(me))
    store.update_user(me, plan="free")
    bomb = gzip.compress(b"0" * (300 * MB), 1)
    assert len(bomb) < 10 * MB
    started = time.monotonic()
    r = send(client, bomb)
    assert r.status_code == 413 and "log inside this .gz file is larger than 10 MB" in r.json()["detail"]
    assert time.monotonic() - started < 5
    assert store.uses_since(me, 0) == 0  # not counted as one of the 10 analyses
    with pytest.raises(unpack.TooLarge):
        unpack.unpack(gzip.compress(b"x" * 101), 100)
    assert unpack.unpack(gzip.compress(b"x" * 100), 100) == b"x" * 100


def _tar_gz():
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as t:
        info = tarfile.TarInfo("access.log")
        info.size = len(LOG)
        t.addfile(info, io.BytesIO(LOG))
    return out.getvalue()


def _zip():
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("access.log", LOG)
    return out.getvalue()


@pytest.mark.parametrize("data, says", [
    (gzip.compress(LOG)[:-20], "damaged or not complete"),
    (unpack.GZIP + b"not gzip at all", "damaged or not complete"),
    (_tar_gz(), "archive (.tar)"),
    (_zip(), "This is a .zip file"),
    (gzip.compress(b"") * 20_001, "too many parts"),
    (gzip.compress(b" \n"), "file is empty"),
    (gzip.compress(b"hello\nthere\n"), "Unknown log format"),
])  # fmt: skip
def test_what_cannot_be_read_says_why_and_is_not_counted(client, data, says):
    me = get_auth().store.user_by_name("tester")["id"]
    client.cookies.set(COOKIE, get_auth().start_session(me))
    r = send(client, data)
    assert r.status_code == 400 and says in r.json()["detail"]
    assert get_auth().store.uses_since(me, 0) == 0


def test_plain_logs_are_not_touched():
    assert unpack.unpack(LOG, 10) is LOG
    assert plans.PLANS["free"]["max_upload_mb"] == 10 and main.MAX_UPLOAD_MB == 200
