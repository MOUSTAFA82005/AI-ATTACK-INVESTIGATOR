"""Uploads that are compressed. A .gz log (cPanel's Raw Access, rotated Nginx and Apache logs, AWS) is unpacked here;
other packed files are refused with a sentence that says what to do.

The type comes from the first bytes, never from the file name. The size limit is for the log INSIDE: unpacking stops
one byte past it, so a tiny file that unpacks to gigabytes (a "zip bomb") costs no more memory than a normal log.
"""

import gzip
import io
import zlib

GZIP = b"\x1f\x8b"
MAX_PARTS = 20_000  # .gz files joined into one; far more than any real log, and unpacking many empty ones is slow
OTHER = {b"PK\x03\x04": ".zip", b"BZh": ".bz2", b"\xfd7zXZ\x00": ".xz", b"\x28\xb5\x2f\xfd": ".zst",
         b"7z\xbc\xaf\x27\x1c": ".7z", b"Rar!\x1a\x07": ".rar"}  # fmt: skip


class Unreadable(ValueError):
    """The message is shown to the user."""


class TooLarge(ValueError):
    pass


def unpack(raw, limit):
    """The log's own bytes: unpacked if `raw` is gzip, unchanged if it is plain text."""
    for magic, kind in OTHER.items():
        if raw.startswith(magic):
            raise Unreadable(f"This is a {kind} file. Unpack it and upload the log inside, or upload it as .gz.")
    if raw.startswith(GZIP):
        if raw.count(GZIP + b"\x08") > MAX_PARTS:
            raise Unreadable("This .gz file is made of too many parts. Unpack it and upload the log inside.")
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as f:  # also reads several .gz files joined into one
                raw = f.read(limit + 1)
        except (OSError, EOFError, zlib.error):
            raise Unreadable("This .gz file is damaged or not complete. Download it again and upload it.") from None
        if len(raw) > limit:
            raise TooLarge
    if raw[257:262] == b"ustar":
        raise Unreadable("This file is an archive (.tar). Unpack it and upload the access log inside.")
    return raw
