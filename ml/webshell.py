"""
Web shell rule: a visitor uses a script that somebody planted on the site (/uploads/img_0142.php?c=id).

Why a rule and not the model: such a request carries no payload. "?c=id" is one short word, and a POST to the
shell shows nothing at all in an access log. It is an attack only because of WHERE the script lives and WHAT the
site answered. ml/probes.py covers the opposite case: a shell name the site does NOT have.

Added after the sealed test, product only (analyze_sessions(web_shell_rule=True)); no reported number uses it.

A request counts only when the site SERVED the script (2xx) and did not answer with a page it gives for
everything. Then one of these must be true:
  command   a value is a system command, sent to a script in an upload folder; or, elsewhere, a field named like
            a shell's (cmd, exec...) carries a clear command, on a script almost nobody else opens
  known     the file has the name of a well-known web shell (c99.php, b374k.php...)
  planted   a script in an upload folder that almost nobody else opens, and this visitor sent it a POST, or had
            just uploaded something. Names that ordinary programs use there (index.php, download.php...) are left out
Once a script in an upload folder is found to be a shell, every request that reached it is marked.
"""

import re
from urllib.parse import parse_qsl, unquote

import numpy as np
import pandas as pd

FEW_VISITORS = 3  # a page more addresses than this open is part of the site, not a hidden shell

_EXT = r"\.(?:php\d?|phtml|pht|phar|jspx?|jspf|aspx?|ashx|asmx|cer|cfm|cgi|pl)"
# shell.php, shell.php/x, shell.php.jpg, shell.asp;.jpg
_SCRIPT = re.compile(_EXT + r"(?:$|[/;.])", re.I)
_PLAIN_SCRIPT = re.compile(_EXT + r"$", re.I)
_UPLOAD_DIR = re.compile(
    r"/(?:uploads?|uploaded|uploadfiles?|user_?uploads?|user_?files|avatars?|attachments?|te?mp)/", re.I
)
_KNOWN_SHELL = re.compile(
    r"/(?:c99|c100|r57|wso\d*|b374k|alfa(?:shell)?|indoxploit|webshell|weevely|p0wny(?:-?shell)?|chopper|"
    r"antsword|behinder|godzilla|simple-backdoor|php-backdoor|cmdasp|cmdjsp|jspspy|aspxspy)" + _EXT + "$",
    re.I,
)
# Names a normal program has in such folders (OpenCart lives in /upload/, galleries have /uploads/thumb.php).
_ORDINARY_NAME = re.compile(
    r"/(?:index|default|home|main|uploads?|uploader|uploadify|upload_?files?|download(?:er|s)?|files?|get_?files?|"
    r"get|view(?:er)?|show|display|image|images|img|thumb(?:s|nail)?|timthumb|resize|avatar|attachment|media|ajax|"
    r"api|save|delete|remove|search|process|handler|connector|list|browse|admin|login|config|captcha)" + _EXT + "$",
    re.I,
)
_SHELL_FIELD = re.compile(
    r"^(?:c|cmd|command|cmdline|exec|execute|shell|run|system|passthru|shell_exec)$", re.I
)
_NAMES = (
    "id|whoami|uname|ls|dir|cat|pwd|ps|w|env|set|ver|hostname|ifconfig|ipconfig|netstat|ss|systeminfo|tasklist|"
    "wget|curl|nc|ncat|netcat|nc\\.(?:traditional|openbsd)|bash|sh|python3?|perl|php|powershell|cmd(?:\\.exe)?|"
    "chmod|chown|rm|mv|cp|mkdir|echo|touch|find|grep|head|tail|tar|type|net|crontab|kill|sudo|su|base64"
)
_COMMAND = re.compile(rf"^\s*(?:/(?:usr/)?s?bin/)?(?:{_NAMES})(?:\s.*|[;|&].*)?$", re.I | re.S)
# Clear without knowing the page: words that are not an everyday value of a field called "cmd".
_CLEAR = re.compile(
    r"^\s*(?:whoami|ifconfig|ipconfig|systeminfo|tasklist|uname(?:\s+-\w+)?|netstat(?:\s+-\w+)?|"
    r"id\s*[;|&].*|ls\s+[-/.].*|dir\s+[a-z]:.*|cat\s+[/.].*|(?:wget|curl)\s+\S*(?:https?:|/).*|chmod\s+\S+\s+\S+.*|"
    r"(?:nc|ncat|netcat|nc\.(?:traditional|openbsd))\s+-?\S+\s+\S+.*|(?:ba)?sh\s+-[ci].*|powershell\s+-.*|"
    r"(?:/usr)?/s?bin/\S+.*|net\s+user.*|rm\s+-.*|python3?\s+-c.*)$",
    re.I | re.S,
)

REASON = "This looks like a web shell: a script in an upload folder, or one that takes system commands, and the site ran it"


def _script(path):
    return unquote(str(path or "").split("?", 1)[0].split("#", 1)[0])


def _fields(path, body):
    query = str(path or "").partition("?")[2]
    text = str(body or "")
    pairs = parse_qsl(query, keep_blank_values=True)
    if "=" in text and not text.lstrip().startswith(("{", "[", "<")):
        pairs += parse_qsl(text, keep_blank_values=True)
    if query and "=" not in query:
        pairs.append(("", unquote(query.replace("+", " "))))  # shell.php?id
    return pairs


def _answered_like_home(d, script):
    """Same status and size as the site's front page: the site gives its normal page for any address."""
    if "size" not in d:
        return pd.Series(False, index=d.index)
    size = pd.to_numeric(d["size"], errors="coerce").fillna(0)
    home = set(size[(script == "/") & d["status"].between(200, 299) & (size > 0)])
    return size.isin(home)


def web_shell_rows(d, catch_all=None):
    """
    Series of bool: the requests that reached a web shell.
    d: requests with ip, method, path, status and, when known, body and size, in the order of the log.
    catch_all: requests answered with the site's "not found" page under status 200 (ml/sessions.soft_not_found).
    """
    none = pd.Series(False, index=d.index)
    script = d["path"].map(_script)
    ok = d["status"].between(200, 299) & script.str.contains(_SCRIPT)
    if not ok.any():
        return none
    ok &= ~_answered_like_home(d, script)
    if catch_all is not None:
        ok &= ~catch_all.reindex(d.index)
    if not ok.any():
        return none

    s = pd.DataFrame({"ip": d["ip"], "script": script, "method": d["method"], "path": d["path"]})[ok]
    s["body"] = d["body"][ok] if "body" in d else ""
    folder = s["script"].str.contains(_UPLOAD_DIR)
    few = s["script"].map(s.groupby("script")["ip"].nunique()) <= FEW_VISITORS

    ordinary = s["script"].str.contains(_ORDINARY_NAME)
    in_folder, elsewhere = [], []
    for p, b, usual, rare in zip(s["path"], s["body"], ordinary, few):
        # (the field is named like a shell's, the value is a command, the value is a clear command)
        sent = [(not k or bool(_SHELL_FIELD.match(k)), bool(_COMMAND.match(v)), bool(_CLEAR.match(v)))
                for k, v in _fields(p, b)]
        elsewhere.append(rare and any(named and clear for named, _, clear in sent))
        # A short word such as "id" or "type" is also an everyday value (?sort=id), so it needs more around it.
        in_folder.append(
            any(clear or (word and named and (rare or not usual)) or (word and rare and not usual)
                for named, word, clear in sent)
        )
    command = (folder & np.array(in_folder, dtype=bool)) | np.array(elsewhere, dtype=bool)
    known = few & s["script"].str.contains(_KNOWN_SHELL)

    # An upload that worked, by the same address, before the script was opened.
    uploads = d["method"].isin(["POST", "PUT"]) & d["status"].between(200, 399) & ~ok
    uploads &= script.str.contains(r"upload|attach|avatar|media|import", case=False)
    uploaded = uploads.astype(int).groupby(d["ip"].fillna("")).cummax().astype(bool)[ok]
    hidden = folder & few & s["script"].str.contains(_PLAIN_SCRIPT) & ~ordinary
    planted = hidden & (s["method"].isin(["POST", "PUT"]) | uploaded)

    found = command | known | planted
    shells = set(s["script"][found & folder])
    none[ok] = found | s["script"].isin(shells)
    return none
