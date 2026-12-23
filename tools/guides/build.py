"""Build the guide pages of the site: tools/guides/pages/*.html -> frontend/guides/*.html.

    python tools/guides/build.py            # needs bash, grep and awk (Linux, macOS or WSL)

A page starts with "key: value" lines, then "---", then plain HTML with four extras:

    ```run ... ```      a command, run on the example log to make sure that it works
    ```show ... ```     the same, and its real output is printed under it
    ```code ... ```     text to copy; not run
    {{note}}            the sentence about the log format
    {{img:file|alt}}    a picture from frontend/static/img/docs

To add a guide: write the page, add its name to ORDER, run this file, and raise ?v= when the CSS or JS changed.
The server finds the new page by itself (GUIDES in backend/app/main.py) and puts it in the sitemap.
"""
import html
import json
import re
import subprocess
import tempfile
from pathlib import Path

import example_log

HERE = Path(__file__).resolve().parent
FRONTEND = HERE.parents[1] / "frontend"
SITE = "https://talon-investigator.me"
VERSION = "ink80"
UPDATED = ("2026-12-24", "24 December 2026")

ORDER = [
    "website-attacked-check-logs", "where-to-find-access-logs", "how-to-read-an-access-log",
    "find-sql-injection-in-access-log", "find-brute-force-in-nginx-apache-logs", "find-xss-in-access-log",
    "find-path-traversal-in-access-log", "find-web-shell-in-access-log", "find-id-enumeration-in-access-log",
    "find-scanners-and-fake-bots",
    "block-ip-address-nginx-apache", "block-attacks-with-fail2ban", "real-visitor-address-behind-proxy",
    "make-access-log-more-useful",
    "your-first-investigation", "read-the-report", "supported-log-formats", "what-talon-can-miss",
    "attack-signs-cheat-sheet", "glossary",
]
GROUPS = {
    "Start here": "New to logs, or in the middle of an attack.",
    "Find an attack": "One guide for each kind, with commands to copy.",
    "Protect your site": "Block, slow down, and be ready for next time.",
    "Use TALON INVESTIGATOR": "From the first upload to the finished report.",
    "Reference": "To keep open while you work.",
}
NOTE = ('<p class="note">The commands run on Linux, macOS and WSL, and expect the usual <em>combined</em> log format. '
        'The addresses and lines shown are made up.</p>')


def read(slug):
    head, body = (HERE / "pages" / f"{slug}.html").read_text(encoding="utf-8").split("\n---\n", 1)
    page = dict(line.split(": ", 1) for line in head.strip().split("\n"))
    page.update(slug=slug, path=f"/guides/{slug}", body=body.strip())
    assert page["group"] in GROUPS and len(page["description"]) <= 170, slug
    return page


def pre(kind, label, text):
    return f'<pre class="{kind}" tabindex="0" aria-label="{label}"><code>{html.escape(text, quote=False)}</code></pre>'


def render(body, folder):
    def block(m):
        kind, text = m[1], m[2]
        if kind == "code":
            return pre("code", "Example to copy", text)
        done = subprocess.run(["bash", "-c", text], capture_output=True, text=True, cwd=folder, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        assert not done.stderr and done.returncode in (0, 1), (text, done.stderr)
        out = done.stdout.strip("\n")
        if kind == "run":
            return pre("cmd", "Command", text)
        assert out, ("prints nothing", text)
        return pre("cmd", "Command", text) + "\n" + pre("out", "Example output", out)

    body = re.sub(r"```(run|show|code)\n(.*?)\n```", block, body, flags=re.S)
    body = re.sub(r"\{\{img:([\w.-]+)\|(.*?)\}\}", picture, body)
    return body.replace("{{note}}", NOTE)


def picture(m):
    from PIL import Image
    width, height = Image.open(FRONTEND / "static" / "img" / "docs" / m[1]).size
    return (f'<img class="shot" src="/static/img/docs/{m[1]}?v={VERSION}" width="{width}" height="{height}" '
            f'loading="lazy" alt="{html.escape(m[2])}">')


def add_ids(body):
    """Give every h2 an id, and return the list for "On this page"."""
    toc = []

    def h2(m):
        text = re.sub("<[^>]+>", "", m[1])
        plain = re.sub(r"^\d+\. ", "", html.unescape(text)).lower()
        slug = re.sub(r"[^a-z0-9]+", "-", plain).strip("-")
        assert slug not in [i for i, _ in toc], slug
        toc.append((slug, text))
        return f'<h2 id="{slug}">{m[1]}</h2>'

    return re.sub(r"<h2>(.*?)</h2>", h2, body), toc


def side(pages, current):
    def item(path, text):
        here = ' aria-current="page"' if path == current else ""
        return f'      <li><a href="{path}"{here}>{text}</a></li>'

    out = ["    <ul>", item("/guides", "All guides"), "    </ul>"]
    for group in GROUPS:
        out += ['    <div class="side-group">', f'    <p class="side-head">{group}</p>', "    <ul>"]
        out += [item(p["path"], p["short"]) for p in pages if p["group"] == group]
        out += ["    </ul>", "    </div>"]
    return "\n".join(out)


def data(page):
    """What search engines read: the article and its place in the site."""
    org = {"@type": "Organization", "name": "TALON INVESTIGATOR", "url": SITE + "/"}
    url = SITE + page["path"]
    return [
        {"@context": "https://schema.org", "@type": "TechArticle", "headline": page["title"], "description": page["description"],
         "url": url, "datePublished": "2026-12-24", "dateModified": UPDATED[0], "inLanguage": "en",
         "image": SITE + "/static/img/share.png?v=2", "author": org, "publisher": org},
        {"@context": "https://schema.org", "@type": "BreadcrumbList", "itemListElement": [
            {"@type": "ListItem", "position": 1, "name": "Guides", "item": SITE + "/guides"},
            {"@type": "ListItem", "position": 2, "name": page["title"], "item": url}]},
    ]


def write(file, path, title, description, kind, ld, pages, toc, body):
    links = "\n".join(f'      <li><a href="#{i}">{text}</a></li>' for i, text in toc)
    on_page = f'    <p class="side-head">On this page</p>\n    <ul>\n{links}\n    </ul>'
    nav = side(pages, path)
    values = {
        "TITLE": html.escape(title), "DESCRIPTION": html.escape(description), "URL": SITE + path, "SITE": SITE, "KIND": kind,
        "LD": json.dumps(ld, separators=(",", ":")).replace("<", "\\u003c"), "VERSION": VERSION, "SIDE": nav, "BODY": body,
        "PHONE_TOC": f'\n    <div class="side-page">\n{on_page}\n    </div>' if toc else "", "SHELL": "shell" if toc else "shell no-toc",
        "TOC": f'\n\n  <aside class="toc">\n    <nav aria-label="On this page">\n{on_page}\n    </nav>\n  </aside>' if toc else "",
    }
    page = re.sub(r"\{\{([A-Z_]+)\}\}", lambda m: values[m[1]], (HERE / "layout.html").read_text(encoding="utf-8"))
    (FRONTEND / "guides" / file).write_text(page, encoding="utf-8", newline="\n")


def guide(n, pages, folder):
    page = pages[n]
    body, toc = add_ids(render(page["body"], folder))
    before = pages[n - 1] if n else {"path": "/guides", "short": "All guides"}
    pager = f'<a class="prev" href="{before["path"]}"><small>Previous</small>{before["short"]}</a>'
    if n + 1 < len(pages):
        pager += f'\n<a class="next" href="{pages[n + 1]["path"]}"><small>Next</small>{pages[n + 1]["short"]}</a>'
    body = f"""<p class="crumb"><a href="/guides">Guides</a><span aria-hidden="true">/</span>{page["group"]}</p>
<h1>{page["title"]}</h1>
<p class="updated">Last updated {UPDATED[1]}</p>
{body}

<aside class="guide-try" aria-labelledby="try">
<h2 id="try">Let TALON INVESTIGATOR read it for you</h2>
<p>Upload the log, and see who attacked, what they tried and which requests prove it. The free plan takes logs up to 10 MB.</p>
<a class="btn btn-primary" href="/signup">Try it free</a>
</aside>

<nav class="pager" aria-label="Previous and next guide">
{pager}
</nav>"""
    write(page["slug"] + ".html", page["path"], page["title"], page["description"], "article", data(page), pages, toc, body)


def overview(pages):
    title = "Guides: find and stop attacks with your web server logs"
    description = ("Plain guides to Nginx and Apache access logs: find SQL injection, brute force, XSS and web shells, block "
                   "attackers, and use TALON INVESTIGATOR.")
    parts = ["""<h1>Guides</h1>
<p class="lead">Find out who attacked your site, using the log your server already keeps. Every command is ready to copy.</p>
<a class="urgent" href="/guides/website-attacked-check-logs"><strong>Under attack right now?</strong><span>Go to the checklist: what to save and what to look at first.</span></a>"""]
    for group, line in GROUPS.items():
        count = sum(p["group"] == group for p in pages)
        cards = "\n".join(f'<a class="card" href="{p["path"]}"><strong>{p["short"]}</strong><span>{p["card"]}</span></a>'
                          for p in pages if p["group"] == group)
        parts.append(f'<section class="group">\n<h2>{group}</h2>\n<p>{line}</p>\n<div class="cards over-{count % 3}">\n{cards}\n</div>\n</section>')
    ld = {"@context": "https://schema.org", "@type": "CollectionPage", "name": title, "description": description,
          "url": SITE + "/guides", "inLanguage": "en"}
    write("index.html", "/guides", title, description, "website", ld, pages, [], "\n\n".join(parts))


def main():
    assert sorted(ORDER) == sorted(p.stem for p in (HERE / "pages").glob("*.html")), "ORDER and pages/ differ"
    pages = [read(slug) for slug in ORDER]
    (FRONTEND / "guides").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as folder:
        (Path(folder) / "access.log").write_text(example_log.build(), encoding="utf-8")
        for n in range(len(pages)):
            guide(n, pages, folder)
    overview(pages)
    print(f"{len(pages)} guides and the overview written to {FRONTEND / 'guides'}")


if __name__ == "__main__":
    main()
