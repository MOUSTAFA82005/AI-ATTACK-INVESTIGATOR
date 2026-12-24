"""robots.txt, sitemap.xml and the page tags search engines read."""
import re
import sys
from pathlib import Path

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from backend.app import main  # noqa: E402

client = TestClient(main.app)


def test_robots_keeps_the_dashboard_out_and_points_at_the_sitemap(monkeypatch):
    monkeypatch.setenv("AAI_PUBLIC_URL", "https://talon-investigator.me/")
    r = client.get("/robots.txt")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/plain")
    assert "Disallow: /app" not in r.text and "/static" not in r.text  # /app has noindex; CSS and JS must stay readable
    for line in ("Disallow: /api/", "Disallow: /auth/", "Sitemap: https://talon-investigator.me/sitemap.xml"):
        assert line in r.text


def test_sitemap_lists_only_the_public_pages(monkeypatch):
    monkeypatch.setenv("AAI_PUBLIC_URL", "https://talon-investigator.me")
    r = client.get("/sitemap.xml")
    assert r.status_code == 200 and "xml" in r.headers["content-type"]
    for p in ("/", "/signup", "/privacy", "/terms"):
        assert f"<loc>https://talon-investigator.me{p}</loc>" in r.text
    assert "/app" not in r.text and "/api" not in r.text


def test_guides_open_and_are_in_the_sitemap(monkeypatch):
    monkeypatch.setenv("AAI_PUBLIC_URL", "https://talon-investigator.me")
    sitemap = client.get("/sitemap.xml").text
    assert len(main.GUIDES) > 15 and "/guides" in main.GUIDES
    titles, descriptions = set(), set()
    for path in main.GUIDES:
        r = client.get(path)
        assert r.status_code == 200 and r.headers["content-type"].startswith("text/html")
        assert f'rel="canonical" href="https://talon-investigator.me{path}"' in r.text
        assert "application/ld+json" in r.text and "{{" not in r.text and "```" not in r.text
        assert f"<loc>https://talon-investigator.me{path}</loc>" in sitemap
        titles.add(re.search("<title>(.*?)</title>", r.text)[1])
        descriptions.add(re.search('name="description" content="(.*?)"', r.text)[1])
    assert len(titles) == len(descriptions) == len(main.GUIDES)  # no two pages compete for the same search


def test_every_link_and_picture_in_the_guides_exists():
    pages = {path: client.get(path).text for path in main.GUIDES}
    for path, text in pages.items():
        ids = set(re.findall(r'id="([^"]+)"', text))
        for link in set(re.findall(r'(?:href|src)="([/#][^"]*)"', text)):
            target, _, anchor = link.partition("#")
            assert not target or client.get(target).status_code == 200, (path, link)
            assert target or anchor in ids, (path, link)
    listed = pages["/guides"]
    assert all(f'href="{path}"' in listed for path in main.GUIDES)


def test_pages_carry_their_search_tags():
    home = (ROOT / "frontend" / "index.html").read_text(encoding="utf-8")
    for tag in ('rel="canonical"', 'property="og:image"', 'application/ld+json', 'name="description"'):
        assert tag in home
    assert (ROOT / "frontend" / "static" / "img" / "share.png").stat().st_size > 10_000
    for page in ("login", "privacy", "terms"):
        text = (ROOT / "frontend" / f"{page}.html").read_text(encoding="utf-8")
        assert 'name="description"' in text and 'rel="canonical"' in text
    assert 'name="robots" content="noindex"' in (ROOT / "frontend" / "app.html").read_text(encoding="utf-8")


def test_static_files_are_cached_and_results_are_not():
    assert client.get("/static/css/base.css?v=test").headers["cache-control"] == "public, max-age=31536000, immutable"
    assert client.get("/static/img/share.png").headers["cache-control"] == "public, max-age=86400"
    assert "cache-control" not in client.get("/static/nope.css?v=1").headers or \
        "immutable" not in client.get("/static/nope.css?v=1").headers.get("cache-control", "")
    assert client.get("/api/plans").headers.get("cache-control") == "no-store"


def test_every_page_has_the_icons_and_favicon_ico_answers():
    ico = client.get("/favicon.ico")
    assert ico.status_code == 200 and ico.content[:4] == b"\x00\x00\x01\x00"
    assert client.head("/favicon.ico").status_code == 200
    pages = [*(ROOT / "frontend").glob("*.html"), *(ROOT / "frontend" / "guides").glob("*.html")]
    assert len(pages) > 20
    links = set()
    for page in pages:
        icons = re.findall(r'<link rel="(?:icon|apple-touch-icon)" href="([^"]+)"', page.read_text(encoding="utf-8"))
        assert len(icons) == 4, page.name
        links.update(icons)
    for link in (*links, "/static/img/favicon-safe.svg"):  # the green one is set by falcon.js
        assert client.get(link).status_code == 200, link
