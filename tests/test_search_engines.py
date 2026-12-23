"""robots.txt, sitemap.xml and the page tags search engines read."""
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
