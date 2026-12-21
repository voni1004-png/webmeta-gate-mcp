from __future__ import annotations

import os
from pathlib import Path

import pytest

# Runtime-assembled, fake credential values (never real secrets).
FAKE_PW = "s3cr" + "etpw" + "XYZ"
FAKE_TOKEN = "tok" + "_" + "AbCdEf123456" + "GhIjKl"
FAKE_EMAIL = "jane.doe" + "@" + "example" + ".org"
SECRETS = [FAKE_PW, FAKE_TOKEN, FAKE_EMAIL]


def no_leak(obj) -> None:
    import json

    s = json.dumps(obj, ensure_ascii=False)
    for sec in SECRETS:
        assert sec not in s, f"leak: {sec[:3]}..."


def codes(res) -> list[str]:
    return [i["code"] for i in res["issues"]]


GOOD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Example Site - Quality Tools for Builders</title>
  <meta name="description" content="Example Site provides quality tools for builders, makers and teams who want reliable results every single day.">
  <link rel="canonical" href="https://www.example.com/">
  <meta property="og:title" content="Example Site">
  <meta property="og:description" content="Quality tools for builders and makers.">
  <meta property="og:image" content="https://www.example.com/og.png">
  <meta property="og:image:width" content="1200">
  <meta property="og:image:height" content="630">
  <meta property="og:image:alt" content="Example Site banner">
  <meta property="og:url" content="https://www.example.com/">
  <meta property="og:type" content="website">
  <meta name="twitter:card" content="summary_large_image">
  <script type="application/ld+json">
  {"@context": "https://schema.org", "@type": "WebSite", "name": "Example Site", "url": "https://www.example.com/"}
  </script>
</head>
<body><h1>Hello</h1></body>
</html>
"""

BAD_HTML = """<html>
<head>
  <title>A</title><title>B</title>
  <link rel="canonical" href="/about">
  <link rel="canonical" href="https://staging.example.com/about">
  <meta name="robots" content="noindex, nofollow">
  <meta property="og:image" content="/img/a.png?token=""" + FAKE_TOKEN + """">
  <meta name="og:title" content="">
  <meta name="twitter:card" content="huge">
  <link rel="alternate" hreflang="en_UK" href="/en">
  <script type="application/ld+json">{"@context": "https://schema.org", "@type": "Article",}</script>
</head>
<body></body>
</html>
"""

GOOD_ROBOTS = "User-agent: *\nAllow: /\n\nSitemap: https://www.example.com/sitemap.xml\n"
BLOCK_ROBOTS = "User-agent: *\nDisallow: /\n"
GOOD_SITEMAP = """<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://www.example.com/</loc><lastmod>2026-01-01</lastmod></url>
</urlset>
"""


def _write(p: Path, text: str) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


@pytest.fixture
def ws(tmp_path: Path, monkeypatch) -> Path:
    monkeypatch.setenv("WEBMETAGATE_ALLOWED_DIRS", str(tmp_path))
    _write(tmp_path / "good.html", GOOD_HTML)
    _write(tmp_path / "bad.html", BAD_HTML)
    site = tmp_path / "site"
    _write(site / "index.html", GOOD_HTML)
    _write(site / "about" / "index.html", GOOD_HTML.replace('href="https://www.example.com/"', 'href="https://www.example.com/about/"'))
    _write(site / "robots.txt", GOOD_ROBOTS)
    _write(site / "sitemap.xml", GOOD_SITEMAP.replace("</urlset>", "  <url><loc>https://www.example.com/about/</loc></url>\n</urlset>"))
    broken = tmp_path / "broken"
    _write(broken / "index.html", GOOD_HTML.replace("</head>", '<meta name="robots" content="noindex"></head>'))
    _write(broken / "about" / "index.html", GOOD_HTML.replace("<title>Example Site - Quality Tools for Builders</title>", ""))
    _write(broken / "robots.txt", BLOCK_ROBOTS)
    _write(broken / "sitemap.xml", GOOD_SITEMAP.replace("https://www.example.com/", "http://localhost:3000/"))
    _write(tmp_path / "robots.txt", GOOD_ROBOTS)
    _write(tmp_path / "sitemap.xml", GOOD_SITEMAP)
    _write(tmp_path / "xxe.xml", '<?xml version="1.0"?>\n<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>\n<urlset><url><loc>&xxe;</loc></url></urlset>')
    _write(tmp_path / "lol.xml", '<?xml version="1.0"?>\n<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;">]>\n<urlset><url><loc>&lol2;</loc></url></urlset>')
    return tmp_path
