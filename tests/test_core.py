from __future__ import annotations

import json

from conftest import BAD_HTML, GOOD_HTML, codes, no_leak
from webmeta_gate_mcp import service as s


def test_good_page_head_social_pass(ws):
    r = s.webmeta_audit_head(path="good.html")
    assert r["status"] == "PASS", r["issues"]
    r = s.webmeta_audit_social(path="good.html")
    assert r["status"] == "PASS", r["issues"]
    r = s.webmeta_validate_jsonld(path="good.html")
    assert r["status"] == "PASS", r["issues"]
    assert r["summary"]["types"] == ["WebSite"]


def test_envelope_fields(ws):
    r = s.webmeta_audit_head(path="good.html")
    for k in ("schema_version", "ok", "tool", "status", "summary", "issues", "next_action", "truncated"):
        assert k in r
    assert "by_code" in r["summary"]


def test_bad_head(ws):
    r = s.webmeta_audit_head(path="bad.html", verbose=True)
    c = codes(r)
    assert r["status"] == "FAIL"
    for code in ("WMH_TITLE_DUPLICATE", "WMH_CANONICAL_MULTIPLE", "WMH_ROBOTS_NOINDEX", "WMH_URL_STAGING_HOST",
                 "WMH_CHARSET_MISSING", "WMH_DESCRIPTION_MISSING", "WMH_LANG_MISSING", "WMH_VIEWPORT_MISSING",
                 "WMH_URL_RELATIVE", "WMH_HREFLANG_INVALID"):
        assert code in c, (code, c)


def test_noindex_staging_and_404(ws):
    r = s.webmeta_audit_head(path="bad.html", environment="staging", verbose=True)
    assert "WMH_ROBOTS_NOINDEX" not in codes(r)
    (ws / "404.html").write_text(GOOD_HTML.replace("</head>", '<meta name="robots" content="noindex"></head>'))
    r = s.webmeta_audit_head(path="404.html", verbose=True)
    assert "WMH_ROBOTS_NOINDEX_EXPECTED" in codes(r)
    assert "WMH_ROBOTS_NOINDEX" not in codes(r)
    r = s.webmeta_audit_head(path="404.html", allow_noindex_paths=["never*"], verbose=True)
    assert "WMH_ROBOTS_NOINDEX_EXPECTED" in codes(r)


def test_inline_content(ws):
    r = s.webmeta_audit_head(content=GOOD_HTML)
    assert r["status"] == "PASS"
    r = s.run_guarded(s.T_HEAD, s.webmeta_audit_head, path="good.html", content=GOOD_HTML)
    assert r["ok"] is False and codes(r) == ["WMG_INPUT_INVALID"]


def test_directory_mode(ws):
    r = s.webmeta_audit_head(path="site")
    assert r["summary"]["pages_checked"] == 2
    assert r["summary"]["input_mode"] == "dir"


def test_svg_title_ignored_and_void_depth(ws):
    html = GOOD_HTML.replace("<h1>Hello</h1>", "<svg><title>icon</title></svg>" + "<br><img src=x><meta name=x content=y>" * 600 + "<h1>Hello</h1>")
    r = s.webmeta_audit_head(content=html, verbose=True)
    assert "WMH_TITLE_DUPLICATE" not in codes(r)
    assert r["status"] != "FAIL", r


def test_duplicate_attribute_first_wins(ws):
    html = GOOD_HTML.replace('<link rel="canonical" href="https://www.example.com/">',
                             '<link rel="canonical" href="https://www.example.com/" href="http://localhost/">')
    r = s.webmeta_audit_head(content=html, verbose=True)
    assert "WMH_DUPLICATE_ATTRIBUTE" in codes(r)
    assert "WMH_URL_LOCALHOST" not in codes(r)


def test_charset_late_counts_bytes(ws):
    html = "<!-- " + "가" * 400 + " -->" + GOOD_HTML
    r = s.webmeta_audit_head(content=html, verbose=True)
    assert "WMH_CHARSET_TOO_LATE" in codes(r)


def test_social_bad(ws):
    r = s.webmeta_audit_social(path="bad.html", verbose=True)
    c = codes(r)
    assert "WMS_URL_CREDENTIALS" in c
    assert "WMS_TWITTER_CARD_INVALID" in c
    assert "WMS_OG_NAME_ATTRIBUTE" in c
    no_leak(r)


def test_social_missing_and_fallback(ws):
    html = GOOD_HTML.replace('<meta name="twitter:card" content="summary_large_image">', "")
    r = s.webmeta_audit_social(content=html, verbose=True)
    assert "WMS_TWITTER_CARD_MISSING" in codes(r)
    assert "WMS_TWITTER_MISSING" not in codes(r)  # OG fallback satisfies twitter:title etc.


def test_jsonld_standalone_and_types(ws):
    doc = {"@context": "https://schema.org", "@type": "Product", "name": "Widget"}
    r = s.webmeta_validate_jsonld(content=json.dumps(doc), format="jsonld", verbose=True)
    assert "WMJ_RECOMMENDED_FIELD_MISSING" in codes(r)
    doc = {"@context": "https://schema.org", "@type": "BreadcrumbList"}
    r = s.webmeta_validate_jsonld(content=json.dumps(doc), format="jsonld")
    assert r["status"] == "FAIL"
    doc = {"@context": "https://schema.org", "@type": "FAQPage", "mainEntity": [{"@type": "Question", "name": "Q?"}]}
    r = s.webmeta_validate_jsonld(content=json.dumps(doc), format="jsonld", verbose=True)
    assert "WMJ_FAQ_INVALID" in codes(r)
    doc = {"@type": "article", "headline": "x"}
    r = s.webmeta_validate_jsonld(content=json.dumps(doc), format="jsonld", verbose=True)
    assert "WMJ_CONTEXT_MISSING" in codes(r) and "WMJ_TYPE_CASE" in codes(r)


def test_jsonld_graph_refs_and_arrays(ws):
    doc = {"@context": "https://schema.org", "@graph": [
        {"@type": "Article", "@id": "https://e.com/a#a", "headline": "H", "image": "https://e.com/i.png", "datePublished": "2026-01-01", "author": {"@id": "https://e.com/#me"}},
        {"@type": "Person", "@id": "https://e.com/#me", "name": "Me"}]}
    r = s.webmeta_validate_jsonld(content=json.dumps(doc), format="jsonld")
    assert r["issues"] == [], r["issues"]
    r = s.webmeta_validate_jsonld(content=json.dumps([{"@context": "https://schema.org", "@type": "Person", "name": "A"}]), format="jsonld")
    assert r["status"] == "PASS"


def test_jsonld_comment_wrapper_and_breakout(ws):
    html = GOOD_HTML.replace('{"@context": "https://schema.org", "@type": "WebSite", "name": "Example Site", "url": "https://www.example.com/"}',
                             '<!-- {"@context": "https://schema.org", "@type": "WebSite", "name": "Example Site", "url": "https://www.example.com/"} -->')
    r = s.webmeta_validate_jsonld(content=html)
    assert r["status"] == "PASS", r["issues"]
    r = s.webmeta_validate_jsonld(content='{"@context":"https://schema.org","@type":"Thing","name":"</script><b>"}', format="jsonld")
    assert "WMJ_SCRIPT_BREAKOUT" not in codes(r)  # standalone file is not embedded in HTML


def test_jsonld_depth_limit(ws):
    deep = "[" * 80 + "]" * 80
    r = s.webmeta_validate_jsonld(content=deep, format="jsonld")
    assert "WMJ_DEPTH_LIMIT" in codes(r)


def test_jsonld_duplicate_keys(ws):
    r = s.webmeta_validate_jsonld(content='{"@context":"https://schema.org","@type":"Person","name":"a","name":"b"}', format="jsonld", verbose=True)
    assert "WMJ_DUPLICATE_KEY" in codes(r)


def test_jsonld_urls(ws):
    doc = {"@context": "https://schema.org", "@type": "Organization", "name": "O", "url": "/about", "logo": "http://staging.example.com/l.png"}
    r = s.webmeta_validate_jsonld(content=json.dumps(doc), format="jsonld", verbose=True)
    c = codes(r)
    assert "WMJ_URL_RELATIVE" in c and "WMJ_URL_STAGING_HOST" in c


def test_crawl_good(ws):
    r = s.webmeta_audit_crawl(path="site")
    assert r["status"] == "PASS", r["issues"]


def test_crawl_broken(ws):
    r = s.webmeta_audit_crawl(path="broken", verbose=True)
    c = codes(r)
    assert "WMC_ROBOTS_DISALLOW_ALL" in c
    assert "WMC_URL_LOCALHOST" in c
    assert r["status"] == "FAIL"
    r = s.webmeta_audit_crawl(path="broken", environment="staging", verbose=True)
    sev = {i["code"]: i["severity"] for i in r["issues"]}
    assert sev["WMC_ROBOTS_DISALLOW_ALL"] == "INFO" and sev["WMC_URL_LOCALHOST"] == "INFO"


def test_crawl_noindex_in_sitemap(ws):
    (ws / "site" / "about" / "index.html").write_text(GOOD_HTML.replace("</head>", '<meta name="robots" content="noindex"></head>'))
    r = s.webmeta_audit_crawl(path="site")
    assert "WMC_NOINDEX_IN_SITEMAP" in codes(r)


def test_sitemap_fields(ws):
    sm = """<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<url><loc>/rel</loc></url>
<url><loc>https://www.example.com/a</loc><lastmod>01/02/2026</lastmod><changefreq>sometimes</changefreq><priority>5</priority></url>
<url><loc>https://www.example.com/a</loc></url>
<url></url>
</urlset>"""
    r = s.webmeta_audit_crawl(sitemap_content=sm, verbose=True)
    c = codes(r)
    for code in ("WMC_SITEMAP_LOC_NOT_ABSOLUTE", "WMC_SITEMAP_LASTMOD_INVALID", "WMC_SITEMAP_CHANGEFREQ_INVALID", "WMC_SITEMAP_PRIORITY_INVALID",
                 "WMC_SITEMAP_LOC_DUPLICATE", "WMC_SITEMAP_LOC_MISSING"):
        assert code in c, (code, c)


def test_sitemap_index(ws):
    sm = '<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><sitemap><loc>https://www.example.com/sitemap-1.xml</loc></sitemap></sitemapindex>'
    r = s.webmeta_audit_crawl(sitemap_content=sm)
    assert r["data"]["sitemaps"][0]["kind"] == "sitemapindex"


def test_robots_rules(ws):
    rb = "User-agent: GPTBot\nDisallow: /\n\nUser-agent: *\nDisallow: /private\nAllow: /private/public\nFrobnicate: x\nbadline\n"
    r = s.webmeta_audit_crawl(robots_content=rb, verbose=True)
    c = codes(r)
    assert "WMC_ROBOTS_DISALLOW_ALL" not in c
    assert "WMC_ROBOTS_DISALLOW_ALL_AGENT" in c
    assert "WMC_ROBOTS_UNKNOWN_DIRECTIVE" in c
    assert "WMC_ROBOTS_MALFORMED_LINE" in c
    assert "WMC_ROBOTS_SITEMAP_MISSING" in c


def test_robots_matching():
    from webmeta_gate_mcp.parsers import parse_robots, robots_allowed
    rd = parse_robots("User-agent: *\nDisallow: /p\nAllow: /p/ok\nDisallow: /*.pdf$\n")
    g = rd.groups[0]
    assert not robots_allowed(g, "/page")
    assert robots_allowed(g, "/p/ok/x")
    assert not robots_allowed(g, "/a/b.pdf")
    assert robots_allowed(g, "/a/b.pdfx")


def test_diff_regressions(ws):
    r = s.webmeta_diff_release(base_path="site", head_path="broken", verbose=True)
    c = codes(r)
    assert r["summary"]["verdict"] == "REGRESSED"
    assert "WMD_ROBOTS_DISALLOW_ALL_INTRODUCED" in c
    assert "WMD_NEW_NOINDEX" in c
    assert "WMD_TITLE_LOST" in c
    assert "WMD_STAGING_URL_INTRODUCED" in c


def test_diff_same(ws):
    r = s.webmeta_diff_release(base_path="site", head_path="site")
    assert r["summary"]["verdict"] == "UNCHANGED"
    r = s.webmeta_diff_release(base_content=GOOD_HTML, head_content=GOOD_HTML)
    assert r["status"] == "PASS"


def test_diff_improved(ws):
    fixed = GOOD_HTML.replace("</head>", '<meta name="robots" content="noindex"></head>')
    r = s.webmeta_diff_release(base_content=fixed, head_content=GOOD_HTML)
    assert r["summary"]["verdict"] == "IMPROVED"


def test_diff_social_jsonld_lost(ws):
    head = GOOD_HTML.replace('<meta property="og:image" content="https://www.example.com/og.png">', "")
    import re
    head = re.sub(r"<script.*?</script>", "", head, flags=re.S)
    r = s.webmeta_diff_release(base_content=GOOD_HTML, head_content=head, verbose=True)
    c = codes(r)
    assert "WMD_OG_LOST" in c and "WMD_JSONLD_LOST" in c
    assert r["summary"]["verdict"] == "REGRESSED"
