"""Regression tests for findings from the Gemini R1/R2 reviews."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from conftest import GOOD_HTML, codes, no_leak
from webmeta_gate_mcp import service as s
from webmeta_gate_mcp.security import sanitize_text, url_credential_kinds

G = s.run_guarded

# Runtime-assembled fake values (never real secrets).
ENC_SECRET = "%53ecret" + "Tok999"
NESTED_SECRET = "SECRET_" + "XYZ_999"
SESSION_SECRET = "SESS_" + "SECRET_987654"
SID_SECRET = "SID_" + "LEAK_999"
JWT_SECRET = "JWT_" + "LEAK_999"
LEAKS = [ENC_SECRET, "ecretTok999", NESTED_SECRET, SESSION_SECRET, SID_SECRET, JWT_SECRET]


def assert_no(obj, values):
    txt = json.dumps(obj, ensure_ascii=False)
    for v in values:
        assert v not in txt, v


def test_zero_leak_encoded_and_session_values():
    cases = {
        f"https://www.example.com/?token={ENC_SECRET}": "%53ecret",
        f"https://www.example.com/?next=%2Flogin%3Ftoken%3D{NESTED_SECRET}": NESTED_SECRET,
        f"https://www.example.com/?session={SESSION_SECRET}": SESSION_SECRET,
        f"https%3A%2F%2Fexample.com%2F%3Fsession_id%3D{SID_SECRET}%26jwt%3D{JWT_SECRET}": SID_SECRET,
    }
    for u, leak in cases.items():
        assert leak not in sanitize_text(u), u
        assert url_credential_kinds(u), u
    assert JWT_SECRET not in sanitize_text(f"https%3A%2F%2Fexample.com%2F%3Fjwt%3D{JWT_SECRET}")


def test_zero_leak_in_tool_outputs(ws):
    html = GOOD_HTML.replace('content="https://www.example.com/">\n  <meta property="og:type"', 'content="https://www.example.com/">\n  <meta property="og:type"')
    html = GOOD_HTML.replace('<meta property="og:url" content="https://www.example.com/">',
                             f'<meta property="og:url" content="https://www.example.com/?token={ENC_SECRET}&session={SESSION_SECRET}">')
    html = html.replace('<link rel="canonical" href="https://www.example.com/">',
                        f'<link rel="canonical" href="https://www.example.com/?next=%2Flogin%3Ftoken%3D{NESTED_SECRET}">')
    for fn in (s.webmeta_audit_head, s.webmeta_audit_social):
        r = G("t", fn, content=html, verbose=True)
        assert_no(r, LEAKS)
    r = G(s.T_DIFF, s.webmeta_diff_release, base_content=GOOD_HTML, head_content=html, verbose=True)
    assert_no(r, LEAKS)


def test_benign_query_params_and_site_paths_not_flagged(ws):
    html = GOOD_HTML.replace('<link rel="canonical" href="https://www.example.com/">',
                             '<link rel="canonical" href="https://www.example.com/shop?promo_code=SUMMER2026&sort_key=price">')
    r = G(s.T_HEAD, s.webmeta_audit_head, content=html, verbose=True)
    assert "WMH_URL_CREDENTIALS" not in codes(r)
    html = GOOD_HTML.replace('<meta property="og:url" content="https://www.example.com/">', '<meta property="og:url" content="/home/about">')
    r = G(s.T_SOCIAL, s.webmeta_audit_social, content=html, verbose=True)
    msgs = " ".join(i["message"] for i in r["issues"])
    assert "[ABS_PATH]" not in msgs
    assert sanitize_text("/home/about") == "/home/about"
    assert "[ABS_PATH]" in sanitize_text("/home/box/secret")


def _big_sitemap() -> str:
    return ('<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
            + "".join(f"<url><loc>https://www.example.com/page-{i}-xxxxxxxxxxxxxxxxxxxx</loc></url>" for i in range(45000))
            + "</urlset>")


def test_large_sitemap_all_entry_points(ws):
    big = _big_sitemap()
    assert len(big) > 3 * 1024 * 1024
    (ws / "big_sitemap.xml").write_text(big)
    (ws / "d1").mkdir()
    (ws / "d1" / "sitemap.xml").write_text(big)
    for kw in ({"sitemap_path": "big_sitemap.xml"}, {"sitemap_content": big}, {"path": "big_sitemap.xml"}):
        r = G(s.T_CRAWL, s.webmeta_audit_crawl, **kw)
        assert "error" not in r, r.get("error")
        assert r["summary"]["sitemap_urls"] == 45000
    r = G(s.T_DIFF, s.webmeta_diff_release, base_path="d1", head_path="d1")
    assert "error" not in r


def test_charset_within_1024_bytes_korean(ws):
    html = "<!-- " + "가" * 200 + " -->" + GOOD_HTML + "<!-- " + "나" * 400 + " -->"
    r = G(s.T_HEAD, s.webmeta_audit_head, content=html, verbose=True)
    assert "WMH_CHARSET_TOO_LATE" not in codes(r)


def test_jsonld_breadcrumb_graph_no_crash(ws):
    j = {"@context": "https://schema.org", "@type": "BreadcrumbList",
         "itemListElement": [{"@type": "ListItem", "position": 1, "name": "Home", "item": "https://example.com/"},
                             {"@type": "ListItem", "position": 2, "name": "Blog", "item": "https://example.com/blog"}],
         "@graph": [{"@type": "Article", "headline": "Hi", "author": {"@id": "https://example.com/#me"}}]}
    r = G(s.T_JSONLD, s.webmeta_validate_jsonld, content=json.dumps(j), format="jsonld")
    assert "error" not in r, r


def test_diff_single_files_with_different_names(ws):
    (ws / "v1.html").write_text(GOOD_HTML)
    (ws / "v2.html").write_text(GOOD_HTML.replace("</head>", '<meta name="robots" content="noindex"></head>')
                               .replace("<title>Example Site - Quality Tools for Builders</title>", ""))
    r = G(s.T_DIFF, s.webmeta_diff_release, base_path="v1.html", head_path="v2.html", verbose=True)
    assert r["summary"]["verdict"] == "REGRESSED"
    assert "WMD_NEW_NOINDEX" in codes(r) and "WMD_TITLE_LOST" in codes(r)
    r = G(s.T_DIFF, s.webmeta_diff_release, base_path="v1.html", head_path="v2.html", environment="staging", verbose=True)
    sev = {i["code"]: i["severity"] for i in r["issues"]}
    assert sev["WMD_NEW_NOINDEX"] == "INFO"


def test_diff_xxe_not_swallowed(ws):
    r = G(s.T_DIFF, s.webmeta_diff_release, base_path="xxe.xml", head_path="xxe.xml")
    assert "WMD_XML_UNSAFE" in codes(r)
    assert r["status"] == "FAIL"


def test_diff_input_mismatch(ws):
    r = G(s.T_DIFF, s.webmeta_diff_release, base_path="good.html", head_path="robots.txt")
    assert r.get("error", {}).get("code") == "WMG_INPUT_MISMATCH"


def test_diff_staging_robots(ws):
    r = G(s.T_DIFF, s.webmeta_diff_release, base_path="robots.txt", head_content=None, head_path="broken/robots.txt", environment="staging", verbose=True)
    assert r["summary"]["verdict"] != "REGRESSED"


def test_body_noscript_math_context(ws):
    html = '''<html lang="en"><head><meta charset="utf-8"><title>Head title is here ok</title>
<noscript><meta name="robots" content="noindex"><link rel="canonical" href="http://localhost/"></noscript><math><meta name="robots" content="noindex"></math>
</head><body><title>Body Title</title><meta name="description" content="body desc"><link rel="canonical" href="https://example.com/body"></body></html>'''
    r = G(s.T_HEAD, s.webmeta_audit_head, content=html, verbose=True)
    c = codes(r)
    for bad in ("WMH_ROBOTS_NOINDEX", "WMH_URL_LOCALHOST", "WMH_CANONICAL_MULTIPLE", "WMH_TITLE_DUPLICATE"):
        assert bad not in c, c
    assert "WMH_CANONICAL_OUTSIDE_HEAD" in c


def test_sitemap_namespaces_and_xhtml(ws):
    sm = '''<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml"><url><loc>https://www.example.com/</loc><xhtml:link rel="alternate" hreflang="BAD_CODE!!!" href="/rel"/></url></urlset>'''
    r = G(s.T_CRAWL, s.webmeta_audit_crawl, sitemap_content=sm, verbose=True)
    assert "WMC_SITEMAP_HREFLANG_INVALID" in codes(r)
    sm = '<s:urlset xmlns:s="http://www.sitemaps.org/schemas/sitemap/0.9"><s:url><s:loc>https://www.example.com/</s:loc></s:url></s:urlset>'
    r = G(s.T_CRAWL, s.webmeta_audit_crawl, sitemap_content=sm, verbose=True)
    assert "WMC_SITEMAP_NAMESPACE" not in codes(r)
    attrs = " ".join(f'a{i}="x"' for i in range(70))
    sm = f'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" {attrs}><url><loc>https://www.example.com/</loc></url></urlset>'
    r = G(s.T_CRAWL, s.webmeta_audit_crawl, sitemap_content=sm, verbose=True)
    assert "WMC_SIZE_LIMIT" in codes(r) or r.get("error", {}).get("code") == "WMG_SIZE_LIMIT"


def test_robots_group_merge_and_allow_root_only(ws):
    r = G(s.T_CRAWL, s.webmeta_audit_crawl, robots_content="User-agent: *\nDisallow: /\n\nUser-agent: *\nAllow: /\n", verbose=True)
    assert "WMC_ROBOTS_DISALLOW_ALL" not in codes(r)
    r = G(s.T_CRAWL, s.webmeta_audit_crawl, robots_content="User-agent: *\nDisallow: /\nAllow: /$\n", verbose=True)
    assert "WMC_ROBOTS_DISALLOW_ALL" in codes(r)


def test_robots_bom_from_file(ws):
    (ws / "bomrobots.txt").write_bytes(b"\xef\xbb\xbfUser-agent: *\nAllow: /\n")
    r = G(s.T_CRAWL, s.webmeta_audit_crawl, robots_path="bomrobots.txt", verbose=True)
    assert "WMC_ROBOTS_BOM" in codes(r)


def test_gz_sitemap_in_directory(ws):
    (ws / "site" / "sitemap-old.xml.gz").write_bytes(b"\x1f\x8b\x08")
    r = G(s.T_CRAWL, s.webmeta_audit_crawl, path="site", verbose=True)
    assert "WMC_SITEMAP_GZ_UNSUPPORTED" in codes(r)


def test_site_url_base_path(ws):
    (ws / "docs").mkdir()
    (ws / "docs" / "index.html").write_text(GOOD_HTML.replace("</head>", '<meta name="robots" content="noindex"></head>'))
    (ws / "docs" / "sitemap.xml").write_text('<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://example.com/docs/</loc></url></urlset>')
    r = G(s.T_CRAWL, s.webmeta_audit_crawl, path="docs", site_url="https://example.com/docs", verbose=True)
    assert "WMC_NOINDEX_IN_SITEMAP" in codes(r)


def test_lastmod_ranges_and_hreflang_regions(ws):
    sm = '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://www.example.com/</loc><lastmod>2026-01-01T12:00:99+99:99</lastmod></url></urlset>'
    r = G(s.T_CRAWL, s.webmeta_audit_crawl, sitemap_content=sm, verbose=True)
    assert "WMC_SITEMAP_LASTMOD_INVALID" in codes(r)
    html = GOOD_HTML.replace("</head>", '<link rel="alternate" hreflang="en-EU" href="https://www.example.com/eu/"></head>')
    r = G(s.T_HEAD, s.webmeta_audit_head, content=html, verbose=True)
    assert "WMH_HREFLANG_INVALID" in codes(r)




# --- R3 review follow-ups ---

def test_r3_encoded_only_credential_in_text(ws):
    from webmeta_gate_mcp.security import redact_urls_in_text
    sec = "ONLY" + "_ENC_SECRET_777"
    assert sec not in redact_urls_in_text("/login%3Ftoken%3D" + sec)
    html = GOOD_HTML.replace("<title>", "<title>/login%3Ftoken%3D" + sec + " ")
    r = G(s.T_HEAD, s.webmeta_audit_head, content=html, verbose=True)
    assert sec not in json.dumps(r, ensure_ascii=False)


def test_r3_encoded_fragment_nested_credential(ws):
    from webmeta_gate_mcp.security import redact_url
    sec = "FRAG" + "_SECRET_888"
    u = "https://example.com/?next=%2Fapp%23access_token%3D" + sec
    assert sec not in redact_url(u)
    assert "url_credential_kinds" and "url_query_credential" in url_credential_kinds(u)


def test_r3_diff_robots_allow_root_dollar(ws):
    (ws / "rb").mkdir(); (ws / "rh").mkdir()
    (ws / "rb" / "robots.txt").write_text("User-agent: *\nAllow: /\n")
    (ws / "rh" / "robots.txt").write_text("User-agent: *\nDisallow: /\nAllow: /$\n")
    r = G(s.T_DIFF, s.webmeta_diff_release, base_path="rb", head_path="rh", verbose=True)
    assert "WMD_ROBOTS_DISALLOW_ALL_INTRODUCED" in codes(r)
    assert r["summary"]["verdict"] == "REGRESSED"


def test_r3_diff_new_sitemap_unsafe_counts_regression(ws):
    (ws / "base_sm.xml").write_text('<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"/>')
    (ws / "head_sm.xml").write_text('<!DOCTYPE x [<!ENTITY a "b">]><urlset/>')
    r = G(s.T_DIFF, s.webmeta_diff_release, base_path="base_sm.xml", head_path="head_sm.xml", verbose=True)
    assert r["status"] == "FAIL"
    assert "WMD_XML_UNSAFE" in codes(r)
    assert r["summary"]["regressions"] >= 1
    assert r["summary"]["verdict"] == "REGRESSED"


def test_r3_diff_file_vs_dir_mismatch(ws):
    r = G(s.T_DIFF, s.webmeta_diff_release, base_path="good.html", head_path="site")
    assert r["ok"] is False and r.get("error", {}).get("code", r.get("error_code")) == "WMG_INPUT_MISMATCH" or "WMG_INPUT_MISMATCH" in json.dumps(r)


def test_r3_crawl_gz_path(ws):
    (ws / "sitemap.xml.gz").write_bytes(b"\x1f\x8b\x08")
    r = G(s.T_CRAWL, s.webmeta_audit_crawl, path="sitemap.xml.gz")
    assert "WMG_UNSUPPORTED_FORMAT" in json.dumps(r)


def test_r3_crawl_object_content_rejected(ws):
    r = G(s.T_CRAWL, s.webmeta_audit_crawl, robots_content={"a": 1})
    assert "WMG_INPUT_INVALID" in json.dumps(r)


def test_r4_diff_disallow_index_html_not_block_all(ws):
    (ws / "rb2").mkdir(); (ws / "rh2").mkdir()
    (ws / "rb2" / "robots.txt").write_text("User-agent: *\nAllow: /\n")
    (ws / "rh2" / "robots.txt").write_text("User-agent: *\nDisallow: /index.html\n")
    r = G(s.T_DIFF, s.webmeta_diff_release, base_path="rb2", head_path="rh2", verbose=True)
    assert "WMD_ROBOTS_DISALLOW_ALL_INTRODUCED" not in codes(r)
    assert r["status"] != "FAIL"
    (ws / "rh3").mkdir()
    (ws / "rh3" / "robots.txt").write_text("User-agent: *\nDisallow: /*\n")
    r = G(s.T_DIFF, s.webmeta_diff_release, base_path="rb2", head_path="rh3", verbose=True)
    assert "WMD_ROBOTS_DISALLOW_ALL_INTRODUCED" in codes(r)
