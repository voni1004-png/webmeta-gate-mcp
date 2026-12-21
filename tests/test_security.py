from __future__ import annotations

import json
import os
import socket
import subprocess
from pathlib import Path

import pytest

from conftest import FAKE_EMAIL, FAKE_PW, FAKE_TOKEN, GOOD_HTML, codes, no_leak
from webmeta_gate_mcp import service as s


def err(res):
    return res.get("error", {}).get("code")


G = s.run_guarded


def test_path_traversal_and_urls(ws):
    for p, code in (("../good.html", "WMG_PATH_DENIED"), ("https://example.com/index.html", "WMG_PATH_INVALID"),
                    ("http://169.254.169.254/latest/meta-data", "WMG_PATH_INVALID"), ("file:///etc/passwd", "WMG_PATH_INVALID"),
                    ("~/good.html", "WMG_PATH_INVALID"), ("//server/share/x.html", "WMG_PATH_INVALID")):
        r = G(s.T_HEAD, s.webmeta_audit_head, path=p)
        assert err(r) == code, (p, r)
    r = G(s.T_CRAWL, s.webmeta_audit_crawl, sitemap_path="https://example.com/sitemap.xml")
    assert err(r) == "WMG_PATH_INVALID"


def test_symlink_blocked(ws, tmp_path):
    outside = tmp_path.parent / (tmp_path.name + "_outside")
    outside.mkdir(exist_ok=True)
    (outside / "secret.html").write_text(GOOD_HTML)
    link = tmp_path / "link.html"
    try:
        link.symlink_to(outside / "secret.html")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    r = G(s.T_HEAD, s.webmeta_audit_head, path="link.html")
    assert err(r) == "WMG_SYMLINK_BLOCKED"
    d = tmp_path / "d"
    d.mkdir()
    (d / "a.html").write_text(GOOD_HTML)
    (d / "linked.html").symlink_to(outside / "secret.html")
    (d / "outdir").symlink_to(outside, target_is_directory=True)
    r = G(s.T_HEAD, s.webmeta_audit_head, path="d")
    assert r["summary"]["pages_checked"] == 1
    assert "WMH_SYMLINK_SKIPPED" in codes(r)


def test_xxe_and_billion_laughs(ws):
    for f in ("xxe.xml", "lol.xml"):
        r = G(s.T_CRAWL, s.webmeta_audit_crawl, sitemap_path=f)
        assert "WMC_XML_UNSAFE" in codes(r), r
        assert "root:" not in json.dumps(r)
    r = G(s.T_CRAWL, s.webmeta_audit_crawl, sitemap_content='<!doctype foo><urlset/>')
    assert "WMC_XML_UNSAFE" in codes(r)
    r = G(s.T_CRAWL, s.webmeta_audit_crawl, sitemap_content='<!DOCTYPE html><urlset/>')
    assert "WMC_XML_UNSAFE" in codes(r)
    r = G(s.T_DIFF, s.webmeta_diff_release, base_path="xxe.xml", head_path="sitemap.xml")
    assert r["summary"]["verdict"] in ("REGRESSED", "UNCHANGED", "IMPROVED")


def test_xml_depth_limit(ws):
    deep = "<urlset>" + "<a>" * 100 + "</a>" * 100 + "</urlset>"
    r = G(s.T_CRAWL, s.webmeta_audit_crawl, sitemap_content=deep)
    assert err(r) == "WMG_SIZE_LIMIT" or "WMC_SIZE_LIMIT" in codes(r)


def test_xml_bad_encoding(ws):
    (ws / "u16.xml").write_bytes('<urlset/>'.encode("utf-16"))
    r = G(s.T_CRAWL, s.webmeta_audit_crawl, sitemap_path="u16.xml")
    assert err(r) in ("WMG_PARSE_ERROR",)


def test_gz_unsupported(ws):
    (ws / "sitemap.xml.gz").write_bytes(b"\x1f\x8b")
    r = G(s.T_CRAWL, s.webmeta_audit_crawl, sitemap_path="sitemap.xml.gz")
    assert err(r) == "WMG_UNSUPPORTED_FORMAT"


def test_size_limit(ws, monkeypatch):
    monkeypatch.setenv("WEBMETAGATE_MAX_FILE_BYTES", "300")
    (ws / "big.html").write_text(GOOD_HTML + "<!--" + "x" * 1000 + "-->")
    r = G(s.T_HEAD, s.webmeta_audit_head, path="big.html")
    assert err(r) == "WMG_SIZE_LIMIT"


def test_html_depth_limit(ws):
    html = "<html><body>" + "<div>" * 600 + "x" + "</div>" * 600 + "</body></html>"
    r = G(s.T_HEAD, s.webmeta_audit_head, content=html)
    assert err(r) == "WMG_SIZE_LIMIT"


def test_zero_leak_urls(ws):
    html = GOOD_HTML.replace('href="https://www.example.com/"', f'href="https://user:{FAKE_PW}@www.example.com/?token={FAKE_TOKEN}#access_token={FAKE_TOKEN}"')
    html = html.replace('content="https://www.example.com/og.png"', f'content="https://www.example.com/og.png?api_key={FAKE_TOKEN}"')
    html = html.replace('"url": "https://www.example.com/"}', f'"url": "https://www.example.com/", "email": "{FAKE_EMAIL}"}}')
    outs = [G(s.T_HEAD, s.webmeta_audit_head, content=html, verbose=True),
            G(s.T_SOCIAL, s.webmeta_audit_social, content=html, verbose=True),
            G(s.T_JSONLD, s.webmeta_validate_jsonld, content=html, verbose=True),
            G(s.T_DIFF, s.webmeta_diff_release, base_content=GOOD_HTML, head_content=html, verbose=True)]
    for o in outs:
        no_leak(o)
    sm = f'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://user:{FAKE_PW}@www.example.com/?sig={FAKE_TOKEN}</loc></url></urlset>'
    no_leak(G(s.T_CRAWL, s.webmeta_audit_crawl, sitemap_content=sm, verbose=True))
    rb = f"Sitemap: https://www.example.com/s.xml?token={FAKE_TOKEN}\n"
    no_leak(G(s.T_CRAWL, s.webmeta_audit_crawl, robots_content=rb, verbose=True))


def test_email_masked_in_description(ws):
    html = GOOD_HTML.replace("every single day.", f"every single day. Contact {FAKE_EMAIL} or mailto:{FAKE_EMAIL}")
    r = G(s.T_HEAD, s.webmeta_audit_head, content=html, verbose=True)
    no_leak(r)


def test_no_absolute_paths_in_errors(ws):
    r = G(s.T_HEAD, s.webmeta_audit_head, path="missing.html")
    assert str(ws) not in json.dumps(r)


def test_no_network_or_subprocess(ws, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("network/subprocess used")

    monkeypatch.setattr(socket, "socket", boom)
    monkeypatch.setattr(socket, "create_connection", boom)
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr(subprocess, "run", boom)
    monkeypatch.setattr(os, "system", boom)
    for fn, kw in ((s.webmeta_audit_head, {"path": "site"}), (s.webmeta_audit_social, {"path": "site"}),
                   (s.webmeta_validate_jsonld, {"path": "site"}), (s.webmeta_audit_crawl, {"path": "site"}),
                   (s.webmeta_diff_release, {"base_path": "site", "head_path": "broken"})):
        r = fn(**kw)
        assert "status" in r and "error" not in r, r


def test_source_has_no_network_imports():
    src = Path(__file__).resolve().parents[1] / "src" / "webmeta_gate_mcp"
    banned = ("import socket", "import subprocess", "urllib.request", "import http.client", "import requests", "os.system", "ftplib")
    for f in src.glob("*.py"):
        t = f.read_text()
        for b in banned:
            assert b not in t, (f.name, b)


def test_invalid_options(ws):
    assert err(G(s.T_HEAD, s.webmeta_audit_head, path="good.html", environment="prod")) == "WMG_INPUT_INVALID"
    assert err(G(s.T_HEAD, s.webmeta_audit_head, path="good.html", max_issues=0)) == "WMG_INPUT_INVALID"
    assert err(G(s.T_HEAD, s.webmeta_audit_head, path="good.html", strict="yes")) == "WMG_INPUT_INVALID"
    assert err(G(s.T_JSONLD, s.webmeta_validate_jsonld, path="good.html", format="xml")) == "WMG_INPUT_INVALID"
    assert err(G(s.T_HEAD, s.webmeta_audit_head)) == "WMG_INPUT_INVALID"


def test_malformed_inputs_do_not_crash(ws):
    for junk in ("", "<", "<<<>>>", "<html><head><title", "\ufeff<html>", "<script type='application/ld+json'>{</script>"):
        for fn in (s.webmeta_audit_head, s.webmeta_audit_social, s.webmeta_validate_jsonld):
            r = G("t", fn, content=junk)
            assert "status" in r
    for junk in ("", "<", "<urlset", "not xml", "{}"):
        assert "status" in G("t", s.webmeta_audit_crawl, sitemap_content=junk)
        assert "status" in G("t", s.webmeta_audit_crawl, robots_content=junk)
