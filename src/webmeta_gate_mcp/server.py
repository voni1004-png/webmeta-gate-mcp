"""MCP stdio server for webmeta-gate-mcp."""

from __future__ import annotations

import json

from mcp.server.fastmcp import FastMCP

from . import service as svc

mcp = FastMCP("webmeta-gate-mcp")

_CONTENT_KEYS = {"content", "robots_content", "sitemap_content", "base_content", "head_content"}


def _norm(kwargs):
    """Content arguments accept inline text (some MCP clients pre-parse JSON-looking strings into objects/arrays)."""
    for k, v in list(kwargs.items()):
        if k in _CONTENT_KEYS and isinstance(v, (dict, list)):
            kwargs[k] = json.dumps(v, ensure_ascii=False)
    return kwargs


def _dump(res: dict) -> str:
    return json.dumps(res, ensure_ascii=False)


@mcp.tool()
def webmeta_audit_head(path: str | None = None, content: str | None = None, environment: str = "production", allow_noindex_paths: list[str] | str | None = None, strict: bool = False, verbose: bool = False, max_issues: int | None = None) -> str:
    """Audit <head> SEO metadata of a local HTML file, inline HTML, or a static build directory (all *.html, symlinks never followed). Checks <title> (missing/duplicate/empty/length, duplicates across pages), meta description, charset (missing, non-UTF-8, after 1024 bytes), viewport (missing, zoom blocked), <html lang> (missing/invalid), canonical (missing, relative, http, multiple conflicting, localhost/staging host leak, credentials), hreflang (invalid codes, relative URLs, conflicts, missing self-reference), unintended noindex/nofollow (HIGH in environment='production', INFO in 'staging'), meta refresh. Never fetches URLs."""
    return _dump(svc.run_guarded(svc.T_HEAD, lambda **kw: svc.webmeta_audit_head(**kw), path=path, content=content, environment=environment, allow_noindex_paths=allow_noindex_paths, strict=strict, verbose=verbose, max_issues=max_issues))


@mcp.tool()
def webmeta_audit_social(path: str | None = None, content: str | None = None, environment: str = "production", strict: bool = False, verbose: bool = False, max_issues: int | None = None) -> str:
    """Audit Open Graph (og:title, og:description, og:image, og:url, og:type) and Twitter/X Card (twitter:card, twitter:title, twitter:description, twitter:image) tags in a local HTML file, inline HTML or static build directory: missing/duplicate/empty tags, og:* written with name=, relative or protocol-relative image/URL values, http, localhost/staging host leaks, credentials in URLs (masked), invalid twitter:card or og:type values, og:image:width/height missing/invalid/too small/odd ratio, missing alt text."""
    return _dump(svc.run_guarded(svc.T_SOCIAL, lambda **kw: svc.webmeta_audit_social(**kw), path=path, content=content, environment=environment, strict=strict, verbose=verbose, max_issues=max_issues))


@mcp.tool()
def webmeta_validate_jsonld(path: str | None = None, content: str | dict | list | None = None, format: str | None = None, environment: str = "production", strict: bool = False, verbose: bool = False, max_issues: int | None = None) -> str:
    """Validate Schema.org JSON-LD: <script type="application/ld+json"> blocks inside local HTML (file, inline or build directory) or a standalone .json JSON-LD file/content. Checks JSON syntax (line/column), duplicate keys, nesting depth (max 64), </script> breakout, @context presence and schema.org vocabulary, @type presence/case/unknown types, @graph and top-level arrays, required/recommended properties for Article, BlogPosting, NewsArticle, Product, Organization, WebSite, BreadcrumbList, FAQPage, SoftwareApplication, LocalBusiness, Event, Person, Recipe, HowTo, VideoObject, JobPosting and more, and relative/http/staging URLs. format: auto (default), html, jsonld."""
    return _dump(svc.run_guarded(svc.T_JSONLD, lambda **kw: svc.webmeta_validate_jsonld(**_norm(kw)), path=path, content=content, format=format, environment=environment, strict=strict, verbose=verbose, max_issues=max_issues))


@mcp.tool()
def webmeta_audit_crawl(path: str | None = None, robots_path: str | None = None, sitemap_path: str | None = None, robots_content: str | None = None, sitemap_content: str | None = None, html_path: str | None = None, site_url: str | None = None, environment: str = "production", strict: bool = False, verbose: bool = False, max_issues: int | None = None) -> str:
    """Offline audit of local robots.txt and sitemap.xml (including sitemap indexes). Pass a build directory as path (finds robots.txt, sitemap*.xml and HTML pages), a single robots/sitemap file, or robots_*/sitemap_* inputs. Detects 'Disallow: /' blocking the whole site (CRITICAL in production), missing/relative/non-HTTPS/localhost/staging Sitemap URLs, malformed lines and unknown directives; parses sitemaps safely (DOCTYPE/ENTITY declarations refused: XXE and entity expansion protection), checks <loc> absolute/duplicate/invalid, the 50,000 URL limit, <lastmod> W3C Datetime, changefreq, priority, multiple hosts, index children missing locally; cross-checks HTML: noindex pages listed in the sitemap, non-canonical pages in the sitemap, sitemap URLs blocked by robots.txt, stale sitemap URLs."""
    return _dump(svc.run_guarded(svc.T_CRAWL, lambda **kw: svc.webmeta_audit_crawl(**kw), path=path, robots_path=robots_path, sitemap_path=sitemap_path, robots_content=robots_content, sitemap_content=sitemap_content, html_path=html_path, site_url=site_url, environment=environment, strict=strict, verbose=verbose, max_issues=max_issues))


@mcp.tool()
def webmeta_diff_release(base_path: str | None = None, head_path: str | None = None, base_content: str | None = None, head_content: str | None = None, environment: str = "production", strict: bool = False, verbose: bool = False, max_issues: int | None = None) -> str:
    """Compare a baseline (previous static build directory, HTML, robots.txt or sitemap) with a new release and report SEO regressions: new noindex/nofollow, robots.txt 'Disallow: /' introduced, lost title/description/canonical/Open Graph/JSON-LD, canonical changes, new JSON-LD syntax errors, localhost/staging URLs introduced in pages or sitemap, sitemap removed or largely reduced, removed pages. Pages in directories are matched by relative path. Returns summary.verdict REGRESSED / UNCHANGED / IMPROVED."""
    return _dump(svc.run_guarded(svc.T_DIFF, lambda **kw: svc.webmeta_diff_release(**kw), base_path=base_path, head_path=head_path, base_content=base_content, head_content=head_content, environment=environment, strict=strict, verbose=verbose, max_issues=max_issues))


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
