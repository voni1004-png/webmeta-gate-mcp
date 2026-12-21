"""CLI for webmeta-gate-mcp."""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from . import service as svc


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--json", action="store_true", help="print the machine-readable JSON envelope")
    p.add_argument("--verbose", action="store_true", help="return more issues (up to 200)")
    p.add_argument("--max-issues", type=int, default=None, help="limit the number of returned issues (1-200)")
    p.add_argument("--environment", default="production", choices=["production", "staging"], help="staging downgrades intentional noindex/Disallow findings")
    p.add_argument("--strict", action="store_true", help="treat MEDIUM/LOW findings as failures")
    p.add_argument("--allowed-dir", action="append", default=None, help="allowed directory (repeatable; sets WEBMETAGATE_ALLOWED_DIRS)")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="webmeta-gate", description="Offline SEO, social metadata, JSON-LD and crawl gate for static builds (AI agents and CI).")
    ap.add_argument("--version", action="version", version=f"webmeta-gate {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, hlp in (("head", "audit <head> SEO metadata of an HTML file or build directory"),
                      ("social", "audit Open Graph / Twitter Card tags"),
                      ("jsonld", "validate JSON-LD in HTML or a standalone JSON-LD file")):
        p = sub.add_parser(name, help=hlp)
        p.add_argument("target", nargs="?", default=None)
        if name == "jsonld":
            p.add_argument("--format", default=None, help="auto (default), html or jsonld")
        if name == "head":
            p.add_argument("--allow-noindex", action="append", default=None, help="glob of pages where noindex is expected (repeatable)")
        _common(p)
    p = sub.add_parser("crawl", help="audit robots.txt and sitemap.xml (build directory, file, or --robots/--sitemap)")
    p.add_argument("target", nargs="?", default=None)
    p.add_argument("--robots", default=None, help="robots.txt path")
    p.add_argument("--sitemap", default=None, help="sitemap.xml path")
    p.add_argument("--html", default=None, help="HTML file or directory for cross-checks")
    p.add_argument("--site-url", default=None, help="production site URL (informational)")
    _common(p)
    p = sub.add_parser("diff", help="compare a baseline build with a new release")
    p.add_argument("base")
    p.add_argument("head")
    _common(p)
    sub.add_parser("serve", help="run the MCP stdio server")
    return ap


def _print_human(res: dict) -> None:
    print(f"[{res['status']}] {res['tool']}: {res['summary'].get('headline', '')}")
    for i in res.get("issues", []):
        print(f"  - {i['severity']:8} {i['code']} {i.get('location') or ''} {i['message']}")
    if res.get("next_action"):
        print(f"  next: {res['next_action']}")
    if res.get("truncated"):
        print("  (output truncated; use --verbose or --json)")


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
        except (AttributeError, ValueError):
            pass
    a = build_parser().parse_args(argv)
    if a.cmd == "serve":
        from .server import main as serve

        serve()
        return 0
    if a.allowed_dir:
        os.environ["WEBMETAGATE_ALLOWED_DIRS"] = os.pathsep.join(a.allowed_dir)
    common = {"verbose": a.verbose, "max_issues": a.max_issues, "environment": a.environment, "strict": a.strict}
    if a.cmd == "head":
        res = svc.run_guarded(svc.T_HEAD, svc.webmeta_audit_head, path=a.target, allow_noindex_paths=a.allow_noindex, **common)
    elif a.cmd == "social":
        res = svc.run_guarded(svc.T_SOCIAL, svc.webmeta_audit_social, path=a.target, **common)
    elif a.cmd == "jsonld":
        res = svc.run_guarded(svc.T_JSONLD, svc.webmeta_validate_jsonld, path=a.target, format=a.format, **common)
    elif a.cmd == "crawl":
        res = svc.run_guarded(svc.T_CRAWL, svc.webmeta_audit_crawl, path=a.target, robots_path=a.robots, sitemap_path=a.sitemap,
                              html_path=a.html, site_url=a.site_url, **common)
    else:
        res = svc.run_guarded(svc.T_DIFF, svc.webmeta_diff_release, base_path=a.base, head_path=a.head, **common)
    if a.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        _print_human(res)
    if res.get("error"):
        return 3
    if res["status"] == "FAIL":
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
