"""webmeta-gate tools: HTML head audit, social card audit, JSON-LD validation, crawl (robots/sitemap) audit, release diff.

100% offline static analysis of local build outputs: no URL fetching, no sockets, no DNS lookups, no subprocesses.
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

from . import __version__
from .parsers import (
    HtmlDoc,
    RobotsDoc,
    SitemapDoc,
    json_depth_exceeds,
    load_json_strict,
    parse_html,
    parse_robots,
    parse_sitemap,
    rel_tokens,
    robots_allowed,
)
from .security import (
    GateError,
    check_text_limits,
    is_link_or_junction,
    redact_url,
    relative_display,
    resolve_dir,
    file_starts_with_bom,
    get_max_sitemap_bytes,
    resolve_input_file,
    safe_read_text,
    sanitize_output,
    url_credential_kinds,
)

SCHEMA_VERSION = "1.0.0"
DEFAULT_LIMIT = 20
VERBOSE_LIMIT = 200
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
_SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
_WEIGHT = {"CRITICAL": 40, "HIGH": 20, "MEDIUM": 8, "LOW": 3, "INFO": 0}
FAIL_SEVERITIES = frozenset({"CRITICAL", "HIGH"})

T_HEAD = "webmeta_audit_head"
T_SOCIAL = "webmeta_audit_social"
T_JSONLD = "webmeta_validate_jsonld"
T_CRAWL = "webmeta_audit_crawl"
T_DIFF = "webmeta_diff_release"

MAX_HTML_FILES = 5000
MAX_SCAN_ENTRIES = 50_000
MAX_SCAN_DEPTH = 24
MAX_SITEMAP_URLS = 50_000
MAX_JSONLD_NODES = 20_000
ENVIRONMENTS = ("production", "staging")

HTML_EXTS = (".html", ".htm", ".xhtml")
SKIP_DIRS = frozenset({".git", "node_modules", ".hg", ".svn", "__pycache__", ".cache"})


class InputError(GateError):
    pass


# ---------------------------------------------------------------- envelope & inputs

def issue(code: str, severity: str, location: str | None, message: str, hint: str, **extra) -> dict:
    d = {"code": code, "severity": severity, "location": location, "message": message, "fix_hint": hint}
    d.update(extra)
    return d


def error_envelope(tool: str, code: str, message: str, hint: str = "") -> dict:
    return sanitize_output({
        "schema_version": SCHEMA_VERSION,
        "ok": False,
        "tool": tool,
        "status": "FAIL",
        "summary": {"headline": message, "score": 0, "counts": {"critical_count": 0, "high_count": 1, "medium_count": 0, "low_count": 0, "info_count": 0, "issue_count_total": 1}},
        "issues": [issue(code, "HIGH", None, message, hint or "Check the path, allowed directories and input options.")],
        "data": {},
        "error": {"code": code, "message": message, "hint": hint},
        "next_action": hint or "Fix the reported input problem and call the tool again.",
        "truncated": False,
    })


def run_guarded(tool: str, fn, **kw) -> dict:
    try:
        return fn(**kw)
    except GateError as e:
        return error_envelope(tool, e.code, e.message, e.hint)
    except RecursionError:
        return error_envelope(tool, "WMG_SIZE_LIMIT", "Input nesting is too deep to process safely.")
    except Exception:
        return error_envelope(tool, "WMG_INTERNAL_ERROR", "Internal error while processing the request.")


def _check_bool(v: object, name: str) -> bool:
    if not isinstance(v, bool):
        raise InputError("WMG_INPUT_INVALID", f"{name} must be a boolean.")
    return v


def _limit(verbose: bool, max_issues: int | None) -> int:
    verbose = _check_bool(verbose, "verbose")
    lim = VERBOSE_LIMIT if verbose else DEFAULT_LIMIT
    if max_issues is not None:
        if isinstance(max_issues, bool) or not isinstance(max_issues, int) or not (1 <= max_issues <= VERBOSE_LIMIT):
            raise InputError("WMG_INPUT_INVALID", f"max_issues must be an integer between 1 and {VERBOSE_LIMIT}.")
        lim = max_issues
    return lim


def _check_env(v: object) -> str:
    if v is None:
        return "production"
    if not isinstance(v, str) or v.strip().lower() not in ENVIRONMENTS:
        raise InputError("WMG_INPUT_INVALID", "environment must be 'production' or 'staging'.")
    return v.strip().lower()


def _check_site_url(v: object) -> str | None:
    if v is None or v == "":
        return None
    if not isinstance(v, str) or len(v) > 2048:
        raise InputError("WMG_INPUT_INVALID", "site_url must be a string of at most 2048 characters.")
    p = urlsplit(v.strip())
    if p.scheme.lower() not in ("http", "https") or not p.netloc:
        raise InputError("WMG_INPUT_INVALID", "site_url must be an absolute http(s) URL such as https://www.example.com.")
    return v.strip()


def envelope(tool: str, issues: list[dict], summary: dict, data: dict, next_action: str, verbose: bool = False,
             max_issues: int | None = None, strict: bool = False) -> dict:
    lim = _limit(verbose, max_issues)
    strict = _check_bool(strict, "strict")
    issues = sorted(issues, key=lambda i: (_SEV_RANK.get(i["severity"], 9), i["code"], str(i.get("location") or ""), i["message"]))
    has_fail = any(i["severity"] in FAIL_SEVERITIES for i in issues)
    has_other = any(i["severity"] in ("MEDIUM", "LOW") for i in issues)
    status = "FAIL" if has_fail or (strict and has_other) else ("WARN" if has_other else "PASS")
    truncated = len(issues) > lim
    counts = summary.setdefault("counts", {})
    for sev in SEVERITIES:
        counts.setdefault(sev.lower() + "_count", sum(1 for i in issues if i["severity"] == sev))
    counts.setdefault("issue_count_total", len(issues))
    summary.setdefault("score", _risk_score(issues))
    by_code: dict[str, dict] = {}
    for i in issues:
        e = by_code.setdefault(i["code"], {"count": 0, "severity": i["severity"], "samples": []})
        e["count"] += 1
        if i.get("location") and len(e["samples"]) < 3 and i["location"] not in e["samples"]:
            e["samples"].append(i["location"])
    summary.setdefault("by_code", dict(sorted(by_code.items(), key=lambda kv: (_SEV_RANK.get(kv[1]["severity"], 9), -kv[1]["count"], kv[0]))))
    return sanitize_output({
        "schema_version": SCHEMA_VERSION,
        "ok": status != "FAIL",
        "tool": tool,
        "status": status,
        "summary": summary,
        "issues": issues[:lim],
        "data": data,
        "next_action": next_action,
        "truncated": truncated,
    })


def _risk_score(issues: list[dict]) -> int:
    seen: dict[str, int] = {}
    total = 0
    for i in issues:
        if i.get("severity") == "INFO":
            continue
        n = seen.get(i["code"], 0)
        seen[i["code"]] = n + 1
        if n < 3:
            total += _WEIGHT.get(i["severity"], 0)
    return max(0, 100 - total)


def _headline(kind: str, issues: list[dict], score: int | None = None) -> str:
    c = sum(1 for i in issues if i["severity"] == "CRITICAL")
    h = sum(1 for i in issues if i["severity"] == "HIGH")
    s = _risk_score(issues) if score is None else score
    return f"{kind}: {len(issues)} finding(s) ({c} critical, {h} high); score {s}/100."


def _next_action(issues: list[dict], ok_msg: str) -> str:
    crit = [i for i in issues if i["severity"] in FAIL_SEVERITIES]
    if crit:
        return f"Fix {crit[0]['code']} first ({crit[0]['fix_hint']}), then re-run this tool."
    if any(i["severity"] in ("MEDIUM", "LOW") for i in issues):
        return "Review the MEDIUM/LOW findings and re-run; use strict=true to treat them as failures in CI."
    return ok_msg


# ---------------------------------------------------------------- file loading & directory scanning

def _check_path_arg(p: object, name: str) -> str:
    if not isinstance(p, str):
        raise InputError("WMG_INPUT_INVALID", f"{name} must be a string.")
    return p


def _resolve_any(path: str) -> tuple[str, Path]:
    from .security import _resolve  # noqa: PLC0415 - internal helper reused deliberately

    real = _resolve(path)
    if real.is_dir():
        return "dir", real
    if real.is_file():
        return "file", real
    raise GateError("WMG_FILE_NOT_FOUND", f"'{relative_display(real)}' does not exist or is not a regular file or directory.")


def _scan_dir(root: Path) -> tuple[list[Path], int]:
    """Return regular files under root (links never followed) and the count of skipped links."""
    out: list[Path] = []
    skipped_links = 0
    entries = 0
    stack = [(root, 0)]
    while stack:
        d, depth = stack.pop()
        try:
            with os.scandir(d) as it:
                items = sorted(it, key=lambda e: e.name)
        except OSError:
            continue
        for e in items:
            entries += 1
            if entries > MAX_SCAN_ENTRIES:
                raise GateError("WMG_SIZE_LIMIT", f"Directory scan exceeds {MAX_SCAN_ENTRIES} entries.")
            p = Path(e.path)
            if is_link_or_junction(p):
                skipped_links += 1
                continue
            try:
                if e.is_dir(follow_symlinks=False):
                    if e.name in SKIP_DIRS:
                        continue
                    if depth + 1 > MAX_SCAN_DEPTH:
                        raise GateError("WMG_SIZE_LIMIT", f"Directory nesting exceeds {MAX_SCAN_DEPTH}.")
                    stack.append((p, depth + 1))
                elif e.is_file(follow_symlinks=False):
                    out.append(p)
            except OSError:
                continue
    return sorted(out), skipped_links


class Page:
    __slots__ = ("rel", "name", "text", "doc")

    def __init__(self, rel: str, name: str, text: str) -> None:
        self.rel = rel
        self.name = name
        self.text = text
        self.doc: HtmlDoc = parse_html(text)


def load_pages(path: object, content: object, label: str = "") -> tuple[list[Page], dict]:
    """Load HTML page(s) from a file, a directory of a static build, or inline content."""
    pre = f"{label}_" if label else ""
    if path is not None and content is not None:
        raise InputError("WMG_INPUT_INVALID", f"Provide either {pre}path or {pre}content, not both.")
    if content is not None:
        if isinstance(content, (dict, list)):
            raise InputError("WMG_INPUT_INVALID", f"{pre}content must be an HTML string.")
        check_text_limits(content, f"{pre}content")
        return [Page("index.html", f"<{label or 'inline'}>", content)], {"mode": "inline", "skipped_links": 0}
    if path is None:
        raise InputError("WMG_INPUT_INVALID", f"Provide {pre}path or {pre}content.",
                         "Pass an HTML file or static build directory inside WEBMETAGATE_ALLOWED_DIRS, or inline HTML.")
    _check_path_arg(path, f"{pre}path")
    kind, real = _resolve_any(path)
    if kind == "file":
        text = safe_read_text(real, "HTML file")
        disp = relative_display(real)
        return [Page(real.name, disp, text)], {"mode": "file", "skipped_links": 0}
    files, skipped = _scan_dir(real)
    htmls = [f for f in files if f.suffix.lower() in HTML_EXTS]
    if not htmls:
        raise GateError("WMG_FILE_NOT_FOUND", f"No HTML files (*.html, *.htm) found in directory '{relative_display(real)}'.")
    if len(htmls) > MAX_HTML_FILES:
        raise GateError("WMG_SIZE_LIMIT", f"Directory contains more than {MAX_HTML_FILES} HTML files.")
    pages = []
    unreadable = 0
    for f in htmls:
        try:
            text = safe_read_text(f, "HTML file")
        except GateError as e:
            if e.code in ("WMG_PARSE_ERROR", "WMG_SIZE_LIMIT"):
                unreadable += 1
                continue
            raise
        pages.append(Page(f.relative_to(real).as_posix(), relative_display(f), text))
    if not pages:
        raise GateError("WMG_PARSE_ERROR", "No readable UTF-8 HTML files in the directory.")
    return pages, {"mode": "dir", "root": relative_display(real), "skipped_links": skipped, "unreadable": unreadable,
                   "root_path": real, "files": files}


def _bom(p) -> str:
    return "\ufeff" if p is not None and file_starts_with_bom(p) else ""


def _load_text(path: object, content: object, label: str, sitemap: bool = False) -> tuple[str, str, Path | None]:
    pre = f"{label}_"
    if path is not None and content is not None:
        raise InputError("WMG_INPUT_INVALID", f"Provide either {pre}path or {pre}content, not both.")
    if content is not None:
        if not isinstance(content, str):
            raise InputError("WMG_INPUT_INVALID", f"{pre}content must be a string.")
        if sitemap and isinstance(content, str) and content.lstrip().startswith("<") is False and "\x00" not in content:
            pass
        check_text_limits(content, f"{pre}content", get_max_sitemap_bytes() if sitemap else None)
        return f"<{label}>", content, None
    if path is None:
        raise InputError("WMG_INPUT_INVALID", f"Provide {pre}path or {pre}content.")
    _check_path_arg(path, f"{pre}path")
    if isinstance(path, str) and path.lower().endswith(".gz"):
        raise GateError("WMG_UNSUPPORTED_FORMAT", "Compressed .gz sitemaps are not supported in v0.1.0.", "Decompress the sitemap to .xml first.")
    if sitemap:
        from .security import _resolve
        p = _resolve(path)
        if not p.is_file():
            raise GateError("WMG_FILE_NOT_FOUND", f"{label.capitalize()} '{relative_display(p)}' does not exist or is not a regular file.")
        return relative_display(p), safe_read_text(p, label, get_max_sitemap_bytes()), p
    p = resolve_input_file(path, label)
    return relative_display(p), safe_read_text(p, label), p


# ---------------------------------------------------------------- URL helpers

_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "0.0.0.0", "::1", "[::1]"})
_LOCAL_SUFFIX = (".localhost", ".local", ".test", ".internal")
_STAGING_LABELS = frozenset({"staging", "stage", "stg", "dev", "develop", "preview", "qa", "uat", "test"})
_STAGING_HOSTS = ("vercel.app", "netlify.app", "pages.dev", "herokuapp.com", "ngrok.io", "ngrok-free.app", "github.io")
_HOSTLIKE_RE = re.compile(r"^[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+(?:[:/?#]|$)|^localhost(?:[:/?#]|$)")


def host_of(url: str) -> str:
    try:
        h = urlsplit(url.strip()).hostname or ""
    except ValueError:
        return ""
    return h.lower().rstrip(".")


def scheme_of(url: str) -> str:
    m = re.match(r"^\s*([a-zA-Z][a-zA-Z0-9+.\-]*):", url or "")
    return m.group(1).lower() if m else ""


def url_kind(url: str) -> str:
    """absolute | protocol_relative | root_relative | relative | empty | other_scheme"""
    u = (url or "").strip()
    if not u:
        return "empty"
    if u.startswith("//"):
        return "protocol_relative"
    s = scheme_of(u)
    if s in ("http", "https"):
        return "absolute"
    if s:
        return "other_scheme"
    return "root_relative" if u.startswith("/") else "relative"


def is_local_host(host: str) -> bool:
    h = host.lower()
    return h in _LOCAL_HOSTS or h.endswith(_LOCAL_SUFFIX) or h.startswith("127.")


def is_staging_host(host: str) -> bool:
    h = host.lower()
    labels = h.split(".")
    if labels and labels[0] in _STAGING_LABELS:
        return True
    if any(lbl in _STAGING_LABELS for lbl in labels[:-2]) and len(labels) > 2:
        return True
    return any(h == s or h.endswith("." + s) for s in _STAGING_HOSTS) and h not in ("github.io",)


def safe_url(url: str, maxlen: int = 300) -> str:
    u = redact_url((url or "").strip())
    return u if len(u) <= maxlen else u[:maxlen] + "..."


def norm_url(url: str) -> str:
    u = (url or "").strip()
    try:
        p = urlsplit(u)
    except ValueError:
        return u
    if p.scheme and p.netloc:
        path = p.path or "/"
        return f"{p.scheme.lower()}://{p.netloc.lower()}{path}" + (f"?{p.query}" if p.query else "")
    return u


def url_path(url: str) -> str:
    try:
        return urlsplit(url.strip()).path or "/"
    except ValueError:
        return "/"


def page_url_candidates(rel: str) -> set[str]:
    """Possible URL paths for a build-relative HTML file path."""
    rel = rel.replace("\\", "/").lstrip("/")
    out = {"/" + rel}
    low = rel.lower()
    for ext in HTML_EXTS:
        if low.endswith(ext):
            stem = rel[: -len(ext)]
            out.add("/" + stem)
            if stem.lower() == "index":
                out.add("/")
            elif stem.lower().endswith("/index"):
                out.add("/" + stem[: -len("index")])
                out.add("/" + stem[: -len("/index")])
            break
    return out


def _check_url_value(url: str, loc: str, issues: list[dict], prefix: str, what: str, env: str,
                    relative_sev: str = "MEDIUM", allow_relative: bool = False, staging_sev: str = "HIGH") -> None:
    """Common URL checks: credentials, relative/protocol-relative, non-HTTPS, localhost/staging hosts."""
    u = (url or "").strip()
    kind = url_kind(u)
    if kind == "empty":
        issues.append(issue(f"{prefix}_URL_EMPTY", "MEDIUM", loc, f"{what} is empty.", f"Set {what} to the absolute https URL."))
        return
    creds = url_credential_kinds(u)
    if creds:
        issues.append(issue(f"{prefix}_URL_CREDENTIALS", "HIGH", loc,
                            f"{what} contains credentials or token-like query parameters ({', '.join(creds)}); value masked: {safe_url(u)}",
                            "Remove credentials, tokens and API keys from public URLs."))
    if kind == "other_scheme":
        issues.append(issue(f"{prefix}_URL_SCHEME", "MEDIUM", loc, f"{what} uses a non-http(s) scheme '{scheme_of(u)[:20]}'.",
                            f"Use an absolute https URL for {what}."))
        return
    if kind in ("relative", "root_relative") and not allow_relative:
        issues.append(issue(f"{prefix}_URL_RELATIVE", relative_sev, loc, f"{what} is a relative URL: {safe_url(u)}",
                            f"Use an absolute https URL for {what}."))
        return
    if kind == "protocol_relative":
        issues.append(issue(f"{prefix}_URL_PROTOCOL_RELATIVE", "LOW", loc, f"{what} is protocol-relative: {safe_url(u)}",
                            f"Use an explicit https:// URL for {what}."))
    if kind in ("absolute", "protocol_relative"):
        host = host_of(u if kind == "absolute" else "https:" + u)
        if kind == "absolute" and scheme_of(u) == "http" and not is_local_host(host):
            issues.append(issue(f"{prefix}_URL_NOT_HTTPS", "MEDIUM" if prefix == "WMH" and what.startswith("canonical") else "LOW", loc,
                                f"{what} uses http instead of https: {safe_url(u)}", f"Use https for {what}."))
        if is_local_host(host):
            issues.append(issue(f"{prefix}_URL_LOCALHOST", staging_sev if env == "production" else "INFO", loc,
                                f"{what} points to a local host '{host}': {safe_url(u)}",
                                "Replace development hosts with the production domain before release."))
        elif is_staging_host(host):
            issues.append(issue(f"{prefix}_URL_STAGING_HOST", staging_sev if env == "production" else "INFO", loc,
                                f"{what} points to a staging/preview host '{host}': {safe_url(u)}",
                                "Replace staging/preview hosts with the production domain before release."))


# ---------------------------------------------------------------- head audit

_LANG_RE = re.compile(r"^(?:x-default|[a-zA-Z]{2,3}(?:-[a-zA-Z]{3}){0,2}(?:-[a-zA-Z]{4})?(?:-(?:[a-zA-Z]{2}|[0-9]{3}))?(?:-[a-zA-Z0-9]{5,8}|-[0-9][a-zA-Z0-9]{3})*)$")
_ISO639_1_HINT = None


def _meta_name(m) -> str:
    return (m.attrs.get("name") or "").strip().lower()


def _robots_directives(doc: HtmlDoc) -> list[tuple[str, int, str]]:
    out = []
    for m in doc.metas:
        if m.context != "" or not m.in_head:
            continue
        n = _meta_name(m)
        if n in ("robots", "googlebot", "bingbot") or n.endswith("bot"):
            for tok in re.split(r"[,\s]+", (m.attrs.get("content") or "").lower()):
                tok = tok.split(":", 1)[0].strip() if ":" in tok and not tok.startswith("max-") and not tok.startswith("unavailable_after") else tok.strip()
                if tok:
                    out.append((tok, m.line, n))
    return out


def page_noindex(doc: HtmlDoc) -> bool:
    return any(t in ("noindex", "none") for t, _, _ in _robots_directives(doc))


def head_titles(doc: HtmlDoc) -> list[tuple[str, int]]:
    return [(" ".join(t.split()), ln) for t, ln, in_head, ctx in doc.titles if ctx == "" and in_head]


def audit_head_page(pg: Page, env: str, issues: list[dict]) -> dict:
    doc = pg.doc
    base = pg.name
    L = lambda ln: f"{base}:{ln}"  # noqa: E731
    info: dict = {"file": base}

    titles = head_titles(doc)
    info["title"] = titles[0][0][:200] if titles else None
    body_titles = [ln for _, ln, in_head, ctx in doc.titles if ctx == "" and not in_head]
    if body_titles:
        issues.append(issue("WMH_TITLE_OUTSIDE_HEAD", "LOW", L(body_titles[0]), "A <title> element appears outside <head> and is ignored.", "Move <title> into <head>."))
    if not titles:
        issues.append(issue("WMH_TITLE_MISSING", "HIGH", base, "Page has no <title> element.", "Add a unique, descriptive <title> inside <head>."))
    else:
        if len(titles) > 1:
            issues.append(issue("WMH_TITLE_DUPLICATE", "MEDIUM", L(titles[1][1]), f"Page has {len(titles)} <title> elements; browsers and crawlers use the first.",
                                "Keep exactly one <title> in <head>."))
        t0, ln0 = titles[0]
        if not t0:
            issues.append(issue("WMH_TITLE_EMPTY", "HIGH", L(ln0), "<title> is empty.", "Write a descriptive title (about 10-60 characters)."))
        elif len(t0) > 60:
            issues.append(issue("WMH_TITLE_LENGTH", "LOW", L(ln0), f"<title> is {len(t0)} characters; search results usually truncate after about 60.",
                                "Shorten the title to about 60 characters or fewer."))
        elif len(t0) < 10:
            issues.append(issue("WMH_TITLE_LENGTH", "LOW", L(ln0), f"<title> is only {len(t0)} characters; it may be too generic.",
                                "Use a descriptive title of about 10-60 characters."))

    head_metas = [m for m in doc.metas if m.context == "" and m.in_head]
    desc = [m for m in head_metas if _meta_name(m) == "description"]
    info["description"] = (desc[0].attrs.get("content") or "").strip()[:300] if desc else None
    if not desc:
        issues.append(issue("WMH_DESCRIPTION_MISSING", "MEDIUM", base, "No <meta name=\"description\"> found.", "Add a meta description of about 50-160 characters."))
    else:
        if len(desc) > 1:
            issues.append(issue("WMH_DESCRIPTION_DUPLICATE", "LOW", L(desc[1].line), f"Page has {len(desc)} meta description tags.", "Keep one meta description."))
        d = (desc[0].attrs.get("content") or "").strip()
        if not d:
            issues.append(issue("WMH_DESCRIPTION_EMPTY", "MEDIUM", L(desc[0].line), "Meta description is empty.", "Write a summary of about 50-160 characters."))
        elif len(d) > 160:
            issues.append(issue("WMH_DESCRIPTION_LENGTH", "LOW", L(desc[0].line), f"Meta description is {len(d)} characters; snippets usually truncate after about 160.",
                                "Shorten the description to about 160 characters."))
        elif len(d) < 50:
            issues.append(issue("WMH_DESCRIPTION_LENGTH", "LOW", L(desc[0].line), f"Meta description is only {len(d)} characters.",
                                "Expand the description to about 50-160 characters."))

    charset_tags = [m for m in doc.metas if m.context == "" and m.in_head and ("charset" in m.attrs or (m.attrs.get("http-equiv") or "").strip().lower() == "content-type")]
    if not charset_tags:
        issues.append(issue("WMH_CHARSET_MISSING", "MEDIUM", base, "No character encoding declaration (<meta charset>).", "Add <meta charset=\"utf-8\"> as the first element in <head>."))
    else:
        c = charset_tags[0]
        val = (c.attrs.get("charset") or "").strip().lower()
        if not val:
            mm = re.search(r"charset\s*=\s*[\"']?([\w\-]+)", c.attrs.get("content") or "", re.I)
            val = mm.group(1).lower() if mm else ""
        if val and val not in ("utf-8", "utf8"):
            issues.append(issue("WMH_CHARSET_NOT_UTF8", "LOW", L(c.line), f"Declared charset is '{val[:20]}', not UTF-8.", "Use UTF-8 unless there is a specific reason."))
        if doc.charset_pos is not None and doc.charset_pos > 1024:
            issues.append(issue("WMH_CHARSET_TOO_LATE", "LOW", L(c.line), "Charset declaration appears after the first 1024 bytes of the document.",
                                "Move <meta charset=\"utf-8\"> to the start of <head>."))
        if len(charset_tags) > 1:
            issues.append(issue("WMH_CHARSET_DUPLICATE", "LOW", L(charset_tags[1].line), "Multiple charset declarations.", "Keep one charset declaration."))

    vp = [m for m in doc.metas if m.context == "" and m.in_head and _meta_name(m) == "viewport"]
    if not vp:
        issues.append(issue("WMH_VIEWPORT_MISSING", "MEDIUM", base, "No <meta name=\"viewport\"> found; mobile rendering and mobile-first indexing suffer.",
                            'Add <meta name="viewport" content="width=device-width, initial-scale=1">.'))
    else:
        v = (vp[0].attrs.get("content") or "").lower().replace(" ", "")
        if "width=device-width" not in v:
            issues.append(issue("WMH_VIEWPORT_NO_DEVICE_WIDTH", "LOW", L(vp[0].line), "Viewport does not set width=device-width.", "Use width=device-width."))
        ms = re.search(r"maximum-scale=([0-9.]+)", v)
        if "user-scalable=no" in v or "user-scalable=0" in v or (ms and _float(ms.group(1)) < 2):
            issues.append(issue("WMH_VIEWPORT_ZOOM_BLOCKED", "LOW", L(vp[0].line), "Viewport prevents or limits zooming (accessibility issue).",
                                "Remove user-scalable=no and maximum-scale below 2."))
        if len(vp) > 1:
            issues.append(issue("WMH_VIEWPORT_DUPLICATE", "LOW", L(vp[1].line), "Multiple viewport meta tags.", "Keep one viewport meta tag."))

    lang = (doc.html_attrs.get("lang") or "").strip()
    info["lang"] = lang or None
    if not doc.has_html:
        issues.append(issue("WMH_HTML_ELEMENT_MISSING", "LOW", base, "No <html> element found.", "Use a complete HTML document with <html lang=\"...\">."))
    elif not lang:
        if (doc.html_attrs.get("xml:lang") or "").strip():
            issues.append(issue("WMH_LANG_XML_ONLY", "LOW", L(doc.html_line), "<html> has xml:lang but no lang attribute.", "Add lang=\"...\" on <html>."))
        else:
            issues.append(issue("WMH_LANG_MISSING", "MEDIUM", L(doc.html_line), "<html> has no lang attribute.", "Add lang=\"en\", lang=\"ko\", etc. on <html>."))
    elif not _LANG_RE.match(lang) or lang.lower() == "x-default":
        issues.append(issue("WMH_LANG_INVALID", "LOW", L(doc.html_line), f"lang attribute '{lang[:30]}' is not a valid BCP 47 language tag.",
                            "Use a BCP 47 tag such as en, ko, en-US or pt-BR."))

    canon = [l for l in doc.links if l.context == "" and "canonical" in rel_tokens(l.attrs.get("rel"))]
    outside = [l for l in canon if not l.in_head]
    for l in outside:
        issues.append(issue("WMH_CANONICAL_OUTSIDE_HEAD", "MEDIUM", L(l.line), "Canonical link is outside <head> and is ignored by crawlers.", "Move the canonical link into <head>."))
    canon = [l for l in canon if l.in_head]
    hrefs = [(l.attrs.get("href") or "").strip() for l in canon]
    info["canonical"] = safe_url(hrefs[0]) if hrefs else None
    if not canon:
        issues.append(issue("WMH_CANONICAL_MISSING", "LOW", base, "No <link rel=\"canonical\"> found.", "Add a self-referencing absolute https canonical URL."))
    else:
        distinct = {norm_url(h) for h in hrefs}
        if len(canon) > 1:
            if len(distinct) > 1:
                issues.append(issue("WMH_CANONICAL_MULTIPLE", "HIGH", L(canon[1].line),
                                    f"Page has {len(canon)} canonical links with different URLs; search engines may ignore all of them.",
                                    "Keep exactly one canonical link."))
            else:
                issues.append(issue("WMH_CANONICAL_MULTIPLE", "MEDIUM", L(canon[1].line), f"Page has {len(canon)} identical canonical links.", "Keep exactly one canonical link."))
        for l, h in zip(canon, hrefs):
            if "canonical" in rel_tokens(l.attrs.get("rel")) and len(rel_tokens(l.attrs.get("rel"))) > 1:
                issues.append(issue("WMH_CANONICAL_REL_MIXED", "LOW", L(l.line), "rel combines canonical with other link types.", "Use rel=\"canonical\" alone."))
            _check_url_value(h, L(l.line), issues, "WMH", "canonical URL", env)
            if "#" in h:
                issues.append(issue("WMH_CANONICAL_FRAGMENT", "LOW", L(l.line), "Canonical URL contains a fragment (#).", "Remove the fragment from the canonical URL."))
        if doc.bases:
            issues.append(issue("WMH_BASE_PRESENT", "LOW", L(doc.bases[0].line), "<base href> is present; relative URLs resolve against it.",
                                "Make sure canonical and social URLs are absolute."))

    alts = [l for l in doc.links if l.context == "" and l.in_head and "alternate" in rel_tokens(l.attrs.get("rel")) and "hreflang" in l.attrs]
    info["hreflang_count"] = len(alts)
    if alts:
        seen: dict[str, set] = {}
        for l in alts:
            hl = (l.attrs.get("hreflang") or "").strip()
            href = (l.attrs.get("href") or "").strip()
            if not _LANG_RE.match(hl):
                issues.append(issue("WMH_HREFLANG_INVALID", "MEDIUM", L(l.line), f"hreflang '{hl[:30]}' is not a valid language/region code.",
                                    "Use ISO 639-1 language codes, optionally with ISO 3166-1 alpha-2 region (en, en-GB), or x-default."))
            elif re.match(r"^[a-zA-Z]{2}-[a-zA-Z]{2}$", hl) is None and re.match(r"^[a-zA-Z]{2,3}$", hl) is None and hl.lower() != "x-default" \
                    and not re.match(r"^[a-zA-Z]{2,3}(-[a-zA-Z]{4})?(-([a-zA-Z]{2}|[0-9]{3}))?$", hl):
                issues.append(issue("WMH_HREFLANG_INVALID", "LOW", L(l.line), f"hreflang '{hl[:30]}' is unusual.", "Check the language/region code."))
            mreg = re.match(r"^[a-zA-Z]{2,3}-([a-zA-Z]{2})$", hl)
            if mreg and mreg.group(1).upper() in ("EU", "UK", "UN", "AP", "SU", "FX"):
                issues.append(issue("WMH_HREFLANG_INVALID", "MEDIUM", L(l.line), f"hreflang '{hl}' uses '{mreg.group(1).upper()}', which is not an ISO 3166-1 region code" + (" (use 'GB')" if mreg.group(1).upper() == "UK" else "") + ".",
                                    "Use an ISO 3166-1 alpha-2 country code, or drop the region."))
            key = hl.lower()
            seen.setdefault(key, set()).add(norm_url(href))
            if url_kind(href) in ("relative", "root_relative", "empty"):
                issues.append(issue("WMH_HREFLANG_RELATIVE", "MEDIUM", L(l.line), f"hreflang '{hl[:30]}' uses a relative or empty URL: {safe_url(href)}",
                                    "Use absolute https URLs in hreflang annotations."))
            elif url_kind(href) == "absolute":
                _check_url_value(href, L(l.line), issues, "WMH", f"hreflang '{hl[:30]}' URL", env, staging_sev="HIGH")
        for key, urls in seen.items():
            if len(urls) > 1:
                issues.append(issue("WMH_HREFLANG_CONFLICT", "MEDIUM", base, f"hreflang '{key}' points to {len(urls)} different URLs.",
                                    "Each hreflang value must map to exactly one URL."))
        if hrefs and hrefs[0]:
            c0 = norm_url(hrefs[0])
            all_urls = set().union(*[v for k, v in seen.items() if k != "x-default"]) if seen else set()
            if url_kind(c0) == "absolute" and c0 not in {norm_url(u) for u in all_urls} and not any(
                    url_path(u) == url_path(c0) and host_of(u) == host_of(c0) for u in all_urls):
                issues.append(issue("WMH_HREFLANG_NO_SELF", "LOW", base, "hreflang annotations do not include a self-reference to this page's canonical URL.",
                                    "Include a hreflang entry for the page itself."))

    directives = _robots_directives(doc)
    robots_tokens = sorted({t for t, _, _ in directives})
    info["robots"] = robots_tokens
    noindex = any(t in ("noindex", "none") for t in robots_tokens)
    nofollow = any(t in ("nofollow", "none") for t in robots_tokens)
    info["noindex"] = noindex
    if noindex or nofollow:
        ln = next(ln for t, ln, _ in directives if t in ("noindex", "nofollow", "none"))
        what = " and ".join(x for x, f in (("noindex", noindex), ("nofollow", nofollow)) if f)
        if env == "production":
            sev = "HIGH" if noindex else "MEDIUM"
            issues.append(issue("WMH_ROBOTS_NOINDEX" if noindex else "WMH_ROBOTS_NOFOLLOW", sev, L(ln),
                                f"Robots meta contains '{what}' in a production build; the page will be excluded from search results or link following.",
                                "Remove the staging robots directive if the page should be indexed, or set environment='staging' if intentional."))
        else:
            issues.append(issue("WMH_ROBOTS_NOINDEX_STAGING", "INFO", L(ln), f"Robots meta contains '{what}' (expected for staging).",
                                "Ensure the production build removes it."))
    for rf in doc.refresh:
        issues.append(issue("WMH_META_REFRESH", "LOW", L(rf.line), "<meta http-equiv=\"refresh\"> redirect found; crawlers may treat it as a weak redirect.",
                            "Prefer server-side 301 redirects and canonical URLs."))
    for tag, dups, ln in doc.duplicate_attrs:
        issues.append(issue("WMH_DUPLICATE_ATTRIBUTE", "LOW", L(ln), f"<{tag}> repeats attribute(s) {', '.join(dups[:5])}; only the first value is used.",
                            "Remove duplicate attributes."))
    return info


def _float(s: str) -> float:
    try:
        return float(s)
    except ValueError:
        return 99.0


def _pages_summary(kind: str, pages: list[Page], meta: dict, issues: list[dict]) -> dict:
    s = {"headline": _headline(f"{kind} ({len(pages)} page(s))", issues), "pages_checked": len(pages), "input_mode": meta.get("mode")}
    if meta.get("skipped_links"):
        s["skipped_links"] = meta["skipped_links"]
    if meta.get("unreadable"):
        s["unreadable_files"] = meta["unreadable"]
    return s


EXPECTED_NOINDEX_NAMES = frozenset({"404.html", "404.htm", "500.html", "403.html", "offline.html", "410.html"})


def _glob_match(pattern: str, rel: str) -> bool:
    import fnmatch
    return fnmatch.fnmatchcase(rel, pattern) or fnmatch.fnmatchcase("/" + rel, pattern)


def _check_patterns(v: object, name: str) -> list[str]:
    if v is None:
        return []
    if isinstance(v, str):
        v = [s.strip() for s in v.split(",") if s.strip()]
    if not isinstance(v, list) or len(v) > 100 or not all(isinstance(x, str) and 0 < len(x) <= 200 for x in v):
        raise InputError("WMG_INPUT_INVALID", f"{name} must be a list of up to 100 glob patterns.")
    return list(v)


def webmeta_audit_head(path: str | None = None, content: str | None = None, environment: str = "production",
                      allow_noindex_paths: list[str] | str | None = None,
                      strict: bool = False, verbose: bool = False, max_issues: int | None = None) -> dict:
    env = _check_env(environment)
    allow = _check_patterns(allow_noindex_paths, "allow_noindex_paths")
    pages, meta = load_pages(path, content)
    issues: list[dict] = []
    infos = [audit_head_page(pg, env, issues) for pg in pages]
    for pg in pages:
        base = pg.rel.rsplit("/", 1)[-1].lower()
        expected = base in EXPECTED_NOINDEX_NAMES or any(_glob_match(g, pg.rel) for g in allow)
        if expected:
            for i in issues:
                if i["code"] == "WMH_ROBOTS_NOINDEX" and str(i["location"] or "").startswith(pg.name + ":"):
                    i["severity"] = "INFO"
                    i["code"] = "WMH_ROBOTS_NOINDEX_EXPECTED"
                    i["message"] += " This page type is commonly noindex on purpose."
    if meta.get("skipped_links"):
        issues.append(issue("WMH_SYMLINK_SKIPPED", "INFO", meta.get("root"), f"{meta['skipped_links']} symbolic link(s)/junction(s) were skipped during the directory scan.",
                            "Links are never followed for safety."))
    if len(pages) > 1:
        by_title: dict[str, list[str]] = {}
        for i in infos:
            if i.get("title"):
                by_title.setdefault(i["title"].lower(), []).append(i["file"])
        for t, files in by_title.items():
            if len(files) > 1:
                issues.append(issue("WMH_TITLE_DUPLICATE_ACROSS_PAGES", "LOW", files[0], f"{len(files)} pages share the same title '{t[:80]}'.",
                                    "Give each page a unique title."))
        by_canon: dict[str, list[str]] = {}
        for i in infos:
            if i.get("canonical"):
                by_canon.setdefault(norm_url(i["canonical"]), []).append(i["file"])
        for c, files in by_canon.items():
            if len(files) > 1:
                issues.append(issue("WMH_CANONICAL_SHARED", "LOW", files[0], f"{len(files)} pages declare the same canonical {safe_url(c)}.",
                                    "Check that these pages are intentional duplicates."))
    summary = _pages_summary("Head metadata audit", pages, meta, issues)
    summary["environment"] = env
    summary["noindex_pages"] = sum(1 for i in infos if i.get("noindex"))
    data = {"pages": [{k: v for k, v in i.items()} for i in infos[:MAX_HTML_FILES]][:200]}
    return envelope(T_HEAD, issues, summary, data, _next_action(issues, "Head metadata looks good. Optionally audit social tags with webmeta_audit_social."),
                    verbose, max_issues, strict)


# ---------------------------------------------------------------- social audit

OG_REQUIRED = ("og:title", "og:description", "og:image", "og:url", "og:type")
TW_CARDS = frozenset({"summary", "summary_large_image", "app", "player"})
OG_TYPES = frozenset({"website", "article", "product", "profile", "book", "video.movie", "video.episode", "video.tv_show",
                      "video.other", "music.song", "music.album", "music.playlist", "music.radio_station", "business.business",
                      "place", "restaurant.menu", "restaurant.menu_item", "restaurant.restaurant"})


def _social_tags(doc: HtmlDoc) -> tuple[dict[str, list], list]:
    tags: dict[str, list] = {}
    notes: list = []
    for m in doc.metas:
        if m.context != "" or not m.in_head:
            continue
        prop = (m.attrs.get("property") or "").strip().lower()
        name = (m.attrs.get("name") or "").strip().lower()
        key = ""
        if prop.startswith(("og:", "twitter:", "article:")):
            key = prop
        elif name.startswith(("og:", "twitter:")):
            key = name
            if name.startswith("og:"):
                notes.append((name, m.line))
        if not key:
            continue
        tags.setdefault(key, []).append(((m.attrs.get("content") or "").strip(), m.line, "content" in m.attrs))
    return tags, notes


def audit_social_page(pg: Page, env: str, issues: list[dict]) -> dict:
    doc = pg.doc
    base = pg.name
    L = lambda ln: f"{base}:{ln}"  # noqa: E731
    tags, name_used = _social_tags(doc)
    for name, ln in name_used:
        issues.append(issue("WMS_OG_NAME_ATTRIBUTE", "LOW", L(ln), f"{name} uses the name attribute instead of property.",
                            f'Use <meta property="{name}" content="...">.'))
    info: dict = {"file": base, "og": {}, "twitter": {}}
    for k in OG_REQUIRED:
        vals = tags.get(k)
        if not vals:
            sev = "MEDIUM" if k in ("og:title", "og:image") else "LOW"
            issues.append(issue("WMS_OG_MISSING", sev, base, f"Missing {k}.", f"Add <meta property=\"{k}\" content=\"...\">."))
            continue
        info["og"][k] = safe_url(vals[0][0]) if k in ("og:image", "og:url") else vals[0][0][:200]
        distinct = {v for v, _, _ in vals}
        if len(vals) > 1 and k != "og:image":
            issues.append(issue("WMS_OG_DUPLICATE", "MEDIUM" if len(distinct) > 1 and k in ("og:url", "og:title") else "LOW", L(vals[1][1]),
                                f"{k} appears {len(vals)} times" + (" with different values." if len(distinct) > 1 else "."),
                                f"Keep a single {k}" + (" (multiple og:image are allowed only for image galleries)." if k == "og:image" else ".")))
        for v, ln, has_content in vals:
            if not has_content or not v:
                issues.append(issue("WMS_OG_EMPTY", "MEDIUM", L(ln), f"{k} has an empty or missing content attribute.", f"Set a value for {k}."))
        v0 = vals[0][0]
        if k == "og:title" and len(v0) > 90:
            issues.append(issue("WMS_OG_TITLE_LONG", "LOW", L(vals[0][1]), f"og:title is {len(v0)} characters; social previews truncate long titles.", "Keep og:title under about 90 characters."))
        if k == "og:type" and v0 and v0.lower() not in OG_TYPES:
            issues.append(issue("WMS_OG_TYPE_UNKNOWN", "LOW", L(vals[0][1]), f"og:type '{v0[:30]}' is not a known Open Graph type.", "Use website, article, product, profile, etc."))
        if k in ("og:image", "og:url"):
            for v, ln, _ in vals:
                if v:
                    _check_url_value(v, L(ln), issues, "WMS", k, env)

    card = tags.get("twitter:card")
    card_val = card[0][0].lower() if card else ""
    if not card:
        issues.append(issue("WMS_TWITTER_CARD_MISSING", "LOW", base, "Missing twitter:card; X/Twitter falls back to a default card.",
                            'Add <meta name="twitter:card" content="summary_large_image">.'))
    else:
        info["twitter"]["twitter:card"] = card_val
        if card_val not in TW_CARDS:
            issues.append(issue("WMS_TWITTER_CARD_INVALID", "MEDIUM", L(card[0][1]), f"twitter:card value '{card_val[:30]}' is not valid.",
                                "Use summary, summary_large_image, app or player."))
        if len(card) > 1:
            issues.append(issue("WMS_TWITTER_DUPLICATE", "LOW", L(card[1][1]), "twitter:card appears more than once.", "Keep one twitter:card."))
    for k, fb in (("twitter:title", "og:title"), ("twitter:description", "og:description"), ("twitter:image", "og:image")):
        vals = tags.get(k)
        if not vals:
            if not tags.get(fb):
                issues.append(issue("WMS_TWITTER_MISSING", "LOW", base, f"Missing {k} and its fallback {fb}.", f"Add {k} or {fb}."))
            continue
        info["twitter"][k] = safe_url(vals[0][0]) if k == "twitter:image" else vals[0][0][:200]
        if len(vals) > 1:
            issues.append(issue("WMS_TWITTER_DUPLICATE", "LOW", L(vals[1][1]), f"{k} appears {len(vals)} times.", f"Keep one {k}."))
        if not vals[0][0]:
            issues.append(issue("WMS_TWITTER_EMPTY", "LOW", L(vals[0][1]), f"{k} is empty.", f"Set a value for {k}."))
        if k == "twitter:image":
            for v, ln, _ in vals:
                if v:
                    _check_url_value(v, L(ln), issues, "WMS", k, env)

    if tags.get("og:image") or tags.get("twitter:image"):
        w = tags.get("og:image:width")
        h = tags.get("og:image:height")
        if not w or not h:
            issues.append(issue("WMS_OG_IMAGE_DIMENSIONS_MISSING", "LOW", base, "og:image:width/og:image:height are not both set; some crawlers render previews late without them.",
                                "Add og:image:width and og:image:height (e.g. 1200 and 630)."))
        else:
            try:
                wi, hi = int(w[0][0]), int(h[0][0])
            except ValueError:
                issues.append(issue("WMS_OG_IMAGE_DIMENSIONS_INVALID", "LOW", L(w[0][1]), "og:image:width/height are not integers.", "Use integer pixel values."))
            else:
                if wi <= 0 or hi <= 0:
                    issues.append(issue("WMS_OG_IMAGE_DIMENSIONS_INVALID", "LOW", L(w[0][1]), "og:image:width/height must be positive.", "Use positive pixel values."))
                else:
                    if wi < 200 or hi < 200:
                        issues.append(issue("WMS_OG_IMAGE_TOO_SMALL", "LOW", L(w[0][1]), f"Social image is {wi}x{hi}; images below 200x200 may not render as cards.",
                                            "Use at least 200x200 (1200x630 recommended for summary_large_image)."))
                    elif card_val == "summary_large_image" and (wi < 300 or hi < 157):
                        issues.append(issue("WMS_OG_IMAGE_TOO_SMALL", "LOW", L(w[0][1]), f"summary_large_image needs at least 300x157, got {wi}x{hi}.",
                                            "Use 1200x630."))
                    elif card_val == "summary_large_image" and not (1.5 <= wi / hi <= 2.2):
                        issues.append(issue("WMS_OG_IMAGE_RATIO", "LOW", L(w[0][1]), f"summary_large_image ratio {wi}:{hi} is far from 2:1.",
                                            "Use a 1.91:1 image such as 1200x630."))
        if not tags.get("og:image:alt") and not tags.get("twitter:image:alt"):
            issues.append(issue("WMS_OG_IMAGE_ALT_MISSING", "LOW", base, "No og:image:alt / twitter:image:alt text.", "Add alt text for the social image."))
    return info


def webmeta_audit_social(path: str | None = None, content: str | None = None, environment: str = "production",
                        strict: bool = False, verbose: bool = False, max_issues: int | None = None) -> dict:
    env = _check_env(environment)
    pages, meta = load_pages(path, content)
    issues: list[dict] = []
    infos = [audit_social_page(pg, env, issues) for pg in pages]
    summary = _pages_summary("Social metadata audit", pages, meta, issues)
    summary["environment"] = env
    return envelope(T_SOCIAL, issues, summary, {"pages": infos[:200]},
                    _next_action(issues, "Social metadata looks good. Optionally validate JSON-LD with webmeta_validate_jsonld."),
                    verbose, max_issues, strict)


# ---------------------------------------------------------------- JSON-LD

JSONLD_RULES: dict[str, dict] = {
    "Article": {"required": ["headline"], "recommended": ["image", "datePublished", "author"]},
    "BlogPosting": {"required": ["headline"], "recommended": ["image", "datePublished", "author"]},
    "NewsArticle": {"required": ["headline"], "recommended": ["image", "datePublished", "author"]},
    "TechArticle": {"required": ["headline"], "recommended": ["image", "datePublished", "author"]},
    "Product": {"required": ["name"], "recommended": [], "one_of": ["offers", "review", "aggregateRating"]},
    "Organization": {"required": [], "recommended": ["name", "url", "logo"]},
    "WebSite": {"required": [], "recommended": ["name", "url"]},
    "BreadcrumbList": {"required": ["itemListElement"], "recommended": []},
    "FAQPage": {"required": ["mainEntity"], "recommended": []},
    "SoftwareApplication": {"required": ["name"], "recommended": ["operatingSystem"], "one_of": ["offers", "applicationCategory"]},
    "WebApplication": {"required": ["name"], "recommended": [], "one_of": ["offers", "applicationCategory"]},
    "MobileApplication": {"required": ["name"], "recommended": ["operatingSystem"], "one_of": ["offers", "applicationCategory"]},
    "LocalBusiness": {"required": ["name"], "recommended": ["address"]},
    "Event": {"required": ["name", "startDate"], "recommended": ["location"]},
    "Person": {"required": ["name"], "recommended": []},
    "Recipe": {"required": ["name"], "recommended": ["image", "recipeIngredient", "recipeInstructions"]},
    "HowTo": {"required": ["name", "step"], "recommended": []},
    "VideoObject": {"required": ["name", "thumbnailUrl", "uploadDate"], "recommended": ["description"]},
    "JobPosting": {"required": ["title", "description", "datePosted", "hiringOrganization"], "recommended": ["jobLocation"]},
    "ItemList": {"required": ["itemListElement"], "recommended": []},
    "Review": {"required": ["itemReviewed"], "recommended": ["reviewRating"]},
    "Course": {"required": ["name", "description"], "recommended": ["provider"]},
}
KNOWN_TYPES = frozenset(set(JSONLD_RULES) | {
    "Thing", "CreativeWork", "WebPage", "AboutPage", "ContactPage", "CollectionPage", "ProfilePage", "SearchResultsPage",
    "QAPage", "ImageObject", "Offer", "AggregateOffer", "AggregateRating", "Rating", "Brand", "Question", "Answer",
    "ListItem", "SearchAction", "EntryPoint", "PostalAddress", "Place", "GeoCoordinates", "Corporation", "NGO",
    "EducationalOrganization", "GovernmentOrganization", "OnlineStore", "Store", "Restaurant", "Service", "ProductGroup",
    "Book", "Movie", "MusicRecording", "MusicAlbum", "PodcastEpisode", "PodcastSeries", "AudioObject", "Clip",
    "BreadcrumbList", "SoftwareSourceCode", "Dataset", "DataCatalog", "Comment", "DiscussionForumPosting", "SocialMediaPosting",
    "OpeningHoursSpecification", "ContactPoint", "Review", "SpeakableSpecification", "PropertyValue", "DefinedTerm",
    "SiteNavigationElement", "WPHeader", "WPFooter", "WPSideBar", "ReadAction", "Action", "MerchantReturnPolicy",
    "OfferShippingDetails", "MonetaryAmount", "QuantitativeValue", "PriceSpecification", "UnitPriceSpecification",
    "PeopleAudience", "Audience", "NutritionInformation", "HowToStep", "HowToSection", "VideoGame", "Game",
    "MedicalWebPage", "LearningResource", "Quiz", "SpecialAnnouncement", "VacationRental", "Apartment", "Product",
    "VirtualLocation", "EventSeries", "PublicationEvent", "BusinessEvent", "EducationEvent", "Country", "Language",
})
_TYPE_LOWER = {t.lower(): t for t in KNOWN_TYPES}
_JSONLD_URL_KEYS = frozenset({"url", "image", "logo", "@id", "item", "sameAs", "thumbnailUrl", "contentUrl", "embedUrl", "mainEntityOfPage", "downloadUrl", "installUrl"})
_COMMENT_WRAP_RE = re.compile(r"^\s*(?:<!--|//\s*<!\[CDATA\[|<!\[CDATA\[|//)(.*?)(?://\s*\]\]>|\]\]>|-->|//)?\s*$", re.S)


def _unwrap_jsonld(text: str) -> str:
    t = text.strip()
    changed = True
    while changed:
        changed = False
        for pre in ("<!--", "/* <![CDATA[ */", "//<![CDATA[", "// <![CDATA[", "<![CDATA["):
            if t.startswith(pre):
                t = t[len(pre):].lstrip()
                changed = True
        for suf in ("-->", "/* ]]> */", "//]]>", "// ]]>", "]]>"):
            if t.endswith(suf):
                t = t[: -len(suf)].rstrip()
                changed = True
    return t


def _types_of(node: dict) -> list[str]:
    t = node.get("@type")
    if isinstance(t, str):
        return [t]
    if isinstance(t, list):
        return [x for x in t if isinstance(x, str)]
    return []


def _short_type(t: str) -> str:
    t = t.strip()
    for pre in ("https://schema.org/", "http://schema.org/", "schema:"):
        if t.startswith(pre):
            return t[len(pre):]
    return t


def _is_schema_context(ctx) -> tuple[bool, str]:
    if isinstance(ctx, str):
        c = ctx.strip().rstrip("/").lower()
        if c in ("https://schema.org", "http://schema.org"):
            return True, ctx
        return False, ctx
    if isinstance(ctx, list):
        for x in ctx:
            ok, s = _is_schema_context(x)
            if ok:
                return True, s
        return False, json.dumps(ctx)[:80]
    if isinstance(ctx, dict):
        for v in ctx.values():
            if isinstance(v, str) and "schema.org" in v.lower():
                return True, v
        return False, "{@context object}"
    return False, str(ctx)[:80]


def _check_jsonld_urls(node, loc: str, env: str, issues: list[dict], state: dict, depth: int = 0) -> None:
    if depth > 64:
        return
    if isinstance(node, dict):
        state["nodes"] += 1
        if state["nodes"] > MAX_JSONLD_NODES:
            return
        for k, v in node.items():
            if k in _JSONLD_URL_KEYS:
                vals = v if isinstance(v, list) else [v]
                for x in vals:
                    if isinstance(x, dict):
                        for kk in ("url", "@id", "contentUrl"):
                            if isinstance(x.get(kk), str):
                                _jsonld_url_issue(x[kk], k, loc, env, issues)
                    elif isinstance(x, str) and (k != "@id" or "://" in x or x.startswith("/")):
                        _jsonld_url_issue(x, k, loc, env, issues)
            if isinstance(v, (dict, list)):
                _check_jsonld_urls(v, loc, env, issues, state, depth + 1)
    elif isinstance(node, list):
        for x in node:
            _check_jsonld_urls(x, loc, env, issues, state, depth + 1)


def _jsonld_url_issue(u: str, key: str, loc: str, env: str, issues: list[dict]) -> None:
    u = u.strip()
    kind = url_kind(u)
    if kind == "empty":
        return
    if url_credential_kinds(u):
        issues.append(issue("WMJ_URL_CREDENTIALS", "HIGH", loc, f"JSON-LD '{key}' contains credentials or token-like parameters (masked): {safe_url(u)}",
                            "Remove credentials and tokens from structured data URLs."))
    if kind in ("relative", "root_relative") and not u.startswith("#") and not u.startswith("_:") and _HOSTLIKE_RE.match(u) is None:
        issues.append(issue("WMJ_URL_RELATIVE", "LOW", loc, f"JSON-LD '{key}' is a relative URL: {safe_url(u)}", "Use absolute https URLs in JSON-LD."))
    elif kind in ("relative", "root_relative") and _HOSTLIKE_RE.match(u):
        issues.append(issue("WMJ_URL_MISSING_SCHEME", "MEDIUM", loc, f"JSON-LD '{key}' looks like a URL without a scheme: {safe_url(u)}", "Prefix with https://."))
    elif kind == "absolute":
        host = host_of(u)
        if scheme_of(u) == "http" and not is_local_host(host):
            issues.append(issue("WMJ_URL_NOT_HTTPS", "LOW", loc, f"JSON-LD '{key}' uses http: {safe_url(u)}", "Use https URLs."))
        if is_local_host(host) or is_staging_host(host):
            issues.append(issue("WMJ_URL_STAGING_HOST", "MEDIUM" if env == "production" else "INFO", loc,
                                f"JSON-LD '{key}' points to a local/staging host '{host}': {safe_url(u)}", "Use the production domain."))


def _graph_index(root) -> dict:
    idx: dict = {}
    stack = [root]
    n = 0
    while stack and n < MAX_JSONLD_NODES:
        x = stack.pop()
        n += 1
        if isinstance(x, dict):
            i = x.get("@id")
            if isinstance(i, str) and len(x) > 1:
                idx.setdefault(i, x)
            stack.extend(v for v in x.values() if isinstance(v, (dict, list)))
        elif isinstance(x, list):
            stack.extend(x)
    return idx


def _resolve_refs(node: dict, idx: dict) -> dict:
    out = dict(node)
    for k, v in node.items():
        if isinstance(v, dict) and isinstance(v.get("@id"), str) and len(v) <= 2 and v["@id"] in idx and idx[v["@id"]] is not v:
            out[k] = idx[v["@id"]]
        elif isinstance(v, list):
            out[k] = [idx[x["@id"]] if isinstance(x, dict) and isinstance(x.get("@id"), str) and len(x) <= 2 and x["@id"] in idx else x for x in v]
    return out


def _check_entity(node: dict, loc: str, issues: list[dict], types_seen: list[str], ref_index: dict | None = None) -> None:
    if ref_index:
        node = _resolve_refs(node, ref_index)
    types = [_short_type(t) for t in _types_of(node)]
    if "@type" not in node and "@graph" not in node and not any(k.startswith("@") and k != "@id" and k != "@context" for k in node) and "@id" in node and len(node) <= 2:
        return  # reference node
    if not types:
        if "@graph" not in node:
            issues.append(issue("WMJ_TYPE_MISSING", "MEDIUM", loc, "JSON-LD node has no @type.", "Add @type, e.g. \"Article\"."))
        return
    for t in types:
        types_seen.append(t)
        if t not in KNOWN_TYPES:
            canon = _TYPE_LOWER.get(t.lower())
            if canon:
                issues.append(issue("WMJ_TYPE_CASE", "LOW", loc, f"@type '{t[:40]}' has wrong capitalization; Schema.org uses '{canon}'.", f"Use '{canon}'."))
                t = canon
            else:
                issues.append(issue("WMJ_TYPE_UNKNOWN", "LOW", loc, f"@type '{t[:40]}' is not a recognized Schema.org type (may be a custom or newer type).",
                                    "Check the type name against schema.org."))
                continue
        rule = JSONLD_RULES.get(t)
        if not rule:
            continue
        for f in rule.get("required", []):
            if f not in node or node.get(f) in (None, "", []):
                issues.append(issue("WMJ_REQUIRED_FIELD_MISSING", "HIGH" if t in ("BreadcrumbList", "FAQPage") else "MEDIUM", loc,
                                    f"{t} is missing required property '{f}'.", f"Add '{f}' to the {t} node."))
        for f in rule.get("recommended", []):
            if f not in node or node.get(f) in (None, "", []):
                issues.append(issue("WMJ_RECOMMENDED_FIELD_MISSING", "LOW", loc, f"{t} is missing recommended property '{f}'.", f"Add '{f}' to the {t} node."))
        one_of = rule.get("one_of")
        if one_of and not any(k in node and node.get(k) not in (None, "", []) for k in one_of):
            issues.append(issue("WMJ_RECOMMENDED_FIELD_MISSING", "MEDIUM" if t == "Product" else "LOW", loc,
                                f"{t} should include one of: {', '.join(one_of)}.", f"Add one of {', '.join(one_of)}."))
        if t == "Product" and isinstance(node.get("offers"), (dict, list)):
            offers = node["offers"] if isinstance(node["offers"], list) else [node["offers"]]
            for off in offers[:50]:
                if isinstance(off, dict) and _short_type(str(off.get("@type", "Offer"))) == "Offer":
                    for f in ("price", "priceCurrency"):
                        if f not in off and "priceSpecification" not in off:
                            issues.append(issue("WMJ_RECOMMENDED_FIELD_MISSING", "LOW", loc, f"Product Offer is missing '{f}'.", f"Add '{f}' to the Offer."))
        if t == "BreadcrumbList":
            items = node.get("itemListElement")
            if isinstance(items, list):
                if not items:
                    issues.append(issue("WMJ_BREADCRUMB_INVALID", "MEDIUM", loc, "BreadcrumbList itemListElement is empty.", "Add ListItem entries."))
                positions = []
                for idx, it in enumerate(items[:1000]):
                    if not isinstance(it, dict):
                        issues.append(issue("WMJ_BREADCRUMB_INVALID", "MEDIUM", loc, f"Breadcrumb item #{idx + 1} is not an object.", "Use ListItem objects."))
                        continue
                    pos = it.get("position")
                    try:
                        positions.append(int(pos))
                    except (TypeError, ValueError):
                        issues.append(issue("WMJ_BREADCRUMB_INVALID", "MEDIUM", loc, f"Breadcrumb item #{idx + 1} has a missing or non-integer position.", "Set position starting at 1."))
                    if not it.get("name") and not (isinstance(it.get("item"), dict) and it["item"].get("name")):
                        issues.append(issue("WMJ_BREADCRUMB_INVALID", "LOW", loc, f"Breadcrumb item #{idx + 1} has no name.", "Add name to each ListItem."))
                    if "item" not in it and idx != len(items) - 1:
                        issues.append(issue("WMJ_BREADCRUMB_INVALID", "LOW", loc, f"Breadcrumb item #{idx + 1} has no item URL.", "Add item (URL) for all but possibly the last breadcrumb."))
                if positions and positions != list(range(1, len(positions) + 1)):
                    issues.append(issue("WMJ_BREADCRUMB_POSITIONS", "LOW", loc, "Breadcrumb positions are not sequential starting at 1.", "Number positions 1, 2, 3, ..."))
            elif items is not None:
                issues.append(issue("WMJ_BREADCRUMB_INVALID", "MEDIUM", loc, "BreadcrumbList itemListElement should be an array.", "Use an array of ListItem."))
        if t == "FAQPage":
            me = node.get("mainEntity")
            qs = me if isinstance(me, list) else ([me] if me is not None else [])
            if me is not None and not qs:
                issues.append(issue("WMJ_FAQ_INVALID", "MEDIUM", loc, "FAQPage mainEntity is empty.", "Add Question entries."))
            for idx, q in enumerate(qs[:1000]):
                if not isinstance(q, dict):
                    issues.append(issue("WMJ_FAQ_INVALID", "MEDIUM", loc, f"FAQ entry #{idx + 1} is not an object.", "Use Question objects."))
                    continue
                if not q.get("name"):
                    issues.append(issue("WMJ_FAQ_INVALID", "MEDIUM", loc, f"Question #{idx + 1} has no name (question text).", "Add name to each Question."))
                ans = q.get("acceptedAnswer")
                if isinstance(ans, list):
                    ans = ans[0] if ans else None
                if not isinstance(ans, dict) or not ans.get("text"):
                    issues.append(issue("WMJ_FAQ_INVALID", "MEDIUM", loc, f"Question #{idx + 1} has no acceptedAnswer.text.", "Add acceptedAnswer with text."))
    graph = node.get("@graph")
    if isinstance(graph, list):
        for g in graph:
            if isinstance(g, dict):
                _check_entity(g, loc, issues, types_seen, ref_index)
            else:
                issues.append(issue("WMJ_GRAPH_ITEM_INVALID", "MEDIUM", loc, "@graph contains a non-object entry.", "Use objects inside @graph."))


def validate_jsonld_text(raw: str, loc: str, env: str, issues: list[dict], in_html: bool) -> list[str]:
    """Validate one JSON-LD block. Returns the types found."""
    types_seen: list[str] = []
    if in_html and raw.strip().startswith(("<!--", "<![CDATA[", "//<![CDATA[", "// <![CDATA[")):
        issues.append(issue("WMJ_LEGACY_WRAPPER", "INFO", loc, "JSON-LD is wrapped in an HTML comment or CDATA section (legacy XHTML style).",
                            "Modern HTML can contain raw JSON-LD; wrappers are tolerated but unnecessary."))
    text = _unwrap_jsonld(raw)
    if not text.strip():
        issues.append(issue("WMJ_EMPTY_BLOCK", "MEDIUM", loc, "JSON-LD block is empty.", "Remove the empty block or add structured data."))
        return types_seen
    if in_html and re.search(r"</\s*script", text, re.I):
        issues.append(issue("WMJ_SCRIPT_BREAKOUT", "HIGH", loc, "JSON-LD contains '</script', which terminates the script element in HTML.",
                            "Escape '</' as '<\\/' inside JSON-LD strings."))
    elif in_html and "<!--" in text:
        issues.append(issue("WMJ_SCRIPT_HTML_COMMENT", "LOW", loc, "JSON-LD contains '<!--'; inside a script element this changes HTML parsing state.",
                            "Avoid HTML comment sequences inside JSON-LD."))
    if json_depth_exceeds(text):
        issues.append(issue("WMJ_DEPTH_LIMIT", "HIGH", loc, "JSON-LD nesting exceeds 64 levels.", "Flatten the structured data."))
        return types_seen
    try:
        obj, dups = load_json_strict(text)
    except json.JSONDecodeError as e:
        hint = "Fix the JSON syntax."
        if re.search(r",\s*[\]}]", text):
            hint = "Remove trailing commas; JSON-LD must be strict JSON."
        elif "//" in text or "/*" in text:
            hint = "Remove comments; JSON-LD must be strict JSON."
        issues.append(issue("WMJ_JSON_SYNTAX", "HIGH", loc, f"JSON-LD is not valid JSON (line {e.lineno}, column {e.colno}): {e.msg[:80]}.", hint))
        return types_seen
    except ValueError:
        issues.append(issue("WMJ_JSON_SYNTAX", "HIGH", loc, "JSON-LD contains a non-standard constant (NaN/Infinity).", "Use strict JSON values."))
        return types_seen
    except RecursionError:
        issues.append(issue("WMJ_DEPTH_LIMIT", "HIGH", loc, "JSON-LD nesting is too deep.", "Flatten the structured data."))
        return types_seen
    if dups:
        issues.append(issue("WMJ_DUPLICATE_KEY", "MEDIUM", loc, f"JSON-LD repeats key(s): {', '.join(sorted(set(dups))[:5])}; only the last value is kept.",
                            "Remove duplicate keys."))
    nodes = obj if isinstance(obj, list) else [obj]
    if isinstance(obj, list) and not obj:
        issues.append(issue("WMJ_EMPTY_BLOCK", "LOW", loc, "JSON-LD is an empty array.", "Remove it or add structured data."))
    for n in nodes[:1000]:
        if not isinstance(n, dict):
            issues.append(issue("WMJ_ROOT_INVALID", "HIGH", loc, "JSON-LD root must be an object or an array of objects.", "Use a JSON object with @context and @type."))
            continue
        if "@context" not in n:
            issues.append(issue("WMJ_CONTEXT_MISSING", "MEDIUM", loc, "JSON-LD node has no @context.", 'Add "@context": "https://schema.org".'))
        else:
            ok, shown = _is_schema_context(n["@context"])
            if not ok:
                issues.append(issue("WMJ_CONTEXT_NOT_SCHEMA_ORG", "LOW", loc, f"@context '{str(shown)[:80]}' is not schema.org.", "Use https://schema.org unless a different vocabulary is intended."))
            elif isinstance(n["@context"], str) and n["@context"].strip().lower().startswith("http://"):
                issues.append(issue("WMJ_CONTEXT_HTTP", "INFO", loc, "@context uses http://schema.org (accepted by Google, https is preferred).", "Prefer https://schema.org."))
        _check_entity(n, loc, issues, types_seen, _graph_index(obj))
        _check_jsonld_urls(n, loc, env, issues, {"nodes": 0})
    return types_seen


def _looks_like_html(text: str) -> bool:
    head = text.lstrip()[:2000].lower()
    return head.startswith(("<!doctype html", "<html", "<head", "<body")) or "<script" in head or "<meta" in head


def webmeta_validate_jsonld(path: str | None = None, content: str | None = None, format: str | None = None,
                           environment: str = "production", strict: bool = False, verbose: bool = False,
                           max_issues: int | None = None) -> dict:
    env = _check_env(environment)
    if format is not None and (not isinstance(format, str) or format.lower() not in ("auto", "html", "jsonld", "json")):
        raise InputError("WMG_INPUT_INVALID", "format must be auto, html or jsonld.")
    fmt = (format or "auto").lower()
    issues: list[dict] = []
    blocks_total = 0
    types_all: list[str] = []
    pages_checked = 0
    if fmt in ("jsonld", "json") or (fmt == "auto" and content is not None and isinstance(content, str) and not _looks_like_html(content)) \
            or (fmt == "auto" and isinstance(path, str) and path.lower().endswith(".json")):
        name, text, _ = _load_text(path, content, "jsonld")
        blocks_total = 1
        pages_checked = 1
        types_all += validate_jsonld_text(text, name, env, issues, in_html=False)
        mode = "jsonld"
        per_page = [{"file": name, "blocks": 1, "types": sorted(set(types_all))}]
    else:
        pages, meta = load_pages(path, content)
        mode = "html"
        pages_checked = len(pages)
        per_page = []
        for pg in pages:
            pt: list[str] = []
            if not pg.doc.jsonld:
                issues.append(issue("WMJ_NO_JSONLD", "INFO", pg.name, "Page has no <script type=\"application/ld+json\"> blocks.",
                                    "Add JSON-LD structured data if rich results are desired."))
            for raw, ln, _ in pg.doc.jsonld:
                blocks_total += 1
                pt += validate_jsonld_text(raw, f"{pg.name}:{ln}", env, issues, in_html=True)
            types_all += pt
            per_page.append({"file": pg.name, "blocks": len(pg.doc.jsonld), "types": sorted(set(pt))})
    summary = {"headline": _headline(f"JSON-LD validation ({blocks_total} block(s))", issues), "pages_checked": pages_checked,
               "blocks_checked": blocks_total, "input_mode": mode, "types": sorted(set(types_all))[:100], "environment": env}
    return envelope(T_JSONLD, issues, summary, {"pages": per_page[:200]},
                    _next_action(issues, "JSON-LD looks valid. Optionally audit robots.txt/sitemap.xml with webmeta_audit_crawl."),
                    verbose, max_issues, strict)


# ---------------------------------------------------------------- crawl audit (robots.txt / sitemap.xml)

_W3C_DATE_RE = re.compile(
    r"^\d{4}(?:-\d{2}(?:-\d{2}(?:T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+\-]\d{2}:\d{2}))?)?)?$"
)
_CHANGEFREQ = frozenset({"always", "hourly", "daily", "weekly", "monthly", "yearly", "never"})
_SITEMAP_NAME_RE = re.compile(r"^(?:sitemap.*|.*sitemap.*)\.xml$", re.IGNORECASE)
_SITEMAP_GZ_RE = re.compile(r"^(?:sitemap.*|.*sitemap.*)\.xml\.gz$", re.IGNORECASE)


def _strip_base(path: str, base: str) -> str:
    if not base or base == "/":
        return path
    b = base.rstrip("/")
    if path == b:
        return "/"
    if path.startswith(b + "/"):
        return path[len(b):]
    return path


def _sitemap_locs_to_page_paths(loc: str, base: str = "") -> str:
    from urllib.parse import unquote
    return _strip_base(unquote(url_path(loc)), base)


def audit_robots_text(text: str, name: str, env: str, issues: list[dict]) -> tuple[RobotsDoc, dict]:
    doc = parse_robots(text)
    L = lambda ln: f"{name}:{ln}"  # noqa: E731
    info: dict = {"file": name, "groups": len(doc.groups), "sitemaps": [safe_url(u) for u, _ in doc.sitemaps], "blocks_all": False}
    if doc.had_bom:
        issues.append(issue("WMC_ROBOTS_BOM", "INFO", name, "robots.txt starts with a UTF-8 BOM.", "Prefer UTF-8 without BOM."))
    for n in doc.malformed[:50]:
        issues.append(issue("WMC_ROBOTS_MALFORMED_LINE", "LOW", L(n), "robots.txt line has no ':' separator or a rule appears before any User-agent.",
                            "Use 'Directive: value' lines inside User-agent groups."))
    for key, n in doc.unknown[:50]:
        issues.append(issue("WMC_ROBOTS_UNKNOWN_DIRECTIVE", "LOW", L(n), f"Unknown robots.txt directive '{key}'.",
                            "Check spelling; supported directives include User-agent, Allow, Disallow, Sitemap, Crawl-delay."))
    for g in doc.groups:
        applies_all = "*" in g.agents or any(a in ("googlebot", "bingbot") for a in g.agents)
        if not g.agents or any(a == "" for a in g.agents):
            issues.append(issue("WMC_ROBOTS_EMPTY_AGENT", "LOW", L(g.line), "User-agent value is empty.", "Specify a crawler name or '*'."))
        blocks = [ln for kind, val, ln in g.rules if kind == "disallow" and val.strip() in ("/", "/*", "*", "/*$")]
        if blocks:
            root_allowed = robots_allowed(g, "/") and robots_allowed(g, "/__webmeta_probe__") \
                and robots_allowed(g, "/index.html")
            if not root_allowed:
                if applies_all:
                    info["blocks_all"] = True
                    issues.append(issue("WMC_ROBOTS_DISALLOW_ALL", "CRITICAL" if env == "production" else "INFO", L(blocks[0]),
                                        f"robots.txt blocks the whole site (Disallow: /) for {', '.join(g.agents) or '*'}"
                                        + (" in a production build." if env == "production" else " (staging)."),
                                        "Remove 'Disallow: /' from the production robots.txt."))
                else:
                    issues.append(issue("WMC_ROBOTS_DISALLOW_ALL_AGENT", "LOW", L(blocks[0]),
                                        f"robots.txt blocks the whole site for specific crawler(s): {', '.join(g.agents)[:80]}.",
                                        "Confirm that blocking these crawlers is intentional."))
        for kind, val, ln in g.rules:
            if kind == "noindex":
                issues.append(issue("WMC_ROBOTS_NOINDEX_DIRECTIVE", "LOW", L(ln), "'Noindex:' in robots.txt is not supported by Google.",
                                    "Use a robots meta tag or X-Robots-Tag header instead."))
            if kind in ("disallow", "allow") and val and not val.startswith(("/", "*")):
                issues.append(issue("WMC_ROBOTS_PATH_INVALID", "LOW", L(ln), f"{kind.capitalize()} path '{val[:60]}' does not start with '/'.",
                                    "Paths should start with '/'."))
    if not doc.sitemaps:
        issues.append(issue("WMC_ROBOTS_SITEMAP_MISSING", "LOW", name, "robots.txt has no Sitemap: declaration.",
                            "Add 'Sitemap: https://www.example.com/sitemap.xml'."))
    for u, ln in doc.sitemaps:
        _check_url_value(u, L(ln), issues, "WMC", "Sitemap URL", env)
        if url_kind(u) in ("relative", "root_relative"):
            pass
    return doc, info


def _valid_w3c_date(s: str) -> bool:
    if not _W3C_DATE_RE.match(s):
        return False
    try:
        parts = s[:10]
        if len(parts) >= 7:
            datetime.strptime(parts[:7], "%Y-%m")
        if len(parts) == 10:
            datetime.strptime(parts, "%Y-%m-%d")
        if "T" in s:
            t = s.split("T", 1)[1]
            hh, mm = int(t[:2]), int(t[3:5])
            if hh > 23 or mm > 59:
                return False
            m = re.match(r"^\d{2}:\d{2}(?::(\d{2})(?:\.\d+)?)?(Z|[+\-](\d{2}):(\d{2}))?$", t)
            if not m:
                return False
            if m.group(1) is not None and int(m.group(1)) > 60:
                return False  # 60 allowed for leap seconds
            if m.group(3) is not None and (int(m.group(3)) > 23 or int(m.group(4)) > 59):
                return False
    except ValueError:
        return False
    return True


def audit_sitemap_text(text: str, name: str, env: str, issues: list[dict]) -> tuple[SitemapDoc | None, dict]:
    info: dict = {"file": name}
    try:
        doc = parse_sitemap(text)
    except GateError as e:
        sev = "HIGH"
        issues.append(issue(e.code.replace("WMG_", "WMC_"), sev, name, e.message, e.hint or "Fix the sitemap XML."))
        info["kind"] = None
        return None, info
    info["kind"] = doc.kind
    info["entries"] = len(doc.entries)
    if doc.namespace and doc.namespace != "http://www.sitemaps.org/schemas/sitemap/0.9":
        issues.append(issue("WMC_SITEMAP_NAMESPACE", "LOW", name, f"Unexpected sitemap namespace '{doc.namespace[:80]}'.",
                            "Use xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\"."))
    elif not doc.namespace:
        issues.append(issue("WMC_SITEMAP_NAMESPACE", "LOW", name, "Sitemap has no namespace declaration.",
                            "Add xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\" to the root element."))
    if not doc.entries:
        issues.append(issue("WMC_SITEMAP_EMPTY", "MEDIUM", name, f"Sitemap <{doc.kind}> contains no entries.", "Add URLs or remove the empty sitemap."))
    if len(doc.entries) > MAX_SITEMAP_URLS:
        issues.append(issue("WMC_SITEMAP_TOO_MANY_URLS", "HIGH", name, f"Sitemap lists {len(doc.entries)} entries; the limit is {MAX_SITEMAP_URLS} per sitemap.",
                            "Split the sitemap and use a sitemap index."))
    if doc.unknown_children:
        issues.append(issue("WMC_SITEMAP_UNKNOWN_ELEMENT", "LOW", name,
                            f"Unexpected child element(s) in <{doc.kind}>: {', '.join(sorted(set(doc.unknown_children))[:5])}.",
                            "Use <url> in <urlset> and <sitemap> in <sitemapindex>."))
    seen: dict[str, int] = {}
    hosts: set[str] = set()
    for idx, e in enumerate(doc.entries, 1):
        loc_label = f"{name}#{idx}"
        if e.loc is None or not e.loc:
            issues.append(issue("WMC_SITEMAP_LOC_MISSING", "HIGH", loc_label, "Entry has no <loc> value.", "Add an absolute <loc> URL."))
            continue
        kind = url_kind(e.loc)
        if kind != "absolute":
            issues.append(issue("WMC_SITEMAP_LOC_NOT_ABSOLUTE", "HIGH", loc_label, f"<loc> is not an absolute http(s) URL: {safe_url(e.loc)}",
                                "Use absolute URLs including scheme and host."))
        else:
            hosts.add(host_of(e.loc))
            _check_url_value(e.loc, loc_label, issues, "WMC", "<loc>", env)
            if any(c.isspace() for c in e.loc):
                issues.append(issue("WMC_SITEMAP_LOC_INVALID", "MEDIUM", loc_label, "<loc> contains whitespace.", "Percent-encode or remove whitespace."))
        n = norm_url(e.loc)
        if n in seen:
            issues.append(issue("WMC_SITEMAP_LOC_DUPLICATE", "LOW", loc_label, f"Duplicate <loc> {safe_url(e.loc)} (first at entry #{seen[n]}).", "List each URL once."))
        else:
            seen[n] = idx
        if e.lastmod is not None:
            if not _valid_w3c_date(e.lastmod):
                issues.append(issue("WMC_SITEMAP_LASTMOD_INVALID", "LOW", loc_label, f"<lastmod> '{e.lastmod[:40]}' is not a W3C Datetime value.",
                                    "Use YYYY-MM-DD or YYYY-MM-DDThh:mm:ss+00:00."))
        if e.changefreq is not None and e.changefreq.lower() not in _CHANGEFREQ:
            issues.append(issue("WMC_SITEMAP_CHANGEFREQ_INVALID", "LOW", loc_label, f"<changefreq> '{e.changefreq[:20]}' is not valid.",
                                "Use always, hourly, daily, weekly, monthly, yearly or never."))
        if e.priority is not None:
            try:
                pv = float(e.priority)
                if not (0.0 <= pv <= 1.0):
                    raise ValueError
            except ValueError:
                issues.append(issue("WMC_SITEMAP_PRIORITY_INVALID", "LOW", loc_label, f"<priority> '{e.priority[:20]}' must be between 0.0 and 1.0.",
                                    "Use a value from 0.0 to 1.0."))
        for hl, href in e.alternates[:100]:
            if hl and not re.match(r"^(?:x-default|[a-zA-Z]{2,3}(?:-[a-zA-Z]{4})?(?:-(?:[a-zA-Z]{2}|[0-9]{3}))?)$", hl):
                issues.append(issue("WMC_SITEMAP_HREFLANG_INVALID", "LOW", loc_label, f"Sitemap xhtml:link hreflang '{hl[:30]}' is invalid.", "Use valid language codes."))
            if href and url_kind(href) != "absolute":
                issues.append(issue("WMC_SITEMAP_LOC_NOT_ABSOLUTE", "MEDIUM", loc_label, f"Sitemap alternate href is not absolute: {safe_url(href)}", "Use absolute URLs."))
    if len(hosts) > 1:
        issues.append(issue("WMC_SITEMAP_MULTIPLE_HOSTS", "MEDIUM", name, f"Sitemap lists URLs from {len(hosts)} different hosts.",
                            "A sitemap should only list URLs from the host where it is served (unless cross-submission is verified)."))
    info["hosts"] = sorted(hosts)[:20]
    return doc, info


def _find_in_dir(files: list[Path], root: Path, basename_pred) -> list[Path]:
    return [f for f in files if basename_pred(f.name)]


def webmeta_audit_crawl(path: str | None = None, robots_path: str | None = None, sitemap_path: str | None = None,
                       robots_content: str | None = None, sitemap_content: str | None = None, html_path: str | None = None,
                       site_url: str | None = None, environment: str = "production", strict: bool = False,
                       verbose: bool = False, max_issues: int | None = None) -> dict:
    env = _check_env(environment)
    site = _check_site_url(site_url)
    site_base = ""
    if site:
        from urllib.parse import unquote as _unq
        site_base = _unq(url_path(site)).rstrip("/")
    issues: list[dict] = []
    robots: list[tuple[str, str]] = []
    sitemaps: list[tuple[str, str]] = []
    pages: list[Page] = []
    dir_files: list[Path] = []
    dir_root: Path | None = None
    if path is not None:
        _check_path_arg(path, "path")
        kind, real = _resolve_any(path)
        if kind == "dir":
            dir_root = real
            dir_files, skipped = _scan_dir(real)
            for f in dir_files:
                rel = f.relative_to(real)
                if f.name.lower() == "robots.txt" and len(rel.parts) <= 2:
                    robots.append((relative_display(f), _bom(f) + safe_read_text(f, "robots.txt")))
                elif (_SITEMAP_NAME_RE.match(f.name) or _SITEMAP_GZ_RE.match(f.name)) and len(rel.parts) <= 3:
                    if f.name.lower().endswith(".gz"):
                        issues.append(issue("WMC_SITEMAP_GZ_UNSUPPORTED", "INFO", relative_display(f), "Compressed .gz sitemap skipped (not supported in v0.1.0).", "Decompress it to .xml."))
                        continue
                    sitemaps.append((relative_display(f), safe_read_text(f, "sitemap", get_max_sitemap_bytes())))
            if any(f.suffix.lower() in HTML_EXTS for f in dir_files):
                pages, _ = load_pages(path, None)
        else:
            nm = real.name.lower()
            if nm.endswith(".gz"):
                raise GateError("WMG_UNSUPPORTED_FORMAT", "Compressed .gz sitemaps are not supported in v0.1.0.", "Decompress the sitemap to .xml first.")
            if nm == "robots.txt" or nm.endswith(".txt"):
                robots.append((relative_display(real), _bom(real) + safe_read_text(real, "robots.txt")))
            elif nm.endswith(".xml"):
                sitemaps.append((relative_display(real), safe_read_text(real, "sitemap", get_max_sitemap_bytes())))
            else:
                raise InputError("WMG_INPUT_INVALID", "path must be a build directory, robots.txt or a sitemap .xml file.")
    if robots_path is not None or robots_content is not None:
        n, t, rp = _load_text(robots_path, robots_content, "robots")
        robots.append((n, (_bom(rp) + t) if rp is not None else t))
    if sitemap_path is not None or sitemap_content is not None:
        n, t, _ = _load_text(sitemap_path, sitemap_content, "sitemap", sitemap=True)
        sitemaps.append((n, t))
    if html_path is not None:
        pages, _ = load_pages(html_path, None)
    if not robots and not sitemaps and not pages:
        raise InputError("WMG_INPUT_INVALID", "Nothing to audit: provide path (build directory, robots.txt or sitemap.xml), robots_*/sitemap_* or html_path.",
                         "Pass the static build directory as path.")
    if path is not None and dir_root is not None:
        if not robots:
            issues.append(issue("WMC_ROBOTS_MISSING", "MEDIUM", relative_display(dir_root), "No robots.txt found in the build directory.", "Add robots.txt with a Sitemap declaration."))
        if not sitemaps:
            issues.append(issue("WMC_SITEMAP_MISSING", "LOW", relative_display(dir_root), "No sitemap*.xml found in the build directory.", "Generate sitemap.xml for the build."))

    robots_docs = []
    blocks_all = False
    for n, t in robots:
        rd, info = audit_robots_text(t, n, env, issues)
        robots_docs.append((rd, info, n))
        blocks_all = blocks_all or info["blocks_all"]
    sitemap_docs = []
    for n, t in sitemaps:
        sd, info = audit_sitemap_text(t, n, env, issues)
        sitemap_docs.append((sd, info, n))

    # robots Sitemap declarations vs sitemap files found locally
    declared = [u for rd, _, _ in robots_docs for u, _ in rd.sitemaps]

    # sitemap locs (absolute URLs)
    locs: list[tuple[str, str]] = []
    index_children: list[str] = []
    for sd, info, n in sitemap_docs:
        if sd is None:
            continue
        for e in sd.entries:
            if e.loc:
                if sd.kind == "urlset":
                    locs.append((e.loc, n))
                else:
                    index_children.append(e.loc)
    if index_children and dir_root is not None:
        local_names = {f.name for f in dir_files if f.suffix.lower() == ".xml"}
        for c in index_children:
            bn = url_path(c).rsplit("/", 1)[-1]
            if bn.endswith(".xml") and bn not in local_names:
                issues.append(issue("WMC_SITEMAP_INDEX_CHILD_MISSING", "LOW", bn, f"Sitemap index references '{bn}', which is not present in the build directory.",
                                    "Ensure every sitemap listed in the index is generated."))
    if declared and dir_root is not None:
        local_names = {f.name for f in dir_files}
        for d in declared:
            bn = url_path(d).rsplit("/", 1)[-1]
            if bn and bn not in local_names:
                issues.append(issue("WMC_ROBOTS_SITEMAP_NOT_FOUND", "LOW", bn, f"robots.txt declares sitemap '{bn}', which is not present in the build directory.",
                                    "Generate the declared sitemap or fix the declaration."))

    # HTML cross-checks
    page_info = []
    loc_paths: dict[str, str] = {}
    for loc, n in locs:
        loc_paths.setdefault(_sitemap_locs_to_page_paths(loc, site_base).rstrip("/") or "/", loc)
    if pages:
        star_groups = [g for rd, _, _ in robots_docs for g in rd.groups if "*" in g.agents]
        known_paths: set[str] = set()
        for pg in pages:
            known_paths |= {c.rstrip("/") or "/" for c in page_url_candidates(pg.rel)}
            noindex = page_noindex(pg.doc)
            canon = [l for l in pg.doc.links if l.context == "" and l.in_head and "canonical" in rel_tokens(l.attrs.get("rel"))]
            canon_href = (canon[0].attrs.get("href") or "").strip() if canon else ""
            cands = {c.rstrip("/") or "/" for c in page_url_candidates(pg.rel)}
            in_sitemap = [loc_paths[c] for c in cands if c in loc_paths]
            page_info.append({"file": pg.name, "noindex": noindex, "in_sitemap": bool(in_sitemap)})
            if noindex and in_sitemap:
                issues.append(issue("WMC_NOINDEX_IN_SITEMAP", "HIGH", pg.name,
                                    f"Page has a noindex robots meta but is listed in the sitemap ({safe_url(in_sitemap[0])}).",
                                    "Remove noindex pages from the sitemap, or remove noindex if the page should be indexed."))
            if canon_href and in_sitemap and url_kind(canon_href) in ("absolute", "root_relative", "relative"):
                cp = url_path(canon_href) if url_kind(canon_href) == "absolute" else canon_href.split("?")[0].split("#")[0]
                cp_n = cp.rstrip("/") or "/"
                self_paths = set(cands)
                from urllib.parse import unquote as _uq
                cp_n = _strip_base(_uq(cp_n), site_base)
                if cp_n not in self_paths:
                    issues.append(issue("WMC_NONCANONICAL_IN_SITEMAP", "MEDIUM", pg.name,
                                        f"Page canonical points elsewhere ({safe_url(canon_href)}) but the page is listed in the sitemap.",
                                        "List only canonical URLs in the sitemap."))
            if in_sitemap and star_groups and not blocks_all:
                pth = url_path(in_sitemap[0])
                if any(not robots_allowed(g, pth) for g in star_groups):
                    issues.append(issue("WMC_SITEMAP_URL_BLOCKED_BY_ROBOTS", "MEDIUM", pg.name,
                                        f"Sitemap URL {safe_url(in_sitemap[0])} is disallowed by robots.txt.",
                                        "Do not list URLs blocked by robots.txt in the sitemap."))
        if locs:
            for p_norm, loc in list(loc_paths.items())[:MAX_SITEMAP_URLS]:
                if p_norm not in known_paths and not p_norm.lower().endswith((".xml", ".pdf", ".txt")):
                    issues.append(issue("WMC_SITEMAP_URL_NO_PAGE", "LOW", safe_url(loc), "Sitemap URL does not match any HTML file in the build.",
                                        "Check for stale sitemap entries or client-side routes."))
    summary = {"headline": _headline("Crawl audit", issues), "robots_files": len(robots), "sitemap_files": len(sitemaps),
               "sitemap_urls": len(locs), "html_pages": len(pages), "environment": env, "blocks_all": blocks_all}
    if site:
        summary["site_url"] = safe_url(site)
    data = {"robots": [i for _, i, _ in robots_docs], "sitemaps": [i for _, i, _ in sitemap_docs], "pages": page_info[:200]}
    return envelope(T_CRAWL, issues, summary, data,
                    _next_action(issues, "Crawl files look good. Compare with the previous release using webmeta_diff_release."),
                    verbose, max_issues, strict)


# ---------------------------------------------------------------- release diff

class Snapshot:
    def __init__(self) -> None:
        self.pages: dict[str, dict] = {}
        self.robots_blocks_all: bool | None = None
        self.robots_disallow: set[str] = set()
        self.sitemap_locs: set[str] | None = None
        self.files: list[str] = []
        self.kind: str = "dir"  # dir | html | robots | sitemap | inline
        self.sitemap_errors: list = []


def _page_features(pg: Page, env: str) -> dict:
    doc = pg.doc
    titles = head_titles(doc)
    desc = [m for m in doc.metas if m.context == "" and m.in_head and _meta_name(m) == "description"]
    canon = [(l.attrs.get("href") or "").strip() for l in doc.links if l.context == "" and l.in_head and "canonical" in rel_tokens(l.attrs.get("rel"))]
    social, _ = _social_tags(doc)
    jsonld_errors = 0
    tmp: list[dict] = []
    for raw, ln, _ in doc.jsonld:
        validate_jsonld_text(raw, f"{pg.name}:{ln}", env, tmp, in_html=True)
    jsonld_errors = sum(1 for i in tmp if i["code"] in ("WMJ_JSON_SYNTAX", "WMJ_DEPTH_LIMIT"))
    urls: list[str] = list(canon)
    for k in ("og:image", "og:url", "twitter:image"):
        urls += [v for v, _, _ in social.get(k, [])]
    bad_hosts = sorted({host_of(u if url_kind(u) == "absolute" else ("https:" + u if url_kind(u) == "protocol_relative" else ""))
                        for u in urls if u} - {""})
    bad_hosts = [h for h in bad_hosts if is_local_host(h) or is_staging_host(h)]
    directives = {t for t, _, _ in _robots_directives(doc)}
    return {
        "title": titles[0][0] if titles else None,
        "description": (desc[0].attrs.get("content") or "").strip() if desc else None,
        "canonical": canon[0] if canon else None,
        "og": {k: social[k][0][0] for k in OG_REQUIRED if k in social and social[k]},
        "jsonld_blocks": len(doc.jsonld),
        "jsonld_errors": jsonld_errors,
        "noindex": any(t in ("noindex", "none") for t in directives),
        "nofollow": any(t in ("nofollow", "none") for t in directives),
        "bad_hosts": bad_hosts,
        "name": pg.name,
    }


def _load_snapshot(path: object, content: object, label: str, env: str) -> Snapshot:
    snap = Snapshot()
    pre = f"{label}_"
    if path is None and content is None:
        raise InputError("WMG_INPUT_INVALID", f"Provide {pre}path or {pre}content.")
    if content is not None:
        pages, _ = load_pages(None, content, label)
        for pg in pages:
            pg.name = f"<{label}>"
            snap.pages["<page>"] = _page_features(pg, env)
        snap.kind = "inline"
        return snap
    _check_path_arg(path, f"{pre}path")
    kind, real = _resolve_any(path)
    if kind == "file":
        nm = real.name.lower()
        if nm.endswith(HTML_EXTS):
            pg = Page(real.name, relative_display(real), safe_read_text(real, "HTML file"))
            snap.pages["<page>"] = _page_features(pg, env)
            snap.kind = "html"
        elif nm.endswith(".txt"):
            rd = parse_robots(safe_read_text(real, "robots.txt"))
            snap.robots_blocks_all = _robots_blocks_all(rd)
            snap.robots_disallow = _robots_disallows(rd)
            snap.kind = "robots"
        elif nm.endswith(".xml"):
            snap.sitemap_locs = _sitemap_loc_set(safe_read_text(real, "sitemap", get_max_sitemap_bytes()), snap, relative_display(real))
            snap.kind = "sitemap"
        elif nm.endswith(".gz"):
            raise GateError("WMG_UNSUPPORTED_FORMAT", "Compressed .gz sitemaps are not supported in v0.1.0.", "Decompress the sitemap to .xml first.")
        else:
            raise InputError("WMG_INPUT_INVALID", f"{pre}path must be an HTML file, robots.txt, sitemap .xml or a build directory.")
        return snap
    files, _ = _scan_dir(real)
    htmls = [f for f in files if f.suffix.lower() in HTML_EXTS]
    if len(htmls) > MAX_HTML_FILES:
        raise GateError("WMG_SIZE_LIMIT", f"Directory contains more than {MAX_HTML_FILES} HTML files.")
    for f in htmls:
        try:
            text = safe_read_text(f, "HTML file")
        except GateError as e:
            if e.code in ("WMG_PARSE_ERROR", "WMG_SIZE_LIMIT"):
                continue
            raise
        rel = f.relative_to(real).as_posix()
        snap.pages[rel] = _page_features(Page(rel, relative_display(f), text), env)
    robots_found = False
    locs: set[str] = set()
    sitemap_found = False
    for f in files:
        rel = f.relative_to(real)
        if f.name.lower() == "robots.txt" and len(rel.parts) <= 2 and not robots_found:
            rd = parse_robots(safe_read_text(f, "robots.txt"))
            snap.robots_blocks_all = _robots_blocks_all(rd)
            snap.robots_disallow = _robots_disallows(rd)
            robots_found = True
        elif _SITEMAP_NAME_RE.match(f.name) and len(rel.parts) <= 3:
            s = _sitemap_loc_set(safe_read_text(f, "sitemap", get_max_sitemap_bytes()), snap, relative_display(f))
            if s is not None:
                locs |= s
                sitemap_found = True
    if sitemap_found:
        snap.sitemap_locs = locs
    if not htmls and not robots_found and not sitemap_found:
        raise GateError("WMG_FILE_NOT_FOUND", f"No HTML, robots.txt or sitemap files found in '{relative_display(real)}'.")
    return snap


def _robots_blocks_all(rd: RobotsDoc) -> bool:
    for g in rd.groups:
        if ("*" in g.agents or "googlebot" in g.agents) and not (
                robots_allowed(g, "/") and robots_allowed(g, "/__webmeta_probe__") and robots_allowed(g, "/index.html")):
            if any(kind == "disallow" and val.strip() in ("/", "/*", "*", "/*$") for kind, val, _ in g.rules):
                return True
    return False


def _robots_disallows(rd: RobotsDoc) -> set[str]:
    return {val.strip() for g in rd.groups if "*" in g.agents for kind, val, _ in g.rules if kind == "disallow" and val.strip()}


def _sitemap_loc_set(text: str, snap: "Snapshot | None" = None, name: str = "sitemap.xml") -> set[str] | None:
    try:
        sd = parse_sitemap(text)
    except GateError as e:
        if snap is not None:
            snap.sitemap_errors.append((e.code, name, e.message))
        return set()
    return {norm_url(e.loc) for e in sd.entries if e.loc and sd.kind == "urlset"} | \
        {norm_url(e.loc) for e in sd.entries if e.loc and sd.kind == "sitemapindex"}


def webmeta_diff_release(base_path: str | None = None, head_path: str | None = None, base_content: str | None = None,
                        head_content: str | None = None, environment: str = "production", strict: bool = False,
                        verbose: bool = False, max_issues: int | None = None) -> dict:
    env = _check_env(environment)
    base = _load_snapshot(base_path, base_content, "base", env)
    head = _load_snapshot(head_path, head_content, "head", env)
    if (base.kind == "dir") != (head.kind == "dir") and "inline" not in (base.kind, head.kind):
        raise InputError("WMG_INPUT_MISMATCH", f"Baseline is a {base.kind} input but the new release is a {head.kind} input.",
                         "Compare a directory with a directory, or single files of the same kind.")
    if base.kind != "dir" and head.kind != "dir" and base.kind != head.kind and "inline" not in (base.kind, head.kind):
        raise InputError("WMG_INPUT_MISMATCH", f"Baseline is a {base.kind} input but the new release is a {head.kind} input.",
                         "Compare inputs of the same kind (HTML with HTML, robots.txt with robots.txt, sitemap with sitemap, or directories).")
    issues: list[dict] = []
    for code, name, msg in head.sitemap_errors:
        issues.append(issue(code.replace("WMG_", "WMD_"), "HIGH", name, "New release sitemap could not be parsed safely: " + msg,
                            "Fix or remove unsafe XML declarations in the sitemap."))
    for code, name, msg in base.sitemap_errors:
        issues.append(issue(code.replace("WMG_", "WMD_") + "_BASELINE", "LOW", name, "Baseline sitemap could not be parsed safely: " + msg,
                            "Fix the baseline sitemap."))
    regressions = 0
    base_sm_err = {c for c, _, _ in base.sitemap_errors}
    if any(c not in base_sm_err for c, _, _ in head.sitemap_errors):
        regressions += 1
    improvements = 0
    changes: list[dict] = []

    staging_sensitive = {"WMD_NEW_NOINDEX", "WMD_STAGING_URL_INTRODUCED", "WMD_ROBOTS_DISALLOW_ALL_INTRODUCED", "WMD_NEW_NOFOLLOW"}

    def reg(code, sev, loc, msg, hint):
        nonlocal regressions
        if env == "staging" and code in staging_sensitive:
            issues.append(issue(code, "INFO", loc, msg + " (staging environment)", hint))
            return
        regressions += 1
        issues.append(issue(code, sev, loc, msg, hint))

    for rel in sorted(set(base.pages) | set(head.pages)):
        b = base.pages.get(rel)
        h = head.pages.get(rel)
        if b is not None and h is None:
            issues.append(issue("WMD_PAGE_REMOVED", "LOW", rel, "Page existed in the baseline but is missing in the new release.",
                                "Confirm the removal and add redirects if needed."))
            continue
        if b is None and h is not None:
            changes.append({"page": rel, "change": "added"})
            if h["noindex"]:
                if env == "production":
                    issues.append(issue("WMD_NEW_PAGE_NOINDEX", "MEDIUM", h["name"], "New page is marked noindex.", "Confirm this is intentional."))
                else:
                    issues.append(issue("WMD_NEW_PAGE_NOINDEX", "INFO", h["name"], "New page is marked noindex (staging).", "Ensure production removes it."))
            if h["bad_hosts"]:
                reg("WMD_STAGING_URL_INTRODUCED", "HIGH", h["name"], f"New page uses local/staging host(s): {', '.join(h['bad_hosts'])}.",
                    "Replace development hosts with the production domain.")
            if h["jsonld_errors"]:
                reg("WMD_JSONLD_BROKEN", "HIGH", h["name"], "New page contains JSON-LD syntax errors.", "Fix the JSON-LD syntax.")
            continue
        loc = h["name"]
        if h["noindex"] and not b["noindex"]:
            reg("WMD_NEW_NOINDEX", "HIGH", loc, "Page gained a noindex robots directive.", "Remove noindex unless the page must be excluded.")
        if b["noindex"] and not h["noindex"]:
            improvements += 1
            issues.append(issue("WMD_NOINDEX_REMOVED", "INFO", loc, "noindex was removed compared with the baseline.", "No action needed."))
        if h["nofollow"] and not b["nofollow"]:
            reg("WMD_NEW_NOFOLLOW", "MEDIUM", loc, "Page gained a nofollow robots directive.", "Remove nofollow unless intentional.")
        for key, code, sev in (("title", "WMD_TITLE_LOST", "HIGH"), ("description", "WMD_DESCRIPTION_LOST", "MEDIUM"), ("canonical", "WMD_CANONICAL_LOST", "MEDIUM")):
            if b[key] and not h[key]:
                reg(code, sev, loc, f"Page lost its {key}.", f"Restore the {key}.")
        if b["title"] and h["title"] and b["title"] != h["title"]:
            changes.append({"page": rel, "change": "title_changed", "from": b["title"][:120], "to": h["title"][:120]})
            issues.append(issue("WMD_TITLE_CHANGED", "INFO", loc, f"Title changed from '{b['title'][:80]}' to '{h['title'][:80]}'.", "Confirm the change is intentional."))
        if b["canonical"] and h["canonical"] and norm_url(b["canonical"]) != norm_url(h["canonical"]):
            reg("WMD_CANONICAL_CHANGED", "MEDIUM", loc, f"Canonical changed from {safe_url(b['canonical'])} to {safe_url(h['canonical'])}.",
                "Confirm the canonical change is intentional.")
        for k in OG_REQUIRED:
            if k in b["og"] and k not in h["og"]:
                reg("WMD_OG_LOST", "MEDIUM" if k in ("og:title", "og:image") else "LOW", loc, f"Page lost {k}.", f"Restore {k}.")
        if b["jsonld_blocks"] and not h["jsonld_blocks"]:
            reg("WMD_JSONLD_LOST", "MEDIUM", loc, f"Page lost its JSON-LD structured data ({b['jsonld_blocks']} block(s)).", "Restore the JSON-LD blocks.")
        if h["jsonld_errors"] > b["jsonld_errors"]:
            reg("WMD_JSONLD_BROKEN", "HIGH", loc, "New release introduces JSON-LD syntax errors.", "Fix the JSON-LD syntax.")
        new_bad = sorted(set(h["bad_hosts"]) - set(b["bad_hosts"]))
        if new_bad:
            reg("WMD_STAGING_URL_INTRODUCED", "HIGH", loc, f"New release introduces local/staging host(s): {', '.join(new_bad)}.",
                "Replace development hosts with the production domain.")

    if head.robots_blocks_all and not base.robots_blocks_all:
        reg("WMD_ROBOTS_DISALLOW_ALL_INTRODUCED", "CRITICAL" if env == "production" else "INFO", "robots.txt",
            "New release robots.txt blocks all crawlers (Disallow: /).", "Remove 'Disallow: /' from the production robots.txt.")
    if base.robots_blocks_all and head.robots_blocks_all is False:
        improvements += 1
    if base.robots_blocks_all is not None and head.robots_blocks_all is None and base.pages and head.pages:
        issues.append(issue("WMD_ROBOTS_REMOVED", "LOW", "robots.txt", "robots.txt existed in the baseline but is missing in the new release.", "Confirm the removal."))
    if base.robots_blocks_all is not None and head.robots_blocks_all is not None:
        new_dis = sorted(head.robots_disallow - base.robots_disallow)
        if new_dis and not head.robots_blocks_all:
            issues.append(issue("WMD_ROBOTS_NEW_DISALLOW", "LOW", "robots.txt", f"New Disallow rule(s): {', '.join(d[:60] for d in new_dis[:10])}.",
                                "Confirm the new rules do not block important pages."))
    if base.sitemap_locs is not None and head.sitemap_locs is None and head.pages:
        issues.append(issue("WMD_SITEMAP_REMOVED", "MEDIUM", "sitemap.xml", "The baseline had a sitemap but the new release has none.", "Restore sitemap.xml."))
        regressions += 1
    if base.sitemap_locs and head.sitemap_locs is not None:
        removed = base.sitemap_locs - head.sitemap_locs
        added = head.sitemap_locs - base.sitemap_locs
        if removed and len(removed) >= max(1, len(base.sitemap_locs) // 2):
            reg("WMD_SITEMAP_URLS_DROPPED", "MEDIUM", "sitemap.xml", f"{len(removed)} of {len(base.sitemap_locs)} sitemap URLs were removed.",
                "Confirm the removals are intentional.")
        elif removed:
            issues.append(issue("WMD_SITEMAP_URLS_REMOVED", "LOW", "sitemap.xml", f"{len(removed)} sitemap URL(s) were removed.", "Confirm the removals."))
        bad = sorted({host_of(u) for u in added if is_local_host(host_of(u)) or is_staging_host(host_of(u))})
        if bad:
            reg("WMD_STAGING_URL_INTRODUCED", "HIGH", "sitemap.xml", f"Sitemap gained URL(s) on local/staging host(s): {', '.join(bad)}.",
                "Use the production domain in the sitemap.")
    verdict = "REGRESSED" if regressions else ("IMPROVED" if improvements else "UNCHANGED")
    summary = {"headline": f"Release diff: {verdict}; {regressions} regression(s), {improvements} improvement(s).",
               "verdict": verdict, "regressions": regressions, "improvements": improvements,
               "base_pages": len(base.pages), "head_pages": len(head.pages), "environment": env,
               "pages_added": len(set(head.pages) - set(base.pages)), "pages_removed": len(set(base.pages) - set(head.pages))}
    return envelope(T_DIFF, issues, summary, {"changes": changes[:200]},
                    _next_action(issues, "No regressions detected.") if regressions or issues else "No regressions detected; safe to proceed with release checks.",
                    verbose, max_issues, strict)
