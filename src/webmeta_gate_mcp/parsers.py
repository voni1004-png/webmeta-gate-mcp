"""Parsers for webmeta-gate-mcp: HTML head extraction, robots.txt, sitemap XML (safe), JSON-LD.

Fully offline: no URL fetching, no sockets, no DNS, no subprocesses.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from xml.etree import ElementTree as ET

from .security import GateError

MAX_HTML_DEPTH = 512
MAX_JSON_DEPTH = 64
MAX_XML_DEPTH = 64
MAX_TAGS = 400_000
MAX_JSONLD_BLOCKS = 500

VOID_ELEMENTS = frozenset({
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta",
    "param", "source", "track", "wbr", "frame",
})
_RAWTEXT = frozenset({"script", "style", "textarea", "title"})
_P_CLOSERS = frozenset({
    "address", "article", "aside", "blockquote", "div", "dl", "fieldset", "footer", "form",
    "h1", "h2", "h3", "h4", "h5", "h6", "header", "hgroup", "hr", "main", "menu", "nav",
    "ol", "p", "pre", "section", "table", "ul", "li", "dt", "dd", "tr", "td", "th", "thead",
    "tbody", "tfoot", "option",
})
_IMPLICIT_CLOSE = {
    "li": {"li"}, "dt": {"dt", "dd"}, "dd": {"dt", "dd"}, "option": {"option"},
    "tr": {"tr"}, "td": {"td", "th"}, "th": {"td", "th"}, "thead": set(), "tbody": {"thead", "tbody"},
}


@dataclass
class Tag:
    name: str
    attrs: dict
    line: int
    pos: int
    in_head: bool
    in_body: bool
    context: str  # "", "svg", "template", "noscript", "iframe"
    dup_attrs: tuple = ()


@dataclass
class HtmlDoc:
    html_attrs: dict = field(default_factory=dict)
    html_line: int = 0
    has_html: bool = False
    has_head: bool = False
    titles: list = field(default_factory=list)  # (text, line, in_head, context)
    metas: list = field(default_factory=list)
    links: list = field(default_factory=list)
    bases: list = field(default_factory=list)
    jsonld: list = field(default_factory=list)  # (text, line, in_body)
    body_robots_http_equiv: list = field(default_factory=list)
    max_depth: int = 0
    charset_pos: int | None = None
    doctype: str | None = None
    refresh: list = field(default_factory=list)
    duplicate_attrs: list = field(default_factory=list)


class _Collector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.doc = HtmlDoc()
        self.stack: list[str] = []
        self.body_started = False
        self.head_closed = False
        self.tag_count = 0
        self.capture: str | None = None  # "title" or "jsonld"
        self.buf: list[str] = []
        self.cap_meta: tuple | None = None
        self.line_offsets: list[int] | None = None
        self.byte_offsets: list[int] | None = None
        self.raw_lines: list[str] = []

    # -- helpers
    def _abs_pos(self) -> int:
        line, off = self.getpos()
        if self.byte_offsets is None:
            return 0
        i = min(line - 1, len(self.line_offsets) - 1)
        col_chars = self.raw_lines[i][:off] if i < len(self.raw_lines) else ""
        return self.byte_offsets[i] + len(col_chars.encode("utf-8", "replace"))

    def _context(self) -> str:
        for t in reversed(self.stack):
            if t in ("svg", "template", "noscript", "iframe", "math"):
                return t
        return ""

    def _in_head(self) -> bool:
        return not self.body_started and not self.head_closed

    @staticmethod
    def _attrs(attrs) -> tuple[dict, tuple]:
        d: dict = {}
        dups: list[str] = []
        for k, v in attrs:
            k = k.lower()
            if k in d:
                dups.append(k)
                continue  # HTML: first duplicate attribute wins
            d[k] = v if v is not None else ""
        return d, tuple(dups)

    def _pop_implicit(self, tag: str) -> None:
        if not self.stack:
            return
        top = self.stack[-1]
        if tag == "p" and top == "p":
            self.stack.pop()
        elif tag in _P_CLOSERS and top == "p":
            self.stack.pop()
        elif tag in _IMPLICIT_CLOSE and top in _IMPLICIT_CLOSE[tag]:
            self.stack.pop()

    def handle_starttag(self, tag, attrs):
        self.tag_count += 1
        if self.tag_count > MAX_TAGS:
            raise GateError("WMG_SIZE_LIMIT", f"HTML has more than {MAX_TAGS} tags.")
        line = self.getpos()[0]
        a, dups = self._attrs(attrs)
        if dups and tag in ("meta", "link", "html", "title"):
            self.doc.duplicate_attrs.append((tag, dups, line))
        self._pop_implicit(tag)
        ctx = self._context()
        if tag == "html" and not self.doc.has_html and not self.body_started:
            self.doc.has_html = True
            self.doc.html_attrs = a
            self.doc.html_line = line
        elif tag == "head" and not self.body_started:
            self.doc.has_head = True
        elif tag == "body":
            self.body_started = True
        if tag in ("meta", "link", "base"):
            t = Tag(tag, a, line, self._abs_pos(), self._in_head(), self.body_started, ctx, dups)
            if ctx in ("svg", "template", "iframe", "math", "noscript"):
                pass
            elif tag == "meta":
                self.doc.metas.append(t)
                if "charset" in a and self.doc.charset_pos is None:
                    self.doc.charset_pos = t.pos
                he = (a.get("http-equiv") or "").strip().lower()
                if he == "content-type" and "charset=" in (a.get("content") or "").lower() and self.doc.charset_pos is None:
                    self.doc.charset_pos = t.pos
                if he == "refresh":
                    self.doc.refresh.append(t)
            elif tag == "link":
                self.doc.links.append(t)
            else:
                self.doc.bases.append(t)
        if tag == "title":
            self.capture = "title"
            self.buf = []
            self.cap_meta = (line, self._in_head(), ctx)
        elif tag == "script":
            typ = (a.get("type") or "").split(";", 1)[0].strip().lower()
            if typ == "application/ld+json" and ctx != "template":
                if len(self.doc.jsonld) >= MAX_JSONLD_BLOCKS:
                    raise GateError("WMG_SIZE_LIMIT", f"HTML has more than {MAX_JSONLD_BLOCKS} JSON-LD blocks.")
                self.capture = "jsonld"
                self.buf = []
                self.cap_meta = (line, self.body_started, ctx)
        if tag not in VOID_ELEMENTS:
            self.stack.append(tag)
            if len(self.stack) > self.doc.max_depth:
                self.doc.max_depth = len(self.stack)
            if len(self.stack) > MAX_HTML_DEPTH:
                raise GateError("WMG_SIZE_LIMIT", f"HTML nesting depth exceeds {MAX_HTML_DEPTH}.")

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in VOID_ELEMENTS and self.stack and self.stack[-1] == tag:
            self.stack.pop()
        if tag in ("title", "script") and self.capture:
            self._finish_capture()

    def _finish_capture(self) -> None:
        text = "".join(self.buf)
        if self.capture == "title":
            line, in_head, ctx = self.cap_meta
            self.doc.titles.append((text, line, in_head, ctx))
        elif self.capture == "jsonld":
            line, in_body, ctx = self.cap_meta
            self.doc.jsonld.append((text, line, in_body))
        self.capture = None
        self.buf = []
        self.cap_meta = None

    def handle_endtag(self, tag):
        if self.capture:
            if (self.capture == "title" and tag == "title") or (self.capture == "jsonld" and tag == "script"):
                self._finish_capture()
            elif tag in _RAWTEXT:
                pass
        if tag == "head":
            self.head_closed = True
        if tag in VOID_ELEMENTS:
            return
        if tag in self.stack:
            while self.stack:
                top = self.stack.pop()
                if top == tag:
                    break

    def handle_data(self, data):
        if self.capture:
            self.buf.append(data)

    def unknown_decl(self, data):
        pass

    def handle_decl(self, decl):
        if decl.lower().startswith("doctype"):
            self.doc.doctype = decl[:200]


def parse_html(text: str) -> HtmlDoc:
    p = _Collector()
    offsets = [0]
    boffsets = [0]
    lines = text.splitlines(keepends=True)
    for ln in lines:
        offsets.append(offsets[-1] + len(ln))
        boffsets.append(boffsets[-1] + len(ln.encode("utf-8", "replace")))
    p.line_offsets = offsets
    p.byte_offsets = boffsets
    p.raw_lines = lines
    try:
        p.feed(text)
        p.close()
    except GateError:
        raise
    except (AssertionError, ValueError) as e:  # html.parser internal edge cases
        raise GateError("WMG_PARSE_ERROR", f"HTML could not be parsed ({type(e).__name__}).") from None
    if p.capture:
        p._finish_capture()
    return p.doc


def rel_tokens(value: str | None) -> set[str]:
    return {t.lower() for t in (value or "").split()}


# ------------------------------------------------------------------ robots.txt

KNOWN_ROBOTS_DIRECTIVES = frozenset({
    "user-agent", "disallow", "allow", "sitemap", "crawl-delay", "host", "clean-param", "noindex",
})


@dataclass
class RobotsGroup:
    agents: list = field(default_factory=list)
    rules: list = field(default_factory=list)  # (kind, value, line)
    line: int = 0


@dataclass
class RobotsDoc:
    groups: list = field(default_factory=list)
    sitemaps: list = field(default_factory=list)  # (url, line)
    unknown: list = field(default_factory=list)  # (directive, line)
    malformed: list = field(default_factory=list)  # (line,)
    had_bom: bool = False
    non_ascii: list = field(default_factory=list)


def parse_robots(text: str) -> RobotsDoc:
    doc = RobotsDoc()
    if text.startswith("\ufeff"):
        doc.had_bom = True
        text = text[1:]
    cur: RobotsGroup | None = None
    last_was_agent = False
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if any(ord(ch) > 127 for ch in line):
            doc.non_ascii.append(n)
        if ":" not in line:
            doc.malformed.append(n)
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        value = value.strip()
        if key not in KNOWN_ROBOTS_DIRECTIVES:
            doc.unknown.append((key[:40], n))
            continue
        if key == "sitemap":
            doc.sitemaps.append((value, n))
            continue
        if key == "user-agent":
            if cur is None or not last_was_agent:
                cur = RobotsGroup(line=n)
                doc.groups.append(cur)
            cur.agents.append(value.lower())
            last_was_agent = True
            continue
        last_was_agent = False
        if cur is None:
            cur = RobotsGroup(agents=["*"], line=n)
            doc.groups.append(cur)
            doc.malformed.append(n)
        cur.rules.append((key, value, n))
    # RFC 9309: groups for the same user-agent are merged before evaluation.
    merged: dict[tuple, RobotsGroup] = {}
    out: list[RobotsGroup] = []
    for g in doc.groups:
        key = tuple(sorted(set(g.agents)))
        if key in merged:
            m = merged[key]
            m.rules.extend(g.rules)
            m.agents = list(key) if len(key) > 1 else m.agents
        else:
            merged[key] = g
            out.append(g)
    doc.groups = out
    return doc


def robots_path_matches(pattern: str, path: str) -> bool:
    """Google-style robots path matching with '*' wildcards and '$' end anchor. Linear two-pointer glob."""
    if pattern == "":
        return False
    anchored = pattern.endswith("$")
    pat = pattern[:-1] if anchored else pattern
    # glob match of pat as prefix (or full if anchored)
    pi = si = 0
    star = -1
    mark = 0
    while si < len(path):
        if pi < len(pat) and (pat[pi] == path[si]):
            pi += 1
            si += 1
        elif pi < len(pat) and pat[pi] == "*":
            star = pi
            mark = si
            pi += 1
        elif star != -1:
            pi = star + 1
            mark += 1
            si = mark
        else:
            return False
        if pi == len(pat) and not anchored:
            return True
    while pi < len(pat) and pat[pi] == "*":
        pi += 1
    return pi == len(pat)


def robots_allowed(group: RobotsGroup, path: str) -> bool:
    best_len = -1
    allowed = True
    for kind, value, _ in group.rules:
        if kind not in ("allow", "disallow") or value == "":
            continue
        if robots_path_matches(value, path):
            ln = len(value)
            if ln > best_len or (ln == best_len and kind == "allow"):
                best_len = ln
                allowed = kind == "allow"
    return allowed


# ------------------------------------------------------------------ sitemap XML

_UNSAFE_XML_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_XML_DECL_ENC_RE = re.compile(r"^\s*<\?xml[^>]*encoding\s*=\s*['\"]([^'\"]+)['\"]", re.IGNORECASE)
SITEMAP_NS = "http://www.sitemaps.org/schemas/sitemap/0.9"


@dataclass
class SitemapEntry:
    loc: str | None
    line: int
    lastmod: str | None = None
    changefreq: str | None = None
    priority: str | None = None
    alternates: list = field(default_factory=list)  # (hreflang, href)


@dataclass
class SitemapDoc:
    kind: str  # urlset | sitemapindex
    entries: list = field(default_factory=list)
    namespace: str = ""
    unknown_children: list = field(default_factory=list)


def _local(tag: str) -> tuple[str, str]:
    if " " in tag:
        ns, _, name = tag.rpartition(" ")
        return ns, name
    if ":" in tag and not tag.startswith("{"):
        # prefixed namespace without namespace processing: compare by local name
        return "", tag.split(":", 1)[1]
    if tag.startswith("{"):
        ns, _, name = tag[1:].partition("}")
        return ns, name
    return "", tag


def _xml_depth_ok(root: ET.Element, limit: int = MAX_XML_DEPTH) -> bool:
    stack = [(root, 1)]
    while stack:
        el, d = stack.pop()
        if d > limit:
            return False
        for c in el:
            stack.append((c, d + 1))
    return True


MAX_XML_ATTRS = 64
MAX_XML_NODES = 400_000


class _UnsafeXML(Exception):
    pass


def _safe_expat_parse(text: str) -> ET.Element:
    """Parse XML with Expat handlers that abort on any DOCTYPE/entity declaration or external reference.

    Works regardless of the source encoding because the check happens in the parser, not on the text.
    Also enforces depth, per-element attribute count and total node limits while streaming.
    """
    from xml.parsers import expat

    builder = ET.TreeBuilder()
    parser = expat.ParserCreate(namespace_separator=" ")
    state = {"depth": 0, "nodes": 0}

    def refuse(*_a, **_k):
        raise _UnsafeXML()

    def start(tag, attrs):
        state["depth"] += 1
        state["nodes"] += 1
        if state["depth"] > MAX_XML_DEPTH:
            raise GateError("WMG_SIZE_LIMIT", f"sitemap XML nesting depth exceeds {MAX_XML_DEPTH}.")
        if state["nodes"] > MAX_XML_NODES:
            raise GateError("WMG_SIZE_LIMIT", f"sitemap XML has more than {MAX_XML_NODES} elements.")
        if len(attrs) > MAX_XML_ATTRS:
            raise GateError("WMG_SIZE_LIMIT", f"sitemap XML element has more than {MAX_XML_ATTRS} attributes.")
        builder.start(tag, attrs)

    def end(tag):
        state["depth"] -= 1
        builder.end(tag)

    parser.StartDoctypeDeclHandler = refuse
    parser.EntityDeclHandler = refuse
    parser.UnparsedEntityDeclHandler = refuse
    parser.ExternalEntityRefHandler = refuse
    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = builder.data
    try:
        parser.Parse(text, True)
    except _UnsafeXML:
        raise GateError(
            "WMG_XML_UNSAFE",
            "XML contains a DOCTYPE or ENTITY declaration or an external entity reference; DTD/entity processing is refused (XXE and entity-expansion protection).",
            "Remove <!DOCTYPE ...> and <!ENTITY ...> declarations from the sitemap.",
        ) from None
    except expat.ExpatError as e:
        raise GateError("WMG_PARSE_ERROR", f"sitemap XML is not well-formed (line {e.lineno}, column {e.offset + 1}).") from None
    return builder.close()


def parse_sitemap(text: str) -> SitemapDoc:
    m = _XML_DECL_ENC_RE.match(text[:200])
    if m and m.group(1).lower().replace("_", "-") not in ("utf-8", "utf8"):
        raise GateError("WMG_XML_UNSUPPORTED", f"XML encoding '{m.group(1)[:20]}' is not supported.", "Save the sitemap as UTF-8.")
    if _UNSAFE_XML_RE.search(text):
        raise GateError(
            "WMG_XML_UNSAFE",
            "XML contains a DOCTYPE or ENTITY declaration; DTD/entity processing is refused (XXE and entity-expansion protection).",
            "Remove <!DOCTYPE ...> and <!ENTITY ...> declarations from the sitemap.",
        )
    root = _safe_expat_parse(text)
    ns, name = _local(root.tag)
    if name not in ("urlset", "sitemapindex"):
        raise GateError("WMG_FORMAT_UNKNOWN", f"Root element '{name[:40]}' is not <urlset> or <sitemapindex>.",
                        "Provide a sitemap.xml or sitemap index file.")
    doc = SitemapDoc(kind=name, namespace=ns)
    child_name = "url" if name == "urlset" else "sitemap"
    for child in root:
        cns, cname = _local(child.tag)
        if cname != child_name:
            doc.unknown_children.append(cname[:40])
            continue
        entry = SitemapEntry(loc=None, line=0)
        for sub in child:
            sns, sname = _local(sub.tag)
            txt = (sub.text or "").strip()
            if sname == "loc" and sns in ("", SITEMAP_NS):
                if entry.loc is None:
                    entry.loc = txt
            elif sname == "lastmod":
                entry.lastmod = txt
            elif sname == "changefreq":
                entry.changefreq = txt
            elif sname == "priority":
                entry.priority = txt
            elif sname == "link" and sns == "http://www.w3.org/1999/xhtml":
                if (sub.get("rel") or "").lower() == "alternate":
                    entry.alternates.append((sub.get("hreflang") or "", sub.get("href") or ""))
        doc.entries.append(entry)
    root.clear()
    return doc


# ------------------------------------------------------------------ JSON helpers

def json_depth_exceeds(text: str, limit: int = MAX_JSON_DEPTH) -> bool:
    depth = 0
    in_str = False
    esc = False
    for ch in text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "[{":
            depth += 1
            if depth > limit:
                return True
        elif ch in "]}":
            depth -= 1
    return False


class DuplicateKeyError(ValueError):
    def __init__(self, keys: list[str]) -> None:
        super().__init__("duplicate keys")
        self.keys = keys


def load_json_strict(text: str):
    """Parse JSON rejecting duplicate keys and NaN/Infinity. Returns (obj, duplicate_keys)."""
    dups: list[str] = []

    def hook(pairs):
        seen = set()
        out = {}
        for k, v in pairs:
            if k in seen and len(dups) < 20:
                dups.append(k)
            seen.add(k)
            out[k] = v
        return out

    def bad_const(c):
        raise ValueError(f"non-standard constant {c}")

    obj = json.loads(text, object_pairs_hook=hook, parse_constant=bad_const)
    return obj, dups
