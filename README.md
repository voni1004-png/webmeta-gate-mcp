# webmeta-gate-mcp

[![smithery badge](https://smithery.ai/badge/webmeta-gate-mcp)](https://smithery.ai/server/webmeta-gate-mcp)
[![Glama](https://glama.ai/mcp/servers/voni1004-png/webmeta-gate-mcp/badges/score.svg)](https://glama.ai/mcp/servers/voni1004-png/webmeta-gate-mcp)

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-voni1004-png-webmeta-gate-mcp-448424d5/badge.svg)](https://www.tensorblock.co/mcp/servers/github-voni1004-png-webmeta-gate-mcp-448424d5)

Offline MCP server and CLI that gates **SEO and social metadata of local static build outputs**. It audits HTML `<head>` metadata, Open Graph and Twitter/X Card tags, Schema.org JSON-LD, `robots.txt` and `sitemap.xml` (including sitemap indexes), cross-checks `noindex`/canonical/robots/sitemap contradictions, and compares a new release with a baseline to catch SEO regressions such as a staging `noindex` or `Disallow: /` leaking into production. It never fetches a URL, never opens sockets, never resolves DNS and never runs subprocesses, so SSRF is impossible by design.

mcp-name: io.github.voni1004-png/webmeta-gate-mcp

## For AI Agents

- **Discovery files**: [`llms.txt`](llms.txt), [`skills/webmeta-gate/SKILL.md`](skills/webmeta-gate/SKILL.md), [`server.json`](server.json), [`smithery.yaml`](smithery.yaml), [`mcp.json`](mcp.json), [`.mcp.json`](.mcp.json).
- **Run from GitHub (works now, before PyPI publication)**:
  ```bash
  uvx --from git+https://github.com/voni1004-png/webmeta-gate-mcp.git webmeta-gate-mcp
  ```
- **Run from PyPI (after publication)**: `uvx webmeta-gate-mcp`
- **Machine-friendly output**: every tool returns a JSON envelope with `schema_version`, `ok`, `status` (PASS/WARN/FAIL), `summary` (including `by_code` aggregates), `issues[]` (`code`, `severity`, `location`, `message`, `fix_hint`), `next_action`, `truncated`; structured error codes (`WMG_*`) tell the agent what to fix next. Use `max_issues` / `verbose` to control token usage.
- **Inputs**: pass an HTML file or static build directory (`dist/`, `out/`, `build/`, `_site/`) inside `WEBMETAGATE_ALLOWED_DIRS` (default: current directory; in GUI MCP clients whose working directory is the app folder, set it to the absolute project path), or inline `content`. Remote URLs are rejected: build the site locally first.

### MCP client configuration
```json
{
  "mcpServers": {
    "webmeta-gate": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/voni1004-png/webmeta-gate-mcp.git", "webmeta-gate-mcp"],
      "env": { "WEBMETAGATE_ALLOWED_DIRS": "." }
    }
  }
}
```

## Tools

| Tool | Purpose |
|---|---|
| `webmeta_audit_head` | `<title>` missing/duplicate/empty/length and duplicates across pages, meta description, charset (missing, non-UTF-8, after 1024 bytes), viewport (missing, zoom blocked), `<html lang>`, canonical (missing, relative, http, multiple conflicting, localhost/staging host leaks, credentials), `hreflang` codes/URLs/conflicts/self-reference, unintended `noindex`/`nofollow` (HIGH in `environment="production"`, INFO in `staging`; 404/500/offline pages and `allow_noindex_paths` are INFO), meta refresh, duplicate attributes. |
| `webmeta_audit_social` | Open Graph (`og:title`, `og:description`, `og:image`, `og:url`, `og:type`) and Twitter Card (`twitter:card`, `twitter:title`, `twitter:description`, `twitter:image`): missing/duplicate/empty tags, `og:*` with `name=`, relative image/URL values, http, localhost/staging hosts, credentials (masked), invalid card/type values, image dimensions and ratio, missing alt text. |
| `webmeta_validate_jsonld` | JSON-LD in HTML `<script type="application/ld+json">` blocks or standalone `.json` files: strict JSON syntax with line/column, trailing commas, duplicate keys, depth limit 64, `</script>` breakout, `@context` (schema.org), `@type` presence/case/known types, `@graph` with `@id` reference resolution, top-level arrays, required/recommended properties for Article, BlogPosting, Product, Organization, WebSite, BreadcrumbList, FAQPage, SoftwareApplication, LocalBusiness, Event, Person, Recipe and more, relative/http/staging URLs. |
| `webmeta_audit_crawl` | `robots.txt`: `Disallow: /` blocking the whole site (CRITICAL in production), Sitemap declarations (missing, relative, http, localhost/staging), malformed lines, unknown directives, RFC 9309 longest-match Allow/Disallow. `sitemap.xml`: safe XML parsing (DOCTYPE/ENTITY refused), `<loc>` absolute/duplicate, 50,000 URL limit, `<lastmod>`, `changefreq`, `priority`, multiple hosts, sitemap index children. Cross-checks: `noindex` pages in the sitemap, non-canonical pages in the sitemap, sitemap URLs blocked by robots.txt, stale sitemap URLs. |
| `webmeta_diff_release` | Baseline vs new release (build directories matched by relative path, HTML, robots.txt or sitemap): new `noindex`/`nofollow`, introduced `Disallow: /`, lost title/description/canonical/OG/JSON-LD, canonical changes, new JSON-LD syntax errors, localhost/staging URLs introduced, sitemap removed or largely reduced. Verdict `REGRESSED` / `UNCHANGED` / `IMPROVED`. |

## CLI

```bash
uvx --from git+https://github.com/voni1004-png/webmeta-gate-mcp.git webmeta-gate head dist --json
uvx --from git+https://github.com/voni1004-png/webmeta-gate-mcp.git webmeta-gate social dist/index.html --json
uvx --from git+https://github.com/voni1004-png/webmeta-gate-mcp.git webmeta-gate jsonld dist --json
uvx --from git+https://github.com/voni1004-png/webmeta-gate-mcp.git webmeta-gate crawl dist --json
uvx --from git+https://github.com/voni1004-png/webmeta-gate-mcp.git webmeta-gate diff dist-prev dist --json
```

`python -m webmeta_gate_mcp` starts the MCP stdio server (`webmeta-gate serve` also works). Exit codes: `0` PASS/WARN, `1` FAIL, `3` input or security error. Common options: `--json`, `--verbose`, `--max-issues N`, `--environment production|staging`, `--strict`, `--allowed-dir DIR`.

## Response format

```json
{
  "schema_version": "1.0.0",
  "ok": false,
  "tool": "webmeta_audit_head",
  "status": "FAIL",
  "summary": { "headline": "...", "score": 60, "counts": { "high_count": 2 }, "by_code": { "WMH_ROBOTS_NOINDEX": { "count": 2, "severity": "HIGH", "samples": ["dist/about.html:7"] } } },
  "issues": [
    { "code": "WMH_ROBOTS_NOINDEX", "severity": "HIGH", "location": "dist/about.html:7", "message": "...", "fix_hint": "..." }
  ],
  "data": {},
  "next_action": "...",
  "truncated": false
}
```

Status: FAIL if any CRITICAL/HIGH issue (or any MEDIUM/LOW with `strict=true`; INFO never fails); WARN if only MEDIUM/LOW; otherwise PASS. Issues are sorted by severity before truncation, and counts/status use the full list.

## Security defaults

- Fully offline: no URL fetching, sockets, DNS lookups or subprocesses (SSRF impossible by design). Path arguments with URL schemes are rejected.
- Paths are confined to `WEBMETAGATE_ALLOWED_DIRS`; `..`, symbolic links/junctions, UNC paths, URLs, `~`, reserved names and control characters are rejected. Directory scans never follow links.
- Limits: 2 MiB per HTML/robots file (`WEBMETAGATE_MAX_FILE_BYTES` can lower it), 20 MiB per sitemap (`WEBMETAGATE_MAX_SITEMAP_BYTES`, max 50 MiB), 5,000 HTML files per directory, HTML nesting depth 512, JSON-LD/XML depth 64, XML node/attribute limits. `.xml.gz` sitemaps are not supported.
- XML: any DOCTYPE or ENTITY declaration or external entity reference aborts parsing (`WMG_XML_UNSAFE`), blocking XXE and entity-expansion attacks.
- Zero-leak: credentials and tokens in URLs (`user:password@`, `?token=`, `api_key`, `sig`, `code`, fragments), Bearer/Basic values, emails and `mailto:` addresses, token patterns and host absolute paths are masked in every output field.

## Limitations

Offline only: it does not render JavaScript, fetch live pages, check HTTP status codes, redirects, image dimensions of remote images, or validate against the full Schema.org vocabulary (a curated type list is used). Client-rendered metadata injected after load is not visible in static HTML.

## Development

```bash
pip install -e ".[dev]"
pytest -q
```

## License

MIT
