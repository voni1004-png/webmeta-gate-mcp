---
name: webmeta-gate
description: Audit local static build outputs for SEO head metadata, Open Graph/Twitter Card tags, Schema.org JSON-LD, robots.txt and sitemap.xml problems, and compare releases for SEO regressions, using the webmeta-gate-mcp MCP server or CLI. Never fetches URLs.
---

# webmeta-gate skill

Use this skill after building a static site (Next.js export, Astro, Vite, Hugo, Eleventy, Jekyll) or editing HTML templates, and before deploying to production.

## Start the server
```
uvx --from git+https://github.com/voni1004-png/webmeta-gate-mcp.git webmeta-gate-mcp
```
Set `WEBMETAGATE_ALLOWED_DIRS` to the project directory if it is not the working directory.

## Tools
| Tool | Use when |
|---|---|
| `webmeta_audit_head` | Check title, description, charset, viewport, lang, canonical, hreflang, unintended noindex/nofollow |
| `webmeta_audit_social` | Check Open Graph and Twitter Card tags, relative or staging image URLs, card types |
| `webmeta_validate_jsonld` | Validate Schema.org JSON-LD syntax, @context, @type and required properties |
| `webmeta_audit_crawl` | Check robots.txt (Disallow: / accidents, Sitemap declarations) and sitemap.xml, and noindex/sitemap contradictions |
| `webmeta_diff_release` | Compare the previous build with the new one for SEO regressions |

## Workflow
1. Build the site locally (for example `dist/` or `out/`).
2. Call `webmeta_audit_head` on the output directory.
3. Call `webmeta_audit_social` and `webmeta_validate_jsonld`.
4. Call `webmeta_audit_crawl` on the output directory.
5. If a previous build exists, call `webmeta_diff_release` with it as base.
6. Fix HIGH/CRITICAL findings, then repeat. Use `environment="staging"` only for staging builds.

## Reading results
- `status`: PASS / WARN / FAIL. `ok=false` with `error` means an input or security error.
- `issues[]` sorted by severity; default max 20, use `verbose=true` for up to 200. `summary.by_code` aggregates repeated findings across pages.
- Credentials and tokens in URLs are always masked.
- `next_action` suggests the next step.

## CLI
```
uvx --from git+https://github.com/voni1004-png/webmeta-gate-mcp.git webmeta-gate crawl dist --json
uvx --from git+https://github.com/voni1004-png/webmeta-gate-mcp.git webmeta-gate diff dist-prev dist --json
```
