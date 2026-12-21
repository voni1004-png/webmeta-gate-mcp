# webmeta-gate-mcp

[![Glama](https://glama.ai/mcp/servers/voni1004-png/webmeta-gate-mcp/badges/score.svg)](https://glama.ai/mcp/servers/voni1004-png/webmeta-gate-mcp)

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-voni1004-png-webmeta-gate-mcp-448424d5/badge.svg)](https://www.tensorblock.co/mcp/servers/github-voni1004-png-webmeta-gate-mcp-448424d5)

로컬 정적 빌드 산출물의 **SEO·소셜 메타데이터**를 검사하는 오프라인 MCP 서버 겸 CLI입니다. HTML `<head>` 메타, Open Graph·Twitter/X 카드, Schema.org JSON-LD, `robots.txt`·`sitemap.xml`(사이트맵 인덱스 포함)을 감사하고, `noindex`·canonical·robots·sitemap 사이의 모순을 교차 검사하며, 이전 릴리스와 비교해 스테이징 `noindex`나 `Disallow: /`가 프로덕션에 섞이는 등의 SEO 회귀를 잡아냅니다. URL을 가져오지 않고, 소켓·DNS·서브프로세스를 전혀 사용하지 않아 SSRF가 원천적으로 불가능합니다.

mcp-name: io.github.voni1004-png/webmeta-gate-mcp

## AI 에이전트용

- 탐색 파일: [`llms.txt`](llms.txt), [`skills/webmeta-gate/SKILL.md`](skills/webmeta-gate/SKILL.md), [`server.json`](server.json), [`smithery.yaml`](smithery.yaml), [`mcp.json`](mcp.json), [`.mcp.json`](.mcp.json)
- GitHub에서 바로 실행(PyPI 등록 전에도 동작): `uvx --from git+https://github.com/voni1004-png/webmeta-gate-mcp.git webmeta-gate-mcp`
- 모든 툴은 `schema_version`, `ok`, `status`(PASS/WARN/FAIL), `summary`, `issues[]{code,severity,location,message,fix_hint}`, `next_action`, `truncated` JSON 엔벨로프를 반환합니다.
- 입력은 `WEBMETAGATE_ALLOWED_DIRS`(기본: 현재 디렉터리) 안의 HTML 파일·빌드 디렉터리 또는 인라인 `content`입니다. 원격 URL은 거부됩니다.

### MCP 클라이언트 설정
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

## 툴

| 툴 | 용도 |
|---|---|
| `webmeta_audit_head` | title·description·charset·viewport·lang·canonical·hreflang·의도치 않은 noindex/nofollow 감사 |
| `webmeta_audit_social` | Open Graph·Twitter Card 누락/중복/상대 이미지 URL/스테이징 호스트/카드 타입/이미지 크기 점검 |
| `webmeta_validate_jsonld` | JSON-LD 문법, @context, @type, 주요 타입 필수·권장 필드, URL 점검 |
| `webmeta_audit_crawl` | robots.txt 전체 차단, Sitemap 선언, sitemap.xml 안전 파싱(XXE 차단)·loc·lastmod, noindex-sitemap 모순 |
| `webmeta_diff_release` | 기준선 대비 신규 릴리스의 메타·소셜·JSON-LD·크롤링 회귀 비교 (REGRESSED/UNCHANGED/IMPROVED) |

## CLI

```bash
uvx --from git+https://github.com/voni1004-png/webmeta-gate-mcp.git webmeta-gate head dist --json
uvx --from git+https://github.com/voni1004-png/webmeta-gate-mcp.git webmeta-gate crawl dist --json
uvx --from git+https://github.com/voni1004-png/webmeta-gate-mcp.git webmeta-gate diff dist-prev dist --json
```

`python -m webmeta_gate_mcp`는 MCP stdio 서버를 시작합니다. 종료 코드: `0` PASS/WARN, `1` FAIL, `3` 입력·보안 오류.

## 보안 기본값

- 완전 오프라인: URL fetch·소켓·DNS·서브프로세스 0.
- 경로는 `WEBMETAGATE_ALLOWED_DIRS`로 제한하며 `..`, 심볼릭 링크/정션, UNC, URL, `~`를 거부합니다.
- XML의 DOCTYPE/ENTITY 선언·외부 엔티티 참조는 파싱을 즉시 중단합니다(XXE·엔티티 증폭 차단).
- URL 속 인증정보·토큰, 이메일, 호스트 절대경로는 모든 출력에서 마스킹됩니다.

## 한계

JavaScript 렌더링, 라이브 페이지·HTTP 상태·리다이렉트 확인은 하지 않으며, Schema.org 전체 어휘 대신 주요 타입 목록을 사용합니다.

## 라이선스

MIT
