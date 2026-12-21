"""Real MCP stdio client-server end-to-end tests for webmeta-gate-mcp."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from conftest import BAD_HTML, no_leak

TOOLS = ["webmeta_audit_crawl", "webmeta_audit_head", "webmeta_audit_social", "webmeta_diff_release", "webmeta_validate_jsonld"]


def _payload(result) -> dict:
    if getattr(result, "structuredContent", None):
        sc = result.structuredContent
        if isinstance(sc, dict) and "result" in sc and isinstance(sc["result"], str):
            return json.loads(sc["result"])
    return json.loads(result.content[0].text)


def test_mcp_stdio_all_5_tools_e2e(ws: Path) -> None:
    async def _run() -> None:
        env = dict(os.environ)
        env["WEBMETAGATE_ALLOWED_DIRS"] = str(ws)
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
        params = StdioServerParameters(command=sys.executable, args=["-m", "webmeta_gate_mcp"], env=env, cwd=str(ws))
        async with stdio_client(params) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()
                tools = await session.list_tools()
                assert sorted(t.name for t in tools.tools) == TOOLS
                for t in tools.tools:
                    assert t.description and t.inputSchema

                res = _payload(await session.call_tool("webmeta_audit_head", {"path": "good.html"}))
                assert res["status"] == "PASS", res
                for key in ("schema_version", "ok", "status", "summary", "issues", "next_action", "truncated"):
                    assert key in res
                res = _payload(await session.call_tool("webmeta_audit_head", {"path": "bad.html", "verbose": True}))
                assert res["status"] == "FAIL" and "WMH_ROBOTS_NOINDEX" in [i["code"] for i in res["issues"]]
                res = _payload(await session.call_tool("webmeta_audit_social", {"content": BAD_HTML, "verbose": True}))
                assert "WMS_URL_CREDENTIALS" in [i["code"] for i in res["issues"]]
                no_leak(res)
                res = _payload(await session.call_tool("webmeta_validate_jsonld", {"path": "site"}))
                assert res["summary"]["blocks_checked"] == 2
                res = _payload(await session.call_tool("webmeta_validate_jsonld", {"content": {"@context": "https://schema.org", "@type": "Person", "name": "A"}}))
                assert res["summary"]["input_mode"] == "jsonld" and res["status"] == "PASS", res
                res = _payload(await session.call_tool("webmeta_audit_crawl", {"path": "broken"}))
                assert res["status"] == "FAIL"
                res = _payload(await session.call_tool("webmeta_audit_crawl", {"sitemap_path": "xxe.xml"}))
                assert "WMC_XML_UNSAFE" in [i["code"] for i in res["issues"]]
                res = _payload(await session.call_tool("webmeta_audit_crawl", {"path": "site"}))
                assert res["status"] == "PASS", res
                res = _payload(await session.call_tool("webmeta_diff_release", {"base_path": "site", "head_path": "broken"}))
                assert res["summary"]["verdict"] == "REGRESSED"
                res = _payload(await session.call_tool("webmeta_audit_head", {"path": "../good.html"}))
                assert res["ok"] is False and [i["code"] for i in res["issues"]] == ["WMG_PATH_DENIED"]
                res = _payload(await session.call_tool("webmeta_audit_head", {"path": "https://example.com/"}))
                assert res["ok"] is False and [i["code"] for i in res["issues"]] == ["WMG_PATH_INVALID"]

    asyncio.run(_run())


def _cli(ws: Path, *args):
    env = dict(os.environ)
    env["WEBMETAGATE_ALLOWED_DIRS"] = str(ws)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
    return subprocess.run([sys.executable, "-m", "webmeta_gate_mcp.cli", *args], cwd=ws, env=env, capture_output=True, text=True)


def test_cli_exit_codes_and_json(ws: Path) -> None:
    p = _cli(ws, "head", "good.html", "--json")
    assert p.returncode == 0, p.stderr
    assert json.loads(p.stdout)["status"] == "PASS"
    p = _cli(ws, "head", "bad.html", "--json")
    assert p.returncode == 1 and json.loads(p.stdout)["status"] == "FAIL"
    p = _cli(ws, "social", "good.html", "--json")
    assert p.returncode == 0
    p = _cli(ws, "jsonld", "site", "--json")
    assert p.returncode == 0, p.stdout
    p = _cli(ws, "crawl", "site", "--json")
    assert p.returncode == 0, p.stdout
    p = _cli(ws, "crawl", "--robots", "robots.txt", "--sitemap", "xxe.xml", "--json")
    assert p.returncode == 1
    p = _cli(ws, "diff", "site", "broken", "--json")
    assert p.returncode == 1 and json.loads(p.stdout)["summary"]["verdict"] == "REGRESSED"
    p = _cli(ws, "head", "../good.html", "--json")
    assert p.returncode == 3
    p = _cli(ws, "head", "good.html")
    assert p.returncode == 0 and "[PASS]" in p.stdout
    p = _cli(ws, "--version")
    assert "0.1.0" in p.stdout
    p = _cli(ws, "--help")
    assert "crawl" in p.stdout and "diff" in p.stdout
    p = subprocess.run([sys.executable, "-m", "webmeta_gate_mcp.cli", "--version"], capture_output=True, text=True,
                       env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")})
    assert p.returncode == 0
