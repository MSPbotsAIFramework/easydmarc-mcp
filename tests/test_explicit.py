# Copyright 2026 MSPbots.ai
# SPDX-License-Identifier: Apache-2.0
"""Generated tools ship switched off: listed and run only for requests that carry the explicit header.

Everything is offline: httpx.AsyncClient.send is replaced, nothing reaches EasyDMARC.
"""
import httpx
import pytest
from starlette.testclient import TestClient

from easydmarc_mcp import __main__ as entry
from easydmarc_mcp.__main__ import _build_http_app
from easydmarc_mcp.config import Settings
from easydmarc_mcp.server import create_mcp_server
from easydmarc_mcp.tools import explicit
from easydmarc_mcp.tools.generated_ops import OPS

OPEN = {explicit.HEADER: "1"}
CREDS = {"X-EasyDMARC-Client-Id": "id", "X-EasyDMARC-Client-Secret": "secret"}


@pytest.fixture
def rpc(monkeypatch):
    sent = []

    async def send(client, request, **kw):
        sent.append(request)
        if request.url.path.endswith("/auth/token"):
            return httpx.Response(200, json={"access_token": "T"}, request=request)
        return httpx.Response(200, json={"data": [], "items": []}, request=request)

    monkeypatch.setattr(httpx.AsyncClient, "send", send)
    settings = Settings()
    app = _build_http_app(create_mcp_server(settings, check_grant=explicit.opened), settings)
    with TestClient(app) as client:

        def call(method, params=None, headers=None):
            r = client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}},
                headers={"Accept": "application/json, text/event-stream", **CREDS, **(headers or {})},
            )
            assert r.status_code == 200, r.text
            return r.json()["result"]

        call.sent = sent
        yield call


def tools(result):
    return {t["name"]: t for t in result["tools"]}


def _served(cls):
    return [op["name"] for op in OPS if op["cls"] == cls]


def test_listed_only_with_the_header(rpc):
    plain = tools(rpc("tools/list"))
    opened = tools(rpc("tools/list", headers=OPEN))
    original = {t.name for t in __import__("asyncio").run(create_mcp_server(Settings()).list_tools())}
    assert set(plain) == original  # without the header: exactly the tools there were before
    new = set(opened) - set(plain)
    assert new == {o["name"] for o in OPS} and new
    assert all(opened[n]["_meta"][explicit.MARK] is True for n in new)
    assert {n: opened[n] for n in plain} == plain
    assert set(tools(rpc("tools/list"))) == set(plain)


def test_a_new_tool_is_refused_without_the_header(rpc):
    name = _served("read")[0]
    refused = rpc("tools/call", {"name": name, "arguments": {}})
    assert refused["isError"] and "Unknown tool" in refused["content"][0]["text"]
    assert not rpc.sent  # nothing went to the vendor, not even the token exchange


@pytest.mark.parametrize("cls", ["write", "high_risk", "restricted_read"])
def test_the_header_opens_every_class_and_nothing_else_is_needed(rpc, cls):
    names = _served(cls)
    assert names
    assert set(names) <= set(tools(rpc("tools/list", headers=OPEN)))
    assert not set(names) & set(tools(rpc("tools/list")))
    for name in names:
        refused = rpc("tools/call", {"name": name, "arguments": {}})
        assert refused["isError"] and "Unknown tool" in refused["content"][0]["text"]
    assert not rpc.sent


def test_production_entry_passes_the_gate(monkeypatch):
    seen = {}

    class Stub:
        def run(self, transport):
            seen["run"] = transport

    def fake(settings, check_grant=None):
        seen["check_grant"] = check_grant
        return Stub()

    monkeypatch.setattr(entry, "create_mcp_server", fake)
    monkeypatch.setattr(entry, "get_settings", lambda: Settings(mcp_transport="stdio"))
    entry.main()
    assert seen["check_grant"] is explicit.opened
