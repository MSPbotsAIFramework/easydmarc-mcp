"""Review rules for the generated read tools and the hand-written writes. Offline: httpx.AsyncClient.send is replaced."""
import json

import httpx
import pytest
from starlette.testclient import TestClient

from easydmarc_mcp.__main__ import _build_http_app
from easydmarc_mcp.config import Settings
from easydmarc_mcp.server import create_mcp_server
from easydmarc_mcp.tools import explicit, generated as G
from easydmarc_mcp.tools.generated_ops import OPS

OPEN = {explicit.HEADER: "1"}
CREDS = {"X-EasyDMARC-Client-Id": "id", "X-EasyDMARC-Client-Secret": "secret"}
READS = [o for o in OPS if o["cls"] == "read"]
DEMOTED = ["easydmarc_list_plans", "easydmarc_get_current_partner", "easydmarc_list_subscriptions",
           "easydmarc_list_invoices", "easydmarc_get_invoice"]


@pytest.fixture
def rpc(monkeypatch):
    state = {"respond": lambda req: httpx.Response(200, json={"items": []}), "sent": []}

    async def send(client, request, **kw):
        if request.url.path.endswith("/auth/token"):
            return httpx.Response(200, json={"access_token": "T"}, request=request)
        state["sent"].append(request)
        resp = state["respond"](request)
        resp.request = request
        return resp

    monkeypatch.setattr(httpx.AsyncClient, "send", send)
    settings = Settings()
    app = _build_http_app(create_mcp_server(settings, check_grant=explicit.opened), settings)
    with TestClient(app) as client:
        def call(method, params=None, headers=None):
            r = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}},
                            headers={"Accept": "application/json, text/event-stream", **CREDS, **(headers or {})})
            assert r.status_code == 200, r.text
            return r.json()["result"]

        call.state = state
        yield call


def _tool(rpc, name, args=None, headers=None):
    res = rpc("tools/call", {"name": name, "arguments": args or {}}, headers)
    return json.loads(res["content"][0]["text"])


def test_all_classes_registered_only_behind_the_header(rpc):
    plain = {t["name"] for t in rpc("tools/list")["tools"]}
    opened = {t["name"]: t for t in rpc("tools/list", headers=OPEN)["tools"]}
    new = set(opened) - plain
    assert new == {o["name"] for o in OPS} and len(new) == 97
    assert {o["cls"] for o in OPS} == {"read", "restricted_read", "write", "high_risk"}
    assert all(opened[n]["_meta"]["requiresExplicitGrant"] is True for n in new)
    for o in OPS:
        a = opened[o["name"]]["annotations"]
        assert a["readOnlyHint"] is (o["cls"] in ("read", "restricted_read")), o["name"]
        if o["cls"] == "high_risk" or o["method"] == "DELETE":
            assert a["destructiveHint"] is True, o["name"]
        assert "confirm" not in opened[o["name"]]["inputSchema"].get("properties", {}), o["name"]


@pytest.mark.parametrize("name", DEMOTED)
def test_sensitive_read_is_refused_without_header(rpc, name):
    got = rpc("tools/call", {"name": name, "arguments": {}})
    miss = rpc("tools/call", {"name": "easydmarc_no_such_tool", "arguments": {}})
    assert got["isError"] and got["content"][0]["text"].replace(name, "X") == miss["content"][0]["text"].replace("easydmarc_no_such_tool", "X")
    assert not rpc.state["sent"]


SECRET_TOOLS = {"easydmarc_create_webhook", "easydmarc_regenerate_secret", "easydmarc_create_magic_link", "easydmarc_download_eml",
                "easydmarc_download_attachment", "easydmarc_download_all_attachments", "easydmarc_get_invoice_pdf_url"}


def test_secret_tools_say_so_and_only_they_return_it(rpc):
    from easydmarc_mcp.tools import generated_notes as N
    assert set(N.SECRET_OUT) == SECRET_TOOLS
    opened = {t["name"]: t for t in rpc("tools/list", headers=OPEN)["tools"]}
    for n, t in opened.items():
        assert t["description"].startswith("Returns a password / secret in plain text.") is (n in SECRET_TOOLS), n
    body = {"data": {"downloadUrl": "https://s3/x?sig=1", "url": "https://login/x", "secret": "whsec_1", "name": "w"}}
    assert "whsec_1" in G.render(body, allow=G.SECRET_OUT["easydmarc_regenerate_secret"])
    assert "https://login/x" in G.render(body, allow=G.SECRET_OUT["easydmarc_create_magic_link"])
    out = G.render(body)
    assert "whsec_1" not in out and "https://" not in out
    rpc.state["respond"] = lambda req: httpx.Response(200, json={"objectId": "w", "secret": "whsec_1"})
    r = _tool(rpc, "easydmarc_regenerate_secret", {"id": "w"}, OPEN)
    assert r["secret"] == "whsec_1"
    r = _tool(rpc, "easydmarc_get_webhook_by_object_id", {"id": "w"}, OPEN)
    assert "secret" not in r and "whsec_1" not in json.dumps(r)


def test_secret_tool_string_is_not_cut_but_normal_tool_is(rpc):
    tok = "T" * 2500
    rpc.state["respond"] = lambda req: httpx.Response(200, json={"objectId": "w", "secret": tok})
    assert _tool(rpc, "easydmarc_regenerate_secret", {"id": "w"}, OPEN)["secret"] == tok
    rpc.state["respond"] = lambda req: httpx.Response(200, json={"objectId": "w", "name": "N" * 2500})
    got = _tool(rpc, "easydmarc_get_webhook_by_object_id", {"id": "w"}, OPEN)
    assert len(got["name"]) == G.MAX_STR + 1
    big = G.render({"secret": "T" * 30000}, allow=frozenset({"secret"}), cap=False)
    assert json.loads(big)["truncated"] and "size limit" in big


def test_read_posts_are_retried_like_reads(rpc):
    rpc.state["respond"] = lambda req: httpx.Response(503, json={"message": "x"})
    _tool(rpc, "easydmarc_search_domains", {"body": {"q": 1}}, OPEN)
    assert len(rpc.state["sent"]) > 1


def test_gated_read_is_refused_without_header_and_sends_nothing(rpc):
    got = rpc("tools/call", {"name": "easydmarc_list_workspaces", "arguments": {"organization_id": "o"}})
    assert got["isError"] and "Unknown tool" in got["content"][0]["text"]
    assert not rpc.state["sent"]


def test_header_tool_list_is_under_1mb(rpc):
    assert len(json.dumps(rpc("tools/list", headers=OPEN)).encode()) < 1_000_000


def test_untested_mark_and_clean_descriptions(rpc):
    for t in rpc("tools/list", headers=OPEN)["tools"]:
        if (t.get("_meta") or {}).get("requiresExplicitGrant"):
            assert "[not yet tested with a live account]" in t["description"], t["name"]
            assert "<br" not in t["description"] and "Use this to return" not in t["description"]


def test_member_count_and_other_counts_cannot_be_asked_for():
    ws = next(o for o in READS if o["name"] == "easydmarc_list_workspaces")
    assert "include_member_count" not in {p["py"] for p in ws["params"]}
    for o in READS:
        for p in o["params"]:
            assert not p["wire"].lower().startswith(("includemember", "showcount", "withtotal")), (o["name"], p["wire"])


def test_withheld_fields_never_returned():
    data = {"items": [{"id": "w1", "name": "ws", "memberCount": 3, "members": [{"email": "a@b.c"}],
                       "ownerEmail": "a@b.c", "phone": "1", "apiKey": "k", "billingContact": {"x": 1},
                       "price": 9, "url": "https://x", "downloadUrl": "https://x",
                       "customFields": [{"name": "Pin", "value": "1"}], "createdAt": "t",
                       "fields": [{"name": "password", "value": "hunter2"}], "tax": 1,
                       "syntax": "ok", "domain": "example.com"}]}
    out = G.render(data)
    for leaked in ("a@b.c", "hunter2", "memberCount", "apiKey", "price", "https://x", "billing", "customFields"):
        assert leaked not in out, leaked
    item = json.loads(out)["items"][0]
    assert item["id"] == "w1" and item["syntax"] == "ok" and item["domain"] == "example.com" and item["createdAt"] == "t"


def test_page_size_capped_and_next_page_hint(rpc):
    r = _tool(rpc, "easydmarc_list_workspaces", {"organization_id": "o", "page_size": 51}, OPEN)
    assert r["error"]["code"] == "invalid_argument" and "50" in r["error"]["message"]
    assert not rpc.state["sent"]
    rpc.state["respond"] = lambda req: httpx.Response(200, json={"items": [{"id": i} for i in range(120)]})
    r = _tool(rpc, "easydmarc_list_workspaces", {"organization_id": "o", "page": 2, "page_size": 50}, OPEN)
    assert "page=3" in r["note"] and "result" not in r
    assert rpc.state["sent"][-1].url.params["pageSize"] == "50"


# --- old write tools: sent once, never redirected, honest about the outcome ---

CREATE = ("easydmarc_create_domain", {"organization_id": "o", "domain": "example.com"})
DELETE = ("easydmarc_delete_domain", {"organization_id": "o", "domain": "example.com", "confirm": True})
UPDATE = ("easydmarc_update_domain", {"domain": "example.com", "type": "parked"})


@pytest.mark.parametrize("tool", [CREATE, DELETE, UPDATE])
@pytest.mark.parametrize("status", [500, 502, 503, 504, 408])
def test_write_sent_once_and_5xx_is_ambiguous(rpc, tool, status):
    rpc.state["respond"] = lambda req: httpx.Response(status, json={"message": "boom"})
    r = _tool(rpc, *tool)
    assert len(rpc.state["sent"]) == 1
    assert "may have executed" in r["error"]["message"] and "check" in r["error"]["message"]
    assert r["error"]["retryable"] is False


@pytest.mark.parametrize("tool", [CREATE, DELETE, UPDATE])
def test_write_redirect_not_followed(rpc, tool):
    rpc.state["respond"] = lambda req: httpx.Response(302, headers={"location": "https://other.example/x"})
    r = _tool(rpc, *tool)
    assert len(rpc.state["sent"]) == 1
    assert "may have executed" in r["error"]["message"] and r["error"]["retryable"] is False


@pytest.mark.parametrize("tool", [CREATE, DELETE, UPDATE])
def test_write_429_not_executed_and_retryable(rpc, tool):
    rpc.state["respond"] = lambda req: httpx.Response(429, headers={"Retry-After": "1"}, json={"message": "slow down"})
    r = _tool(rpc, *tool)
    assert len(rpc.state["sent"]) == 1
    assert r["error"]["retryable"] is True and r["error"]["code"] == "rate_limited"
    assert "Not executed" in r["error"]["message"] and "Retry later" in r["error"]["message"]


@pytest.mark.parametrize("tool", [CREATE, DELETE, UPDATE])
@pytest.mark.parametrize("status", [400, 403, 404, 409, 422])
def test_write_4xx_shows_vendor_reason(rpc, tool, status):
    rpc.state["respond"] = lambda req: httpx.Response(status, json={"message": "Bad thing", "details": [
        {"property": "domain", "messages": ["is taken"]}]})
    r = _tool(rpc, *tool)
    assert "Bad thing" in r["error"]["message"] and "domain: is taken" in r["error"]["message"]
    assert "may have executed" not in r["error"]["message"] and r["error"]["retryable"] is False


@pytest.mark.parametrize("tool", [CREATE, UPDATE])
def test_write_empty_200_is_ambiguous(rpc, tool):
    rpc.state["respond"] = lambda req: httpx.Response(200)
    assert "may have executed" in _tool(rpc, *tool)["error"]["message"]


def test_write_success_returned_and_204_is_done(rpc):
    rpc.state["respond"] = lambda req: httpx.Response(201, json={"id": "d1"})
    assert _tool(rpc, *CREATE) == {"id": "d1"}
    rpc.state["respond"] = lambda req: httpx.Response(204)
    assert not (_tool(rpc, *DELETE) or {}).get("error")


@pytest.mark.parametrize("tool", [CREATE, DELETE, UPDATE])
def test_write_network_error_is_ambiguous(monkeypatch, rpc, tool):
    async def boom(client, request, **kw):
        if request.url.path.endswith("/auth/token"):
            return httpx.Response(200, json={"access_token": "T"}, request=request)
        rpc.state["sent"].append(request)
        raise httpx.ReadTimeout("slow", request=request)

    monkeypatch.setattr(httpx.AsyncClient, "send", boom)
    r = _tool(rpc, *tool)
    assert len(rpc.state["sent"]) == 1
    assert "may have executed" in r["error"]["message"] and r["error"]["retryable"] is False


def test_write_not_sent_when_token_exchange_fails(monkeypatch, rpc):
    async def deny(client, request, **kw):
        rpc.state["sent"].append(request)
        return httpx.Response(401, json={"message": "bad credentials"}, request=request)

    monkeypatch.setattr(httpx.AsyncClient, "send", deny)
    r = _tool(rpc, *CREATE)
    assert "bad credentials" in r["error"]["message"] and "may have executed" not in r["error"]["message"]
    assert all(q.url.path.endswith("/auth/token") for q in rpc.state["sent"])


def test_token_exchange_failure_with_empty_body_says_not_sent_retry_later(monkeypatch, rpc, nosleep):
    async def deny(client, request, **kw):
        rpc.state["sent"].append(request)
        return httpx.Response(403, request=request)

    monkeypatch.setattr(httpx.AsyncClient, "send", deny)
    r = _tool(rpc, *CREATE)
    m = r["error"]["message"]
    assert "not sent" in m and "retry later" in m and "may have executed" not in m
    assert all(q.url.path.endswith("/auth/token") for q in rpc.state["sent"])


def test_get_still_retries_and_follows_redirects(rpc):
    seq = iter([httpx.Response(503), httpx.Response(200, json={"id": "d"})])
    rpc.state["respond"] = lambda req: next(seq)
    r = _tool(rpc, "easydmarc_get_domain", {"organization_id": "o", "domain": "example.com"})
    assert len(rpc.state["sent"]) == 2 and "error" not in r


# --- reads sent as POST by the old tools keep the trunk read handling ---

OLD_POST_READS = [
    ("easydmarc_get_domains_overview", {"organization_id": "o", "start_date": "2024-01-01", "end_date": "2024-01-31"}, "/v1/domains/overview"),
    ("easydmarc_lookup_spf", {"domain": "example.com"}, "/v1/dns-lookup/spf"),
    ("easydmarc_lookup_spf_result", {"domain": "example.com"}, "/v1/dns-lookup/spf/lookup-result"),
]


def _rua_reads():
    import inspect
    from easydmarc_mcp.tools import reports
    src = inspect.getsource(reports)
    return [p for p in ("reports", "auth-pass-rates", "volume", "volume-history") if f'"/v1/dmarc/rua/{p}"' in src]


def _old_read_tools(rpc):
    names = {t["name"]: t for t in rpc("tools/list")["tools"]}
    return names


@pytest.fixture
def nosleep(monkeypatch):
    import asyncio
    async def _s(_):
        return None
    monkeypatch.setattr(asyncio, "sleep", _s)


def _client():
    from easydmarc_mcp.api_client import EasyDMARCClient
    return EasyDMARCClient("id", "secret", "https://api.example.test")


def _patch_send(monkeypatch, respond, sent):
    async def send(client, request, **kw):
        if request.url.path.endswith("/auth/token"):
            return httpx.Response(200, json={"access_token": "T"}, request=request)
        request.follow = kw.get("follow_redirects")
        sent.append(request)
        resp = respond(request)
        resp.request = request
        return resp
    monkeypatch.setattr(httpx.AsyncClient, "send", send)


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["/v1/domains/overview", "/v1/dns-lookup/spf", "/v1/dns-lookup/spf/lookup-result",
                                  "/v1/dmarc/rua/reports", "/v1/dmarc/rua/auth-pass-rates", "/v1/dmarc/rua/volume",
                                  "/v1/dmarc/rua/volume-history"])
async def test_post_read_retries_follows_redirect_and_empty_is_null(monkeypatch, nosleep, path):
    c, sent = _client(), []
    seq = iter([httpx.Response(503), httpx.Response(429), httpx.Response(200, json={"ok": 1})])
    _patch_send(monkeypatch, lambda r: next(seq), sent)
    assert await c.post(path, json_body={}) == {"ok": 1}
    assert len(sent) == 3
    sent.clear()
    _patch_send(monkeypatch, lambda r: httpx.Response(200), sent)
    assert await c.post(path, json_body={}) is None
    sent.clear()
    sent.clear()
    _patch_send(monkeypatch, lambda r: httpx.Response(200, json={"ok": 2}), sent)
    await c.post(path, json_body={})
    assert sent[-1].follow is True  # redirects are followed, as on trunk
    # a POST that is not one of those reads is a write: once, no redirect, empty answer is an error
    sent.clear()
    _patch_send(monkeypatch, lambda r: httpx.Response(200), sent)
    from easydmarc_mcp.api_client import EasyDMARCError
    with pytest.raises(EasyDMARCError):
        await c.post("/v1/domains", json_body={})
    assert sent[-1].follow is False and len(sent) == 1


@pytest.mark.parametrize("name,args,path", OLD_POST_READS)
def test_old_post_read_tool_retries_and_empty_is_null(rpc, nosleep, name, args, path):
    seq = iter([httpx.Response(503), httpx.Response(200, json={"a": 1})])
    rpc.state["respond"] = lambda req: next(seq)
    r = _tool(rpc, name, args)
    assert len(rpc.state["sent"]) == 2 and "error" not in r and rpc.state["sent"][-1].url.path == path
    rpc.state["sent"].clear()
    rpc.state["respond"] = lambda req: httpx.Response(200)
    r = _tool(rpc, name, args)
    assert len(rpc.state["sent"]) == 1 and "error" not in str(r) and "may have executed" not in str(r)


# --- withheld-key pattern: real (lower-cased, not de-camel-cased) key shapes ---

LEAKS = ["externalLink", "inviteLink", "reportLink", "domainCount", "numberOfDomains", "downloadUri", "signedUri",
         "redirectUri", "hourlyRate", "monthlyFee", "fee", "mrr", "arr", "authorization", "bearer", "jwt", "cookie",
         "sessionId", "otp", "customFieldValues", "userDefinedFields", "external_link", "domain_count", "session_id",
         "custom_field_values", "partnerUrl",
         "command", "commandLine", "script", "output", "log", "logs", "trace", "request_body", "requestBody",
         "automation_params", "automationParams", "connection_string", "connectionString", "published_id", "publishedId",
         "report_access", "reportAccess", "comments", "comment", "message", "content", "text", "remarks", "memo",
         "details", "instructions", "owner", "contact", "users", "createdBy", "created_by", "updated-by", "request-body",
         "connection-string", "Message", "stdout"]
KEPT = ["id", "name", "domain", "createdAt", "account", "accountId", "cost_centre", "currency", "feedback", "status",
        "syntax", "dmarcPolicy", "footprint", "carrier",
        "record", "records", "value", "txt", "rdata", "ttl", "type", "context", "textual", "catalog", "format",
        "description_of_nothing_x", "dialog", "coffee", "subscriptionId", "transcriptId", "contextId", "scoreboard", "feed", "recordType", "recordValue"]


TERMS = ["script output", "stack trace", "error message", "failure details", "text body", "credit card", "sales tax",
         "setup fee", "std out", "std err", "command line", "first name", "last name", "custom attributes", "subject",
         "script", "output", "stdout", "stderr", "trace", "message", "details", "body", "content", "text", "log",
         "command", "fee", "tax", "card", "password", "api key", "email", "phone", "custom field", "request body",
         "connection string", "created by", "session id", "monthly fee", "hourly rate", "number of domains"]


def _variants(term):
    w = term.split()
    cap = [x.capitalize() for x in w]
    return {"_".join(w), "-".join(w), " ".join(w), "".join(w), w[0] + "".join(cap[1:]), "".join(cap),
            "_".join(w).upper(), "-".join(w).upper(), " ".join(w).upper(), "".join(w).upper(), " ".join(cap)}


ALL_VARIANTS = sorted({v for t in TERMS for v in _variants(t)})


@pytest.mark.parametrize("key", ALL_VARIANTS)
def test_every_term_every_shape_dropped_top_level_and_nested(key):
    for data in ({key: "SECRET", "id": 1}, {"items": [{"id": 1, "x": {key: "SECRET"}}]}, {"l": [[{key: "SECRET"}]]}):
        assert "SECRET" not in G.render(data), key


@pytest.mark.parametrize("key", LEAKS)
def test_withheld_key_variants_dropped(key):
    for data in ({key: "SECRET"}, {"items": [{"id": 1, "x": {key: "SECRET"}}]}, {"l": [[{key: "SECRET"}]]}):
        assert "SECRET" not in G.render(data), key


def test_withheld_name_value_pairs_and_keep_list():
    out = G.render({"fields": [{"name": "Session Id", "value": "SECRET"}, {"name": "otp", "value": "SECRET"},
                               {"name": "domain", "value": "example.com"}]})
    assert "SECRET" not in out and "example.com" in out
    kept = json.loads(G.render({k: "v" for k in KEPT}))
    assert set(kept) == set(KEPT)


# --- list_workspaces sort values ---

@pytest.mark.parametrize("args", [{"sort_by": "memberCount"}, {"sort_by": "members"}, {"order": "memberCount"}, {"order": "sideways"}])
def test_workspace_sort_rejects_other_values(rpc, args):
    r = rpc("tools/call", {"name": "easydmarc_list_workspaces", "arguments": {"organization_id": "o", **args}}, OPEN)
    assert r["isError"] and not rpc.state["sent"]


@pytest.mark.parametrize("args", [{"sort_by": "name"}, {"sort_by": "createdAt", "order": "DESC"}])
def test_workspace_sort_accepts_enum(rpc, args):
    r = _tool(rpc, "easydmarc_list_workspaces", {"organization_id": "o", **args}, OPEN)
    assert "error" not in r and len(rpc.state["sent"]) == 1


# --- truncation hints ---

def test_page_hint_detects_spaced_truncated_marker_and_char_cut(rpc):
    rpc.state["respond"] = lambda req: httpx.Response(200, json={"items": [{"id": i, "name": "x" * 900} for i in range(50)]})
    r = _tool(rpc, "easydmarc_list_workspaces", {"organization_id": "o", "page": 1}, OPEN)
    assert r["truncated"] is True and "page=2" in r["note"]


def test_no_page_tool_gets_narrowing_hint(rpc):
    from easydmarc_mcp.server import _page_hint
    op = next(o for o in READS if not any(p["py"] == "page" for p in o["params"]))
    out = json.loads(_page_hint(op, {}, [{"id": i} for i in range(80)]))
    assert "no paging" in out["note"] and "Narrow" in out["note"] and "page=" not in out["note"]
    assert _page_hint(op, {}, [{"id": 1}]) is None


def test_non_json_200_to_a_write_is_unknown(rpc):
    rpc.state["respond"] = lambda req: httpx.Response(200, text="<html>gateway</html>")
    for tool in (CREATE, ("easydmarc_create_workspace", {"organization_id": "o", "body": {"name": "w"}})):
        r = _tool(rpc, *tool, headers=OPEN)
        assert "may have executed" in json.dumps(r) or "may already have been carried out" in json.dumps(r)
        assert r["error"]["retryable"] is False


def test_next_page_hint_when_vendor_reports_more_pages(rpc):
    rpc.state["respond"] = lambda req: httpx.Response(200, json={"data": [{"id": 1}], "totalCount": 120, "currentPage": 1, "totalPages": 6})
    r = _tool(rpc, "easydmarc_get_audit_logs", {"organization_id": "o"}, OPEN)
    assert "page=2" in r["note"]


def test_audit_filters_cannot_probe_withheld_values():
    for n in ("easydmarc_get_audit_logs", "easydmarc_export_audit_logs"):
        assert not {"user_emails", "search"} & {p["py"] for o in OPS if o["name"] == n for p in o["params"]}
    out = G.render({"actor": {"id": "u", "fullName": "J D", "avatar": "x"}, "addressLine": "1 St", "addressZip": "1"})
    assert out == '{"actor":{"id":"u"}}'
