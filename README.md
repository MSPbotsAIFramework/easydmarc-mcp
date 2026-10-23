# easydmarc-mcp

MCP server for **EasyDMARC** — an email authentication / anti-phishing
platform. EasyDMARC monitors a domain's DMARC/SPF/DKIM/BIMI/MTA-STS/TLS-RPT
DNS setup and aggregates the DMARC reports mailbox providers send back, so
an MSP can see whether a client domain is protected against spoofing and
fix misconfigurations. This server exposes an MVP subset of EasyDMARC's
public partner/MSP-tenant REST API as MCP tools.

<div align="center">

## MSPbots Connector

**The MCP Gateway built for MSPs: visible, controlled, and your data stays where it belongs.**

[**Get started at connect.mspbots.ai →**](https://connect.mspbots.ai)

</div>

---

MSPbots Connector gives your AI clients one MCP URL to reach your entire MSP stack (RMM, PSA, documentation, security, finance), and gives you control over who can call which tool and a record of everything that was called.

**Hosted service: [connect.mspbots.ai](https://connect.mspbots.ai)** · Free to use.

### Why Connector

![MSPbots Connector](https://stgoss.mspbots.ai/files/mcp/mspbots-mcp.png)

| | |
|---|---|
| **Visible** | Every tool call is logged: who, which vendor, when. Usage dashboard, CSV export, SIEM streaming. |
| **Controlled** | Role-based, per-tool allowlist. Deny by default. |
| **Protected** | Credentials encrypted per record. AI clients never see your vendor passwords or tokens. |
| **MSP-native** | Built for the MSP stack only: RMM, PSA, documentation, security, finance. |

### Quick start

1. **Sign up** at [connect.mspbots.ai](https://connect.mspbots.ai).
2. **Connect your vendors.** Pick from 150+ connectors and authorize each one on the vendor's own page, or bring your own API keys. No extra vendor accounts needed.
3. **Set access.** Create roles and decide which tools each role may call. Nothing is allowed until you allow it.
4. **Add your MCP URL to your AI client.** Copy the URL from your Connector dashboard into Claude, ChatGPT, Cursor, VS Code, Gemini, Codex, or any MCP-capable client.
5. **Ask your AI to do real work**, and watch every call appear in the audit log.

### Features

**Unified gateway**
- One MCP URL for all your AI clients
- 150+ connectors across the MSP stack
- Custom MCP servers supported, free
- Authorization happens on each vendor's own page; the AI never sees passwords or tokens
- Bring your own credentials: use the vendor API keys you already have
- Multiple accounts per app; connect once, reuse across AI clients
- Tool search: finds the right action for the task
- One sign-in; vendor credentials are injected behind the scenes and OAuth tokens refresh automatically

**Visibility**
- Audit log for every tool call (who, which vendor, when)
- Usage dashboard: call volume, top vendors, error rate, per-user activity
- Export audit logs to CSV, or stream to Loki, Graylog, or LogScale (SIEM)
- Optional recording of tool arguments and result summaries (off by default, enabled per organization)

**Control**
- Per-role, per-tool allowlist, deny by default
- owner / admin / member roles
- SCIM provisioning with Entra ID, Okta, JumpCloud, and Google Workspace

**Security**
- Credentials encrypted one record at a time (AES-256-GCM, per-record key)
- AI clients authenticate with OAuth 2.1 + PKCE
- Vendor responses are scanned for prompt-injection patterns and returned as structured data. This is one layer of defense, not a guarantee against every attack.
- Static egress IP for customer firewall and API allowlisting

### Pricing

**Free.**

Links: [connect.mspbots.ai](https://connect.mspbots.ai) · [mspbots.ai](https://mspbots.ai)

---

## Overview

- Stateless HTTP service. No credentials are ever persisted — each request
  supplies its own client_id/client_secret via headers, used only to
  exchange for a bearer token for the lifetime of that single request.
- Supports concurrent requests; per-request credential isolation is done
  via Python `contextvars`, not a global/shared client instance.
- Entry points: `POST /mcp` (MCP protocol) and `GET /health` (health check).
- Default port: `8080` (configurable via `MCP_HTTP_PORT`).

## Scope

**25 tools**, an MVP subset of EasyDMARC's ~95-endpoint public API (see
[API Reference](#api-reference)), scoped by explicit decision to the
email-authentication-specific surface an MSP agent actually needs:

| Category | Count | Covers |
|---|---|---|
| `organizations` | 2 | List/get client organizations (the partner-tenant scoping entry point) |
| `domains` | 8 | Onboard/list/get/update/delete a domain, per-domain record-status overview, get/verify its DMARC DNS setup |
| DNS lookup | 7 | Live DMARC/SPF/DKIM/BIMI/MTA-STS/TLS-RPT record checks |
| `rua` (aggregate reports) | 5 | Report history, auth pass-rates, volume, volume-over-time |
| `failure-reports` (RUF) | 3 | Forensic failure report list/detail/aggregates |

Cut entirely (see **Known Gaps**): generic DNS record types (A/AAAA/MX/NS/
PTR/TXT/CNAME — not EasyDMARC-specific), the newer DNS Intelligence batch
surface, Webhooks, Billing/Subscriptions/Invoices, Users, Audit Log,
Partner Profile, and the RUA `aggregations`/`properties` endpoints
(overlap with `auth-pass-rates`/`volume` for the same data, sliced
differently).

## Authentication

EasyDMARC's public API authenticates with a bearer access token
(`Authorization: Bearer <token>`), but that token comes from
`POST /auth/token` exchanging a long-lived **client_id/client_secret**
pair and is only valid for `expires_in` seconds (300 in EasyDMARC's own
documented example) — `refresh_expires_in` is documented as *always 0*,
i.e. there is no refresh, only re-requesting a new token.

That doesn't fit a platform where an operator fills in credentials once and
expects them to keep working: a ~5-minute token saved as "the credential"
goes stale minutes after setup and every tool call 401s from then on. So
this server accepts the **client_id/client_secret pair** instead (the
credential that's actually long-lived) and does its own token exchange
internally, once per API call, discarding the token immediately after —
see `src/easydmarc_mcp/api_client.py` for the exact exchange and why it's
never cached.

### HEADER 授权参数说明

| Header | 类型 | 是否必填 | 默认值 | 枚举值 | 字段描述 | Example |
|---|---|---|---|---|---|---|
| `X-EasyDMARC-Client-Id` | string | 是 | 无 | 无 | EasyDMARC Account Console 里的 API Client ID（长期凭据） | `api.JRd7Z4qk...` |
| `X-EasyDMARC-Client-Secret` | string | 是 | 无 | 无 | 对应的 API Client Secret（长期凭据） | `Szt832kHiY...` |

Missing either header returns `401`:
```json
{
  "error": "Missing credentials",
  "message": "This server requires the X-EasyDMARC-Client-Id, X-EasyDMARC-Client-Secret headers",
  "required_headers": ["X-EasyDMARC-Client-Id", "X-EasyDMARC-Client-Secret"],
  "optional_headers": []
}
```

**认证机制**：本服务收到这两个凭据后，自己去调 `POST https://api2.easydmarc.com/auth/token`（表单参数 `client_id`/`client_secret`，注意 token 端点的 host 跟业务 API 的 host 不是同一个——这是 EasyDMARC 官方 OpenAPI 规范里 `/auth/token` 路径的 `servers` 覆盖字段明确写的，不是猜的）换出真正的 bearer token，再拿这个 token 去调实际接口。**每次调用都重新换一次 token，从不缓存**——多租户场景下缓存 token 容易在并发请求间串号，多一次 HTTP 往返换取完全无状态是划算的取舍（`oitvoip-mcp`/`ingrammicro-mcp`/`action1-mcp` 都是这个模式）。

## Environment Variables

| Variable | 类型 | 是否必填 | 默认值 | 说明 |
|---|---|---|---|---|
| `MCP_TRANSPORT` | string | 否 | `stdio` | `http`（生产）或 `stdio`（本地开发） |
| `MCP_HTTP_PORT` | int | 否 | `8080` | HTTP 监听端口 |
| `MCP_HTTP_HOST` | string | 否 | `0.0.0.0` | HTTP 监听地址 |
| `AUTH_MODE` | string | 否 | `gateway` | `gateway`（生产，逐请求从 Header 取凭据）或 `env`（仅本地开发，共享单一凭据） |
| `EASYDMARC_CLIENT_ID` | string | 仅 `env` 模式必填 | 无 | 共享 Client ID（仅本地开发） |
| `EASYDMARC_CLIENT_SECRET` | string | 仅 `env` 模式必填 | 无 | 共享 Client Secret（仅本地开发） |
| `EASYDMARC_BASE_URL` | string | 否 | `https://api2.easydmarc.com` | EasyDMARC 业务 API 基础 URL。整个公开 API（含 token 交换）都由 `api2.easydmarc.com` 提供服务；`api.easydmarc.com` 能解析但没有注册任何路由 |
| `EASYDMARC_CLIENT_ID_HEADER` | string | 否 | `X-EasyDMARC-Client-Id` | gateway 模式下承载 Client ID 的 Header 名 |
| `EASYDMARC_CLIENT_SECRET_HEADER` | string | 否 | `X-EasyDMARC-Client-Secret` | gateway 模式下承载 Client Secret 的 Header 名 |

## MCP Endpoint

- `POST /mcp` — MCP protocol (streamable HTTP transport)
- `GET /health` — health check, returns `{"status": "ok", "transport": "http", "auth_mode": "gateway"}` (pure local liveness probe, does not depend on the EasyDMARC API)

## Tool List

| Category | Tool | 功能 | 方法+路径 | 主要参数 |
|---|---|---|---|---|
| organizations | `easydmarc_list_organizations` | 列出该 partner 下的客户组织 | GET /v1/organizations | page, limit, order |
| organizations | `easydmarc_get_organization` | 按 ID 获取一个组织详情 | GET /v1/organizations/{id} | organization_id(必填) |
| domains | `easydmarc_list_domains` | 列出某组织下已接入的域名 | GET /v1/domains | organization_id(必填), page, page_size |
| domains | `easydmarc_get_domains_overview` | 列出域名并附带 DMARC policy 与 SPF/DKIM/DMARC/BIMI 记录校验状态、流量与合规率 | POST /v1/domains/overview | organization_id(必填), start_date(必填, MM/DD/YYYY), end_date(必填, MM/DD/YYYY), page, page_size(≤50), filters |
| domains | `easydmarc_get_domain` | 获取单个域名的接入详情 | GET /v1/domains/{domain} | organization_id(必填), domain(必填) |
| domains | `easydmarc_create_domain` | 接入新域名 | POST /v1/domains | organization_id(必填), domain(必填), type, group_id |
| domains | `easydmarc_update_domain` | 部分更新域名类型/分组 | PATCH /v1/domains/{domain} | domain(必填), domain_name, type, group_id |
| domains | `easydmarc_delete_domain` | 移除域名（破坏性，需 confirm=true） | DELETE /v1/domains/{domain} | organization_id(必填), domain(必填), confirm(必填) |
| domains | `easydmarc_get_domain_setup` | 获取应发布的 DMARC DNS 记录 | GET /v1/domains/{domain}/setup | organization_id(必填), domain(必填), record_type(必填, CNAME\|TXT) |
| domains | `easydmarc_verify_domain_setup` | 触发验证域名记录是否已生效（⚠️ 官方文档标注"Not available yet"） | POST /v1/domains/{domain}/setup | domain(必填), managed, tags |
| dns lookup | `easydmarc_lookup_dmarc` | 实时查询域名当前 DMARC 记录 | GET /v1/dns-lookup/dmarc | domain(必填), recommended_rua, skip_our_addresses |
| dns lookup | `easydmarc_lookup_spf` | 实时解析 SPF 记录完整 include 链 | POST /v1/dns-lookup/spf | domain(必填), max_age_ms |
| dns lookup | `easydmarc_lookup_spf_result` | 实时查询 SPF 校验结果摘要（含10次查找上限判定） | POST /v1/dns-lookup/spf/lookup-result | domain(必填), max_age_ms |
| dns lookup | `easydmarc_lookup_dkim` | 实时查询指定 selector 的 DKIM 记录 | GET /v1/dns-lookup/dkim | domain(必填), selectors(必填) |
| dns lookup | `easydmarc_lookup_bimi` | 实时查询 BIMI 记录 | GET /v1/dns-lookup/bimi | domain(必填), max_age_ms |
| dns lookup | `easydmarc_lookup_tls_rpt` | 实时查询 TLS-RPT 记录 | GET /v1/dns-lookup/tls-rpt | domain(必填), max_age_ms |
| dns lookup | `easydmarc_lookup_mta_sts` | 实时查询并校验 MTA-STS 记录+策略文件 | GET /v1/dns-lookup/mta-sts | domain(必填), max_age_ms |
| rua reports | `easydmarc_get_rua_reports` | 列出原始 RUA(聚合)报告记录 | POST /v1/dmarc/rua/reports | organization_id(必填), domain_names(必填), report_type(必填), date_from(必填), date_to(必填) |
| rua reports | `easydmarc_get_rua_report` | 按 UUID 获取单条 RUA 报告 | GET /v1/dmarc/rua/reports/{id} | organization_id(必填), report_id(必填) |
| rua reports | `easydmarc_get_rua_auth_pass_rates` | 获取 SPF/DKIM 认证通过率 | POST /v1/dmarc/rua/auth-pass-rates | organization_id(必填), domains_with_report_types(必填), date_from(必填), date_to(必填) |
| rua reports | `easydmarc_get_rua_volume` | 获取邮件总量（按字段分组） | POST /v1/dmarc/rua/volume | organization_id(必填), domains_with_report_types(必填), date_from(必填), date_to(必填) |
| rua reports | `easydmarc_get_rua_volume_history` | 获取按天/周/月分桶的邮件量趋势 | POST /v1/dmarc/rua/volume-history | organization_id(必填), domains_with_report_types(必填), date_from(必填), date_to(必填) |
| failure reports | `easydmarc_get_failure_reports` | 列出 RUF(取证)失败报告 | GET /v1/dmarc/failure-reports | organization_id(必填), domains(必填) |
| failure reports | `easydmarc_get_failure_report` | 按 ID 获取单条失败报告详情 | GET /v1/dmarc/failure-reports/{id} | organization_id(必填), report_id(必填) |
| failure reports | `easydmarc_get_failure_report_aggregates` | 按维度聚合失败报告统计（谁发的失败邮件最多） | GET /v1/dmarc/failure-reports/aggregates | organization_id(必填), domains(必填), dimensions(必填) |

`easydmarc_get_rua_*` 五个工具全部按组织隔离：EasyDMARC 对缺 `organizationId` 的请求一律回 422（`details` 里点名该字段），所以 `organization_id` 是必填，先用 `easydmarc_list_organizations` 取。

`easydmarc_get_rua_*` 四个分析类工具的 `filters` 参数、`easydmarc_get_rua_volume*` 的 `group_by_fields` 等高级过滤/分组字段，本工具未做完整枚举校验，透传给 EasyDMARC API 自身校验——详见下方 Known Gaps。

## 测试示例

```bash
# Health check
curl -s http://localhost:8080/health

# Call a tool via the MCP protocol (streamable HTTP) — requires an
# initialize handshake first per the MCP spec; abbreviated example below
# shows the tool-call request body only:
curl -s -X POST http://localhost:8080/mcp \
  -H "X-EasyDMARC-Client-Id: <your-easydmarc-client-id>" \
  -H "X-EasyDMARC-Client-Secret: <your-easydmarc-client-secret>" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -H "mcp-session-id: <session-id-from-initialize>" \
  -d '{
    "jsonrpc": "2.0",
    "id": 1,
    "method": "tools/call",
    "params": {
      "name": "easydmarc_list_organizations",
      "arguments": {}
    }
  }'
```

## API Reference

- Support article: https://support.easydmarc.com/knowledge-base/easydmarc-public-apis
- Developer docs (Docusaurus site): https://developers.easydmarc.com/
- Official OpenAPI 3.0 spec (source of truth used for this build): https://github.com/easydmarc/public-api-docs/blob/master/specs/easydmarc-openapi.json

## Known Gaps

- **Auth model changed 2026-09-02, partially re-verified live.** This
  server originally accepted an already-issued bearer token per request
  (`X-EasyDMARC-Token`, forwarded verbatim). That was found to be
  unworkable in real use: EasyDMARC's tokens expire in ~5 minutes with no
  refresh (`refresh_expires_in` is documented as always `0`), while the
  platform's credential model is "operator fills in credentials once,
  reused indefinitely" — every deployment would start failing every tool
  call with 401 a few minutes after setup. Fixed by accepting the
  long-lived `client_id`/`client_secret` pair instead and having
  `EasyDMARCClient` exchange it for a fresh token on every call (see
  Authentication above and `api_client.py`'s docstring). The `/auth/token`
  request/response shape and its `api2.easydmarc.com` host come from
  EasyDMARC's own OpenAPI spec (`AuthTokenRequest`/`AuthTokenResponse`, the
  `servers` override on that one path). **Partially live-verified
  already**: running this server for real and calling a tool with a dummy
  client_id/secret produced a genuine network round trip to
  `https://api2.easydmarc.com/auth/token`, which answered with a real
  `401 Unauthorized` (confirmed in both the tool's error envelope and the
  server's own httpx request log) — proving host/path/form-encoding are
  all correct and the endpoint is live, unlike the 404s the original
  investigation got from every path under `api.easydmarc.com`. What's
  still unconfirmed is the *success* path: no real client_id/client_secret
  was available to verify `_login()` returns a usable `access_token` and
  that a subsequent business-API call succeeds with it.
- **Base URL was wrong until 2026-09-18 — every business tool 404'd.**
  `EASYDMARC_BASE_URL` defaulted to `https://api.easydmarc.com`, which
  resolves and serves an `EasyDMARC Public API v1` banner at `/v1` but has
  none of the documented routes registered, so every path answered with a
  plain Express `Cannot GET/POST <path>` 404 — surfaced by this server as a
  `not_found` envelope. The cause is now settled: **all 95 paths in
  EasyDMARC's own OpenAPI document declare `servers:
  https://api2.easydmarc.com`**, including `/auth/token`. Only the token
  URL had been hard-coded to that host, which is why auth worked and
  nothing else did. The default is now `https://api2.easydmarc.com`;
  `tests/test_tools.py::test_base_url_points_at_the_host_that_serves_the_api`
  guards it. Reported as a `easydmarc_list_organizations` 404 (PRD-19087),
  but it affected all 24 business tools equally.
- **⚠️ The success path is still unverified against a live account.** This
  build was written entirely from EasyDMARC's own published OpenAPI spec
  (`easydmarc/public-api-docs`), following the "verify against the real
  spec, not impression" rule. The token exchange is confirmed live — a
  dummy client_id/secret produces a genuine round trip to
  `https://api2.easydmarc.com/auth/token` answering `401 Unauthorized` —
  but no real client_id/client_secret has been available to confirm that
  `_login()` returns a usable `access_token` and that a business call
  succeeds with it. One endpoint's own description literally says "Not
  available yet" (see `easydmarc_verify_domain_setup`). **Needs one live
  authenticated run before being treated as functionally correct**, not
  just schema-correct.
- **MVP-scoped by explicit decision**, not a full port of the ~95-endpoint
  spec: cut generic DNS record types (A/AAAA/MX/NS/PTR/TXT/CNAME — any DNS
  tool can resolve these, not EasyDMARC-specific), the newer "DNS
  Intelligence" batch-check surface, Webhooks, Billing/Subscriptions/
  Payment/Invoices, Users, Audit Log, Partner Profile, domain batch-create,
  and the RUA `aggregations`/`properties` endpoints (overlap with
  `auth-pass-rates`/`volume` for the same underlying data). Any of these
  can be added on request if a real use case needs them.
- **RUA analytics tools' advanced query surface is simplified.** The
  `filters` object (an operator DSL: eq/ne/in/nin/gt/lt/etc, keyed by
  field) is accepted as a raw passthrough `dict` rather than fully typed —
  EasyDMARC's own API validates its shape and returns a structured error
  on a bad one. `group_by_fields`/`properties`/report-field enums ARE
  fully typed (56-value shared field taxonomy, verified against the spec).
- **Binary/file-download endpoints are out of scope** — failure reports'
  raw `.eml` file, single-attachment, and all-attachments-as-zip downloads
  return binary content this MCP (JSON-only tool returns) doesn't support.
  `easydmarc_get_failure_report`'s `downloadUrls` include option returns
  the URLs, but this MCP does not fetch them.
- **No tool has been individually smoke-tested against live data** — all
  25 are structurally correct (`tools/list` confirmed via the real MCP
  protocol, 20 unit tests passing, ruff-clean), and the base-URL defect
  that made them all 404 is fixed, but none should be assumed to work
  end-to-end until verified with a real account.

## Verified API behaviour (live, 2026-09-18)

First run against a real authenticated account (1 organization, 56 domains).
Two things diverge from EasyDMARC's published OpenAPI document — trust this
section over the spec where they disagree.

- **`/v1/domains/overview` dates are `MM/DD/YYYY` and both are required.**
  The spec types `startDate`/`endDate` as plain optional strings; the API
  returns `422` with `"startDate must be in MM/DD/YYYY format"` and
  `"Start date is required"`. ISO-8601 — which every other endpoint here
  takes — is rejected. `start_date`/`end_date` are therefore required
  parameters on this tool.
- **The response is camelCase, not the snake_case in the spec.** Actual keys:
  `domainName` (not `domain`), `policy`, `spf`, `dkim`, `dmarc`, `bimi`,
  `volume`, `spfPassRate`, `dkimPassRate`, `dmarcCompliance`, `domainGroup`,
  `domainLogoUrl`, `domainVerified`, `type`, plus an undocumented `labels`.
- **`policy` agrees with `/v1/domains`.** Both returned the same 56 domains
  with identical values (55 `reject`, 1 `quarantine`); no disagreement. The
  spec's fifth value `invalid` did not appear on either endpoint on this
  account, so whether they diverge on a malformed DMARC record is still
  untested — there was no such domain to try.
- **The date range moves volume and compliance, not the record statuses.**
  Widening the window from one month to nine changed `volume` on 52 of 56
  domains and left `spf`/`dkim`/`dmarc`/`bimi`/`policy` unchanged on all 56.
  The statuses are current state; the numbers are windowed.
- **Observed status values were `valid` and `missing`** — spf 55 valid /
  1 missing, dkim 44/12, dmarc 56 valid, bimi 1 valid / 55 missing. The
  spec's `no-record` and `warning` did not occur on this account, so treat
  the set as open rather than closed.
- **`filters` does filter server-side, and `meta.total` follows it.**
  `{"field": "domain_type", "operator": "eq", "value": "sending"}` returned
  51 of 56 with `total: 51`; a composite `{"operator": "AND", "conditions":
  [...]}` works too. Note the field names are snake_case and differ from the
  response keys — `domain_type`, not `type`. The full allowed set is on the
  tool's `filters` description.
- **Pagination is real and `meta` carries a total.** `pageSize: 10` gave
  `{total: 56, page: 1, pageCount: 6, hasNextPage: true}` and page 2 returned
  the next 10. A census can be checked against `meta.total`.
- **`dmarcCompliance` is per-domain for the requested window**, shaped
  `{compliant: {value, percentage, trend}, nonCompliant: {...},
  overallCompliance}` — note `nonCompliant`, not the spec's `none_compliant`.
  `percentage` there is a period-over-period change (it can exceed 100 and go
  negative), not a share of volume; `overallCompliance` is the share.
- **⚠️ `/v1/domains/overview` is slow, and the page size has a narrow usable
  window.** Measured on a 56-domain organization over a one-month range:

  | `page_size` | latency | response size | outcome |
  |---|---|---|---|
  | 20 | 15s | 9,854 chars | ok |
  | 40 | 56s | 19,933 chars | ok, but at the 20,000-char cap |
  | 50 | 59s | — | ok |
  | 56 (full set) | 127s | — | **`upstream_error`** — upstream read timeout, 3 retries |

  So the whole census cannot be fetched in one call for an org this size, and
  a large page breaches both the response cap and the SOP's 120s budget. The
  tool caps `page_size` at 50 and defaults to 20; page through with
  `meta.hasNextPage` / `meta.total`, or narrow with `filters` first.
