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

### HEADER authentication parameters

| Header | Type | Required | Default | Allowed values | Description | Example |
|---|---|---|---|---|---|---|
| `X-EasyDMARC-Client-Id` | string | Yes | None | None | API Client ID from the EasyDMARC Account Console (long-lived credential) | `api.JRd7Z4qk...` |
| `X-EasyDMARC-Client-Secret` | string | Yes | None | None | The corresponding API Client Secret (long-lived credential) | `Szt832kHiY...` |

Missing either header returns `401`:
```json
{
  "error": "Missing credentials",
  "message": "This server requires the X-EasyDMARC-Client-Id, X-EasyDMARC-Client-Secret headers",
  "required_headers": ["X-EasyDMARC-Client-Id", "X-EasyDMARC-Client-Secret"],
  "optional_headers": []
}
```

**Authentication mechanism**: after receiving these two credentials, this service itself calls `POST https://api2.easydmarc.com/auth/token` (form parameters `client_id`/`client_secret`; note that the host of the token endpoint is not the same as the host of the business API; this is stated explicitly in the `servers` override field for the `/auth/token` path in EasyDMARC's official OpenAPI spec, not guessed) to exchange them for the real bearer token, then uses that token to call the actual endpoints. **A fresh token is exchanged on every call and is never cached**: in multi-tenant scenarios a cached token can easily get mixed up between concurrent requests, and one extra HTTP round trip in exchange for being completely stateless is a worthwhile trade-off (`oitvoip-mcp`/`ingrammicro-mcp`/`action1-mcp` all use this pattern).

## Environment Variables

| Variable | Type | Required | Default | Description |
|---|---|---|---|---|
| `MCP_TRANSPORT` | string | No | `stdio` | `http` (production) or `stdio` (local development) |
| `MCP_HTTP_PORT` | int | No | `8080` | HTTP listen port |
| `MCP_HTTP_HOST` | string | No | `0.0.0.0` | HTTP listen address |
| `AUTH_MODE` | string | No | `gateway` | `gateway` (production, credentials taken from headers per request) or `env` (local development only, a single shared credential) |
| `EASYDMARC_CLIENT_ID` | string | Required in `env` mode only | None | Shared Client ID (local development only) |
| `EASYDMARC_CLIENT_SECRET` | string | Required in `env` mode only | None | Shared Client Secret (local development only) |
| `EASYDMARC_BASE_URL` | string | No | `https://api2.easydmarc.com` | EasyDMARC business API base URL. The entire public API (including token exchange) is served by `api2.easydmarc.com`; `api.easydmarc.com` resolves but has no routes registered |
| `EASYDMARC_CLIENT_ID_HEADER` | string | No | `X-EasyDMARC-Client-Id` | Header name carrying the Client ID in gateway mode |
| `EASYDMARC_CLIENT_SECRET_HEADER` | string | No | `X-EasyDMARC-Client-Secret` | Header name carrying the Client Secret in gateway mode |

## MCP Endpoint

- `POST /mcp` — MCP protocol (streamable HTTP transport)
- `GET /health` — health check, returns `{"status": "ok", "transport": "http", "auth_mode": "gateway"}` (pure local liveness probe, does not depend on the EasyDMARC API)

## Tool List

| Category | Tool | Description | Method + path | Main parameters |
|---|---|---|---|---|
| organizations | `easydmarc_list_organizations` | List the customer organizations under this partner | GET /v1/organizations | page, limit, order |
| organizations | `easydmarc_get_organization` | Get one organization's details by ID | GET /v1/organizations/{id} | organization_id(required) |
| domains | `easydmarc_list_domains` | List the domains onboarded under an organization | GET /v1/domains | organization_id(required), page, page_size |
| domains | `easydmarc_get_domains_overview` | List domains with the DMARC policy, SPF/DKIM/DMARC/BIMI record validation status, traffic, and compliance rate | POST /v1/domains/overview | organization_id(required), start_date(required, MM/DD/YYYY), end_date(required, MM/DD/YYYY), page, page_size(≤50), filters |
| domains | `easydmarc_get_domain` | Get a single domain's onboarding details | GET /v1/domains/{domain} | organization_id(required), domain(required) |
| domains | `easydmarc_create_domain` | Onboard a new domain | POST /v1/domains | organization_id(required), domain(required), type, group_id |
| domains | `easydmarc_update_domain` | Partially update a domain's type/group | PATCH /v1/domains/{domain} | domain(required), domain_name, type, group_id |
| domains | `easydmarc_delete_domain` | Remove a domain (destructive, requires confirm=true) | DELETE /v1/domains/{domain} | organization_id(required), domain(required), confirm(required) |
| domains | `easydmarc_get_domain_setup` | Get the DMARC DNS records that should be published | GET /v1/domains/{domain}/setup | organization_id(required), domain(required), record_type(required, CNAME\|TXT) |
| domains | `easydmarc_verify_domain_setup` | Trigger verification of whether the domain records have taken effect (⚠️ the official docs mark it "Not available yet") | POST /v1/domains/{domain}/setup | domain(required), managed, tags |
| dns lookup | `easydmarc_lookup_dmarc` | Look up the domain's current DMARC record in real time | GET /v1/dns-lookup/dmarc | domain(required), recommended_rua, skip_our_addresses |
| dns lookup | `easydmarc_lookup_spf` | Resolve the full SPF include chain in real time | POST /v1/dns-lookup/spf | domain(required), max_age_ms |
| dns lookup | `easydmarc_lookup_spf_result` | Look up the SPF validation result summary in real time (including the 10-lookup limit check) | POST /v1/dns-lookup/spf/lookup-result | domain(required), max_age_ms |
| dns lookup | `easydmarc_lookup_dkim` | Look up the DKIM record for a given selector in real time | GET /v1/dns-lookup/dkim | domain(required), selectors(required) |
| dns lookup | `easydmarc_lookup_bimi` | Look up the BIMI record in real time | GET /v1/dns-lookup/bimi | domain(required), max_age_ms |
| dns lookup | `easydmarc_lookup_tls_rpt` | Look up the TLS-RPT record in real time | GET /v1/dns-lookup/tls-rpt | domain(required), max_age_ms |
| dns lookup | `easydmarc_lookup_mta_sts` | Look up and validate the MTA-STS record + policy file in real time | GET /v1/dns-lookup/mta-sts | domain(required), max_age_ms |
| rua reports | `easydmarc_get_rua_reports` | List raw RUA (aggregate) report records | POST /v1/dmarc/rua/reports | organization_id(required), domain_names(required), report_type(required), date_from(required), date_to(required) |
| rua reports | `easydmarc_get_rua_report` | Get a single RUA report by UUID | GET /v1/dmarc/rua/reports/{id} | organization_id(required), report_id(required) |
| rua reports | `easydmarc_get_rua_auth_pass_rates` | Get SPF/DKIM authentication pass rates | POST /v1/dmarc/rua/auth-pass-rates | organization_id(required), domains_with_report_types(required), date_from(required), date_to(required) |
| rua reports | `easydmarc_get_rua_volume` | Get total mail volume (grouped by field) | POST /v1/dmarc/rua/volume | organization_id(required), domains_with_report_types(required), date_from(required), date_to(required) |
| rua reports | `easydmarc_get_rua_volume_history` | Get the mail volume trend bucketed by day/week/month | POST /v1/dmarc/rua/volume-history | organization_id(required), domains_with_report_types(required), date_from(required), date_to(required) |
| failure reports | `easydmarc_get_failure_reports` | List RUF (forensic) failure reports | GET /v1/dmarc/failure-reports | organization_id(required), domains(required) |
| failure reports | `easydmarc_get_failure_report` | Get a single failure report's details by ID | GET /v1/dmarc/failure-reports/{id} | organization_id(required), report_id(required) |
| failure reports | `easydmarc_get_failure_report_aggregates` | Aggregate failure report statistics by dimension (who sent the most failing mail) | GET /v1/dmarc/failure-reports/aggregates | organization_id(required), domains(required), dimensions(required) |

All five `easydmarc_get_rua_*` tools are isolated per organization: EasyDMARC replies 422 to any request missing `organizationId` (`details` names the field), so `organization_id` is required; get it first with `easydmarc_list_organizations`.

For the `filters` parameter of the four `easydmarc_get_rua_*` analytics tools and advanced filter/grouping fields such as `group_by_fields` of `easydmarc_get_rua_volume*`, this tool does not do full enum validation and passes them through for EasyDMARC's API to validate itself; see Known Gaps below.

## Test Example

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
