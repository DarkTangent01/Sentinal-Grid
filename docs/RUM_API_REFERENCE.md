# Sentinel RUM — API reference

All paths are under the Sentinel server. Code: `backend/app/api/rum_ingest.py` (ingestion) and
`backend/app/api/rum.py` (everything else). The generated route list is in `API_ROUTE_INVENTORY.md`.

## 1. Ingestion (browsers)

### `POST /api/rum/ingest`

Public: no Sentinel session. Authenticated by application key + client token, and by the browser's `Origin`.
Sent by the SDK as `Content-Type: text/plain` (a CORS "simple request": no preflight on most browsers).

```json
{
  "app": "rum_3f0c…", "token": "rumc_…", "session": "k2l…", "env": "production", "release": "1.4.0",
  "sdk": "sentinel-rum-js/0.1.0", "user": "<sha-256 hex, optional>", "attrs": {"tenant_tier": "gold"},
  "events": [ {"t": "view", "ts": 1766246400000, "url": "https://shop.example.com/orders/1001", "view": "v1", "ref": "…", "nav": "navigate"} ]
}
```

| Event `t` | Fields (besides `ts` epoch ms, `url`, `view`, `attrs`) |
|---|---|
| `view` | `ref` referrer, `nav` navigation type, `duration` |
| `vital` | `name` (LCP, INP, CLS, FCP, TTFB, DCL, LOAD), `value` (ms; CLS unitless) |
| `error` | `kind`, `message`, `stack`, `src` |
| `request` | `method`, `target` URL, `status` (0 = network error), `duration`, `size`, `error`, `kind` (fetch/xhr) |
| `resource` | `name` (script, css, img, font, …), `src`, `duration`, `size`, `status` |
| `action` | `name` (click, rage_click, …), `target` CSS selector, `duration` |
| `custom` | `name`, `value` |

Limits: body 256 KB, 500 events per batch, 20 attributes (keys 64, values 256 characters), event time between 24 h ago
and 5 minutes ahead.

| Response | Meaning |
|---|---|
| `202 {"accepted": n, "rejected": {reason: count}, "config": {…}}` | stored; `config` = sample_rate, error_sample_rate, strip_query, keep_query_keys, respect_dnt, require_consent |
| `202 {"accepted": 0, "reason": "bot" \| "do_not_track" \| "sampled_out"}` | deliberately not stored; do not retry |
| `400 invalid_json`, `413 payload_too_large`, `422 events_missing \| session_missing \| unknown_environment` | malformed |
| `401 unknown_key` | wrong application key or unknown/revoked token |
| `403 origin_not_allowed \| application_disabled` | refused |
| `429 rate_limited` (`Retry-After: 60`) | 6,000 batches/min per address, 1,200/min per application and address, 20,000/min per application (nginx in front: 100 requests/s per address, burst 200) |

CORS headers are sent only for an allowed origin. `OPTIONS /api/rum/ingest` answers preflights.

## 2. Management and analytics (signed-in users)

Session cookie, `X-CSRF-Token` on writes, account with the **Sentinel RUM** product. `{id}` routes return 404 for an
application the account may not see; *manage* routes need administrator or application manager (403 otherwise).
Analytics routes take `range` (`15m`, `1h`, `6h`, `24h` default, `7d`, `30d`) and the filters `env`, `release`, `page`,
`browser`, `os`, `device`, `country`.

### Applications

| Method and path | Who | Purpose |
|---|---|---|
| `GET /api/rum/applications` | any | visible applications with the caller's `role` |
| `POST /api/rum/applications` | admin | create `{name, description?, allowed_origins[], environments[], sample_rate?, error_sample_rate?, retention_days?, privacy?}`; returns `client_token` once |
| `GET /api/rum/applications/{id}` | viewer | settings |
| `PUT /api/rum/applications/{id}` | manage | change name, description, enabled, origins, environments, sampling, privacy, retention (1–400 days), url_groups `[{pattern, name}]`, thresholds `{rule_key: {param: value}}` |
| `DELETE /api/rum/applications/{id}?purge=false` | admin | delete configuration; `purge=true` also deletes its events (ClickHouse mutation) |
| `GET /api/rum/applications/{id}/snippet` | viewer | endpoint, key, environment and an install snippet (no token) |

### Keys, members, source maps

| Method and path | Who | Purpose |
|---|---|---|
| `GET /api/rum/applications/{id}/keys` | manage | tokens (prefix, created, last used, revoked/expiry, active) |
| `POST /api/rum/applications/{id}/keys` | manage | new token `{name}` → `client_token` once |
| `POST /api/rum/applications/{id}/keys/{kid}/rotate?grace_hours=24` | manage | new token; the old one keeps working for `grace_hours` (0–720) |
| `DELETE /api/rum/applications/{id}/keys/{kid}` | manage | revoke now (effective within the 60 s cache) |
| `GET/PUT /api/rum/applications/{id}/members`, `DELETE …/members/{user_id}` | admin | viewers and managers `{user_id, role}` |
| `GET/POST /api/rum/applications/{id}/sourcemaps`, `DELETE …/sourcemaps/{mid}` | viewer / manage | upload `{release, file_url, map}` (≤ 8 MB, validated as source map v3) |

### Errors

| Method and path | Purpose |
|---|---|
| `GET /api/rum/applications/{id}/errors?status=open\|resolved\|ignored&q=` | groups with events and sessions in range |
| `GET /api/rum/applications/{id}/errors/{gid}` | group, series, breakdowns (browser, os, device, release, page, env), occurrences, symbolicated `frames` |
| `PATCH /api/rum/applications/{id}/errors/{gid}` | manage: `{status}` |

### Analytics

| Path (`GET /api/rum/applications/{id}/…`) | Returns |
|---|---|
| `overview` | totals, error and API failure shares, vitals (percentiles, rating, distribution), experience score, series |
| `vitals/{metric}` | one metric: summary, percentile series, pages, distribution |
| `pages`, `resources`, `api` | per page group / resource kind and host / endpoint |
| `sessions?with_errors=&limit=`, `sessions/{session_id}` | session list; one session's ordered events |
| `breakdown?dimension=&metric=` | a metric (views, sessions, errors, api_error_pct, lcp, inp, cls, fcp, ttfb, dcl, load) by browser, os, device, country, region, env, release, page, connection |
| `compare?by=period` or `?by=release&a=&b=` | the overview of two periods or two releases |
| `ux` | entry/exit pages, page-to-page flows, depth, session length, frustration signals |
| `live` | last 5 minutes |
| `ingestion` | accepted/refused counts by reason, batches, SDK versions, last event |
| `facets` | filter values seen in the range |
| `correlation` | this application's RUM alerts and overlapping Grid/NMS high-severity alerts, as links |

`GET /api/rum/summary?range=` — headline figures of every visible application. `GET /api/rum/alerts?app_id=&status=` —
RUM alerts the caller may see. `GET /api/rum/rules` — rule keys, descriptions and default parameters.
RUM alerts also appear in the shared `GET /api/alerts?product=rum` (filtered by application membership).
