# Sentinel RUM — architecture

Sentinel RUM (Real User Monitoring) measures how real users experience web applications: Core Web Vitals, JavaScript
errors, API calls, resources, navigation and sessions, collected in their browsers by the Sentinel RUM SDK. It is the
fourth Sentinel product, next to Grid (SIEM), NMS and SIM, and follows the same platform rules
(`SENTINEL_MODERNIZATION_ROADMAP.md` D1–D6).

Related documents: `RUM_SDK_INTEGRATION.md` (install), `RUM_API_REFERENCE.md`, `RUM_DATA_MODEL.md`, `RUM_PRIVACY.md`,
`RUM_DEPLOYMENT.md`, `rum-sdk/README.md`.

## 1. Components

```
 browser (customer site)                         Sentinel server
 ┌──────────────────────────┐   HTTPS POST      ┌──────────────────────────────────────────────────────────┐
 │ @sentinel/rum SDK         │  text/plain JSON  │ POST /api/rum/ingest   (public, no session)               │
 │  collectors → Recorder    │ ────────────────▶ │  rate limit → key/token → origin → DNT → sampling →        │
 │  → Transport (batch,      │ ◀──────────────── │  validate/sanitise rows → ClickHouse rum_events            │
 │    retry, beacon)         │  202 + config     │  → error groups (PostgreSQL) → rum_ingest_stats            │
 └──────────────────────────┘                    │                                                          │
                                                  │ /api/rum/*  (signed-in, product "rum", per-app RBAC)       │
 Sentinel UI  /rum/*  ◀──────────────────────────▶ │  applications, keys, members, source maps, analytics       │
                                                  │                                                          │
                                                  │ worker loop "rum_alerts" → alerts engine (product "rum")   │
                                                  │  → shared alerts table → notifications                     │
                                                  └──────────────────────────────────────────────────────────┘
```

| Part | Code |
|---|---|
| Browser SDK | `rum-sdk/` (TypeScript, no runtime dependencies; npm package `@sentinel/rum` and an IIFE bundle `SentinelRUM`) |
| Ingestion endpoint | `backend/app/api/rum_ingest.py`, `backend/app/rum/ingest.py`, `sanitize.py`, `ua.py` |
| Management and analytics API | `backend/app/api/rum.py`, `backend/app/rum/analytics.py`, `access.py`, `sourcemap.py` |
| Alert rules | `backend/app/rum/alerts.py` (registered with `alerts/engine.py` as a standalone product) |
| Data | PostgreSQL: `rum_applications`, `rum_keys`, `rum_members`, `rum_error_groups`, `rum_source_maps` (migration 0046); ClickHouse: `rum_events`, `rum_ingest_stats` (CH migration 25) |
| UI | `frontend/src/pages/rum/*` (Overview, Live, Applications, Performance, Errors, Sessions, Analytics, Alerts, Ingestion, Setup) |
| Tests | `backend/tests/test_rum.py`, `rum-sdk/test/sdk.test.ts`, `frontend/src/pages/rum/model.test.ts`, product boundary and nav tests |

## 2. Product boundaries

* `products.py` registers `rum` (label "Sentinel RUM"); `PATH_PRODUCT["/api/rum"] = "rum"` gates every management and
  analytics route through `current_user`. `/api/rum/ingest` is mapped to `None`: browsers never hold a Sentinel session,
  they authenticate with the application key and client token.
* `test_product_boundaries.py` forbids RUM modules from importing Grid, NMS or SIM modules and vice versa. The two
  shared places that must know about RUM alert visibility (`api/alerts.py`, `api/siem.py`) use
  `platform/alert_scope.py`, not `rum.*`.
* `create_app(product="rum")` and `PRODUCT=rum` for the worker run RUM alone.
* Cross-product correlation is by **links**: `GET /api/rum/applications/{id}/correlation` lists this application's RUM
  alerts and high/critical Grid and NMS alerts of the same period that the account may see, with links to their pages.
  No data pipeline joins RUM events with firewall or network data.

## 3. Ingestion pipeline (per batch)

1. Body ≤ 256 KB (read with a limit), JSON object. Rate limit per client address (6,000 batches/min across applications).
2. Application key + client token → application (cached 60 s, invalidated on every change). Unknown or revoked token:
   401.
3. `Origin` must match an allowed origin (exact, or `https://*.domain` for sub-domains); a missing Origin is refused
   (403). CORS headers are returned only for an allowed origin. Then a disabled application: 403.
4. Rate limits per application and client address (1,200/min, about 100 browsers behind one NAT) and per application (20,000/min): 429 with `Retry-After: 60`.
5. Do Not Track / Global Privacy Control (if the application respects them) and bots: 202, nothing stored.
6. Deterministic session sampling: `fmix32(fnv1a(session)) / 2^32 < sample_rate` — the SDK uses the same function, so a
   session is either fully recorded or not at all.
7. Per-event validation (type, timestamp within 24 h ago … 5 min ahead, value ranges); invalid events are counted by
   reason, valid ones kept. URLs are sanitised (query strings stripped, ids/emails/tokens in paths replaced, page groups),
   messages truncated, attributes limited (20 keys, 256 characters).
8. Client address → country/region (GeoLite2, after /24 or /48 truncation if configured); the address is not stored.
   User agent → browser, version, OS, device class; the raw user agent is not stored.
9. Error sample rate applied to error events.
10. Insert into `rum_events` (each row carries the application's `ttl_days`); upsert error groups by fingerprint
    (resolved groups reopen); update the key's `last_used_at`; write `rum_ingest_stats` (accepted, refused per reason,
    bytes, SDK version).
11. Response 202 `{accepted, rejected, config}`; `config` lets the server lower the SDK's sampling and privacy settings
    without a redeploy of the site.

## 4. Analytics

All analytics are ClickHouse queries over `rum_events` scoped by application, time range (15m … 30d) and optional
filters (environment, release, page group, browser, OS, device, country). Percentiles use `quantilesTDigest`
(p50/p75/p90/p95/p99); ratings use the web.dev thresholds at p75. The experience score is
`100 × (good + ½ × needs-improvement) / all` over LCP, INP and CLS samples. Nothing is pre-aggregated: at the sizes in
`RUM_DEPLOYMENT.md` the queries run in well under a second; materialised views are the planned step if a deployment
exceeds that.

## 5. Access control

| Role | Sees | Can change |
|---|---|---|
| Sentinel administrator | every application | everything; creates and deletes applications; manages members |
| Application manager (`rum_members.role = manager`) | that application | its settings, privacy, thresholds, keys, source maps, error status |
| Application viewer | that application | error status is read-only |
| Other accounts with the RUM product | nothing (empty state) | — |

Every `/api/rum/applications/{id}/…` route calls `access.app_for` (404 for invisible applications, 403 when manage
rights are missing). RUM alerts are filtered the same way in the shared alert list (`alert_scope.rum_alert_clause`).

## 6. Alerts

Nine default rules (`rum_lcp_poor`, `rum_inp_poor`, `rum_cls_poor`, `rum_page_load_slow`, `rum_api_latency`,
`rum_api_error_rate`, `rum_js_error_spike`, `rum_app_health`, `rum_no_data`) evaluated by the worker loop
`rum_alerts` at the alert interval, per application and environment (`group_key = app:<id>|<env>`). Thresholds can be
overridden per application (`rum_applications.thresholds[rule_key]`). Alerts resolve themselves when the condition
clears. RUM is a *standalone* alert product: the Grid/NMS alert loop does not evaluate RUM rules, and RUM's loop
evaluates only RUM rules.

## 7. Not built (deliberately)

* **Session replay** (DOM recording): high privacy risk and storage cost; on the roadmap as opt-in and masked (R2.7).
* Server-side source map fetching: maps are uploaded, never fetched from customer sites.
* Mobile (iOS/Android) SDKs.
