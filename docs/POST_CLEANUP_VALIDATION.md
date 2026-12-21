# Post-cleanup and RUM validation (2026-12-20)

Validation of the cleanup (`CLEANUP_CHANGELOG.md` C1–C9) and of the Sentinel RUM product, on the development machine.
Nothing here has been deployed.

## 1. Automated checks (final run, all changes in place)

| Check | Command | Result |
|---|---|---|
| Backend tests (all products, MCP) | `.venv/bin/python -m pytest -q backend/tests backend/tests_mcp` | **864 passed, 2 skipped, 0 failed** (5 min 34 s) |
| RUM backend tests | `pytest backend/tests/test_rum.py` | 18 passed |
| Product boundaries | `pytest backend/tests/test_product_boundaries.py` | passed (RUM may not import Grid/NMS/SIM and vice versa) |
| Lint (changed backend code) | `ruff check backend/app/rum backend/app/api/rum*.py backend/tests/test_rum.py` | clean |
| Frontend types | `npx tsc -b --noEmit` | clean |
| Frontend tests | `npx vitest run` | 92 passed (20 files) |
| Frontend production build | `npx vite build` (all products) and `VITE_PRODUCT=rum vite build --mode rum` | both build; the RUM-only bundle contains only RUM and shared pages |
| RUM SDK | `tsc -p .`, `vitest run`, `node scripts/bundle.mjs` | clean; 16 passed; `sentinel-rum.min.js` 17.5 KB (6.7 KB gzipped) |
| Route inventories | `backend/tools/route_inventory.py`, `backend/tools/frontend_routes.py` | regenerated: 851 API routes (817 active, 18 unknown usage, 10 tested-only, 6 external; no RUM route without a consumer) |

The first full run after adding RUM failed 5 tests. All five pinned the old product list (three products) or the old
ClickHouse migration count (24); they were updated to four products / 25 migrations, and the worker-plan test now
states that a RUM-only worker evaluates RUM rules in its own `alert_evaluation` loop. No behaviour regressed.

The 3 lint findings in `backend/tests/test_products.py` (F811, fixture import pattern) exist unchanged at HEAD.

## 2. Browser verification (development servers)

The real SDK bundle ran in the browser on the Sentinel development UI (`http://localhost:5173`, registered as the
application "Sentinel UI (dev)", environment `development`), while the RUM pages were used normally.

| Verified | Evidence |
|---|---|
| Ingestion end to end | Ingestion Health: 103 events accepted in 16 batches, 0 refused, SDK `sentinel-rum-js/0.1.0` |
| Vitals | Overview: LCP 604 ms (good), CLS 0.000 (good), FCP 312 ms, TTFB 21 ms; experience score shown with the rating split |
| Errors | an uncaught `TypeError` thrown in the page appears as one group, with stack, browser/OS/page/release breakdowns and its session |
| API monitoring | `/api/rum/applications/999/overview` (404) counted as a failed request with the path grouped to `/api/rum/applications/:id/overview` |
| Sessions | the session timeline lists views, vitals, clicks (selectors only), requests and the error in order |
| Correlation | "Related alerts in this period" lists the development environment's high-severity Grid alerts as links |
| Navigation | all RUM nav groups of the brief; every item opens a page; the global firewall/site filter row is hidden on RUM pages |

Problems found during this check and fixed:

1. **Charts with sparse data drew nothing** (one bucket, no line, a multi-day axis). The API now returns every bucket of
   the range: counts as 0, percentiles as `null` (a gap, not a measured zero) — `analytics.fill`, with a unit test.
2. **Percentile chart used the browser's timezone** instead of the account's display timezone, and hid isolated
   measurements; it now uses the shared axis formatter and draws a dot for a measured bucket between gaps.
3. **False rage clicks**: different buttons sharing one CSS selector counted as the same element. The SDK now compares
   elements; regression test added.
4. **Error class lost**: groups showed "error" instead of `TypeError`. The SDK sends the class; the server validates it
   (identifier, ≤ 32 characters) and uses it in the group and fingerprint; test added.
5. **Global SIEM filters on RUM pages** (firewalls, sites, a second time range): hidden for `/rum`, as for SIM.

The INP shown (11.3 s) is real but an artefact of this check: the browser pane was hidden, so the browser delays
painting and every interaction waits for its next paint. The SDK uses the event-timing `duration` (the web.dev
definition).

## 3. Other fixes made while validating

* Ingestion statistics attributed every refused event of a batch to its most frequent reason; each reason is now
  counted separately (test added).
* A non-numeric `Content-Length` header caused a 500; it is now a 400. 429 answers carry `Retry-After: 60` (tests added).
* Per-address rate limits were too low for many users behind one NAT (120 batches/min per application and address);
  now 1,200/min (about 100 active browsers), with a matching `rum` zone in nginx (100 r/s, burst 200, 256 KB bodies)
  instead of the general 30 r/s API zone.
* The SDK now reports the connection type (`navigator.connection.effectiveType`), which the "Connection" breakdown needs.
* Documentation claims checked against code: the CI source-map example that assumed API tokens was removed (Sentinel
  has none; roadmap R2.8), and the key-rotation grace limit corrected to 720 hours.

## 4. Not verified

* Deployment: nothing was deployed. Migration `0046` and ClickHouse migration 25 ran on SQLite / embedded ClickHouse
  (tests and the development server), not on PostgreSQL 16 / ClickHouse 24.8 servers.
* `nginx -t` on the changed `frontend/nginx.conf` (no nginx or Docker on this machine).
* An end-to-end load test; only the ingestion CPU cost was measured (`RUM_DEPLOYMENT.md` §3).
* Browsers other than Chrome; the SDK's collectors use standard APIs with feature checks but were not run in Safari or
  Firefox.
