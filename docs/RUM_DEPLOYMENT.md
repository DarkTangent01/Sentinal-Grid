# Sentinel RUM — deployment

Sentinel RUM ships in the existing backend image and Compose/Kubernetes deployment: no new service, no new
infrastructure. Architecture: `SENTINEL_RUM_ARCHITECTURE.md`.

## 1. What a release adds

| Part | How it is applied |
|---|---|
| PostgreSQL tables `rum_*` | Alembic `0046_rum` (additive), run by the `migrate` job as usual |
| ClickHouse tables `rum_events`, `rum_ingest_stats` | ClickHouse schema migration 25 (`CREATE TABLE IF NOT EXISTS`), applied at API start-up |
| API routes `/api/rum/*` | included in the all-products API; `create_app(product="rum")` / `PRODUCT=rum` for a RUM-only API |
| Worker loop `rum_alerts` | on worker shard 0 (all products) or a `PRODUCT=rum` worker |
| Alert rules | `ensure_default_rules(s, "rum")` at bootstrap: nine rules, enabled |
| UI | `/rum/*` pages in the all-products UI build; `VITE_PRODUCT=rum` builds a RUM-only UI |
| nginx | `location = /api/rum/ingest`: 256 KB bodies, own `rum` rate zone (100 r/s per address, burst 200) |

Deploy with the usual procedure (`DEPLOYMENT_AND_ROLLBACK_GUIDE.md`: `scripts/deploy.sh` dry run, then `--apply`).
Rollback: the new tables are unused by older releases; no data migration is needed either way.

Users need the **Sentinel RUM** product on their account (Settings → Users) to see the RUM pages; administrators have
it by default when they have all products.

## 2. Network

* Browsers of the monitored sites must reach `https://<sentinel host>/api/rum/ingest` (TCP 443). If Sentinel is only
  reachable on an internal network, only internal applications can be monitored; for public sites expose **only**
  `POST /api/rum/ingest` and `OPTIONS /api/rum/ingest` through the internet-facing reverse proxy or load balancer, never
  the rest of `/api/` or the UI.
* The client address must reach the backend in `X-Forwarded-For` from a trusted proxy (as for the rest of the API) for
  geolocation and per-address rate limits.
* Monitored sites with a Content Security Policy add the Sentinel host to `connect-src`.
* Geolocation uses the GeoLite2 databases already used by the SIEM (`deploy/geoip`); without them country/region are
  empty.

## 3. Capacity

Measured (2026-12-20, Apple M-series laptop core, `build_rows` on 500-event batches with views, vitals, requests,
resources, clicks and errors, no GeoIP): **about 116,000 events per second per core** for validation and sanitising,
4.3 ms per 500-event batch. HTTP handling, GeoIP lookup, the ClickHouse insert and error-group updates add to this; no
end-to-end load test against a production-size ClickHouse has been run yet.

Typical volume: a page view produces 10–30 events; the SDK sends a batch every 5 s while a page is active, and on
page hide.

| Monitored traffic | Events per day | Stored per day (compressed, ~40 B/event) | 30-day retention |
|---|---|---|---|
| 10,000 page views/day | ~200,000 | ~8 MB | ~0.25 GB |
| 1 million page views/day | ~20 million | ~0.8 GB | ~24 GB |
| 10 million page views/day | ~200 million | ~8 GB | ~240 GB |

Above a few million page views per day per application, lower `sample_rate` (sampling is per session, so sampled
sessions stay complete) before adding hardware. The per-application limit of 20,000 batches/min caps any single
application at about 330 batches/s regardless of traffic.

Reads: every analytics query filters on the primary key prefix (`app_id`, `type`, `ts`) and reads one application's
range only. 30-day ranges on the largest row above scan billions of rows; if those pages become slow, add the
materialised views planned as roadmap item R2.9.

## 4. Retention and disk

* Per-application retention (1–400 days) is enforced by ClickHouse row TTL; expired parts are dropped during merges.
* Include `rum_events` in the disk-usage estimate for the ClickHouse volume (`OPERATIONS.md`). The disk-usage alert
  (roadmap R0.1) covers RUM like every other table.
* Backups: `scripts/backup.sh` includes PostgreSQL (configuration, tokens as hashes, error groups, source maps).
  RUM events in ClickHouse follow the same ClickHouse backup policy as the other event tables.

## 5. Operating checks

| Check | Where |
|---|---|
| A site sends data | RUM → Ingestion Health (accepted events, last event, refusal reasons) |
| Refused batches | Ingestion Health reasons; `origin_not_allowed` is the most common installation mistake |
| Alert evaluation runs | worker log "RUM alert evaluation"; `rum_no_data` alerts when an application stops sending |
| Key rotation | Applications → Keys: the old token's expiry is shown; revoked tokens stop within 60 s |

## 6. Not verified yet

* An end-to-end load test (HTTP → ClickHouse) on production hardware.
* The nginx configuration change was not checked with `nginx -t` (no nginx or Docker on the development machine); the
  first deployment's dry run must validate it.
