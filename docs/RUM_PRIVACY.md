# Sentinel RUM — privacy

Sentinel RUM measures the performance and reliability of web applications. It is designed to collect no personal data
by default. This document lists what is collected, what is not, and the settings that control it. Each guarantee
names the code and test that enforce it.

## 1. Defaults (per application, **Applications → Privacy**)

| Setting | Default | Effect | Enforced in |
|---|---|---|---|
| Anonymise client addresses | on | IPv4 /24, IPv6 /48 before geolocation | `sanitize.anonymize_ip`, `ingest.locate` |
| Remove query strings | on | page, referrer, request and resource URLs lose their query string except kept keys | SDK `privacy.sanitizeUrl` and server `sanitize.clean_url` (both) |
| Query keys to keep | none | names whose values are kept | same |
| Extra redaction patterns | none | regular expressions; matching path segments become `:redacted` | `sanitize.clean_url` |
| Respect Do Not Track / GPC | on | `DNT: 1` or `Sec-GPC: 1` → nothing recorded (SDK does not start; server refuses with 202) | SDK `Recorder.active`, `rum_ingest.ingest` |
| Wait for consent | off | SDK records nothing until `setConsent(true)` | SDK `Recorder.active` |
| Accept a user identifier | off | `setUser()` values are discarded unless enabled | `ingest.build_rows` |
| Geolocation precision | region | `region`, `country` or `none` | `ingest.locate` |

The server sends `strip_query`, `keep_query_keys`, `respect_dnt` and `require_consent` back to the SDK with every
batch, so tightening a setting in Sentinel takes effect in browsers without redeploying the site (the SDK only ever
applies the stricter of its own and the server's value).

## 2. Never collected

* The client IP address (used in memory for geolocation and rate limiting, never written; there is no column for it).
* The raw user agent (parsed into browser, version, OS and device class; the string is discarded).
* Form field values, typed text, page text, cookies, `localStorage`/`sessionStorage` contents.
* Request or response bodies and headers of API calls.
* Screen recordings: **session replay is not implemented**. It is on the roadmap (R2.7) only as opt-in, with all text and
  inputs masked in the browser, and would need its own review against this document.

## 3. Collected, and how it is reduced

| Data | Reduction |
|---|---|
| URL paths | query strings removed; numeric ids, UUIDs, long hex/base64 tokens and e-mail addresses in path segments replaced (`/orders/:id`, `:email`, `:token`) before storage, on the server even if a non-standard client sends them |
| Clicks | the element's CSS-like selector (tag, id, classes, `data-*`/`aria` labels), never its text |
| Errors | message and stack trace as thrown by the application; messages are truncated (1000 characters). Applications must not put personal data in error messages; `beforeSend` can scrub them in the browser |
| Session id | random, per browser tab, in `sessionStorage`; expires after 30 minutes idle or 4 hours; not linked to an account |
| User id (if enabled) | SHA-256 in the browser, then SHA-256 again with the application id on the server, so the same user cannot be linked across applications and the original id is not recoverable from Sentinel |
| Location | country and region from the (truncated) address; no city, no coordinates |
| Attributes | ≤ 20 per event, 256 characters each; documented as "never personal data" |

## 4. Retention and deletion

* Each application has a retention of 1–400 days (default 30). Every event row stores its retention (`ttl_days`) and
  ClickHouse deletes it when it expires. Lowering the retention applies to new data; to remove older data sooner,
  delete and purge the application, or run a targeted `ALTER TABLE rum_events DELETE WHERE app_id = …` as an operator.
* Deleting an application with **purge** removes its events immediately (ClickHouse mutation) as well as its
  configuration, tokens, members, error groups and source maps.
* Ingestion statistics (counts only) are kept 30 days.

## 5. Access

Only Sentinel administrators and the application's members can see its data (`SENTINEL_RUM_ARCHITECTURE.md` §5). Every
configuration change is in the audit log.

## 6. For the site owner

* Mention performance and error monitoring in the site's privacy notice; with `requireConsent: true`, connect
  `setConsent()` to the consent banner.
* Keep personal data out of URLs (use POST bodies or path-less identifiers) — the SDK and server reduce, but cannot
  recognise every identifier format. Add patterns under **Extra redaction patterns** for formats specific to the site.
* Do not pass e-mail addresses or names to `setUser()`, `globalAttributes` or `addAction` attributes.

## 7. Tests

`backend/tests/test_rum.py::test_ingest_validation_privacy_and_retention` (query values never stored, no address or user
agent column, per-row retention), `test_ingest_refusals` (DNT, GPC, bots, origins), `test_url_sanitisation_and_grouping`;
`rum-sdk/test/sdk.test.ts` (URL sanitising in the browser, consent, DNT, user id hashing).
