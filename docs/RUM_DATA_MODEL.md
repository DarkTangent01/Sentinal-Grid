# Sentinel RUM — data model

Configuration lives in PostgreSQL (Alembic migration `0046_rum`, additive: five new tables, nothing existing changed).
Events live in ClickHouse (`backend/app/db/ch_schema.py` migration 25, two new tables).

## 1. PostgreSQL

### `rum_applications`

| Column | Type | Notes |
|---|---|---|
| `id` | int PK | used as `app_id` in ClickHouse |
| `name` | varchar(128) unique | |
| `app_key` | varchar(40) unique | public identifier `rum_` + 24 hex characters |
| `description` | text | |
| `enabled` | bool | disabled applications get 403 at ingestion |
| `environments` | JSON list | names accepted at ingestion; empty = any |
| `allowed_origins` | JSON list | `https://app.example.com`, `https://*.example.com`; empty = every batch refused |
| `sample_rate`, `error_sample_rate` | float 0..1 | |
| `privacy` | JSON | see `RUM_PRIVACY.md`; missing keys take `rum/model.py PRIVACY_DEFAULTS` |
| `retention_days` | int 1..400 | copied into each event row as `ttl_days` |
| `url_groups` | JSON list `[{pattern, name}]` | fnmatch patterns → page group names |
| `thresholds` | JSON `{rule_key: {param: value}}` | per-application alert overrides |
| `created_by`, `created_at`, `updated_at` | | |

### `rum_keys`

Client tokens. `app_id` (FK, cascade), `name`, `prefix` (first 10 characters, for display), `key_hash` (SHA-256 of the
token, unique — the token itself is never stored), `created_by`, `created_at`, `last_used_at`, `revoked_at`
(null = active; a future time = rotated, valid until then).

### `rum_members`

`app_id`, `user_id` (both FK, cascade), `role` (`viewer` \| `manager`); unique (`app_id`, `user_id`).

### `rum_error_groups`

One row per (`app_id`, `fingerprint`), unique. `kind`, `message` (normalised), `source` (top stack frame),
`first_seen`, `last_seen`, `count`, `status` (`open` \| `resolved` \| `ignored`; a resolved group that recurs reopens),
`last_release`, `sample_stack`, `updated_by`. Fingerprint = SHA-256 (32 hex) of kind + normalised message (numbers, quoted values,
ids removed) + top frame with bundle hashes removed, so the same error in a new build stays in the same group.

### `rum_source_maps`

Unique (`app_id`, `release`, `file_url`). `content` (the map, ≤ 8 MB), `size`, `uploaded_by`, `uploaded_at`. Read only
when an error is shown; never served to browsers.

## 2. ClickHouse

### `rum_events`

One row per accepted event. `MergeTree`, `PARTITION BY toYYYYMMDD(ts)`, `ORDER BY (app_id, type, ts)`,
`TTL toDateTime(ts) + toIntervalDay(ttl_days)` (per-row retention), bloom-filter indexes on `session_id` and
`fingerprint`.

| Column | Type | Content |
|---|---|---|
| `ts`, `received` | DateTime64(3, UTC) | event time (from the browser, validated) and arrival time |
| `app_id` | UInt32 | |
| `env`, `release` | LowCardinality(String), String | |
| `session_id`, `view_id` | String | random ids from the SDK; not linked to a person |
| `user_hash` | String | empty unless the application allows user ids; then SHA-256 of application id + the SDK's hash (truncated to 32 hex) |
| `type` | LowCardinality | `view`, `vital`, `error`, `request`, `resource`, `action`, `custom` |
| `page`, `page_group`, `referrer` | String | sanitised path; group (`/orders/:id` or a named group); referrer host + path |
| `name`, `value`, `rating` | | vital name / resource kind / action name; milliseconds (CLS unitless); `good` \| `needs-improvement` \| `poor` |
| `nav_type` | LowCardinality | navigate, reload, back_forward, prerender, route, manual |
| `method`, `url_host`, `endpoint`, `status`, `ok`, `size` | | API calls and resources: grouped path, HTTP status (0 = network error), success flag, bytes |
| `message`, `fingerprint`, `stack` | String | errors (message ≤ 1000, stack ≤ 8000 characters); clicks: `message` = CSS selector |
| `browser`, `browser_version`, `os`, `device`, `country`, `region`, `conn` | | derived on the server from the user agent and the (not stored) client address; `conn` from the Network Information API |
| `attrs` | Map(String, String) | global and event attributes (≤ 20) |
| `ttl_days` | UInt16 | retention of this row |

There is no column for the client address, the raw user agent, cookies, request or response bodies, or form values.

### `rum_ingest_stats`

One row per batch (plus one per further refusal reason): `ts`, `app_id`, `accepted`, `rejected`, `reason`, `bytes`
(only on the batch's first row), `sdk`. `MergeTree`, monthly partitions, 30-day TTL. Feeds Ingestion Health.

## 3. Shared tables used

* `alerts` — RUM alerts, `rule_key` prefix `rum_`, `group_key = app:<id>|<env>`, evidence with `app_id`, `application`,
  `env` and the measured values.
* `alert_rules` — the nine RUM rules (`ensure_default_rules(s, "rum")` at bootstrap).
* `audit_log` — every application, key, member, source map and error-status change.

## 4. Sizing

An event row is about 150–300 bytes uncompressed and 30–60 bytes compressed (mostly LowCardinality columns and sorted
ids). A page view typically produces 10–30 rows (view, 4–7 vitals, requests, resources, clicks). See
`RUM_DEPLOYMENT.md` for volume estimates.
