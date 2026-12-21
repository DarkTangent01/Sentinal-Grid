# Sentinel traffic visualisation: graph API

Base path `/api/nms/traffic`; authentication, `nms.traffic.view` permission, site scope, the common filters and
time-range rules are those of `SENTINEL_API_REFERENCE.md`. Implementation: `backend/app/traffic/visual.py`. Results
are cached for 20 s per (endpoint, filters, parameters).

## GET `/series`

Time series for the throughput & activity chart.

| Parameter | Values |
|---|---|
| `compare` | `true` adds `previous`: the same window one period earlier, aligned to the current buckets |

Response: `bucket_seconds`, `source`, `hosts_available`, `notes`, `points[]` with
`t` (bucket start, UTC), `seconds` (part of the bucket inside the window), `partial`, `bytes`, `bps`, `packets`, `pps`,
`flows`, `flow_rate`, `sources`, `destinations`, `conversations` (null when only interface rollups answer),
`inbound_bps`, `outbound_bps`, `internal_bps`, `transit_bps`.
`previous`: `start`, `end`, `points[]` (same fields, `t` shifted forward by one period), `complete` (false when the
earlier window starts before the source table's retention), `note`.

## GET `/heatmap`

| Parameter | Values |
|---|---|
| `metric` | `bytes` (default), `packets`, `flows` |
| `tz` | IANA time zone (validated against the server's tz database), default `UTC` |

Response: `cells[]` `{dow (1 = Monday), hour, total, hours, avg, avg_bps}`; `slots[]` `{dow, hour, hours}` (how many
of each hour lie in the window since collection started); `collection_start`; `notes` (includes a note for half- /
quarter-hour zones when hourly rollups answer).

## GET `/matrix`

| Parameter | Values |
|---|---|
| `rows`, `cols` | `src_net`, `dst_net`, `src_vlan`, `dst_vlan`, `src_host`, `dst_host`, `app`, `category`, `proto`, `service`, `direction` |
| `metric` | `bytes`, `packets`, `flows` (ranks the axes and colours the cells) |
| `top` | 2–20 values per axis (default 12); the rest is folded into `Other` |

Response: `rows[]` / `cols[]` `{key, label, total, filter}` (`filter`: the traffic filter that isolates the value, or
null), `cells[]` `{row, col, bytes, packets, flows, conversations}`, `total`, `notes`.

## GET `/sankey`

| Parameter | Values |
|---|---|
| `path` | 2–4 comma-separated dimensions from the list above, e.g. `src_net,dst_net,app` |
| `metric` | `bytes`, `packets`, `flows` |
| `top` | 2–15 values per column (default 8) |

Response: `labels` (column titles), `nodes[]` `{id ("<column>|<key>"), column, dim, key, label, filter, value}`,
`links[]` `{source, target, value}`, `total`, `notes`. Every column sums to `total`.

## Errors

`422` for parameters outside the allowed patterns, `400` for an unknown time zone, a path of the wrong length or a
dimension that needs addresses when only interface rollups can answer.
