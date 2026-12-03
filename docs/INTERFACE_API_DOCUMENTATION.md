# Interface monitoring API

**Base:** `/api/devices`. Every endpoint:
- requires a signed-in session (`current_user`);
- applies the caller's NMS site scope.

A device outside the scope behaves as if it does not exist (404 or absent from lists). Changes (PATCH) require an
administrator and are audited. Times are ISO 8601 UTC.

**Interface identity** is the pair **device id + ifIndex** (`{sid}`, `{ifx}`). An ifIndex alone is meaningless across
devices.

**Counters and rates** are the increments and rates over the last valid poll interval. A `null` means "not reported by
the device or no valid sample yet". It is never 0.

## GET /interfaces/summary

Infrastructure-wide (or filtered) counts from the latest collected state.

**Query:**
- `device_id` (repeatable)
- `site`
- `vendor`
- `device_type`

```json
{"devices": {"total": 4, "monitored": 4, "up": 3, "not_up": 1},
 "interfaces": {"total": 30, "physical": 22, "up": 24, "down": 6, "admin_down": 0, "errors": 1, "discards": 0,
                "high_util": 0, "attention": 1, "no_data": 3},
 "high_util_pct": 85, "at": "2026-12-02T10:00:00+00:00"}
```

**Field definitions:**

| Field | Definition |
|---|---|
| `down` | Admin up and oper not up |
| `admin_down` | Admin down |
| `errors` | Errors or CRC in the last interval |
| `high_util` | Either direction at or above the global high level |
| `attention` | `errors` or `high_util` |
| `no_data` | No valid sample in 15 minutes |

## GET /interfaces/devices

Device selector.

**Query:**
- `q`: hostname, sysName, FQDN or management IP (substring)
- `vendor`, `device_type`, `site`, `device_id` (repeatable)
- `limit` (1–500, default 50)
- `offset`

```json
{"total": 2, "vendors": ["cisco", "ruckus"], "device_types": [{"key": "switch", "label": "Switch"}],
 "items": [{"id": 2, "name": "WH1-DIST-SW01", "address": "192.0.2.2", "vendor": "cisco", "model": "C9300-48P",
            "product_line": "Catalyst", "device_type": "switch", "site": "Warehouse-1", "state": "up", "monitoring": "active",
            "last_poll_at": "…", "last_success_at": "…", "poll_interval_seconds": 60,
            "interfaces": 8, "up": 6, "down": 2, "with_errors": 0}]}
```

## GET /interfaces

The interface inventory, in global mode or device mode.

**Query:**

| Parameter | Values |
|---|---|
| `device_id` | repeatable, max 500. **Exactly one value = device mode:** the response carries `device`; 404 if the device is unknown or out of scope. |
| `q` | interface name, alias or description; in global mode also the device hostname or management IP |
| `site`, `vendor`, `device_type` | device filters |
| `layer` | `physical` \| `logical` |
| `kind` | `physical` \| `lag` \| `svi` \| `virtual` |
| `oper` | `up` \| `down` (not up) |
| `admin` | `up` \| `down` \| `testing` |
| `quick` | `down` \| `admin_down` \| `attention` \| `errors` \| `discards` \| `high_util` \| `no_data` \| `changed` \| `unmonitored` |
| `min_util`, `min_speed_mbps`, `vlan`, `lag` | as before |
| `sort` | `util` \| `traffic` \| `errors` \| `discards` \| `speed` \| `name` \| `ifindex` \| `device` \| `changed` \| `last_poll` \| `oper` \| `admin` |
| `desc` | boolean |
| `limit` | 1–1000, default 100 |
| `offset` | paging offset |

Ties are broken by `(switch_id, ifindex)`, so paging is stable.

```json
{"total": 8, "limit": 50, "offset": 0,
 "device": {"id": 2, "name": "WH1-DIST-SW01", "address": "192.0.2.2", "vendor": "cisco", "model": "C9300-48P", "state": "up", "…": "…"},
 "items": [{"switch_id": 2, "switch": "WH1-DIST-SW01", "device_address": "192.0.2.2", "device_vendor": "cisco", "device_state": "up",
            "ifindex": 9, "name": "Gi1/0/1", "alias": "AP-ROW-A", "descr": "GigabitEthernet1/0/1", "kind": "physical",
            "admin": "up", "oper": "up", "speed_bps": 1000000000, "speed_source": "ifHighSpeed",
            "rx_bps": 4.4e7, "tx_bps": 4.5e7, "rx_util": 4.4, "tx_util": 4.5,
            "in_errors": 0, "out_errors": 0, "crc": null, "in_discards": 0, "out_discards": null, "discards": 0,
            "last_change_at": "…", "last_sample_at": "…", "flags": [], "monitored": true, "thresholds": {}}]}
```

`device` is `null` in global mode.

## GET /interfaces/export.csv

The same filters as `/interfaces` (except paging and sort), up to 50,000 rows.

**Columns:** device, management_ip, site, ifindex, interface, alias, kind, admin, oper, speed_bps, rx_bps, tx_bps,
rx_util_pct, tx_util_pct, in_errors, out_errors, crc, in_discards, out_discards, last_sample_at.

Cells are formula-escaped.

## GET /{sid}/interfaces/{ifx}

One interface with its parent device: `{"device": {…}, "interface": {…}}`. Returns 404 when the device or the ifIndex on
that device is unknown or out of scope.

## GET /{sid}/interfaces/{ifx}/bandwidth

Stored history and statistics (existing endpoint, extended).

**Query:**
- `range`: `15m`, `1h`, `6h`, `24h`, `7d`, `30d`, `90d`, `365d`;
- or `start` + `end` (at most 400 days);
- `compare`: `previous` \| `day` \| `week`.

**Resolution:** per poll up to 2 days, then the 5-minute rollup (≤ 90 days), then hourly.

**Points:** `t`, `rx_bps`, `tx_bps`, `rx_bps_max`, `tx_bps_max`, `rx_util`, `tx_util`, `errors`, `discards`,
`in_errors`, `out_errors`, `in_discards`, `out_discards`, `down`, `gap`.

**Null values:**
- From per-poll samples, a counter value is `null` when the device reported none in that interval.
- Statistics `errors.in/out` and `discards.in/out` are `null` when no sample in the window reported them.
- Rollups store sums, so a never-reported counter reads 0 there. Use the per-poll range when the distinction matters.

## GET /{sid}/interfaces/{ifx}/states

Admin and operational state periods from the per-poll samples (raw retention, 35 days by default). Same `range`,
`start` and `end` parameters as `/bandwidth`.

```json
{"device": {"id": 2, "name": "WH1-DIST-SW01"}, "ifindex": 11, "start": "…", "end": "…", "covered_from": "…",
 "changes": 1, "truncated": false,
 "periods": [{"oper": "up", "admin": "up", "from": "…", "last_seen": "…", "samples": 3},
             {"oper": "down", "admin": "up", "from": "…", "last_seen": "…", "samples": 3}],
 "source": "switch_if_samples (one sample per poll; a change between two polls shows at the second)"}
```

At most the last 500 periods are returned (`truncated` says when more existed).

## PATCH /{sid}/interfaces/{ifx} (admin)

Unchanged. Body: `{"monitored": bool, "thresholds": {"util_warn_pct": 0-100, …}}`.

## Errors

| Status | Meaning |
|---|---|
| 401 | Not signed in |
| 403 | Not allowed (PATCH by a non-admin) |
| 404 | Unknown or out-of-scope device or interface |
| 422 | Invalid parameter (bad sort, `limit` above the maximum, custom range without both ends, range over 400 days) |
