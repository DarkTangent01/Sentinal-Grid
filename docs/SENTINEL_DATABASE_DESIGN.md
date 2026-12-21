# Sentinel traffic observability: database design

ClickHouse holds flow telemetry; Postgres holds configuration and enrichment. Every change is an additive, versioned
migration in `backend/app/db/ch_schema.py` (ClickHouse) or Alembic (Postgres); nothing is rewritten or dropped.

## ClickHouse

### `flows`: raw normalised records (migrations 19, 22, 24)

| Column | Type | Meaning |
|---|---|---|
| ts | DateTime UTC | flow **end** when the export carries it (v5 / v9 `last`, IPFIX 151 / 153), else export time; sFlow: receive time |
| flow_start | DateTime UTC, default `ts` | flow start (v5 / v9 `first`, IPFIX 150 / 152); `= ts` when unknown. Duration = `ts − flow_start` |
| exporter, device_id, version | | exporting device, inventory id, `netflow5` / `netflow9` / `ipfix` / `sflow5` |
| in_if, out_if | UInt32 | ifIndex on the exporter |
| src_ip, dst_ip | String | IPv4 or IPv6 text |
| src_port, dst_port | UInt16 | 0 for ICMP / ICMPv6 and protocols without ports |
| proto | UInt8 | IP protocol number |
| icmp_type, icmp_code | UInt8 | ICMP / ICMPv6 message (0 / 0 otherwise) |
| tos | UInt8 | IP ToS / traffic class byte (DSCP = tos >> 2) |
| flow_dir | UInt8, default 255 | exporter direction (IE 61): 0 ingress, 1 egress, 255 unknown |
| bytes, packets | UInt64 | **estimates when `sampling > 1`** (already multiplied by the rate) |
| sampling | UInt32 | 1 = unsampled. Sources: v5 header, v9 / IPFIX record (IEs 34, 50, 305 / 306) or the exporter's sampler options record (scoped per exporter + observation domain [+ sampler id]); sFlow sample rate |
| vlan, dst_vlan | UInt16 | |
| src_mac, dst_mac | String | when exported / in sFlow headers; returned only with the "sensitive" permission |
| tcp_flags | UInt8 | cumulative OR of TCP flags (0 for non-TCP) |
| l7 | LowCardinality(String) | packet-head evidence from sFlow samples (`tls`, `http`, `ssh`, `quic-*`) |

Engine `MergeTree`, `PARTITION BY toYYYYMMDD(ts)`, `ORDER BY (exporter, ts)`, `TTL ts + 30 DAY`.

Data-skipping indexes (migration 24): `idx_flows_src_ip`, `idx_flows_dst_ip`, `bloom_filter(0.01) GRANULARITY 4`.
They serve the address filters used by the host page, Flow Records and talkers / conversations with `src`, `dst` or
`ip`. They are built for parts written after the migration; older parts expire within the 30-day TTL. Running
`ALTER TABLE flows MATERIALIZE INDEX …` is possible but rewrites every part: do it only off-peak, if needed.

Rows written before migration 24 read the defaults: no duration, no ICMP message, DSCP 0, direction unknown. The API
reports a missing duration as `null`, never 0.

### Rollups (materialized views, unchanged)

| Table | Grain | Keys | TTL | Read by |
|---|---|---|---|---|
| `flows_conv_hourly` | hour | src, dst, proto, service port, server side, exporter, vlan, l7 | 35 d | traffic API for windows > 6 h |
| `flows_if_hourly` | hour | exporter, device, in / out ifIndex, vlan, proto, port (no addresses) | 400 d | interface and long-range views |
| `flows_talkers_hourly` | hour | src, dst | 90 d | legacy `/api/nms/flows` only (deprecation candidate) |

ICMP rows now carry port 0, so they collapse into one conversation per host pair instead of one per ICMP message.

### Query sizing

- Raw reads are bounded: ≤ 6 h for analytics (else rollups), ≤ 24 h and ≤ 500 rows per page for Flow Records.
- All values are bound parameters; column and expression names come from fixed server-side tables.

## Postgres (unchanged by Priority 1)

`traffic_signatures`, `traffic_networks`, `traffic_vlan_policies`, `traffic_rules`, `traffic_ip_info` (enrichment, 30-day
expiry), `alerts` (detections), plus traffic settings in the settings table.
