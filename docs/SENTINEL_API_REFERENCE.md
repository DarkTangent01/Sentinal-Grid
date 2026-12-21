# Sentinel traffic observability: API reference

Base path `/api/nms/traffic`. Session cookie authentication; site scope applies to every read. Permissions: `view`
(reads), `sensitive` (MACs, domains, reverse DNS), `detections`, `export`, `rules_manage`, `collectors_manage`.
Reads are rate-limited per user. Legacy `/api/nms/flows/summary` and `/api/nms/flows/top` remain for compatibility.

## Common filters (query string, all optional)

`range` (`5m` `15m` `1h` `6h` `24h` `7d` `30d`) or `start` + `end` (ISO 8601, ≤ 30 days), `exporter`, `interface`,
`vlan`, `site`, `app`, `category`, `confidence`, `proto`, `port`, `src`, `dst`, `ip` (either side; address or CIDR,
IPv4 or IPv6), `direction` (`east_west` `outbound` `inbound` `transit`). Lists take `sort`, `limit` (≤ 500), `offset`
(≤ 100,000).

Every analytics response carries `source` (`raw records` ≤ 6 h, else hourly rollups), the resolved window, and
`notes` explaining sampling / configuration caveats.

## Reads

| Method, path | Returns |
|---|---|
| GET `/overview` | `kpis` (bytes, packets, flows, sources, destinations, conversations, applications, protocols, avg_bps, peak_bps, peak_bucket_seconds, **avg_pps**, inbound, outbound, internal, external, transit, unknown, suspicious, sampled_bytes, measured_bytes), **`transport`** `{tcp, udp, icmp, other}: {bytes, packets, flows}` (ICMPv6 counted with ICMP), `networks_configured`, `notes` |
| GET `/applications`, `/protocols`, `/web` | per application (with category, confidence), per IP protocol, QUIC / web split |
| GET `/top-sources`, `/top-destinations` | talkers with identity / enrichment, peers, avg / peak bps |
| GET `/conversations` | host pairs with service port, direction, first / last, sampling |
| GET `/flows` | raw records, newest first, windows ≤ 24 h. Each item: ts (flow end), exporter, device, version, in_if, out_if, src_ip, dst_ip, src_port, dst_port, proto, proto_name, bytes, packets, vlan, sampling, estimated, tcp_flags, l7, app, confidence, direction, and since Priority 1: **flow_start**, **duration_s** (`null` when unknown), **icmp** (`{type, code, name}` or `null`), **tos**, **dscp**, **dscp_name**, **flow_dir** (`ingress` / `egress` / `null`). MACs only with `sensitive`. |
| GET `/vlans`, `/vlan-matrix`, `/interfaces`, `/trends`, `/domains` | VLAN, inter-VLAN, interface (SNMP speed for utilisation), time series, DNS-log domains |
| GET `/collectors` | exporter health: datagrams, records, decode errors, missing templates, unknown senders, last seen |
| GET `/hosts/{addr}`, `/baseline/{addr}` | host profile (identity, enrichment, apps, peers, trend) and its hour-of-day baseline band |
| GET `/options` | values for filter pickers |
| GET `/export/{view}.csv` | CSV of a view (`export` permission); cells are neutralised against spreadsheet formula injection |

## Detections

GET `/detections`, GET / PATCH `/detections/{id}`, POST `/detections/{id}/suppress`; GET `/detection-rules`,
PUT `/detection-rules/{key}` (enable, severity, thresholds, exclusions).

## Configuration (`rules_manage`)

CRUD on `/rules`, `/signatures`, `/networks`, `/vlan-policies`; GET / PUT `/settings`.

## Compatibility

Priority 1 only adds response fields. No field was removed or changed in meaning, except that ICMP records now report
ports 0 and the ICMP message in `icmp` (previously the v5 / v9 type × 256 + code value appeared as `dst_port`).
