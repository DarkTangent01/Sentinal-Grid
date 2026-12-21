# Sentinel traffic observability: implementation roadmap

Follows `SENTINEL_ARCHITECTURE_AUDIT.md` (finding ids C*, S*, F* refer to it). Each step is one reviewable change with
its own tests, shipped only on an explicit deploy request. ClickHouse changes are additive (new columns with defaults,
new indexes, new tables); nothing is rewritten or dropped.

## Priority 1: correct numbers (this change)

| Step | Findings | Deliverable | Acceptance |
|---|---|---|---|
| 1.1 Options-template sampling | C1 | v9 / IPFIX options templates parsed; sampling rate kept per exporter + observation domain (and per sampler id when the exporter uses one); data records without an in-record rate use it | A v9 export with a 1:1000 sampler option scales bytes / packets by 1000 and stores `sampling = 1000`; data before the option stays unscaled and is labelled exact |
| 1.2 Flow start / end | C2 | `flow_start` column; v5 / v9 first / last converted from sysUptime, IPFIX IEs 150–153; `ts` = flow end when known | Known start / end and duration from synthetic v5 / v9 / IPFIX; sFlow keeps receive time with start = ts |
| 1.3 ICMP type / code | C3 | `icmp_type`, `icmp_code` columns; v5 / v9 dst_port encoding moved out of the port fields; IEs 32 / 139 / 176–179; sFlow ICMP / ICMPv6 header | ICMP echo request from v5, v9, IPFIX and sFlow stores type 8 code 0 and ports 0 / 0 |
| 1.4 DSCP | C4 | `tos` column from v5 / IE 5 / IE 195 / IP header | DSCP EF (46) round-trips from each format |
| 1.5 Fragment / extension-header safety | C5 | sFlow parser skips ports for non-first IPv4 fragments; walks IPv6 extension headers | Fragment yields ports 0; IPv6 with a hop-by-hop header yields the right ports |
| 1.6 Direction field | C6 | `flow_dir` column (0 ingress, 1 egress, 255 unknown) from IE 61 | Stored; no change to dedup yet |
| 1.7 Address skip indexes | S1 | `bloom_filter` indexes on `src_ip`, `dst_ip` | Present on new parts (`system.data_skipping_indices`) |
| 1.8 Raw flow API / UI | — | Flow Records show duration, ICMP type / code, DSCP | API test + browser check |

## Priority 2: hosts, conversations, explorer

| Step | Findings | Deliverable |
|---|---|---|
| 2.1 Host inventory | F1 | `flows_hosts_daily` rollup (host, exporter, bytes in / out, packets, peers, first / last); `GET /traffic/hosts` with search, sort, paging, classification (internal, external, private, public, multicast, broadcast, reserved, infrastructure from inventory); Hosts tab |
| 2.2 Host timeline | F1 | activity per hour from the rollup on the host page |
| 2.3 Flow explorer v2 | F2 | filter groups (AND within, OR across), byte / packet ranges, saved queries (Postgres, per user, shareable), query history; same 24 h / 500-row bounds |

## Priority 3: application and protocol intelligence

| Step | Findings | Deliverable |
|---|---|---|
| 3.1 TCP flags in rollups | F3 | `rst_flows`, `fin_flows` in `flows_conv_hourly` (new columns; the view is recreated from the new select for new data only) |
| 3.2 TCP / ICMP analytics | F3, F4 | Protocols tab sections: SYN-only ratio, resets by destination, ICMP types and codes, unreachable / time-exceeded trends; labelled "from flow flags, not packet retransmission analysis" |
| 3.3 ASN / country | F5 | aggregate views from `traffic_ip_info` joined at query time (top 2,000 destinations are enriched); coverage shown |

## Priority 4: security and anomaly detection

| Step | Findings | Deliverable |
|---|---|---|
| 4.1 Beaconing | F6 | periodicity score per (internal host, external destination) from minute buckets: interval regularity + count, learning period, allowlist |
| 4.2 Large transfer | F6 | upload above a host-relative threshold (baseline) and an absolute floor |
| 4.3 Unusual destination port | F6 | port never used by the host / network in the baseline window |
| 4.4 Connection-rate spike | F6 | flows per minute far above the host's baseline |

Every detection reuses the existing rule model (key, severity, params, evidence, explanation, allow lists).

## Priority 5: performance and history

- Measure raw-read latency for 1 h / 6 h windows on production; add a 1-minute rollup only if p95 > 2 s.
- Direction-aware dedup policy (C6) as a setting.
- Deprecate `flows_talkers_hourly` and `/api/nms/flows/*` (S3).

## Not planned

- TLS decryption, payload inspection beyond what sFlow headers already carry, or inferring DNS names from flows.
- Replacing ClickHouse: it is the right store for this volume (append-only, columnar, TTL, materialized rollups).
