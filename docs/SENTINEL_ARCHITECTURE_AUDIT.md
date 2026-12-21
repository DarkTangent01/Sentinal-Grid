# Sentinel traffic observability: architecture audit

Date: 2026-12-17. Scope: NetFlow / IPFIX / sFlow collection, flow storage, traffic analytics, the Traffic UI and the
pieces they rely on (RBAC, device inventory, alerting). Branch `feature/fortigate-mcp`.

**Short version:** Sentinel already has most of an ntopng-style traffic module: decoders for all four export formats, an
allowlisted collector service, ClickHouse storage with hourly rollups, an analytics API with 42 routes, application
labels with explicit confidence levels, host enrichment (GeoIP / ASN / DNS / firewall application control / reverse DNS),
nine detection rules with baselines, and a 15-tab UI. The work is therefore **correcting and extending**, not building.
The most important findings are correctness problems in flow normalisation (§5.1), not missing charts.

## 1. Components

| Layer | Where | What it does |
|---|---|---|
| Collector service | `backend/app/flows/server.py` (`python -m app.flows`, container `flows`) | UDP 2055 (NetFlow v5/v9), 4739 (IPFIX), 6343 (sFlow). Decodes only datagrams from inventory devices (switch / firewall management address); others are counted and dropped. Batches 5,000 rows or 2 s into ClickHouse. Heartbeat and self-metrics (`selfmon`). |
| Decoders | `backend/app/flows/decode.py` | Pure-Python NetFlow v5, v9, IPFIX (v10, enterprise IEs skipped, variable length), sFlow v5 (flow and expanded flow samples, Ethernet / 802.1Q / IPv4 / IPv6 headers, extended switch record). Template cache per exporter + domain, bounded. Never raises. |
| VLAN attribution | `flows/server.py vlan_of` | 802.1Q tag / exporter field → client MAC from switch MAC tables → sFlow extended-switch VLAN. |
| Storage | `backend/app/db/ch_schema.py` migrations 19 and 22 | `flows` raw (30 d), `flows_conv_hourly` (35 d), `flows_if_hourly` (400 d), `flows_talkers_hourly` (90 d), all fed by materialized views. |
| Query layer | `backend/app/traffic/query.py` | Filter model, source selection (raw ≤ 6 h, else rollups), application / direction / VLAN expressions, cross-exporter dedup. All values are bound parameters. |
| Analytics | `backend/app/traffic/analytics.py` | Overview, applications, protocols, web / QUIC, talkers, conversations, raw flows, VLANs, VLAN matrix, interfaces, trends, domains, collectors. 20 s result cache. |
| Classification | `backend/app/traffic/registry.py` | Port / protocol / ASN / domain signatures (built-in + editable), confidence `confirmed`, `high`, `probable`, `port-based`, `unknown`; ambiguous ports flagged. |
| Networks | `backend/app/traffic/networks.py` | Configured CIDRs with site, VLAN, zone, internal flag; direction `east_west` / `outbound` / `inbound` / `transit`; VLAN policies. |
| Enrichment | `backend/app/traffic/enrich.py` (worker job) | Top 2,000 destinations per run: local GeoIP / ASN, DNS answers from collected DNS logs, firewall application control, optional rDNS (off by default, rate-limited). Stored in Postgres `traffic_ip_info`, 30-day expiry. |
| Identity | `backend/app/traffic/identity_sources.py` | IP → MAC / user from wireless clients, switch MAC tables, sFlow MACs, TACACS. |
| Detections | `backend/app/traffic/detections.py`, `baselines.py` | 9 rules (MQTT, unauthorised SNMP, DNS volume / tunnelling indicators, new external destination, port / host scan, VLAN policy, insecure protocol, behaviour anomaly with 14-day median + MAD, custom rules). Alerts go to the common alert table. |
| API | `backend/app/api/traffic.py` (`/api/nms/traffic/*`) | 42 routes; RBAC permissions view / detections / sensitive (MACs, domains, rDNS) / export / rules / collectors; site scope; rate limiter; CSV export. Legacy `backend/app/api/flows.py` (`/api/nms/flows/*`) is still mounted, but the UI redirects `/nms/flows` to `/nms/traffic`. |
| UI | `frontend/src/pages/nms/Traffic.tsx`, `traffic/model.ts` | Tabs: Overview, Applications, Protocols & QUIC, Top Sources, Top Destinations, Conversations, Flow Records, Devices, VLAN Intelligence, Interfaces, DNS & Domains, Detections, Rules & Signatures, Networks & Settings, Collectors. URL-held filters, drill-down pivots, 60 s refresh on short ranges. |

## 2. Data flow

```
 switch / router / firewall
        │  UDP 2055 / 4739 / 6343   (bound to FLOW_BIND_IP; loopback by default)
        ▼
 flows container ── allowlist (inventory mgmt IPs) ──✗ unknown sender: counted, dropped
        │ decode (v5 | v9 | IPFIX | sFlow) → normalised record, bytes/packets × sampling rate
        │ vlan_of (tag → MAC table → sFlow switch record)
        ▼ batch insert
 ClickHouse flows (raw, 30 d) ──MV──► flows_conv_hourly (35 d)
                               ├─MV──► flows_if_hourly   (400 d)
                               └─MV──► flows_talkers_hourly (90 d, only the legacy API reads it)
        ▲
 api /api/nms/traffic/*  ◄── Postgres: networks, signatures, settings, traffic_ip_info, rules, alerts
        ▲                                  ▲
 Traffic UI                     worker: enrichment job, detection rules, baselines
```

## 3. Flow record schema (`flows`)

| Column | Type | Source |
|---|---|---|
| ts | DateTime UTC | export packet time (v5, v9, IPFIX unless IE 153); receive time (sFlow) |
| exporter, device_id, version | LowCardinality(String), UInt32, LowCardinality(String) | collector |
| in_if, out_if | UInt32 | ifIndex |
| src_ip, dst_ip | String | IPv4 or IPv6 text |
| src_port, dst_port, proto | UInt16, UInt16, UInt8 | |
| bytes, packets | UInt64 | already multiplied by `sampling` |
| vlan, dst_vlan | UInt16 | see VLAN attribution |
| sampling | UInt32 | 1 = unsampled |
| src_mac, dst_mac, tcp_flags, l7 | String, String, UInt8, LowCardinality(String) | migration 22; `l7` is packet-head evidence from sFlow only |

Engine MergeTree, `PARTITION BY toYYYYMMDD(ts)`, `ORDER BY (exporter, ts)`, no data-skipping indexes.

## 4. Capabilities against the requested feature list

| Requested | Status | Notes |
|---|---|---|
| NetFlow v5 / v9 / IPFIX / sFlow, IPv4 + IPv6 | **Present** | see §5.1 for correctness gaps |
| Sampling respected, estimates labelled | **Partial** | header / in-record sampling applied and labelled; options-template sampling ignored (§5.1 C1) |
| Network overview (bytes, packets, flows, sources, destinations, direction split, peak bps, apps, protocols) | **Present** | missing: packets/s, unique-host counts per family, TCP/UDP/ICMP split as KPIs |
| Time ranges 5 m / 15 m / 1 h / 24 h / custom, live refresh | **Present** | 60 s polling, no push |
| Top talkers (sources, destinations, peers, peak, top app, internal/external) | **Present** | |
| Host profile (identity, enrichment, apps, peers, trend, baseline band) | **Present** | `/hosts/{addr}`, `/baseline/{addr}` |
| Host inventory (every host, first / last seen, classification) | **Missing** | no list view; classification is internal / external only |
| Conversations | **Present** | hourly rollup beyond 6 h |
| Application identification with confidence | **Present** | port / ASN / domain / DNS / firewall / sFlow packet-head evidence; no DPI claims |
| TCP analytics | **Partial** | SYN-only counts; no RST / FIN analysis; flags not kept in rollups |
| UDP / QUIC analytics | **Present** | Protocols & QUIC tab |
| ICMP analytics | **Missing** | type / code not collected (§5.1 C3) |
| DNS analytics | **Present (from logs)** | domains from DNS logs; query names never inferred from flows |
| Security detections | **Present (9 rules)** | missing: beaconing, large transfer, unusual port, connection-rate |
| ASN / country distribution views | **Missing** | per-IP enrichment exists, no aggregate view |
| Exporter health | **Present** | Collectors tab (datagrams, decode errors, missing templates, unknown senders) |
| Interface analytics | **Present** | utilisation from SNMP interface speed, not guessed |
| Flow explorer | **Partial** | AND filters, 24 h window, 500 rows; no OR, saved queries or history |
| CSV export, RBAC, site scope, rate limiting | **Present** | |

## 5. Findings

Severity: **H** wrong numbers shown to users, **M** wrong or missing in common setups, **L** minor.

### 5.1 Flow normalisation (correctness)

| # | Sev | Finding | Effect |
|---|---|---|---|
| C1 | H | NetFlow v9 / IPFIX **options templates are skipped** (flowset 1 / set 3). Exporters that announce their sampling rate in an options record (Cisco Flexible NetFlow samplers, IE 34 / 50 / 305 with sampler id IE 48 / 302) get `sampling = 1`. | Bytes and packets under-reported by the sampling factor (e.g. 1:1000), and labelled as exact measurements. |
| C2 | H | **Flow start / end are not stored.** v5 / v9 use the export packet time (v5 and v9 carry `first` / `last` as sysUptime offsets, IPFIX IEs 150–153); only IPFIX IE 153 is honoured. | No flow duration. A long flow exported at its active timeout lands entirely in the export minute, inflating minute-level peaks. |
| C3 | M | **ICMP type / code**: v5 and many v9 exporters encode them in `dst_port` (type × 256 + code); IEs 32 / 139 (v9) and 176–179 (IPFIX) are not read; sFlow ICMP headers are not parsed. | ICMP flows get a bogus "service port" (echo request = 2048) that the port classifier and conversation rollup treat as a real port; no ICMP analytics possible. |
| C4 | L | **DSCP / ToS** not collected (v5 `tos`, IE 5, IPFIX IE 195, IP header in sFlow). | No QoS view. |
| C5 | M | sFlow: **non-first IPv4 fragments** and **IPv6 extension headers** (hop-by-hop, routing, fragment, destination options) are read as if a TCP / UDP header followed. | Garbage ports for fragments; ports missing or wrong for IPv6 with extension headers. |
| C6 | M | **Flow direction** (IE 61) ignored. An exporter configured for both ingress and egress accounting exports each flow twice. Dedup only collapses *different* exporters. | Up to 2× traffic for such exporters. Fixing needs the field first (stored here); the dedup policy is a later, configurable change. |
| C7 | L | The `flows` metric is a record count: for sFlow it counts samples, and a long NetFlow flow split by the active timeout counts several times. | Already labelled "Flow records" in the UI; documented, not changed. |
| C8 | L | IPFIX bidirectional records (RFC 5103 reverse elements) and exporter AS numbers / masks (IEs 9, 13, 16, 17) are not used. | Reverse direction lost for biflow exporters. |

### 5.2 Storage and performance

| # | Sev | Finding |
|---|---|---|
| S1 | M | `flows` is ordered by `(exporter, ts)` with **no skip index on addresses**: an address filter (host page, flow explorer, talkers with `src` / `dst`) reads every row in the time range. A `bloom_filter` index on `src_ip` / `dst_ip` is additive and cheap. |
| S2 | L | Addresses are `String`, not `IPv6`. Converting is a full table rewrite: not justified at current volume. |
| S3 | L | `flows_talkers_hourly` and `/api/nms/flows/*` duplicate `flows_conv_hourly` and `/api/nms/traffic/*`; the UI no longer calls them. The extra materialized view runs on every insert. Candidate for deprecation (not removed: API compatibility). |
| S4 | L | No minute or 5-minute rollup: ≤ 6 h windows read raw rows. Fine at current flow volume; to be measured on production before adding a rollup. |
| S5 | — | Retention by TTL per table (30 / 35 / 90 / 400 d) is appropriate. |

### 5.3 Features

| # | Gap |
|---|---|
| F1 | No host inventory list (all hosts with first / last seen, totals, classification incl. multicast / broadcast / reserved). |
| F2 | Flow explorer: no OR groups, saved queries or history; packet / byte range filters missing. |
| F3 | TCP flag analytics beyond SYN (RST, FIN, SYN-only ratios); flags are not carried into rollups. |
| F4 | ICMP analytics (depends on C3). |
| F5 | ASN / country / organisation distribution views. |
| F6 | Detections: beaconing, large transfer, unusual destination port, connection-rate spikes. |
| F7 | Overview KPIs: packets/s, TCP / UDP / ICMP split. |

### 5.4 Things that are right and must be kept

- Sampling is applied once, at decode time, and estimates are labelled in responses and UI notes.
- Application labels carry confidence; ambiguous ports are marked; nothing claims DPI.
- Query names come only from DNS logs; flows are never used to invent them.
- Unknown senders are dropped before decoding; ports are bound to loopback until configured.
- All SQL uses bound parameters with fixed column / expression tables.
- Interface utilisation uses SNMP interface speed, never an assumed speed.

## 6. Recommendations

1. **Fix normalisation first** (C1–C6): options-template sampling, flow start / end, ICMP type / code, DSCP, fragment / extension-header safety, direction field. Additive ClickHouse columns only; existing rows keep defaults.
2. **Add address skip indexes** to `flows` (S1); new parts get them immediately, old parts age out within 30 days (no `MATERIALIZE INDEX` on production without measuring).
3. **Extend, don't duplicate:** new views (host inventory, ICMP, ASN / country, flow explorer v2) are built on `traffic/query.py` and `analytics.py`.
4. **Deprecate** `flows_talkers_hourly` and `/api/nms/flows/*` after one release with a log warning; remove only on request.

The order and acceptance criteria are in `SENTINEL_IMPLEMENTATION_ROADMAP.md`.
