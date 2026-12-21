# Sentinel traffic visualisation: chart catalogue

Status: **built** (connected to telemetry, interactions work, tests listed), **partial** (exists, missing parts noted),
**planned**. Refresh: 60 s for windows ≤ 1 h, otherwise on demand. Ranges: 5 m – 30 d unless noted. Tests are in
`backend/tests/` (`test_traffic_visual.py` = TV, `test_traffic.py` = TT, `test_flow_normalisation.py` = FN) and
`frontend/src/pages/nms/traffic/model.test.ts` (MT).

## Built

| Chart | Page | Type | Data source | API | Aggregation | Drill-down | Validation |
|---|---|---|---|---|---|---|---|
| Throughput / bytes per second | Overview → Throughput & activity | line, zoom + pan, p95 line, previous period | raw ≤ 6 h, conversation rollups above | `/series` | sum bytes per bucket × 8 ÷ seconds of the bucket inside the window | zoom → "Apply zoomed range" sets a custom range | TV `test_series_totals_rates_and_direction` (sum = Overview total, rate formula) |
| Inbound / outbound / internal / transit | same, metric switch | multi-line | as above | `/series` | bytes per bucket per direction (configured networks) | — | TV (direction bytes match seeded records) |
| Packets per second | same | line | as above | `/series` | packets ÷ seconds | — | TV |
| Flow-record rate | same | line | as above | `/series` | flow records ÷ seconds (sFlow: samples) | — | TV |
| Active hosts | same | multi-line (sources, destinations) | raw / conversation rollups | `/series` | distinct addresses per bucket | — | TV (6 sources) |
| Active conversations | same | line | as above | `/series` | distinct (src, dst, proto, port) per bucket | — | TV (7 conversations) |
| Previous-period comparison | same, checkbox | dashed series | as above | `/series?compare=true` | same query one period earlier, shifted onto current buckets; flags expired data | — | TV `test_series_previous_period_is_aligned` |
| Traffic trend by application / direction / category / protocol | Overview | stacked bars | as above | `/trends` | top 6 + Other per bucket | — | TT |
| TCP / UDP / ICMP / other | Overview stat strip | values | as above | `/overview` → `transport` | bytes per IP protocol group | TCP / UDP → Conversations filtered by protocol | TT `test_analytics_smoke`, `test_raw_flow_detail_icmp_duration_dscp` |
| Internal vs external | Overview stat strip | values | as above | `/overview` | direction bytes | → Conversations by direction | TT |
| Top applications / talkers / destinations | Overview, Applications, Top Sources / Destinations | horizontal bars + sortable tables | as above | `/applications`, `/top-sources`, `/top-destinations` | top N by bytes | click → filter / host profile | TT |
| Traffic by VLAN, inter-VLAN matrix | VLAN Intelligence | table + matrix grid | as above | `/vlans`, `/vlan-matrix` | per VLAN pair | cell → Conversations (source VLAN) | TT |
| Traffic by interface | Interfaces | table with utilisation | flow interface rollups + SNMP speed | `/interfaces` | per ifIndex; utilisation only with known speed | → interface filter | TT |
| Sankey | Traffic Map | Sankey, 2–4 columns, presets | as above | `/sankey` | one grouping by the whole path, top 8 + Other per column; links summed from it | node → filter | TV `test_sankey_columns_share_one_total` (every column = total, no double counting) |
| Traffic matrix | Traffic Map | heatmap, any two of 11 dimensions | as above | `/matrix` | top 12 + Other per axis inside the query | cell → details (bytes, packets, flows, conversations, share) → Conversations / Applications | TV `test_matrix_folds_tail_without_losing_traffic`; browser check: cell bytes = drilled Conversations sum |
| Hour-of-day × day-of-week | Patterns | heatmap, viewer's time zone | as above | `/heatmap` | slot total ÷ number of such hours since collection start | — | TV `test_heatmap_hourly_average_in_viewer_time_zone` |
| Flow record detail (duration, ICMP, DSCP) | Flow Records | table | raw | `/flows` | none (records) | host → profile | FN, TT |

## Partial

| Chart | What exists | Missing |
|---|---|---|
| Host graphs (§39.9) | host profile: trend, apps, peers, baseline band | per-host packets/s, ports, DNS timeline, security timeline |
| Interface graphs (§39.11) | interface pages with SNMP RX/TX, errors, discards and utilisation; flow traffic per interface on the Traffic → Interfaces tab | per-interface top hosts / applications / protocols from flows on the interface page; a "SNMP counters" vs "flow telemetry" label on every chart |
| Security charts (§39.13) | detections list with evidence; alert pages | severity distribution and detections-over-time charts on the Traffic Detections tab |
| Application pages (§39.10) | Applications tab with share, confidence, sources / destinations | per-application time series and previous-period comparison |

## Planned

| Chart | Dependency |
|---|---|
| Host communication graph (§39.7) | ECharts graph series over top conversations; Cytoscape.js only if grouping by subnet is needed |
| Country / ASN distribution, geographic map (§39.8) | aggregate enrichment views (roadmap P3); only enriched destinations have GeoIP / ASN |
| New hosts discovered, active-host history beyond the window | host inventory rollup (roadmap P2) |
| Periodicity / beaconing (§39.12) | beaconing detection (roadmap P4) |
| Treemap distributions | ECharts treemap: register `TreemapChart` when added |
| Live push (SSE) | polling every 60 s today |
