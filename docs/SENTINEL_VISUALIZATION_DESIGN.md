# Sentinel traffic visualisation: design

Scope: the graphical side of Application & Protocol Intelligence (`/nms/traffic`). Companion documents:
`SENTINEL_CHART_CATALOG.md` (every chart, its data and tests), `SENTINEL_GRAPH_API.md` (endpoints),
`SENTINEL_VISUALIZATION_PERFORMANCE.md` (aggregation, caching, limits). Concepts follow common network-traffic
analysers (time series, Sankey, matrices, behavioural heatmaps); no third-party branding or assets are used.

## 1. Library choice

| Need | Choice | Why |
|---|---|---|
| Time series, bars, donuts, heatmaps, Sankey, geographic map, treemap | **Apache ECharts 5** (already the platform's chart library, tree-shaken in `frontend/src/lib/echarts.ts`) | one engine, one theme, canvas rendering for large series, built-in dataZoom / visualMap / Sankey / graph / map |
| Host communication graph (planned) | ECharts `graph` series first; **Cytoscape.js only if** compound grouping (subnet / VLAN containers) or > 500 nodes is required | avoids a second rendering stack until a requirement needs it |
| Custom visuals | not needed so far (no D3) | |

Recharts and Plotly are not used: they would duplicate ECharts and its theming.

## 2. Design rules

- **One theme.** Charts use the registered `siem-dark` / `siem-light` themes (`components/Chart.tsx`): categorical
  palette of 8 slots that avoids status hues, `primary` / `alert` / `warn` / `muted` series roles, a single-hue
  sequential ramp for heatmaps, and day/night switching that re-creates the chart.
- **Units on every axis and tooltip.** Throughput in bit/s (decimal prefixes), volumes in bytes (binary), packets/s,
  flow records/s, counts. A tooltip names the bucket width and flags partial buckets.
- **No invented values.** Hours outside the window are drawn as "not in this window" rather than zero. Data before
  collection started is excluded from averages. Sampled traffic stays labelled as an estimate. Address-level views are
  disabled when only interface rollups answer the query.
- **Every segment drills down.** A click applies the matching URL filter (`src`, `dst`, `app`, `proto`, `vlan`,
  `direction`) or opens a detail panel with links to Conversations / Applications. "Other" and unnamed ranges carry no
  filter and say so.
- **States.** Loading skeletons, explicit empty states ("No traffic in this window"), API errors surfaced by the
  shared `Loading` component, and hints when the window is too short (Patterns needs ≥ 7 days to be meaningful).
- **Time.** The API works in UTC; the UI renders in the user's time zone (profile setting). The hour-of-day heatmap is
  computed server-side in the viewer's zone.

## 3. Page layout

| Page (tab) | Content |
|---|---|
| Overview | KPI tiles; stat strip including packets/s and the TCP / UDP / ICMP / other split; **Throughput & activity** (metric switch, previous period, zoom, p95 line); traffic trend split by application / direction / category / protocol; top applications, talkers, destinations |
| Traffic Map | **Sankey** (path presets), **traffic matrix** (any two dimensions, cell details, drill-down) |
| Patterns | **hour-of-day × day-of-week heatmap** (average throughput or flow records per hour) |
| Applications, Protocols, Top Sources / Destinations, Conversations, Flow Records, VLANs, Interfaces, DNS, Detections | existing views (tables with sortable columns and per-view charts) |

## 4. Roadmap (visual)

Order follows `SENTINEL_IMPLEMENTATION_ROADMAP.md`. Next: host communication graph (§39.7), country / ASN
distribution and geographic map (needs the aggregate enrichment views of roadmap P3), host / application detail graphs,
security dashboard charts, live push (SSE) for windows ≤ 15 minutes.
