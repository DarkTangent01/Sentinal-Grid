/** Traffic visualisations (backend: app/traffic/visual.py; catalogue: docs/SENTINEL_CHART_CATALOG.md). Every chart is
 *  drawn from server-side aggregates (time buckets, top-N folded into "Other"); nothing here sums raw flow records.
 *  Clicking a segment applies the matching filter, so each drill-down is a URL. */
import { useMemo, useState } from "react";
import { CHART_THEME, Chart, SEQUENTIAL, SERIES_ROLE, seriesColor } from "../../../components/Chart";
import { Card, Empty, Loading } from "../../../components/ui";
import { useTheme } from "../../../lib/theme";
import { escHtml, fmtBytes, fmtCompact, fmtNum, fmtTime, getTimezone } from "../../../lib/format";
import { fmtBps } from "../../switches/common";
import { Nav, useT } from "../Traffic";
import { DIM_LABELS, SANKEY_PRESETS, VisualDim, p95, unitFormat } from "./model";

// ------------------------------------------------------------------ throughput & activity
type Unit = "bps" | "pps" | "rate" | "count";
const SERIES_VIEWS: { key: string; label: string; unit: Unit; series: { key: string; name: string; color?: string }[] }[] = [
  { key: "bps", label: "Throughput", unit: "bps", series: [{ key: "bps", name: "Throughput", color: "primary" }] },
  { key: "dir", label: "Inbound / outbound", unit: "bps", series: [{ key: "inbound_bps", name: "Inbound" }, { key: "outbound_bps", name: "Outbound" },
    { key: "internal_bps", name: "Internal (east-west)" }, { key: "transit_bps", name: "Transit" }] },
  { key: "pps", label: "Packets / s", unit: "pps", series: [{ key: "pps", name: "Packets/s", color: "primary" }] },
  { key: "flows", label: "Flow records / s", unit: "rate", series: [{ key: "flow_rate", name: "Flow records/s", color: "primary" }] },
  { key: "hosts", label: "Active hosts", unit: "count", series: [{ key: "sources", name: "Active sources" }, { key: "destinations", name: "Active destinations" }] },
  { key: "conv", label: "Active conversations", unit: "count", series: [{ key: "conversations", name: "Conversations", color: "primary" }] },
];

export function ThroughputCard({ nav }: { nav: Nav }) {
  const { theme } = useTheme();
  const [view, setView] = useState("bps");
  const [compare, setCompare] = useState(false);
  const [zoom, setZoom] = useState<[number, number] | null>(null);
  const q = useT<any>("series", nav.f, { compare: compare ? "true" : undefined });
  const v = SERIES_VIEWS.find((x) => x.key === view)!;
  const fmt = unitFormat(v.unit);
  const option = useMemo(() => {
    const d = q.data;
    if (!d) return null;
    const pts: any[] = d.points;
    const pair = (p: any, k: string) => [Date.parse(p.t), p[k]];
    const series: any[] = v.series.map((s, i) => ({
      name: s.name, type: "line", showSymbol: false, smooth: false, lineStyle: { width: 1.6 }, areaStyle: v.series.length === 1 ? { opacity: 0.07 } : undefined,
      itemStyle: { color: seriesColor(theme, s.color, i, s.name) }, data: pts.map((p) => pair(p, s.key)),
      markLine: i === 0 && v.series.length === 1 ? { silent: true, symbol: "none", lineStyle: { type: "dotted", color: SERIES_ROLE[theme].warn },
        label: { formatter: () => `p95 ${fmt(p95(pts.map((p) => p[s.key])))}`, color: CHART_THEME[theme].text, fontSize: 10, position: "insideEndTop" },
        data: [{ yAxis: p95(pts.map((p) => p[s.key])) }] } : undefined,
    }));
    if (compare && d.previous) {
      v.series.forEach((s, i) => series.push({
        name: `${s.name} (previous period)`, type: "line", showSymbol: false, lineStyle: { width: 1.2, type: "dashed" },
        itemStyle: { color: i === 0 ? SERIES_ROLE[theme].muted : seriesColor(theme, undefined, i + 4) }, data: d.previous.points.map((p: any) => pair(p, s.key)),
      }));
    }
    return {
      legend: { top: 0, type: "scroll", itemWidth: 10, itemHeight: 8, textStyle: { fontSize: 11 } },
      grid: { left: 8, right: 16, top: 32, bottom: 40, containLabel: true },
      xAxis: { type: "time", axisLabel: { hideOverlap: true } },
      yAxis: { type: "value", axisLabel: { formatter: (x: number) => fmt(x) } },
      dataZoom: [{ type: "inside", filterMode: "none" }, { type: "slider", height: 16, bottom: 6, filterMode: "none", showDetail: false }],
      tooltip: { trigger: "axis", confine: true, formatter: (ps: any[]) => {
        if (!ps?.length) return "";
        const p0 = pts.find((p) => Date.parse(p.t) === ps[0].value[0]);
        const head = `<b>${fmtTime(new Date(ps[0].value[0]))}</b> (+${d.bucket_seconds >= 3600 ? `${d.bucket_seconds / 3600} h` : `${d.bucket_seconds / 60} min`})`;
        return head + (p0?.partial ? "<br/><i>partial bucket</i>" : "")
          + ps.map((p) => `<br/>${p.marker}${escHtml(p.seriesName)}: <b>${p.value[1] == null ? "n/a" : fmt(p.value[1])}</b>`).join("");
      } },
      series,
    };
  }, [q.data, view, compare, theme]);
  const empty = q.data && !q.data.points.some((p: any) => p.bytes > 0);
  return <Card title="Throughput & activity" right={<>
    <select aria-label="Metric" className="input py-0.5 text-xs" value={view} onChange={(e) => setView(e.target.value)}>
      {SERIES_VIEWS.map((x) => <option key={x.key} value={x.key} disabled={x.unit === "count" && q.data && !q.data.hosts_available}>{x.label}</option>)}</select>
    <label className="text-xs flex items-center gap-1"><input type="checkbox" checked={compare} onChange={(e) => setCompare(e.target.checked)} /> Previous period</label>
    {zoom && <button type="button" className="btn btn-xs" onClick={() => { nav.go({ range: "custom", start: new Date(zoom[0]).toISOString(), end: new Date(zoom[1]).toISOString() }); setZoom(null); }}>
      Apply zoomed range</button>}</>}>
    <Loading q={q} />
    {empty ? <Empty text="No traffic in this window." /> : option && <Chart option={option} height={260} onZoom={setZoom}
      ariaLabel={`${v.label} over time`} />}
    {q.data && <p className="text-2xs text-muted px-1 pt-1">Per {q.data.bucket_seconds >= 3600 ? `${q.data.bucket_seconds / 3600}-hour` : `${q.data.bucket_seconds / 60}-minute`} bucket
      from {q.data.source}. Scroll or drag to zoom; the dotted line is the window's 95th percentile.{compare && q.data.previous?.note ? ` ${q.data.previous.note}` : ""}</p>}
  </Card>;
}

// ------------------------------------------------------------------ hour-of-day × day-of-week
const DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

export function PatternsTab({ nav }: { nav: Nav }) {
  const { theme } = useTheme();
  const [metric, setMetric] = useState<"bytes" | "flows">("bytes");
  const tz = getTimezone() || "UTC";
  const short = ["5m", "15m", "1h", "6h"].includes(nav.f.range || "");
  const q = useT<any>("heatmap", nav.f, { metric, tz });
  const option = useMemo(() => {
    if (!q.data) return null;
    const val = (c: any) => (metric === "bytes" ? c.avg_bps : c.avg);
    const cells = new Map(q.data.cells.map((c: any) => [`${c.dow}|${c.hour}`, c]));
    const slots = new Map(q.data.slots.map((s: any) => [`${s.dow}|${s.hour}`, s.hours]));
    const data: any[] = [];
    for (let d = 1; d <= 7; d++) for (let h = 0; h < 24; h++) {
      const c: any = cells.get(`${d}|${h}`);
      const n = slots.get(`${d}|${h}`) || 0;
      data.push([h, d - 1, n ? (c ? val(c) : 0) : "-", n, c?.total ?? 0]);          // "-": hour not in the window (no data, not zero)
    }
    const max = Math.max(1, ...q.data.cells.map(val));
    const fmt = metric === "bytes" ? fmtBps : (x: number) => `${fmtNum(Math.round(x))} flows/h`;
    return {
      grid: { left: 8, right: 16, top: 8, bottom: 56, containLabel: true },
      xAxis: { type: "category", data: Array.from({ length: 24 }, (_, h) => `${String(h).padStart(2, "0")}:00`), splitArea: { show: true } },
      yAxis: { type: "category", data: DAYS, inverse: true, splitArea: { show: true } },
      visualMap: { min: 0, max, dimension: 2, calculable: true, orient: "horizontal", left: "center", bottom: 0, itemHeight: 140,
        inRange: { color: SEQUENTIAL[theme] }, formatter: (x: number) => fmt(x), textStyle: { color: CHART_THEME[theme].text } },
      tooltip: { trigger: "item", confine: true, formatter: (p: any) => {
        const [h, d, v, n, total] = p.value;
        if (v === "-") return `${DAYS[d]} ${String(h).padStart(2, "0")}:00 — not in this window`;
        return `<b>${DAYS[d]} ${String(h).padStart(2, "0")}:00</b><br/>Average: <b>${fmt(v)}</b><br/>Total: ${metric === "bytes" ? fmtBytes(total) : fmtNum(total)} over ${n} hour${n === 1 ? "" : "s"}`;
      } },
      series: [{ type: "heatmap", data, emphasis: { itemStyle: { borderColor: CHART_THEME[theme].strong, borderWidth: 1 } } }],
    };
  }, [q.data, metric, theme]);
  return <div className="space-y-3">
    <Card title={`Traffic by hour of day and day of week (${tz})`} right={
      <select aria-label="Metric" className="input py-0.5 text-xs" value={metric} onChange={(e) => setMetric(e.target.value as any)}>
        <option value="bytes">Average throughput</option><option value="flows">Average flow records per hour</option></select>}>
      {short && <p className="text-xs text-muted px-1 pb-2">Patterns need history: choose Last 7 days or Last 30 days.
        <button type="button" className="link ml-1" onClick={() => nav.go({ range: "7d" })}>Show 7 days</button></p>}
      <Loading q={q} />
      {q.data && (!q.data.cells.length ? <Empty text="No traffic in this window." /> : option && <Chart option={option} height={330} ariaLabel="Traffic heatmap by weekday and hour" />)}
      {q.data && <ul className="text-2xs text-muted list-disc pl-5 pt-1">{q.data.notes.map((n: string) => <li key={n}>{n}</li>)}
        {q.data.collection_start && <li>Collection in this window started {fmtTime(q.data.collection_start)}; earlier hours are not counted.</li>}</ul>}
    </Card>
  </div>;
}

// ------------------------------------------------------------------ matrix + Sankey
const MATRIX_DIMS: VisualDim[] = ["src_net", "dst_net", "src_vlan", "dst_vlan", "src_host", "dst_host", "app", "category", "proto", "service", "direction"];
const METRIC_LABEL = { bytes: "Bytes", packets: "Packets", flows: "Flow records" } as const;
type Metric = keyof typeof METRIC_LABEL;
const fmtMetric = (m: Metric, v: number) => (m === "bytes" ? fmtBytes(v) : fmtNum(v));

function DimSelect({ value, onChange, label }: { value: VisualDim; onChange: (v: VisualDim) => void; label: string }) {
  return <select aria-label={label} className="input py-0.5 text-xs" value={value} onChange={(e) => onChange(e.target.value as VisualDim)}>
    {MATRIX_DIMS.map((d) => <option key={d} value={d}>{DIM_LABELS[d]}</option>)}</select>;
}

function MetricSelect({ value, onChange }: { value: Metric; onChange: (v: Metric) => void }) {
  return <select aria-label="Metric" className="input py-0.5 text-xs" value={value} onChange={(e) => onChange(e.target.value as Metric)}>
    {(Object.keys(METRIC_LABEL) as Metric[]).map((m) => <option key={m} value={m}>{METRIC_LABEL[m]}</option>)}</select>;
}

export function TrafficMapTab({ nav }: { nav: Nav }) {
  return <div className="space-y-3"><SankeyCard nav={nav} /><MatrixCard nav={nav} /></div>;
}

function SankeyCard({ nav }: { nav: Nav }) {
  const { theme } = useTheme();
  const [preset, setPreset] = useState(SANKEY_PRESETS[0].path);
  const [metric, setMetric] = useState<Metric>("bytes");
  const q = useT<any>("sankey", nav.f, { path: preset, metric });
  const option = useMemo(() => {
    const d = q.data;
    if (!d?.links.length) return null;
    const label = new Map<string, string>(d.nodes.map((n: any) => [n.id, n.label]));
    return {
      tooltip: { trigger: "item", confine: true, formatter: (p: any) => p.dataType === "edge"
        ? `${escHtml(label.get(p.data.source) || "")} → ${escHtml(label.get(p.data.target) || "")}<br/><b>${fmtMetric(metric, p.data.value)}</b> (${(100 * p.data.value / d.total).toFixed(1)}%)`
        : `<b>${escHtml(label.get(p.name) || "")}</b><br/>${fmtMetric(metric, p.value)} (${(100 * p.value / d.total).toFixed(1)}%)` },
      series: [{
        type: "sankey", left: 8, right: 140, top: 24, bottom: 8, nodeGap: 8, nodeWidth: 12, draggable: false, layoutIterations: 32,
        emphasis: { focus: "adjacency" }, lineStyle: { color: "gradient", opacity: 0.35, curveness: 0.5 },
        label: { color: CHART_THEME[theme].strong, fontSize: 11, formatter: (p: any) => label.get(p.name) || "" },
        data: d.nodes.map((n: any, i: number) => ({ name: n.id, depth: n.column, value: n.value,
          itemStyle: { color: n.key === "Other" ? SERIES_ROLE[theme].muted : seriesColor(theme, undefined, i % 8) } })),
        links: d.links,
      }],
      graphic: d.labels.map((t: string, i: number) => ({ type: "text", top: 0, left: `${(i / Math.max(1, d.labels.length - 1)) * 82 + 1}%`,
        style: { text: t, fill: CHART_THEME[theme].text, fontSize: 11 } })),
    };
  }, [q.data, theme, metric]);
  const nodes = useMemo(() => new Map<string, any>((q.data?.nodes || []).map((n: any) => [n.id, n])), [q.data]);
  return <Card title="Traffic flow (Sankey)" right={<>
    <select aria-label="Path" className="input py-0.5 text-xs" value={preset} onChange={(e) => setPreset(e.target.value)}>
      {SANKEY_PRESETS.map((p) => <option key={p.path} value={p.path}>{p.label}</option>)}</select>
    <MetricSelect value={metric} onChange={setMetric} /></>}>
    <Loading q={q} />
    {q.data && (!option ? <Empty text="No traffic in this window." /> : <Chart option={option} height={420} ariaLabel="Traffic Sankey diagram"
      onClick={(p) => { const n = p.dataType === "node" ? nodes.get(p.name) : null; if (n?.filter) nav.go(n.filter); }} />)}
    {q.data && <p className="text-2xs text-muted px-1 pt-1">{q.data.notes.join(" ")} Click a node to filter by it. Source: {q.data.source}.</p>}
  </Card>;
}

function MatrixCard({ nav }: { nav: Nav }) {
  const { theme } = useTheme();
  const [rows, setRows] = useState<VisualDim>("src_net");
  const [cols, setCols] = useState<VisualDim>("dst_net");
  const [metric, setMetric] = useState<Metric>("bytes");
  const [sel, setSel] = useState<{ row: any; col: any; cell: any } | null>(null);
  const q = useT<any>("matrix", nav.f, { rows, cols, metric });
  const option = useMemo(() => {
    const d = q.data;
    if (!d?.cells.length) return null;
    const ri = new Map(d.rows.map((r: any, i: number) => [r.key, i]));
    const ci = new Map(d.cols.map((c: any, i: number) => [c.key, i]));
    const data = d.cells.map((c: any) => [ci.get(c.col), ri.get(c.row), c[metric]]);
    const max = Math.max(1, ...d.cells.map((c: any) => c[metric]));
    return {
      grid: { left: 8, right: 16, top: 8, bottom: 56, containLabel: true },
      xAxis: { type: "category", data: d.cols.map((c: any) => c.label), axisLabel: { rotate: 30, hideOverlap: false, width: 120, overflow: "truncate" }, splitArea: { show: true } },
      yAxis: { type: "category", data: d.rows.map((r: any) => r.label), inverse: true, axisLabel: { width: 140, overflow: "truncate" }, splitArea: { show: true } },
      visualMap: { min: 0, max, dimension: 2, calculable: true, orient: "horizontal", left: "center", bottom: 0, itemHeight: 140, inRange: { color: SEQUENTIAL[theme] },
        formatter: (x: number) => fmtMetric(metric, x), textStyle: { color: CHART_THEME[theme].text } },
      tooltip: { trigger: "item", confine: true, formatter: (p: any) => `${escHtml(d.rows[p.value[1]].label)} → ${escHtml(d.cols[p.value[0]].label)}<br/><b>${fmtMetric(metric, p.value[2])}</b>` },
      series: [{ type: "heatmap", data, label: { show: d.rows.length * d.cols.length <= 64, formatter: (p: any) => fmtCompact(p.value[2]), fontSize: 10 } }],
    };
  }, [q.data, metric, theme]);
  const drill = sel ? { ...(sel.row.filter || {}), ...(sel.col.filter || {}) } : {};
  return <Card title="Traffic matrix" right={<>
    <DimSelect label="Rows" value={rows} onChange={(v) => { setRows(v); setSel(null); }} /><span className="text-xs text-muted">→</span>
    <DimSelect label="Columns" value={cols} onChange={(v) => { setCols(v); setSel(null); }} /><MetricSelect value={metric} onChange={setMetric} /></>}>
    <Loading q={q} />
    {q.data && (!option ? <Empty text="No traffic in this window." /> : <Chart option={option} height={Math.max(280, 26 * q.data.rows.length + 110)}
      ariaLabel="Traffic matrix heatmap" onClick={(p) => {
        const row = q.data.rows[p.value[1]], col = q.data.cols[p.value[0]];
        setSel({ row, col, cell: q.data.cells.find((c: any) => c.row === row.key && c.col === col.key) });
      }} />)}
    {sel && <div className="card px-4 py-3 mt-2 text-sm">
      <div className="font-medium">{sel.row.label} → {sel.col.label}</div>
      <div className="flex flex-wrap gap-x-6 gap-y-1 text-xs mt-1">
        <span>Bytes <b>{fmtBytes(sel.cell.bytes)}</b></span><span>Packets <b>{fmtNum(sel.cell.packets)}</b></span><span>Flow records <b>{fmtNum(sel.cell.flows)}</b></span>
        {sel.cell.conversations != null && <span>Conversations <b>{fmtNum(sel.cell.conversations)}</b></span>}
        <span>Share <b>{(100 * sel.cell[metric] / Math.max(1, q.data.total)).toFixed(1)}%</b></span></div>
      <div className="flex gap-2 mt-2">
        <button type="button" className="btn btn-xs" onClick={() => nav.go({ ...drill, tab: "conversations" })}>Related conversations</button>
        <button type="button" className="btn btn-xs" onClick={() => nav.go({ ...drill, tab: "applications" })}>Applications</button>
        {!Object.keys(drill).length && <span className="text-2xs text-muted self-center">No single filter covers this cell (it includes "Other" or an unnamed range): the views open unfiltered.</span>}
      </div></div>}
    {q.data && <p className="text-2xs text-muted px-1 pt-1">{q.data.notes.join(" ")} Click a cell for its details. Source: {q.data.source}.</p>}
  </Card>;
}
