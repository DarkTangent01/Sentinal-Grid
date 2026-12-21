/** Sentinel RUM performance: Core Web Vitals (/rum/performance), pages (/rum/pages), API calls (/rum/api) and resources
 *  (/rum/resources). */
import { useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { Card, Empty, Loading, TableWrap, Tabs, Trunc, rowProps } from "../../components/ui";
import { TimeChart, TopBar } from "../../components/charts";
import { fmtBytes } from "../../lib/format";
import { METRICS, PERCENTILES, RATING_CLS, RATING_LABEL, VITALS, fmtMetric, fmtMs, stepOf } from "./model";
import { Column, DataTable } from "../../components/DataTable";
import { NoApps, PctChart, RatingBar, RatingText, RumHead, RumToolbar, VitalTile, useRumQuery, useRumScope } from "./common";

export function RumVitals() {
  const scope = useRumScope();
  const [sp, setSp] = useSearchParams();
  const metric = (sp.get("metric") || "LCP").toUpperCase();
  const o = useRumQuery<any>(scope, `/rum/applications/${scope.appId}/overview`);
  const q = useRumQuery<any>(scope, `/rum/applications/${scope.appId}/vitals/${metric}`);
  const d = q.data;
  const nav = useNavigate();
  if (!scope.list.length) return <div className="space-y-4"><RumHead title="Core Web Vitals" /><NoApps scope={scope} /></div>;
  const def = VITALS[metric];
  return <div className="space-y-4 min-w-0">
    <RumHead title="Core Web Vitals" sub="Measured in users' browsers. Google assesses each metric at the 75th percentile of page views: good, needs improvement or poor." />
    <RumToolbar scope={scope} />
    <section className="grid gap-2 grid-cols-2 sm:grid-cols-3 xl:grid-cols-7" aria-label="Metrics">
      {METRICS.map((m) => <div key={m} className={m === metric ? "ring-1 ring-[rgb(var(--accent))] rounded-lg" : ""}>
        <VitalTile metric={m} v={o.data?.vitals?.[m]} onClick={() => { const n = new URLSearchParams(sp); n.set("metric", m); setSp(n, { replace: true }); }} /></div>)}
    </section>
    {(q.isLoading || q.error) && <Loading q={q} />}
    {d && <>
      <Card title={`${metric}: ${def.label}`} right={<span className="text-xs text-muted">{def.help}</span>}>
        {d.summary ? <div className="grid gap-4 lg:grid-cols-3">
          <div className="space-y-3">
            <table className="tbl"><thead><tr><th>Percentile</th><th className="text-right">Value</th></tr></thead>
              <tbody>{PERCENTILES.map((p) => <tr key={p}><td>{p}</td><td className="text-right"><RatingText metric={metric} value={d.summary[p]} /></td></tr>)}</tbody></table>
            <p className="text-xs text-muted">{Number(d.summary.samples).toLocaleString()} samples. {def.good !== null
              ? <>Good ≤ {fmtMetric(metric, def.good)}, poor &gt; {fmtMetric(metric, def.poor)}. Rating at p75: <b className={RATING_CLS[d.summary.rating]}>{RATING_LABEL[d.summary.rating]}</b>.</>
              : "No official rating for this timing."}</p>
            {def.good !== null && <RatingBar dist={d.summary.distribution} />}
          </div>
          <div className="lg:col-span-2"><PctChart metric={metric} points={d.series} bucket={stepOf(scope.range)} thresholds={{ good: def.good, poor: def.poor }}
            series={[{ key: "p50", name: "p50", color: "muted" }, { key: "p75", name: "p75", color: "primary" }, { key: "p95", name: "p95", color: "warn" }]} /></div>
        </div> : <Empty text={`No ${metric} samples in the selected range.`} />}
      </Card>
      <Card title={`Pages by ${metric} (75th percentile)`}>{d.pages.length ? <TableWrap><table className="tbl"><thead><tr><th>Page</th>
        <th className="text-right">Samples</th><th className="text-right">p75</th><th>Rating</th></tr></thead>
        <tbody>{d.pages.map((p: any) => <tr key={p.page} {...rowProps(() => nav(`/rum/pages?app=${scope.appId}&range=${scope.range}&page=${encodeURIComponent(p.page)}`))}>
          <td className="font-mono text-xs"><Trunc text={p.page} /></td><td className="text-right tabular-nums">{p.n.toLocaleString()}</td>
          <td className="text-right"><RatingText metric={metric} value={p.p75} /></td><td className={`text-xs ${RATING_CLS[p.rating]}`}>{RATING_LABEL[p.rating]}</td></tr>)}</tbody>
      </table></TableWrap> : <Empty />}</Card>
    </>}
  </div>;
}

/** 75th-percentile vitals per page group; values sort numerically, blanks last. */
const pageCols = (openErrors: (p: any, e: React.MouseEvent) => void): Column<any>[] => [
  { key: "page", label: "Page", sortable: true, className: "font-mono text-xs", render: (p) => <Trunc text={p.page} /> },
  { key: "views", label: "Views", sortable: true, num: true, render: (p) => p.views.toLocaleString() },
  { key: "sessions", label: "Sessions", sortable: true, num: true, render: (p) => p.sessions.toLocaleString() },
  { key: "errors", label: "Errors", sortable: true, num: true,
    render: (p) => (p.errors ? <button type="button" className="link" onClick={(e) => openErrors(p, e)}>{p.errors}</button> : 0) },
  ...(["lcp", "inp", "cls", "ttfb"] as const).map((m): Column<any> => ({ key: m, label: m.toUpperCase(), sortable: true, num: true,
    render: (p) => <RatingText metric={m.toUpperCase() as any} value={p[m]} /> })),
  { key: "load", label: "Load", sortable: true, num: true, render: (p) => fmtMs(p.load) },
];

export function RumPages() {
  const scope = useRumScope();
  const q = useRumQuery<any[]>(scope, `/rum/applications/${scope.appId}/pages`, { limit: 200 });
  const nav = useNavigate();
  if (!scope.list.length) return <div className="space-y-4"><RumHead title="Pages" /><NoApps scope={scope} /></div>;
  const rows = [...(q.data || [])].sort((a: any, b: any) => b.views - a.views);   // most viewed first; headers re-sort
  return <div className="space-y-4 min-w-0">
    <RumHead title="Pages" sub="Page groups (ids and tokens in paths are replaced, e.g. /orders/:id; applications can define their own groups). Values are 75th percentiles." />
    <RumToolbar scope={scope} />
    {(q.isLoading || q.error) && <Loading q={q} />}
    {q.data && <Card title={`${rows.length} page group${rows.length === 1 ? "" : "s"}`} bodyClass="!p-0">
      <DataTable id="rum-pages" rows={rows} columns={pageCols((p, e) => { e.stopPropagation(); nav(`/rum/errors?app=${scope.appId}&range=${scope.range}&page=${encodeURIComponent(p.page)}`); })}
        rowKey={(p: any) => p.page} onRowClick={(p: any) => scope.set({ page: p.page })} searchPlaceholder="Filter pages" exportName={`rum-pages-${scope.range}`}
        empty="No page views in the selected range." maxH="max-h-[70vh]" /></Card>}
  </div>;
}

const API_COLS: Column<any>[] = [
  { key: "method", label: "Method", className: "text-xs font-medium" },
  { key: "endpoint", label: "Endpoint", sortable: true, className: "font-mono text-xs", render: (e) => <Trunc text={e.endpoint} /> },
  { key: "host", label: "Host", className: "text-xs text-muted", value: (e) => e.host || "(same origin)", render: (e) => <Trunc text={e.host || "(same origin)"} max="max-w-[12rem]" /> },
  { key: "n", label: "Requests", sortable: true, num: true, render: (e) => e.n.toLocaleString() },
  { key: "p50", label: "p50", sortable: true, num: true, render: (e) => fmtMs(e.p50) },
  { key: "p95", label: "p95", sortable: true, num: true, render: (e) => fmtMs(e.p95) },
  { key: "p99", label: "p99", sortable: true, num: true, render: (e) => fmtMs(e.p99) },
  { key: "error_pct", label: "Errors", sortable: true, num: true,
    render: (e) => <span className={e.error_pct > 5 ? "text-red-400" : e.error_pct > 0 ? "text-amber-400" : ""}>{e.error_pct}%</span> },
  { key: "top_status", label: "Top status", className: "text-xs", value: (e) => (e.top_status || []).map((s: number) => (s === 0 ? "net" : s)).join(", ") },
];

export function RumApi() {
  const scope = useRumScope();
  const q = useRumQuery<any>(scope, `/rum/applications/${scope.appId}/api`);
  if (!scope.list.length) return <div className="space-y-4"><RumHead title="API Monitoring" /><NoApps scope={scope} /></div>;
  const d = q.data;
  return <div className="space-y-4 min-w-0">
    <RumHead title="API Monitoring" sub="fetch and XMLHttpRequest calls made by the browser, as users experience them (network time included). Query strings are removed and ids in paths grouped." />
    <RumToolbar scope={scope} />
    {(q.isLoading || q.error) && <Loading q={q} />}
    {d && (!d.endpoints.length ? <Card><Empty text="No API requests recorded in the selected range." /></Card> : <>
      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Requests and failures" className="lg:col-span-2"><TimeChart data={{ bucket_seconds: stepOf(scope.range), points: d.series }}
          series={[{ key: "n", name: "Requests", color: "primary" }, { key: "failed", name: "Failed", color: "alert" }]} /></Card>
        <Card title="Status codes"><TopBar rows={d.status.map((s: any) => ({ key: s.status === 0 ? "network error" : String(s.status), value: s.n }))} height={220} /></Card>
      </div>
      <Card title="Endpoints" bodyClass="!p-0"><DataTable id="rum-api" rows={[...d.endpoints].sort((a: any, b: any) => b.n - a.n)} columns={API_COLS}
        rowKey={(e: any) => `${e.method} ${e.host} ${e.endpoint}`} searchPlaceholder="Filter endpoints" exportName={`rum-api-${scope.range}`} maxH="max-h-[60vh]" /></Card>
    </>)}
  </div>;
}

export function RumResources() {
  const scope = useRumScope();
  const q = useRumQuery<any>(scope, `/rum/applications/${scope.appId}/resources`);
  const [tab, setTab] = useState("slowest");
  if (!scope.list.length) return <div className="space-y-4"><RumHead title="Resources" /><NoApps scope={scope} /></div>;
  const d = q.data;
  return <div className="space-y-4 min-w-0">
    <RumHead title="Resources" sub="Scripts, stylesheets, images and fonts loaded by pages (Resource Timing). Sizes are transfer sizes; cross-origin resources report 0 unless they send Timing-Allow-Origin." />
    <RumToolbar scope={scope} />
    {(q.isLoading || q.error) && <Loading q={q} />}
    {d && (!d.kinds.length ? <Card><Empty text="No resource timings recorded in the selected range." /></Card> : <>
      <Card title="By type"><TableWrap><table className="tbl"><thead><tr><th>Type</th><th className="text-right">Loads</th><th className="text-right">p75 duration</th>
        <th className="text-right">Average size</th><th className="text-right">Transferred</th></tr></thead>
        <tbody>{d.kinds.map((k: any) => <tr key={k.kind}><td>{k.kind}</td><td className="text-right tabular-nums">{k.n.toLocaleString()}</td>
          <td className="text-right tabular-nums">{fmtMs(k.p75)}</td><td className="text-right tabular-nums">{fmtBytes(k.avg_size)}</td>
          <td className="text-right tabular-nums">{fmtBytes(k.bytes)}</td></tr>)}</tbody></table></TableWrap></Card>
      <Tabs tabs={[{ key: "slowest", label: "Slowest resources" }, { key: "hosts", label: "Hosts" }]} value={tab} onChange={setTab} />
      {tab === "slowest" ? <Card><TableWrap maxH="max-h-[60vh]"><table className="tbl"><thead><tr><th>Type</th><th>Host</th><th>Path</th><th className="text-right">Loads</th>
        <th className="text-right">p75</th><th className="text-right">Max</th><th className="text-right">Avg size</th></tr></thead>
        <tbody>{d.slowest.map((r: any, i: number) => <tr key={i}><td className="text-xs">{r.kind}</td><td className="text-xs"><Trunc text={r.host} max="max-w-[12rem]" /></td>
          <td className="font-mono text-xs"><Trunc text={r.path} /></td><td className="text-right tabular-nums">{r.n}</td><td className="text-right tabular-nums">{fmtMs(r.p75)}</td>
          <td className="text-right tabular-nums">{fmtMs(r.max)}</td><td className="text-right tabular-nums">{fmtBytes(r.avg_size)}</td></tr>)}</tbody></table></TableWrap></Card>
        : <Card><TopBar rows={d.hosts.map((h: any) => ({ key: h.host || "(same origin)", value: h.n }))} height={Math.max(160, d.hosts.length * 26)} /></Card>}
    </>)}
  </div>;
}
