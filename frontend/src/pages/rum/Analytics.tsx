/** Sentinel RUM analytics (/rum/analytics): user journeys, breakdowns by dimension, and comparisons between periods or
 *  releases. */
import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Card, Empty, Loading, TableWrap, Tabs, Trunc } from "../../components/ui";
import { TopBar } from "../../components/charts";
import { BREAKDOWN_METRICS, CORE, DIMENSIONS, fmtBreakdown, fmtDelta, fmtMetric } from "./model";
import { NoApps, RumHead, RumToolbar, useRumQuery, useRumScope } from "./common";

const TABS = [{ key: "journeys", label: "User journeys" }, { key: "breakdown", label: "Breakdowns" }, { key: "compare", label: "Compare" }];

export function RumAnalytics() {
  const scope = useRumScope();
  const [sp, setSp] = useSearchParams();
  const tab = sp.get("tab") || "journeys";
  if (!scope.list.length) return <div className="space-y-4"><RumHead title="RUM Analytics" /><NoApps scope={scope} /></div>;
  return <div className="space-y-4 min-w-0">
    <RumHead title="RUM Analytics" sub="Navigation paths, frustration signals and comparisons across browsers, devices, countries and releases." />
    <RumToolbar scope={scope} />
    <Tabs tabs={TABS} value={tab} onChange={(k) => { const n = new URLSearchParams(sp); n.set("tab", k); setSp(n, { replace: true }); }} />
    {tab === "journeys" && <Journeys scope={scope} />}
    {tab === "breakdown" && <Breakdown scope={scope} />}
    {tab === "compare" && <Compare scope={scope} />}
  </div>;
}

type S = ReturnType<typeof useRumScope>;

function Journeys({ scope }: { scope: S }) {
  const q = useRumQuery<any>(scope, `/rum/applications/${scope.appId}/ux`);
  const d = q.data;
  if (q.isLoading || q.error) return <Loading q={q} />;
  if (!d) return null;
  if (!d.entry_pages.length) return <Card><Empty text="No page views in the selected range." /></Card>;
  const list = (rows: any[]) => <ul className="text-sm divide-y divide-line">{rows.map((r) => <li key={r.page} className="py-1 flex justify-between gap-2">
    <Trunc text={r.page} className="font-mono text-xs" /><span className="tabular-nums">{r.n.toLocaleString()}</span></li>)}</ul>;
  return <div className="grid gap-4 lg:grid-cols-2">
    <Card title="Entry pages">{list(d.entry_pages)}</Card>
    <Card title="Exit pages">{list(d.exit_pages)}</Card>
    <Card title="Most common page-to-page moves" className="lg:col-span-2">{d.flows.length ? <TableWrap><table className="tbl"><thead><tr><th>From</th><th>To</th>
      <th className="text-right">Sessions</th></tr></thead><tbody>{d.flows.map((f: any, i: number) => <tr key={i}><td className="font-mono text-xs"><Trunc text={f.src} /></td>
        <td className="font-mono text-xs"><Trunc text={f.dst} /></td><td className="text-right tabular-nums">{f.n.toLocaleString()}</td></tr>)}</tbody></table></TableWrap>
      : <Empty text="No session viewed more than one page." />}</Card>
    <Card title="Pages per session"><TopBar rows={d.depth.map((r: any) => ({ key: r.views >= 10 ? "10+" : String(r.views), value: r.n }))} height={200} /></Card>
    <Card title="Session length"><TopBar rows={d.session_length.map((r: any) => ({ key: r.bucket, value: r.n }))} height={200} /></Card>
    <Card title="Frustration signals" className="lg:col-span-2">{d.frustration.length ? <TableWrap><table className="tbl"><thead><tr><th>Signal</th><th>Page</th>
      <th className="text-right">Count</th></tr></thead><tbody>{d.frustration.map((f: any, i: number) => <tr key={i}><td>{f.name === "rage_click" ? "Rage clicks" : f.name}</td>
        <td className="font-mono text-xs"><Trunc text={f.page} /></td><td className="text-right tabular-nums">{f.n}</td></tr>)}</tbody></table></TableWrap>
      : <Empty text="No rage clicks (three clicks on the same element within a second) in the selected range." />}</Card>
  </div>;
}

function Breakdown({ scope }: { scope: S }) {
  const [dimension, setDim] = useState("browser");
  const [metric, setMetric] = useState("lcp");
  const q = useRumQuery<any[]>(scope, `/rum/applications/${scope.appId}/breakdown`, { dimension, metric });
  const rows = (q.data || []).filter((r) => r.v !== null);
  return <div className="space-y-3">
    <div className="flex gap-2 flex-wrap">
      <select className="input py-1 text-sm" aria-label="Dimension" value={dimension} onChange={(e) => setDim(e.target.value)}>
        {DIMENSIONS.map(([k, l]) => <option key={k} value={k}>By {l.toLowerCase()}</option>)}</select>
      <select className="input py-1 text-sm" aria-label="Metric" value={metric} onChange={(e) => setMetric(e.target.value)}>
        {BREAKDOWN_METRICS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select>
    </div>
    {(q.isLoading || q.error) && <Loading q={q} />}
    {q.data && (rows.length ? <div className="grid gap-4 lg:grid-cols-2">
      <Card title={BREAKDOWN_METRICS.find(([k]) => k === metric)?.[1]}><TopBar rows={rows.map((r) => ({ key: r.k || "unknown", value: r.v }))}
        height={Math.max(160, rows.length * 26)} labelFn={(r) => `${r.key}`} /></Card>
      <Card title="Values"><TableWrap><table className="tbl"><thead><tr><th>{DIMENSIONS.find(([k]) => k === dimension)?.[1]}</th><th className="text-right">Value</th>
        <th className="text-right">Views</th><th className="text-right">Sessions</th></tr></thead>
        <tbody>{rows.map((r) => <tr key={r.k}><td><Trunc text={r.k || "unknown"} /></td><td className="text-right tabular-nums">{fmtBreakdown(metric, r.v)}</td>
          <td className="text-right tabular-nums">{r.views.toLocaleString()}</td><td className="text-right tabular-nums">{r.sessions.toLocaleString()}</td></tr>)}</tbody></table></TableWrap></Card>
    </div> : <Card><Empty text="No values for this metric in the selected range." /></Card>)}
  </div>;
}

function Compare({ scope }: { scope: S }) {
  const [by, setBy] = useState<"period" | "release">("period");
  const releases = useRumQuery<Record<string, string[]>>(scope, `/rum/applications/${scope.appId}/facets`);
  const rels = releases.data?.release || [];
  const [a, setA] = useState("");
  const [b, setB] = useState("");
  const ra = a || rels[1] || "", rb = b || rels[0] || "";
  const q = useRumQuery<any>(scope, `/rum/applications/${scope.appId}/compare`, by === "release" ? { by, a: ra, b: rb } : { by }, { enabled: by === "period" || (!!ra && !!rb) });
  const d = q.data;
  const [left, right, ln, rn] = d ? (d.by === "release" ? [d.results[ra], d.results[rb], `Release ${ra}`, `Release ${rb}`] : [d.previous, d.current, "Previous period", "Selected period"]) : [];
  const row = (label: string, get: (o: any) => number | null | undefined, fmt: (v: any) => string, lowerBetter = true) => {
    const x = left && get(left), y = right && get(right);
    const delta = fmtDelta(y, x, lowerBetter);
    return <tr key={label}><td>{label}</td><td className="text-right tabular-nums">{fmt(x)}</td><td className="text-right tabular-nums">{fmt(y)}</td>
      <td className={`text-right tabular-nums ${delta.tone === "ok" ? "text-emerald-400" : delta.tone === "bad" ? "text-red-400" : "text-muted"}`}>{delta.text}</td></tr>;
  };
  const n = (v: any) => (v === null || v === undefined ? "—" : Number(v).toLocaleString());
  return <div className="space-y-3">
    <div className="flex gap-2 flex-wrap items-center">
      <select className="input py-1 text-sm" aria-label="Compare by" value={by} onChange={(e) => setBy(e.target.value as any)}>
        <option value="period">With the previous period</option><option value="release">Two releases</option></select>
      {by === "release" && (rels.length < 2 ? <span className="text-xs text-muted">At least two releases must report data in the range.</span> : <>
        <select className="input py-1 text-sm" aria-label="Release A" value={ra} onChange={(e) => setA(e.target.value)}>{rels.map((r) => <option key={r}>{r}</option>)}</select>
        <span className="text-xs text-muted">vs</span>
        <select className="input py-1 text-sm" aria-label="Release B" value={rb} onChange={(e) => setB(e.target.value)}>{rels.map((r) => <option key={r}>{r}</option>)}</select></>)}
    </div>
    {(q.isLoading || q.error) && <Loading q={q} />}
    {d && left && right && <Card><TableWrap><table className="tbl"><thead><tr><th>Metric</th><th className="text-right">{ln}</th><th className="text-right">{rn}</th>
      <th className="text-right">Change</th></tr></thead><tbody>
      {row("Experience score", (o) => o.experience_score, n, false)}
      {CORE.map((m) => row(`${m} p75`, (o) => o.vitals?.[m]?.p75, (v) => fmtMetric(m, v)))}
      {["FCP", "TTFB", "LOAD"].map((m) => row(`${m} p75`, (o) => o.vitals?.[m]?.p75, (v) => fmtMetric(m, v)))}
      {row("Page views", (o) => o.views, n, false)}{row("Sessions", (o) => o.sessions, n, false)}
      {row("JavaScript errors", (o) => o.errors, n)}{row("Sessions with errors %", (o) => o.error_session_pct, (v) => (v === null || v === undefined ? "—" : `${v}%`))}
      {row("API error %", (o) => o.api_error_pct, (v) => (v === null || v === undefined ? "—" : `${v}%`))}
    </tbody></table></TableWrap></Card>}
  </div>;
}
