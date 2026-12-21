/** Sentinel RUM: overview (/rum) and live view (/rum/live). Measured figures only, from /api/rum; an empty range says so. */
import { Link, useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { Card, Empty, Kpi, Loading, TableWrap, Time, Trunc, rowProps } from "../../components/ui";
import { TimeChart } from "../../components/charts";
import { fmtAgo } from "../../lib/format";
import { CORE, METRICS, RATING_CLS, scoreTone, stepOf } from "./model";
import { NoApps, PctChart, RatingText, RumHead, RumToolbar, VitalTile, useRumQuery, useRumScope } from "./common";

export function RumOverview() {
  const nav = useNavigate();
  const scope = useRumScope();
  const summary = useQuery<any>({ queryKey: ["rum-summary", scope.range], queryFn: () => api("/rum/summary", { params: { range: scope.range } }),
    refetchInterval: 60_000, enabled: scope.list.length > 0 });
  const o = useRumQuery<any>(scope, `/rum/applications/${scope.appId}/overview`, {}, { refetch: 60_000 });
  const d = o.data;
  const go = (path: string) => nav(`${path}?app=${scope.appId}&range=${scope.range}`);
  if (!scope.list.length) return <div className="space-y-4"><RumHead title="RUM Overview" /><NoApps scope={scope} /></div>;
  const apps = summary.data?.applications || [];
  return <div className="space-y-4 min-w-0">
    <RumHead title="RUM Overview" sub="How real users experience your web applications, measured in their browsers by the Sentinel RUM SDK. Ratings follow Google's Core Web Vitals thresholds at the 75th percentile." />
    {apps.length > 1 && <Card title="Applications" right={<button type="button" className="link text-xs" onClick={() => nav("/rum/applications")}>Manage</button>}>
      <TableWrap><table className="tbl"><thead><tr><th>Application</th><th className="text-right">Score</th><th className="text-right">LCP</th><th className="text-right">INP</th>
        <th className="text-right">CLS</th><th className="text-right">Page views</th><th className="text-right">Sessions</th><th className="text-right">Errors</th>
        <th className="text-right">API errors</th><th className="text-right">Open alerts</th><th>Last data</th></tr></thead>
        <tbody>{apps.map((a: any) => <tr key={a.id} {...rowProps(() => scope.set({ app: String(a.id) }))} className={a.id === scope.appId ? "bg-chip" : ""}>
          <td className="font-medium">{a.name}{!a.enabled && <span className="pill ml-2 text-muted">disabled</span>}</td>
          <td className={`text-right tabular-nums ${RATING_CLS[scoreRating(a.experience_score)]}`}>{a.experience_score ?? "—"}</td>
          <td className="text-right"><RatingText metric="LCP" value={a.lcp_p75} /></td><td className="text-right"><RatingText metric="INP" value={a.inp_p75} /></td>
          <td className="text-right"><RatingText metric="CLS" value={a.cls_p75} /></td>
          <td className="text-right tabular-nums">{a.views.toLocaleString()}</td><td className="text-right tabular-nums">{a.sessions.toLocaleString()}</td>
          <td className="text-right tabular-nums">{a.errors.toLocaleString()}</td><td className="text-right tabular-nums">{a.api_error_pct === null ? "—" : `${a.api_error_pct}%`}</td>
          <td className={`text-right tabular-nums ${a.open_alerts ? "text-red-400" : ""}`}>{a.open_alerts}</td>
          <td className="text-xs text-muted">{a.last_event ? fmtAgo(a.last_event) : "no data"}</td></tr>)}</tbody></table></TableWrap>
    </Card>}
    <RumToolbar scope={scope} />
    {(o.isLoading || o.error) && <Loading q={o} />}
    {d && (d.views === 0 && d.errors === 0 && d.requests === 0 ? <Card title={scope.app?.name || "Application"}><Empty text={<>No data from this application in the selected range.
      If the SDK was just installed, open the site in a browser and check <button type="button" className="link" onClick={() => go("/rum/ingestion")}>Ingestion Health</button>.</>} /></Card> : <>
      <section aria-label="Key figures" className="grid gap-2 grid-cols-2 sm:grid-cols-3 xl:grid-cols-6">
        <Kpi label="Experience score" value={d.experience_score ?? "—"} sub="share of good Core Web Vitals" tone={scoreTone(d.experience_score)} onClick={() => go("/rum/performance")} />
        <Kpi label="Page views" value={d.views.toLocaleString()} onClick={() => go("/rum/pages")} />
        <Kpi label="Sessions" value={d.sessions.toLocaleString()} sub={d.users ? `${d.users.toLocaleString()} identified users` : undefined} onClick={() => go("/rum/sessions")} />
        <Kpi label="JavaScript errors" value={d.errors.toLocaleString()} sub={d.error_session_pct !== null ? `${d.error_session_pct}% of sessions` : undefined}
          tone={d.errors ? "warn" : undefined} onClick={() => go("/rum/errors")} />
        <Kpi label="API requests" value={d.requests.toLocaleString()} sub={d.api_error_pct !== null ? `${d.api_error_pct}% failed` : undefined}
          tone={d.api_error_pct > 5 ? "bad" : d.api_error_pct > 1 ? "warn" : undefined} onClick={() => go("/rum/api")} />
        <Kpi label="Last event" value={d.last_event ? fmtAgo(d.last_event) : "—"} onClick={() => go("/rum/ingestion")} />
      </section>
      <section aria-label="Core Web Vitals" className="grid gap-2 grid-cols-1 sm:grid-cols-3">
        {CORE.map((m) => <VitalTile key={m} metric={m} v={d.vitals[m]} onClick={() => nav(`/rum/performance?app=${scope.appId}&range=${scope.range}&metric=${m}`)} />)}
      </section>
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Traffic"><TimeChart data={{ bucket_seconds: stepOf(scope.range), points: d.series }} series={[{ key: "views", name: "Page views", color: "primary" },
          { key: "sessions", name: "Sessions", color: "muted" }]} /></Card>
        <Card title="Errors and failed API requests"><TimeChart data={{ bucket_seconds: stepOf(scope.range), points: d.series }}
          series={[{ key: "errors", name: "JavaScript errors", color: "alert" }, { key: "failed_requests", name: "Failed API requests", color: "warn" }]} /></Card>
        <Card title="LCP and INP, 75th percentile" className="lg:col-span-2"><PctChart metric="LCP" points={d.series} bucket={stepOf(scope.range)}
          series={[{ key: "lcp_p75", name: "LCP p75", color: "primary" }, { key: "inp_p75", name: "INP p75", color: "warn" }]} /></Card>
      </div>
      <Related scope={scope} />
      <Card title="Other timings (75th percentile)">
        <dl className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-sm">{METRICS.filter((m) => !CORE.includes(m)).map((m) =>
          <div key={m}><dt className="text-2xs text-subtle">{m}</dt><dd className="font-medium"><RatingText metric={m} value={d.vitals[m]?.p75} /></dd></div>)}</dl>
      </Card>
    </>)}
  </div>;
}

/** This application's RUM alerts and, for accounts with Grid or NMS, their high-severity alerts of the same period:
 *  links for the analyst to check whether a slowdown has a network or security cause (not a merged pipeline). */
function Related({ scope }: { scope: ReturnType<typeof useRumScope> }) {
  const q = useQuery<any>({ queryKey: ["rum-correlation", scope.appId, scope.range],
    queryFn: () => api(`/rum/applications/${scope.appId}/correlation`, { params: { range: scope.range } }), enabled: !!scope.appId, staleTime: 60_000 });
  const d = q.data;
  if (!d) return null;
  const rows = [...d.rum_alerts.map((a: any) => ({ ...a, product: "rum" })), ...d.other_products];
  const label: Record<string, string> = { rum: "RUM", grid: "Grid", nms: "NMS" };
  return <Card title="Related alerts in this period" right={<span className="text-xs text-muted">RUM alerts of this application; high and critical Grid / NMS alerts you can see</span>}>
    {rows.length ? <TableWrap maxH="max-h-72"><table className="tbl"><thead><tr><th>Product</th><th>Severity</th><th>Alert</th><th>Status</th><th>Last seen</th></tr></thead>
      <tbody>{rows.map((a: any) => <tr key={`${a.product}-${a.id}`}><td className="text-xs">{label[a.product] || a.product}</td><td className="text-xs">{a.severity}</td>
        <td><Link className="link" to={a.link}>{a.name}</Link></td><td className="text-xs">{a.status}</td><td className="text-xs whitespace-nowrap">{fmtAgo(a.last_seen)}</td></tr>)}</tbody>
    </table></TableWrap> : <Empty text="No RUM alerts for this application, and no high or critical Grid or NMS alerts, in the selected range." />}
  </Card>;
}

function scoreRating(s: number | null) {
  return s === null || s === undefined ? "" : s >= 75 ? "good" : s >= 50 ? "needs-improvement" : "poor";
}

export function RumLive() {
  const scope = useRumScope();
  const q = useQuery<any>({ queryKey: ["rum-live", scope.appId], queryFn: () => api(`/rum/applications/${scope.appId}/live`), enabled: !!scope.appId,
    refetchInterval: 10_000 });
  const d = q.data;
  if (!scope.list.length) return <div className="space-y-4"><RumHead title="Live View" /><NoApps scope={scope} /></div>;
  return <div className="space-y-4 min-w-0">
    <RumHead title="Live View" sub="The last five minutes, refreshed every 10 seconds." />
    <RumToolbar scope={scope} noFilters noRange />
    {(q.isLoading || q.error) && <Loading q={q} />}
    {d && <>
      <section className="grid gap-2 grid-cols-2 sm:grid-cols-4">
        <Kpi label="Active sessions" value={d.active_sessions.toLocaleString()} sub="with any event in 5 min" />
        <Kpi label="Page views" value={d.views.toLocaleString()} /><Kpi label="Errors" value={d.errors.toLocaleString()} tone={d.errors ? "warn" : undefined} />
        <Kpi label="Events" value={d.events.toLocaleString()} />
      </section>
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Events per minute"><TimeChart data={{ bucket_seconds: 60, points: d.per_minute }} series={[{ key: "events", name: "Events", color: "primary" },
          { key: "errors", name: "Errors", color: "alert" }]} height={200} /></Card>
        <Card title="Pages being viewed">{d.pages.length ? <ul className="divide-y divide-line text-sm">{d.pages.map((p: any) =>
          <li key={p.page} className="py-1.5 flex justify-between gap-3"><Trunc text={p.page} className="font-mono text-xs" /><span className="tabular-nums">{p.sessions}</span></li>)}</ul>
          : <Empty text="No page views in the last five minutes." />}</Card>
      </div>
      <Card title="Latest errors">{d.recent_errors.length ? <TableWrap><table className="tbl"><thead><tr><th>Time</th><th>Message</th><th>Page</th><th>Browser</th></tr></thead>
        <tbody>{d.recent_errors.map((e: any, i: number) => <tr key={i}><td className="text-xs whitespace-nowrap"><Time v={e.ts} /></td><td><Trunc text={e.message} /></td>
          <td className="font-mono text-xs"><Trunc text={e.page} /></td><td className="text-xs">{e.browser}</td></tr>)}</tbody></table></TableWrap>
        : <Empty text="No errors in the last five minutes." />}</Card>
    </>}
  </div>;
}
