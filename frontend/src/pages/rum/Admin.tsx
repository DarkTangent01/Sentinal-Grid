/** Sentinel RUM: alerts (/rum/alerts), ingestion health (/rum/ingestion) and SDK setup (/rum/setup). */
import { useState } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { Card, Empty, Kpi, Loading, Sev, TableWrap, Time, Trunc } from "../../components/ui";
import { TimeChart, TopBar } from "../../components/charts";
import { fmtAgo, fmtBytes } from "../../lib/format";
import { stepOf } from "./model";
import { NoApps, RumHead, RumToolbar, useRumQuery, useRumScope } from "./common";
import { Install } from "./Applications";

const REASONS: Record<string, string> = {
  unknown_key: "Unknown application key or revoked client token", application_disabled: "Application disabled",
  origin_not_allowed: "Origin not in the application's allowed origins", unknown_environment: "Environment not configured for the application",
  rate_limited: "Rate limit", payload_too_large: "Batch larger than 256 KB", invalid_json: "Malformed batch", events_missing: "Batch without events",
  session_missing: "Batch without a session id", empty_error: "Error without message or stack", invalid_vital: "Vital with an unknown name or out-of-range value", too_many_events: "More than 500 events in a batch", invalid_event: "Malformed event",
  unknown_type: "Unknown event type", bad_timestamp: "Event time outside the accepted window (24 h ago to 5 min ahead)",
  error_sampled_out: "Error not kept by the error sample rate", sampled_out: "Session not sampled", bot: "Bot or crawler",
  do_not_track: "Do Not Track / Global Privacy Control",
};

export function RumAlerts() {
  const scope = useRumScope();
  const [status, setStatus] = useState("open");
  const [all, setAll] = useState(true);
  const params: Record<string, any> = {};
  if (status !== "open" && status) params.status = status;
  if (!all && scope.appId) params.app_id = scope.appId;
  const q = useQuery<any[]>({ queryKey: ["rum-alerts", params], queryFn: () => api("/rum/alerts", { params }), refetchInterval: 60_000 });
  const rules = useQuery<any[]>({ queryKey: ["rum-rules"], queryFn: () => api("/rum/rules"), staleTime: 300_000 });
  const rows = (q.data || []).filter((a) => status !== "open" || a.status === "new" || a.status === "investigating");
  return <div className="space-y-4 min-w-0">
    <RumHead title="RUM Alerts" sub={<>Evaluated every alert interval for each application and environment; they resolve themselves when the condition clears. Thresholds can be set per application
      (Applications → Alert thresholds). Notifications use the shared channels in <Link className="link" to="/settings">Settings</Link>.</>} />
    {!scope.list.length ? <NoApps scope={scope} /> : <div className="flex flex-wrap gap-2 items-center">
      <select className="input py-1 text-sm" aria-label="Status" value={status} onChange={(e) => setStatus(e.target.value)}>
        <option value="open">Open</option><option value="resolved">Resolved</option><option value="suppressed">Suppressed</option><option value="">All</option></select>
      <label className="inline-flex items-center gap-2 text-sm"><input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} />All applications</label>
      {!all && <RumToolbar scope={scope} noFilters noRange />}
    </div>}
    {(q.isLoading || q.error) && <Loading q={q} />}
    {q.data && <Card>{rows.length ? <TableWrap maxH="max-h-[60vh]"><table className="tbl"><thead><tr><th>Severity</th><th>Alert</th><th>Application</th><th>Environment</th>
      <th>Status</th><th>First seen</th><th>Last seen</th></tr></thead>
      <tbody>{rows.map((a) => <tr key={a.id}><td><Sev s={a.severity} /></td><td><Link className="link" to={a.link}>{a.name}</Link>
        {a.explanation && <div className="text-2xs text-subtle"><Trunc text={a.explanation} max="max-w-[30rem]" /></div>}</td>
        <td>{a.application || "—"}</td><td className="text-xs">{a.env || "—"}</td><td className="text-xs">{a.status}</td>
        <td className="text-xs whitespace-nowrap"><Time v={a.first_seen} /></td><td className="text-xs whitespace-nowrap">{fmtAgo(a.last_seen)}</td></tr>)}</tbody></table></TableWrap>
      : <Empty text={status === "open" ? "No open RUM alerts." : "No RUM alerts match."} />}</Card>}
    <Card title="Rules">{(rules.isLoading || rules.error) && <Loading q={rules} />}
      {rules.data && <TableWrap><table className="tbl"><thead><tr><th>Rule</th><th>Severity</th><th>Condition</th><th>Default parameters</th></tr></thead>
        <tbody>{rules.data.map((r) => <tr key={r.key}><td className="font-medium">{r.name}</td><td><Sev s={r.severity} /></td><td className="text-xs">{r.description}</td>
          <td className="text-xs font-mono">{Object.entries(r.params).map(([k, v]) => `${k}=${v}`).join(", ")}</td></tr>)}</tbody></table></TableWrap>}</Card>
  </div>;
}

export function RumIngestion() {
  const scope = useRumScope();
  const q = useRumQuery<any>(scope, `/rum/applications/${scope.appId}/ingestion`, {}, { refetch: 30_000 });
  if (!scope.list.length) return <div className="space-y-4"><RumHead title="Ingestion Health" /><NoApps scope={scope} /></div>;
  const d = q.data;
  const total = d ? (d.accepted || 0) + (d.rejected || 0) : 0;
  return <div className="space-y-4 min-w-0">
    <RumHead title="Ingestion Health" sub="Batches the SDK sent to /api/rum/ingest for this application, accepted or refused, and why. Use it to check a new installation." />
    <RumToolbar scope={scope} noFilters />
    {(q.isLoading || q.error) && <Loading q={q} />}
    {d && <>
      <section className="grid gap-2 grid-cols-2 sm:grid-cols-5">
        <Kpi label="Events accepted" value={(d.accepted || 0).toLocaleString()} tone={d.accepted ? "ok" : undefined} />
        <Kpi label="Events refused" value={(d.rejected || 0).toLocaleString()} sub={total ? `${((100 * (d.rejected || 0)) / total).toFixed(1)}%` : undefined}
          tone={d.rejected ? "warn" : undefined} />
        <Kpi label="Batches" value={(d.batches || 0).toLocaleString()} /><Kpi label="Received" value={fmtBytes(d.bytes || 0)} />
        <Kpi label="Last event received" value={d.last_received ? fmtAgo(d.last_received) : "never"} tone={d.last_received ? undefined : "warn"} />
      </section>
      {!d.batches ? <Card><Empty text={<>Nothing received from this application in the range. Check that the SDK is installed with this application's key and a valid client token,
        that the page's origin is in the allowed origins, and that the site's Content Security Policy allows the endpoint (<Link className="link" to="/rum/setup">SDK setup</Link>).</>} /></Card> : <>
        <Card title="Accepted and refused events"><TimeChart data={{ bucket_seconds: stepOf(scope.range), points: d.series }}
          series={[{ key: "accepted", name: "Accepted", color: "ok" }, { key: "rejected", name: "Refused", color: "alert" }]} /></Card>
        <div className="grid gap-4 lg:grid-cols-3">
          <Card title="Refusal reasons">{d.reasons.length ? <ul className="text-sm divide-y divide-line">{d.reasons.map((r: any) => <li key={r.reason} className="py-1.5 flex justify-between gap-2">
            <span>{REASONS[r.reason] || r.reason}</span><span className="tabular-nums">{Number(r.n).toLocaleString()}</span></li>)}</ul> : <Empty text="Nothing refused." />}</Card>
          <Card title="Stored events by type"><TopBar rows={d.stored_by_type.map((r: any) => ({ key: r.type, value: r.n }))} height={200} /></Card>
          <Card title="SDK versions">{d.sdk_versions.length ? <ul className="text-sm divide-y divide-line">{d.sdk_versions.map((r: any) => <li key={r.sdk} className="py-1.5 flex justify-between gap-2">
            <span className="font-mono text-xs">{r.sdk}</span><span className="tabular-nums">{r.batches.toLocaleString()} batches</span></li>)}</ul> : <Empty text="No SDK version reported." />}</Card>
        </div>
      </>}
    </>}
  </div>;
}

export function RumSetup() {
  const scope = useRumScope();
  if (!scope.list.length) return <div className="space-y-4"><RumHead title="SDK Setup" /><NoApps scope={scope} /></div>;
  return <div className="space-y-4 min-w-0">
    <RumHead title="SDK Setup" sub="Install the Sentinel RUM browser SDK in a web application. It measures Core Web Vitals, errors, API calls, resources and navigation in real users' browsers." />
    <RumToolbar scope={scope} noFilters noRange />
    {scope.app && <Install a={scope.app} />}
    <Card title="What the SDK collects">
      <ul className="text-sm space-y-1.5 list-disc pl-5 max-w-4xl">
        <li>Page views with the URL path (query strings removed by default) and referrer, grouped into page groups.</li>
        <li>Core Web Vitals (LCP, INP, CLS) and FCP, TTFB, DOM content loaded and load time, from the browser's PerformanceObserver.</li>
        <li>JavaScript errors and unhandled promise rejections with stack traces; optionally console.error.</li>
        <li>fetch and XMLHttpRequest calls: method, host, path (ids grouped), status, duration and size. No request or response bodies or headers.</li>
        <li>Resource timings, clicks on interactive elements (a CSS selector, never the text typed), rage clicks, and route changes of single-page applications.</li>
        <li>Browser, operating system and device class from the user agent; country and region from the client address, which is not stored.</li>
        <li>Not collected: form values, cookies, local storage, screen recordings (session replay is not implemented), or personal data unless the site sends a hashed user id the application allows.</li>
      </ul>
    </Card>
    <Card title="Checklist">
      <ol className="text-sm space-y-1.5 list-decimal pl-5 max-w-4xl">
        <li>Create the application and copy its client token (shown once). Add every origin the site is served from under Settings → Allowed origins.</li>
        <li>Install the SDK (npm package <code>@sentinel/rum</code> from <code>rum-sdk/</code> in this repository, or the bundled script) and call <code>initSentinelRUM</code> as early as possible.</li>
        <li>Set <code>release</code> to the deployed version and upload that release's source maps to see original stack traces.</li>
        <li>If the site has a Content Security Policy, add this Sentinel server to <code>connect-src</code>.</li>
        <li>Open the site, then check <Link className="link" to="/rum/ingestion">Ingestion Health</Link>: events appear within seconds.</li>
      </ol>
    </Card>
  </div>;
}
