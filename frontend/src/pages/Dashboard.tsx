import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api } from "../lib/api";
import { useData } from "../lib/context";
import { fmtBytes, fmtNum } from "../lib/format";
import { Card, Drawer, Kpi, Loading, NoData, PageHeader, Sev, Tabs, Time, useExplore } from "../components/ui";
import { Donut, TimeChart, TopBar } from "../components/charts";
import { Chart, SEV_HEX, axisStyle } from "../components/Chart";
import { WorldMap } from "../components/WorldMap";
import { Column, DataTable } from "../components/DataTable";

/** Sentinel Grid security dashboard: every figure comes from /api/analytics, /api/geo and /api/alerts for the range,
 *  firewall and site chosen in the header. No trends are shown: the API returns no previous-period values
 *  (docs/MISSING_BACKEND_INTEGRATIONS.md, item 1). */
export function Dashboard() {
  const k = useData<any>("/analytics/kpis");
  const ts = useData<any>("/analytics/timeseries/traffic");
  const dnsTs = useData<any>("/analytics/timeseries/dns");
  const topSrc = useData<any[]>("/analytics/top/src_ip", { category: "traffic", limit: 10 });
  const topDst = useData<any[]>("/analytics/top/dst_ip", { category: "traffic", limit: 10 });
  const topPort = useData<any[]>("/analytics/top/dst_port", { category: "traffic", limit: 10 });
  const topProto = useData<any[]>("/analytics/top/proto", { category: "traffic", limit: 10 });
  const topApp = useData<any[]>("/analytics/top/app", { category: "traffic", metric: "bytes", limit: 10 });
  const topDom = useData<any[]>("/analytics/top/dns_domain", { category: "dns", limit: 10 });
  const topHost = useData<any[]>("/analytics/top/hostname", { category: "web", limit: 10 });
  const dnsClients = useData<any[]>("/analytics/top/src_ip", { category: "dns", limit: 10 });
  const geo = useData<any>("/geo/summary");
  const sec = useData<any>("/analytics/security");
  const explore = useExplore();
  const nav = useNavigate();
  const d = k.data || {};
  const approx = (key: string, v: string) => ((d.approximate || []).includes(key) ? `≈ ${v}` : v);

  const sevTypes = (() => {
    const rows: any[] = sec.data?.by_severity_type || [];
    const sevs = ["critical", "high", "medium", "low", "informational"];
    const types = Array.from(new Set(rows.map((r) => r.event_subtype || "(none)"))).slice(0, 10);
    return { sevs, types, series: sevs.map((s) => ({ name: s, type: "bar", stack: "s",
      data: types.map((t) => rows.filter((r) => r.severity === s && (r.event_subtype || "(none)") === t).reduce((a, r) => a + Number(r.events), 0)) })) };
  })();

  return (
    <div className="space-y-4 min-w-0">
      <PageHeader title="Security Dashboard" sub="Firewall traffic, DNS, web filtering and security events for the time range, firewall and site selected above. Select a tile, bar or row to drill down." />
      <Loading q={k} />
      <div className="kpi-grid">
        <Kpi label="Traffic events" value={fmtNum(d.traffic_events)} onClick={() => explore({ category: "traffic" })} hint="Firewall traffic log records in the range." />
        <Kpi label="Sessions" value={approx("sessions", fmtNum(d.sessions))} sub="distinct session IDs (≈ ±1%)" hint="Distinct FortiGate session IDs; estimated with ±1 % error on large ranges." />
        <Kpi label="Unique source IPs" value={fmtNum(d.unique_src)} onClick={() => nav("/sources")} hint="Distinct source addresses in traffic logs." />
        <Kpi label="Unique destination IPs" value={fmtNum(d.unique_dst)} onClick={() => nav("/destinations")} hint="Distinct destination addresses in traffic logs." />
        <Kpi label="Data transferred" value={fmtBytes(d.bytes_total)} hint="Bytes sent plus received, as reported by the firewalls." />
        <Kpi label="Allowed sessions" value={approx("allowed_sessions", fmtNum(d.allowed_sessions))} tone="ok" sub={`${fmtNum(d.allowed_events)} events`} onClick={() => explore({ category: "traffic", verdict: "allowed" })} hint="Sessions the firewall policy accepted." />
        <Kpi label="Denied sessions" value={approx("denied_sessions", fmtNum(d.denied_sessions))} tone="bad" sub={`${fmtNum(d.denied_events)} events`} onClick={() => explore({ category: "traffic", verdict: "denied" })} hint="Sessions blocked by policy (deny, drop, reset)." />
        <Kpi label="DNS queries" value={fmtNum(d.dns_queries)} onClick={() => nav("/dns")} hint="DNS query log records." />
        <Kpi label="Unique queried domains" value={approx("unique_domains", fmtNum(d.unique_domains))} hint="Distinct domains in DNS queries." />
        <Kpi label="URL filtering blocks" value={fmtNum(d.url_blocks)} tone={d.url_blocks ? "warn" : undefined} onClick={() => explore({ category: "web", action: "block" })} hint="Web requests blocked by URL filtering." />
        <Kpi label="Security alerts" value={fmtNum(d.security_alerts)} tone={d.security_alerts ? "bad" : undefined} sub={`${fmtNum(d.open_alerts)} open · ${fmtNum(d.security_events)} security events`} onClick={() => nav("/alerts?product=grid")} hint="Detection alerts raised in the range; open = new or investigating." />
        <Kpi label="Firewalls (API)" value={<span><span className="text-emerald-400">{d.firewalls_connected ?? 0}</span> / <span className="text-red-400">{d.firewalls_disconnected ?? 0}</span></span>} sub="connected / disconnected" onClick={() => nav("/firewalls")} hint="FortiGate REST API reachability of the managed firewalls." />
      </div>

      <div className="grid-cards xl:grid-cols-2">
        <Card title="Traffic events over time"><TimeChart data={ts.data} loading={ts.isLoading} series={[{ key: "events", name: "Events" }]} area /></Card>
        <Card title="Allowed vs denied sessions"><TimeChart data={ts.data} loading={ts.isLoading} stack series={[{ key: "allowed", name: "Allowed", color: "primary" }, { key: "denied", name: "Denied", color: "alert" }]} /></Card>
        <Card title="Bandwidth over time"><TimeChart data={ts.data} loading={ts.isLoading} bytes area series={[{ key: "bytes_sent", name: "Sent" }, { key: "bytes_rcvd", name: "Received" }]} /></Card>
        <Card title="DNS query volume"><TimeChart data={dnsTs.data} loading={dnsTs.isLoading} area series={[{ key: "events", name: "Queries", color: "primary" }]} /></Card>
      </div>

      <div className="grid-cards md:grid-cols-2 2xl:grid-cols-3">
        <Card title="Top source IPs">{topSrc.data?.length ? <TopBar rows={topSrc.data} onClick={(ip) => nav(`/investigate/${encodeURIComponent(ip)}`)} /> : <NoData category="traffic" />}</Card>
        <Card title="Top destination IPs">{topDst.data?.length ? <TopBar rows={topDst.data} onClick={(ip) => explore({ dst_ip: ip })} /> : <NoData category="traffic" />}</Card>
        <Card title="Top destination ports">{topPort.data?.length ? <TopBar rows={topPort.data} onClick={(p) => explore({ dst_port: p, category: "traffic" })} /> : <NoData category="traffic" />}</Card>
        <Card title="Security events by severity and type">
          {sevTypes.types.length ? <Chart height={260} onClick={(p) => explore({ category: ["security", "system"], event_subtype: sevTypes.types[p.dataIndex], severity: p.seriesName })} option={{
            color: sevTypes.sevs.map((x) => SEV_HEX[x]), legend: { top: 0 },
            xAxis: { type: "category", data: sevTypes.types, ...axisStyle }, yAxis: { type: "value", ...axisStyle }, series: sevTypes.series,
          }} /> : <NoData category="security" />}
        </Card>
        <Card title="Top applications (by bytes, as identified by FortiGate)">{topApp.data?.length ? <TopBar rows={topApp.data} bytes onClick={(a) => explore({ app: a })} /> : <NoData category="traffic" what="application-identified traffic" />}</Card>
        <Card title="Top protocols">{topProto.data?.length ? <Donut rows={topProto.data} label="Protocol" /> : <NoData category="traffic" />}</Card>
      </div>

      <Card title="Geographic traffic distribution" right={<span className="text-xs text-subtle">destination countries · events</span>}>
        {geo.isLoading ? <Loading q={geo} /> : geo.data?.dst?.length
          ? <WorldMap rows={geo.data.dst} metric="events" label="Events" height={320} onClick={(c) => explore({ ql: `dst_country:"${c}"` })} />
          : <NoData category="traffic" what="country-tagged traffic" />}
      </Card>

      <TopEntities />
      <RecentAlerts />

      <div className="grid-cards md:grid-cols-2 2xl:grid-cols-3">
        <Card title="Top destination domains (web logs)">{topHost.data?.length ? <TopBar rows={topHost.data} onClick={(h) => explore({ domain: h, category: "web" })} /> : <NoData category="web" what="web-filter" />}</Card>
        <Card title="Top queried domains (DNS)">{topDom.data?.length ? <TopBar rows={topDom.data} onClick={(h) => explore({ domain: h, category: "dns" })} /> : <NoData category="dns" what="DNS" />}</Card>
        <Card title="Top DNS clients">{dnsClients.data?.length ? <TopBar rows={dnsClients.data} onClick={(ip) => explore({ src_ip: ip, category: "dns" })} /> : <NoData category="dns" what="DNS" />}</Card>
      </div>
    </div>
  );
}

/** The four top-N dimensions of the dashboard as tables (50 rows), each row with actions and a details drawer. */
type Dim = { key: string; label: string; dim: string; filter: string; metric?: string; ip?: boolean; counterparts: [string, string][] };
const DIMS: Dim[] = [
  { key: "src", label: "Source IPs", dim: "src_ip", filter: "src_ip", ip: true, counterparts: [["dst_ip", "Destinations"], ["dst_port", "Destination ports"], ["app", "Applications"]] },
  { key: "dst", label: "Destination IPs", dim: "dst_ip", filter: "dst_ip", ip: true, counterparts: [["src_ip", "Sources"], ["dst_port", "Destination ports"], ["app", "Applications"]] },
  { key: "port", label: "Destination ports", dim: "dst_port", filter: "dst_port", counterparts: [["src_ip", "Sources"], ["dst_ip", "Destinations"], ["app", "Applications"]] },
  { key: "app", label: "Applications", dim: "app", filter: "app", metric: "bytes", counterparts: [["src_ip", "Sources"], ["dst_ip", "Destinations"], ["dst_port", "Destination ports"]] },
];
type TopRow = { key: string | number; events: number; bytes: number; value: number };

function TopEntities() {
  const [tab, setTab] = useState("src");
  const [open, setOpen] = useState<TopRow | null>(null);
  const D = DIMS.find((x) => x.key === tab)!;
  const q = useData<TopRow[]>(`/analytics/top/${D.dim}`, { category: "traffic", limit: 50, ...(D.metric ? { metric: D.metric } : {}) });
  const explore = useExplore();
  const nav = useNavigate();
  const totalEvents = (q.data || []).reduce((a, r) => a + r.events, 0);
  const cols: Column<TopRow>[] = [
    { key: "key", label: D.label.replace(/s$/, ""), sortable: true, render: (r) => <span className="font-mono text-xs">{String(r.key || "(none)")}</span> },
    { key: "events", label: "Events", num: true, sortable: true, render: (r) => fmtNum(r.events) },
    { key: "share", label: "Share of top 50", num: true, value: (r) => (totalEvents ? r.events / totalEvents : 0),
      render: (r) => (totalEvents ? `${((r.events / totalEvents) * 100).toFixed(1)}%` : "—") },
    { key: "bytes", label: "Bytes", num: true, sortable: true, render: (r) => fmtBytes(r.bytes) },
    { key: "actions", label: "Actions", value: () => "", render: (r) => <span className="flex gap-1.5" onClick={(e) => e.stopPropagation()}>
      {D.ip && <button type="button" className="btn btn-sm" onClick={() => nav(`/investigate/${encodeURIComponent(String(r.key))}`)}>Investigate</button>}
      <button type="button" className="btn btn-sm" onClick={() => explore({ [D.filter]: r.key, category: "traffic" })}>Events</button></span> },
  ];
  return (
    <Card title="Top talkers" bodyClass="!p-0" right={<Tabs value={tab} onChange={setTab} tabs={DIMS.map((x) => ({ key: x.key, label: x.label }))} />}>
      <DataTable key={tab} id={`grid-top-${tab}`} rows={q.data} loading={q.isLoading} error={q.error} columns={cols} rowKey={(r) => String(r.key)}
        onRowClick={setOpen} exportName={`top-${D.dim}`} searchPlaceholder={`Filter ${D.label.toLowerCase()}`} empty="No traffic in this range." />
      {open && <EntityDrawer dim={D} row={open} onClose={() => setOpen(null)} />}
    </Card>
  );
}

/** What one top entity talked to: the top counterparts for the same range and scope, filtered on that entity. */
function EntityDrawer({ dim, row, onClose }: { dim: Dim; row: TopRow; onClose: () => void }) {
  const explore = useExplore();
  const nav = useNavigate();
  const key = String(row.key);
  return (
    <Drawer title={`${dim.label.replace(/s$/, "")} ${key}`} onClose={onClose}>
      <div className="space-y-4">
        <div className="kpi-grid"><Kpi label="Events" value={fmtNum(row.events)} /><Kpi label="Bytes" value={fmtBytes(row.bytes)} /></div>
        <div className="flex flex-wrap gap-2">
          {dim.ip && <button type="button" className="btn btn-primary" onClick={() => nav(`/investigate/${encodeURIComponent(key)}`)}>Investigate {key}</button>}
          <button type="button" className="btn" onClick={() => explore({ [dim.filter]: row.key, category: "traffic" })}>All events</button>
          <button type="button" className="btn" onClick={() => explore({ [dim.filter]: row.key, category: "traffic", verdict: "denied" })}>Denied events</button>
        </div>
        {dim.counterparts.map(([c, label]) => <Counterparts key={c} dim={c} label={label} filter={{ [dim.filter]: row.key }} />)}
      </div>
    </Drawer>
  );
}

function Counterparts({ dim, label, filter }: { dim: string; label: string; filter: Record<string, string | number> }) {
  const q = useData<TopRow[]>(`/analytics/top/${dim}`, { category: "traffic", limit: 8, ...filter });
  return <Card title={`Top ${label.toLowerCase()}`}>{q.isLoading || q.error ? <Loading q={q} /> : q.data?.length
    ? <TopBar rows={q.data} height={Math.max(120, q.data.length * 26)} /> : <p className="text-sm text-muted">None in this range.</p>}</Card>;
}

/** Latest open Grid alerts (new / investigating), newest first. */
type AlertRow = { id: number; name: string; severity: string; src_ip?: string; dst_ip?: string; event_count: number; last_seen: string; status: string };
const ALERT_COLS: Column<AlertRow>[] = [
  { key: "severity", label: "Severity", sortable: true, value: (a) => ["informational", "low", "medium", "high", "critical"].indexOf(a.severity), render: (a) => <Sev s={a.severity} /> },
  { key: "name", label: "Alert", sortable: true, render: (a) => <span className="font-medium">{a.name}</span> },
  { key: "src_ip", label: "Source", className: "font-mono text-xs" },
  { key: "dst_ip", label: "Destination", className: "font-mono text-xs" },
  { key: "event_count", label: "Events", num: true, sortable: true },
  { key: "status", label: "Status", className: "text-xs" },
  { key: "last_seen", label: "Last seen", sortable: true, render: (a) => <Time v={a.last_seen} /> },
];
function RecentAlerts() {
  const nav = useNavigate();
  const q = useQuery({ queryKey: ["dash-recent-alerts"], refetchInterval: 60_000,
    queryFn: () => api<{ items: AlertRow[]; total: number }>("/alerts", { params: { product: "grid", status: ["new", "investigating"], size: 25 } }) });
  return (
    <Card title="Recent security alerts" bodyClass="!p-0" right={<button type="button" className="btn btn-sm" onClick={() => nav("/alerts?product=grid")}>
      All alerts{q.data ? ` (${fmtNum(q.data.total)} open)` : ""}</button>}>
      <DataTable id="grid-recent-alerts" rows={q.data?.items} loading={q.isLoading} error={q.error} columns={ALERT_COLS} rowKey={(a) => a.id}
        onRowClick={(a) => nav(`/alerts?product=grid&id=${a.id}`)} searchPlaceholder="Filter alerts" empty="No open alerts." exportName="grid-open-alerts" />
    </Card>
  );
}
