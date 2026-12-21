/** Sentinel RUM JavaScript errors: groups (/rum/errors) and one group (/rum/errors/:gid) with its stack trace,
 *  symbolicated when a source map of the release was uploaded. */
import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { Card, Empty, Loading, TableWrap, Time, Trunc, useDebounced } from "../../components/ui";
import { TimeChart, TopBar } from "../../components/charts";
import { fmtAgo } from "../../lib/format";
import { stepOf } from "./model";
import { Column, DataTable } from "../../components/DataTable";
import { NoApps, RumHead, RumToolbar, useRumQuery, useRumScope } from "./common";

const STATUS_CLS: Record<string, string> = { open: "text-amber-300", resolved: "text-emerald-300", ignored: "text-muted" };

const ERROR_COLS: Column<any>[] = [
  { key: "message", label: "Error", sortable: true, className: "min-w-0", value: (g) => g.message || "(no message)",
    render: (g) => <><div className="font-medium"><Trunc text={g.message || "(no message)"} max="max-w-[32rem]" /></div>
      {g.source && <div className="font-mono text-2xs text-subtle"><Trunc text={g.source} max="max-w-[32rem]" /></div>}</> },
  { key: "kind", label: "Kind", sortable: true, className: "text-xs" },
  { key: "events", label: "Events", sortable: true, num: true, render: (g) => g.events.toLocaleString() },
  { key: "sessions", label: "Sessions", sortable: true, num: true, render: (g) => g.sessions.toLocaleString() },
  { key: "first_seen", label: "First seen", sortable: true, className: "text-xs whitespace-nowrap", render: (g) => fmtAgo(g.first_seen) },
  { key: "last_seen", label: "Last seen", sortable: true, className: "text-xs whitespace-nowrap", render: (g) => fmtAgo(g.last_seen) },
  { key: "last_release", label: "Release", className: "text-xs" },
  { key: "status", label: "Status", sortable: true, render: (g) => <span className={`text-xs ${STATUS_CLS[g.status]}`}>{g.status}</span> },
];

export function RumErrors() {
  const scope = useRumScope();
  const nav = useNavigate();
  const [status, setStatus] = useState("open");
  const [text, setText] = useState("");
  const q = useDebounced(text);
  const r = useRumQuery<any>(scope, `/rum/applications/${scope.appId}/errors`, { status: status || undefined, q: q || undefined });
  if (!scope.list.length) return <div className="space-y-4"><RumHead title="JavaScript Errors" /><NoApps scope={scope} /></div>;
  const d = r.data;
  return <div className="space-y-4 min-w-0">
    <RumHead title="JavaScript Errors" sub="Errors grouped by fingerprint: error kind, message with numbers and quoted values removed, and the first stack frame (bundle hashes ignored). A resolved group that happens again reopens." />
    <RumToolbar scope={scope} />
    <div className="flex flex-wrap gap-2 items-center">
      <select className="input py-1 text-sm" aria-label="Status" value={status} onChange={(e) => setStatus(e.target.value)}>
        <option value="open">Open</option><option value="resolved">Resolved</option><option value="ignored">Ignored</option><option value="">All statuses</option></select>
      <input className="input py-1 text-sm w-64" placeholder="Search messages" aria-label="Search error messages" value={text} onChange={(e) => setText(e.target.value)} />
      {d && <span className="text-xs text-muted">{d.total_errors.toLocaleString()} errors in range (all statuses)</span>}
    </div>
    {(r.isLoading || r.error) && <Loading q={r} />}
    {d && <Card bodyClass="!p-0"><DataTable id="rum-errors" rows={d.groups} columns={ERROR_COLS} rowKey={(g: any) => g.id} maxH="max-h-[70vh]" search={false}
      onRowClick={(g: any) => nav(`/rum/errors/${g.id}?app=${scope.appId}&range=${scope.range}`)} exportName={`rum-errors-${scope.range}`}
      empty={status ? `No ${status} errors in the selected range.` : "No errors in the selected range."} /></Card>}
  </div>;
}

export function RumErrorDetail() {
  const { gid } = useParams();
  const scope = useRumScope("7d");
  const qc = useQueryClient();
  const q = useQuery<any>({ queryKey: ["rum-error", scope.appId, gid, scope.range], queryFn: () => api(`/rum/applications/${scope.appId}/errors/${gid}`, { params: { range: scope.range } }),
    enabled: !!scope.appId });
  const setStatus = useMutation({ mutationFn: (status: string) => api(`/rum/applications/${scope.appId}/errors/${gid}`, { method: "PATCH", body: { status } }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["rum-error"] }); qc.invalidateQueries({ queryKey: ["rum"] }); } });
  const canManage = scope.app?.role === "admin" || scope.app?.role === "manager";
  const d = q.data;
  if (!scope.list.length) return <NoApps scope={scope} />;
  return <div className="space-y-4 min-w-0">
    <RumHead title={d ? d.message || "(no message)" : "Error"} sub={<Link className="link" to={`/rum/errors?app=${scope.appId}&range=${scope.range}`}>All errors</Link>}
      right={d && canManage ? <div className="flex gap-1">{["open", "resolved", "ignored"].filter((s) => s !== d.status).map((s) =>
        <button key={s} type="button" className="btn" disabled={setStatus.isPending} onClick={() => setStatus.mutate(s)}>Mark {s}</button>)}</div> : undefined} />
    <RumToolbar scope={scope} noFilters />
    {(q.isLoading || q.error) && <Loading q={q} />}
    {d && <>
      <section className="grid gap-2 grid-cols-2 sm:grid-cols-5 text-sm">
        {[["Status", <span className={STATUS_CLS[d.status]}>{d.status}</span>], ["Total events", d.count.toLocaleString()], ["First seen", fmtAgo(d.first_seen)],
          ["Last seen", fmtAgo(d.last_seen)], ["Release", d.release || "—"]].map(([k, v], i) =>
          <div key={i} className="card !block p-3"><div className="text-2xs text-subtle">{k}</div><div className="font-medium mt-0.5">{v}</div></div>)}
      </section>
      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Occurrences" className="lg:col-span-2"><TimeChart data={{ bucket_seconds: stepOf(scope.range), points: d.series.map((p: any) => ({ t: p.t, n: p.n })) }}
          series={[{ key: "n", name: "Events", color: "alert" }]} height={200} /></Card>
        <Card title="Browsers"><TopBar rows={d.breakdowns.browser.map((b: any) => ({ key: b.k || "unknown", value: b.n }))} height={200} /></Card>
      </div>
      <Card title="Stack trace" right={<span className={`text-xs ${d.symbolicated ? "text-emerald-400" : "text-muted"}`}>{d.symbolicated
        ? `source maps of release ${d.release} applied` : d.release ? `no source map uploaded for release ${d.release}` : "no release reported"}</span>}>
        {d.frames.length ? <ol className="font-mono text-xs space-y-1">{d.frames.map((f: any, i: number) => <li key={i} className="min-w-0">
          {f.original ? <><span className="text-slate-100">{f.original.name || "(anonymous)"}</span> <span className="text-subtle">{f.original.source}:{f.original.line}:{f.original.column}</span>
            <div className="text-2xs text-subtle pl-4 truncate">{f.file}:{f.line}:{f.column}</div></> : <span className="text-muted break-all">{f.raw}</span>}</li>)}</ol>
          : <Empty text="No stack trace was captured for this error." />}
      </Card>
      <div className="grid gap-4 lg:grid-cols-3">
        {(["os", "device", "release", "page_group", "env"] as const).map((k) => <Card key={k} title={({ os: "Operating systems", device: "Devices", release: "Releases",
          page_group: "Pages", env: "Environments" } as Record<string, string>)[k]}>{d.breakdowns[k].length ? <ul className="text-sm divide-y divide-line">{d.breakdowns[k].map((b: any) =>
            <li key={b.k} className="py-1 flex justify-between gap-2"><Trunc text={b.k || "unknown"} className={k === "page_group" ? "font-mono text-xs" : ""} /><span className="tabular-nums">{b.n}</span></li>)}</ul>
            : <Empty text="None in range." />}</Card>)}
      </div>
      <Card title="Recent occurrences">{d.occurrences.length ? <TableWrap><table className="tbl"><thead><tr><th>Time</th><th>Page</th><th>Browser</th><th>OS</th><th>Release</th><th>Session</th></tr></thead>
        <tbody>{d.occurrences.map((o: any, i: number) => <tr key={i}><td className="text-xs whitespace-nowrap"><Time v={o.ts} /></td><td className="font-mono text-xs"><Trunc text={o.page} /></td>
          <td className="text-xs">{o.browser} {o.browser_version}</td><td className="text-xs">{o.os}</td><td className="text-xs">{o.release || "—"}</td>
          <td><Link className="link text-xs font-mono" to={`/rum/sessions/${encodeURIComponent(o.session_id)}?app=${scope.appId}`}>{o.session_id.slice(0, 8)}</Link></td></tr>)}</tbody></table></TableWrap>
        : <Empty text="No occurrences in the selected range." />}</Card>
    </>}
  </div>;
}
