/** Sentinel RUM sessions (/rum/sessions) and one session's event timeline (/rum/sessions/:sid). A session is a browser
 *  tab's visit (30 minutes without activity or 4 hours end it); it carries no personal data unless the application
 *  allows a hashed user identifier. Session replay is not recorded. */
import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { Card, Empty, Loading, Time, Trunc } from "../../components/ui";
import { fmtDuration } from "../../lib/format";
import { RATING_CLS, fmtMetric, fmtMs } from "./model";
import { Column, DataTable } from "../../components/DataTable";
import { NoApps, RumHead, RumToolbar, useRumQuery, useRumScope } from "./common";

const SESSION_COLS: Column<any>[] = [
  { key: "start", label: "Started", sortable: true, className: "text-xs whitespace-nowrap", render: (s) => <Time v={s.start} /> },
  { key: "duration_s", label: "Duration", sortable: true, num: true, className: "text-xs", render: (s) => fmtDuration(s.duration_s) },
  { key: "views", label: "Views", sortable: true, num: true },
  { key: "errors", label: "Errors", sortable: true, num: true, render: (s) => <span className={s.errors ? "text-red-400" : ""}>{s.errors}</span> },
  { key: "actions", label: "Clicks", sortable: true, num: true },
  { key: "entry_page", label: "Entry page", className: "font-mono text-xs", render: (s) => <Trunc text={s.entry_page} max="max-w-[12rem]" /> },
  { key: "exit_page", label: "Exit page", className: "font-mono text-xs", render: (s) => <Trunc text={s.exit_page} max="max-w-[12rem]" /> },
  { key: "browser", label: "Browser", className: "text-xs", value: (s) => `${s.browser} · ${s.os}` },
  { key: "device", label: "Device", className: "text-xs" },
  { key: "country", label: "Country", className: "text-xs" },
  { key: "release", label: "Release", hidden: true, className: "text-xs" },
];

export function RumSessions() {
  const scope = useRumScope();
  const nav = useNavigate();
  const [withErrors, setWithErrors] = useState(false);
  const q = useRumQuery<any[]>(scope, `/rum/applications/${scope.appId}/sessions`, { with_errors: withErrors || undefined, limit: 200 });
  if (!scope.list.length) return <div className="space-y-4"><RumHead title="Sessions" /><NoApps scope={scope} /></div>;
  return <div className="space-y-4 min-w-0">
    <RumHead title="Sessions" sub="The most recent sessions in the range (up to 200). Open one for its timeline: pages, vitals, requests, errors and clicks in order." />
    <RumToolbar scope={scope} />
    <label className="inline-flex items-center gap-2 text-sm"><input type="checkbox" checked={withErrors} onChange={(e) => setWithErrors(e.target.checked)} />Only sessions with errors</label>
    {(q.isLoading || q.error) && <Loading q={q} />}
    {q.data && <Card bodyClass="!p-0"><DataTable id="rum-sessions" rows={q.data} columns={SESSION_COLS} rowKey={(s: any) => s.session_id} maxH="max-h-[70vh]"
      onRowClick={(s: any) => nav(`/rum/sessions/${encodeURIComponent(s.session_id)}?app=${scope.appId}`)} searchPlaceholder="Filter sessions"
      exportName={`rum-sessions-${scope.range}`} empty="No sessions in the selected range." /></Card>}
  </div>;
}

const TYPE_CLS: Record<string, string> = { view: "text-sky-300", vital: "text-teal-300", error: "text-red-400", request: "text-indigo-300",
  resource: "text-muted", action: "text-amber-300", custom: "text-slate-300" };

function describe(e: any): string {
  switch (e.type) {
    case "view": return `Viewed ${e.page || "a page"}`;
    case "vital": return `${e.name} ${fmtMetric(e.name, e.value)}${e.rating ? ` (${e.rating})` : ""}`;
    case "error": return e.message || "Error";
    case "request": return `${e.method} ${e.endpoint} → ${e.status || "network error"} in ${fmtMs(e.value)}`;
    case "resource": return `${e.name} ${e.endpoint} in ${fmtMs(e.value)}`;
    case "action": return `${e.name}${e.message ? ` on ${e.message}` : ""}`;
    default: return `${e.name} ${e.value}`;
  }
}

export function RumSessionDetail() {
  const { sid = "" } = useParams();
  const scope = useRumScope("7d");
  const [hideResources, setHide] = useState(true);
  const q = useQuery<any>({ queryKey: ["rum-session", scope.appId, sid], queryFn: () => api(`/rum/applications/${scope.appId}/sessions/${encodeURIComponent(sid)}`),
    enabled: !!scope.appId });
  if (!scope.list.length) return <NoApps scope={scope} />;
  const ev = (q.data?.events || []).filter((e: any) => !hideResources || e.type !== "resource");
  const first = q.data?.events?.[0];
  return <div className="space-y-4 min-w-0">
    <RumHead title={`Session ${sid.slice(0, 12)}`} sub={<Link className="link" to={`/rum/sessions?app=${scope.appId}`}>All sessions</Link>} />
    {(q.isLoading || q.error) && <Loading q={q} />}
    {q.data && <>
      {first && <p className="text-sm text-muted">{first.browser} on {first.os} ({first.device}){first.country ? `, ${first.country}` : ""} · {q.data.events.length} events</p>}
      <label className="inline-flex items-center gap-2 text-sm"><input type="checkbox" checked={hideResources} onChange={(e) => setHide(e.target.checked)} />Hide resource loads</label>
      <Card title="Timeline">{ev.length ? <ol className="relative border-l border-line ml-2 space-y-2">{ev.map((e: any, i: number) =>
        <li key={i} className="pl-4 min-w-0"><div className="flex flex-wrap items-baseline gap-x-3 text-sm min-w-0">
          <span className="text-2xs text-subtle whitespace-nowrap tabular-nums"><Time v={e.ts} /></span>
          <span className={`text-2xs uppercase tracking-wide ${TYPE_CLS[e.type] || ""}`}>{e.type}</span>
          <span className={`min-w-0 break-words ${e.type === "vital" ? RATING_CLS[e.rating || ""] : e.type === "request" && !e.ok ? "text-red-400" : ""}`}>{describe(e)}</span></div>
          {e.type !== "view" && e.page && <div className="text-2xs text-subtle font-mono truncate">{e.page}</div>}</li>)}</ol> : <Empty text="No events." />}</Card>
    </>}
  </div>;
}
