// Sentinel SIM: shared hooks and small components for the SIM pages.
import { ReactNode, useState } from "react";
import { Link } from "react-router-dom";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { Empty, Loading, PageHeader, Pager, TableWrap, Time } from "../../components/ui";
import { LIFECYCLE_LABEL, MONITOR_LABEL, STATUS_LABEL, errorLines, label, monitorTone, showValue, statusTone } from "./model";

export type Perm = "sim.view" | "sim.history.view" | "sim.device.manage" | "sim.dcim.manage" | "sim.ipam.manage" | "sim.catalog.manage"
  | "sim.discovery.run" | "sim.discovery.manage" | "sim.reconcile.approve" | "sim.settings.manage";

export function useSimMe() {
  const q = useQuery<{ roles: string[]; permissions: Perm[]; site_scope: string[] | null }>({ queryKey: ["sim-me"], queryFn: () => api("/sim/me"),
    staleTime: 60_000 });
  return { ...q, can: (p: Perm) => !!q.data?.permissions.includes(p) };
}

export function useMeta() {
  return useQuery<any>({ queryKey: ["sim-meta"], queryFn: () => api("/sim/meta"), staleTime: 10 * 60_000 });
}

/** Choices for selects and filters (sites, roles, types, manufacturers, tags). */
export function useLookups() {
  const sites = useQuery<any>({ queryKey: ["sim-sites-all"], queryFn: () => api("/sim/sites", { params: { limit: 500 } }), staleTime: 30_000 });
  const roles = useQuery<any>({ queryKey: ["sim-roles"], queryFn: () => api("/sim/device-roles"), staleTime: 30_000 });
  const types = useQuery<any>({ queryKey: ["sim-types-all"], queryFn: () => api("/sim/device-types", { params: { limit: 500 } }), staleTime: 30_000 });
  const mfs = useQuery<any>({ queryKey: ["sim-mfs"], queryFn: () => api("/sim/manufacturers"), staleTime: 30_000 });
  const tags = useQuery<any>({ queryKey: ["sim-tags"], queryFn: () => api("/sim/tags"), staleTime: 30_000 });
  return { sites: sites.data?.items || [], roles: roles.data?.items || [], types: types.data?.items || [], mfs: mfs.data?.items || [],
    tags: tags.data?.items || [] };
}

const TONE_CLS = { ok: "text-emerald-300", warn: "text-amber-300", bad: "text-red-400", muted: "text-muted" } as const;
const DOT_CLS = { ok: "dot-ok", warn: "dot-warn", bad: "dot-bad", muted: "" } as const;

export function StatusPill({ s }: { s: string }) {
  const t = statusTone(s);
  return <span className={`pill ${TONE_CLS[t]}`}>{label(STATUS_LABEL, s)}</span>;
}

export function Lifecycle({ s }: { s: string }) {
  return <span className="text-xs text-muted">{label(LIFECYCLE_LABEL, s)}</span>;
}

/** NMS-owned availability of the linked target, with its source. */
export function MonitorState({ m }: { m: { source: string | null; state: string } }) {
  const t = monitorTone(m.state);
  return <span className="inline-flex items-center gap-1.5 text-xs whitespace-nowrap" title={m.source ? `Reported by ${m.source === "nms" ? "Sentinel NMS" : "firewall API"}` : "No NMS target or firewall linked"}>
    {t !== "muted" && <span className={`dot !h-1.5 !w-1.5 ${DOT_CLS[t]}`} aria-hidden />}
    <span className={t === "muted" ? "text-subtle" : TONE_CLS[t]}>{label(MONITOR_LABEL, m.state)}</span></span>;
}

export function TagChips({ tags }: { tags: { slug: string; name: string; color: string }[] }) {
  if (!tags?.length) return null;
  return <span className="inline-flex flex-wrap gap-1">{tags.map((t) =>
    <span key={t.slug} className="pill" style={{ boxShadow: `inset 2px 0 0 ${t.color}` }}>{t.name}</span>)}</span>;
}

export function ErrorBox({ error }: { error: unknown }) {
  if (!error) return null;
  const [first, ...rest] = errorLines(error);
  return <div role="alert" className="text-xs text-red-400 space-y-0.5"><div>{first}</div>
    {rest.length > 0 && <ul className="list-disc pl-4">{rest.map((x, i) => <li key={i}>{x}</li>)}</ul>}</div>;
}

/** SIM pages use the platform page header (components/ui.tsx PageHeader). */
export const PageHead = PageHeader;

const OBJ_PATH: Record<string, (id: number) => string> = { device: (id) => `/sim/devices/${id}`, site: (id) => `/sim/sites/${id}`,
  prefix: () => "/sim/ipam/prefixes", ip_address: () => "/sim/ipam/addresses", vlan: () => "/sim/ipam/vlans", vrf: () => "/sim/ipam/vrfs",
  rack: () => "/sim/racks", circuit: () => "/sim/circuits", provider: () => "/sim/circuits?tab=providers", cable: () => "/sim/interfaces?tab=cables" };
const ACTION_LABEL: Record<string, string> = { create: "Created", update: "Changed", delete: "Deleted", archive: "Archived", restore: "Restored", link: "Linked",
  allocate: "Allocated" };

/** Change history: one object (objectType + objectId) or everything (unscoped accounts). */
export function ChangeList({ objectType, objectId, size = 25, showObject = false }: { objectType?: string; objectId?: number; size?: number; showObject?: boolean }) {
  const [page, setPage] = useState(1);
  const q = useQuery<any>({ queryKey: ["sim-changes", objectType, objectId, page], placeholderData: keepPreviousData,
    queryFn: () => api("/sim/changes", { params: { object_type: objectType, object_id: objectId, limit: size, offset: (page - 1) * size } }) });
  if (q.isLoading || q.error) return <Loading q={q} />;
  const items: any[] = q.data?.items || [];
  if (!items.length) return <Empty text="No recorded changes." />;
  return <div>
    <TableWrap><table className="tbl">
      <thead><tr><th>When</th><th>User</th><th>Action</th>{showObject && <th>Object</th>}<th>Changes</th></tr></thead>
      <tbody>{items.map((c) => <tr key={c.id}>
        <td className="whitespace-nowrap"><Time v={c.ts} /></td><td>{c.username}</td><td>{ACTION_LABEL[c.action] || c.action}</td>
        {showObject && <td className="whitespace-nowrap"><span className="text-subtle text-2xs mr-1">{c.object_type.replace(/_/g, " ")}</span>
          {OBJ_PATH[c.object_type] && c.action !== "delete" ? <Link className="link" to={OBJ_PATH[c.object_type](c.object_id)}>{c.object_repr}</Link> : c.object_repr}</td>}
        <td className="text-xs"><ul className="space-y-0.5">{Object.entries(c.changes || {}).slice(0, 12).map(([k, v]: [string, any]) =>
          <li key={k}><span className="font-mono text-subtle">{k}</span>{c.action === "create" ? <> = {showValue(v?.[1])}</> : c.action === "delete" ? <> was {showValue(v?.[0])}</>
            : <>: <span className="line-through text-subtle">{showValue(v?.[0])}</span> → {showValue(v?.[1])}</>}</li>)}
          {Object.keys(c.changes || {}).length > 12 && <li className="text-subtle">…and {Object.keys(c.changes).length - 12} more fields</li>}</ul></td>
      </tr>)}</tbody></table></TableWrap>
    <Pager page={page} size={size} total={q.data.total} onPage={setPage} />
  </div>;
}

/** Read-only key/value grid. */
export function KV({ rows }: { rows: [string, ReactNode][] }) {
  return <dl className="grid grid-cols-[minmax(8rem,auto)_1fr] gap-x-4 gap-y-1.5 text-sm">
    {rows.map(([k, v]) => <div key={k} className="contents"><dt className="text-subtle text-xs pt-0.5">{k}</dt><dd className="min-w-0 break-words">{v === "" || v === null || v === undefined ? <span className="text-subtle">—</span> : v}</dd></div>)}
  </dl>;
}
