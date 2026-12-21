/** Sentinel SIM: Infrastructure Overview (/sim). Only measured figures from /api/sim/dashboard, counted from SIM records;
 *  availability comes from Sentinel NMS for linked devices. */
import { useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { Card, Empty, Kpi, Loading, StatStrip, Time } from "../../components/ui";
import { Donut, TopBar } from "../../components/charts";
import { LIFECYCLE_LABEL, STATUS_LABEL, label } from "./model";
import { PageHead, useSimMe } from "./common";

export function SimOverview() {
  const nav = useNavigate();
  const me = useSimMe();
  const q = useQuery<any>({ queryKey: ["sim-dashboard"], queryFn: () => api("/sim/dashboard"), refetchInterval: 60_000 });
  const d = q.data;
  const k = d?.kpis;
  const i = d?.infrastructure;
  const go = (params: Record<string, string>) => nav(`/sim/devices?${new URLSearchParams(params)}`);
  return <div className="space-y-4 min-w-0">
    <PageHead title="Infrastructure Overview" sub="Documented infrastructure in Sentinel SIM. Availability comes from Sentinel NMS for devices linked to a monitoring target." />
    {(q.isLoading || q.error) && <Loading q={q} />}
    {d && <>
      <section aria-label="Key figures" className="grid gap-2 grid-cols-2 sm:grid-cols-3 xl:grid-cols-6">
        <Kpi label="Devices" value={k.devices.toLocaleString()} onClick={() => nav("/sim/devices")} />
        <Kpi label="Active (status)" value={k.active.toLocaleString()} sub="documented status" onClick={() => go({ status: "active" })} />
        <Kpi label="Offline / failed (status)" value={k.offline_status.toLocaleString()} tone={k.offline_status ? "warn" : undefined}
          sub="documented status" onClick={() => go({ status: "offline" })} />
        <Kpi label="Sites" value={k.sites.toLocaleString()} onClick={() => nav("/sim/sites")} />
        <Kpi label="Monitored by NMS" value={`${k.monitored.toLocaleString()} / ${k.devices.toLocaleString()}`}
          sub={`${k.monitored_up} up · ${k.monitored_down} down${k.monitored_other ? ` · ${k.monitored_other} other` : ""}`}
          tone={k.monitored_down ? "bad" : undefined} onClick={() => go({ monitored: "true" })} />
        <Kpi label="NMS targets not in SIM" value={k.nms_unlinked === null ? "—" : k.nms_unlinked.toLocaleString()}
          sub={k.nms_unlinked === null ? "unscoped accounts only" : "import from Device Inventory"} tone={k.nms_unlinked ? "warn" : undefined}
          onClick={me.can("sim.device.manage") ? () => nav("/sim/devices?import=1") : undefined} />
      </section>

      {k.devices === 0 ? <Card title="Get started"><Empty text={<>No devices are documented yet. Create sites under <button type="button" className="link" onClick={() => nav("/sim/sites")}>Sites &amp; Locations</button>,
        then add devices or import the targets Sentinel NMS already monitors from <button type="button" className="link" onClick={() => nav("/sim/devices?import=1")}>Device Inventory</button>.</>} /></Card> : <>
        <div className="grid gap-4 lg:grid-cols-2">
          <Card title="Devices by vendor"><Donut rows={d.by_vendor} keyField="name" valueField="count" label="Vendor" /></Card>
          <Card title="Devices by role"><Donut rows={d.by_role} keyField="name" valueField="count" label="Role" /></Card>
          <Card title="Devices by site"><TopBar rows={d.by_site.slice(0, 15)} keyField="name" valueField="count"
            height={Math.max(160, Math.min(15, d.by_site.length) * 26)} onClick={(name) => { const s = d.by_site.find((x: any) => x.name === name); if (s) go({ site_id: String(s.id) }); }} /></Card>
          <Card title="Status and lifecycle">
            <div className="grid sm:grid-cols-2 gap-4">
              <BarList title="Status" rows={d.by_status.map((x: any) => ({ k: x.key, label: label(STATUS_LABEL, x.key), n: x.count }))} total={k.devices}
                onClick={(s) => go({ status: s })} />
              <BarList title="Lifecycle" rows={d.by_lifecycle.map((x: any) => ({ k: x.key, label: label(LIFECYCLE_LABEL, x.key), n: x.count }))} total={k.devices}
                onClick={(s) => go({ lifecycle: s })} />
            </div>
          </Card>
        </div>
      </>}

      <div className="grid gap-4 lg:grid-cols-3">
        {me.can("sim.history.view") && d.recent_changes.length > 0 && <Card title="Recent changes" className="lg:col-span-2"
          right={<button type="button" className="link text-xs" onClick={() => nav("/sim/settings?tab=history")}>All changes</button>}>
          <ul className="divide-y divide-line text-sm">{d.recent_changes.map((c: any, i: number) => <li key={i} className="py-1.5 flex gap-3 items-baseline min-w-0">
            <span className="text-2xs text-subtle whitespace-nowrap"><Time v={c.ts} /></span>
            <span className="min-w-0 truncate"><b>{c.username}</b> {c.action}d {c.object_type.replace(/_/g, " ")} <span className="font-medium">{c.object_repr}</span></span></li>)}</ul>
        </Card>}
        <Card title="Infrastructure records" right={<button type="button" className="link text-xs" onClick={() => nav("/sim/ipam/prefixes")}>IPAM</button>}>
          <StatStrip items={[["Interfaces", i.interfaces.toLocaleString()], ["Cabled", i.interfaces_cabled.toLocaleString(), "cables documented"],
            ["IP addresses", i.ip_addresses.toLocaleString()], ["Prefixes", i.prefixes.toLocaleString()], ["VLANs", i.vlans.toLocaleString()],
            ["Racks", i.racks.toLocaleString()], ["Active circuits", i.circuits.toLocaleString()]]} />
          <div className="mt-3 text-sm space-y-1">
            <button type="button" className="link" onClick={() => nav("/sim/reconciliation")}>{i.reconciliation_pending.toLocaleString()} discovery difference{i.reconciliation_pending === 1 ? "" : "s"} waiting for review</button>
            <p className="text-xs text-muted">{i.last_discovery ? <>Last discovery {i.last_discovery.status} <Time v={i.last_discovery.finished_at} /></> : "Discovery has not run yet."}</p>
          </div>
        </Card>
      </div>
    </>}
  </div>;
}

function BarList({ title, rows, total, onClick }: { title: string; rows: { k: string; label: string; n: number }[]; total: number; onClick: (k: string) => void }) {
  return <div><h3 className="text-xs font-medium text-subtle uppercase tracking-wide mb-1.5">{title}</h3>
    {rows.length ? <ul className="space-y-1.5">{rows.map((r) => <li key={r.k}>
      <button type="button" className="w-full text-left group" onClick={() => onClick(r.k)}>
        <div className="flex justify-between text-xs"><span className="group-hover:underline">{r.label}</span><span className="tabular-nums">{r.n.toLocaleString()}</span></div>
        <div className="h-1.5 bg-chip rounded-full overflow-hidden mt-0.5"><div className="h-full bg-[rgb(var(--chart-primary))] rounded-full" style={{ width: `${total ? (r.n / total) * 100 : 0}%` }} /></div>
      </button></li>)}</ul> : <Empty text="None." />}</div>;
}
