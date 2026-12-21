/** Sentinel SIM: racks with elevations, and power panels and feeds (/sim/racks?tab=racks|power). Rack placement is set
 *  on the device (rack, position, face); the API refuses overlaps and devices that do not fit. */
import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { Card, Drawer, Empty, Loading, TableWrap, Tabs, rowProps } from "../../components/ui";
import { rackUnits } from "./model";
import { KV, PageHead, StatusPill, useLookups, useMeta, useSimMe } from "./common";
import { FieldSpec, ObjForm, Util, opts, useList, useRefreshSim, vocab } from "./forms";

export function SimRacks() {
  const [sp, setSp] = useSearchParams();
  const tab = sp.get("tab") || "racks";
  return <div className="space-y-4 min-w-0">
    <PageHead title="Racks & Power" sub="Rack elevations, space and power capacity. Place a device in a rack from the device's Edit form." />
    <Tabs tabs={[{ key: "racks", label: "Racks" }, { key: "power", label: "Power panels & feeds" }]} value={tab} onChange={(t) => setSp({ tab: t }, { replace: true })} />
    {tab === "racks" ? <Racks /> : <Power />}
  </div>;
}

function Racks() {
  const me = useSimMe();
  const meta = useMeta();
  const lk = useLookups();
  const tenants = useList("/sim/tenants");
  const [site, setSite] = useState("");
  const list = useQuery<any>({ queryKey: ["sim-racks", site], queryFn: () => api("/sim/racks", { params: { site_id: site, limit: 500 } }) });
  const [open, setOpen] = useState<number | null>(null);
  const [form, setForm] = useState<any>(null);
  const can = me.can("sim.dcim.manage");
  const refresh = useRefreshSim();
  const fields: FieldSpec[] = [{ k: "name", label: "Name", required: true }, { k: "site_id", label: "Site", type: "id", required: true, options: opts(lk.sites) },
    { k: "status", label: "Status", type: "select", options: vocab(meta.data?.rack_status) }, { k: "u_height", label: "Height (U)", type: "number", min: 1, max: 100 },
    { k: "width", label: "Width (inches)", type: "select", options: vocab(meta.data?.rack_widths) }, { k: "facility_id", label: "Facility ID" },
    { k: "role", label: "Role" }, { k: "tenant_id", label: "Tenant", type: "id", options: opts(tenants) },
    { k: "serial", label: "Serial number" }, { k: "asset_tag", label: "Asset tag" },
    { k: "desc_units", label: "Units numbered top to bottom", type: "bool" }, { k: "description", label: "Description", type: "textarea" }];
  return <Card title={list.data ? `${list.data.total} rack${list.data.total === 1 ? "" : "s"}` : "Racks"} bodyClass="!p-0"
    right={<><select className="input" aria-label="Site" value={site} onChange={(e) => setSite(e.target.value)}><option value="">All sites</option>
      {lk.sites.map((s: any) => <option key={s.id} value={s.id}>{s.name}</option>)}</select>
      {can && <button type="button" className="btn btn-primary" onClick={() => setForm({})}>Add rack</button>}</>}>
    {(list.isLoading || list.error) ? <div className="p-3"><Loading q={list} /></div> : !list.data.items.length ? <div className="p-3"><Empty text={site ? "No racks at this site." : "No racks documented yet."} /></div> :
      <TableWrap><table className="tbl"><thead><tr><th>Rack</th><th>Site</th><th>Status</th><th>Height</th><th className="text-right">Devices</th><th>Space used</th><th>Power allocated</th></tr></thead>
        <tbody>{list.data.items.map((r: any) => <tr key={r.id} {...rowProps(() => setOpen(r.id))}>
          <td className="font-medium">{r.name}{r.facility_id && <span className="text-2xs text-subtle ml-1">{r.facility_id}</span>}</td><td className="text-xs">{r.site}</td>
          <td className="text-xs">{r.status}</td><td className="text-xs tabular-nums">{r.u_height} U</td><td className="text-right tabular-nums">{r.device_count}</td>
          <td><Util pct={r.utilisation} title={`${r.used_units} of ${r.u_height} U`} /></td>
          <td>{r.power.available_w ? <Util pct={r.power.percent} title={`${r.power.allocated_w} W of ${r.power.available_w} W`} /> : <span className="text-subtle text-xs">no feed</span>}</td></tr>)}</tbody></table></TableWrap>}
    {open !== null && <RackDrawer id={open} can={can} onClose={() => setOpen(null)} onEdit={setForm} />}
    {form && <ObjForm title={form.id ? `Edit ${form.name}` : "Add rack"} path="/sim/racks" obj={form.id ? form : null} fields={fields} wide
      defaults={{ status: "active", u_height: 42, width: 19, site_id: site }} onClose={() => setForm(null)} onSaved={(o) => { setForm(null); if (!o) setOpen(null); refresh(); }} />}
  </Card>;
}

function RackDrawer({ id, can, onClose, onEdit }: { id: number; can: boolean; onClose: () => void; onEdit: (r: any) => void }) {
  const q = useQuery<any>({ queryKey: ["sim-rack-elev", id], queryFn: () => api(`/sim/racks/${id}/elevation`) });
  const r = q.data?.rack;
  return <Drawer title={r ? `Rack ${r.name}` : "Rack"} onClose={onClose}>
    {(q.isLoading || q.error) ? <Loading q={q} /> : <div className="space-y-4">
      <KV rows={[["Site", r.site], ["Location", r.location], ["Status", r.status], ["Height", `${r.u_height} U, ${r.width}"`], ["Facility ID", r.facility_id],
        ["Space used", `${r.used_units} of ${r.u_height} U (${r.utilisation}%)`],
        ["Power", r.power.available_w ? `${r.power.allocated_w} W allocated of ${r.power.available_w} W` : "No power feed documented"], ["Description", r.description]]} />
      {can && <button type="button" className="btn" onClick={() => onEdit(r)}>Edit rack</button>}
      <div className="grid sm:grid-cols-2 gap-3">
        {(["front", "rear"] as const).map((face) => <Card key={face} title={face === "front" ? "Front" : "Rear"}><Elevation rack={r} devices={q.data.devices} face={face} /></Card>)}
      </div>
      {q.data.unplaced.length > 0 && <Card title="In this rack without a position"><ul className="text-sm space-y-0.5">{q.data.unplaced.map((d: any) =>
        <li key={d.id}><Link className="link" to={`/sim/devices/${d.id}`}>{d.name}</Link> <span className="text-xs text-subtle">{d.model}{d.u_height ? "" : ", 0 U"}</span></li>)}</ul></Card>}
    </div>}
  </Drawer>;
}

/** One rack face, unit by unit. Full-depth devices show on both faces (shaded on the far one). */
function Elevation({ rack, devices, face }: { rack: any; devices: any[]; face: "front" | "rear" }) {
  const units = rackUnits(rack.u_height, rack.desc_units);
  const occupants = devices.filter((d) => d.face === face || d.full_depth);
  const startOf = (d: any) => Math.floor(d.position);
  const covering = (u: number) => occupants.find((d) => u >= d.position && u < d.position + d.u_height);
  const rows: JSX.Element[] = [];
  for (const u of units) {
    const d = covering(u);
    const top = d && (rack.desc_units ? u === startOf(d) : u === Math.ceil(d.position + d.u_height) - 1);
    if (d && !top) continue;
    rows.push(<div key={u} className="flex items-stretch text-2xs border-b border-line last:border-b-0" style={{ height: `${(d ? d.u_height : 1) * 1.1}rem` }}>
      <span className="w-8 text-right pr-1 text-subtle tabular-nums self-center">{u}</span>
      {d ? <Link to={`/sim/devices/${d.id}`} title={`${d.name} · ${d.model} · U${d.position}${d.u_height > 1 ? `–${d.position + d.u_height - 1}` : ""}`}
        className={`flex-1 min-w-0 flex items-center gap-1.5 px-1.5 rounded-sm hover:underline ${d.face !== face ? "opacity-50" : ""}`}
        style={{ boxShadow: `inset 3px 0 0 ${d.color}`, background: "rgb(var(--chip))" }}>
        <span className="truncate font-medium">{d.name}</span><span className="text-subtle truncate">{d.model}</span></Link>
        : <span className="flex-1" />}
    </div>);
  }
  return <div className="border border-line rounded">{rows}</div>;
}

function Power() {
  const me = useSimMe();
  const meta = useMeta();
  const lk = useLookups();
  const racks = useList("/sim/racks");
  const panels = useQuery<any>({ queryKey: ["sim-panels"], queryFn: () => api("/sim/power-panels", { params: { limit: 500 } }) });
  const feeds = useQuery<any>({ queryKey: ["sim-feeds"], queryFn: () => api("/sim/power-feeds", { params: { limit: 500 } }) });
  const [panelForm, setPanelForm] = useState<any>(null);
  const [feedForm, setFeedForm] = useState<any>(null);
  const can = me.can("sim.dcim.manage");
  const refresh = useRefreshSim();
  const panelItems: any[] = panels.data?.items || [];
  const feedFields: FieldSpec[] = [{ k: "panel_id", label: "Power panel", type: "id", required: true, options: opts(panelItems, (p) => `${p.name} (${p.site})`), createOnly: true },
    { k: "name", label: "Name", required: true }, { k: "rack_id", label: "Rack fed", type: "id", options: opts(racks, (r) => `${r.name} (${r.site})`) },
    { k: "status", label: "Status", type: "select", options: vocab(meta.data?.power_feed_status) },
    { k: "type", label: "Type", type: "select", options: [["primary", "primary"], ["redundant", "redundant"]] },
    { k: "supply", label: "Supply", type: "select", options: [["ac", "AC"], ["dc", "DC"]] }, { k: "phase", label: "Phase", type: "select", options: [["single", "single"], ["three", "three"]] },
    { k: "voltage", label: "Voltage (V)", type: "number", min: 1, max: 1000 }, { k: "amperage", label: "Current (A)", type: "number", min: 1, max: 1000 },
    { k: "max_utilization", label: "Usable share (%)", type: "number", min: 1, max: 100, hint: "Breaker derating, commonly 80 %." },
    { k: "description", label: "Description", type: "textarea" }];
  return <div className="space-y-4">
    <Card title="Power panels" bodyClass="!p-0" right={can && <button type="button" className="btn btn-primary" onClick={() => setPanelForm({})}>Add panel</button>}>
      {(panels.isLoading || panels.error) ? <div className="p-3"><Loading q={panels} /></div> : !panelItems.length ? <div className="p-3"><Empty text="No power panels documented." /></div> :
        <TableWrap><table className="tbl"><thead><tr><th>Panel</th><th>Site</th><th className="text-right">Feeds</th><th>Description</th>{can && <th />}</tr></thead>
          <tbody>{panelItems.map((p) => <tr key={p.id}><td className="font-medium">{p.name}</td><td className="text-xs">{p.site}</td><td className="text-right tabular-nums">{p.feed_count}</td>
            <td className="text-xs">{p.description}</td>{can && <td className="text-right"><button type="button" className="link text-xs" onClick={() => setPanelForm(p)}>Edit</button></td>}</tr>)}</tbody></table></TableWrap>}
    </Card>
    <Card title="Power feeds" bodyClass="!p-0" right={can && panelItems.length > 0 && <button type="button" className="btn btn-primary" onClick={() => setFeedForm({})}>Add feed</button>}>
      <p className="text-xs text-muted px-3 pt-3">Available power is voltage × current (× √3 for three phase) × usable share. Allocated power is the allocated (or maximum) draw of the power ports of devices in the fed rack.</p>
      {(feeds.isLoading || feeds.error) ? <div className="p-3"><Loading q={feeds} /></div> : !feeds.data.items.length ? <div className="p-3"><Empty text="No power feeds documented." /></div> :
        <TableWrap><table className="tbl"><thead><tr><th>Feed</th><th>Panel</th><th>Rack</th><th>Status</th><th>Supply</th><th className="text-right">Available</th><th>Allocated</th>{can && <th />}</tr></thead>
          <tbody>{feeds.data.items.map((f: any) => <tr key={f.id}><td className="font-medium">{f.name}<span className="text-2xs text-subtle ml-1">{f.type}</span></td>
            <td className="text-xs">{f.panel}</td><td className="text-xs">{f.rack || "—"}</td><td><StatusPill s={f.status} /></td>
            <td className="text-xs">{f.supply.toUpperCase()} {f.voltage} V {f.amperage} A {f.phase === "three" ? "3φ" : "1φ"}</td>
            <td className="text-right tabular-nums text-xs">{f.available_w.toLocaleString()} W</td><td><Util pct={f.utilisation} title={`${f.allocated_w} W`} /></td>
            {can && <td className="text-right"><button type="button" className="link text-xs" onClick={() => setFeedForm(f)}>Edit</button></td>}</tr>)}</tbody></table></TableWrap>}
    </Card>
    {panelForm && <ObjForm title={panelForm.id ? `Edit ${panelForm.name}` : "Add power panel"} path="/sim/power-panels" obj={panelForm.id ? panelForm : null}
      fields={[{ k: "site_id", label: "Site", type: "id", required: true, options: opts(lk.sites), createOnly: true }, { k: "name", label: "Name", required: true },
        { k: "description", label: "Description", type: "textarea" }]} onClose={() => setPanelForm(null)} onSaved={() => { setPanelForm(null); refresh(); }} />}
    {feedForm && <ObjForm title={feedForm.id ? `Edit ${feedForm.name}` : "Add power feed"} path="/sim/power-feeds" obj={feedForm.id ? feedForm : null} fields={feedFields} wide
      defaults={{ status: "active", type: "primary", supply: "ac", phase: "single", voltage: 230, amperage: 16, max_utilization: 80 }}
      onClose={() => setFeedForm(null)} onSaved={() => { setFeedForm(null); refresh(); }} />}
  </div>;
}
