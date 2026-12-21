/** Sentinel SIM Device Detail parts: hardware inventory items, console and power ports, and the NMS registration
 *  hand-off for a device that no NMS target monitors yet. */
import { useState } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { useMe } from "../../lib/context";
import { Card, Empty, Loading, TableWrap } from "../../components/ui";
import { useMeta, useSimMe } from "./common";
import { FieldSpec, ObjForm, opts, useList, useRefreshSim, vocab } from "./forms";

/** Modules, power supplies, fans and transceivers (manual or approved from NMS ENTITY-MIB inventory). */
export function InventoryItems({ d }: { d: any }) {
  const me = useSimMe();
  const meta = useMeta();
  const q = useQuery<any>({ queryKey: ["sim-dev-items", d.id], queryFn: () => api("/sim/inventory-items", { params: { device_id: d.id, sort: "kind", limit: 500 } }) });
  const [form, setForm] = useState<any>(null);
  const can = me.can("sim.device.manage") && !d.archived_at;
  const refresh = useRefreshSim();
  const fields: FieldSpec[] = [{ k: "name", label: "Name", required: true }, { k: "kind", label: "Kind", type: "select", options: vocab(meta.data?.inventory_kinds) },
    { k: "part_id", label: "Part number" }, { k: "serial", label: "Serial number" }, { k: "hw_revision", label: "Hardware revision" },
    { k: "sw_revision", label: "Software revision" }, { k: "description", label: "Description", wide: true }];
  return <Card title={q.data ? `Hardware items (${q.data.total})` : "Hardware items"} bodyClass="!p-0" className="lg:col-span-2"
    right={can && <button type="button" className="btn" onClick={() => setForm({})}>Add item</button>}>
    {(q.isLoading || q.error) ? <div className="p-3"><Loading q={q} /></div> : !q.data.items.length ? <div className="p-3"><Empty text={<>No modules, power supplies or transceivers documented.
      {d.nms && " Discovery proposes the ones NMS reads from the device's ENTITY-MIB."}</>} /></div> :
      <TableWrap><table className="tbl"><thead><tr><th>Kind</th><th>Name</th><th>Part number</th><th>Serial</th><th>Revision</th><th>Source</th>{can && <th />}</tr></thead>
        <tbody>{q.data.items.map((i: any) => <tr key={i.id}><td className="text-xs">{i.kind.replace(/_/g, " ")}</td><td className="text-sm">{i.name}</td>
          <td className="font-mono text-xs">{i.part_id || "—"}</td><td className="font-mono text-xs">{i.serial || "—"}</td>
          <td className="text-xs">{[i.hw_revision, i.sw_revision].filter(Boolean).join(" / ") || "—"}</td><td className="text-xs">{i.source}</td>
          {can && <td className="text-right"><button type="button" className="link text-xs" onClick={() => setForm(i)}>Edit</button></td>}</tr>)}</tbody></table></TableWrap>}
    {form && <ObjForm title={form.id ? `Edit ${form.name}` : "Add hardware item"} path="/sim/inventory-items" obj={form.id ? form : null} fields={fields} wide
      defaults={{ kind: "module" }} extra={form.id ? {} : { device_id: d.id }} onClose={() => setForm(null)} onSaved={() => { setForm(null); refresh(); }} />}
  </Card>;
}

/** Console ports, power ports (with their draw and feed) and power outlets. */
export function Ports({ d }: { d: any }) {
  const me = useSimMe();
  const q = useQuery<any>({ queryKey: ["sim-dev-ports", d.id], queryFn: () => api("/sim/ports", { params: { device_id: d.id, sort: "kind", limit: 500 } }) });
  const feeds = useList("/sim/power-feeds");
  const [form, setForm] = useState<any>(null);
  const can = me.can("sim.device.manage") && !d.archived_at;
  const refresh = useRefreshSim();
  const fields: FieldSpec[] = [{ k: "kind", label: "Kind", type: "select", options: [["console", "console"], ["power_port", "power port"], ["power_outlet", "power outlet"]], createOnly: true },
    { k: "name", label: "Name", required: true }, { k: "type", label: "Connector", placeholder: "rj45, iec-60320-c14" },
    { k: "maximum_draw", label: "Maximum draw (W)", type: "number", min: 0 }, { k: "allocated_draw", label: "Allocated draw (W)", type: "number", min: 0, hint: "Counts against the rack's power feed." },
    { k: "power_feed_id", label: "Power feed", type: "id", options: opts(feeds, (f) => `${f.panel} ${f.name}${f.rack ? ` → ${f.rack}` : ""}`) },
    { k: "description", label: "Description", wide: true }];
  return <Card title={q.data ? `Console and power ports (${q.data.total})` : "Console and power ports"} bodyClass="!p-0"
    right={can && <button type="button" className="btn" onClick={() => setForm({})}>Add port</button>}>
    {(q.isLoading || q.error) ? <div className="p-3"><Loading q={q} /></div> : !q.data.items.length ? <div className="p-3"><Empty text="No console or power ports documented." /></div> :
      <TableWrap><table className="tbl"><thead><tr><th>Kind</th><th>Name</th><th>Connector</th><th className="text-right">Draw (W)</th><th>Feed</th>{can && <th />}</tr></thead>
        <tbody>{q.data.items.map((p: any) => <tr key={p.id}><td className="text-xs">{p.kind.replace(/_/g, " ")}</td><td className="font-mono text-xs">{p.name}</td>
          <td className="text-xs">{p.type || "—"}</td>
          <td className="text-right tabular-nums text-xs">{p.kind === "power_port" ? `${p.allocated_draw ?? "—"} / ${p.maximum_draw ?? "—"}` : ""}</td>
          <td className="text-xs">{p.power_feed || "—"}</td>
          {can && <td className="text-right"><button type="button" className="link text-xs" onClick={() => setForm(p)}>Edit</button></td>}</tr>)}</tbody></table></TableWrap>}
    {form && <ObjForm title={form.id ? `Edit ${form.name}` : "Add port"} path="/sim/ports" obj={form.id ? form : null} fields={fields} wide
      defaults={{ kind: "power_port" }} extra={form.id ? {} : { device_id: d.id }} onClose={() => setForm(null)} onSaved={() => { setForm(null); refresh(); }} />}
  </Card>;
}

/** What NMS needs to monitor this device, NMS targets that already look like it, and a prefilled hand-off to the NMS
 *  add form. SIM never creates NMS targets: monitoring and its credentials stay with NMS. */
export function NmsRegistration({ d, onLink }: { d: any; onLink?: () => void }) {
  const me = useMe();
  const q = useQuery<any>({ queryKey: ["sim-nms-reg", d.id], queryFn: () => api(`/sim/devices/${d.id}/nms-registration`) });
  const nms = me.products.includes("nms");
  const r = q.data;
  const href = r && `/switches?${new URLSearchParams({ register: "1", name: r.prefill.name, address: r.prefill.address || "", site: r.prefill.site, rack: r.prefill.rack || "",
    role: r.prefill.role })}`;
  return <Card title="Register for monitoring">
    {(q.isLoading || q.error) ? <Loading q={q} /> : <div className="space-y-3 text-sm">
      <p className="text-xs text-muted">SIM documents this device; Sentinel NMS monitors it. Registration happens in NMS, where the SNMP credential is chosen and tested, then the target is linked here.</p>
      {r.matches.length > 0 && <div><p className="font-medium">NMS targets that look like this device</p><ul className="mt-1 space-y-0.5">{r.matches.map((m: any) =>
        <li key={m.id}>{m.name} <span className="font-mono text-xs">{m.address}</span>{m.linked ? <span className="pill ml-1 text-subtle">linked to another SIM device</span>
          : onLink && <button type="button" className="link text-xs ml-2" onClick={onLink}>Link this one</button>}</li>)}</ul></div>}
      {r.issues.length > 0 && <ul className="list-disc pl-5 text-xs text-amber-300">{r.issues.map((x: string) => <li key={x}>{x}</li>)}</ul>}
      {!nms ? <p className="text-xs">Your account has no Sentinel NMS access; ask an NMS administrator to add <span className="font-mono">{r.prefill.address || d.name}</span>.</p>
        : me.role !== "admin" ? <p className="text-xs">Adding NMS targets needs an administrator account.</p>
          : <Link className={`btn btn-primary ${r.issues.length ? "opacity-60" : ""}`} to={href}>Add to NMS (prefilled)</Link>}
    </div>}
  </Card>;
}
