/** Sentinel SIM: catalogue (/sim/catalog?tab=types|manufacturers|roles). Device types carry component templates
 *  (interfaces, console and power ports) that devices will be built from. Entries in use cannot be deleted. */
import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { STATUS_HEX } from "../../components/Chart";
import { Card, Drawer, Empty, Field, Loading, Modal, TableWrap, Tabs, rowProps, useDebounced } from "../../components/ui";
import { expandRange } from "./model";
import { ErrorBox, KV, PageHead, useLookups, useMeta, useSimMe } from "./common";

export function SimCatalog() {
  const [sp, setSp] = useSearchParams();
  const tab = sp.get("tab") || "types";
  return <div className="space-y-4 min-w-0">
    <PageHead title="Device Catalogue" sub="Manufacturers, device types (models and their ports) and device roles used by the inventory." />
    <Tabs tabs={[{ key: "types", label: "Device types" }, { key: "manufacturers", label: "Manufacturers" }, { key: "roles", label: "Device roles" }]}
      value={tab} onChange={(t) => setSp({ tab: t }, { replace: true })} />
    {tab === "types" && <Types />}
    {tab === "manufacturers" && <Manufacturers />}
    {tab === "roles" && <Roles />}
  </div>;
}

function useInvalidate() {
  const qc = useQueryClient();
  return () => ["sim-types", "sim-types-all", "sim-type", "sim-mfs", "sim-roles", "sim-dashboard"].forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
}

function Types() {
  const me = useSimMe();
  const lk = useLookups();
  const [q, setQ] = useState("");
  const dq = useDebounced(q, 300);
  const [mf, setMf] = useState("");
  const list = useQuery<any>({ queryKey: ["sim-types", dq, mf], queryFn: () => api("/sim/device-types", { params: { q: dq, manufacturer_id: mf, limit: 500 } }) });
  const [open, setOpen] = useState<number | null>(null);
  const [form, setForm] = useState<any>(null);
  const can = me.can("sim.catalog.manage");
  const inv = useInvalidate();
  return <Card title={list.data ? `${list.data.total} device type${list.data.total === 1 ? "" : "s"}` : "Device types"} bodyClass="!p-0"
    right={<><input className="input" aria-label="Search device types" placeholder="Model, part number, manufacturer" value={q} onChange={(e) => setQ(e.target.value)} />
      <select className="input" aria-label="Manufacturer" value={mf} onChange={(e) => setMf(e.target.value)}><option value="">All manufacturers</option>
        {lk.mfs.map((m: any) => <option key={m.id} value={m.id}>{m.name}</option>)}</select>
      {can && <button type="button" className="btn btn-primary" onClick={() => setForm({})}>Add device type</button>}</>}>
    {(list.isLoading || list.error) ? <div className="p-3"><Loading q={list} /></div> : !list.data.items.length ? <div className="p-3"><Empty text={dq || mf ? "No device types match." :
      "No device types yet. Add the models you run; unsupported vendors are added as manufacturers first."} /></div> :
      <TableWrap><table className="tbl"><thead><tr><th>Manufacturer</th><th>Model</th><th>Part number</th><th>Height</th><th>Platform</th><th>Components</th><th className="text-right">Devices</th></tr></thead>
        <tbody>{list.data.items.map((t: any) => <tr key={t.id} {...rowProps(() => setOpen(t.id))}>
          <td>{t.manufacturer}</td><td className="font-medium">{t.model}</td><td className="font-mono text-xs">{t.part_number || <span className="text-subtle">—</span>}</td>
          <td>{t.u_height} U{!t.is_full_depth && <span className="text-2xs text-subtle"> half depth</span>}</td><td>{t.platform || <span className="text-subtle">—</span>}</td>
          <td className="text-xs">{Object.entries(t.components).map(([k, n]) => `${n} ${k.replace("_", " ")}`).join(", ") || <span className="text-subtle">none</span>}</td>
          <td className="text-right tabular-nums">{t.device_count ? <Link className="link" to={`/sim/devices?device_type_id=${t.id}`} onClick={(e) => e.stopPropagation()}>{t.device_count}</Link> : 0}</td>
        </tr>)}</tbody></table></TableWrap>}
    {open !== null && <TypeDrawer id={open} can={can} onClose={() => setOpen(null)} onEdit={(t) => setForm(t)} onDeleted={() => { setOpen(null); inv(); }} />}
    {form && <TypeForm t={form.id ? form : null} onClose={() => setForm(null)} onSaved={() => { setForm(null); inv(); }} />}
  </Card>;
}

function TypeForm({ t, onClose, onSaved }: { t: any; onClose: () => void; onSaved: () => void }) {
  const lk = useLookups();
  const [f, setF] = useState({ manufacturer_id: t?.manufacturer_id ? String(t.manufacturer_id) : "", model: t?.model || "", part_number: t?.part_number || "",
    u_height: String(t?.u_height ?? 1), is_full_depth: t?.is_full_depth ?? true, platform: t?.platform || "", description: t?.description || "" });
  const save = useMutation({ mutationFn: () => api(t ? `/sim/device-types/${t.id}` : "/sim/device-types", { method: t ? "PUT" : "POST",
    body: { ...f, manufacturer_id: Number(f.manufacturer_id), u_height: Number(f.u_height), ...(t ? { version: t.version } : {}) } }), onSuccess: onSaved });
  const up = (k: string) => (e: any) => setF({ ...f, [k]: e.target.value });
  return <Modal title={t ? `Edit ${t.model}` : "Add device type"} onClose={onClose}>
    <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
      <div className="grid sm:grid-cols-2 gap-3">
        <Field label="Manufacturer *" hint={<>Missing vendor? Add it under <Link className="link" to="/sim/catalog?tab=manufacturers">Manufacturers</Link>.</>}>
          <select className="input w-full" required value={f.manufacturer_id} onChange={up("manufacturer_id")}><option value="">Choose…</option>
            {lk.mfs.map((m: any) => <option key={m.id} value={m.id}>{m.name}</option>)}</select></Field>
        <Field label="Model *"><input className="input w-full" required maxLength={128} value={f.model} onChange={up("model")} /></Field>
        <Field label="Part number"><input className="input w-full" maxLength={128} value={f.part_number} onChange={up("part_number")} /></Field>
        <Field label="Platform / OS" hint="e.g. IOS-XE, FastIron, FortiOS, PAN-OS"><input className="input w-full" maxLength={64} value={f.platform} onChange={up("platform")} /></Field>
        <Field label="Height (U)"><input className="input w-full" type="number" min={0} max={60} step={0.5} value={f.u_height} onChange={up("u_height")} /></Field>
        <label className="inline-flex items-center gap-2 text-sm mt-5"><input type="checkbox" checked={f.is_full_depth} onChange={(e) => setF({ ...f, is_full_depth: e.target.checked })} />Full depth</label>
      </div>
      <Field label="Description"><textarea className="input w-full" rows={2} value={f.description} onChange={up("description")} /></Field>
      <ErrorBox error={save.error} />
      <div className="flex justify-end gap-2"><button type="button" className="btn" onClick={onClose}>Cancel</button>
        <button type="submit" className="btn btn-primary" disabled={!f.manufacturer_id || !f.model.trim() || save.isPending}>Save</button></div>
    </form>
  </Modal>;
}

function TypeDrawer({ id, can, onClose, onEdit, onDeleted }: { id: number; can: boolean; onClose: () => void; onEdit: (t: any) => void; onDeleted: () => void }) {
  const meta = useMeta();
  const qc = useQueryClient();
  const q = useQuery<any>({ queryKey: ["sim-type", id], queryFn: () => api(`/sim/device-types/${id}`) });
  const [kind, setKind] = useState("interface");
  const [names, setNames] = useState("");
  const [ptype, setPtype] = useState("");
  const [mgmt, setMgmt] = useState(false);
  const patterns = names.split(/[\n,]/).map((x) => x.trim()).filter(Boolean);
  const preview = patterns.flatMap(expandRange);
  const refresh = () => { qc.invalidateQueries({ queryKey: ["sim-type", id] }); qc.invalidateQueries({ queryKey: ["sim-types"] }); };
  const add = useMutation({ mutationFn: () => api(`/sim/device-types/${id}/components`, { method: "POST", body: { kind, names: patterns, type: ptype, mgmt_only: mgmt } }),
    onSuccess: () => { setNames(""); refresh(); } });
  const rm = useMutation({ mutationFn: (cid: number) => api(`/sim/device-types/${id}/components/${cid}`, { method: "DELETE" }), onSuccess: refresh });
  const del = useMutation({ mutationFn: () => api(`/sim/device-types/${id}`, { method: "DELETE" }), onSuccess: onDeleted });
  const t = q.data;
  return <Drawer title={t ? `${t.manufacturer} ${t.model}` : "Device type"} onClose={onClose}>
    {(q.isLoading || q.error) ? <Loading q={q} /> : <div className="space-y-4">
      <KV rows={[["Manufacturer", t.manufacturer], ["Model", t.model], ["Part number", t.part_number], ["Height", `${t.u_height} U${t.is_full_depth ? "" : ", half depth"}`],
        ["Platform", t.platform], ["Description", t.description], ["Devices", String(t.device_count)]]} />
      {can && <div className="flex gap-2"><button type="button" className="btn" onClick={() => onEdit(t)}>Edit</button>
        <button type="button" className="btn btn-danger" disabled={del.isPending} onClick={() => del.mutate()}>Delete</button></div>}
      <ErrorBox error={del.error} />
      <Card title={`Component templates (${t.component_templates.length})`}>
        {t.component_templates.length ? <TableWrap maxH="max-h-80"><table className="tbl"><thead><tr><th>Kind</th><th>Name</th><th>Type</th><th>Mgmt</th>{can && <th />}</tr></thead>
          <tbody>{t.component_templates.map((c: any) => <tr key={c.id}><td className="text-xs">{c.kind.replace("_", " ")}</td><td className="font-mono text-xs">{c.name}</td>
            <td className="text-xs">{c.type || "—"}</td><td>{c.mgmt_only ? "yes" : ""}</td>
            {can && <td className="text-right"><button type="button" className="link text-xs" aria-label={`Remove ${c.name}`} onClick={() => rm.mutate(c.id)}>Remove</button></td>}</tr>)}</tbody></table></TableWrap>
          : <Empty text="No ports defined. Interfaces, console and power ports added here become each device's components." />}
        {can && <form className="mt-3 space-y-2 border-t border-line pt-3" onSubmit={(e) => { e.preventDefault(); add.mutate(); }}>
          <div className="grid sm:grid-cols-3 gap-2">
            <Field label="Kind"><select className="input w-full" value={kind} onChange={(e) => setKind(e.target.value)}>
              {(meta.data?.component_kinds || []).map((k: string) => <option key={k} value={k}>{k.replace("_", " ")}</option>)}</select></Field>
            <Field label="Port type" hint="e.g. 1000base-t, 10gbase-x-sfpp, qsfp28"><input className="input w-full" maxLength={32} value={ptype} onChange={(e) => setPtype(e.target.value)} /></Field>
            <label className="inline-flex items-center gap-2 text-sm mt-5"><input type="checkbox" checked={mgmt} onChange={(e) => setMgmt(e.target.checked)} />Management only</label>
          </div>
          <Field label="Names" hint="One per line or comma separated; a range such as GigabitEthernet1/0/[1-48] expands to 48 ports.">
            <textarea className="input w-full font-mono text-xs" rows={3} value={names} onChange={(e) => setNames(e.target.value)} /></Field>
          {preview.length > 0 && <p className="text-2xs text-muted">{preview.length} port{preview.length === 1 ? "" : "s"}: {preview.slice(0, 6).join(", ")}{preview.length > 6 ? ` … ${preview[preview.length - 1]}` : ""}</p>}
          <ErrorBox error={add.error || rm.error} />
          <button type="submit" className="btn btn-primary" disabled={!preview.length || preview.length > 512 || add.isPending}>Add components</button>
        </form>}
      </Card>
    </div>}
  </Drawer>;
}

function Manufacturers() {
  const me = useSimMe();
  const q = useQuery<any>({ queryKey: ["sim-mfs"], queryFn: () => api("/sim/manufacturers") });
  const [form, setForm] = useState<any>(null);
  const can = me.can("sim.catalog.manage");
  const inv = useInvalidate();
  return <Card title="Manufacturers" bodyClass="!p-0" right={can && <button type="button" className="btn btn-primary" onClick={() => setForm({})}>Add manufacturer</button>}>
    {(q.isLoading || q.error) ? <div className="p-3"><Loading q={q} /></div> : !q.data.items.length ? <div className="p-3"><Empty text="No manufacturers." /></div> :
      <TableWrap><table className="tbl"><thead><tr><th>Name</th><th>Slug</th><th className="text-right">Device types</th><th className="text-right">Devices</th><th>Description</th>{can && <th />}</tr></thead>
        <tbody>{q.data.items.map((m: any) => <tr key={m.id}><td className="font-medium">{m.name}</td><td className="font-mono text-xs">{m.slug}</td>
          <td className="text-right tabular-nums">{m.type_count}</td>
          <td className="text-right tabular-nums">{m.device_count ? <Link className="link" to={`/sim/devices?manufacturer_id=${m.id}`}>{m.device_count}</Link> : 0}</td>
          <td className="text-xs">{m.description}</td>{can && <td className="text-right"><button type="button" className="link text-xs" onClick={() => setForm(m)}>Edit</button></td>}</tr>)}</tbody></table></TableWrap>}
    {form && <SimpleForm title={form.id ? `Edit ${form.name}` : "Add manufacturer"} path="/sim/manufacturers" obj={form.id ? form : null}
      fields={[["name", "Name *"], ["description", "Description"]]} onClose={() => setForm(null)} onSaved={() => { setForm(null); inv(); }} />}
  </Card>;
}

function Roles() {
  const me = useSimMe();
  const meta = useMeta();
  const q = useQuery<any>({ queryKey: ["sim-roles"], queryFn: () => api("/sim/device-roles") });
  const [form, setForm] = useState<any>(null);
  const can = me.can("sim.catalog.manage");
  const inv = useInvalidate();
  return <Card title="Device roles" bodyClass="!p-0" right={can && <button type="button" className="btn btn-primary" onClick={() => setForm({})}>Add role</button>}>
    {(q.isLoading || q.error) ? <div className="p-3"><Loading q={q} /></div> :
      <TableWrap><table className="tbl"><thead><tr><th>Role</th><th>Category</th><th className="text-right">Devices</th><th>Description</th>{can && <th />}</tr></thead>
        <tbody>{q.data.items.map((r: any) => <tr key={r.id}><td><span className="inline-flex items-center gap-1.5"><span className="w-2.5 h-2.5 rounded-full" style={{ background: r.color }} aria-hidden />{r.name}</span></td>
          <td>{r.category_label}</td><td className="text-right tabular-nums">{r.device_count ? <Link className="link" to={`/sim/devices?role_id=${r.id}`}>{r.device_count}</Link> : 0}</td>
          <td className="text-xs">{r.description}</td>{can && <td className="text-right"><button type="button" className="link text-xs" onClick={() => setForm(r)}>Edit</button></td>}</tr>)}</tbody></table></TableWrap>}
    {form && <SimpleForm title={form.id ? `Edit ${form.name}` : "Add device role"} path="/sim/device-roles" obj={form.id ? form : null}
      fields={[["name", "Name *"], ["category", "Category", (meta.data?.categories || []).map((c: any) => [c.key, c.label])], ["color", "Colour", "color"], ["description", "Description"]]}
      defaults={{ category: "other", color: STATUS_HEX.dark.unknown }} onClose={() => setForm(null)} onSaved={() => { setForm(null); inv(); }} />}
  </Card>;
}

/** Small create / edit / delete form for flat catalogue objects. A field spec's third element: choices, or "color". */
export function SimpleForm({ title, path, obj, fields, defaults = {}, onClose, onSaved }: { title: string; path: string; obj: any;
  fields: [string, string, ([string, string][] | "color")?][]; defaults?: Record<string, any>; onClose: () => void; onSaved: () => void }) {
  const [f, setF] = useState<Record<string, any>>(() => Object.fromEntries(fields.map(([k]) => [k, obj?.[k] ?? defaults[k] ?? ""])));
  const save = useMutation({ mutationFn: () => api(obj ? `${path}/${obj.id}` : path, { method: obj ? "PUT" : "POST", body: { ...f, ...(obj ? { version: obj.version } : {}) } }), onSuccess: onSaved });
  const del = useMutation({ mutationFn: () => api(`${path}/${obj.id}`, { method: "DELETE" }), onSuccess: onSaved });
  return <Modal title={title} onClose={onClose}>
    <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
      {fields.map(([k, l, extra], i) => <Field key={k} label={l}>{Array.isArray(extra) ? <select className="input w-full" value={f[k]} onChange={(e) => setF({ ...f, [k]: e.target.value })}>
        {extra.map(([v, t]) => <option key={v} value={v}>{t}</option>)}</select>
        : extra === "color" ? <input className="input w-24 h-9 p-1" type="color" value={f[k]} onChange={(e) => setF({ ...f, [k]: e.target.value })} />
          : <input className="input w-full" autoFocus={i === 0} required={l.endsWith("*")} value={f[k]} onChange={(e) => setF({ ...f, [k]: e.target.value })} />}</Field>)}
      <ErrorBox error={save.error || del.error} />
      <div className="flex justify-between gap-2">{obj ? <button type="button" className="btn btn-danger" disabled={del.isPending} onClick={() => del.mutate()}>Delete</button> : <span />}
        <span className="flex gap-2"><button type="button" className="btn" onClick={onClose}>Cancel</button><button type="submit" className="btn btn-primary" disabled={save.isPending}>Save</button></span></div>
    </form>
  </Modal>;
}
