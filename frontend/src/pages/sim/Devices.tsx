/** Sentinel SIM: Device Inventory (/sim/devices). Filtering, sorting and paging run in the API; filters live in the URL.
 *  Bulk actions and the NMS import are all-or-nothing on the server and recorded in change history. */
import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, downloadUrl } from "../../lib/api";
import { Card, Empty, Field, Loading, Modal, TableWrap, useDebounced } from "../../components/ui";
import { Column, DataTable } from "../../components/DataTable";
import { LIFECYCLE_LABEL, MONITOR_LABEL, STATUS_LABEL, diffBody, label, sortParam } from "./model";
import { ErrorBox, Lifecycle, MonitorState, PageHead, StatusPill, TagChips, useLookups, useMeta, useSimMe } from "./common";

const SIZE = 50;
const FILTERS = ["q", "site_id", "role_id", "manufacturer_id", "status", "lifecycle", "tag", "monitored", "archived"] as const;

export function SimDevices() {
  const [sp, setSp] = useSearchParams();
  const nav = useNavigate();
  const qc = useQueryClient();
  const me = useSimMe();
  const meta = useMeta();
  const lk = useLookups();
  const [q, setQ] = useState(sp.get("q") || "");
  const dq = useDebounced(q, 300);
  const page = Number(sp.get("page")) || 1;
  const sort = { key: (sp.get("sort") || "name").replace(/^-/, ""), desc: (sp.get("sort") || "").startsWith("-") };
  const set = (k: string, v: string) => { const n = new URLSearchParams(sp); if (v) n.set(k, v); else n.delete(k); if (k !== "page") n.delete("page"); setSp(n, { replace: true }); };
  useEffect(() => { if ((sp.get("q") || "") !== dq) set("q", dq); }, [dq]);  // eslint-disable-line react-hooks/exhaustive-deps
  const params: Record<string, string> = {};
  for (const k of FILTERS) { const v = sp.get(k); if (v) params[k] = v; }
  const list = useQuery<any>({ queryKey: ["sim-devices", params, sort, page], placeholderData: keepPreviousData,
    queryFn: () => api("/sim/devices", { params: { ...params, sort: sortParam(sort), limit: SIZE, offset: (page - 1) * SIZE } }) });
  const items: any[] = list.data?.items || [];
  const [creating, setCreating] = useState(false);
  const importing = sp.get("import") === "1";
  const canEdit = me.can("sim.device.manage");
  const archived = sp.get("archived") === "true";
  const filtered = FILTERS.some((k) => k !== "archived" && sp.get(k));
  const refresh = () => { qc.invalidateQueries({ queryKey: ["sim-devices"] }); qc.invalidateQueries({ queryKey: ["sim-dashboard"] }); };

  return <div className="space-y-4 min-w-0">
    <PageHead title="Device Inventory" sub="Canonical device records. A device links to at most one Sentinel NMS monitoring target and one firewall."
      right={<>
        <a className="btn" href={downloadUrl("/sim/devices/export.csv", { ...params, sort: sortParam(sort) })}>Export CSV</a>
        {canEdit && <button type="button" className="btn" onClick={() => set("import", "1")}>Import from NMS</button>}
        {canEdit && <button type="button" className="btn btn-primary" onClick={() => setCreating(true)}>Add device</button>}
      </>} />

    <Card>
      <div className="flex flex-wrap gap-2 items-end">
        <Field label="Search" className="w-56"><input className="input w-full" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Name, IP, serial, asset tag, model" /></Field>
        <Sel label="Site" v={sp.get("site_id")} on={(v) => set("site_id", v)} opts={lk.sites.map((x: any) => [String(x.id), x.name])} />
        <Sel label="Role" v={sp.get("role_id")} on={(v) => set("role_id", v)} opts={lk.roles.map((x: any) => [String(x.id), x.name])} />
        <Sel label="Manufacturer" v={sp.get("manufacturer_id")} on={(v) => set("manufacturer_id", v)} opts={lk.mfs.map((x: any) => [String(x.id), x.name])} />
        <Sel label="Status" v={sp.get("status")} on={(v) => set("status", v)} opts={(meta.data?.device_status || []).map((s: string) => [s, label(STATUS_LABEL, s)])} />
        <Sel label="Lifecycle" v={sp.get("lifecycle")} on={(v) => set("lifecycle", v)} opts={(meta.data?.lifecycle || []).map((s: string) => [s, label(LIFECYCLE_LABEL, s)])} />
        <Sel label="Tag" v={sp.get("tag")} on={(v) => set("tag", v)} opts={lk.tags.map((x: any) => [x.slug, x.name])} />
        <Sel label="NMS link" v={sp.get("monitored")} on={(v) => set("monitored", v)} opts={[["true", "Linked"], ["false", "Not linked"]]} />
        <label className="inline-flex items-center gap-1.5 text-xs pb-2"><input type="checkbox" checked={archived} onChange={(e) => set("archived", e.target.checked ? "true" : "")} />Archived</label>
        {filtered && <button type="button" className="btn text-xs mb-0.5" onClick={() => { setQ(""); setSp(new URLSearchParams(archived ? { archived: "true" } : {}), { replace: true }); }}>Clear filters</button>}
      </div>
    </Card>

    <Card title={list.data ? `${list.data.total.toLocaleString()} device${list.data.total === 1 ? "" : "s"}${archived ? " (archived)" : ""}` : "Devices"} bodyClass="!p-0">
      <DataTable id="sim-devices" rows={items} loading={list.isLoading} error={list.error} columns={DEVICE_COLS} rowKey={(d: any) => d.id}
        onRowClick={(d: any) => nav(`/sim/devices/${d.id}`)} search={false} selectable={canEdit}
        bulkActions={(rows, clear) => <BulkBar ids={rows.map((d: any) => d.id)} archived={archived} onDone={() => { clear(); refresh(); }} />}
        empty={filtered ? "No devices match these filters." : archived ? "No archived devices." : "No devices yet. Add one, or import the targets Sentinel NMS already monitors."}
        server={{ page, size: SIZE, total: list.data?.total, onPage: (p) => set("page", String(p)), sort, onSort: (x) => set("sort", sortParam(x)) }} />
    </Card>

    {creating && <DeviceForm onClose={() => setCreating(false)} onSaved={(d) => { setCreating(false); refresh(); nav(`/sim/devices/${d.id}`); }} />}
    {importing && <NmsImport onClose={() => set("import", "")} onDone={() => { set("import", ""); refresh(); }} />}
  </div>;
}

function Sel({ label: l, v, on, opts }: { label: string; v: string | null; on: (v: string) => void; opts: [string, string][] }) {
  return <Field label={l}><select className="input" value={v || ""} onChange={(e) => on(e.target.value)}>
    <option value="">All</option>{opts.map(([k, t]) => <option key={k} value={k}>{t}</option>)}</select></Field>;
}

/** Columns sort on the server (the API's sort keys); NMS state, tags and location are not sortable there. */
const DEVICE_COLS: Column<any>[] = [
  { key: "name", label: "Name", sortable: true, className: "whitespace-nowrap", render: (d) => <><Link className="link font-medium" to={`/sim/devices/${d.id}`} onClick={(e) => e.stopPropagation()}>{d.name}</Link>
    {d.tags.length > 0 && <div className="mt-0.5"><TagChips tags={d.tags} /></div>}</> },
  { key: "status", label: "Status", sortable: true, render: (d) => <StatusPill s={d.status} /> },
  { key: "monitoring", label: "NMS state", value: (d) => d.monitoring?.state, render: (d) => <MonitorState m={d.monitoring} /> },
  { key: "site", label: "Site", sortable: true, className: "whitespace-nowrap", render: (d) => <>{d.site}{d.location && <div className="text-2xs text-subtle">{d.location}</div>}</> },
  { key: "role", label: "Role", sortable: true, value: (d) => d.role?.name,
    render: (d) => <span className="inline-flex items-center gap-1.5"><span className="w-2 h-2 rounded-full shrink-0" style={{ background: d.role?.color }} aria-hidden />{d.role?.name}</span> },
  { key: "manufacturer", label: "Manufacturer / model", sortable: true, value: (d) => `${d.manufacturer?.name ?? ""} ${d.device_type?.model ?? ""}`.trim(),
    render: (d) => <>{d.manufacturer?.name}<div className="text-2xs text-subtle">{d.device_type?.model}</div></> },
  { key: "primary_ip", label: "Management IP", sortable: true, className: "font-mono text-xs" },
  { key: "serial", label: "Serial", sortable: true, className: "font-mono text-xs" },
  { key: "lifecycle", label: "Lifecycle", sortable: true, render: (d) => <Lifecycle s={d.lifecycle} /> },
];

function BulkBar({ ids, archived, onDone }: { ids: number[]; archived: boolean; onDone: () => void }) {
  const meta = useMeta();
  const lk = useLookups();
  const [field, setField] = useState("status");
  const [value, setValue] = useState("");
  const [confirm, setConfirm] = useState<null | "archive" | "restore" | "update">(null);
  const m = useMutation({ mutationFn: (body: any) => api("/sim/devices/bulk", { method: "POST", body }), onSuccess: () => { setConfirm(null); onDone(); } });
  const choices: [string, string][] = field === "status" ? (meta.data?.device_status || []).map((s: string) => [s, label(STATUS_LABEL, s)])
    : field === "lifecycle" ? (meta.data?.lifecycle || []).map((s: string) => [s, label(LIFECYCLE_LABEL, s)])
      : field === "role_id" ? lk.roles.map((r: any) => [String(r.id), r.name]) : field === "site_id" ? lk.sites.map((x: any) => [String(x.id), x.name]) : [];
  const body = confirm === "update" ? { ids, action: "update", set: { [field]: field.endsWith("_id") ? Number(value) : value } } : { ids, action: confirm };
  return <div className="flex flex-wrap items-center gap-2" role="group" aria-label="Bulk actions">
    {!archived && <>
      <select className="input" aria-label="Field to set" value={field} onChange={(e) => { setField(e.target.value); setValue(""); }}>
        <option value="status">Status</option><option value="lifecycle">Lifecycle</option><option value="role_id">Role</option><option value="site_id">Site</option><option value="owner">Owner</option></select>
      {field === "owner" ? <input className="input" aria-label="Owner" value={value} onChange={(e) => setValue(e.target.value)} placeholder="Owner" />
        : <select className="input" aria-label="Value" value={value} onChange={(e) => setValue(e.target.value)}><option value="">Choose…</option>
          {choices.map(([k, t]) => <option key={k} value={k}>{t}</option>)}</select>}
      <button type="button" className="btn" disabled={!value && field !== "owner"} onClick={() => setConfirm("update")}>Apply</button>
      <button type="button" className="btn btn-danger" onClick={() => setConfirm("archive")}>Archive</button>
    </>}
    {archived && <button type="button" className="btn" onClick={() => setConfirm("restore")}>Restore</button>}
    {confirm && <Modal title="Confirm bulk change" onClose={() => setConfirm(null)}>
      <p className="text-sm mb-3">{confirm === "archive" ? `Archive ${ids.length} device(s)? They leave the inventory list but keep their history and links, and can be restored.`
        : confirm === "restore" ? `Restore ${ids.length} device(s) to the inventory?`
          : `Set ${field.replace("_id", "")} to "${choices.find((c) => c[0] === value)?.[1] ?? value}" on ${ids.length} device(s)? Each device records the change in its history.`}</p>
      <ErrorBox error={m.error} />
      <div className="flex justify-end gap-2 mt-3"><button type="button" className="btn" onClick={() => setConfirm(null)}>Cancel</button>
        <button type="button" className={`btn ${confirm === "archive" ? "btn-danger" : "btn-primary"}`} disabled={m.isPending} onClick={() => m.mutate(body)}>Confirm</button></div>
    </Modal>}
  </div>;
}

const BLANK = { name: "", hostname: "", primary_ip: "", site_id: "", location_id: "", device_type_id: "", role_id: "", parent_id: "", serial: "",
  asset_tag: "", hardware_revision: "", firmware: "", os: "", status: "active", lifecycle: "in_service", owner: "", rack: "", rack_id: "", rack_position: "",
  rack_face: "", description: "" };
const NULLABLE = ["location_id", "parent_id", "asset_tag", "rack_position", "rack_id"];
const NUMERIC = ["site_id", "location_id", "device_type_id", "role_id", "parent_id", "rack_position", "rack_id"];

/** Create (device = null) or edit a device. Edits send only changed fields plus the version read, so a concurrent
 *  change is refused (409) instead of being overwritten. */
export function DeviceForm({ device, onClose, onSaved }: { device?: any; onClose: () => void; onSaved: (d: any) => void }) {
  const meta = useMeta();
  const lk = useLookups();
  const init = useMemo(() => {
    if (!device) return { ...BLANK };
    const o: any = {};
    for (const k of Object.keys(BLANK)) o[k] = device[k] === null || device[k] === undefined ? "" : String(device[k]);
    return o;
  }, [device]);
  const [f, setF] = useState<any>(init);
  const [tags, setTags] = useState<string[]>((device?.tags || []).map((t: any) => t.slug));
  const [cf, setCf] = useState<Record<string, any>>(device?.custom_fields || {});
  const fields = useQuery<any>({ queryKey: ["sim-cf", "device"], queryFn: () => api("/sim/custom-fields", { params: { object_type: "device" } }) });
  const locs = useQuery<any>({ queryKey: ["sim-locs", f.site_id], enabled: !!f.site_id, queryFn: () => api("/sim/locations", { params: { site_id: f.site_id } }) });
  const racks = useQuery<any>({ queryKey: ["sim-racks-site", f.site_id], enabled: !!f.site_id, queryFn: () => api("/sim/racks", { params: { site_id: f.site_id, limit: 500 } }) });
  const peers = useQuery<any>({ queryKey: ["sim-devices-site", f.site_id], enabled: !!f.site_id,
    queryFn: () => api("/sim/devices", { params: { site_id: f.site_id, limit: 500 } }) });
  const save = useMutation({
    mutationFn: () => {
      const num = (o: any) => { const r: any = {}; for (const [k, v] of Object.entries(o)) r[k] = NUMERIC.includes(k) && v !== null && v !== "" ? Number(v) : v; return r; };
      const cur = num(diffBody(f, device ? init : null, NULLABLE));
      const body: any = device ? cur : num(diffBody(f, null, NULLABLE));
      if (!device || JSON.stringify(tags) !== JSON.stringify((device.tags || []).map((t: any) => t.slug))) body.tags = tags;
      if (JSON.stringify(cf) !== JSON.stringify(device?.custom_fields || {})) body.custom_fields = cf;
      if (device) body.version = device.version;
      return api(device ? `/sim/devices/${device.id}` : "/sim/devices", { method: device ? "PUT" : "POST", body });
    },
    onSuccess: onSaved,
  });
  const up = (k: string) => (e: any) => setF({ ...f, [k]: e.target.value, ...(k === "site_id" ? { location_id: "", parent_id: "", rack_id: "" } : {}) });
  const inp = (k: string, l: string, extra: any = {}) => <Field label={l}><input className="input w-full" value={f[k]} onChange={up(k)} {...extra} /></Field>;
  const valid = f.name.trim() && f.site_id && f.device_type_id && f.role_id;
  return <Modal title={device ? `Edit ${device.name}` : "Add device"} onClose={onClose} wide>
    <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); if (valid) save.mutate(); }}>
      <fieldset className="grid sm:grid-cols-3 gap-3"><legend className="label mb-1 col-span-full">Identity</legend>
        {inp("name", "Name *", { required: true, maxLength: 128, autoFocus: true })}
        {inp("hostname", "Hostname", { maxLength: 255 })}
        {inp("primary_ip", "Management IP (IPv4 / IPv6)", { maxLength: 64 })}
        <Field label="Role *"><select className="input w-full" required value={f.role_id} onChange={up("role_id")}><option value="">Choose…</option>
          {lk.roles.map((r: any) => <option key={r.id} value={r.id}>{r.name}</option>)}</select></Field>
        <Field label="Device type *" className="sm:col-span-2"><select className="input w-full" required value={f.device_type_id} onChange={up("device_type_id")}><option value="">Choose…</option>
          {lk.types.map((t: any) => <option key={t.id} value={t.id}>{t.manufacturer} {t.model}</option>)}</select></Field>
      </fieldset>
      <fieldset className="grid sm:grid-cols-3 gap-3"><legend className="label mb-1 col-span-full">Placement</legend>
        <Field label="Site *"><select className="input w-full" required value={f.site_id} onChange={up("site_id")}><option value="">Choose…</option>
          {lk.sites.map((x: any) => <option key={x.id} value={x.id}>{x.name}</option>)}</select></Field>
        <Field label="Location"><select className="input w-full" value={f.location_id} onChange={up("location_id")} disabled={!f.site_id}><option value="">—</option>
          {(locs.data?.items || []).map((x: any) => <option key={x.id} value={x.id}>{x.name} ({x.kind})</option>)}</select></Field>
        <Field label="Parent device"><select className="input w-full" value={f.parent_id} onChange={up("parent_id")} disabled={!f.site_id}><option value="">—</option>
          {(peers.data?.items || []).filter((x: any) => x.id !== device?.id).map((x: any) => <option key={x.id} value={x.id}>{x.name}</option>)}</select></Field>
        {(racks.data?.items || []).length > 0 || f.rack_id
          ? <Field label="Rack" hint="Racks at this site; position is checked for overlaps."><select className="input w-full" value={f.rack_id} onChange={up("rack_id")}><option value="">—</option>
            {(racks.data?.items || []).map((x: any) => <option key={x.id} value={x.id}>{x.name} ({x.u_height} U, {x.used_units} used)</option>)}</select></Field>
          : inp("rack", "Rack (text)", { maxLength: 64, title: "No racks are documented at this site; add them under Racks & Power to get elevations" })}
        {inp("rack_position", "Rack position (lowest U)", { type: "number", min: 0.5, max: 100, step: 0.5 })}
        <Field label="Rack face"><select className="input w-full" value={f.rack_face} onChange={up("rack_face")}><option value="">—</option><option value="front">Front</option><option value="rear">Rear</option></select></Field>
      </fieldset>
      <fieldset className="grid sm:grid-cols-3 gap-3"><legend className="label mb-1 col-span-full">Hardware, software and lifecycle</legend>
        {inp("serial", "Serial number", { maxLength: 128 })}
        {inp("asset_tag", "Asset tag (unique)", { maxLength: 64 })}
        {inp("hardware_revision", "Hardware revision", { maxLength: 64 })}
        {inp("firmware", "Firmware version", { maxLength: 128 })}
        {inp("os", "Operating system", { maxLength: 64 })}
        {inp("owner", "Owner", { maxLength: 128 })}
        <Field label="Status"><select className="input w-full" value={f.status} onChange={up("status")}>
          {(meta.data?.device_status || []).map((s: string) => <option key={s} value={s}>{label(STATUS_LABEL, s)}</option>)}</select></Field>
        <Field label="Lifecycle"><select className="input w-full" value={f.lifecycle} onChange={up("lifecycle")}>
          {(meta.data?.lifecycle || []).map((s: string) => <option key={s} value={s}>{label(LIFECYCLE_LABEL, s)}</option>)}</select></Field>
      </fieldset>
      <Field label="Description"><textarea className="input w-full" rows={2} maxLength={4000} value={f.description} onChange={up("description")} /></Field>
      {lk.tags.length > 0 && <fieldset><legend className="label mb-1">Tags</legend><div className="flex flex-wrap gap-3">{lk.tags.map((t: any) =>
        <label key={t.slug} className="inline-flex items-center gap-1 text-sm"><input type="checkbox" checked={tags.includes(t.slug)}
          onChange={(e) => setTags(e.target.checked ? [...tags, t.slug].sort() : tags.filter((x) => x !== t.slug))} />{t.name}</label>)}</div></fieldset>}
      {(fields.data?.items || []).length > 0 && <fieldset className="grid sm:grid-cols-3 gap-3"><legend className="label mb-1 col-span-full">Custom fields</legend>
        {fields.data.items.map((c: any) => <CustomInput key={c.name} def={c} value={cf[c.name]} onChange={(v) => setCf({ ...cf, [c.name]: v })} />)}</fieldset>}
      <ErrorBox error={save.error} />
      <div className="flex justify-end gap-2"><button type="button" className="btn" onClick={onClose}>Cancel</button>
        <button type="submit" className="btn btn-primary" disabled={!valid || save.isPending}>{save.isPending ? "Saving…" : device ? "Save changes" : "Add device"}</button></div>
    </form>
  </Modal>;
}

export function CustomInput({ def, value, onChange }: { def: any; value: any; onChange: (v: any) => void }) {
  const l = `${def.label}${def.required ? " *" : ""}`;
  if (def.type === "boolean") return <Field label={l}><select className="input w-full" value={value === true ? "true" : value === false ? "false" : ""}
    onChange={(e) => onChange(e.target.value === "" ? null : e.target.value === "true")}><option value="">—</option><option value="true">Yes</option><option value="false">No</option></select></Field>;
  if (def.type === "select") return <Field label={l}><select className="input w-full" value={value ?? ""} onChange={(e) => onChange(e.target.value || null)}>
    <option value="">—</option>{def.choices.map((c: string) => <option key={c} value={c}>{c}</option>)}</select></Field>;
  return <Field label={l} hint={def.description}><input className="input w-full" type={def.type === "integer" ? "number" : def.type === "date" ? "date" : def.type === "url" ? "url" : "text"}
    value={value ?? ""} onChange={(e) => onChange(e.target.value === "" ? null : def.type === "integer" ? Number(e.target.value) : e.target.value)} /></Field>;
}

/** Reviewed import of Sentinel NMS targets and firewalls: each row creates a SIM device or links an existing one. */
function NmsImport({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const lk = useLookups();
  const c = useQuery<any>({ queryKey: ["sim-nms-candidates"], queryFn: () => api("/sim/nms/candidates") });
  const [rows, setRows] = useState<Record<string, any>>({});
  const [createSites, setCreateSites] = useState(false);
  const items: any[] = c.data?.items || [];
  const key = (x: any) => `${x.source}:${x.id}`;
  useEffect(() => {
    const n: Record<string, any> = {};
    for (const x of items) n[key(x)] = { on: false, action: x.match && !x.match.linked ? "link" : "create", site_id: x.suggested_site_id ?? "",
      role_id: x.suggested_role_id ?? "", device_id: x.match?.id ?? "" };
    setRows(n);
  }, [c.data]);  // eslint-disable-line react-hooks/exhaustive-deps
  const chosen = items.filter((x) => rows[key(x)]?.on);
  const run = useMutation({
    mutationFn: () => api("/sim/nms/import", { method: "POST", body: { create_missing_sites: createSites, items: chosen.map((x) => {
      const r = rows[key(x)];
      return r.action === "link" ? { source: x.source, id: x.id, action: "link", device_id: Number(r.device_id) }
        : { source: x.source, id: x.id, action: "create", site_id: r.site_id ? Number(r.site_id) : null, role_id: r.role_id ? Number(r.role_id) : null };
    }) } }),
    onSuccess: onDone,
  });
  const upd = (x: any, p: any) => setRows({ ...rows, [key(x)]: { ...rows[key(x)], ...p } });
  return <Modal title="Import from Sentinel NMS" onClose={onClose} wide>
    <p className="text-xs text-muted mb-3">Monitoring targets and firewalls that no SIM device is linked to yet. Review each row: SIM creates a device (with a
      manufacturer and device type matched by name, or created if missing) or links an existing one. Nothing in NMS changes. The import is all or nothing.</p>
    {(c.isLoading || c.error) ? <Loading q={c} /> : !items.length ? <Empty text="Every NMS target and firewall is already linked to a SIM device." /> : <>
      <div className="flex items-center gap-3 mb-2 text-sm">
        <label className="inline-flex items-center gap-1"><input type="checkbox" checked={chosen.length === items.length}
          onChange={(e) => setRows(Object.fromEntries(Object.entries(rows).map(([k, v]) => [k, { ...v, on: e.target.checked }])))} />Select all ({items.length})</label>
        <label className="inline-flex items-center gap-1"><input type="checkbox" checked={createSites} onChange={(e) => setCreateSites(e.target.checked)} />Create missing sites from NMS site names</label>
      </div>
      <TableWrap maxH="max-h-[55vh]"><table className="tbl">
        <thead><tr><th className="w-8"><span className="sr-only">Import</span></th><th>NMS target</th><th>NMS state</th><th>Vendor / model</th><th>Action</th><th>Site</th><th>Role</th></tr></thead>
        <tbody>{items.map((x) => { const r = rows[key(x)] || {}; return <tr key={key(x)}>
          <td><input type="checkbox" aria-label={`Import ${x.name}`} checked={!!r.on} onChange={(e) => upd(x, { on: e.target.checked })} /></td>
          <td><div className="font-medium">{x.name}</div><div className="text-2xs text-subtle font-mono">{x.address} · {x.source === "nms" ? "NMS device" : "firewall"}</div></td>
          <td className="text-xs">{label(MONITOR_LABEL, x.state === "ok" ? "up" : x.state)}</td>
          <td className="text-xs">{x.manufacturer}<div className="text-subtle">{x.model || "model unknown"}{x.serial ? ` · ${x.serial}` : ""}</div></td>
          <td>{x.match ? <select className="input text-xs" aria-label={`Action for ${x.name}`} value={r.action} onChange={(e) => upd(x, { action: e.target.value })}>
            <option value="link" disabled={x.match.linked}>Link to {x.match.name}{x.match.linked ? " (already linked)" : ""}</option><option value="create">Create new device</option></select>
            : <span className="text-xs">Create device</span>}
            {x.match && <div className="text-2xs text-amber-300 mt-0.5">Possible match: {x.match.name}</div>}</td>
          <td>{r.action === "link" ? <span className="text-subtle text-xs">—</span> : <select className="input text-xs" aria-label={`Site for ${x.name}`} value={r.site_id} onChange={(e) => upd(x, { site_id: e.target.value })}>
            <option value="">{x.site ? (createSites ? `Create "${x.site}"` : `No SIM site "${x.site}"`) : "Choose…"}</option>
            {lk.sites.map((s: any) => <option key={s.id} value={s.id}>{s.name}</option>)}</select>}</td>
          <td>{r.action === "link" ? <span className="text-subtle text-xs">—</span> : <><select className="input text-xs" aria-label={`Role for ${x.name}`} value={r.role_id} onChange={(e) => upd(x, { role_id: e.target.value })}>
            <option value="">Choose…</option>{lk.roles.map((s: any) => <option key={s.id} value={s.id}>{s.name}</option>)}</select>
            {x.role_guessed && <div className="text-2xs text-amber-300 mt-0.5">Suggested: review</div>}</>}</td>
        </tr>; })}</tbody></table></TableWrap>
    </>}
    <div className="mt-3"><ErrorBox error={run.error} /></div>
    <div className="flex justify-end gap-2 mt-3"><button type="button" className="btn" onClick={onClose}>Cancel</button>
      <button type="button" className="btn btn-primary" disabled={!chosen.length || run.isPending} onClick={() => run.mutate()}>
        {run.isPending ? "Importing…" : `Import ${chosen.length || ""} selected`}</button></div>
  </Modal>;
}
