/** Sentinel SIM: Sites & Locations (/sim/sites) and Site Detail (/sim/sites/:id). Regions group sites; locations
 *  (building / floor / room / area) form a tree inside a site. Site names match NMS site names and account site scope. */
import { useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { Card, Empty, Field, Loading, Modal, Pager, TableWrap, Tabs, rowProps, useDebounced } from "../../components/ui";
import { CustomInput } from "./Devices";
import { STATUS_LABEL, label, treeOrder } from "./model";
import { ChangeList, ErrorBox, KV, PageHead, StatusPill, TagChips, useLookups, useMeta, useSimMe } from "./common";

const SIZE = 50;

export function SimSites() {
  const [sp, setSp] = useSearchParams();
  const nav = useNavigate();
  const qc = useQueryClient();
  const me = useSimMe();
  const [q, setQ] = useState("");
  const dq = useDebounced(q, 300);
  const [page, setPage] = useState(1);
  const region = sp.get("region_id") || "";
  const archived = sp.get("archived") === "true";
  const regions = useQuery<any>({ queryKey: ["sim-regions"], queryFn: () => api("/sim/regions") });
  const sites = useQuery<any>({ queryKey: ["sim-sites", dq, region, archived, page], placeholderData: keepPreviousData,
    queryFn: () => api("/sim/sites", { params: { q: dq, region_id: region, archived, limit: SIZE, offset: (page - 1) * SIZE } }) });
  const [siteForm, setSiteForm] = useState(false);
  const [regionForm, setRegionForm] = useState<any>(null);
  const can = me.can("sim.dcim.manage");
  const tree = treeOrder<any>(regions.data?.items || []);
  const refresh = () => { ["sim-sites", "sim-regions", "sim-sites-all", "sim-dashboard"].forEach((k) => qc.invalidateQueries({ queryKey: [k] })); };
  const setRegion = (v: string) => { const n = new URLSearchParams(sp); if (v) n.set("region_id", v); else n.delete("region_id"); setSp(n, { replace: true }); setPage(1); };
  return <div className="space-y-4 min-w-0">
    <PageHead title="Sites & Locations" sub="Sites grouped by region. A site's name is matched with NMS site names and with account site scope."
      right={can && <><button type="button" className="btn" onClick={() => setRegionForm({})}>Add region</button>
        <button type="button" className="btn btn-primary" onClick={() => setSiteForm(true)}>Add site</button></>} />
    <div className="grid gap-4 lg:grid-cols-[16rem_1fr]">
      <Card title="Regions" bodyClass="!p-1">
        {(regions.isLoading || regions.error) ? <Loading q={regions} /> : <ul className="text-sm">
          <li><button type="button" className={`w-full text-left px-2 py-1 rounded ${!region ? "bg-chip font-medium" : "hover:bg-chip"}`} onClick={() => setRegion("")}>All regions</button></li>
          {tree.map((r) => <li key={r.id} className="group flex items-center">
            <button type="button" style={{ paddingLeft: 8 + r.depth * 14 }} className={`flex-1 text-left pr-2 py-1 rounded truncate ${region === String(r.id) ? "bg-chip font-medium" : "hover:bg-chip"}`}
              onClick={() => setRegion(String(r.id))}>{r.name} <span className="text-2xs text-subtle">{r.site_count}</span></button>
            {can && <button type="button" className="opacity-0 group-hover:opacity-100 focus:opacity-100 text-2xs link px-1" aria-label={`Edit region ${r.name}`} onClick={() => setRegionForm(r)}>edit</button>}
          </li>)}
          {!tree.length && <li className="px-2 py-1 text-xs text-subtle">No regions yet.</li>}
        </ul>}
      </Card>
      <Card title={sites.data ? `${sites.data.total} site${sites.data.total === 1 ? "" : "s"}${archived ? " (archived)" : ""}` : "Sites"} bodyClass="!p-0"
        right={<><input className="input" aria-label="Search sites" placeholder="Search sites" value={q} onChange={(e) => { setQ(e.target.value); setPage(1); }} />
          <label className="inline-flex items-center gap-1 text-xs"><input type="checkbox" checked={archived} onChange={(e) => { const n = new URLSearchParams(sp);
            if (e.target.checked) n.set("archived", "true"); else n.delete("archived"); setSp(n, { replace: true }); setPage(1); }} />Archived</label></>}>
        {(sites.isLoading || sites.error) ? <div className="p-3"><Loading q={sites} /></div> : !sites.data.items.length ? <div className="p-3"><Empty text={dq || region ? "No sites match." : "No sites yet. Add the first site."} /></div> : <>
          <TableWrap><table className="tbl"><thead><tr><th>Site</th><th>Status</th><th>Region</th><th>Facility</th><th className="text-right">Devices</th><th className="text-right">Locations</th><th>Contact</th></tr></thead>
            <tbody>{sites.data.items.map((s: any) => <tr key={s.id} {...rowProps(() => nav(`/sim/sites/${s.id}`))}>
              <td><Link className="link font-medium" to={`/sim/sites/${s.id}`} onClick={(e) => e.stopPropagation()}>{s.name}</Link>{s.tags.length > 0 && <div className="mt-0.5"><TagChips tags={s.tags} /></div>}</td>
              <td><StatusPill s={s.status} /></td><td>{s.region || <span className="text-subtle">—</span>}</td><td>{s.facility || <span className="text-subtle">—</span>}</td>
              <td className="text-right tabular-nums">{s.device_count}</td><td className="text-right tabular-nums">{s.location_count}</td>
              <td className="text-xs">{s.contact_name || <span className="text-subtle">—</span>}</td></tr>)}</tbody></table></TableWrap>
          <Pager page={page} size={SIZE} total={sites.data.total} onPage={setPage} /></>}
      </Card>
    </div>
    {siteForm && <SiteForm onClose={() => setSiteForm(false)} onSaved={(s) => { setSiteForm(false); refresh(); nav(`/sim/sites/${s.id}`); }} />}
    {regionForm && <RegionForm region={regionForm.id ? regionForm : null} regions={tree} onClose={() => setRegionForm(null)} onSaved={() => { setRegionForm(null); refresh(); }} />}
  </div>;
}

function RegionForm({ region, regions, onClose, onSaved }: { region: any; regions: any[]; onClose: () => void; onSaved: () => void }) {
  const [f, setF] = useState({ name: region?.name || "", parent_id: region?.parent_id ? String(region.parent_id) : "", description: region?.description || "" });
  const body = { name: f.name, parent_id: f.parent_id ? Number(f.parent_id) : null, description: f.description, ...(region ? { version: region.version } : {}) };
  const save = useMutation({ mutationFn: () => api(region ? `/sim/regions/${region.id}` : "/sim/regions", { method: region ? "PUT" : "POST", body }), onSuccess: onSaved });
  const del = useMutation({ mutationFn: () => api(`/sim/regions/${region.id}`, { method: "DELETE" }), onSuccess: onSaved });
  return <Modal title={region ? `Edit region ${region.name}` : "Add region"} onClose={onClose}>
    <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
      <Field label="Name *"><input className="input w-full" required maxLength={128} autoFocus value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></Field>
      <Field label="Parent region"><select className="input w-full" value={f.parent_id} onChange={(e) => setF({ ...f, parent_id: e.target.value })}><option value="">— (top level)</option>
        {regions.filter((r) => r.id !== region?.id).map((r) => <option key={r.id} value={r.id}>{" ".repeat(r.depth * 3)}{r.name}</option>)}</select></Field>
      <Field label="Description"><textarea className="input w-full" rows={2} value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} /></Field>
      <ErrorBox error={save.error || del.error} />
      <div className="flex justify-between gap-2">{region ? <button type="button" className="btn btn-danger" disabled={del.isPending} onClick={() => del.mutate()}>Delete region</button> : <span />}
        <span className="flex gap-2"><button type="button" className="btn" onClick={onClose}>Cancel</button><button type="submit" className="btn btn-primary" disabled={!f.name.trim() || save.isPending}>Save</button></span></div>
    </form>
  </Modal>;
}

const SITE_TEXT: [string, string, number][] = [["facility", "Facility", 128], ["contact_name", "Contact name", 128], ["contact_phone", "Contact phone", 64],
  ["contact_email", "Contact email", 255]];

function SiteForm({ site, onClose, onSaved }: { site?: any; onClose: () => void; onSaved: (s: any) => void }) {
  const meta = useMeta();
  const regions = useQuery<any>({ queryKey: ["sim-regions"], queryFn: () => api("/sim/regions") });
  const lk = useLookups();
  const fields = useQuery<any>({ queryKey: ["sim-cf", "site"], queryFn: () => api("/sim/custom-fields", { params: { object_type: "site" } }) });
  const [f, setF] = useState<any>({ name: site?.name || "", region_id: site?.region_id ? String(site.region_id) : "", status: site?.status || "active",
    facility: site?.facility || "", time_zone: site?.time_zone || "", physical_address: site?.physical_address || "",
    latitude: site?.latitude ?? "", longitude: site?.longitude ?? "", contact_name: site?.contact_name || "", contact_phone: site?.contact_phone || "",
    contact_email: site?.contact_email || "", description: site?.description || "" });
  const [tags, setTags] = useState<string[]>((site?.tags || []).map((t: any) => t.slug));
  const [cf, setCf] = useState<Record<string, any>>(site?.custom_fields || {});
  const save = useMutation({
    mutationFn: () => {
      const body: any = { ...f, region_id: f.region_id ? Number(f.region_id) : null, latitude: f.latitude === "" ? null : Number(f.latitude),
        longitude: f.longitude === "" ? null : Number(f.longitude), tags, custom_fields: cf };
      if (site) body.version = site.version;
      return api(site ? `/sim/sites/${site.id}` : "/sim/sites", { method: site ? "PUT" : "POST", body });
    }, onSuccess: onSaved });
  const up = (k: string) => (e: any) => setF({ ...f, [k]: e.target.value });
  return <Modal title={site ? `Edit ${site.name}` : "Add site"} onClose={onClose} wide>
    <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
      <div className="grid sm:grid-cols-3 gap-3">
        <Field label="Name *" hint="Match the site name used in Sentinel NMS so devices line up."><input className="input w-full" required maxLength={128} autoFocus value={f.name} onChange={up("name")} /></Field>
        <Field label="Region"><select className="input w-full" value={f.region_id} onChange={up("region_id")}><option value="">—</option>
          {treeOrder<any>(regions.data?.items || []).map((r) => <option key={r.id} value={r.id}>{" ".repeat(r.depth * 3)}{r.name}</option>)}</select></Field>
        <Field label="Status"><select className="input w-full" value={f.status} onChange={up("status")}>
          {(meta.data?.site_status || []).map((s: string) => <option key={s} value={s}>{label(STATUS_LABEL, s)}</option>)}</select></Field>
        {SITE_TEXT.map(([k, l, n]) => <Field key={k} label={l}><input className="input w-full" maxLength={n} value={f[k]} onChange={up(k)} /></Field>)}
        <Field label="Time zone" hint="IANA name, e.g. Asia/Kolkata"><input className="input w-full" maxLength={64} value={f.time_zone} onChange={up("time_zone")} /></Field>
        <Field label="Latitude"><input className="input w-full" type="number" step="any" min={-90} max={90} value={f.latitude} onChange={up("latitude")} /></Field>
        <Field label="Longitude"><input className="input w-full" type="number" step="any" min={-180} max={180} value={f.longitude} onChange={up("longitude")} /></Field>
      </div>
      <Field label="Physical address"><textarea className="input w-full" rows={2} value={f.physical_address} onChange={up("physical_address")} /></Field>
      <Field label="Description"><textarea className="input w-full" rows={2} value={f.description} onChange={up("description")} /></Field>
      {lk.tags.length > 0 && <fieldset><legend className="label mb-1">Tags</legend><div className="flex flex-wrap gap-3">{lk.tags.map((t: any) =>
        <label key={t.slug} className="inline-flex items-center gap-1 text-sm"><input type="checkbox" checked={tags.includes(t.slug)}
          onChange={(e) => setTags(e.target.checked ? [...tags, t.slug].sort() : tags.filter((x) => x !== t.slug))} />{t.name}</label>)}</div></fieldset>}
      {(fields.data?.items || []).length > 0 && <fieldset className="grid sm:grid-cols-3 gap-3"><legend className="label mb-1 col-span-full">Custom fields</legend>
        {fields.data.items.map((c: any) => <CustomInput key={c.name} def={c} value={cf[c.name]} onChange={(v) => setCf({ ...cf, [c.name]: v })} />)}</fieldset>}
      <ErrorBox error={save.error} />
      <div className="flex justify-end gap-2"><button type="button" className="btn" onClick={onClose}>Cancel</button>
        <button type="submit" className="btn btn-primary" disabled={!f.name.trim() || save.isPending}>{site ? "Save changes" : "Add site"}</button></div>
    </form>
  </Modal>;
}

export function SimSiteDetail() {
  const { id } = useParams();
  const [sp, setSp] = useSearchParams();
  const tab = sp.get("tab") || "overview";
  const qc = useQueryClient();
  const me = useSimMe();
  const q = useQuery<any>({ queryKey: ["sim-site", id], queryFn: () => api(`/sim/sites/${id}`) });
  const locs = useQuery<any>({ queryKey: ["sim-locs", id], queryFn: () => api("/sim/locations", { params: { site_id: id } }) });
  const devs = useQuery<any>({ queryKey: ["sim-devices", { site_id: id }], queryFn: () => api("/sim/devices", { params: { site_id: id, limit: 500 } }) });
  const [editing, setEditing] = useState(false);
  const [locForm, setLocForm] = useState<any>(null);
  const [confirm, setConfirm] = useState(false);
  const refresh = () => { ["sim-site", "sim-sites", "sim-locs", "sim-sites-all", "sim-changes", "sim-dashboard"].forEach((k) => qc.invalidateQueries({ queryKey: [k] })); };
  const arch = useMutation({ mutationFn: (a: string) => api(`/sim/sites/${id}/${a}`, { method: "POST" }), onSuccess: () => { setConfirm(false); refresh(); } });
  if (q.isLoading || q.error) return <div className="space-y-3"><Link className="link text-sm" to="/sim/sites">← Sites</Link><Loading q={q} /></div>;
  const s = q.data;
  const can = me.can("sim.dcim.manage");
  const tree = treeOrder<any>(locs.data?.items || []);
  return <div className="space-y-4 min-w-0">
    <Link className="link text-sm" to="/sim/sites">← Sites</Link>
    <PageHead title={s.name} sub={<span className="inline-flex flex-wrap gap-2 items-center"><StatusPill s={s.status} />{s.region && <span>{s.region}</span>}
      {s.facility && <span>· {s.facility}</span>}{s.archived_at && <span className="pill text-amber-300">archived</span>}<TagChips tags={s.tags} /></span>}
      right={can && <>{!s.archived_at && <button type="button" className="btn btn-primary" onClick={() => setEditing(true)}>Edit</button>}
        <button type="button" className={`btn ${s.archived_at ? "" : "btn-danger"}`} onClick={() => s.archived_at ? arch.mutate("restore") : setConfirm(true)}>{s.archived_at ? "Restore" : "Archive"}</button></>} />
    <Tabs tabs={[{ key: "overview", label: "Overview" }, { key: "locations", label: `Locations (${s.location_count})` }, { key: "devices", label: `Devices (${s.device_count})` },
      { key: "history", label: "Change history" }]} value={tab} onChange={(t) => setSp({ tab: t }, { replace: true })} />
    {tab === "overview" && <div className="grid gap-4 lg:grid-cols-2">
      <Card title="Site"><KV rows={[["Status", <StatusPill key="s" s={s.status} />], ["Region", s.region], ["Facility", s.facility], ["Time zone", s.time_zone],
        ["Address", s.physical_address && <span className="whitespace-pre-line">{s.physical_address}</span>],
        ["Coordinates", s.latitude !== null && s.longitude !== null ? `${s.latitude}, ${s.longitude}` : ""], ["Description", s.description]]} /></Card>
      <Card title="Contact"><KV rows={[["Name", s.contact_name], ["Phone", s.contact_phone], ["Email", s.contact_email && <a className="link" href={`mailto:${s.contact_email}`}>{s.contact_email}</a>]]} /></Card>
      <Card title="Devices by role">{s.devices_by_role.length ? <ul className="text-sm space-y-1">{s.devices_by_role.map((r: any) =>
        <li key={r.name} className="flex justify-between"><span className="inline-flex items-center gap-1.5"><span className="w-2 h-2 rounded-full" style={{ background: r.color }} aria-hidden />{r.name}</span>
          <span className="tabular-nums">{r.count}</span></li>)}</ul> : <Empty text="No devices at this site." />}</Card>
      {Object.keys(s.custom_fields || {}).length > 0 && <Card title="Custom fields"><KV rows={Object.entries(s.custom_fields).map(([k, v]) => [k, String(v)])} /></Card>}
    </div>}
    {tab === "locations" && <Card title="Locations" right={can && <button type="button" className="btn text-xs" onClick={() => setLocForm({})}>Add location</button>}>
      {(locs.isLoading || locs.error) ? <Loading q={locs} /> : !tree.length ? <Empty text="No buildings, floors or rooms documented yet." /> :
        <TableWrap><table className="tbl"><thead><tr><th>Location</th><th>Kind</th><th className="text-right">Devices</th><th>Description</th>{can && <th />}</tr></thead>
          <tbody>{tree.map((l) => <tr key={l.id}><td style={{ paddingLeft: 12 + l.depth * 18 }}>{l.depth > 0 && <span className="text-subtle mr-1" aria-hidden>└</span>}{l.name}</td>
            <td className="capitalize text-xs">{l.kind}</td><td className="text-right tabular-nums">{l.device_count}</td><td className="text-xs">{l.description}</td>
            {can && <td className="text-right"><button type="button" className="link text-xs" onClick={() => setLocForm(l)}>Edit</button></td>}</tr>)}</tbody></table></TableWrap>}
    </Card>}
    {tab === "devices" && <Card title="Devices" right={<Link className="link text-xs" to={`/sim/devices?site_id=${s.id}`}>Open in Device Inventory</Link>}>
      {(devs.isLoading || devs.error) ? <Loading q={devs} /> : !devs.data.items.length ? <Empty text="No devices at this site." /> :
        <TableWrap><table className="tbl"><thead><tr><th>Device</th><th>Status</th><th>Role</th><th>Location</th><th>Model</th></tr></thead>
          <tbody>{devs.data.items.map((d: any) => <tr key={d.id}><td><Link className="link" to={`/sim/devices/${d.id}`}>{d.name}</Link></td><td><StatusPill s={d.status} /></td>
            <td>{d.role?.name}</td><td>{d.location || <span className="text-subtle">—</span>}</td><td className="text-xs">{d.manufacturer?.name} {d.device_type?.model}</td></tr>)}</tbody></table></TableWrap>}
    </Card>}
    {tab === "history" && <Card title="Change history"><ChangeList objectType="site" objectId={s.id} /></Card>}
    {editing && <SiteForm site={s} onClose={() => setEditing(false)} onSaved={() => { setEditing(false); refresh(); }} />}
    {locForm && <LocationForm siteId={s.id} loc={locForm.id ? locForm : null} all={tree} onClose={() => setLocForm(null)} onSaved={() => { setLocForm(null); refresh(); }} />}
    {confirm && <Modal title={`Archive ${s.name}?`} onClose={() => setConfirm(false)}>
      <p className="text-sm">The site leaves the site list and can be restored. A site with active devices cannot be archived: move or archive its devices first.</p>
      <ErrorBox error={arch.error} />
      <div className="flex justify-end gap-2 mt-3"><button type="button" className="btn" onClick={() => setConfirm(false)}>Cancel</button>
        <button type="button" className="btn btn-danger" disabled={arch.isPending} onClick={() => arch.mutate("archive")}>Archive</button></div></Modal>}
  </div>;
}

function LocationForm({ siteId, loc, all, onClose, onSaved }: { siteId: number; loc: any; all: any[]; onClose: () => void; onSaved: () => void }) {
  const meta = useMeta();
  const [f, setF] = useState({ name: loc?.name || "", kind: loc?.kind || "building", parent_id: loc?.parent_id ? String(loc.parent_id) : "", description: loc?.description || "" });
  const body = { name: f.name, kind: f.kind, parent_id: f.parent_id ? Number(f.parent_id) : null, description: f.description, ...(loc ? { version: loc.version } : { site_id: siteId }) };
  const save = useMutation({ mutationFn: () => api(loc ? `/sim/locations/${loc.id}` : "/sim/locations", { method: loc ? "PUT" : "POST", body }), onSuccess: onSaved });
  const del = useMutation({ mutationFn: () => api(`/sim/locations/${loc.id}`, { method: "DELETE" }), onSuccess: onSaved });
  return <Modal title={loc ? `Edit ${loc.name}` : "Add location"} onClose={onClose}>
    <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
      <div className="grid sm:grid-cols-2 gap-3">
        <Field label="Name *"><input className="input w-full" required maxLength={128} autoFocus value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></Field>
        <Field label="Kind"><select className="input w-full" value={f.kind} onChange={(e) => setF({ ...f, kind: e.target.value })}>
          {(meta.data?.location_kinds || []).map((k: string) => <option key={k} value={k} className="capitalize">{k}</option>)}</select></Field>
      </div>
      <Field label="Inside"><select className="input w-full" value={f.parent_id} onChange={(e) => setF({ ...f, parent_id: e.target.value })}><option value="">— (directly in the site)</option>
        {all.filter((l) => l.id !== loc?.id).map((l) => <option key={l.id} value={l.id}>{" ".repeat(l.depth * 3)}{l.name} ({l.kind})</option>)}</select></Field>
      <Field label="Description"><textarea className="input w-full" rows={2} value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} /></Field>
      <ErrorBox error={save.error || del.error} />
      <div className="flex justify-between gap-2">{loc ? <button type="button" className="btn btn-danger" disabled={del.isPending} onClick={() => del.mutate()}>Delete</button> : <span />}
        <span className="flex gap-2"><button type="button" className="btn" onClick={onClose}>Cancel</button><button type="submit" className="btn btn-primary" disabled={!f.name.trim() || save.isPending}>Save</button></span></div>
    </form>
  </Modal>;
}
