/** Sentinel SIM: interfaces and cables (/sim/interfaces?tab=interfaces|cables) and the per-device interface table on
 *  Device Detail. Interfaces come from the device type's templates, manual entry or approved discovery; NMS state is
 *  shown beside them (read from NMS, never copied). Cables are documented connections between two interfaces or an
 *  interface and a circuit termination. */
import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { keepPreviousData, useMutation, useQuery } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { Card, Empty, Field, Loading, Modal, Pager, TableWrap, Tabs, useDebounced } from "../../components/ui";
import { ErrorBox, PageHead, useLookups, useMeta, useSimMe } from "./common";
import { FieldSpec, ObjForm, useList, useRefreshSim, vocab } from "./forms";
import { ipFields } from "./Ipam";

export function SimInterfaces() {
  const [sp, setSp] = useSearchParams();
  const tab = sp.get("tab") || "interfaces";
  return <div className="space-y-4 min-w-0">
    <PageHead title="Interfaces & Cables" sub="Documented interfaces with their VLANs, addresses and cables. Operational state is read from Sentinel NMS for linked devices." />
    <Tabs tabs={[{ key: "interfaces", label: "Interfaces" }, { key: "cables", label: "Cables" }]} value={tab} onChange={(t) => setSp({ tab: t }, { replace: true })} />
    {tab === "interfaces" ? <AllInterfaces /> : <Cables />}
  </div>;
}

function AllInterfaces() {
  const lk = useLookups();
  const meta = useMeta();
  const [q, setQ] = useState("");
  const dq = useDebounced(q, 300);
  const [site, setSite] = useState("");
  const [kind, setKind] = useState("");
  const [cabled, setCabled] = useState("");
  const [page, setPage] = useState(1);
  const size = 200;
  const list = useQuery<any>({ queryKey: ["sim-interfaces", dq, site, kind, cabled, page], placeholderData: keepPreviousData,
    queryFn: () => api("/sim/interfaces", { params: { q: dq, site_id: site, kind, cabled, limit: size, offset: (page - 1) * size } }) });
  return <Card title={list.data ? `${list.data.total.toLocaleString()} interfaces` : "Interfaces"} bodyClass="!p-0"
    right={<>
      <input className="input" aria-label="Search interfaces" placeholder="Name, description, device" value={q} onChange={(e) => { setQ(e.target.value); setPage(1); }} />
      <select className="input" aria-label="Site" value={site} onChange={(e) => { setSite(e.target.value); setPage(1); }}><option value="">All sites</option>
        {lk.sites.map((s: any) => <option key={s.id} value={s.id}>{s.name}</option>)}</select>
      <select className="input" aria-label="Kind" value={kind} onChange={(e) => { setKind(e.target.value); setPage(1); }}><option value="">All kinds</option>
        {(meta.data?.interface_kinds || []).map((k: string) => <option key={k} value={k}>{k}</option>)}</select>
      <select className="input" aria-label="Cabling" value={cabled} onChange={(e) => { setCabled(e.target.value); setPage(1); }}><option value="">Cabled or not</option>
        <option value="true">Cabled</option><option value="false">Not cabled</option></select></>}>
    {(list.isLoading || list.error) ? <div className="p-3"><Loading q={list} /></div> : !list.data.items.length ? <div className="p-3"><Empty text={dq || site || kind || cabled
      ? "No interfaces match." : "No interfaces documented yet. Devices get interfaces from their device type's templates; discovery proposes the ones NMS sees."} /></div> :
      <><IfTable rows={list.data.items} showDevice /><Pager page={page} size={size} total={list.data.total} onPage={setPage} /></>}
  </Card>;
}

const OPER_CLS: Record<string, string> = { up: "text-emerald-300", down: "text-red-400" };

function IfTable({ rows, showDevice, onEdit, onCable, onIp }: { rows: any[]; showDevice?: boolean; onEdit?: (i: any) => void; onCable?: (i: any) => void; onIp?: (i: any) => void }) {
  const act = !!(onEdit || onCable || onIp);
  return <TableWrap><table className="tbl"><thead><tr>{showDevice && <th>Device</th>}<th>Interface</th><th>Kind</th><th>Enabled</th><th>NMS state</th><th>VLANs</th>
    <th>IP addresses</th><th>Cable</th><th>Description</th>{act && <th />}</tr></thead>
    <tbody>{rows.map((i) => <tr key={i.id}>
      {showDevice && <td className="text-xs whitespace-nowrap"><Link className="link" to={`/sim/devices/${i.device_id}?tab=connectivity`}>{i.device}</Link></td>}
      <td className="font-mono text-xs whitespace-nowrap">{i.name}{i.mgmt_only && <span className="pill ml-1">mgmt</span>}{i.lag && <span className="text-subtle"> in {i.lag}</span>}
        {i.source !== "manual" && <span className="text-2xs text-subtle ml-1" title={`Created from ${i.source}`}>{i.source === "template" ? "T" : i.source === "discovered" ? "D" : ""}</span>}</td>
      <td className="text-xs">{i.kind}{i.type && <span className="text-subtle"> {i.type}</span>}</td>
      <td className="text-xs">{i.enabled ? "yes" : <span className="text-subtle">no</span>}</td>
      <td className="text-xs whitespace-nowrap">{i.nms ? <span title={`admin ${i.nms.admin}; ifIndex ${i.nms.ifindex}`}><span className={OPER_CLS[i.nms.oper] || "text-muted"}>{i.nms.oper}</span>
        {i.nms.speed_mbps ? <span className="text-subtle"> {i.nms.speed_mbps >= 1000 ? `${i.nms.speed_mbps / 1000}G` : `${i.nms.speed_mbps}M`}</span> : null}
        {i.nms.rx_util !== null && i.nms.rx_util !== undefined && <span className="text-subtle"> · {Math.max(i.nms.rx_util, i.nms.tx_util ?? 0).toFixed(0)}%</span>}</span>
        : <span className="text-subtle">—</span>}</td>
      <td className="text-xs">{i.mode ? <span title={i.mode}>{i.untagged_vlan ? <b>{i.untagged_vlan.vid}</b> : null}{i.tagged.length ? <span className="text-subtle">{i.untagged_vlan ? " + " : ""}{i.tagged.map((v: any) => v.vid).join(",")}</span>
        : i.mode === "tagged-all" ? <span className="text-subtle"> all</span> : null}</span> : "—"}</td>
      <td className="font-mono text-xs">{i.ip_addresses.map((a: any) => a.address).join(", ") || "—"}</td>
      <td className="text-xs whitespace-nowrap">{i.cable ? <span className={i.cable.status === "connected" ? "" : "text-subtle"} title={i.cable.label || `cable ${i.cable.cable_id}`}>
        → {i.cable.peer?.device ? <Link className="link" to={`/sim/devices/${i.cable.peer.device_id}?tab=connectivity`}>{i.cable.peer.device} {i.cable.peer.interface}</Link>
          : i.cable.peer ? `${i.cable.peer.provider} ${i.cable.peer.circuit} (${i.cable.peer.side})` : "—"}</span> : <span className="text-subtle">—</span>}</td>
      <td className="text-xs max-w-[14rem] truncate">{i.description}</td>
      {act && <td className="text-right whitespace-nowrap text-xs space-x-2">
        {onEdit && <button type="button" className="link" onClick={() => onEdit(i)}>Edit</button>}
        {onIp && <button type="button" className="link" onClick={() => onIp(i)}>Add IP</button>}
        {onCable && !i.cable && i.kind !== "virtual" && i.kind !== "lag" && <button type="button" className="link" onClick={() => onCable(i)}>Cable</button>}</td>}
    </tr>)}</tbody></table></TableWrap>;
}

/** Interfaces, cables and addresses of one device (Device Detail, Interfaces & IP tab). */
export function DeviceInterfaces({ d }: { d: any }) {
  const me = useSimMe();
  const meta = useMeta();
  const can = me.can("sim.device.manage") && !d.archived_at;
  const list = useQuery<any>({ queryKey: ["sim-dev-ifs", d.id], queryFn: () => api("/sim/interfaces", { params: { device_id: d.id, limit: 2000 } }) });
  const refs = { vrfs: useList("/sim/vrfs"), tenants: useList("/sim/tenants") };
  const [edit, setEdit] = useState<any>(null);
  const [cable, setCable] = useState<any>(null);
  const [ip, setIp] = useState<any>(null);
  const refresh = useRefreshSim();
  const sync = useMutation({ mutationFn: () => api(`/sim/devices/${d.id}/components/sync`, { method: "POST" }), onSuccess: refresh });
  const items: any[] = list.data?.items || [];
  return <Card title={list.data ? `Interfaces (${list.data.total})` : "Interfaces"} bodyClass="!p-0"
    right={can && <>
      <button type="button" className="btn" disabled={sync.isPending} title="Add template interfaces and ports this device is missing; nothing is removed"
        onClick={() => sync.mutate()}>Add missing from device type</button>
      <button type="button" className="btn btn-primary" onClick={() => setEdit({})}>Add interface</button></>}>
    {sync.data && <p className="text-xs text-muted px-3 pt-2">Added {(sync.data as any).interfaces} interface(s) and {(sync.data as any).ports} port(s) from the device type.</p>}
    <ErrorBox error={sync.error} />
    {(list.isLoading || list.error) ? <div className="p-3"><Loading q={list} /></div> : !items.length ? <div className="p-3"><Empty text={<>No interfaces documented.
      {d.nms && <> Run discovery to propose the interfaces NMS sees on {d.nms.name}, or add them from the device type.</>}</>} /></div> :
      <IfTable rows={items} onEdit={can ? setEdit : undefined} onCable={can ? setCable : undefined} onIp={me.can("sim.ipam.manage") ? setIp : undefined} />}
    {edit && <InterfaceForm d={d} i={edit.id ? edit : null} lags={items.filter((x) => x.kind === "lag" && x.id !== edit.id)} onClose={() => setEdit(null)} onSaved={() => { setEdit(null); refresh(); }} />}
    {cable && <CableForm a={cable} onClose={() => setCable(null)} onSaved={() => { setCable(null); refresh(); }} />}
    {ip && <ObjForm title={`Add IP address on ${ip.name}`} path="/sim/ip-addresses" obj={null} fields={ipFields(meta.data, refs)} wide
      defaults={{ status: "active", role: "" }} extra={{ interface_id: ip.id }} onClose={() => setIp(null)} onSaved={() => { setIp(null); refresh(); }} />}
  </Card>;
}

function InterfaceForm({ d, i, lags, onClose, onSaved }: { d: any; i: any; lags: any[]; onClose: () => void; onSaved: () => void }) {
  const meta = useMeta();
  const vlans = useList("/sim/vlans").filter((v) => v.site_id === d.site_id || v.site_id === null);
  const [f, setF] = useState({ name: i?.name || "", kind: i?.kind || "", type: i?.type || "", enabled: i?.enabled ?? true, mgmt_only: i?.mgmt_only ?? false,
    mtu: i?.mtu ?? "", speed_mbps: i?.speed_mbps ?? "", mac: i?.mac || "", description: i?.description || "", mode: i?.mode || "",
    untagged_vlan_id: i?.untagged_vlan_id ? String(i.untagged_vlan_id) : "", tagged_vlans: (i?.tagged_vlans || []) as number[], lag_id: i?.lag_id ? String(i.lag_id) : "" });
  const [confirmDel, setConfirmDel] = useState(false);
  const num = (v: any) => (v === "" || v === null ? null : Number(v));
  const body = { ...f, mtu: num(f.mtu), speed_mbps: num(f.speed_mbps), untagged_vlan_id: num(f.untagged_vlan_id), lag_id: num(f.lag_id),
    tagged_vlans: f.mode === "tagged" ? f.tagged_vlans : [] };
  const save = useMutation({ mutationFn: () => api(i ? `/sim/interfaces/${i.id}` : "/sim/interfaces", { method: i ? "PUT" : "POST",
    body: i ? { ...body, version: i.version } : { ...body, device_id: d.id } }), onSuccess: onSaved });
  const del = useMutation({ mutationFn: () => api(`/sim/interfaces/${i.id}`, { method: "DELETE" }), onSuccess: onSaved });
  const up = (k: string) => (e: any) => setF({ ...f, [k]: e.target.value });
  return <Modal title={i ? `Edit ${i.name}` : `Add interface to ${d.name}`} onClose={onClose} wide>
    <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
      <div className="grid sm:grid-cols-3 gap-3">
        <Field label="Name *"><input className="input w-full font-mono" required maxLength={64} value={f.name} onChange={up("name")} /></Field>
        <Field label="Kind" hint="Blank: guessed from the name"><select className="input w-full" value={f.kind} onChange={up("kind")}><option value="">automatic</option>
          {(meta.data?.interface_kinds || []).map((k: string) => <option key={k} value={k}>{k}</option>)}</select></Field>
        <Field label="Port type" hint="e.g. 1000base-t, 10gbase-x-sfpp"><input className="input w-full" maxLength={32} value={f.type} onChange={up("type")} /></Field>
        <Field label="MTU"><input className="input w-full" type="number" min={64} max={65536} value={f.mtu} onChange={up("mtu")} /></Field>
        <Field label="Speed (Mbit/s)"><input className="input w-full" type="number" min={0} value={f.speed_mbps} onChange={up("speed_mbps")} /></Field>
        <Field label="MAC address"><input className="input w-full font-mono" maxLength={32} value={f.mac} onChange={up("mac")} /></Field>
        <Field label="802.1Q mode"><select className="input w-full" value={f.mode} onChange={up("mode")}>
          {vocab(meta.data?.interface_modes, "none (routed or unset)").map(([v, t]) => <option key={String(v)} value={String(v)}>{t}</option>)}</select></Field>
        {f.mode && <Field label={f.mode === "access" ? "Access VLAN" : "Native (untagged) VLAN"}><select className="input w-full" value={f.untagged_vlan_id} onChange={up("untagged_vlan_id")}>
          <option value="">—</option>{vlans.map((v) => <option key={v.id} value={v.id}>{v.vid} {v.name}{v.site ? "" : " (global)"}</option>)}</select></Field>}
        {lags.length > 0 && <Field label="Member of LAG"><select className="input w-full" value={f.lag_id} onChange={up("lag_id")}><option value="">—</option>
          {lags.map((l) => <option key={l.id} value={l.id}>{l.name}</option>)}</select></Field>}
      </div>
      {f.mode === "tagged" && <Field label={`Tagged VLANs (${f.tagged_vlans.length})`} hint="VLANs documented at this device's site and global VLANs.">
        <div className="max-h-40 overflow-auto border border-line rounded p-2 grid grid-cols-2 sm:grid-cols-4 gap-1 text-xs">
          {vlans.length ? vlans.map((v) => <label key={v.id} className="inline-flex items-center gap-1.5"><input type="checkbox" checked={f.tagged_vlans.includes(v.id)}
            onChange={(e) => setF({ ...f, tagged_vlans: e.target.checked ? [...f.tagged_vlans, v.id] : f.tagged_vlans.filter((x) => x !== v.id) })} />{v.vid} {v.name}</label>)
            : <span className="text-subtle col-span-full">No VLANs are documented for this site.</span>}</div></Field>}
      <div className="flex flex-wrap gap-4 text-sm">
        <label className="inline-flex items-center gap-2"><input type="checkbox" checked={f.enabled} onChange={(e) => setF({ ...f, enabled: e.target.checked })} />Enabled</label>
        <label className="inline-flex items-center gap-2"><input type="checkbox" checked={f.mgmt_only} onChange={(e) => setF({ ...f, mgmt_only: e.target.checked })} />Management only</label>
      </div>
      <Field label="Description"><input className="input w-full" maxLength={255} value={f.description} onChange={up("description")} /></Field>
      <ErrorBox error={save.error || del.error} />
      <div className="flex justify-between gap-2">
        {i ? (confirmDel ? <span className="flex items-center gap-2 text-xs">Delete {i.name} and its addresses' link?<button type="button" className="btn btn-danger" disabled={del.isPending} onClick={() => del.mutate()}>Delete</button>
          <button type="button" className="btn" onClick={() => setConfirmDel(false)}>Keep</button></span>
          : <button type="button" className="btn btn-danger" onClick={() => setConfirmDel(true)}>Delete</button>) : <span />}
        <span className="flex gap-2"><button type="button" className="btn" onClick={onClose}>Cancel</button><button type="submit" className="btn btn-primary" disabled={!f.name.trim() || save.isPending}>Save</button></span>
      </div>
    </form>
  </Modal>;
}

/** Document a cable from interface `a` to another device's interface or a circuit termination. */
function CableForm({ a, onClose, onSaved }: { a: any; onClose: () => void; onSaved: () => void }) {
  const meta = useMeta();
  const devices = useList("/sim/devices");
  const circuits = useList("/sim/circuits");
  const [to, setTo] = useState<"interface" | "circuit">("interface");
  const [dev, setDev] = useState("");
  const [b, setB] = useState("");
  const [term, setTerm] = useState("");
  const [f, setF] = useState({ label: "", type: "", status: "connected", length: "", length_unit: "m", color: "", description: "" });
  const ifs = useQuery<any>({ queryKey: ["sim-dev-ifs-free", dev], enabled: !!dev, queryFn: () => api("/sim/interfaces", { params: { device_id: dev, cabled: false, limit: 2000 } }) });
  const terms = circuits.flatMap((c) => c.terminations.filter((t: any) => !t.connected_to).map((t: any) => ({ id: t.id, label: `${c.provider} ${c.cid} side ${t.term_side}${t.site ? ` (${t.site})` : ""}` })));
  const save = useMutation({ mutationFn: () => api("/sim/cables", { method: "POST", body: { a_interface_id: a.id, ...(to === "interface" ? { b_interface_id: Number(b) } : { b_termination_id: Number(term) }),
    ...f, length: f.length === "" ? null : Number(f.length) } }), onSuccess: onSaved });
  const up = (k: string) => (e: any) => setF({ ...f, [k]: e.target.value });
  return <Modal title={`Cable from ${a.device} ${a.name}`} onClose={onClose} wide>
    <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
      <div className="flex gap-4 text-sm">
        <label className="inline-flex items-center gap-2"><input type="radio" checked={to === "interface"} onChange={() => setTo("interface")} />To another interface</label>
        <label className="inline-flex items-center gap-2"><input type="radio" checked={to === "circuit"} onChange={() => setTo("circuit")} />To a circuit termination</label>
      </div>
      {to === "interface" ? <div className="grid sm:grid-cols-2 gap-3">
        <Field label="Device *"><select className="input w-full" required value={dev} onChange={(e) => { setDev(e.target.value); setB(""); }}><option value="">Choose…</option>
          {devices.map((x) => <option key={x.id} value={x.id}>{x.name} ({x.site})</option>)}</select></Field>
        <Field label="Interface *" hint="Interfaces without a cable"><select className="input w-full" required value={b} onChange={(e) => setB(e.target.value)} disabled={!dev}><option value="">Choose…</option>
          {(ifs.data?.items || []).filter((x: any) => x.id !== a.id && x.kind !== "virtual" && x.kind !== "lag").map((x: any) => <option key={x.id} value={x.id}>{x.name}</option>)}</select></Field>
      </div> : <Field label="Circuit termination *" hint="Terminations not yet connected; add circuits under Circuit Management.">
        <select className="input w-full" required value={term} onChange={(e) => setTerm(e.target.value)}><option value="">Choose…</option>
          {terms.map((t) => <option key={t.id} value={t.id}>{t.label}</option>)}</select></Field>}
      <div className="grid sm:grid-cols-3 gap-3">
        <Field label="Label"><input className="input w-full" maxLength={64} value={f.label} onChange={up("label")} /></Field>
        <Field label="Type"><select className="input w-full" value={f.type} onChange={up("type")}>{vocab(meta.data?.cable_types).map(([v, t]) => <option key={String(v)} value={String(v)}>{t}</option>)}</select></Field>
        <Field label="Status"><select className="input w-full" value={f.status} onChange={up("status")}>{vocab(meta.data?.cable_status).map(([v, t]) => <option key={String(v)} value={String(v)}>{t}</option>)}</select></Field>
        <Field label="Length"><input className="input w-full" type="number" min={0} step="any" value={f.length} onChange={up("length")} /></Field>
        <Field label="Unit"><select className="input w-full" value={f.length_unit} onChange={up("length_unit")}>{(meta.data?.length_units || []).map((u: string) => <option key={u} value={u}>{u}</option>)}</select></Field>
      </div>
      <Field label="Description"><input className="input w-full" maxLength={255} value={f.description} onChange={up("description")} /></Field>
      <ErrorBox error={save.error} />
      <div className="flex justify-end gap-2"><button type="button" className="btn" onClick={onClose}>Cancel</button>
        <button type="submit" className="btn btn-primary" disabled={save.isPending || (to === "interface" ? !b : !term)}>Save cable</button></div>
    </form>
  </Modal>;
}

function Cables() {
  const me = useSimMe();
  const meta = useMeta();
  const lk = useLookups();
  const [q, setQ] = useState("");
  const dq = useDebounced(q, 300);
  const [site, setSite] = useState("");
  const [status, setStatus] = useState("");
  const [page, setPage] = useState(1);
  const size = 100;
  const list = useQuery<any>({ queryKey: ["sim-cables", dq, site, status, page], placeholderData: keepPreviousData,
    queryFn: () => api("/sim/cables", { params: { q: dq, site_id: site, status, limit: size, offset: (page - 1) * size } }) });
  const [form, setForm] = useState<any>(null);
  const can = me.can("sim.device.manage");
  const refresh = useRefreshSim();
  const fields: FieldSpec[] = [{ k: "label", label: "Label" }, { k: "type", label: "Type", type: "select", options: vocab(meta.data?.cable_types) },
    { k: "status", label: "Status", type: "select", options: vocab(meta.data?.cable_status) }, { k: "length", label: "Length", type: "number", min: 0, step: 0.1 },
    { k: "length_unit", label: "Unit", type: "select", options: vocab(meta.data?.length_units) }, { k: "description", label: "Description", type: "textarea" }];
  const end = (e: any) => !e ? "—" : e.device ? <Link className="link" to={`/sim/devices/${e.device_id}?tab=connectivity`}>{e.device} <span className="font-mono">{e.interface}</span></Link>
    : <Link className="link" to="/sim/circuits">{e.provider} {e.circuit} ({e.side})</Link>;
  return <Card title={list.data ? `${list.data.total} cable${list.data.total === 1 ? "" : "s"}` : "Cables"} bodyClass="!p-0"
    right={<>
      <input className="input" aria-label="Search cables" placeholder="Label" value={q} onChange={(e) => { setQ(e.target.value); setPage(1); }} />
      <select className="input" aria-label="Site" value={site} onChange={(e) => { setSite(e.target.value); setPage(1); }}><option value="">All sites</option>
        {lk.sites.map((s: any) => <option key={s.id} value={s.id}>{s.name}</option>)}</select>
      <select className="input" aria-label="Status" value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }}><option value="">Any status</option>
        {(meta.data?.cable_status || []).map((s: string) => <option key={s} value={s}>{s}</option>)}</select></>}>
    <p className="text-xs text-muted px-3 pt-3">Add a cable from a device's Interfaces &amp; IP tab. LLDP/CDP neighbours without a cable are listed under Network Topology and proposed by discovery.</p>
    {(list.isLoading || list.error) ? <div className="p-3"><Loading q={list} /></div> : !list.data.items.length ? <div className="p-3"><Empty text={dq || site || status ? "No cables match." : "No cables documented yet."} /></div> :
      <><TableWrap><table className="tbl"><thead><tr><th>Label</th><th>A end</th><th>B end</th><th>Type</th><th>Status</th><th>Length</th>{can && <th />}</tr></thead>
        <tbody>{list.data.items.map((c: any) => <tr key={c.id}><td className="text-xs">{c.label || <span className="text-subtle">#{c.id}</span>}</td>
          <td className="text-xs">{end(c.a)}</td><td className="text-xs">{end(c.b)}</td><td className="text-xs">{c.type || "—"}</td><td className="text-xs">{c.status}</td>
          <td className="text-xs tabular-nums">{c.length !== null ? `${c.length} ${c.length_unit}` : "—"}</td>
          {can && <td className="text-right"><button type="button" className="link text-xs" onClick={() => setForm(c)}>Edit</button></td>}</tr>)}</tbody></table></TableWrap>
        <Pager page={page} size={size} total={list.data.total} onPage={setPage} /></>}
    {form && <ObjForm title={`Edit cable ${form.label || `#${form.id}`}`} path="/sim/cables" obj={form} fields={fields} onClose={() => setForm(null)} onSaved={() => { setForm(null); refresh(); }} />}
  </Card>;
}

