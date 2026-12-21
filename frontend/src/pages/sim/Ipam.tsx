/** Sentinel SIM: IPAM (/sim/ipam/:tab). Prefixes as a hierarchy per VRF with utilisation, duplicate detection and
 *  next-available allocation; IP addresses bound to interfaces; VLANs and VLAN groups; VRFs and tenants. */
import { useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { keepPreviousData, useMutation, useQuery } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { Card, Drawer, Empty, Field, Kpi, Loading, TableWrap, Tabs, useDebounced } from "../../components/ui";
import { Column, DataTable } from "../../components/DataTable";
import { ErrorBox, KV, PageHead, useLookups, useMeta, useSimMe } from "./common";
import { FieldSpec, ObjForm, Util, opts, useList, useRefreshSim, vocab } from "./forms";

const TABS = [{ key: "prefixes", label: "Prefixes" }, { key: "addresses", label: "IP addresses" }, { key: "vlans", label: "VLANs" },
  { key: "vlan-groups", label: "VLAN groups" }, { key: "vrfs", label: "VRFs" }, { key: "tenants", label: "Tenants" }];

export function SimIpam() {
  const { tab = "prefixes" } = useParams();
  const nav = useNavigate();
  const sum = useQuery<any>({ queryKey: ["sim-ipam-summary"], queryFn: () => api("/sim/ipam/summary"), staleTime: 30_000 });
  const c = sum.data?.counts;
  const fullest = [...(sum.data?.top_prefixes || [])].sort((a: any, b: any) => b.utilisation.percent - a.utilisation.percent)[0];
  return <div className="space-y-4 min-w-0">
    <PageHead title="IP Address Management" sub="Prefixes, addresses, VLANs and VRFs documented in SIM. Utilisation is measured from documented records only." />
    {c && <section aria-label="IPAM figures" className="grid gap-2 grid-cols-2 sm:grid-cols-5">
      <Kpi label="Prefixes" value={c.prefixes.toLocaleString()} onClick={() => nav("/sim/ipam/prefixes")} />
      <Kpi label="IP addresses" value={c.ip_addresses.toLocaleString()} sub={`${c.unassigned_ips} not on an interface`} onClick={() => nav("/sim/ipam/addresses")} />
      <Kpi label="VLANs" value={c.vlans.toLocaleString()} onClick={() => nav("/sim/ipam/vlans")} />
      <Kpi label="VRFs" value={c.vrfs.toLocaleString()} sub="plus the global table" onClick={() => nav("/sim/ipam/vrfs")} />
      <Kpi label="Fullest top-level prefix" value={fullest ? `${fullest.utilisation.percent}%` : "—"} sub={fullest?.prefix} onClick={fullest ? () => nav("/sim/ipam/prefixes") : undefined} />
    </section>}
    <Tabs tabs={TABS} value={tab} onChange={(t) => nav(`/sim/ipam/${t}`)} />
    {tab === "prefixes" && <Prefixes />}
    {tab === "addresses" && <Addresses />}
    {tab === "vlans" && <Vlans />}
    {tab === "vlan-groups" && <VlanGroups />}
    {tab === "vrfs" && <Vrfs />}
    {tab === "tenants" && <Tenants />}
  </div>;
}

function useIpamRefs() {
  return { vrfs: useList("/sim/vrfs"), tenants: useList("/sim/tenants"), groups: useList("/sim/vlan-groups") };
}

const vrfOpts = (vrfs: any[]) => [["null", "Global table"] as [string, string], ...opts(vrfs, (v) => `${v.name}${v.rd ? ` (${v.rd})` : ""}`)];

// ------------------------------------------------------------------ prefixes
function prefixFields(meta: any, lk: any, refs: any, vlans: any[]): FieldSpec[] {
  return [
    { k: "prefix", label: "Prefix", required: true, placeholder: "10.20.0.0/24", hint: "Network address and length; host bits must be zero." },
    { k: "status", label: "Status", type: "select", options: vocab(meta?.prefix_status), hint: "Containers hold child prefixes, not addresses." },
    { k: "vrf_id", label: "VRF", type: "id", options: opts(refs.vrfs), hint: "Blank: the global table." },
    { k: "site_id", label: "Site", type: "id", options: opts(lk.sites) },
    { k: "vlan_id", label: "VLAN", type: "id", options: opts(vlans, (v) => `${v.vid} ${v.name}${v.site ? ` (${v.site})` : ""}`) },
    { k: "tenant_id", label: "Tenant", type: "id", options: opts(refs.tenants) },
    { k: "role", label: "Role", placeholder: "users, servers, transit" },
    { k: "is_pool", label: "Pool: network and broadcast addresses are usable", type: "bool" },
    { k: "mark_utilized", label: "Count as fully used", type: "bool" },
    { k: "description", label: "Description", type: "textarea" },
  ];
}

/** Server order is the prefix tree; indentation shows depth unless a free-text search flattens it. */
const prefixCols = (tree: boolean): Column<any>[] => [
  { key: "prefix", label: "Prefix", className: "font-mono text-xs whitespace-nowrap", render: (p) => <><span style={{ paddingLeft: `${(tree ? p.depth : 0) * 1}rem` }}>{p.prefix}</span>
    {p.duplicate && <span className="pill text-amber-300 ml-1" title="The same prefix exists again in this VRF">duplicate</span>}</> },
  { key: "status", label: "Status", className: "text-xs" },
  { key: "vrf", label: "VRF", className: "text-xs", render: (p) => p.vrf || <span className="text-subtle">global</span> },
  { key: "site", label: "Site", className: "text-xs" },
  { key: "vlan", label: "VLAN", className: "text-xs", value: (p) => (p.vlan ? `${p.vlan.vid} ${p.vlan.name}` : null) },
  { key: "role", label: "Role", className: "text-xs" },
  { key: "utilisation", label: "Utilisation", value: (p) => p.utilisation.percent,
    render: (p) => <Util pct={p.utilisation.percent} title={`${p.utilisation.used.toLocaleString()} of ${p.utilisation.size.toLocaleString()} ${p.status === "container" ? "addresses in child prefixes" : "usable addresses"}`} /> },
  { key: "description", label: "Description", className: "text-xs max-w-[18rem] truncate" },
];

function Prefixes() {
  const me = useSimMe();
  const meta = useMeta();
  const lk = useLookups();
  const refs = useIpamRefs();
  const vlans = useList("/sim/vlans");
  const [q, setQ] = useState("");
  const dq = useDebounced(q, 300);
  const [vrf, setVrf] = useState("");
  const [site, setSite] = useState("");
  const [status, setStatus] = useState("");
  const [page, setPage] = useState(1);
  const size = 200;
  const list = useQuery<any>({ queryKey: ["sim-prefixes", dq, vrf, site, status, page], placeholderData: keepPreviousData,
    queryFn: () => api("/sim/prefixes", { params: { q: dq, vrf_id: vrf, site_id: site, status, limit: size, offset: (page - 1) * size } }) });
  const [open, setOpen] = useState<number | null>(null);
  const [form, setForm] = useState<any>(null);
  const can = me.can("sim.ipam.manage");
  const refresh = useRefreshSim();
  const fields = prefixFields(meta.data, lk, refs, vlans);
  return <Card title={list.data ? `${list.data.total} prefix${list.data.total === 1 ? "" : "es"}` : "Prefixes"} bodyClass="!p-0"
    right={<>
      <input className="input" aria-label="Search prefixes" placeholder="Prefix, an IP inside it, description" value={q} onChange={(e) => { setQ(e.target.value); setPage(1); }} />
      <select className="input" aria-label="VRF" value={vrf} onChange={(e) => { setVrf(e.target.value); setPage(1); }}><option value="">All VRFs</option>
        {vrfOpts(refs.vrfs).map(([v, t]) => <option key={v} value={v}>{t}</option>)}</select>
      <select className="input" aria-label="Site" value={site} onChange={(e) => { setSite(e.target.value); setPage(1); }}><option value="">All sites</option>
        {lk.sites.map((s: any) => <option key={s.id} value={s.id}>{s.name}</option>)}</select>
      <select className="input" aria-label="Status" value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }}><option value="">Any status</option>
        {(meta.data?.prefix_status || []).map((s: string) => <option key={s} value={s}>{s}</option>)}</select>
      {can && <button type="button" className="btn btn-primary" onClick={() => setForm({})}>Add prefix</button>}</>}>
    <DataTable id="sim-prefixes" rows={list.data?.items} loading={list.isLoading} error={list.error} rowKey={(p: any) => p.id} search={false}
      columns={prefixCols(!!vrf || !dq)} onRowClick={(p: any) => setOpen(p.id)}
      empty={dq || vrf || site || status ? "No prefixes match." : "No prefixes documented yet. Add your supernets as containers, then allocate subnets from them."}
      server={{ page, size, total: list.data?.total, onPage: setPage }} />
    {open !== null && <PrefixDrawer id={open} can={can} onClose={() => setOpen(null)} onOpen={setOpen} onEdit={(p) => setForm(p)} />}
    {form && <ObjForm title={form.id ? `Edit ${form.prefix}` : "Add prefix"} path="/sim/prefixes" obj={form.id ? form : null} fields={fields} wide
      defaults={{ status: "active" }} onClose={() => setForm(null)} onSaved={() => { setForm(null); if (!form.id) setOpen(null); refresh(); }} />}
  </Card>;
}

function PrefixDrawer({ id, can, onClose, onOpen, onEdit }: { id: number; can: boolean; onClose: () => void; onOpen: (id: number) => void; onEdit: (p: any) => void }) {
  const q = useQuery<any>({ queryKey: ["sim-prefix", id], queryFn: () => api(`/sim/prefixes/${id}`) });
  const ips = useQuery<any>({ queryKey: ["sim-prefix-ips", id], queryFn: () => api("/sim/ip-addresses", { params: { prefix_id: id, limit: 200 } }) });
  const [len, setLen] = useState("");
  const refresh = useRefreshSim();
  const allocP = useMutation({ mutationFn: () => api(`/sim/prefixes/${id}/allocate-prefix`, { method: "POST", body: { prefix_length: Number(len) } }),
    onSuccess: (p: any) => { refresh(); onOpen(p.id); } });
  const allocI = useMutation({ mutationFn: () => api(`/sim/prefixes/${id}/allocate-ip`, { method: "POST", body: {} }), onSuccess: refresh });
  const p = q.data;
  return <Drawer title={p ? p.prefix : "Prefix"} onClose={onClose}>
    {(q.isLoading || q.error) ? <Loading q={q} /> : <div className="space-y-4">
      <KV rows={[["Prefix", <span key="p" className="font-mono">{p.prefix}</span>], ["Status", p.status], ["VRF", p.vrf || "Global table"], ["Site", p.site],
        ["VLAN", p.vlan ? `${p.vlan.vid} ${p.vlan.name}` : ""], ["Tenant", p.tenant], ["Role", p.role],
        ["Parent", p.parent_id ? <button key="par" type="button" className="link font-mono" onClick={() => onOpen(p.parent_id)}>{p.parent}</button> : "top level"],
        ["Utilisation", <Util key="u" pct={p.utilisation.percent} />], ["Used", `${p.utilisation.used.toLocaleString()} of ${p.utilisation.size.toLocaleString()}`],
        ["Description", p.description]]} />
      {p.duplicate && <p className="text-xs text-amber-300">This prefix is documented more than once in the same VRF.</p>}
      {can && <div className="flex gap-2"><button type="button" className="btn" onClick={() => onEdit(p)}>Edit</button></div>}
      {p.children.length > 0 && <Card title={`Child prefixes (${p.children.length})`}><ul className="text-sm font-mono space-y-0.5">{p.children.map((c: any) =>
        <li key={c.id}><button type="button" className="link" onClick={() => onOpen(c.id)}>{c.prefix}</button></li>)}</ul></Card>}
      <Card title={`Available blocks (${p.available_count})`}>
        {p.available.length ? <p className="font-mono text-xs leading-relaxed">{p.available.slice(0, 40).join("  ")}{p.available_count > 40 ? " …" : ""}</p> : <Empty text="Fully allocated to child prefixes." />}
        {can && p.available.length > 0 && <form className="flex items-end gap-2 mt-3" onSubmit={(e) => { e.preventDefault(); allocP.mutate(); }}>
          <Field label="Allocate the first free /"><input className="input w-20" type="number" min={1} max={128} required value={len} onChange={(e) => setLen(e.target.value)} /></Field>
          <button type="submit" className="btn btn-primary" disabled={!len || allocP.isPending}>Allocate prefix</button></form>}
        <ErrorBox error={allocP.error} />
      </Card>
      {p.status !== "container" && <Card title="IP addresses" right={can && p.next_ips.length > 0 && <button type="button" className="btn btn-primary text-xs" disabled={allocI.isPending}
        onClick={() => allocI.mutate()}>Allocate {p.next_ips[0]}</button>}>
        <ErrorBox error={allocI.error} />
        {p.next_ips.length > 0 && <p className="text-xs text-muted mb-2">Next free: <span className="font-mono">{p.next_ips.join(", ")}</span></p>}
        {(ips.isLoading || ips.error) ? <Loading q={ips} /> : !ips.data.items.length ? <Empty text="No addresses documented in this prefix." /> :
          <TableWrap maxH="max-h-80"><table className="tbl"><thead><tr><th>Address</th><th>Status</th><th>Interface</th><th>DNS name</th></tr></thead>
            <tbody>{ips.data.items.map((a: any) => <tr key={a.id}><td className="font-mono text-xs">{a.address}{a.role && <span className="pill ml-1">{a.role}</span>}</td>
              <td className="text-xs">{a.status}</td>
              <td className="text-xs">{a.interface ? <Link className="link" to={`/sim/devices/${a.interface.device_id}?tab=connectivity`}>{a.interface.device} {a.interface.name}</Link> : "—"}</td>
              <td className="text-xs">{a.dns_name || "—"}</td></tr>)}</tbody></table></TableWrap>}
      </Card>}
    </div>}
  </Drawer>;
}

// ------------------------------------------------------------------ IP addresses
export function ipFields(meta: any, refs: any, ifaces: any[] = []): FieldSpec[] {
  return [
    { k: "address", label: "Address", required: true, placeholder: "10.20.0.10/24", hint: "With its mask; without one it is a host address." },
    { k: "status", label: "Status", type: "select", options: vocab(meta?.ip_status) },
    { k: "vrf_id", label: "VRF", type: "id", options: opts(refs.vrfs), hint: "Blank: the global table." },
    { k: "role", label: "Role", type: "select", options: vocab(meta?.ip_roles, "none"), hint: "Anycast, VIP and FHRP addresses may repeat." },
    ...(ifaces.length ? [{ k: "interface_id", label: "Interface", type: "id" as const, options: opts(ifaces, (i) => `${i.device} ${i.name}`) }] : []),
    { k: "tenant_id", label: "Tenant", type: "id", options: opts(refs.tenants) },
    { k: "dns_name", label: "DNS name" },
    { k: "description", label: "Description", type: "textarea" },
  ];
}

const ADDRESS_COLS: Column<any>[] = [
  { key: "address", label: "Address", className: "font-mono text-xs whitespace-nowrap" },
  { key: "status", label: "Status", className: "text-xs" },
  { key: "role", label: "Role", className: "text-xs" },
  { key: "vrf", label: "VRF", className: "text-xs", render: (a) => a.vrf || <span className="text-subtle">global</span> },
  { key: "prefix", label: "Prefix", className: "font-mono text-xs", value: (a) => a.prefix?.prefix,
    render: (a) => a.prefix?.prefix || <span className="text-subtle" title="No documented prefix contains this address">none</span> },
  { key: "interface", label: "Interface", className: "text-xs", value: (a) => (a.interface ? `${a.interface.device} ${a.interface.name}` : null),
    render: (a) => (a.interface ? <Link className="link" to={`/sim/devices/${a.interface.device_id}?tab=connectivity`}>{a.interface.device} {a.interface.name}</Link> : "—") },
  { key: "dns_name", label: "DNS name", className: "text-xs" },
  { key: "description", label: "Description", hidden: true, className: "text-xs max-w-[16rem] truncate" },
];

function Addresses() {
  const me = useSimMe();
  const meta = useMeta();
  const refs = useIpamRefs();
  const [params] = useSearchParams();
  const [q, setQ] = useState(params.get("q") || "");   // ?q= from global search
  const dq = useDebounced(q, 300);
  const [vrf, setVrf] = useState("");
  const [status, setStatus] = useState("");
  const [assigned, setAssigned] = useState("");
  const [page, setPage] = useState(1);
  const size = 100;
  const list = useQuery<any>({ queryKey: ["sim-ips", dq, vrf, status, assigned, page], placeholderData: keepPreviousData,
    queryFn: () => api("/sim/ip-addresses", { params: { q: dq, vrf_id: vrf, status, assigned, limit: size, offset: (page - 1) * size } }) });
  const [form, setForm] = useState<any>(null);
  const can = me.can("sim.ipam.manage");
  const refresh = useRefreshSim();
  return <Card title={list.data ? `${list.data.total} address${list.data.total === 1 ? "" : "es"}` : "IP addresses"} bodyClass="!p-0"
    right={<>
      <input className="input" aria-label="Search addresses" placeholder="Address, DNS name, description" value={q} onChange={(e) => { setQ(e.target.value); setPage(1); }} />
      <select className="input" aria-label="VRF" value={vrf} onChange={(e) => { setVrf(e.target.value); setPage(1); }}><option value="">All VRFs</option>
        {vrfOpts(refs.vrfs).map(([v, t]) => <option key={v} value={v}>{t}</option>)}</select>
      <select className="input" aria-label="Status" value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }}><option value="">Any status</option>
        {(meta.data?.ip_status || []).map((s: string) => <option key={s} value={s}>{s}</option>)}</select>
      <select className="input" aria-label="Assignment" value={assigned} onChange={(e) => { setAssigned(e.target.value); setPage(1); }}><option value="">Assigned or not</option>
        <option value="true">On an interface</option><option value="false">Not on an interface</option></select>
      {can && <button type="button" className="btn btn-primary" onClick={() => setForm({})}>Add address</button>}</>}>
    <DataTable id="sim-addresses" rows={list.data?.items} loading={list.isLoading} error={list.error} rowKey={(a: any) => a.id} search={false}
      columns={can ? [...ADDRESS_COLS, { key: "edit", label: "Actions", value: () => null,
        render: (a: any) => <button type="button" className="link text-xs" onClick={() => setForm(a)}>Edit</button> }] : ADDRESS_COLS}
      empty={dq || vrf || status || assigned ? "No addresses match." : "No IP addresses documented yet. Allocate them from a prefix, assign them on a device's interfaces, or approve them from discovery."}
      server={{ page, size, total: list.data?.total, onPage: setPage }} />
    {form && <ObjForm title={form.id ? `Edit ${form.address}` : "Add IP address"} path="/sim/ip-addresses" obj={form.id ? form : null} wide
      fields={ipFields(meta.data, refs)} defaults={{ status: "active", role: "" }}
      note="Assign an address to an interface from the device's Interfaces & IP tab." onClose={() => setForm(null)} onSaved={() => { setForm(null); refresh(); }} />}
  </Card>;
}

// ------------------------------------------------------------------ VLANs
/** An "Edit" action column, shown to users who may change the records. */
const editCol = (on: (r: any) => void): Column<any> => ({ key: "edit", label: "Actions", value: () => null,
  render: (r) => <button type="button" className="link text-xs" onClick={(e) => { e.stopPropagation(); on(r); }}>Edit</button> });

const VLAN_COLS: Column<any>[] = [
  { key: "vid", label: "VID", sortable: true, num: true, className: "font-medium" },
  { key: "name", label: "Name", sortable: true },
  { key: "scope", label: "Scope", sortable: true, className: "text-xs", value: (v) => (v.group ? `group ${v.group}` : v.site || "global") },
  { key: "status", label: "Status", sortable: true, className: "text-xs" },
  { key: "role", label: "Role", sortable: true, className: "text-xs" },
  { key: "prefixes", label: "Prefixes", className: "font-mono text-xs", value: (v) => v.prefixes.join(", ") || null },
  { key: "interface_count", label: "Interfaces", sortable: true, num: true,
    render: (v) => <span className={v.interface_count ? "" : "text-subtle"} title={v.interface_count ? undefined : "No documented interface carries this VLAN"}>{v.interface_count}</span> },
  { key: "source", label: "Source", className: "text-xs" },
];

function Vlans() {
  const me = useSimMe();
  const meta = useMeta();
  const lk = useLookups();
  const refs = useIpamRefs();
  const [q, setQ] = useState("");
  const dq = useDebounced(q, 300);
  const [site, setSite] = useState("");
  const [group, setGroup] = useState("");
  const list = useQuery<any>({ queryKey: ["sim-vlans", dq, site, group], queryFn: () => api("/sim/vlans", { params: { ...(/^\d+$/.test(dq) ? { vid: dq } : { q: dq }), site_id: site, group_id: group, sort: "vid", limit: 500 } }) });
  const [form, setForm] = useState<any>(null);
  const can = me.can("sim.ipam.manage");
  const refresh = useRefreshSim();
  const fields: FieldSpec[] = [
    { k: "vid", label: "VLAN ID", type: "number", required: true, min: 1, max: 4094 }, { k: "name", label: "Name" },
    { k: "site_id", label: "Site", type: "id", options: opts(lk.sites), hint: "Blank with no group: a global VLAN usable at every site." },
    { k: "group_id", label: "VLAN group", type: "id", options: opts(refs.groups, (g) => `${g.name} (${g.min_vid}–${g.max_vid})`) },
    { k: "status", label: "Status", type: "select", options: vocab(meta.data?.vlan_status) }, { k: "role", label: "Role" },
    { k: "tenant_id", label: "Tenant", type: "id", options: opts(refs.tenants) }, { k: "description", label: "Description", type: "textarea" }];
  return <Card title={list.data ? `${list.data.total} VLAN${list.data.total === 1 ? "" : "s"}` : "VLANs"} bodyClass="!p-0"
    right={<>
      <input className="input" aria-label="Search VLANs" placeholder="VID or name" value={q} onChange={(e) => setQ(e.target.value)} />
      <select className="input" aria-label="Site" value={site} onChange={(e) => setSite(e.target.value)}><option value="">All sites</option>
        {lk.sites.map((s: any) => <option key={s.id} value={s.id}>{s.name}</option>)}</select>
      <select className="input" aria-label="VLAN group" value={group} onChange={(e) => setGroup(e.target.value)}><option value="">All groups</option>
        {refs.groups.map((g: any) => <option key={g.id} value={g.id}>{g.name}</option>)}</select>
      {can && <button type="button" className="btn btn-primary" onClick={() => setForm({})}>Add VLAN</button>}</>}>
    <DataTable id="sim-vlans" rows={list.data?.items} loading={list.isLoading} error={list.error} rowKey={(v: any) => v.id} search={false}
      columns={can ? [...VLAN_COLS, editCol(setForm)] : VLAN_COLS} exportName="sim-vlans"
      empty={dq || site || group ? "No VLANs match." : "No VLANs documented yet. Add them here, import a CSV, or approve the VLANs discovery reads from NMS."} />
    {form && <ObjForm title={form.id ? `Edit VLAN ${form.vid}` : "Add VLAN"} path="/sim/vlans" obj={form.id ? form : null} fields={fields} wide
      defaults={{ status: "active" }} onClose={() => setForm(null)} onSaved={() => { setForm(null); refresh(); }} />}
  </Card>;
}

function VlanGroups() {
  const me = useSimMe();
  const lk = useLookups();
  const list = useQuery<any>({ queryKey: ["sim-vlan-groups"], queryFn: () => api("/sim/vlan-groups", { params: { limit: 500 } }) });
  const [form, setForm] = useState<any>(null);
  const can = me.can("sim.ipam.manage");
  const refresh = useRefreshSim();
  const fields: FieldSpec[] = [{ k: "name", label: "Name", required: true }, { k: "site_id", label: "Site", type: "id", options: opts(lk.sites), hint: "Blank: usable at every site." },
    { k: "min_vid", label: "First VID", type: "number", min: 1, max: 4094 }, { k: "max_vid", label: "Last VID", type: "number", min: 1, max: 4094 },
    { k: "description", label: "Description", type: "textarea" }];
  return <Card title="VLAN groups" bodyClass="!p-0" right={can && <button type="button" className="btn btn-primary" onClick={() => setForm({})}>Add VLAN group</button>}>
    {(list.isLoading || list.error) ? <div className="p-3"><Loading q={list} /></div> : !list.data.items.length ? <div className="p-3"><Empty text="No VLAN groups. A group reserves a VID range (for example voice VLANs 100–199) and keeps VIDs unique inside it." /></div> :
      <TableWrap><table className="tbl"><thead><tr><th>Name</th><th>Site</th><th>Range</th><th className="text-right">VLANs</th><th>Range used</th><th>Description</th>{can && <th />}</tr></thead>
        <tbody>{list.data.items.map((g: any) => <tr key={g.id}><td className="font-medium">{g.name}</td><td className="text-xs">{g.site || "all sites"}</td>
          <td className="tabular-nums text-xs">{g.min_vid}–{g.max_vid}</td><td className="text-right tabular-nums">{g.vlan_count}</td><td><Util pct={g.utilisation} /></td>
          <td className="text-xs">{g.description}</td>{can && <td className="text-right"><button type="button" className="link text-xs" onClick={() => setForm(g)}>Edit</button></td>}</tr>)}</tbody></table></TableWrap>}
    {form && <ObjForm title={form.id ? `Edit ${form.name}` : "Add VLAN group"} path="/sim/vlan-groups" obj={form.id ? form : null} fields={fields}
      defaults={{ min_vid: 1, max_vid: 4094 }} onClose={() => setForm(null)} onSaved={() => { setForm(null); refresh(); }} />}
  </Card>;
}

const VRF_COLS: Column<any>[] = [
  { key: "name", label: "Name", sortable: true, className: "font-medium" },
  { key: "rd", label: "RD", sortable: true, className: "font-mono text-xs" },
  { key: "tenant", label: "Tenant", sortable: true, className: "text-xs" },
  { key: "enforce_unique", label: "Unique", className: "text-xs", value: (v) => (v.enforce_unique ? "enforced" : "not enforced") },
  { key: "prefix_count", label: "Prefixes", sortable: true, num: true },
  { key: "ip_count", label: "Addresses", sortable: true, num: true },
  { key: "description", label: "Description", className: "text-xs" },
];

function Vrfs() {
  const me = useSimMe();
  const refs = useIpamRefs();
  const list = useQuery<any>({ queryKey: ["sim-vrfs"], queryFn: () => api("/sim/vrfs", { params: { limit: 500 } }) });
  const [form, setForm] = useState<any>(null);
  const can = me.can("sim.ipam.manage");
  const refresh = useRefreshSim();
  const fields: FieldSpec[] = [{ k: "name", label: "Name", required: true }, { k: "rd", label: "Route distinguisher", placeholder: "65000:100" },
    { k: "tenant_id", label: "Tenant", type: "id", options: opts(refs.tenants) },
    { k: "enforce_unique", label: "Refuse duplicate prefixes and addresses", type: "bool" }, { k: "description", label: "Description", type: "textarea" }];
  return <Card title="VRFs" bodyClass="!p-0" right={can && <button type="button" className="btn btn-primary" onClick={() => setForm({})}>Add VRF</button>}>
    <p className="text-xs text-muted px-3 pt-3">Records without a VRF belong to the global table, where duplicates are always refused. Overlapping address space belongs in its own VRF.</p>
    <DataTable id="sim-vrfs" rows={list.data?.items} loading={list.isLoading} error={list.error} rowKey={(v: any) => v.id} searchPlaceholder="Filter VRFs"
      columns={can ? [...VRF_COLS, editCol(setForm)] : VRF_COLS} exportName="sim-vrfs" empty="No VRFs. Everything is in the global table." />
    {form && <ObjForm title={form.id ? `Edit ${form.name}` : "Add VRF"} path="/sim/vrfs" obj={form.id ? form : null} fields={fields}
      defaults={{ enforce_unique: true }} onClose={() => setForm(null)} onSaved={() => { setForm(null); refresh(); }} />}
  </Card>;
}

function Tenants() {
  const me = useSimMe();
  const list = useQuery<any>({ queryKey: ["sim-tenants"], queryFn: () => api("/sim/tenants", { params: { limit: 500 } }) });
  const [form, setForm] = useState<any>(null);
  const can = me.can("sim.ipam.manage");
  const refresh = useRefreshSim();
  return <Card title="Tenants" bodyClass="!p-0" right={can && <button type="button" className="btn btn-primary" onClick={() => setForm({})}>Add tenant</button>}>
    <p className="text-xs text-muted px-3 pt-3">A tenant is who an address space, VLAN, rack or circuit is assigned to: a business unit, customer or team.</p>
    {(list.isLoading || list.error) ? <div className="p-3"><Loading q={list} /></div> : !list.data.items.length ? <div className="p-3"><Empty text="No tenants." /></div> :
      <TableWrap><table className="tbl"><thead><tr><th>Name</th><th>Assigned objects</th><th>Description</th>{can && <th />}</tr></thead>
        <tbody>{list.data.items.map((t: any) => <tr key={t.id}><td className="font-medium">{t.name}</td>
          <td className="text-xs">{Object.entries(t.counts || {}).filter(([, n]) => n).map(([k, n]) => `${n} ${k}`).join(", ") || "—"}</td><td className="text-xs">{t.description}</td>
          {can && <td className="text-right"><button type="button" className="link text-xs" onClick={() => setForm(t)}>Edit</button></td>}</tr>)}</tbody></table></TableWrap>}
    {form && <ObjForm title={form.id ? `Edit ${form.name}` : "Add tenant"} path="/sim/tenants" obj={form.id ? form : null}
      fields={[{ k: "name", label: "Name", required: true }, { k: "description", label: "Description", type: "textarea" }]}
      onClose={() => setForm(null)} onSaved={() => { setForm(null); refresh(); }} />}
  </Card>;
}
