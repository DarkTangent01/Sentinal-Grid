/** Sentinel SIM: providers and circuits (/sim/circuits?tab=circuits|providers). A circuit has an A and a Z
 *  termination; a termination at one of your sites is cabled to a device interface from the device's Interfaces tab. */
import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { Card, Drawer, Empty, Loading, Tabs, useDebounced } from "../../components/ui";
import { Column, DataTable } from "../../components/DataTable";
import { KV, PageHead, StatusPill, useLookups, useMeta, useSimMe } from "./common";
import { FieldSpec, ObjForm, opts, useList, useRefreshSim, vocab } from "./forms";

export function SimCircuits() {
  const [sp, setSp] = useSearchParams();
  const tab = sp.get("tab") || "circuits";
  return <div className="space-y-4 min-w-0">
    <PageHead title="Circuit Management" sub="WAN and internet circuits, their providers, and where each end terminates." />
    <Tabs tabs={[{ key: "circuits", label: "Circuits" }, { key: "providers", label: "Providers" }]} value={tab} onChange={(t) => setSp({ tab: t }, { replace: true })} />
    {tab === "circuits" ? <Circuits /> : <Providers />}
  </div>;
}

const kbps = (v: number | null | undefined) => v === null || v === undefined ? "—" : v >= 1_000_000 ? `${v / 1_000_000} Gbit/s` : v >= 1000 ? `${v / 1000} Mbit/s` : `${v} kbit/s`;

const termOf = (c: any, s: string) => c.terminations.find((t: any) => t.term_side === s);
const termText = (t: any) => (t ? `${t.site || "provider network"}${t.connected_to ? ` · ${t.connected_to.device} ${t.connected_to.interface}` : ""}` : null);
const termCell = (t: any) => (!t ? <span className="text-subtle">—</span>
  : <span>{t.site || "provider network"}{t.connected_to && <span className="text-subtle"> · {t.connected_to.device} {t.connected_to.interface}</span>}</span>);

const CIRCUIT_COLS: Column<any>[] = [
  { key: "cid", label: "Circuit", sortable: true, className: "font-mono text-xs font-medium" },
  { key: "provider", label: "Provider", sortable: true, className: "text-xs" },
  { key: "type", label: "Type", sortable: true, className: "text-xs" },
  { key: "status", label: "Status", sortable: true, render: (c) => <StatusPill s={c.status} /> },
  { key: "commit_rate_kbps", label: "Commit", sortable: true, num: true, className: "text-xs", render: (c) => kbps(c.commit_rate_kbps) },
  { key: "a_side", label: "A side", className: "text-xs", value: (c) => termText(termOf(c, "A")), render: (c) => termCell(termOf(c, "A")) },
  { key: "z_side", label: "Z side", className: "text-xs", value: (c) => termText(termOf(c, "Z")), render: (c) => termCell(termOf(c, "Z")) },
  { key: "termination_date", label: "Contract ends", sortable: true, className: "text-xs tabular-nums" },
];

function Circuits() {
  const me = useSimMe();
  const meta = useMeta();
  const providers = useList("/sim/providers");
  const tenants = useList("/sim/tenants");
  const [q, setQ] = useState("");
  const dq = useDebounced(q, 300);
  const [prov, setProv] = useState("");
  const [status, setStatus] = useState("");
  const list = useQuery<any>({ queryKey: ["sim-circuits", dq, prov, status], queryFn: () => api("/sim/circuits", { params: { q: dq, provider_id: prov, status, limit: 500 } }) });
  const [open, setOpen] = useState<number | null>(null);
  const [form, setForm] = useState<any>(null);
  const can = me.can("sim.dcim.manage");
  const refresh = useRefreshSim();
  const fields: FieldSpec[] = [{ k: "cid", label: "Circuit ID", required: true }, { k: "provider_id", label: "Provider", type: "id", required: true, options: opts(providers) },
    { k: "type", label: "Type", placeholder: "Internet, MPLS, P2P" }, { k: "status", label: "Status", type: "select", options: vocab(meta.data?.circuit_status) },
    { k: "commit_rate_kbps", label: "Commit rate (kbit/s)", type: "number", min: 0 }, { k: "tenant_id", label: "Tenant", type: "id", options: opts(tenants) },
    { k: "install_date", label: "Installed", type: "date" }, { k: "termination_date", label: "Contract ends", type: "date" },
    { k: "description", label: "Description", type: "textarea" }];
  return <Card title={list.data ? `${list.data.total} circuit${list.data.total === 1 ? "" : "s"}` : "Circuits"} bodyClass="!p-0"
    right={<>
      <input className="input" aria-label="Search circuits" placeholder="Circuit ID, type" value={q} onChange={(e) => setQ(e.target.value)} />
      <select className="input" aria-label="Provider" value={prov} onChange={(e) => setProv(e.target.value)}><option value="">All providers</option>
        {providers.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</select>
      <select className="input" aria-label="Status" value={status} onChange={(e) => setStatus(e.target.value)}><option value="">Any status</option>
        {(meta.data?.circuit_status || []).map((s: string) => <option key={s} value={s}>{s}</option>)}</select>
      {can && <button type="button" className="btn btn-primary" disabled={!providers.length} title={providers.length ? undefined : "Add a provider first"} onClick={() => setForm({})}>Add circuit</button>}</>}>
    <DataTable id="sim-circuits" rows={list.data?.items} loading={list.isLoading} error={list.error} rowKey={(c: any) => c.id} search={false}
      columns={CIRCUIT_COLS} onRowClick={(c: any) => setOpen(c.id)} exportName="sim-circuits"
      empty={dq || prov || status ? "No circuits match." : providers.length ? "No circuits documented yet." : "Add the carriers you buy circuits from under Providers, then document circuits here."} />
    {open !== null && <CircuitDrawer id={open} can={can} onClose={() => setOpen(null)} onEdit={setForm} />}
    {form && <ObjForm title={form.id ? `Edit ${form.cid}` : "Add circuit"} path="/sim/circuits" obj={form.id ? form : null} fields={fields} wide
      defaults={{ status: "active" }} onClose={() => setForm(null)} onSaved={(o) => { setForm(null); if (!o) setOpen(null); refresh(); }} />}
  </Card>;
}

function CircuitDrawer({ id, can, onClose, onEdit }: { id: number; can: boolean; onClose: () => void; onEdit: (c: any) => void }) {
  const lk = useLookups();
  const q = useQuery<any>({ queryKey: ["sim-circuit", id], queryFn: () => api(`/sim/circuits/${id}`) });
  const [term, setTerm] = useState<any>(null);
  const refresh = useRefreshSim();
  const c = q.data;
  const termFields: FieldSpec[] = [{ k: "term_side", label: "Side", type: "select", options: [["A", "A"], ["Z", "Z"]], createOnly: true },
    { k: "site_id", label: "Site", type: "id", options: opts(lk.sites), hint: "Blank: the end is in the provider's network." },
    { k: "port_speed_kbps", label: "Port speed (kbit/s)", type: "number", min: 0 }, { k: "xconnect_id", label: "Cross-connect ID" },
    { k: "pp_info", label: "Patch panel / port" }, { k: "description", label: "Description" }];
  return <Drawer title={c ? `Circuit ${c.cid}` : "Circuit"} onClose={onClose}>
    {(q.isLoading || q.error) ? <Loading q={q} /> : <div className="space-y-4">
      <KV rows={[["Provider", c.provider], ["Type", c.type], ["Status", <StatusPill key="s" s={c.status} />], ["Commit rate", kbps(c.commit_rate_kbps)],
        ["Installed", c.install_date], ["Contract ends", c.termination_date], ["Description", c.description]]} />
      {can && <button type="button" className="btn" onClick={() => onEdit(c)}>Edit circuit</button>}
      {(["A", "Z"] as const).map((s) => { const t = c.terminations.find((x: any) => x.term_side === s);
        return <Card key={s} title={`${s} side`} right={can && <button type="button" className="link text-xs" onClick={() => setTerm(t || { term_side: s })}>{t ? "Edit" : "Add termination"}</button>}>
          {t ? <KV rows={[["Site", t.site || "Provider network"], ["Port speed", kbps(t.port_speed_kbps)], ["Cross-connect", t.xconnect_id], ["Patch panel", t.pp_info],
            ["Connected to", t.connected_to ? <Link key="c" className="link" to={`/sim/devices/${t.connected_to.device_id}?tab=connectivity`}>{t.connected_to.device} {t.connected_to.interface}</Link>
              : "No cable. Cable it from the device's Interfaces & IP tab."]]} /> : <Empty text="Not documented." />}</Card>; })}
    </div>}
    {term && <ObjForm title={term.id ? `Edit ${term.term_side} side` : `Add ${term.term_side} side`} path="/sim/circuit-terminations" obj={term.id ? term : null} fields={termFields}
      defaults={{ term_side: term.term_side }} extra={term.id ? {} : { circuit_id: id }} onClose={() => setTerm(null)} onSaved={() => { setTerm(null); refresh(); }} />}
  </Drawer>;
}

/** Portal links open only for http(s) addresses. */
const safeUrl = (u: string | null | undefined) => (u && /^https?:\/\//i.test(u) ? u : null);

const PROVIDER_COLS: Column<any>[] = [
  { key: "name", label: "Provider", sortable: true, className: "font-medium" },
  { key: "account", label: "Account", className: "font-mono text-xs" },
  { key: "circuit_count", label: "Circuits", sortable: true, num: true },
  { key: "portal_url", label: "Portal", className: "text-xs",
    render: (p) => (safeUrl(p.portal_url) ? <a className="link" href={safeUrl(p.portal_url)!} target="_blank" rel="noopener noreferrer">{p.portal_url}</a> : p.portal_url || "—") },
  { key: "noc_contact", label: "NOC contact", className: "text-xs whitespace-pre-line max-w-[18rem]" },
];

function Providers() {
  const me = useSimMe();
  const list = useQuery<any>({ queryKey: ["sim-providers"], queryFn: () => api("/sim/providers", { params: { limit: 500 } }) });
  const [form, setForm] = useState<any>(null);
  const can = me.can("sim.dcim.manage");
  const refresh = useRefreshSim();
  const fields: FieldSpec[] = [{ k: "name", label: "Name", required: true }, { k: "account", label: "Account number" },
    { k: "portal_url", label: "Portal URL", placeholder: "https://", wide: true }, { k: "noc_contact", label: "NOC contact", type: "textarea" },
    { k: "description", label: "Description", type: "textarea" }];
  return <Card title="Providers" bodyClass="!p-0" right={can && <button type="button" className="btn btn-primary" onClick={() => setForm({})}>Add provider</button>}>
    <DataTable id="sim-providers" rows={list.data?.items} loading={list.isLoading} error={list.error} rowKey={(p: any) => p.id} searchPlaceholder="Filter providers"
      columns={can ? [...PROVIDER_COLS, { key: "edit", label: "Actions", value: () => null,
        render: (p: any) => <button type="button" className="link text-xs" onClick={() => setForm(p)}>Edit</button> }] : PROVIDER_COLS}
      exportName="sim-providers" empty="No providers documented yet." />
    {form && <ObjForm title={form.id ? `Edit ${form.name}` : "Add provider"} path="/sim/providers" obj={form.id ? form : null} fields={fields} wide
      onClose={() => setForm(null)} onSaved={() => { setForm(null); refresh(); }} />}
  </Card>;
}
