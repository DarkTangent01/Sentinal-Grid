/** Sentinel SIM: Reports (/sim/reports) with CSV export and print-to-PDF, and CSV import (/sim/reports?tab=import).
 *  Imports validate every row first and create nothing unless all rows are valid; existing objects are never changed. */
import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { useMutation, useQuery } from "@tanstack/react-query";
import { api, downloadUrl } from "../../lib/api";
import { Card, Empty, Field, Loading, TableWrap, Tabs } from "../../components/ui";
import { ErrorBox, PageHead, useLookups, useSimMe } from "./common";
import { useRefreshSim } from "./forms";

export function SimReports() {
  const [sp, setSp] = useSearchParams();
  const tab = sp.get("tab") || "reports";
  return <div className="space-y-4 min-w-0">
    <PageHead title="Reports" sub="Inventory, lifecycle, capacity and data-quality reports from SIM records. Export as CSV, or print to PDF from the browser." />
    <div className="print:hidden"><Tabs tabs={[{ key: "reports", label: "Reports" }, { key: "import", label: "CSV import" }]} value={tab} onChange={(t) => setSp({ tab: t }, { replace: true })} /></div>
    {tab === "reports" ? <Reports /> : <Import />}
  </div>;
}

function Reports() {
  const lk = useLookups();
  const [sp, setSp] = useSearchParams();
  const key = sp.get("report") || "";
  const [site, setSite] = useState("");
  const [threshold, setThreshold] = useState("0");
  const cat = useQuery<any>({ queryKey: ["sim-reports"], queryFn: () => api("/sim/reports"), staleTime: 10 * 60_000 });
  const params = { site_id: site, threshold: key === "ip_utilisation" ? threshold : undefined };
  const rep = useQuery<any>({ queryKey: ["sim-report", key, site, threshold], enabled: !!key, queryFn: () => api(`/sim/reports/${key}`, { params }) });
  const pick = (k: string) => setSp({ report: k }, { replace: true });
  return <div className="grid gap-4 lg:grid-cols-[18rem_1fr] items-start">
    <Card title="Reports" className="print:hidden">{(cat.isLoading || cat.error) ? <Loading q={cat} /> :
      <ul className="space-y-1">{cat.data.items.map((r: any) => <li key={r.key}>
        <button type="button" aria-current={key === r.key} className={`w-full text-left rounded px-2 py-1.5 ${key === r.key ? "bg-chip" : "hover:bg-chip"}`} onClick={() => pick(r.key)}>
          <span className="block text-sm font-medium">{r.title}</span><span className="block text-2xs text-muted">{r.description}</span></button></li>)}</ul>}</Card>
    {!key ? <Card><Empty text="Choose a report." /></Card> : <Card title={rep.data?.title || "Report"} right={<span className="flex flex-wrap items-center gap-2 print:hidden">
      <select className="input" aria-label="Site" value={site} onChange={(e) => setSite(e.target.value)}><option value="">All sites</option>
        {lk.sites.map((s: any) => <option key={s.id} value={s.id}>{s.name}</option>)}</select>
      {key === "ip_utilisation" && <select className="input" aria-label="At least" value={threshold} onChange={(e) => setThreshold(e.target.value)}>
        {[0, 50, 80, 90, 95].map((t) => <option key={t} value={t}>{t ? `≥ ${t}% used` : "any utilisation"}</option>)}</select>}
      <a className="btn" href={downloadUrl(`/sim/reports/${key}`, { ...params, format: "csv" })}>Export CSV</a>
      <button type="button" className="btn" onClick={() => window.print()}>Print / PDF</button></span>}>
      {(rep.isLoading || rep.error) ? <Loading q={rep} /> : <>
        <p className="text-xs text-muted mb-2">{rep.data.description} {rep.data.total.toLocaleString()} row{rep.data.total === 1 ? "" : "s"}{rep.data.total > rep.data.rows.length ? `, first ${rep.data.rows.length} shown (the CSV has all)` : ""}.
          Generated {new Date(rep.data.generated_at).toLocaleString()}.</p>
        {!rep.data.rows.length ? <Empty text="Nothing to report." /> :
          <TableWrap><table className="tbl"><thead><tr>{rep.data.columns.map((c: any) => <th key={c.key}>{c.label}</th>)}</tr></thead>
            <tbody>{rep.data.rows.map((r: any, i: number) => <tr key={i}>{rep.data.columns.map((c: any) => <td key={c.key}
              className={typeof r[c.key] === "number" ? "tabular-nums text-right" : "text-xs"}>{r[c.key] === "" || r[c.key] === null || r[c.key] === undefined ? "—" : String(r[c.key])}</td>)}</tr>)}</tbody></table></TableWrap>}
      </>}
    </Card>}
  </div>;
}

const KIND_LABEL: Record<string, string> = { devices: "Devices", prefixes: "Prefixes", ip_addresses: "IP addresses", vlans: "VLANs" };
const EXAMPLE: Record<string, string> = {
  devices: "name,site,role,manufacturer,model,serial,primary_ip\ncore-sw-01,HQ,Core Switch,Cisco,C9500-48Y4C,FDO1234ABCD,10.0.0.2",
  prefixes: "prefix,vrf,site,vlan,status,description\n10.20.0.0/16,,,,container,HQ supernet\n10.20.10.0/24,,HQ,10,active,Users",
  ip_addresses: "address,device,interface,status,dns_name\n10.20.10.1/24,core-sw-01,Vlan10,active,gw-users.hq",
  vlans: "vid,name,site,group,status\n10,Users,HQ,,active\n20,Voice,HQ,,active",
};

function Import() {
  const me = useSimMe();
  const refresh = useRefreshSim();
  const tpl = useQuery<any>({ queryKey: ["sim-import-templates"], queryFn: () => api("/sim/import/templates"), staleTime: 10 * 60_000 });
  const [kind, setKind] = useState("devices");
  const [text, setText] = useState("");
  const [createTypes, setCreateTypes] = useState(false);
  const run = useMutation({ mutationFn: (dry: boolean) => api(`/sim/import/${kind}`, { method: "POST", body: { csv: text, dry_run: dry, create_missing_types: createTypes } }),
    onSuccess: (r: any) => { if (!r.dry_run) refresh(); } });
  const t = tpl.data?.[kind];
  const allowed = t && me.can(t.permission);
  const res: any = run.data;
  const onFile = (f: File | undefined) => { if (f) f.text().then((s) => { setText(s); run.reset(); }); };
  return <Card title="CSV import">
    {(tpl.isLoading || tpl.error) ? <Loading q={tpl} /> : <div className="space-y-3">
      <div className="grid sm:grid-cols-[14rem_1fr] gap-3">
        <Field label="Import"><select className="input w-full" value={kind} onChange={(e) => { setKind(e.target.value); run.reset(); }}>
          {Object.keys(tpl.data).map((k) => <option key={k} value={k}>{KIND_LABEL[k] || k}</option>)}</select></Field>
        <div className="text-xs text-muted space-y-1 sm:pt-5">
          <div>Required columns: <span className="font-mono">{t.required.join(", ")}</span></div>
          <div>Optional: <span className="font-mono">{t.optional.join(", ")}</span></div>
          <div>Names (site, role, VRF…) are matched without regard to case. Nothing is created unless every row is valid; existing objects are never changed.</div>
        </div>
      </div>
      {!allowed ? <Empty text={`Your SIM role cannot import ${(KIND_LABEL[kind] || kind).toLowerCase()} (needs ${t.permission}).`} /> : <>
        <Field label="CSV file or text"><input type="file" accept=".csv,text/csv" className="text-sm" onChange={(e) => onFile(e.target.files?.[0])} /></Field>
        <textarea className="input w-full font-mono text-xs" rows={10} aria-label="CSV text" placeholder={EXAMPLE[kind]} value={text} onChange={(e) => { setText(e.target.value); run.reset(); }} />
        {kind === "devices" && <label className="inline-flex items-center gap-2 text-sm"><input type="checkbox" checked={createTypes} onChange={(e) => setCreateTypes(e.target.checked)} />
          Create device types that are not in the catalogue yet (manufacturers must exist)</label>}
        <ErrorBox error={run.error} />
        {res && <p className="text-sm" role="status">{res.dry_run ? `All ${res.valid} rows are valid. Nothing has been imported yet.` : `Imported ${res.created} ${(KIND_LABEL[kind] || kind).toLowerCase()}.`}</p>}
        <div className="flex gap-2">
          <button type="button" className="btn" disabled={!text.trim() || run.isPending} onClick={() => run.mutate(true)}>Validate</button>
          <button type="button" className="btn btn-primary" disabled={!text.trim() || run.isPending || !(res?.dry_run)} title={res?.dry_run ? undefined : "Validate first"}
            onClick={() => run.mutate(false)}>Import {res?.dry_run ? `${res.valid} rows` : ""}</button>
        </div></>}
    </div>}
  </Card>;
}
