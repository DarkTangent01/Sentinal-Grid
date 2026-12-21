/** Sentinel SIM: Discovery (/sim/discovery) and Reconciliation (/sim/reconciliation). Discovery reads only what Sentinel
 *  NMS already polls from linked devices: no scanning, no new credentials. Every difference from SIM becomes a proposed
 *  change that waits for approval; nothing in SIM changes until someone approves it, and rejected proposals are not
 *  proposed again. */
import { Fragment, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { keepPreviousData, useMutation, useQuery } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { Card, Empty, Field, Kpi, Loading, Pager, TableWrap, Time, useDebounced } from "../../components/ui";
import { ErrorBox, PageHead, useLookups, useMeta, useSimMe } from "./common";
import { ObjForm, FieldSpec, useRefreshSim } from "./forms";
import { showValue } from "./model";

const COLLECT_LABEL: Record<string, string> = { identity: "Identity (serial, firmware, hostname, model)", interfaces: "Interfaces", ip_addresses: "IP addresses",
  vlans: "VLANs", inventory: "Hardware inventory (ENTITY-MIB)", cables: "Cables from LLDP / CDP" };

function RunStats({ s }: { s: any }) {
  if (!s) return <span className="text-subtle">—</span>;
  return <span className="text-xs">{s.devices} device{s.devices === 1 ? "" : "s"} · <b>{s.new}</b> new · {s.kept} unchanged
    {s.superseded ? ` · ${s.superseded} superseded` : ""}{s.not_linked ? ` · ${s.not_linked} not linked to NMS` : ""}{s.no_data ? ` · ${s.no_data} never polled` : ""}</span>;
}

export function SimDiscovery() {
  const me = useSimMe();
  const meta = useMeta();
  const lk = useLookups();
  const refresh = useRefreshSim();
  const src = useQuery<any>({ queryKey: ["sim-disc-sources"], queryFn: () => api("/sim/discovery/sources") });
  const jobs = useQuery<any>({ queryKey: ["sim-disc-jobs"], queryFn: () => api("/sim/discovery/jobs", { params: { limit: 500 } }) });
  const runs = useQuery<any>({ queryKey: ["sim-disc-runs"], queryFn: () => api("/sim/discovery/runs", { params: { limit: 25 } }), refetchInterval: 30_000 });
  const [site, setSite] = useState("");
  const [collect, setCollect] = useState<string[]>([]);
  const [form, setForm] = useState<any>(null);
  const runNow = useMutation({ mutationFn: () => api("/sim/discovery/run", { method: "POST", body: { site_ids: site ? [Number(site)] : [], ...(collect.length ? { collect } : {}) } }), onSuccess: refresh });
  const runJob = useMutation({ mutationFn: (id: number) => api(`/sim/discovery/jobs/${id}/run`, { method: "POST" }), onSuccess: refresh });
  const all: string[] = meta.data?.discovery_collect || [];
  const jobFields: FieldSpec[] = [{ k: "name", label: "Name", required: true },
    { k: "interval_minutes", label: "Run every (minutes)", type: "number", min: 0, max: 10080, hint: "0: run by hand only. At least 15; NMS refreshes inventory hourly." },
    { k: "enabled", label: "Enabled", type: "bool" }, { k: "description", label: "Description", type: "textarea" }];
  const s = src.data;
  return <div className="space-y-4 min-w-0">
    <PageHead title="Discovery" sub="Compares SIM with what Sentinel NMS already collects from linked devices. It does not scan the network or use new credentials; differences go to Reconciliation for approval." />
    {s && <section aria-label="Discovery sources" className="grid gap-2 grid-cols-2 sm:grid-cols-4">
      <Kpi label="SIM devices" value={s.devices.toLocaleString()} />
      <Kpi label="Linked to NMS" value={s.linked.toLocaleString()} sub={`${s.unlinked.length} not linked`} tone={s.unlinked.length ? "warn" : undefined} />
      <Kpi label="Polled by NMS" value={s.polled.toLocaleString()} sub="have data to compare" />
      <Kpi label="Never discovered" value={s.never_discovered.toLocaleString()} />
    </section>}
    <div className="grid gap-4 lg:grid-cols-2">
      {me.can("sim.discovery.run") && <Card title="Discover now">
        <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); runNow.mutate(); }}>
          <Field label="Site"><select className="input w-full" value={site} onChange={(e) => setSite(e.target.value)}><option value="">Every site you can see</option>
            {lk.sites.map((x: any) => <option key={x.id} value={x.id}>{x.name}</option>)}</select></Field>
          <fieldset><legend className="text-xs text-subtle mb-1">Compare (none ticked: everything)</legend>
            <div className="grid sm:grid-cols-2 gap-1 text-sm">{all.map((c) => <label key={c} className="inline-flex items-center gap-2">
              <input type="checkbox" checked={collect.includes(c)} onChange={(e) => setCollect(e.target.checked ? [...collect, c] : collect.filter((x) => x !== c))} />{COLLECT_LABEL[c] || c}</label>)}</div></fieldset>
          <ErrorBox error={runNow.error} />
          {runNow.data && <p className="text-sm">Run finished: <RunStats s={(runNow.data as any).stats} />. <Link className="link" to="/sim/reconciliation">Review differences</Link></p>}
          <button type="submit" className="btn btn-primary" disabled={runNow.isPending}>{runNow.isPending ? "Comparing…" : "Run discovery"}</button>
        </form></Card>}
      {s && s.unlinked.length > 0 && <Card title={`Not linked to NMS (${s.unlinked.length})`}>
        <p className="text-xs text-muted mb-2">Discovery has nothing to read for these devices. Link each to its NMS target from the device page (NMS link).</p>
        <ul className="text-sm columns-2 gap-4">{s.unlinked.slice(0, 40).map((d: any) => <li key={d.id}><Link className="link" to={`/sim/devices/${d.id}`}>{d.name}</Link></li>)}</ul>
        {s.unlinked.length > 40 && <p className="text-xs text-subtle mt-1">…and {s.unlinked.length - 40} more.</p>}
      </Card>}
    </div>
    <Card title="Scheduled jobs" bodyClass="!p-0" right={me.can("sim.discovery.manage") && <button type="button" className="btn btn-primary" onClick={() => setForm({})}>Add job</button>}>
      {(jobs.isLoading || jobs.error) ? <div className="p-3"><Loading q={jobs} /></div> : !jobs.data.items.length ? <div className="p-3"><Empty text="No scheduled jobs. A job compares chosen sites or devices on a schedule; proposals still wait for approval." /></div> :
        <TableWrap><table className="tbl"><thead><tr><th>Job</th><th>Scope</th><th>Schedule</th><th>Last run</th><th>Next run</th><th /></tr></thead>
          <tbody>{jobs.data.items.map((j: any) => <tr key={j.id}><td className="font-medium">{j.name}{!j.enabled && <span className="pill ml-1 text-subtle">disabled</span>}</td>
            <td className="text-xs">{j.site_ids.length ? `${j.site_ids.length} site(s)` : j.device_ids.length ? `${j.device_ids.length} device(s)` : "all devices"} · {j.collect.length === all.length ? "everything" : j.collect.join(", ")}</td>
            <td className="text-xs">{j.interval_minutes ? `every ${j.interval_minutes >= 60 && j.interval_minutes % 60 === 0 ? `${j.interval_minutes / 60} h` : `${j.interval_minutes} min`}` : "by hand"}</td>
            <td className="text-xs">{j.last_run ? <><Time v={j.last_run.finished_at} /> {j.last_run.status !== "done" && <span className="text-red-400">{j.last_run.status}</span>}</> : "never"}</td>
            <td className="text-xs">{j.next_run_at ? <Time v={j.next_run_at} /> : "—"}</td>
            <td className="text-right whitespace-nowrap text-xs space-x-2">{me.can("sim.discovery.run") && !me.data?.site_scope && <button type="button" className="link" disabled={runJob.isPending} onClick={() => runJob.mutate(j.id)}>Run now</button>}
              {me.can("sim.discovery.manage") && <button type="button" className="link" onClick={() => setForm(j)}>Edit</button>}</td></tr>)}</tbody></table></TableWrap>}
      <ErrorBox error={runJob.error} />
    </Card>
    <Card title="Run history" bodyClass="!p-0">
      {(runs.isLoading || runs.error) ? <div className="p-3"><Loading q={runs} /></div> : !runs.data.items.length ? <div className="p-3"><Empty text="Discovery has not run yet." /></div> :
        <TableWrap><table className="tbl"><thead><tr><th>Finished</th><th>Job</th><th>Trigger</th><th>By</th><th>Status</th><th>Result</th></tr></thead>
          <tbody>{runs.data.items.map((r: any) => <tr key={r.id}><td className="text-xs whitespace-nowrap">{r.finished_at ? <Time v={r.finished_at} /> : "running"}</td>
            <td className="text-xs">{r.job || "ad hoc"}</td><td className="text-xs">{r.trigger}</td><td className="text-xs">{r.requested_by || "scheduler"}</td>
            <td className={`text-xs ${r.status === "done" ? "" : "text-red-400"}`}>{r.status}{r.error && <span title={r.error}> ⓘ</span>}</td>
            <td><RunStats s={r.stats} />{r.stats?.new > 0 && <Link className="link text-xs ml-2" to={`/sim/reconciliation?run_id=${r.id}`}>review</Link>}</td></tr>)}</tbody></table></TableWrap>}
    </Card>
    {form && <JobForm job={form.id ? form : null} fields={jobFields} all={all} onClose={() => setForm(null)} onSaved={() => { setForm(null); refresh(); }} />}
  </div>;
}

function JobForm({ job, fields, all, onClose, onSaved }: { job: any; fields: FieldSpec[]; all: string[]; onClose: () => void; onSaved: () => void }) {
  const lk = useLookups();
  const [sites, setSites] = useState<number[]>(job?.site_ids || []);
  const [collect, setCollect] = useState<string[]>(job?.collect || all);
  const changed = !job || JSON.stringify(sites) !== JSON.stringify(job.site_ids) || JSON.stringify(collect) !== JSON.stringify(job.collect);
  return <ObjForm title={job ? `Edit ${job.name}` : "Add discovery job"} path="/sim/discovery/jobs" obj={job} fields={fields} wide
    defaults={{ enabled: true, interval_minutes: 1440 }} extra={changed ? { site_ids: sites, collect } : {}} onClose={onClose} onSaved={onSaved}
    note={<span className="block space-y-2">
      <span className="block">Sites (none ticked: every device linked to NMS):</span>
      <span className="grid sm:grid-cols-3 gap-1">{lk.sites.map((s: any) => <label key={s.id} className="inline-flex items-center gap-2 text-sm">
        <input type="checkbox" checked={sites.includes(s.id)} onChange={(e) => setSites(e.target.checked ? [...sites, s.id] : sites.filter((x) => x !== s.id))} />{s.name}</label>)}</span>
      <span className="block">Compare:</span>
      <span className="grid sm:grid-cols-2 gap-1">{all.map((c) => <label key={c} className="inline-flex items-center gap-2 text-sm">
        <input type="checkbox" checked={collect.includes(c)} onChange={(e) => setCollect(e.target.checked ? [...collect, c] : collect.filter((x) => x !== c))} />{COLLECT_LABEL[c] || c}</label>)}</span>
    </span>} />;
}

// ------------------------------------------------------------------ reconciliation
const TYPE_LABEL: Record<string, string> = { device: "Identity", interface: "Interface", ip_address: "IP address", vlan: "VLAN", inventory_item: "Hardware", cable: "Cable" };
const ACTION_CLS: Record<string, string> = { create: "text-emerald-300", update: "text-amber-300", remove: "text-red-400" };

export function SimReconciliation() {
  const me = useSimMe();
  const [sp, setSp] = useSearchParams();
  const status = sp.get("status") || "pending";
  const type = sp.get("object_type") || "";
  const runId = sp.get("run_id") || "";
  const deviceId = sp.get("device_id") || "";
  const [q, setQ] = useState("");
  const dq = useDebounced(q, 300);
  const [page, setPage] = useState(1);
  const size = 100;
  const [sel, setSel] = useState<number[]>([]);
  const [note, setNote] = useState("");
  const refresh = useRefreshSim();
  const list = useQuery<any>({ queryKey: ["sim-recon", status, type, runId, deviceId, dq, page], placeholderData: keepPreviousData,
    queryFn: () => api("/sim/reconciliation", { params: { status, object_type: type, run_id: runId, device_id: deviceId, q: dq, limit: size, offset: (page - 1) * size } }) });
  const decide = useMutation({ mutationFn: (decision: "approve" | "reject") => api("/sim/reconciliation/decide", { method: "POST", body: { ids: sel, decision, note } }),
    onSuccess: () => { setSel([]); setNote(""); refresh(); } });
  const set = (k: string, v: string) => { const n = new URLSearchParams(sp); if (v) n.set(k, v); else n.delete(k); setSp(n, { replace: true }); setPage(1); setSel([]); };
  const items: any[] = list.data?.items || [];
  const can = me.can("sim.reconcile.approve") && status === "pending";
  const res: any = decide.data;
  // group rows per device for reading; selection works across devices
  const byDevice = items.reduce((m: Record<string, any[]>, c) => ((m[c.device] ||= []).push(c), m), {});
  return <div className="space-y-4 min-w-0">
    <PageHead title="Reconciliation" sub="Differences between SIM and what discovery read from NMS. Approving applies the change to SIM under your name; rejecting keeps SIM as it is and stops the same proposal coming back." />
    {list.data && <section aria-label="Proposal counts" className="grid gap-2 grid-cols-2 sm:grid-cols-4">
      {["pending", "applied", "rejected", "failed"].map((k) => <Kpi key={k} label={k[0].toUpperCase() + k.slice(1)} value={(list.data.by_status[k] || 0).toLocaleString()}
        tone={k === "pending" && list.data.by_status[k] ? "warn" : k === "failed" && list.data.by_status[k] ? "bad" : undefined} onClick={() => set("status", k)} />)}
    </section>}
    <Card bodyClass="!p-0" title={list.data ? `${list.data.total} ${status === "all" ? "" : status} change${list.data.total === 1 ? "" : "s"}` : "Changes"}
      right={<>
        <input className="input" aria-label="Search changes" placeholder="Interface, VLAN, serial…" value={q} onChange={(e) => { setQ(e.target.value); setPage(1); }} />
        <select className="input" aria-label="Status" value={status} onChange={(e) => set("status", e.target.value)}>
          {["pending", "applied", "rejected", "failed", "superseded", "all"].map((s) => <option key={s} value={s}>{s}</option>)}</select>
        <select className="input" aria-label="Kind" value={type} onChange={(e) => set("object_type", e.target.value)}><option value="">All kinds</option>
          {Object.entries(TYPE_LABEL).map(([k, v]) => <option key={k} value={k}>{v}{list.data?.pending_by_type?.[k] ? ` (${list.data.pending_by_type[k]})` : ""}</option>)}</select>
        {runId && <button type="button" className="pill" onClick={() => set("run_id", "")}>run {runId} ✕</button>}
        {deviceId && <button type="button" className="pill" onClick={() => set("device_id", "")}>{items[0]?.device || "one device"} ✕</button>}</>}>
      {can && items.length > 0 && <div className="flex flex-wrap items-end gap-2 p-3 border-b border-line">
        <span className="text-sm">{sel.length} selected</span>
        <button type="button" className="link text-xs" onClick={() => setSel(sel.length === items.length ? [] : items.map((c) => c.id))}>{sel.length === items.length ? "Clear" : `Select all ${items.length} shown`}</button>
        <Field label="Note (optional)" className="ml-auto"><input className="input w-64" maxLength={255} value={note} onChange={(e) => setNote(e.target.value)} /></Field>
        <button type="button" className="btn btn-primary" disabled={!sel.length || decide.isPending} onClick={() => decide.mutate("approve")}>Approve and apply</button>
        <button type="button" className="btn" disabled={!sel.length || decide.isPending} onClick={() => decide.mutate("reject")}>Reject</button>
      </div>}
      <div className="px-3"><ErrorBox error={decide.error} /></div>
      {res && <div className="p-3 text-sm border-b border-line" role="status">{res.applied} applied, {res.rejected} rejected, {res.failed} failed.
        {res.errors.length > 0 && <ul className="list-disc pl-5 text-xs text-red-400 mt-1">{res.errors.slice(0, 10).map((e: string, i: number) => <li key={i}>{e}</li>)}</ul>}</div>}
      {(list.isLoading || list.error) ? <div className="p-3"><Loading q={list} /></div> : !items.length ? <div className="p-3"><Empty text={status === "pending"
        ? <>Nothing waiting for review. <Link className="link" to="/sim/discovery">Run discovery</Link> to compare SIM with NMS.</> : "No changes match."} /></div> :
        <><TableWrap><table className="tbl"><thead><tr>{can && <th className="w-8"><span className="sr-only">Select</span></th>}<th>Kind</th><th>Change</th><th>In SIM</th><th>Observed</th>
          <th>{status === "pending" ? "Proposed" : "Decided"}</th></tr></thead>
          <tbody>{Object.entries(byDevice).map(([dev, rows]) => <Fragment key={dev}>
            <tr><td colSpan={can ? 6 : 5} className="bg-chip text-xs font-medium"><Link className="link" to={`/sim/devices/${(rows as any[])[0].device_id}`}>{dev}</Link>
              <span className="text-subtle font-normal"> · {(rows as any[]).length} change{(rows as any[]).length === 1 ? "" : "s"}</span>
              {can && <button type="button" className="link text-2xs ml-2" onClick={() => { const ids = (rows as any[]).map((c) => c.id); const all = ids.every((i) => sel.includes(i));
                setSel(all ? sel.filter((i) => !ids.includes(i)) : [...new Set([...sel, ...ids])]); }}>select device</button>}</td></tr>
            {(rows as any[]).map((c) => <tr key={c.id}>
              {can && <td><input type="checkbox" aria-label={`Select ${c.summary}`} checked={sel.includes(c.id)} onChange={(e) => setSel(e.target.checked ? [...sel, c.id] : sel.filter((x) => x !== c.id))} /></td>}
              <td className="text-xs whitespace-nowrap">{TYPE_LABEL[c.object_type] || c.object_type} <span className={ACTION_CLS[c.action]}>{c.action}</span></td>
              <td className="text-xs">{c.summary}{c.error && <div className="text-red-400">{c.error}</div>}{c.note && <div className="text-subtle">note: {c.note}</div>}</td>
              <td className="text-xs font-mono">{c.current ? Object.entries(c.current).map(([k, v]) => <div key={k}><span className="text-subtle">{k}</span> {showValue(v)}</div>) : <span className="text-subtle">not in SIM</span>}</td>
              <td className="text-xs font-mono">{c.observed ? Object.entries(c.observed).map(([k, v]) => <div key={k}><span className="text-subtle">{k}</span> {showValue(v)}</div>) : <span className="text-subtle">no longer seen</span>}</td>
              <td className="text-xs whitespace-nowrap">{c.decided_at ? <><Time v={c.decided_at} /> {c.decided_by}</> : <Time v={c.created_at} />}</td></tr>)}
          </Fragment>)}</tbody></table></TableWrap>
          <Pager page={page} size={size} total={list.data.total} onPage={setPage} /></>}
    </Card>
  </div>;
}

