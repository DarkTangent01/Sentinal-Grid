/** Sentinel RUM application management: list and create (/rum/applications), settings, keys, members and source maps
 *  of one application (/rum/applications/:id). Administrators create applications and manage members; application
 *  managers change settings, keys and source maps. Client tokens are shown once. */
import { ReactNode, useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { Card, Empty, Field, Loading, Modal, TableWrap, Tabs } from "../../components/ui";
import { Column, DataTable } from "../../components/DataTable";
import { fmtAgo, fmtBytes } from "../../lib/format";
import { useMe } from "../../lib/context";
import { RumApp, Code, RumHead, useRumApps } from "./common";
import { snippet } from "./model";

const lines = (v: string) => v.split(/[\n,]/).map((x) => x.trim()).filter(Boolean);

function TokenNotice({ token, appKey, onClose }: { token: string; appKey: string; onClose: () => void }) {
  return <Modal title="Client token" onClose={onClose}>
    <div className="space-y-3 text-sm">
      <p>Copy the client token now: Sentinel stores only its hash and cannot show it again. The token is not a secret (browsers receive it);
        it identifies this application and can be rotated or revoked under Keys.</p>
      <Field label="Application key"><Code>{appKey}</Code></Field>
      <Field label="Client token"><Code>{token}</Code></Field>
      <div className="flex justify-end"><button type="button" className="btn btn-primary" onClick={onClose}>I have copied it</button></div>
    </div>
  </Modal>;
}

type AppRow = RumApp & { last_event?: string | null };
/** Monitoring: is the application accepting data (enabled, with at least one allowed origin)? */
const monitoring = (a: AppRow) => (!a.enabled ? "Disabled" : a.allowed_origins.length ? "Accepting data" : "No allowed origin");
/** Collection: has the SDK sent anything in the last 24 h (from /rum/summary)? Unknown while the summary loads. */
const collection = (a: AppRow) => (a.last_event === undefined ? "…" : a.last_event ? "Receiving data" : "No data in 24 h");
const APP_COLUMNS: Column<AppRow>[] = [
  { key: "name", label: "Application", sortable: true, render: (a) => <span className="font-medium">{a.name}</span> },
  { key: "app_key", label: "Identifier", render: (a) => <span className="font-mono text-xs">{a.app_key}</span> },
  { key: "environments", label: "Environments", value: (a) => a.environments.join(", ") || "any", className: "text-xs" },
  { key: "origins", label: "Domains (allowed origins)", value: (a) => a.allowed_origins.join(", "), className: "text-xs",
    render: (a) => a.allowed_origins.length ? a.allowed_origins.join(", ") : <span className="text-amber-300">none: all data refused</span> },
  { key: "monitoring", label: "Monitoring", sortable: true, value: monitoring,
    render: (a) => <span className={`pill ${a.enabled && a.allowed_origins.length ? "text-emerald-400" : "text-amber-300"}`}>{monitoring(a)}</span> },
  { key: "collection", label: "Data collection", sortable: true, value: (a) => a.last_event ?? "",
    render: (a) => <span className="text-xs" title={a.last_event ? `Last event ${a.last_event}` : undefined}>
      <span className={`dot !h-1.5 !w-1.5 mr-1.5 ${a.last_event ? "dot-ok" : "dot-warn"}`} aria-hidden />{collection(a)}{a.last_event ? ` · ${fmtAgo(a.last_event)}` : ""}</span> },
  { key: "installation", label: "Installation", value: (a) => (a.last_event ? "Verified (events received)" : "Not verified"), hidden: true, className: "text-xs" },
  { key: "sample_rate", label: "Sampling", num: true, sortable: true, value: (a) => a.sample_rate, render: (a) => `${Math.round(a.sample_rate * 100)}%` },
  { key: "retention_days", label: "Retention", num: true, sortable: true, render: (a) => `${a.retention_days} days` },
  { key: "role", label: "Your role", className: "text-xs" },
];

export function RumApplications() {
  const me = useMe();
  const nav = useNavigate();
  const qc = useQueryClient();
  const apps = useRumApps();
  // data collection per application (last event in 24 h) from the RUM summary; the list itself is the application registry
  const sum = useQuery({ queryKey: ["rum-summary", "24h"], queryFn: () => api<any>("/rum/summary", { params: { range: "24h" } }), staleTime: 60_000 });
  const lastBy = new Map<number, string | null>((sum.data?.applications || []).map((x: any) => [x.id, x.last_event]));
  const rows = apps.data?.map((a) => ({ ...a, last_event: sum.data ? lastBy.get(a.id) ?? null : undefined }));
  const [form, setForm] = useState({ name: "", origins: "", environments: "production, staging" });
  const [created, setCreated] = useState<any>(null);
  const [err, setErr] = useState("");
  const create = useMutation({
    mutationFn: () => api("/rum/applications", { method: "POST", body: { name: form.name, allowed_origins: lines(form.origins), environments: lines(form.environments) } }),
    onSuccess: (a: any) => { setCreated(a); setErr(""); setForm({ name: "", origins: "", environments: "production, staging" }); qc.invalidateQueries({ queryKey: ["rum-apps"] }); },
    onError: (e) => setErr((e as Error).message),
  });
  return <div className="space-y-4 min-w-0">
    <RumHead title="Applications" sub="Each monitored web application has its own key, allowed origins, environments, sampling, privacy settings, retention and alert thresholds. Data of one application is never shown to accounts that are not its members." />
    <Card bodyClass="!p-0">
      <DataTable id="rum-applications" rows={rows} loading={apps.isLoading} error={apps.error} rowKey={(a) => a.id} exportName="rum-applications"
        onRowClick={(a) => nav(`/rum/applications/${a.id}`)} searchPlaceholder="Search applications" empty="No applications yet." columns={APP_COLUMNS} />
    </Card>
    {me.role === "admin" && <Card title="New application">
      <div className="grid gap-3 md:grid-cols-3">
        <Field label="Name"><input className="input w-full" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="Customer portal" /></Field>
        <Field label="Allowed origins" hint="One per line or comma-separated, e.g. https://shop.example.com or https://*.example.com. Data from other origins is refused.">
          <textarea className="input w-full h-20 font-mono text-xs" value={form.origins} onChange={(e) => setForm({ ...form, origins: e.target.value })} /></Field>
        <Field label="Environments" hint="Names the SDK may send (environment option).">
          <input className="input w-full" value={form.environments} onChange={(e) => setForm({ ...form, environments: e.target.value })} /></Field>
      </div>
      <div className="flex items-center gap-3 mt-3"><button type="button" className="btn btn-primary" disabled={!form.name.trim() || create.isPending} onClick={() => create.mutate()}>Create application</button>
        {err && <span className="text-red-400 text-xs">{err}</span>}</div>
    </Card>}
    {created && <TokenNotice token={created.client_token} appKey={created.app_key} onClose={() => { const id = created.id; setCreated(null); nav(`/rum/applications/${id}?tab=setup`); }} />}
  </div>;
}

const TABS = [{ key: "settings", label: "Settings" }, { key: "privacy", label: "Privacy" }, { key: "alerts", label: "Alert thresholds" },
  { key: "keys", label: "Keys" }, { key: "members", label: "Members" }, { key: "sourcemaps", label: "Source maps" }, { key: "setup", label: "Install" }];

export function RumApplicationDetail() {
  const { id } = useParams();
  const me = useMe();
  const nav = useNavigate();
  const q = useQuery<RumApp>({ queryKey: ["rum-app", id], queryFn: () => api(`/rum/applications/${id}`) });
  const [tab, setTab] = useState(new URLSearchParams(location.search).get("tab") || "settings");
  const a = q.data;
  const manage = a?.role === "admin" || a?.role === "manager";
  const tabs = TABS.filter((t) => (t.key !== "members" || me.role === "admin") && (t.key !== "keys" || manage));
  return <div className="space-y-4 min-w-0">
    <RumHead title={a?.name || "Application"} sub={<><Link className="link" to="/rum/applications">Applications</Link>{a && <> · key <span className="font-mono">{a.app_key}</span> · your role: {a.role}</>}</>}
      right={a && <button type="button" className="btn" onClick={() => nav(`/rum?app=${a.id}`)}>Open dashboard</button>} />
    {(q.isLoading || q.error) && <Loading q={q} />}
    {a && <>
      <Tabs tabs={tabs} value={tab} onChange={setTab} />
      {tab === "settings" && <Settings a={a} manage={manage} />}
      {tab === "privacy" && <Privacy a={a} manage={manage} />}
      {tab === "alerts" && <Thresholds a={a} manage={manage} />}
      {tab === "keys" && manage && <Keys a={a} />}
      {tab === "members" && me.role === "admin" && <Members a={a} />}
      {tab === "sourcemaps" && <SourceMaps a={a} manage={manage} />}
      {tab === "setup" && <Install a={a} />}
    </>}
  </div>;
}

function useSave(a: RumApp) {
  const qc = useQueryClient();
  const [msg, setMsg] = useState("");
  const m = useMutation({ mutationFn: (body: any) => api(`/rum/applications/${a.id}`, { method: "PUT", body }),
    onSuccess: () => { setMsg("Saved."); qc.invalidateQueries({ queryKey: ["rum-app", String(a.id)] }); qc.invalidateQueries({ queryKey: ["rum-apps"] }); },
    onError: (e) => setMsg((e as Error).message) });
  return { save: (body: any) => { setMsg(""); m.mutate(body); }, msg, pending: m.isPending };
}

function SaveRow({ manage, pending, msg, onSave }: { manage: boolean; pending: boolean; msg: string; onSave: () => void }) {
  if (!manage) return <p className="text-xs text-muted">Read only: the application's managers and administrators can change this.</p>;
  return <div className="flex items-center gap-3"><button type="button" className="btn btn-primary" disabled={pending} onClick={onSave}>Save</button>
    {msg && <span className={`text-xs ${msg === "Saved." ? "text-emerald-400" : "text-red-400"}`}>{msg}</span>}</div>;
}

function Settings({ a, manage }: { a: RumApp; manage: boolean }) {
  const me = useMe();
  const nav = useNavigate();
  const qc = useQueryClient();
  const [f, setF] = useState(() => toForm(a));
  useEffect(() => setF(toForm(a)), [a]);
  const { save, msg, pending } = useSave(a);
  const del = useMutation({ mutationFn: (purge: boolean) => api(`/rum/applications/${a.id}`, { method: "DELETE", params: { purge } }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["rum-apps"] }); nav("/rum/applications"); } });
  const [confirm, setConfirm] = useState("");
  const groups = (v: string) => lines(v.replace(/,/g, "\n")).map((l) => { const [pattern, ...name] = l.split("="); return { pattern: pattern.trim(), name: name.join("=").trim() }; });
  return <div className="space-y-4">
    <Card title="Application"><fieldset disabled={!manage} className="grid gap-3 md:grid-cols-2">
      <Field label="Name"><input className="input w-full" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></Field>
      <Field label="Status"><label className="inline-flex items-center gap-2 text-sm mt-1.5"><input type="checkbox" checked={f.enabled} onChange={(e) => setF({ ...f, enabled: e.target.checked })} />
        Accept data</label></Field>
      <Field label="Description" className="md:col-span-2"><input className="input w-full" value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} /></Field>
      <Field label="Allowed origins" hint="Browsers on other origins are refused. Wildcard: https://*.example.com (sub-domains only).">
        <textarea className="input w-full h-24 font-mono text-xs" value={f.origins} onChange={(e) => setF({ ...f, origins: e.target.value })} /></Field>
      <Field label="Environments" hint="One per line; the SDK's environment option must be one of them.">
        <textarea className="input w-full h-24 font-mono text-xs" value={f.environments} onChange={(e) => setF({ ...f, environments: e.target.value })} /></Field>
      <Field label="Session sample rate (%)" hint="Share of sessions recorded. The browser and the server decide the same way from the session id.">
        <input type="number" min={0} max={100} className="input w-32" value={f.sample} onChange={(e) => setF({ ...f, sample: Number(e.target.value) })} /></Field>
      <Field label="Error sample rate (%)" hint="Share of errors kept in recorded sessions.">
        <input type="number" min={0} max={100} className="input w-32" value={f.errSample} onChange={(e) => setF({ ...f, errSample: Number(e.target.value) })} /></Field>
      <Field label="Retention (days)" hint="1 to 400. Applies to data received from now on; older data keeps the retention it was stored with.">
        <input type="number" min={1} max={400} className="input w-32" value={f.retention} onChange={(e) => setF({ ...f, retention: Number(e.target.value) })} /></Field>
      <Field label="Page groups" hint="One per line: /orders/*=Order detail. Paths matching the pattern are reported under the name; otherwise ids are replaced automatically.">
        <textarea className="input w-full h-24 font-mono text-xs" value={f.groups} onChange={(e) => setF({ ...f, groups: e.target.value })} /></Field>
    </fieldset>
      <div className="mt-3"><SaveRow manage={manage} pending={pending} msg={msg} onSave={() => save({ name: f.name, description: f.description, enabled: f.enabled,
        allowed_origins: lines(f.origins), environments: lines(f.environments), sample_rate: f.sample / 100, error_sample_rate: f.errSample / 100,
        retention_days: f.retention, url_groups: groups(f.groups) })} /></div></Card>
    {me.role === "admin" && <Card title="Delete application">
      <p className="text-sm text-muted mb-2">Removes the configuration, keys, members, error groups and source maps. Browser events stay until their retention ends unless you also purge them now.
        This cannot be undone. Type the application name to confirm.</p>
      <div className="flex flex-wrap gap-2 items-center"><input className="input" aria-label="Application name to confirm" value={confirm} onChange={(e) => setConfirm(e.target.value)} placeholder={a.name} />
        <button type="button" className="btn" disabled={confirm !== a.name || del.isPending} onClick={() => del.mutate(false)}>Delete</button>
        <button type="button" className="btn text-red-400" disabled={confirm !== a.name || del.isPending} onClick={() => del.mutate(true)}>Delete and purge events</button>
        {del.error && <span className="text-red-400 text-xs">{(del.error as Error).message}</span>}</div></Card>}
  </div>;
}

function toForm(a: RumApp) {
  return { name: a.name, description: a.description, enabled: a.enabled, origins: a.allowed_origins.join("\n"), environments: a.environments.join("\n"),
    sample: Math.round(a.sample_rate * 100), errSample: Math.round(a.error_sample_rate * 100), retention: a.retention_days,
    groups: a.url_groups.map((g) => `${g.pattern}=${g.name}`).join("\n") };
}

function Privacy({ a, manage }: { a: RumApp; manage: boolean }) {
  const [p, setP] = useState<any>(a.privacy);
  useEffect(() => setP(a.privacy), [a]);
  const { save, msg, pending } = useSave(a);
  const toggle = (k: string, label: ReactNode, hint: ReactNode) => <label className="flex items-start gap-2 text-sm">
    <input type="checkbox" className="mt-1" checked={!!p[k]} onChange={(e) => setP({ ...p, [k]: e.target.checked })} />
    <span><span className="font-medium">{label}</span><span className="block text-xs text-muted">{hint}</span></span></label>;
  return <Card title="Privacy">
    <fieldset disabled={!manage} className="space-y-3 max-w-3xl">
      {toggle("anonymize_ip", "Anonymise client addresses", "IPv4 /24 and IPv6 /48 before geolocation. Addresses are never stored either way.")}
      {toggle("strip_query", "Remove query strings", "From page, referrer and request URLs, except the keys below. Off: keys are kept, values replaced.")}
      {toggle("respect_dnt", "Respect Do Not Track and Global Privacy Control", "Browsers that send DNT: 1 or Sec-GPC: 1 are not recorded.")}
      {toggle("require_consent", "Wait for consent", "The SDK records nothing until the site calls setConsent(true).")}
      {toggle("collect_user_id", "Accept a user identifier", "setUser() sends a SHA-256 hash; the server hashes it again per application. Off: identifiers are discarded.")}
      <Field label="Query keys to keep" hint="Comma-separated, e.g. page, sort. Never keep keys that carry personal data or tokens.">
        <input className="input w-full" value={(p.keep_query_keys || []).join(", ")} onChange={(e) => setP({ ...p, keep_query_keys: lines(e.target.value) })} /></Field>
      <Field label="Extra redaction patterns" hint="Regular expressions; matches in URL paths become :redacted (one per line).">
        <textarea className="input w-full h-20 font-mono text-xs" value={(p.redact_patterns || []).join("\n")} onChange={(e) => setP({ ...p, redact_patterns: e.target.value.split("\n").map((x) => x.trim()).filter(Boolean) })} /></Field>
      <Field label="Geolocation precision"><select className="input" value={p.geo_precision} onChange={(e) => setP({ ...p, geo_precision: e.target.value })}>
        <option value="region">Country and region</option><option value="country">Country only</option><option value="none">None</option></select></Field>
    </fieldset>
    <div className="mt-3"><SaveRow manage={manage} pending={pending} msg={msg} onSave={() => save({ privacy: p })} /></div>
  </Card>;
}

function Thresholds({ a, manage }: { a: RumApp; manage: boolean }) {
  const rules = useQuery<any[]>({ queryKey: ["rum-rules"], queryFn: () => api("/rum/rules"), staleTime: 300_000 });
  const [t, setT] = useState<Record<string, Record<string, number>>>(a.thresholds || {});
  useEffect(() => setT(a.thresholds || {}), [a]);
  const { save, msg, pending } = useSave(a);
  const set = (rule: string, k: string, v: string) => {
    const next = { ...t, [rule]: { ...(t[rule] || {}) } };
    if (v === "") delete next[rule][k]; else next[rule][k] = Number(v);
    if (!Object.keys(next[rule]).length) delete next[rule];
    setT(next);
  };
  return <Card title="Alert thresholds for this application">
    <p className="text-xs text-muted mb-3">Empty fields use the rule's own value (Settings → Alert rules). Alerts are raised per application and environment and resolve themselves when the condition clears.</p>
    {(rules.isLoading || rules.error) && <Loading q={rules} />}
    <fieldset disabled={!manage} className="space-y-3">{(rules.data || []).map((r) => <div key={r.key} className="border-b border-line pb-3">
      <div className="text-sm font-medium">{r.name} <span className="text-2xs text-subtle font-mono">{r.key}</span></div>
      <div className="text-xs text-muted mb-1.5">{r.description}</div>
      <div className="flex flex-wrap gap-3">{Object.entries(r.params).map(([k, def]) => <label key={k} className="text-xs flex flex-col gap-0.5">
        <span className="text-subtle">{k.replace(/_/g, " ")}</span>
        <input type="number" step="any" className="input py-1 w-28" placeholder={String(def)} value={t[r.key]?.[k] ?? ""} onChange={(e) => set(r.key, k, e.target.value)} /></label>)}</div>
    </div>)}</fieldset>
    <div className="mt-3"><SaveRow manage={manage} pending={pending} msg={msg} onSave={() => save({ thresholds: t })} /></div>
  </Card>;
}

function Keys({ a }: { a: RumApp }) {
  const qc = useQueryClient();
  const q = useQuery<any[]>({ queryKey: ["rum-keys", a.id], queryFn: () => api(`/rum/applications/${a.id}/keys`) });
  const [token, setToken] = useState<string | null>(null);
  const [name, setName] = useState("");
  const done = (r: any) => { setToken(r.client_token); qc.invalidateQueries({ queryKey: ["rum-keys", a.id] }); };
  const create = useMutation({ mutationFn: () => api(`/rum/applications/${a.id}/keys`, { method: "POST", body: { name } }), onSuccess: done });
  const rotate = useMutation({ mutationFn: (kid: number) => api(`/rum/applications/${a.id}/keys/${kid}/rotate`, { method: "POST", params: { grace_hours: 24 } }), onSuccess: done });
  const revoke = useMutation({ mutationFn: (kid: number) => api(`/rum/applications/${a.id}/keys/${kid}`, { method: "DELETE" }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["rum-keys", a.id] }) });
  const err = (create.error || rotate.error || revoke.error) as Error | null;
  return <Card title="Client tokens">
    <p className="text-xs text-muted mb-2">Rotating issues a new token and keeps the old one working for 24 hours, so cached pages keep reporting while you deploy the new one. Revoking stops it within a minute.</p>
    {(q.isLoading || q.error) && <Loading q={q} />}
    {q.data && <TableWrap><table className="tbl"><thead><tr><th>Name</th><th>Prefix</th><th>Created</th><th>Last used</th><th>State</th><th></th></tr></thead>
      <tbody>{q.data.map((k) => <tr key={k.id}><td>{k.name || "—"}</td><td className="font-mono text-xs">{k.prefix}…</td><td className="text-xs">{fmtAgo(k.created_at)} by {k.created_by}</td>
        <td className="text-xs">{k.last_used_at ? fmtAgo(k.last_used_at) : "never"}</td>
        <td className="text-xs">{k.active ? (k.revoked_at ? <span className="text-amber-300">expires {fmtAgo(k.revoked_at)}</span> : <span className="text-emerald-300">active</span>) : <span className="text-muted">revoked</span>}</td>
        <td className="flex gap-1">{k.active && !k.revoked_at && <button type="button" className="btn" onClick={() => rotate.mutate(k.id)}>Rotate</button>}
          {k.active && <button type="button" className="btn" onClick={() => { if (confirm(`Revoke token ${k.prefix}…? Browsers using it stop reporting within a minute.`)) revoke.mutate(k.id); }}>Revoke</button>}</td></tr>)}</tbody></table></TableWrap>}
    <div className="flex gap-2 mt-3"><input className="input" placeholder="New token name" aria-label="New token name" value={name} onChange={(e) => setName(e.target.value)} />
      <button type="button" className="btn" onClick={() => create.mutate()}>Create token</button></div>
    {err && <p className="text-red-400 text-xs mt-1">{err.message}</p>}
    {token && <TokenNotice token={token} appKey={a.app_key} onClose={() => setToken(null)} />}
  </Card>;
}

function Members({ a }: { a: RumApp }) {
  const qc = useQueryClient();
  const q = useQuery<any[]>({ queryKey: ["rum-members", a.id], queryFn: () => api(`/rum/applications/${a.id}/members`) });
  const users = useQuery<any[]>({ queryKey: ["users"], queryFn: () => api("/users") });
  const [uid, setUid] = useState("");
  const [role, setRole] = useState("viewer");
  const inv = () => qc.invalidateQueries({ queryKey: ["rum-members", a.id] });
  const set = useMutation({ mutationFn: (b: { user_id: number; role: string }) => api(`/rum/applications/${a.id}/members`, { method: "PUT", body: b }), onSuccess: inv });
  const del = useMutation({ mutationFn: (u: number) => api(`/rum/applications/${a.id}/members/${u}`, { method: "DELETE" }), onSuccess: inv });
  const memberIds = new Set((q.data || []).map((m) => m.user_id));
  return <Card title="Members">
    <p className="text-xs text-muted mb-2">Viewers see the application's data; managers can also change its settings, keys and source maps. Administrators see every application.
      Members also need Sentinel RUM product access (Settings → Users).</p>
    {(q.isLoading || q.error) && <Loading q={q} />}
    {q.data && (q.data.length ? <TableWrap><table className="tbl"><thead><tr><th>User</th><th>Role</th><th>Product access</th><th></th></tr></thead>
      <tbody>{q.data.map((m) => <tr key={m.user_id}><td>{m.username}</td><td><select className="input py-1 text-xs" value={m.role} aria-label={`Role of ${m.username}`}
        onChange={(e) => set.mutate({ user_id: m.user_id, role: e.target.value })}><option value="viewer">viewer</option><option value="manager">manager</option></select></td>
        <td className="text-xs">{m.has_product ? "Sentinel RUM" : <span className="text-amber-300">no Sentinel RUM access</span>}</td>
        <td><button type="button" className="btn" onClick={() => del.mutate(m.user_id)}>Remove</button></td></tr>)}</tbody></table></TableWrap> : <Empty text="No members: only administrators can see this application." />)}
    <div className="flex gap-2 mt-3 flex-wrap"><select className="input" aria-label="User" value={uid} onChange={(e) => setUid(e.target.value)}><option value="">Add a user…</option>
      {(users.data || []).filter((u) => u.role !== "admin" && !memberIds.has(u.id)).map((u) => <option key={u.id} value={u.id}>{u.username}</option>)}</select>
      <select className="input" aria-label="Role" value={role} onChange={(e) => setRole(e.target.value)}><option value="viewer">viewer</option><option value="manager">manager</option></select>
      <button type="button" className="btn" disabled={!uid} onClick={() => { set.mutate({ user_id: Number(uid), role }); setUid(""); }}>Add</button></div>
  </Card>;
}

function SourceMaps({ a, manage }: { a: RumApp; manage: boolean }) {
  const qc = useQueryClient();
  const q = useQuery<any[]>({ queryKey: ["rum-maps", a.id], queryFn: () => api(`/rum/applications/${a.id}/sourcemaps`) });
  const [release, setRelease] = useState("");
  const [fileUrl, setFileUrl] = useState("");
  const [msg, setMsg] = useState("");
  const inv = () => qc.invalidateQueries({ queryKey: ["rum-maps", a.id] });
  const up = useMutation({ mutationFn: (map: string) => api(`/rum/applications/${a.id}/sourcemaps`, { method: "POST", body: { release, file_url: fileUrl, map } }),
    onSuccess: () => { setMsg("Uploaded."); inv(); }, onError: (e) => setMsg((e as Error).message) });
  const del = useMutation({ mutationFn: (mid: number) => api(`/rum/applications/${a.id}/sourcemaps/${mid}`, { method: "DELETE" }), onSuccess: inv });
  const onFile = (f?: File) => { if (!f) return; if (f.size > 8 * 1024 * 1024) { setMsg("Source maps are limited to 8 MB."); return; } f.text().then((t) => up.mutate(t)); };
  return <Card title="Source maps">
    <p className="text-xs text-muted mb-2">Upload the .map file of each minified bundle with the release the SDK reports (release option) and the bundle's path. Stack traces of that
      release then show original files, lines and function names. Maps stay on this server and are never served to browsers. Automate uploads from CI with the API (docs/RUM_SDK_INTEGRATION.md).</p>
    {(q.isLoading || q.error) && <Loading q={q} />}
    {q.data && (q.data.length ? <TableWrap><table className="tbl"><thead><tr><th>Release</th><th>File</th><th className="text-right">Size</th><th>Uploaded</th><th></th></tr></thead>
      <tbody>{q.data.map((m) => <tr key={m.id}><td>{m.release}</td><td className="font-mono text-xs">{m.file_url}</td><td className="text-right tabular-nums">{fmtBytes(m.size)}</td>
        <td className="text-xs">{fmtAgo(m.uploaded_at)} by {m.uploaded_by}</td><td>{manage && <button type="button" className="btn" onClick={() => del.mutate(m.id)}>Delete</button>}</td></tr>)}</tbody></table></TableWrap>
      : <Empty text="No source maps uploaded." />)}
    {manage && <div className="flex gap-2 mt-3 flex-wrap items-center">
      <input className="input" placeholder="Release, e.g. 1.4.0" aria-label="Release" value={release} onChange={(e) => setRelease(e.target.value)} />
      <input className="input w-72" placeholder="Bundle path, e.g. /assets/index-3f9a.js" aria-label="Bundle path" value={fileUrl} onChange={(e) => setFileUrl(e.target.value)} />
      <label className={`btn ${!release || !fileUrl ? "opacity-50 pointer-events-none" : ""}`}>Choose .map file<input type="file" accept=".map,application/json" className="sr-only"
        disabled={!release || !fileUrl} onChange={(e) => onFile(e.target.files?.[0])} /></label>
      {msg && <span className={`text-xs ${msg === "Uploaded." ? "text-emerald-400" : "text-red-400"}`}>{msg}</span>}</div>}
  </Card>;
}

export function Install({ a }: { a: RumApp }) {
  const q = useQuery<any>({ queryKey: ["rum-snippet", a.id], queryFn: () => api(`/rum/applications/${a.id}/snippet`) });
  const d = q.data;
  const origin = d ? new URL(d.endpoint).origin : "";
  return <Card title="Install the SDK">
    {(q.isLoading || q.error) && <Loading q={q} />}
    {d && <div className="space-y-3 text-sm max-w-4xl">
      <p>Add the SDK to every page of the site, as early as possible. Replace <code>&lt;client token&gt;</code> with the token shown when the application or key was created.
        Framework guides (React, Next.js, Vue, Angular, plain JavaScript): docs/RUM_SDK_INTEGRATION.md.</p>
      <Field label="npm / bundler"><Code>{snippet("npm", d.app_key, d.endpoint, d.environment)}</Code></Field>
      <Field label="Script tag (copy rum-sdk/dist/sentinel-rum.min.js to your site; it is not served from here)"><Code>{snippet("script", d.app_key, d.endpoint, d.environment)}</Code></Field>
      <Field label="Content Security Policy" hint="If the site sets a CSP, allow the ingestion endpoint."><Code>{`connect-src 'self' ${origin};`}</Code></Field>
      <p className="text-xs text-muted">Allowed origins for this application: {a.allowed_origins.length ? a.allowed_origins.join(", ") : <span className="text-amber-300">none yet (Settings): every request will be refused</span>}.</p>
    </div>}
  </Card>;
}
