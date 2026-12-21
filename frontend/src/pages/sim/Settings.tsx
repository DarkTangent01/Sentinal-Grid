/** Sentinel SIM settings (/sim/settings?tab=tags|fields|roles|history): tags, custom fields, SIM roles (administrators)
 *  and the full change history (unscoped accounts with history access). */
import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { STATUS_HEX } from "../../components/Chart";
import { useMe } from "../../lib/context";
import { Card, Empty, Field, Loading, Modal, TableWrap, Tabs } from "../../components/ui";
import { SimpleForm } from "./Catalog";
import { ChangeList, ErrorBox, PageHead, useMeta, useSimMe } from "./common";

export function SimSettings() {
  const [sp, setSp] = useSearchParams();
  const me = useMe();
  const sim = useSimMe();
  const admin = me.role === "admin";
  const tabs = [{ key: "tags", label: "Tags" }, { key: "fields", label: "Custom fields" },
    ...(sim.can("sim.history.view") ? [{ key: "history", label: "Change history" }] : []), ...(admin ? [{ key: "roles", label: "SIM roles" }] : [])];
  const tab = tabs.some((t) => t.key === sp.get("tab")) ? sp.get("tab")! : "tags";
  return <div className="space-y-4 min-w-0">
    <PageHead title="SIM Settings" sub={sim.data ? <>Your SIM roles: {sim.data.roles.length ? sim.data.roles.join(", ") : "none (read-only)"}{sim.data.site_scope ? ` · sites: ${sim.data.site_scope.join(", ")}` : ""}</> : undefined} />
    <Tabs tabs={tabs} value={tab} onChange={(t) => setSp({ tab: t }, { replace: true })} />
    {tab === "tags" && <Tags can={sim.can("sim.catalog.manage")} />}
    {tab === "fields" && <Fields can={sim.can("sim.settings.manage")} />}
    {tab === "history" && <Card title="Change history">{sim.data?.site_scope ? <Empty text="Site-scoped accounts see history on each site and device page." />
      : <ChangeList showObject size={50} />}</Card>}
    {tab === "roles" && admin && <Roles />}
  </div>;
}

function Tags({ can }: { can: boolean }) {
  const qc = useQueryClient();
  const q = useQuery<any>({ queryKey: ["sim-tags"], queryFn: () => api("/sim/tags") });
  const [form, setForm] = useState<any>(null);
  return <Card title="Tags" bodyClass="!p-0" right={can && <button type="button" className="btn btn-primary" onClick={() => setForm({})}>Add tag</button>}>
    {(q.isLoading || q.error) ? <div className="p-3"><Loading q={q} /></div> : !q.data.items.length ? <div className="p-3"><Empty text="No tags yet. Tags label devices and sites for filtering." /></div> :
      <TableWrap><table className="tbl"><thead><tr><th>Tag</th><th>Slug</th><th className="text-right">Used on</th><th>Description</th>{can && <th />}</tr></thead>
        <tbody>{q.data.items.map((t: any) => <tr key={t.id}><td><span className="pill" style={{ boxShadow: `inset 2px 0 0 ${t.color}` }}>{t.name}</span></td>
          <td className="font-mono text-xs">{t.slug}</td><td className="text-right tabular-nums">{t.usage}</td><td className="text-xs">{t.description}</td>
          {can && <td className="text-right"><button type="button" className="link text-xs" onClick={() => setForm(t)}>Edit</button></td>}</tr>)}</tbody></table></TableWrap>}
    {form && <SimpleForm title={form.id ? `Edit tag ${form.name}` : "Add tag"} path="/sim/tags" obj={form.id ? form : null}
      fields={[["name", "Name *"], ["color", "Colour", "color"], ["description", "Description"]]} defaults={{ color: STATUS_HEX.dark.unknown }}
      onClose={() => setForm(null)} onSaved={() => { setForm(null); qc.invalidateQueries({ queryKey: ["sim-tags"] }); }} />}
  </Card>;
}

function Fields({ can }: { can: boolean }) {
  const qc = useQueryClient();
  const meta = useMeta();
  const q = useQuery<any>({ queryKey: ["sim-cf-all"], queryFn: () => api("/sim/custom-fields") });
  const [form, setForm] = useState<any>(null);
  const refresh = () => { qc.invalidateQueries({ queryKey: ["sim-cf-all"] }); qc.invalidateQueries({ queryKey: ["sim-cf"] }); };
  return <Card title="Custom fields" bodyClass="!p-0" right={can && <button type="button" className="btn btn-primary" onClick={() => setForm({})}>Add field</button>}>
    <p className="text-xs text-muted px-3 pt-3">Extra typed attributes on devices and sites. Values are validated on every save.</p>
    {(q.isLoading || q.error) ? <div className="p-3"><Loading q={q} /></div> : !q.data.items.length ? <div className="p-3"><Empty text="No custom fields defined." /></div> :
      <TableWrap><table className="tbl"><thead><tr><th>Object</th><th>Field</th><th>Label</th><th>Type</th><th>Required</th><th>Choices</th>{can && <th />}</tr></thead>
        <tbody>{q.data.items.map((c: any) => <tr key={c.id}><td>{c.object_type}</td><td className="font-mono text-xs">{c.name}</td><td>{c.label}</td><td>{c.type}</td>
          <td>{c.required ? "yes" : "no"}</td><td className="text-xs">{c.choices.join(", ")}</td>
          {can && <td className="text-right"><button type="button" className="link text-xs" onClick={() => setForm(c)}>Edit</button></td>}</tr>)}</tbody></table></TableWrap>}
    {form && <FieldForm def={form.id ? form : null} meta={meta.data} onClose={() => setForm(null)} onSaved={() => { setForm(null); refresh(); }} />}
  </Card>;
}

function FieldForm({ def, meta, onClose, onSaved }: { def: any; meta: any; onClose: () => void; onSaved: () => void }) {
  const [f, setF] = useState({ object_type: def?.object_type || "device", name: def?.name || "", label: def?.label || "", type: def?.type || "text",
    choices: (def?.choices || []).join(", "), required: def?.required || false, description: def?.description || "" });
  const choices = f.choices.split(",").map((x: string) => x.trim()).filter(Boolean);
  const save = useMutation({ mutationFn: () => def
    ? api(`/sim/custom-fields/${def.id}`, { method: "PUT", body: { label: f.label, choices, required: f.required, description: f.description, version: def.version } })
    : api("/sim/custom-fields", { method: "POST", body: { ...f, choices } }), onSuccess: onSaved });
  const del = useMutation({ mutationFn: () => api(`/sim/custom-fields/${def.id}`, { method: "DELETE" }), onSuccess: onSaved });
  return <Modal title={def ? `Edit ${def.object_type}.${def.name}` : "Add custom field"} onClose={onClose}>
    <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
      <div className="grid sm:grid-cols-2 gap-3">
        <Field label="Object"><select className="input w-full" disabled={!!def} value={f.object_type} onChange={(e) => setF({ ...f, object_type: e.target.value })}>
          {(meta?.custom_field_objects || []).map((o: string) => <option key={o} value={o}>{o}</option>)}</select></Field>
        <Field label="Field name *" hint="lower_case, letters, digits and _"><input className="input w-full font-mono" disabled={!!def} required pattern="[a-z][a-z0-9_]{0,63}"
          value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></Field>
        <Field label="Label"><input className="input w-full" maxLength={128} value={f.label} onChange={(e) => setF({ ...f, label: e.target.value })} /></Field>
        <Field label="Type"><select className="input w-full" disabled={!!def} value={f.type} onChange={(e) => setF({ ...f, type: e.target.value })}>
          {(meta?.custom_field_types || []).map((o: string) => <option key={o} value={o}>{o}</option>)}</select></Field>
      </div>
      {f.type === "select" && <Field label="Choices *" hint="Comma separated"><input className="input w-full" value={f.choices} onChange={(e) => setF({ ...f, choices: e.target.value })} /></Field>}
      <label className="inline-flex items-center gap-2 text-sm"><input type="checkbox" checked={f.required} onChange={(e) => setF({ ...f, required: e.target.checked })} />Required
        <span className="text-2xs text-subtle">(only once every existing object has a value)</span></label>
      <Field label="Description"><input className="input w-full" maxLength={255} value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} /></Field>
      <ErrorBox error={save.error || del.error} />
      <div className="flex justify-between gap-2">{def ? <button type="button" className="btn btn-danger" disabled={del.isPending} onClick={() => del.mutate()}>Delete field</button> : <span />}
        <span className="flex gap-2"><button type="button" className="btn" onClick={onClose}>Cancel</button><button type="submit" className="btn btn-primary" disabled={save.isPending}>Save</button></span></div>
    </form>
  </Modal>;
}

function Roles() {
  const qc = useQueryClient();
  const meta = useMeta();
  const users = useQuery<any>({ queryKey: ["sim-users"], queryFn: () => api("/sim/users") });
  const set = useMutation({ mutationFn: ({ id, roles }: { id: number; roles: string[] }) => api(`/sim/users/${id}/roles`, { method: "PUT", body: { roles } }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["sim-users"] }) });
  const roles: any[] = meta.data?.roles || [];
  return <Card title="SIM roles" bodyClass="!p-0">
    <p className="text-xs text-muted px-3 pt-3">Every account with the Sentinel SIM product can read inventory. Roles add write access; administrators are SIM
      administrators. Site scope (set in Settings → Users) limits every role to its sites. Give the product itself under Settings → Users.</p>
    <ul className="px-3 pt-2 text-xs text-muted space-y-0.5">{roles.map((r) => <li key={r.key}><b className="text-slate-200">{r.label}</b>: {r.description}</li>)}</ul>
    <ErrorBox error={set.error} />
    {(users.isLoading || users.error) ? <div className="p-3"><Loading q={users} /></div> :
      <TableWrap><table className="tbl mt-2"><thead><tr><th>User</th><th>SIM product</th>{roles.map((r) => <th key={r.key} className="text-center">{r.label}</th>)}</tr></thead>
        <tbody>{users.data.items.map((u: any) => <tr key={u.id}><td>{u.username}{!u.is_active && <span className="pill text-subtle ml-1">disabled</span>}
          {u.sites.length > 0 && <div className="text-2xs text-subtle">sites: {u.sites.join(", ")}</div>}</td>
          <td className="text-xs">{u.role === "admin" ? "admin" : u.has_sim ? "yes" : <span className="text-amber-300">no</span>}</td>
          {roles.map((r) => <td key={r.key} className="text-center"><input type="checkbox" aria-label={`${u.username}: ${r.label}`} disabled={u.role === "admin" || set.isPending}
            checked={u.role === "admin" ? r.key === "sim_admin" : u.sim_roles.includes(r.key)}
            onChange={(e) => set.mutate({ id: u.id, roles: e.target.checked ? [...u.sim_roles, r.key] : u.sim_roles.filter((x: string) => x !== r.key) })} /></td>)}</tr>)}</tbody></table></TableWrap>}
  </Card>;
}
