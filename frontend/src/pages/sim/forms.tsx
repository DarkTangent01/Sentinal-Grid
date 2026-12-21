// Sentinel SIM: a typed create / edit / delete form and list hooks shared by the IPAM, DCIM, circuit and discovery pages.
import { ReactNode, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, Params } from "../../lib/api";
import { Field, Modal } from "../../components/ui";
import { ErrorBox } from "./common";
import { formBody, utilTone } from "./model";

export type Opt = [string | number, string];
export interface FieldSpec {
  k: string; label: string; type?: "text" | "number" | "select" | "id" | "bool" | "textarea" | "date"; options?: Opt[];
  required?: boolean; hint?: ReactNode; nullable?: boolean; min?: number; max?: number; step?: number; placeholder?: string; wide?: boolean;
  /** Only on create (e.g. the parent object a child belongs to). */
  createOnly?: boolean;
}

/** All rows of a SIM list endpoint (up to 500), cached under ["sim-list", path, params]. */
export function useList(path: string, params: Params = {}, enabled = true) {
  const q = useQuery<any>({ queryKey: ["sim-list", path, params], queryFn: () => api(path, { params: { limit: 500, ...params } }), staleTime: 30_000, enabled });
  return (q.data?.items || []) as any[];
}

/** Refresh every SIM list and detail after a change. */
export function useRefreshSim() {
  const qc = useQueryClient();
  return () => qc.invalidateQueries({ predicate: (q) => typeof q.queryKey[0] === "string" && (q.queryKey[0] as string).startsWith("sim-") });
}

export const opts = (rows: any[], labelOf: (r: any) => string = (r) => r.name): Opt[] => rows.map((r) => [r.id, labelOf(r)]);
export const vocab = (vals: (string | number)[] | undefined, blank = "—"): Opt[] => (vals || []).map((v) => [v, v === "" ? blank : String(v).replace(/_/g, " ")]);

/** Create (obj null) or edit an object. Edits send only changed fields plus the version for stale-write protection. */
export function ObjForm({ title, path, obj, fields, defaults = {}, extra = {}, onClose, onSaved, canDelete = true, wide, note }: {
  title: string; path: string; obj: any; fields: FieldSpec[]; defaults?: Record<string, any>; extra?: Record<string, any>;
  onClose: () => void; onSaved: (o: any) => void; canDelete?: boolean; wide?: boolean; note?: ReactNode;
}) {
  const shown = fields.filter((f) => !(obj && f.createOnly));
  const init = (f: FieldSpec) => { const v = obj?.[f.k] ?? defaults[f.k]; return f.type === "bool" ? !!v : v === null || v === undefined ? "" : String(v); };
  const [f, setF] = useState<Record<string, any>>(() => Object.fromEntries(shown.map((x) => [x.k, init(x)])));
  const [confirmDel, setConfirmDel] = useState(false);
  const save = useMutation({ mutationFn: () => api(obj ? `${path}/${obj.id}` : path, { method: obj ? "PUT" : "POST",
    body: { ...formBody(shown, f, obj), ...extra, ...(obj ? { version: obj.version } : {}) } }), onSuccess: onSaved });
  const del = useMutation({ mutationFn: () => api(`${path}/${obj.id}`, { method: "DELETE" }), onSuccess: () => onSaved(null) });
  const set = (k: string, v: any) => setF((p) => ({ ...p, [k]: v }));
  return <Modal title={title} onClose={onClose} wide={wide}>
    <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
      {note && <p className="text-xs text-muted">{note}</p>}
      <div className="grid sm:grid-cols-2 gap-3">
        {shown.map((x, i) => x.type === "bool"
          ? <label key={x.k} className="inline-flex items-center gap-2 text-sm sm:mt-5"><input type="checkbox" checked={f[x.k]} onChange={(e) => set(x.k, e.target.checked)} />{x.label}</label>
          : <Field key={x.k} label={x.label + (x.required ? " *" : "")} hint={x.hint} className={x.wide || x.type === "textarea" ? "sm:col-span-2" : ""}>
            {x.type === "select" || x.type === "id"
              ? <select className="input w-full" required={x.required} value={f[x.k]} onChange={(e) => set(x.k, e.target.value)}>
                {(x.type === "id" || x.nullable) && <option value="">{x.required ? "Choose…" : "—"}</option>}
                {(x.options || []).map(([v, t]) => <option key={String(v)} value={String(v)}>{t}</option>)}</select>
              : x.type === "textarea" ? <textarea className="input w-full" rows={3} value={f[x.k]} onChange={(e) => set(x.k, e.target.value)} />
                : <input className="input w-full" autoFocus={i === 0 && !obj} required={x.required} placeholder={x.placeholder}
                  type={x.type === "number" ? "number" : x.type === "date" ? "date" : "text"} min={x.min} max={x.max} step={x.step}
                  value={f[x.k]} onChange={(e) => set(x.k, e.target.value)} />}</Field>)}
      </div>
      <ErrorBox error={save.error || del.error} />
      <div className="flex justify-between gap-2">
        {obj && canDelete ? (confirmDel
          ? <span className="flex items-center gap-2 text-xs">Delete permanently?<button type="button" className="btn btn-danger" disabled={del.isPending} onClick={() => del.mutate()}>Delete</button>
            <button type="button" className="btn" onClick={() => setConfirmDel(false)}>Keep</button></span>
          : <button type="button" className="btn btn-danger" onClick={() => setConfirmDel(true)}>Delete</button>) : <span />}
        <span className="flex gap-2"><button type="button" className="btn" onClick={onClose}>Cancel</button>
          <button type="submit" className="btn btn-primary" disabled={save.isPending}>Save</button></span>
      </div>
    </form>
  </Modal>;
}

/** A utilisation bar with its percentage (amber from 80 %, red from 95 %). */
export function Util({ pct, title }: { pct: number | null | undefined; title?: string }) {
  if (pct === null || pct === undefined) return <span className="text-subtle">—</span>;
  const t = utilTone(pct);
  const cls = t === "bad" ? "bg-red-400" : t === "warn" ? "bg-amber-400" : "bg-[rgb(var(--chart-primary))]";
  return <span className="inline-flex items-center gap-2 min-w-[7rem]" title={title}>
    <span className="flex-1 h-1.5 bg-chip rounded-full overflow-hidden"><span className={`block h-full rounded-full ${cls}`} style={{ width: `${Math.min(100, pct)}%` }} /></span>
    <span className="tabular-nums text-xs w-12 text-right">{pct}%</span></span>;
}
