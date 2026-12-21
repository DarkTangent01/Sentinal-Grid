// Sentinel SIM: pure helpers (tested in model.test.ts). Vocabularies come from /api/sim/meta; labels live here.

export const STATUS_LABEL: Record<string, string> = {
  planned: "Planned", staged: "Staged", staging: "Staging", active: "Active", offline: "Offline", failed: "Failed", inventory: "Inventory",
  decommissioning: "Decommissioning", decommissioned: "Decommissioned", retired: "Retired",
};
export const LIFECYCLE_LABEL: Record<string, string> = {
  procured: "Procured", deployed: "Deployed", in_service: "In service", end_of_sale: "End of sale", end_of_support: "End of support",
  end_of_life: "End of life", retired: "Retired",
};
/** Status tone: only states that need attention are coloured. */
export function statusTone(s: string): "ok" | "warn" | "bad" | "muted" {
  if (s === "active") return "ok";
  if (s === "offline" || s === "failed") return "bad";
  if (s === "decommissioning" || s === "staged" || s === "staging" || s === "planned") return "warn";
  return "muted";
}
/** NMS-owned monitoring state as reported (SIM never infers availability). */
export const MONITOR_LABEL: Record<string, string> = {
  up: "Up", down: "Down", auth_failed: "Auth failed", unknown: "Unknown", paused: "Paused", not_monitored: "Not monitored",
  error: "API error", auth_error: "Auth error",
};
export function monitorTone(s: string): "ok" | "warn" | "bad" | "muted" {
  if (s === "up") return "ok";
  if (s === "down") return "bad";
  if (s === "auth_failed" || s === "auth_error" || s === "error" || s === "unknown") return "warn";
  return "muted";
}

export const label = (map: Record<string, string>, k?: string | null) => (k ? map[k] || k.replace(/_/g, " ") : "—");

/** "sort" query value for the API from the table's sort state. */
export const sortParam = (s: { key: string; desc: boolean }) => (s.desc ? "-" : "") + s.key;

/** Error text from an ApiError: the import endpoint returns {message, errors[]} as detail. */
export function errorLines(e: unknown): string[] {
  const msg = (e as Error)?.message || String(e || "");
  try {
    const j = JSON.parse(msg);
    if (j && Array.isArray(j.errors)) return [j.message || "Refused", ...j.errors.map(String)];
  } catch { /* plain text */ }
  return [msg];
}

/** Form values → API body: blank strings for nullable ids become null, numbers parse, unchanged fields drop (edit). */
export function diffBody<T extends Record<string, any>>(form: T, original: Partial<T> | null, nullable: string[] = []): Partial<T> {
  const out: Record<string, any> = {};
  for (const [k, v0] of Object.entries(form)) {
    let v: any = v0;
    if (nullable.includes(k) && (v === "" || v === undefined)) v = null;
    if (original && JSON.stringify(original[k] ?? (nullable.includes(k) ? null : "")) === JSON.stringify(v)) continue;
    out[k] = v;
  }
  return out as Partial<T>;
}

/** Build a tree (parent_id) into display order with depth, for regions and locations. Orphans (parent missing) are roots. */
export function treeOrder<T extends { id: number; parent_id: number | null; name: string }>(rows: T[]): (T & { depth: number })[] {
  const ids = new Set(rows.map((r) => r.id));
  const kids = new Map<number | null, T[]>();
  for (const r of rows) {
    const p = r.parent_id !== null && ids.has(r.parent_id) ? r.parent_id : null;
    kids.set(p, [...(kids.get(p) || []), r]);
  }
  const out: (T & { depth: number })[] = [];
  const seen = new Set<number>();
  const walk = (p: number | null, depth: number) => {
    for (const r of [...(kids.get(p) || [])].sort((a, b) => a.name.localeCompare(b.name))) {
      if (seen.has(r.id)) continue;
      seen.add(r.id);
      out.push({ ...r, depth });
      walk(r.id, depth + 1);
    }
  };
  walk(null, 0);
  return out;
}

/** Expand "ethernet1/[1-4]" like the API does, for the component preview. */
export function expandRange(p: string): string[] {
  const m = p.match(/\[(\d+)-(\d+)\]/);
  if (!m) return [p];
  const a = Number(m[1]), b = Number(m[2]);
  if (b < a || b - a >= 512) return [];
  return Array.from({ length: b - a + 1 }, (_, i) => p.slice(0, m.index) + String(a + i) + p.slice((m.index ?? 0) + m[0].length));
}

/** One change-history value for display. */
export function showValue(v: unknown): string {
  if (v === null || v === undefined || v === "") return "—";
  if (Array.isArray(v)) return v.length ? v.join(", ") : "—";
  if (typeof v === "object") return JSON.stringify(v);
  return String(v);
}

type Spec = { k: string; type?: string; nullable?: boolean };
/** ObjForm values → API body. Numbers and ids parse ("" → null), selects whose blank means "none" become null,
 *  booleans pass through; on edit (orig given) unchanged fields are dropped. */
export function formBody(specs: Spec[], f: Record<string, any>, orig: Record<string, any> | null): Record<string, any> {
  const out: Record<string, any> = {};
  for (const s of specs) {
    let v = f[s.k];
    if (s.type === "number" || s.type === "id") v = v === "" || v === undefined ? null : Number(v);
    else if (s.type === "select" && s.nullable && v === "") v = null;
    else if (s.type === "select" && v !== "" && /^\d+$/.test(String(v)) && typeof orig?.[s.k] === "number") v = Number(v);
    if (orig) {
      const o = orig[s.k] ?? (s.type === "bool" ? false : (s.type === "number" || s.type === "id" || s.nullable) ? null : "");
      if (JSON.stringify(o) === JSON.stringify(v)) continue;
    }
    if (!orig && v === null) continue;
    out[s.k] = v;
  }
  return out;
}

/** How a topology link is drawn and named. Documented and confirmed links are solid; links only seen by LLDP/CDP are
 *  dashed; links guessed from MAC learning are dotted and faint. */
export const LINK_KIND: Record<string, { label: string; tone: "primary" | "ok" | "warn" | "muted"; line: "solid" | "dashed" | "dotted"; help: string }> = {
  confirmed: { label: "Documented and seen", tone: "ok", line: "solid", help: "A cable in SIM that LLDP/CDP also reports" },
  documented: { label: "Documented only", tone: "primary", line: "solid", help: "A cable in SIM that neighbour discovery does not report (yet)" },
  discovered: { label: "Discovered, not documented", tone: "warn", line: "dashed", help: "LLDP/CDP neighbours with no cable in SIM" },
  inferred: { label: "Inferred", tone: "muted", line: "dotted", help: "A device MAC learned on another device's port, with no neighbour or cable" },
};

/** Utilisation thresholds used by every SIM utilisation bar and report. */
export const utilTone = (pct: number | null | undefined): "ok" | "warn" | "bad" | "muted" =>
  pct === null || pct === undefined ? "muted" : pct >= 95 ? "bad" : pct >= 80 ? "warn" : "ok";

/** Rack units top-down (U42 … U1) or bottom-up when desc_units (U1 at the top). */
export function rackUnits(height: number, descUnits: boolean): number[] {
  const u = Array.from({ length: height }, (_, i) => i + 1);
  return descUnits ? u : u.reverse();
}
