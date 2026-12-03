/** Interface monitoring page state and display helpers (unit-tested in interfaces.test.ts).
 *  Device mode = one device id in the URL (`device`); global mode = none. Every filter goes to the API, which filters,
 *  sorts and pages in the database; nothing here filters rows. A counter the device did not report stays null and is
 *  shown as "—", never as 0. */

export const PAGE_SIZE = 50;

export const QUICK: [string, string][] = [["", "All"], ["down", "Down"], ["admin_down", "Admin down"], ["attention", "Errors or high utilisation"],
  ["errors", "Errors"], ["discards", "Discards"], ["high_util", "High utilisation"], ["no_data", "No data"], ["changed", "Changed in 24 h"],
  ["unmonitored", "Alerts off"]];

export const KINDS: [string, string][] = [["", "All interface types"], ["physical", "Physical"], ["lag", "Port-channel / LAG"], ["svi", "VLAN interface"],
  ["virtual", "Other logical"]];

export const OPER: [string, string][] = [["", "Any state"], ["up", "Operationally up"], ["down", "Not up"]];

/** URL keys that describe the interface list (the selected device is kept apart: switching it clears the page only). */
const FILTER_KEYS = ["q", "quick", "kind", "oper", "vendor", "type"] as const;

export interface IfaceQuery {
  device_id?: number; q?: string; quick?: string; kind?: string; oper?: string; vendor?: string; device_type?: string;
  sort: string; desc: boolean; limit: number; offset: number;
}

/** API parameters from the URL. A non-numeric or non-positive device id means global mode (never "device 0"). */
export function ifaceQuery(sp: URLSearchParams, q: string): IfaceQuery {
  const dev = Number(sp.get("device"));
  const device = Number.isInteger(dev) && dev > 0 ? dev : undefined;
  const page = Math.max(1, Number(sp.get("page")) || 1);
  const sort = sp.get("sort") || (device ? "ifindex" : "util");
  const desc = sp.has("desc") ? sp.get("desc") === "1" : !device;     // device: ifIndex order; global: busiest first
  const v = (k: string) => sp.get(k) || undefined;
  return { device_id: device, q: q || undefined, quick: v("quick"), kind: v("kind"), oper: v("oper"), vendor: device ? undefined : v("vendor"),
    device_type: device ? undefined : v("type"), sort, desc, limit: PAGE_SIZE, offset: (page - 1) * PAGE_SIZE };
}

/** Switching to another device (or back to global) keeps the interface filters but starts at page 1 and closes the
 *  open interface, so nothing from the previous device stays on screen. */
export function selectDevice(sp: URLSearchParams, id: number | null): URLSearchParams {
  const n = new URLSearchParams();
  for (const k of FILTER_KEYS) { const v = sp.get(k); if (v && !(id && (k === "vendor" || k === "type"))) n.set(k, v); }
  if (id) n.set("device", String(id));
  return n;
}

export function hasFilters(sp: URLSearchParams): boolean {
  return FILTER_KEYS.some((k) => !!sp.get(k));
}

/** Sum of the reported values; null when none of them was reported. */
export function sumKnown(...vals: (number | null | undefined)[]): number | null {
  const known = vals.filter((v): v is number => v != null && isFinite(v));
  return known.length ? known.reduce((a, b) => a + b, 0) : null;
}

export function fmtCount(v: number | null | undefined): string {
  return v == null || !isFinite(v) ? "—" : v.toLocaleString();
}

/** "3 / —": inbound and outbound counters, each unknown on its own. */
export function inOut(a: number | null | undefined, b: number | null | undefined): string {
  return `${fmtCount(a)} / ${fmtCount(b)}`;
}

/** A sample is stale when older than three poll intervals (at least 3 minutes). */
export function isStale(at: string | null | undefined, intervalSeconds: number | null | undefined, now = Date.now()): boolean {
  if (!at) return true;
  return now - Date.parse(at) > 3 * Math.max(60, intervalSeconds || 60) * 1000;
}

export function deviceLabel(d: { name?: string; address?: string } | null | undefined): string {
  if (!d) return "";
  return d.address && d.address !== d.name ? `${d.name} (${d.address})` : d.name || "";
}

export const STATE_TONE: Record<string, string> = { up: "bg-emerald-400", down: "bg-red-400", auth_failed: "bg-amber-400", unknown: "bg-slate-500" };
