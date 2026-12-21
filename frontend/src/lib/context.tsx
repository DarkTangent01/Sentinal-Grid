import { createContext, ReactNode, useCallback, useContext, useEffect, useLayoutEffect, useMemo, useState } from "react";
import { useQuery, useQueryClient, UseQueryOptions } from "@tanstack/react-query";
import { api, Params } from "./api";

export type RangeKey = "5m" | "15m" | "1h" | "24h" | "7d" | "custom";

interface GlobalFilter {
  range: RangeKey; setRange: (r: RangeKey) => void;
  start: string; end: string; setCustom: (s: string, e: string) => void;
  refreshSec: number; setRefreshSec: (n: number) => void;
  firewallId: string; setFirewallId: (s: string) => void;
  site: string; setSite: (s: string) => void;
  params: Params;
}

const Ctx = createContext<GlobalFilter | null>(null);

/** The global controls a page can depend on. The shell shows a control only while a page on screen uses it. */
export type ScopeField = "range" | "firewall" | "site" | "refresh";
export type ScopeUsage = Record<ScopeField, number>;
const NO_USE: ScopeUsage = { range: 0, firewall: 0, site: 0, refresh: 0 };
const UsageCtx = createContext<{ usage: ScopeUsage; register: (f: ScopeField[]) => () => void }>({ usage: NO_USE, register: () => () => {} });

function load<T>(k: string, d: T): T {
  try { const v = localStorage.getItem(k); return v ? (JSON.parse(v) as T) : d; } catch { return d; }
}
function save(k: string, v: unknown) { try { localStorage.setItem(k, JSON.stringify(v)); } catch { /* ignore */ } }

export function FilterProvider({ children }: { children: ReactNode }) {
  const [range, setRangeS] = useState<RangeKey>(load("siem.range", "24h"));
  const [start, setStart] = useState("");
  const [end, setEnd] = useState("");
  const [refreshSec, setRefreshS] = useState<number>(load("siem.refresh", 0));
  const [firewallId, setFirewallId] = useState("");
  const [site, setSite] = useState("");

  const params = useMemo<Params>(() => {
    const p: Params = {};
    if (range === "custom" && start && end) {
      p.start = new Date(start).toISOString();
      p.end = new Date(end).toISOString();
    } else p.range = range === "custom" ? "24h" : range;
    if (firewallId) p.firewall_id = [firewallId];
    if (site) p.site = [site];
    return p;
  }, [range, start, end, firewallId, site]);

  // memoised: a new object every render re-rendered every page and chart under the provider
  const v = useMemo<GlobalFilter>(() => ({
    range, setRange: (r) => { setRangeS(r); save("siem.range", r); },
    start, end, setCustom: (s, e) => { setStart(s); setEnd(e); setRangeS("custom"); },
    refreshSec, setRefreshSec: (n) => { setRefreshS(n); save("siem.refresh", n); },
    firewallId, setFirewallId, site, setSite, params,
  }), [range, start, end, refreshSec, firewallId, site, params]);
  // which controls the pages on screen read: a separate context, so a change re-renders only the shell
  const [usage, setUsage] = useState<ScopeUsage>(NO_USE);
  const register = useCallback((f: ScopeField[]) => {
    const bump = (d: number) => setUsage((u) => { const n = { ...u }; f.forEach((k) => { n[k] += d; }); return n; });
    bump(1);
    return () => bump(-1);
  }, []);
  const uv = useMemo(() => ({ usage, register }), [usage, register]);
  return <Ctx.Provider value={v}><UsageCtx.Provider value={uv}>{children}</UsageCtx.Provider></Ctx.Provider>;
}

const SCOPE: ScopeField[] = ["range", "firewall", "site"];
const ALL: ScopeField[] = ["range", "firewall", "site", "refresh"];

/** Declares that the calling component reads these controls while it is mounted. */
export function useScopeFields(fields: ScopeField[]) {
  const { register } = useContext(UsageCtx);
  const key = fields.join(",");
  useLayoutEffect(() => register(key.split(",") as ScopeField[]), [register, key]);
}

/** For the shell only: what the pages on screen use. */
export const useScopeUsage = () => useContext(UsageCtx).usage;

/** For the shell only: the controls, without declaring a use. */
export function useGlobalControls() {
  const c = useContext(Ctx);
  if (!c) throw new Error("FilterProvider missing");
  return c;
}

/** The global time range / firewall / site. Pages send `params` with their requests, so by default they declare all
 *  three; pass the fields explicitly when a page also follows auto-refresh (`refreshSec`) or reads fewer. */
export function useGlobal(fields: ScopeField[] = SCOPE) {
  useScopeFields(fields);
  return useGlobalControls();
}

/** Query bound to the global time range / firewall filter, with auto-refresh. */
export function useData<T = any>(path: string, extra?: Params, opts?: Partial<UseQueryOptions<T>>) {
  const g = useGlobal(ALL);
  const params = { ...g.params, ...(extra || {}) };
  return useQuery<T>({
    queryKey: [path, params],
    queryFn: ({ signal }) => api<T>(path, { params, signal }),  // signal: a superseded range/filter aborts the old request
    refetchInterval: g.refreshSec ? g.refreshSec * 1000 : false,
    placeholderData: (prev) => prev,
    ...(opts as object),
  });
}

export interface Me { id: number; username: string; role: "admin" | "analyst"; timezone: string; theme?: "" | "light" | "dark" | "system";
  products: ("grid" | "nms" | "sim" | "rum")[]; default_product?: "grid" | "nms" | "sim" | "rum" | null;
  /** effective NMS and SIM permissions and the server features that add or remove screens (navigation only) */
  permissions?: string[]; features?: Record<string, boolean> }
export const MeCtx = createContext<Me | null>(null);
export const useMe = () => useContext(MeCtx)!;

/** The product on screen (set by the shell from the URL; shared pages keep the product the user came from). */
export const ProductCtx = createContext<"grid" | "nms" | "sim" | "rum">("grid");
export const useProduct = () => useContext(ProductCtx);

/** Time of the newest successful query. Reads the query cache instead of global state, so a query finishing
 *  re-renders only the component that shows this, not the whole app. */
export function useLastUpdated(): number | null {
  const qc = useQueryClient();
  const [t, setT] = useState<number | null>(null);
  useEffect(() => qc.getQueryCache().subscribe((e) => {
    if (e.type === "updated" && e.action.type === "success") setT(e.query.state.dataUpdatedAt);
  }), [qc]);
  return t;
}
