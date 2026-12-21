import { KeyboardEvent, ReactNode, useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api } from "../lib/api";
import { useMe } from "../lib/context";
import { PRODUCT, Product } from "../lib/products";
import { resolveNav } from "../lib/navigation/resolve";
import { Modal, useDebounced } from "./ui";
import { ICONS } from "./Sidebar";

/** Global search (Ctrl/Cmd + K, or "/"): pages of the current product, live results from that product's own list APIs,
 *  direct jumps (Grid: IP / domain / #incident / event query) and recent searches. Every result comes from an API the
 *  page behind it already uses; nothing is suggested that the server did not return. */
export type Hit = { key: string; group: string; label: string; sub?: string; to: string; icon?: string };

const IPV4 = /^(\d{1,3}\.){3}\d{1,3}$/;
const IPV6 = /^[0-9a-f:]+:[0-9a-f:]*$/i;
const DOMAIN = /^(?=.{1,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}\.?$/i;
const RECENT = (p: Product) => `sentinel.search.recent.${p}`;
const MAX_RECENT = 8;

export function recentSearches(p: Product): Hit[] {
  try { const v = JSON.parse(localStorage.getItem(RECENT(p)) || "[]"); return Array.isArray(v) ? v.slice(0, MAX_RECENT) : []; } catch { return []; }
}
function remember(p: Product, h: Hit) {
  try {
    const rest = recentSearches(p).filter((x) => x.to !== h.to);
    localStorage.setItem(RECENT(p), JSON.stringify([{ ...h, group: "Recent" }, ...rest].slice(0, MAX_RECENT)));
  } catch { /* storage unavailable */ }
}

/** Direct jumps for a typed value (Grid only: the entity graph, incidents and event search are Grid pages). */
export function jumps(product: Product, raw: string): Hit[] {
  const q = raw.trim();
  if (!q || product !== "grid") return [];
  const out: Hit[] = [];
  const inc = q.match(/^#?(\d{1,9})$/);
  if (inc && !IPV4.test(q)) out.push({ key: `inc-${inc[1]}`, group: "Go to", label: `Incident #${inc[1]}`, to: `/incidents/${inc[1]}`, icon: "incidents" });
  if (IPV4.test(q) || (IPV6.test(q) && q.includes(":") && !q.includes(" ")))
    out.push({ key: `ip-${q}`, group: "Go to", label: `Investigate IP ${q}`, to: `/graph?kind=ip&value=${encodeURIComponent(q)}`, icon: "graph" });
  const user = q.match(/^user:(\S+)$/i);
  if (user) out.push({ key: `user-${user[1]}`, group: "Go to", label: `Investigate user ${user[1]}`, to: `/graph?kind=user&value=${encodeURIComponent(user[1])}`, icon: "identity" });
  if (DOMAIN.test(q)) out.push({ key: `dom-${q}`, group: "Go to", label: `Investigate domain ${q.toLowerCase()}`, to: `/graph?kind=domain&value=${encodeURIComponent(q.toLowerCase())}`, icon: "web" });
  out.push({ key: `search-${q}`, group: "Go to", label: `Search events for “${q}”`, to: `/search?q=${encodeURIComponent(/[:|]/.test(q) ? q : `"${q.replace(/"/g, "")}"`)}`, icon: "search" });
  return out;
}

/** Live results from the product's own list endpoints (the same ones its pages use). */
async function liveHits(product: Product, q: string): Promise<Hit[]> {
  const take = <T,>(r: PromiseSettledResult<T>): T | null => (r.status === "fulfilled" ? r.value : null);
  if (product === "grid") {
    const [a] = await Promise.allSettled([api<any>("/assets", { params: { q, size: 6 } })]);
    return (take(a)?.items || []).map((x: any) => ({ key: `asset-${x.ip}`, group: "Assets", label: x.hostname || x.ip, sub: [x.ip, x.os, x.last_user].filter(Boolean).join(" · "),
      to: `/graph?kind=ip&value=${encodeURIComponent(x.ip)}`, icon: "assets" }));
  }
  if (product === "nms") {
    const [d] = await Promise.allSettled([api<any>("/devices/interfaces/devices", { params: { q, size: 8 } })]);
    return (take(d)?.items || []).map((x: any) => ({ key: `dev-${x.id}`, group: "Devices", label: x.name, sub: [x.address, x.vendor, x.model, x.site, x.state].filter(Boolean).join(" · "),
      to: `/switches/${x.id}`, icon: "switch" }));
  }
  if (product === "sim") {
    const [d, s, ip] = await Promise.allSettled([api<any>("/sim/devices", { params: { q, limit: 5 } }), api<any>("/sim/sites", { params: { q, limit: 4 } }),
      api<any>("/sim/ip-addresses", { params: { q, limit: 5 } })]);
    return [
      ...(take(d)?.items || []).map((x: any) => ({ key: `sd-${x.id}`, group: "Devices", label: x.name, sub: [x.primary_ip, x.serial].filter(Boolean).join(" · "), to: `/sim/devices/${x.id}`, icon: "switch" })),
      ...(take(s)?.items || []).map((x: any) => ({ key: `ss-${x.id}`, group: "Sites", label: x.name, sub: x.status, to: `/sim/sites/${x.id}`, icon: "geo" })),
      ...(take(ip)?.items || []).map((x: any) => ({ key: `ip-${x.id ?? x.address}`, group: "IP addresses", label: x.address, sub: [x.status, x.dns_name].filter(Boolean).join(" · "),
        to: `/sim/ipam/addresses?q=${encodeURIComponent(x.host || x.address)}`, icon: "explorer" })),
    ];
  }
  const [apps] = await Promise.allSettled([api<any[]>("/rum/applications")]);
  const ql = q.toLowerCase();
  return (take(apps) || []).filter((a: any) => `${a.name} ${a.app_key} ${a.description || ""}`.toLowerCase().includes(ql)).slice(0, 8)
    .map((a: any) => ({ key: `app-${a.id}`, group: "Applications", label: a.name, sub: (a.environments || []).join(", "), to: `/rum/applications/${a.id}`, icon: "web" }));
}

export function CommandPalette({ product, onClose }: { product: Product; onClose: () => void }) {
  const me = useMe();
  const nav = useNavigate();
  const [q, setQ] = useState("");
  const [sel, setSel] = useState(0);
  const dq = useDebounced(q.trim(), 250);
  const live = useQuery({ queryKey: ["palette", product, dq], queryFn: () => liveHits(product, dq), enabled: dq.length >= 2, staleTime: 30_000 });

  const pages = useMemo<Hit[]>(() => resolveNav(product, me).flatMap((g) => g.items.map((it) => ({
    key: `page-${it.to}`, group: "Pages", label: it.label, sub: g.title, to: it.to, icon: it.icon }))), [product, me]);
  const hits = useMemo<Hit[]>(() => {
    const ql = q.trim().toLowerCase();
    if (!ql) return [...recentSearches(product), ...pages.slice(0, 6).map((h) => ({ ...h, group: "Suggested pages" }))];
    const pageHits = pages.filter((h) => `${h.label} ${h.sub}`.toLowerCase().includes(ql)).slice(0, 6);
    return [...jumps(product, q), ...pageHits, ...(dq === q.trim() ? live.data || [] : [])];
  }, [q, dq, pages, live.data, product]);
  useEffect(() => { setSel(0); }, [q]);

  const go = (h: Hit) => { remember(product, h); onClose(); nav(h.to); };
  const onKey = (e: KeyboardEvent) => {
    if (e.key === "ArrowDown") { e.preventDefault(); setSel((s) => Math.min(hits.length - 1, s + 1)); }
    else if (e.key === "ArrowUp") { e.preventDefault(); setSel((s) => Math.max(0, s - 1)); }
    else if (e.key === "Enter" && hits[sel]) { e.preventDefault(); go(hits[sel]); }
  };
  let last = "";
  const rows: ReactNode[] = [];
  hits.forEach((h, i) => {
    if (h.group !== last) { last = h.group; rows.push(<li key={`g-${h.group}`} role="presentation" className="px-2 pt-2.5 pb-1 text-2xs font-semibold uppercase tracking-wider text-subtle">{h.group}</li>); }
    rows.push(<li key={h.key + i} id={`pal-${i}`} role="option" aria-selected={i === sel}
      className={`flex items-center gap-2.5 rounded-md px-2 py-1.5 cursor-pointer ${i === sel ? "bg-brand-500/10 text-slate-100" : "text-slate-300 hover:bg-hover"}`}
      onMouseEnter={() => setSel(i)} onClick={() => go(h)}>
      <span className={i === sel ? "text-brand-400" : "text-subtle"}>{ICONS[h.icon || "search"] ?? ICONS.search}</span>
      <span className="min-w-0 flex-1 truncate">{h.label}{h.sub && <span className="ml-2 text-xs text-subtle">{h.sub}</span>}</span>
      {i === sel && <kbd className="text-2xs text-subtle">↵</kbd>}
    </li>);
  });
  const hint = product === "grid" ? "Pages, assets, IP, domain, user:name, #incident or an event query"
    : product === "nms" ? "Pages and devices (name, IP, vendor, model)" : product === "sim" ? "Pages, devices, sites and IP addresses" : "Pages and applications";

  return (
    <Modal title={`Search ${PRODUCT[product].name}`} onClose={onClose}>
      <input autoFocus className="input w-full !py-2 !text-sm" placeholder={hint} aria-label={hint} value={q} onChange={(e) => setQ(e.target.value)} onKeyDown={onKey}
        role="combobox" aria-expanded aria-controls="palette-list" aria-activedescendant={hits[sel] ? `pal-${sel}` : undefined} />
      <ul id="palette-list" role="listbox" aria-label="Results" className="mt-2 max-h-[55vh] overflow-y-auto">
        {rows}
        {q.trim().length >= 2 && live.isFetching && <li role="presentation" className="px-2 py-2 text-xs text-subtle">Searching…</li>}
        {live.isError && <li role="presentation" className="px-2 py-2 text-xs text-red-400">Live search failed: {(live.error as Error).message}</li>}
        {q.trim() && !live.isFetching && hits.length === 0 && <li role="presentation" className="px-2 py-3 text-sm text-muted">No matches for “{q.trim()}”.</li>}
      </ul>
      <div className="mt-3 flex flex-wrap gap-3 border-t border-line pt-2.5 text-2xs text-subtle">
        <span><kbd>↑</kbd> <kbd>↓</kbd> move</span><span><kbd>↵</kbd> open</span><span><kbd>Esc</kbd> close</span>
        <span className="ml-auto">Ctrl / ⌘ K anywhere</span>
      </div>
    </Modal>
  );
}
