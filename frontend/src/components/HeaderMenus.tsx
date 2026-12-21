import { ReactNode, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api } from "../lib/api";
import { Me } from "../lib/context";
import { fmtAgo } from "../lib/format";
import { PRODUCT, Product } from "../lib/products";
import { ThemeToggle } from "../lib/theme";
import { Dropdown, Modal, Sev } from "./ui";
import { ICONS } from "./Sidebar";

const svg = (d: ReactNode) => <svg viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" aria-hidden>{d}</svg>;
const BELL = svg(<><path d="M6 8a6 6 0 1 1 12 0c0 7 3 9 3 9H3s3-2 3-9" /><path d="M10.3 21a1.9 1.9 0 0 0 3.4 0" /></>);
const HELP = svg(<><circle cx="12" cy="12" r="9" /><path d="M9.5 9.2a2.6 2.6 0 0 1 5 .9c0 1.7-2.5 2.3-2.5 3.9M12 17h.01" /></>);
const SEARCH = svg(<><circle cx="11" cy="11" r="7" /><path d="M21 21l-4.3-4.3" /></>);

/** Where each product's open alerts are listed (its own navigation entry). SIM has no alert source. */
export const ALERTS_PAGE: Partial<Record<Product, string>> = { grid: "/alerts?product=grid", nms: "/alerts?product=nms", rum: "/rum/alerts" };

/** Header search trigger: opens the command palette (Ctrl/Cmd + K). */
export function SearchButton({ onOpen }: { onOpen: () => void }) {
  const mac = typeof navigator !== "undefined" && /Mac|iPhone|iPad/.test(navigator.platform);
  return (
    <button type="button" onClick={onOpen} aria-label="Search (Ctrl or Command + K)" aria-keyshortcuts="Control+K Meta+K"
      className="flex items-center gap-2 rounded-md border border-line bg-panel px-2.5 py-1.5 text-[13px] text-subtle hover:border-line-strong hover:text-slate-300 transition-colors md:w-40 xl:w-56 2xl:w-72">
      {SEARCH}<span className="hidden md:inline flex-1 text-left">Search…</span>
      <kbd className="hidden md:inline rounded border border-line px-1 text-2xs text-subtle">{mac ? "⌘" : "Ctrl"} K</kbd>
    </button>
  );
}

/** Notification centre: the product's open alerts (new / investigating), newest first, from /api/alerts. */
export function Notifications({ product }: { product: Product }) {
  const page = ALERTS_PAGE[product];
  const q = useQuery({ queryKey: ["header-alerts", product], queryFn: () => api<any>("/alerts", { params: { status: ["new", "investigating"], size: 6, product } }),
    refetchInterval: 60_000, staleTime: 30_000, enabled: !!page });
  if (!page) return null;
  const n = q.data?.total ?? 0;
  return (
    <Dropdown label={n ? `Notifications, ${n} open alerts` : "Notifications"} width="w-[22rem]" trigger={<>{BELL}
      {n > 0 && <span className="absolute -top-0.5 -right-0.5 rounded-full bg-red-600 text-white text-[9px] font-bold px-1 leading-4 tabular-nums">{n > 99 ? "99+" : n}</span>}</>}>
      {(close) => <>
        <div className="menu-label flex items-center justify-between">Open alerts · {PRODUCT[product].name}<span className="tabular-nums">{n}</span></div>
        {q.isLoading && <div className="px-2 py-3 text-xs text-subtle">Loading…</div>}
        {q.isError && <div className="px-2 py-3 text-xs text-red-400">Could not load alerts: {(q.error as Error).message}</div>}
        {q.data && n === 0 && <div className="px-2 py-4 text-sm text-muted">No open alerts.</div>}
        {(q.data?.items || []).map((a: any) => (
          <Link key={a.id} role="menuitem" to={`${page.split("?")[0]}?${page.includes("product=") ? `product=${product}&` : ""}id=${a.id}`} onClick={close} className="menu-item !items-start">
            <Sev s={a.severity} />
            <span className="min-w-0 flex-1"><span className="block truncate text-slate-200">{a.name}</span>
              <span className="block text-2xs text-subtle">{a.event_count ? `${a.event_count} event${a.event_count === 1 ? "" : "s"} · ` : ""}last {fmtAgo(a.last_seen)}</span></span>
          </Link>))}
        <div className="menu-sep" />
        <Link role="menuitem" to={page} onClick={close} className="menu-item text-xs justify-center text-brand-400">View all alerts</Link>
      </>}
    </Dropdown>
  );
}

const SHORTCUTS: [string, string][] = [["Ctrl / ⌘ K", "Search pages, devices, assets and applications"], ["/", "Open search (outside text fields)"],
  ["↑ ↓ ↵", "Move and open in search results"], ["Esc", "Close a dialog, drawer or menu"]];

/** Help: keyboard shortcuts and the product's own setup guide where one exists. */
export function HelpMenu({ product }: { product: Product }) {
  const [keys, setKeys] = useState(false);
  return (<>
    <Dropdown label="Help" trigger={HELP} width="w-60">
      {(close) => <>
        <div className="menu-label">Help</div>
        <button type="button" role="menuitem" className="menu-item" onClick={() => { close(); setKeys(true); }}>{ICONS.settings}Keyboard shortcuts</button>
        {product === "rum" && <Link role="menuitem" to="/rum/setup" onClick={close} className="menu-item">{ICONS.web}RUM SDK setup guide</Link>}
        {product === "grid" && <Link role="menuitem" to="/log-sources" onClick={close} className="menu-item">{ICONS.logsrc}Connect a log source</Link>}
        <Link role="menuitem" to="/select-product" onClick={close} className="menu-item">{ICONS.dashboard}All workspaces</Link>
      </>}
    </Dropdown>
    {keys && <Modal title="Keyboard shortcuts" onClose={() => setKeys(false)}>
      <table className="tbl"><tbody>{SHORTCUTS.map(([k, d]) => <tr key={k}><td className="whitespace-nowrap"><kbd className="rounded border border-line px-1.5 py-0.5 text-xs">{k}</kbd></td><td>{d}</td></tr>)}</tbody></table>
    </Modal>}
  </>);
}

/** Account menu: who is signed in, preferences, workspace switch, sign out. */
export function ProfileMenu({ me, onLogout }: { me: Me; onLogout: () => void }) {
  const nav = useNavigate();
  const initials = me.username.slice(0, 2).toUpperCase();
  return (
    <Dropdown label={`Account: ${me.username}`} width="w-60" trigger={
      <span className="h-7 w-7 rounded-full bg-brand-500/15 text-brand-400 ring-1 ring-brand-500/25 flex items-center justify-center text-[11px] font-semibold">{initials}</span>}>
      {(close) => <>
        <div className="px-2 py-2">
          <div className="text-[13px] font-medium text-slate-100 truncate">{me.username}</div>
          <div className="text-2xs text-subtle">{me.role} · {me.timezone}</div>
        </div>
        <div className="menu-sep" />
        <div className="flex items-center justify-between gap-2 px-2 py-1.5 text-[13px] text-slate-300">Theme<ThemeToggle compact /></div>
        <div className="menu-sep" />
        <button type="button" role="menuitem" className="menu-item" onClick={() => { close(); nav("/settings"); }}>{ICONS.settings}Preferences &amp; account</button>
        {me.products.length > 1 && <button type="button" role="menuitem" className="menu-item" onClick={() => { close(); nav("/select-product"); }}>{ICONS.dashboard}Switch workspace</button>}
        <div className="menu-sep" />
        <button type="button" role="menuitem" className="menu-item" onClick={() => { close(); onLogout(); }}>{ICONS.logout}Sign out</button>
      </>}
    </Dropdown>
  );
}
