import { ReactNode, Suspense, lazy, useCallback, useEffect, useState } from "react";
import { PageHeaderCtx, PageTitle } from "./ui";
import { Link, useLocation } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../lib/api";
import { RangeKey, useGlobalControls, useScopeUsage, useLastUpdated, useMe } from "../lib/context";
import { fmtTime, fmtTimeShort } from "../lib/format";
import { ThemePref, ThemeToggle, setThemeRemoteSaver, useTheme } from "../lib/theme";
import { Sidebar, useSidebarCollapsed } from "./Sidebar";
import { PRODUCT, Product } from "../lib/products";
import { entryAt } from "../lib/navigation/resolve";
// the palette loads on first use (keeps the shell bundle small)
const CommandPalette = lazy(() => import("./CommandPalette").then((m) => ({ default: m.CommandPalette })));
import { HelpMenu, Notifications, ProfileMenu, SearchButton } from "./HeaderMenus";

const RANGES: [RangeKey, string][] = [["5m", "Last 5 min"], ["15m", "Last 15 min"], ["1h", "Last hour"], ["24h", "Last 24 h"], ["7d", "Last 7 days"], ["custom", "Custom…"]];
const REFRESH = <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
  <path d="M20 11a8 8 0 1 0-2.3 5.7M20 4v7h-7" /></svg>;
const MENU = <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden><path d="M4 6h16M4 12h16M4 18h16" /></svg>;
const FILTER = <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden><path d="M3 5h18l-7 8v6l-4-2v-4z" /></svg>;

/** Product › section › page, from the navigation definition (one source of truth for names). */
function useCrumbs(product: Product): { group: string; label: string; icon?: string; description?: string } | null {
  const loc = useLocation();
  const e = entryAt(product, loc.pathname, loc.search);
  return e ? { group: e.group, label: e.item.label, icon: e.item.icon, description: e.item.description } : null;
}

export function Layout({ children, onLogout, product }: { children: ReactNode; onLogout: () => void; product: Product }) {
  const g = useGlobalControls();
  const use = useScopeUsage();   // the shell shows a control only while a page on screen reads it
  const me = useMe();
  const qc = useQueryClient();
  const [cs, setCs] = useState(g.start);
  const [ce, setCe] = useState(g.end);
  const fws = useQuery({ queryKey: ["firewalls"], queryFn: () => api<any[]>("/firewalls"), staleTime: 60_000 });
  const sys = useQuery({ queryKey: ["system-status"], queryFn: () => api<any>("/system/status"), refetchInterval: 60_000 });
  // synthetic firewall events: a Grid / NMS matter (SIM inventory and RUM browser data are never demo data)
  const demo = (product === "grid" || product === "nms") && sys.data && (sys.data.demo_mode || sys.data.sources_24h?.some((s: any) => s.source === "demo"));
  const sites = Array.from(new Set((fws.data || []).map((f) => f.site).filter(Boolean)));
  const [navOpen, setNavOpen] = useState(false);
  // phones: the scope filters and search sit behind one "Filters" button; from sm up they are always inline
  const [moreOpen, setMoreOpen] = useState(false);
  const loc = useLocation();
  useEffect(() => { setNavOpen(false); setMoreOpen(false); }, [loc.pathname]);
  const scoped = Number(!!g.firewallId) + Number(!!g.site);
  const more = moreOpen ? "flex w-full flex-wrap items-center gap-2 sm:contents" : "hidden sm:contents";
  const [collapsed, setCollapsed] = useSidebarCollapsed();
  const lastIngest = (sys.data?.sources_24h || []).map((x: any) => String(x.last_ingest)).sort().pop() || null;
  const crumbs = useCrumbs(product);
  const scopeBar = use.range + use.firewall + use.site + use.refresh > 0;
  useEffect(() => { document.title = crumbs ? `${crumbs.label} · ${PRODUCT[product].name}` : PRODUCT[product].name; }, [crumbs?.label, product]);
  useThemeSync(me.id, me.theme);
  const [palette, setPalette] = useState(false);
  const openPalette = useCallback(() => setPalette(true), []);
  usePaletteShortcut(openPalette);
  // pages that draw their own PageHeader announce it; the others get the standard header from their navigation entry
  const [ownHeaders, setOwnHeaders] = useState(0);
  const announceHeader = useCallback((d: number) => { setOwnHeaders((n) => n + d); return () => setOwnHeaders((n) => n - d); }, []);

  return (
    <div className="flex h-full min-w-0">
      <a href="#main" className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 btn btn-primary">Skip to content</a>
      {navOpen && <div className="fixed inset-0 z-30 bg-scrim/60 lg:hidden animate-fade-in" onClick={() => setNavOpen(false)} aria-hidden />}
      <Sidebar me={me} product={product} open={navOpen} collapsed={collapsed} setCollapsed={setCollapsed} onLogout={onLogout} lastIngest={lastIngest} />
      <div className="flex-1 flex flex-col min-w-0 h-full">
        {demo && (
          <div role="status" className="bg-amber-500/10 border-b border-amber-500/30 text-amber-300 text-xs px-4 py-1.5 flex items-center gap-2">
            <span className="dot dot-warn shrink-0" aria-hidden /><span>DEMO MODE — synthetic sanitized events from demo firewalls (source = <b>demo</b>) are present. They are not live telemetry.</span>
          </div>
        )}
        <header className="border-b border-line bg-panel2 sticky top-0 z-20">
          <div className="flex items-center gap-2 px-3 sm:px-5 h-12">
            <button type="button" className="btn btn-ghost btn-icon lg:hidden" aria-label="Open navigation" aria-controls="sidebar" aria-expanded={navOpen} onClick={() => setNavOpen(true)}>{MENU}</button>
            <nav aria-label="Breadcrumb" className="min-w-0 flex-1">
              <ol className="flex items-center gap-1.5 text-[13px] min-w-0">
                <li className="hidden sm:flex items-center gap-1.5 text-subtle shrink-0">
                  <Link to={PRODUCT[product].home} className="hover:text-slate-200 transition-colors">{PRODUCT[product].name}</Link>
                  <span aria-hidden>/</span></li>
                {crumbs && <li className="hidden md:flex items-center gap-1.5 text-subtle shrink-0"><span>{crumbs.group}</span><span aria-hidden>/</span></li>}
                <li className="flex items-center gap-2 min-w-0" aria-current="page">
                  <span className="font-semibold text-slate-100 truncate">{crumbs?.label || PRODUCT[product].name}</span></li>
              </ol>
            </nav>
            <LastUpdated />
            {scopeBar && <button type="button" className="btn btn-ghost btn-icon sm:hidden relative" aria-expanded={moreOpen} aria-controls="hdr-scope" aria-label="Filters"
              onClick={() => setMoreOpen(!moreOpen)}>{FILTER}{scoped > 0 && <span className="absolute -top-0.5 -right-0.5 rounded-full bg-solid-brand text-solid-on text-[9px] font-bold px-1 leading-4">{scoped}</span>}</button>}
            <SearchButton onOpen={openPalette} />
            <button type="button" className="btn btn-ghost btn-icon" aria-label="Refresh data" title="Refresh data" onClick={() => qc.invalidateQueries()}>{REFRESH}</button>
            <Notifications product={product} />
            <HelpMenu product={product} />
            <ThemeToggle compact className="hidden sm:flex" />
            <ProfileMenu me={me} onLogout={onLogout} />
          </div>
          {scopeBar && <div id="hdr-scope" className={`${moreOpen ? "flex" : "hidden sm:flex"} flex-wrap items-center gap-2 px-3 sm:px-5 pb-2.5 -mt-0.5`}>
            {use.range > 0 && <select aria-label="Time range" className="input py-1" value={g.range} onChange={(e) => g.setRange(e.target.value as RangeKey)}>
              {RANGES.map(([k, l]) => <option key={k} value={k}>{l}</option>)}
            </select>}
            {use.range > 0 && g.range === "custom" && (
              <>
                <input aria-label="Start" type="datetime-local" className="input py-1" value={cs} onChange={(e) => setCs(e.target.value)} />
                <span className="text-subtle">→</span>
                <input aria-label="End" type="datetime-local" className="input py-1" value={ce} onChange={(e) => setCe(e.target.value)} />
                <button type="button" className="btn" onClick={() => g.setCustom(cs, ce)} disabled={!cs || !ce}>Apply</button>
              </>
            )}
            <div className={more}>
              {use.firewall > 0 && <select aria-label="Firewall" className="input py-1 max-w-[11rem]" value={g.firewallId} onChange={(e) => g.setFirewallId(e.target.value)}>
                <option value="">All firewalls</option>
                {(fws.data || []).map((f) => <option key={f.id} value={f.id}>{f.name}</option>)}
              </select>}
              {use.site > 0 && <select aria-label="Site" className="input py-1 max-w-[11rem]" value={g.site} onChange={(e) => g.setSite(e.target.value)}>
                <option value="">All sites</option>
                {sites.map((s) => <option key={s} value={s}>{s}</option>)}
              </select>}
            </div>
            <span className="flex-1" />
            {use.refresh > 0 && <select aria-label="Auto-refresh" className={`input py-1 ${moreOpen ? "" : "hidden sm:block"}`} value={g.refreshSec} onChange={(e) => g.setRefreshSec(Number(e.target.value))}>
              <option value={0}>Auto-refresh off</option><option value={15}>Every 15 s</option>
              <option value={30}>Every 30 s</option><option value={60}>Every 1 min</option><option value={300}>Every 5 min</option>
            </select>}
          </div>}
        </header>
        {palette && <Suspense fallback={null}><CommandPalette product={product} onClose={() => setPalette(false)} /></Suspense>}
        <main id="main" tabIndex={-1} className="flex-1 overflow-auto p-3 sm:p-5 min-w-0 focus:outline-none">
          {ownHeaders === 0 && crumbs && <div className="mb-4"><PageTitle title={crumbs.label} sub={crumbs.description} /></div>}
          <PageHeaderCtx.Provider value={announceHeader}>{children}</PageHeaderCtx.Provider>
        </main>
      </div>
    </div>
  );
}

/** Keeps the theme choice on the account, so it follows the user across browsers, sessions and both products.
 *  The account's saved choice is applied once per browser session (at sign-in / a new tab); after that the choice in
 *  this browser wins (a reload right after switching must not bring back the older value), and every switch is saved
 *  back to the account. */
const SYNCED = "siem.theme.synced";
function useThemeSync(userId: number, saved: string | undefined) {
  const { pref, setPref } = useTheme();
  useEffect(() => {
    const save = (p: ThemePref) => {
      fetch("/api/auth/me/preferences", { method: "PUT", keepalive: true, credentials: "same-origin",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": decodeURIComponent(document.cookie.match(/(?:^|; )siem_csrf=([^;]+)/)?.[1] || "") },
        body: JSON.stringify({ theme: p }) }).catch(() => { /* kept locally */ });
    };
    setThemeRemoteSaver(save);
    let synced = false;
    try { synced = sessionStorage.getItem(SYNCED) === String(userId); sessionStorage.setItem(SYNCED, String(userId)); } catch { /* ignore */ }
    if (!synced) {
      if (saved === "light" || saved === "dark" || saved === "system") { if (saved !== pref) setPref(saved, { persistRemote: false }); }
      else save(pref);                                  // first time: keep the choice made before it was saved on the account
    } else if (saved !== pref) save(pref);              // a switch whose save did not finish before a reload
    return () => setThemeRemoteSaver(null);
  }, [userId]);  // eslint-disable-line react-hooks/exhaustive-deps
}

/** Own component: it re-renders on every query success without re-rendering the header or the page. */
function LastUpdated() {
  const t = useLastUpdated();
  // compact (time only for today) so the header fits one row at 1366 px; the full timestamp is the tooltip
  return <span className="text-xs text-muted whitespace-nowrap hidden hd:inline tabular-nums" title={t ? `Last data refresh ${fmtTime(new Date(t))}` : undefined}>
    Updated {t ? fmtTimeShort(new Date(t)) : "—"}</span>;
}

/** Ctrl/Cmd + K and "/" open the palette (not while typing in a field, for "/"). */
export function usePaletteShortcut(open: () => void) {
  useEffect(() => {
    const h = (e: globalThis.KeyboardEvent) => {
      const t = e.target as HTMLElement;
      const typing = ["INPUT", "TEXTAREA", "SELECT"].includes(t.tagName) || t.isContentEditable;
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") { e.preventDefault(); open(); }
      else if (e.key === "/" && !typing) { e.preventDefault(); open(); }
    };
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, [open]);
}
