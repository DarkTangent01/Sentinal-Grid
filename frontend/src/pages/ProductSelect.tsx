import { KeyboardEvent, useEffect, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { useNavigate } from "react-router-dom";
import { api } from "../lib/api";
import { Me } from "../lib/context";
import { PRODUCT, Product, lastPathOf, rememberProduct } from "../lib/products";
import { AUTH, AuthShell, Spinner } from "../components/AuthShell";
import { MARK_COLOR, SentinelLogo, SentinelTile } from "../components/Brand";
import { ThemeToggle } from "../lib/theme";

const ARROW = <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden><path d="M5 12h14M13 6l6 6-6 6" /></svg>;

export function ProductSelect({ me, onMeChange, onLogout }: { me: Me; onMeChange: () => Promise<void> | void; onLogout: () => void }) {
  useEffect(() => { document.title = "Choose a workspace · Sentinel"; }, []);
  const nav = useNavigate();
  const [remember, setRemember] = useState(!!me.default_product);
  const [busy, setBusy] = useState<Product | null>(null);
  const [err, setErr] = useState("");
  const refs = useRef<(HTMLButtonElement | null)[]>([]);
  const products = me.products;

  const open = async (p: Product) => {
    setErr("");
    setBusy(p);
    try {
      const want = remember ? p : "none";
      if ((me.default_product || "none") !== want) {
        await api("/auth/me/preferences", { method: "PUT", body: { default_product: want } });
        await onMeChange();
      }
      rememberProduct(p);
      nav(lastPathOf(p));
    } catch (e) {
      setErr((e as Error).message || "Could not open the product.");
      setBusy(null);
    }
  };
  const onKey = (e: KeyboardEvent, i: number) => {
    const d = e.key === "ArrowRight" || e.key === "ArrowDown" ? 1 : e.key === "ArrowLeft" || e.key === "ArrowUp" ? -1 : 0;
    if (d) { e.preventDefault(); refs.current[(i + d + products.length) % products.length]?.focus(); }
  };

  return (
    <AuthShell header={
      <header className="relative flex items-center gap-3 px-5 sm:px-8 h-16">
        <SentinelLogo size={26} />
        <span className="flex-1" />
        <span className={`text-xs ${AUTH.muted} hidden sm:inline`}>Signed in as <b className="text-slate-100 font-medium">{me.username}</b></span>
        <ThemeToggle compact />
        <button type="button" onClick={onLogout} className={AUTH.ghost}>Sign out</button>
      </header>}>
      <main className="mx-auto max-w-7xl px-5 sm:px-8 pt-8 sm:pt-12 pb-16">
        <div className="mb-8">
          <h1 className="text-[22px] font-semibold tracking-tight text-slate-100">Choose a workspace</h1>
          <p className="mt-1 text-[13px] text-subtle">All products share your sign-in. Switch at any time from the sidebar without signing out.</p>
        </div>
        <div role="list" className={`grid gap-4 sm:grid-cols-2 ${products.length > 2 ? "xl:grid-cols-4" : "max-w-3xl"}`}>
          {products.map((p, i) => {
            const P = PRODUCT[p];
            return (
              <div role="listitem" key={p} className="h-full">
                <button type="button" ref={(el) => { refs.current[i] = el; }} autoFocus={i === 0} onKeyDown={(e) => onKey(e, i)} onClick={() => open(p)} disabled={!!busy}
                  aria-label={`Open ${P.name}: ${P.kind}`} aria-describedby={`desc-${p}`}
                  className="group w-full h-full text-left rounded-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[rgb(var(--focus))] disabled:cursor-wait">
                  <div className={`h-full flex flex-col ${AUTH.card} p-5 transition-[border-color,box-shadow] duration-150 group-hover:border-line-strong group-hover:shadow-pop
                    ${busy === p ? "opacity-80" : ""}`} style={{ borderTop: `3px solid ${MARK_COLOR[p]}` }}>
                    <div className="flex items-center gap-3">
                      <SentinelTile size={40} tone={p} />
                      <div className="min-w-0 flex-1">
                        <div className="text-[16px] font-semibold tracking-tight text-slate-100">{P.name}</div>
                        <div className="text-xs text-subtle truncate">{P.kind}</div>
                      </div>
                      {me.default_product === p && <span className="pill text-muted shrink-0">Default</span>}
                    </div>
                    <p id={`desc-${p}`} className="mt-3 text-[13px] leading-relaxed text-muted">{P.tagline}</p>
                    <ul className="mt-3 space-y-1 text-xs text-muted flex-1" aria-label={`${P.name} capabilities`}>
                      {P.features.slice(0, 4).map((f) => <li key={f} className="flex gap-2"><span className="text-brand-400" aria-hidden>•</span><span>{f}</span></li>)}
                    </ul>
                    <div className="mt-4 pt-3 border-t border-line flex items-center gap-2">
                      <ProductStatus product={p} />
                      <span className="ml-auto inline-flex items-center gap-1.5 rounded-md bg-solid-brand group-hover:bg-solid-brand-hover px-3 py-1.5 text-[13px] font-semibold text-solid-on transition-colors">
                        {busy === p ? <><Spinner />Opening…</> : <>Open workspace{ARROW}</>}</span>
                    </div>
                  </div>
                </button>
              </div>
            );
          })}
        </div>
        <div className="mt-8 flex flex-col items-center gap-2">
          <label className="inline-flex items-center gap-2 text-[13px] text-muted cursor-pointer select-none">
            <input type="checkbox" className="h-4 w-4 accent-[rgb(var(--solid-brand))]" checked={remember} onChange={(e) => setRemember(e.target.checked)} />
            Remember this workspace and open it directly next time
          </label>
          <p className={`text-xs ${AUTH.subtle}`}>You can change this later in Settings → Preferences.</p>
          {err && <div role="alert" className="mt-2 rounded-lg border border-red-500/40 bg-transparent px-3 py-2 text-sm text-red-300">{err}</div>}
        </div>
      </main>
    </AuthShell>
  );
}

export function NoAccess({ me, onLogout }: { me: Me; onLogout: () => void }) {
  useEffect(() => { document.title = "No access · Sentinel"; }, []);
  return (
    <AuthShell>
      <div className="min-h-screen flex items-center justify-center p-6">
        <div role="alert" className={`max-w-md text-center ${AUTH.card} p-8`}>
          <div className="mx-auto mb-4 flex justify-center"><SentinelTile size={48} /></div>
          <h1 className="text-lg font-semibold text-slate-100">No product access yet</h1>
          <p className="mt-2 text-sm text-muted">Your account <b className="font-medium text-slate-100">{me.username}</b> is signed in but has not been given access to
            any Sentinel product (Grid, NMS, SIM or RUM). Ask an administrator to assign a product to your account (Settings → Users).</p>
          <button type="button" onClick={onLogout} className={`mt-6 ${AUTH.ghost} !px-3 !py-1.5 !text-sm`}>Sign out</button>
        </div>
      </div>
    </AuthShell>
  );
}

/** Live status on a workspace card: open alerts of that product (real counts; SIM has no alert source). */
function ProductStatus({ product }: { product: Product }) {
  const alerting = product !== "sim";
  const q = useQuery({ queryKey: ["open-alert-count", product], enabled: alerting, staleTime: 30_000,
    queryFn: () => api<any>("/alerts", { params: { status: ["new", "investigating"], size: 1, product } }) });
  if (!alerting) return <span className="text-xs text-subtle">Inventory</span>;
  if (q.isLoading) return <span className="text-xs text-subtle">…</span>;
  if (q.isError) return <span className="text-xs text-subtle">Status unavailable</span>;
  const n = q.data?.total ?? 0;
  return <span className="inline-flex items-center gap-1.5 text-xs text-muted"><span className={`dot !h-1.5 !w-1.5 ${n ? "dot-warn" : "dot-ok"}`} aria-hidden />
    {n ? `${n} open alert${n === 1 ? "" : "s"}` : "No open alerts"}</span>;
}
