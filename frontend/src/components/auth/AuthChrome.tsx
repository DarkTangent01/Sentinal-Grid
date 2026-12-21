/** Header and footer of the full-screen sign-in surface. */
import { useEffect, useState } from "react";
import { ThemeToggle } from "../../lib/theme";
import { SentinelLogo } from "../Brand";

type Health = "checking" | "ok" | "degraded" | "down";

const HEALTH: Record<Health, { dot: string; text: string }> = {
  checking: { dot: "bg-slate-500", text: "Checking Sentinel services…" },
  ok: { dot: "bg-emerald-500", text: "All Sentinel services are operational" },
  degraded: { dot: "bg-amber-500", text: "Some Sentinel services are degraded: sign-in may fail" },
  down: { dot: "bg-red-500", text: "Sentinel services can't be reached" },
};

/** Live state of the platform from the public readiness probe (GET /api/ready: database and analytics store). */
export function SystemStatus() {
  const [h, setH] = useState<Health>("checking");
  useEffect(() => {
    let live = true;
    const check = async () => {
      try {
        const r = await fetch("/api/ready", { headers: { Accept: "application/json" }, credentials: "same-origin" });
        if (live) setH(r.ok ? "ok" : r.status === 503 ? "degraded" : "down");
      } catch {
        if (live) setH("down");
      }
    };
    check();
    const t = window.setInterval(check, 60_000);
    return () => { live = false; window.clearInterval(t); };
  }, []);
  const s = HEALTH[h];
  return (
    <div role="status" title={s.text}
      className="inline-flex h-9 items-center gap-2 rounded-full border border-line bg-panel px-3.5 text-[13px] font-medium text-slate-200 shadow-card">
      <span className={`h-2 w-2 rounded-full ${s.dot}`} aria-hidden />
      <span>System Status</span>
      <span className="sr-only">: {s.text}</span>
    </div>
  );
}

export function AuthHeader() {
  return (
    <header className="flex items-center justify-between gap-4">
      <SentinelLogo size={32} />
      <div className="flex items-center gap-2 sm:gap-3">
        <ThemeToggle compact className="h-9" />
        <span className="hidden sm:inline-flex"><SystemStatus /></span>
      </div>
    </header>
  );
}

export function AuthFooter() {
  return (
    <footer className="flex flex-wrap items-center justify-between gap-2 text-xs text-subtle">
      <span>Authorized personnel only. All activity is audited.</span>
      <span>© Sentinel</span>
    </footer>
  );
}
