/** Day / Night / System theme for Sentinel Grid and Sentinel NMS.
 *
 *  Priority: 1. the user's choice (saved on the account and in this browser), 2. the operating system's light / dark
 *  setting while "System" is chosen, 3. the default (Night).
 *  public/theme-init.js applies the same rule before the first paint (no flash); this provider takes over after that,
 *  follows OS changes while in System mode and saves the choice. Only components that read useTheme() re-render on a
 *  switch (charts and graphs that need hex colours); everything else follows the CSS variables. */
import { createContext, ReactNode, useCallback, useContext, useEffect, useMemo, useState } from "react";

export type Theme = "dark" | "light";
export type ThemePref = Theme | "system";
export const THEME_KEY = "siem.theme";
export const DEFAULT_THEME: Theme = "dark";

const MQ = "(prefers-color-scheme: light)";
const isPref = (v: unknown): v is ThemePref => v === "light" || v === "dark" || v === "system";

export function savedPref(): ThemePref {
  try {
    const v = localStorage.getItem(THEME_KEY);
    if (isPref(v)) return v;
  } catch { /* storage unavailable */ }
  return DEFAULT_THEME;
}

export function systemTheme(): Theme {
  try { return window.matchMedia(MQ).matches ? "light" : "dark"; } catch { return DEFAULT_THEME; }
}

export const resolveTheme = (p: ThemePref): Theme => (p === "system" ? systemTheme() : p);

/** @deprecated kept for callers that only need the resolved value */
export const initialTheme = (): Theme => resolveTheme(savedPref());

export function applyTheme(t: Theme, animate = false) {
  const el = document.documentElement;
  if (animate && !window.matchMedia?.("(prefers-reduced-motion: reduce)").matches) {
    el.classList.add("theme-switching");
    window.setTimeout(() => el.classList.remove("theme-switching"), 220);
  }
  el.classList.toggle("light", t === "light");
  el.classList.toggle("dark", t === "dark");
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) {
    const bg = getComputedStyle(el).getPropertyValue("--bg").trim();     // browser chrome matches the canvas token
    if (bg) meta.setAttribute("content", `rgb(${bg})`);
  }
}

interface ThemeCtx {
  /** resolved theme in effect */
  theme: Theme;
  /** the user's choice */
  pref: ThemePref;
  setPref: (p: ThemePref, opts?: { persistRemote?: boolean }) => void;
  /** @deprecated use setPref */
  setTheme: (t: Theme) => void;
  toggle: () => void;
}

const Ctx = createContext<ThemeCtx>({ theme: DEFAULT_THEME, pref: DEFAULT_THEME, setPref: () => {}, setTheme: () => {}, toggle: () => {} });

/** Called when the user picks a theme (wired by the app shell to save it on the account). */
let remoteSaver: ((p: ThemePref) => void) | null = null;
export function setThemeRemoteSaver(fn: ((p: ThemePref) => void) | null) { remoteSaver = fn; }

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [pref, setPrefState] = useState<ThemePref>(savedPref);
  const [sys, setSys] = useState<Theme>(systemTheme);
  const theme: Theme = pref === "system" ? sys : pref;

  useEffect(() => {
    let mq: MediaQueryList | null = null;
    try { mq = window.matchMedia(MQ); } catch { return; }
    const on = () => setSys(mq!.matches ? "light" : "dark");
    mq.addEventListener?.("change", on);
    return () => mq?.removeEventListener?.("change", on);
  }, []);

  const [first, setFirst] = useState(true);
  useEffect(() => { applyTheme(theme, !first); setFirst(false); }, [theme]);  // eslint-disable-line react-hooks/exhaustive-deps

  // another tab changed it
  useEffect(() => {
    const on = (e: StorageEvent) => { if (e.key === THEME_KEY && isPref(e.newValue)) setPrefState(e.newValue); };
    window.addEventListener("storage", on);
    return () => window.removeEventListener("storage", on);
  }, []);

  const setPref = useCallback((p: ThemePref, opts: { persistRemote?: boolean } = {}) => {
    setPrefState(p);
    try { localStorage.setItem(THEME_KEY, p); } catch { /* ignore */ }
    if (opts.persistRemote !== false) remoteSaver?.(p);
  }, []);

  const value = useMemo<ThemeCtx>(() => ({
    theme, pref, setPref, setTheme: (t) => setPref(t),
    toggle: () => setPref(theme === "dark" ? "light" : "dark"),
  }), [theme, pref, setPref]);
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export const useTheme = () => useContext(Ctx);

const ICON = {
  light: <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden>
    <circle cx="12" cy="12" r="4" /><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" /></svg>,
  dark: <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
    <path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z" /></svg>,
  system: <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
    <rect x="3" y="4" width="18" height="12" rx="2" /><path d="M8 20h8M12 16v4" /></svg>,
};
const OPTIONS: [ThemePref, string][] = [["light", "Day"], ["dark", "Night"], ["system", "System"]];

/** Segmented Day / Night / System control (a radio group: arrow keys move, the choice applies at once). */
export function ThemeToggle({ className = "", compact = false }: { className?: string; compact?: boolean }) {
  const { pref, setPref, theme } = useTheme();
  const move = (dir: number) => {
    const i = OPTIONS.findIndex(([k]) => k === pref);
    const n = OPTIONS[(i + dir + OPTIONS.length) % OPTIONS.length][0];
    setPref(n);
    requestAnimationFrame(() => document.getElementById(`theme-opt-${n}`)?.focus());
  };
  return (
    <div role="radiogroup" aria-label={`Theme (now ${theme === "light" ? "day" : "night"})`}
      onKeyDown={(e) => {
        if (e.key === "ArrowRight" || e.key === "ArrowDown") { e.preventDefault(); move(1); }
        if (e.key === "ArrowLeft" || e.key === "ArrowUp") { e.preventDefault(); move(-1); }
      }}
      className={`inline-flex items-center gap-0.5 rounded-lg border border-line bg-tile p-0.5 ${className}`}>
      {OPTIONS.map(([k, label]) => {
        const on = pref === k;
        return (
          <button key={k} id={`theme-opt-${k}`} type="button" role="radio" aria-checked={on} tabIndex={on ? 0 : -1}
            title={k === "system" ? `System (follows your OS: ${systemTheme() === "light" ? "day" : "night"})` : `${label} theme`}
            onClick={() => setPref(k)}
            className={`inline-flex items-center gap-1.5 rounded-md px-1.5 py-1 text-xs font-medium transition-colors duration-100
              ${on ? "bg-panel text-slate-100 shadow-card ring-1 ring-line" : "text-subtle hover:text-slate-200"}`}>
            {ICON[k]}<span className={compact ? "sr-only" : "sr-only 2xl:not-sr-only"}>{label}</span>
          </button>
        );
      })}
    </div>
  );
}
