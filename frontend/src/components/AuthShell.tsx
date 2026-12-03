/** Full-screen launch surfaces (sign-in, product selection, no access). They follow the Day / Night / System theme
 *  like the rest of the app; a quiet backdrop grid marks them as the platform entrance. No animation. */
import { ReactNode } from "react";
import { ThemeToggle } from "../lib/theme";

export function AuthShell({ children, header }: { children: ReactNode; header?: ReactNode }) {
  return (
    <div className="relative min-h-full w-full overflow-auto bg-bg text-slate-100">
      <div aria-hidden className="pointer-events-none absolute inset-0 opacity-[0.5]
        [background-image:linear-gradient(rgb(var(--border)/0.45)_1px,transparent_1px),linear-gradient(90deg,rgb(var(--border)/0.45)_1px,transparent_1px)]
        [background-size:48px_48px] [mask-image:radial-gradient(ellipse_at_top,black_20%,transparent_70%)]" />
      {header ?? <div className="absolute right-4 top-4 z-10"><ThemeToggle compact /></div>}
      <div className="relative">{children}</div>
    </div>
  );
}

/** Form controls for the launch screens (theme tokens). */
export const AUTH = {
  card: "rounded-xl border border-line bg-panel shadow-card",
  input: "w-full rounded-md border border-line bg-panel px-3 py-2 text-sm text-slate-100 placeholder:text-subtle transition-colors " +
    "focus:outline-none focus:border-[rgb(var(--focus))] focus:ring-2 focus:ring-[rgb(var(--focus)/0.25)]",
  label: "block text-xs font-medium text-muted mb-1.5",
  primary: "inline-flex w-full items-center justify-center gap-2 rounded-md bg-solid-brand px-4 py-2 text-sm font-semibold text-solid-on transition-colors " +
    "hover:bg-solid-brand-hover disabled:opacity-50 disabled:pointer-events-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[rgb(var(--focus))] focus-visible:ring-offset-2 focus-visible:ring-offset-bg",
  ghost: "rounded-md border border-line px-2.5 py-1 text-xs text-slate-300 hover:bg-hover transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[rgb(var(--focus))]",
  muted: "text-muted",
  subtle: "text-subtle",
};

export function Spinner({ className = "" }: { className?: string }) {
  return <svg viewBox="0 0 24 24" width="16" height="16" className={`animate-spin ${className}`} aria-hidden>
    <circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" strokeOpacity="0.25" strokeWidth="3" />
    <path d="M21 12a9 9 0 0 0-9-9" fill="none" stroke="currentColor" strokeWidth="3" strokeLinecap="round" /></svg>;
}
