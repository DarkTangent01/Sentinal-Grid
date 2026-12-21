import { useEffect, useState } from "react";

/** Toast notifications: short confirmations of an action and its failures, bottom right, five seconds (errors stay
 *  until closed). One store for the whole app, so `toast()` works from components, mutations and the query cache. */
export type ToastTone = "ok" | "error" | "info";
type T = { id: number; tone: ToastTone; text: string };
let seq = 0;
let items: T[] = [];
const subs = new Set<(t: T[]) => void>();
const emit = () => subs.forEach((f) => f(items));

export function dismissToast(id: number) { items = items.filter((t) => t.id !== id); emit(); }
export function toast(text: string, tone: ToastTone = "ok") {
  const t = { id: ++seq, tone, text };
  items = [...items.slice(-3), t];
  emit();
  if (tone !== "error") setTimeout(() => dismissToast(t.id), 5000);
  return t.id;
}

const TONE: Record<ToastTone, string> = { ok: "border-l-[rgb(var(--ok))]", error: "border-l-[rgb(var(--bad))]", info: "border-l-[rgb(var(--info))]" };

export function Toaster() {
  const [list, setList] = useState<T[]>(items);
  useEffect(() => { subs.add(setList); return () => { subs.delete(setList); }; }, []);
  return (
    <div className="fixed bottom-4 right-4 z-[60] flex w-[min(24rem,calc(100vw-2rem))] flex-col gap-2" aria-live="polite">
      {list.map((t) => (
        <div key={t.id} role={t.tone === "error" ? "alert" : "status"}
          className={`card bg-elevated shadow-pop border-l-[3px] ${TONE[t.tone]} flex-row items-start gap-2 px-3 py-2.5 text-[13px] text-slate-200 animate-pop-in`}>
          <span className="flex-1 min-w-0 break-words">{t.text}</span>
          <button type="button" className="text-subtle hover:text-slate-100 -mr-1 px-1" aria-label="Dismiss notification" onClick={() => dismissToast(t.id)}>×</button>
        </div>))}
    </div>
  );
}
