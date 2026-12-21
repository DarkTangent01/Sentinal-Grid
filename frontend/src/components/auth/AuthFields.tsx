/** Labelled inputs with a leading icon for the sign-in card. Errors are linked with aria-describedby. */
import { InputHTMLAttributes, KeyboardEvent, ReactNode, Ref, useState } from "react";

const svg = (d: ReactNode) => (
  <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden>{d}</svg>
);
export const USER_ICON = svg(<><circle cx="12" cy="8" r="4" /><path d="M4 21a8 8 0 0 1 16 0" /></>);
export const LOCK_ICON = svg(<><rect x="4.5" y="10.5" width="15" height="10" rx="2" /><path d="M8 10.5V7.5a4 4 0 0 1 8 0v3" /><path d="M12 14.5v2" /></>);
const EYE = svg(<><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z" /><circle cx="12" cy="12" r="3" /></>);
const EYE_OFF = svg(<path d="M3 3l18 18M10.6 5.1A10.6 10.6 0 0 1 12 5c6.4 0 10 7 10 7a17.6 17.6 0 0 1-3.2 4.2M6.6 6.6A17 17 0 0 0 2 12s3.6 7 10 7a10 10 0 0 0 5.4-1.6M9.9 9.9a3 3 0 0 0 4.2 4.2" />);

const INPUT = "h-12 w-full rounded-lg border bg-panel pl-11 text-[15px] text-slate-100 placeholder:text-subtle transition-[border-color,box-shadow] " +
  "focus:outline-none focus:border-[rgb(var(--focus))] focus:ring-[3px] focus:ring-[rgb(var(--focus)/0.2)] disabled:opacity-60";

type FieldProps = {
  id: string; label: string; icon: ReactNode; error?: string; aside?: ReactNode; trailing?: ReactNode; hint?: ReactNode; inputRef?: Ref<HTMLInputElement>;
} & Omit<InputHTMLAttributes<HTMLInputElement>, "id">;

export function AuthField({ id, label, icon, error, aside, trailing, hint, inputRef, className = "", ...input }: FieldProps) {
  const errId = `${id}-error`;
  return (
    <div>
      <div className="mb-2 flex items-center justify-between gap-3">
        <label htmlFor={id} className="text-sm font-semibold text-slate-100">{label}</label>
        {aside}
      </div>
      <div className="relative">
        <span className="pointer-events-none absolute left-3.5 top-1/2 -translate-y-1/2 text-subtle">{icon}</span>
        <input ref={inputRef} id={id} aria-invalid={!!error || undefined} aria-describedby={error ? errId : undefined}
          className={`${INPUT} ${trailing ? "pr-12" : "pr-4"} ${error ? "border-red-500/70" : "border-line"} ${className}`} {...input} />
        {trailing}
      </div>
      {error && <p id={errId} className="mt-1.5 text-[13px] text-red-400">{error}</p>}
      {hint}
    </div>
  );
}

/** Password input with a show / hide toggle and a Caps Lock warning. */
export function PasswordField(props: Omit<FieldProps, "icon" | "trailing" | "type">) {
  const [show, setShow] = useState(false);
  const [caps, setCaps] = useState(false);
  const onKey = (e: KeyboardEvent<HTMLInputElement>) => setCaps(e.getModifierState?.("CapsLock") ?? false);
  return (
    <AuthField {...props} icon={LOCK_ICON} type={show ? "text" : "password"} onKeyDown={onKey} onKeyUp={onKey}
      trailing={
        <button type="button" onClick={() => setShow(!show)} aria-label={show ? "Hide password" : "Show password"} aria-pressed={show}
          aria-controls={props.id} disabled={props.disabled}
          className="absolute right-2 top-1/2 -translate-y-1/2 rounded-md p-1.5 text-subtle transition-colors hover:bg-hover hover:text-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[rgb(var(--focus))]">
          {show ? EYE : EYE_OFF}
        </button>}
      hint={caps ? <p className="mt-1.5 text-[13px] text-amber-400" role="status">Caps Lock is on</p> : props.hint} />
  );
}
