/** The sign-in card. Uses the existing session login (POST /api/auth/login sets the httpOnly session cookie and the
 *  CSRF cookie); the caller reloads /auth/me and routes by role and product access. The password lives only in
 *  component state and is cleared after a failed attempt. */
import { FormEvent, useEffect, useRef, useState } from "react";
import { api } from "../../lib/api";
import { Spinner } from "../AuthShell";
import { AuthField, PasswordField, USER_ICON } from "./AuthFields";
import { FieldErrors, loginErrorMessage, validateLogin } from "./loginErrors";

const ALERT = (
  <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden className="mt-px shrink-0">
    <circle cx="12" cy="12" r="9" /><path d="M12 8v5M12 16h.01" /></svg>
);

export function LoginForm({ onLogin }: { onLogin: () => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [fieldErr, setFieldErr] = useState<FieldErrors>({});
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [help, setHelp] = useState(false);
  const userRef = useRef<HTMLInputElement>(null);
  const passRef = useRef<HTMLInputElement>(null);
  // after a failed attempt, return focus to the (cleared) password once the fieldset is enabled again
  useEffect(() => { if (err && !busy) passRef.current?.focus(); }, [err, busy]);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (busy) return;
    const fe = validateLogin(username, password);
    setFieldErr(fe);
    setErr("");
    if (fe.username) { userRef.current?.focus(); return; }
    if (fe.password) { passRef.current?.focus(); return; }
    setBusy(true);
    try {
      await api("/auth/login", { method: "POST", body: { username: username.trim(), password } });
      onLogin();
    } catch (x) {
      setErr(loginErrorMessage(x));
      setPassword("");
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} noValidate aria-busy={busy} aria-describedby={err ? "login-error" : undefined}
      className="w-full max-w-[540px] rounded-2xl border border-line bg-panel p-7 shadow-[0_1px_2px_rgb(15_23_42/0.04),0_12px_32px_-12px_rgb(15_23_42/0.12)] sm:p-10">
      <h1 className="text-[28px] font-semibold leading-tight tracking-[-0.02em] text-slate-100 sm:text-[30px]">Sign in to Sentinel</h1>
      <p className="mt-2 text-[16px] text-muted">Access your Sentinel workspace</p>

      <fieldset disabled={busy} className="mt-8 space-y-6">
        <legend className="sr-only">Account credentials</legend>
        <AuthField id="login-user" label="Username" icon={USER_ICON} placeholder="Enter your username"
          value={username} onChange={(e) => { setUsername(e.target.value); if (fieldErr.username) setFieldErr({ ...fieldErr, username: undefined }); }}
          autoFocus autoComplete="username" autoCapitalize="none" spellCheck={false} maxLength={64} error={fieldErr.username} inputRef={userRef} />
        <PasswordField id="login-pass" label="Password" placeholder="Enter your password" inputRef={passRef}
          value={password} onChange={(e) => { setPassword(e.target.value); if (fieldErr.password) setFieldErr({ ...fieldErr, password: undefined }); }}
          autoComplete="current-password" maxLength={256} error={fieldErr.password}
          aside={<button type="button" onClick={() => setHelp(!help)} aria-expanded={help} aria-controls="login-help"
            className="rounded text-sm font-medium text-brand-400 hover:text-brand-300 hover:underline underline-offset-2">
            Forgot password?</button>} />
      </fieldset>

      {help && (
        <div id="login-help" className="mt-4 rounded-lg border border-line bg-panel2 px-4 py-3 text-sm leading-relaxed text-muted">
          Sentinel accounts are managed by your administrators. Ask a Sentinel administrator to reset your password
          (Settings → Users); a locked account unlocks by itself after 15 minutes.
        </div>
      )}

      {err && (
        <div id="login-error" role="alert"
          className="mt-5 flex gap-2.5 rounded-lg border border-red-500/30 bg-red-500/[0.06] px-3.5 py-3 text-sm leading-snug text-red-300">
          {ALERT}<span>{err}</span>
        </div>
      )}

      <button type="submit" disabled={busy}
        className="mt-7 inline-flex h-[50px] w-full items-center justify-center gap-2.5 rounded-lg bg-solid-brand px-4 text-[16px] font-semibold text-solid-on transition-colors
          hover:bg-solid-brand-hover disabled:cursor-wait disabled:opacity-80 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[rgb(var(--focus))] focus-visible:ring-offset-2 focus-visible:ring-offset-panel">
        {busy && <Spinner />}{busy ? "Signing in…" : "Sign in"}
      </button>

      <p className="mt-8 text-center text-[13px] text-subtle">Authorized personnel only. All activity is audited.</p>
    </form>
  );
}
