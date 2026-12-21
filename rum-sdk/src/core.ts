import { sanitizeUrl, truncate } from "./privacy";
import { isSampled } from "./sampling";
import { Session } from "./session";
import { Transport } from "./transport";
import type { Env, RemoteConfig, RUMEvent, RUMOptions } from "./types";

export const SDK_VERSION = "0.1.0";

/** The recorder: decides whether this session is recorded (consent, Do Not Track, sampling), keeps the current view,
 * sanitises and queues events. Collectors (collectors.ts) feed it; it has no browser dependency of its own. */
export class Recorder {
  readonly opts: Required<Omit<RUMOptions, "beforeSend" | "release" | "globalAttributes">> &
    Pick<RUMOptions, "beforeSend" | "release" | "globalAttributes">;
  readonly session: Session;
  readonly transport: Transport;
  private viewId = "";
  private viewUrl = "";
  private consent: boolean;
  private sampleRate: number;
  private user = "";
  private stopped = false;
  private attrs: Record<string, string> = {};

  constructor(options: RUMOptions, readonly env: Env) {
    if (!options || !options.applicationId || !options.clientToken || !options.endpoint) {
      throw new Error("Sentinel RUM: applicationId, clientToken and endpoint are required");
    }
    this.opts = {
      environment: "production", sampleRate: 1, trackRequests: true, trackResources: true, trackActions: true,
      trackRouteChanges: true, captureConsoleErrors: false, excludeUrls: [], keepQueryKeys: [], respectDoNotTrack: true,
      requireConsent: false, flushIntervalMs: 5000, batchSize: 50, debug: false, ...options,
    };
    for (const [k, v] of Object.entries(this.opts.globalAttributes || {}).slice(0, 20)) this.attrs[k.slice(0, 64)] = String(v).slice(0, 256);
    this.consent = !this.opts.requireConsent;
    this.sampleRate = Math.max(0, Math.min(1, Number(this.opts.sampleRate)));
    this.session = new Session(env);
    this.transport = new Transport(env, this.opts.endpoint, () => ({
      app: this.opts.applicationId, token: this.opts.clientToken, session: this.session.id, env: this.opts.environment,
      release: this.opts.release || "", sdk: `sentinel-rum-js/${SDK_VERSION}`, attrs: this.attrs,
      conn: this.env.connection ? this.env.connection() : "",
      ...(this.user ? { user: this.user } : {}),
    }), Math.max(1, Math.min(500, this.opts.batchSize)), this.opts.flushIntervalMs);
    this.transport.onConfig = (c) => this.applyRemote(c);
  }

  /** Whether events are recorded now. */
  get active(): boolean {
    if (this.stopped || !this.consent) return false;
    if (this.opts.respectDoNotTrack && this.env.userAgentDnt()) return false;
    return isSampled(this.session.id, this.sampleRate);
  }

  get currentView(): string {
    return this.viewId;
  }

  private debug(...a: unknown[]): void {
    if (this.opts.debug) this.env.log("[Sentinel RUM]", ...a);
  }

  applyRemote(c: RemoteConfig): void {
    if (typeof c.sample_rate === "number" && c.sample_rate < this.sampleRate) this.sampleRate = c.sample_rate;   // server can only lower it
    if (Array.isArray(c.keep_query_keys)) {
      const server = c.keep_query_keys;
      this.opts.keepQueryKeys = this.opts.keepQueryKeys.filter((k) => server.indexOf(k) >= 0);
    }
    if (c.respect_dnt) this.opts.respectDoNotTrack = true;
    if (c.require_consent && !this.opts.requireConsent) {
      this.opts.requireConsent = true;
      this.consent = false;
    }
  }

  url(raw: string): string {
    return sanitizeUrl(raw, this.env.location(), this.opts.keepQueryKeys);
  }

  /** A page view: the first load, or a route change in a single-page application. */
  startView(rawUrl?: string, nav = "navigate"): string {
    const url = this.url(rawUrl || this.env.location());
    this.viewId = this.env.randomId().slice(0, 16);
    this.viewUrl = url;
    this.add({ t: "view", ts: this.env.now(), url, ref: this.url(this.env.referrer()), nav });
    return this.viewId;
  }

  add(e: RUMEvent): void {
    if (!this.active) return;
    const [, renewed] = this.session.touch();
    if (renewed && e.t !== "view") {   // the session expired while the page stayed open: a new session starts with a view
      this.startView(this.viewUrl || this.env.location(), "session_renewed");
      if (!this.active) return;
    }
    const ev: RUMEvent = { ...e, url: e.url !== undefined ? e.url : this.viewUrl, view: e.view || this.viewId };
    const out = this.opts.beforeSend ? safe(() => this.opts.beforeSend!(ev), ev) : ev;
    if (!out) return;
    this.transport.push(out);
    this.debug("queued", out.t, out);
  }

  // ---------------------------------------------------------------- public API
  addError(error: unknown, attrs?: Record<string, string | number | boolean>): void {
    const err = error instanceof Error ? error : new Error(truncate(error, 1000));
    this.add({ t: "error", ts: this.env.now(), kind: "custom", name: truncate(err.name, 64), message: truncate(err.message || String(err), 1000),
               stack: truncate(err.stack, 8000), attrs: clean(attrs) });
  }

  addAction(name: string, attrs?: Record<string, string | number | boolean>): void {
    this.add({ t: "action", ts: this.env.now(), name: truncate(name, 64), attrs: clean(attrs) });
  }

  addCustom(name: string, value: number, attrs?: Record<string, string | number | boolean>): void {
    if (!isFinite(value)) return;
    this.add({ t: "custom", ts: this.env.now(), name: truncate(name, 64), value, attrs: clean(attrs) });
  }

  /** A user identifier for "users affected" counts; sent as a SHA-256 hash (the server hashes it again and only stores
   * it when the application allows user identifiers). */
  async setUser(id: string | null): Promise<void> {
    this.user = id ? await sha256(String(id)) : "";
  }

  setConsent(granted: boolean): void {
    const was = this.consent;
    this.consent = granted;
    if (granted && !was && !this.viewId) this.startView();
    if (!granted) this.transport.flush();
  }

  setGlobalAttribute(key: string, value: string | number | boolean): void {
    if (Object.keys(this.attrs).length < 20 || key in this.attrs) this.attrs[key.slice(0, 64)] = String(value).slice(0, 256);
  }

  flush(): Promise<void> {
    return this.transport.flush();
  }

  stop(): void {
    this.stopped = true;
  }
}

function safe<T>(fn: () => T, fallback: T): T {
  try {
    return fn();
  } catch {
    return fallback;
  }
}

function clean(attrs?: Record<string, string | number | boolean>): Record<string, string> | undefined {
  if (!attrs) return undefined;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(attrs).slice(0, 20)) out[k.slice(0, 64)] = String(v).slice(0, 256);
  return out;
}

async function sha256(text: string): Promise<string> {
  const subtle = typeof crypto !== "undefined" && crypto.subtle;
  if (subtle) {
    const d = await subtle.digest("SHA-256", new TextEncoder().encode(text));
    return Array.from(new Uint8Array(d)).map((b) => b.toString(16).padStart(2, "0")).join("").slice(0, 32);
  }
  return "";   // without Web Crypto no identifier is sent rather than a weak hash
}
