/** Sentinel RUM browser SDK (docs/RUM_SDK_INTEGRATION.md).
 *
 *   import { initSentinelRUM } from "@sentinel/rum";
 *   initSentinelRUM({ applicationId: "rum_...", clientToken: "rumc_...", endpoint: "https://sentinel.example.com/api/rum/ingest",
 *                     environment: "production", release: "1.4.0" });
 */
import { actions, errors, requests, resources, routes, vitals } from "./collectors";
import { Recorder, SDK_VERSION } from "./core";
import type { Env, RUMOptions } from "./types";

export type { RUMEvent, RUMOptions } from "./types";
export { SDK_VERSION };
export { isSampled, bucket } from "./sampling";

export interface SentinelRUM {
  addError(error: unknown, attrs?: Record<string, string | number | boolean>): void;
  addAction(name: string, attrs?: Record<string, string | number | boolean>): void;
  addTiming(name: string, valueMs: number, attrs?: Record<string, string | number | boolean>): void;
  setUser(id: string | null): Promise<void>;
  setConsent(granted: boolean): void;
  setGlobalAttribute(key: string, value: string | number | boolean): void;
  startView(url?: string): void;
  flush(): Promise<void>;
  stop(): void;
  readonly sessionId: string;
  readonly recording: boolean;
}

let instance: SentinelRUM | null = null;

function storage(s: () => Storage): Env["storage"] {
  try {
    const st = s();
    const probe = "__sentinel_rum__";
    st.setItem(probe, "1");
    st.removeItem(probe);
    return { get: (k) => st.getItem(k), set: (k, v) => st.setItem(k, v), remove: (k) => st.removeItem(k) };
  } catch {
    return null;   // blocked (privacy mode, sandboxed frame)
  }
}

function browserEnv(debug: boolean): Env {
  const nativeFetch = typeof fetch === "function" ? fetch.bind(window) : undefined;   // kept before requests() wraps fetch
  return {
    now: () => Date.now(),
    location: () => location.href,
    referrer: () => document.referrer,
    userAgentDnt: () => navigator.doNotTrack === "1" || (window as unknown as { doNotTrack?: string }).doNotTrack === "1" ||
      (navigator as unknown as { globalPrivacyControl?: boolean }).globalPrivacyControl === true,
    online: () => navigator.onLine !== false,
    connection: () => String((navigator as unknown as { connection?: { effectiveType?: string } }).connection?.effectiveType || "").slice(0, 16),
    storage: storage(() => sessionStorage),
    local: storage(() => localStorage),
    random: () => Math.random(),
    randomId: () => {
      if (typeof crypto !== "undefined" && crypto.randomUUID) return crypto.randomUUID();
      const b = new Uint8Array(16);
      crypto.getRandomValues(b);
      return Array.from(b).map((x) => x.toString(16).padStart(2, "0")).join("");
    },
    setTimeout: (fn, ms) => setTimeout(fn, ms),
    clearTimeout: (h) => clearTimeout(h as number),
    fetch: nativeFetch as Env["fetch"],
    sendBeacon: navigator.sendBeacon ? (url, body) => navigator.sendBeacon(url, new Blob([body], { type: "text/plain" })) : undefined,
    log: (...a) => { if (debug) console.log(...a); },
  };
}

/** Starts recording (once per page; later calls return the running instance). Never throws after setup: monitoring
 * must not break the application. */
export function initSentinelRUM(options: RUMOptions): SentinelRUM {
  if (instance) return instance;
  if (typeof window === "undefined" || typeof document === "undefined") {
    throw new Error("Sentinel RUM runs in a browser: call initSentinelRUM on the client (e.g. in a useEffect or a client component)");
  }
  const rum = new Recorder(options, browserEnv(!!options.debug));
  const cleanups: (() => void)[] = [];
  const hiddenHandlers: (() => void)[] = [];
  const onHidden = (fn: () => void) => {
    hiddenHandlers.push(fn);
    return () => hiddenHandlers.splice(hiddenHandlers.indexOf(fn), 1);
  };
  const hide = () => {
    if (document.visibilityState === "hidden") {
      hiddenHandlers.slice().forEach((h) => { try { h(); } catch { /* keep going */ } });
      rum.transport.beacon();
    }
  };
  const pagehide = () => { hiddenHandlers.slice().forEach((h) => { try { h(); } catch { /* keep going */ } }); rum.transport.beacon(); };
  const online = () => { void rum.flush(); };
  addEventListener("visibilitychange", hide, true);
  addEventListener("pagehide", pagehide, true);
  addEventListener("online", online);
  cleanups.push(() => {
    removeEventListener("visibilitychange", hide, true);
    removeEventListener("pagehide", pagehide, true);
    removeEventListener("online", online);
  });

  const start = () => {
    rum.startView(location.href, navType());
    try {
      cleanups.push(vitals(rum, onHidden), errors(rum));
      if (rum.opts.trackRequests) cleanups.push(requests(rum));
      if (rum.opts.trackResources) cleanups.push(resources(rum));
      if (rum.opts.trackActions) cleanups.push(actions(rum));
      if (rum.opts.trackRouteChanges) cleanups.push(routes(rum));
    } catch (e) {
      rum.env.log("Sentinel RUM: a collector failed to start", e);
    }
  };
  let started = false;
  const startOnce = () => { if (!started && rum.active) { started = true; start(); } };
  startOnce();

  instance = {
    addError: (e, a) => rum.addError(e, a),
    addAction: (n, a) => rum.addAction(n, a),
    addTiming: (n, v, a) => rum.addCustom(n, v, a),
    setUser: (id) => rum.setUser(id),
    setConsent: (g) => { rum.setConsent(g); startOnce(); },
    setGlobalAttribute: (k, v) => rum.setGlobalAttribute(k, v),
    startView: (url) => { rum.startView(url || location.href, "manual"); },
    flush: () => rum.flush(),
    stop: () => { rum.transport.beacon(); rum.stop(); cleanups.forEach((c) => c()); instance = null; },
    get sessionId() { return rum.session.id; },
    get recording() { return rum.active; },
  };
  return instance;
}

export function getSentinelRUM(): SentinelRUM | null {
  return instance;
}

function navType(): string {
  try {
    const n = performance.getEntriesByType("navigation")[0] as PerformanceNavigationTiming | undefined;
    return n ? n.type : "navigate";
  } catch {
    return "navigate";
  }
}
