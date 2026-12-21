/* Browser collectors: Core Web Vitals and navigation timings (PerformanceObserver, no third-party library), JavaScript
 * errors, fetch / XMLHttpRequest calls, resource timings, clicks and single-page-application route changes. Each
 * collector checks that the browser supports what it uses and does nothing otherwise. */
import type { Recorder } from "./core";
import { matchesAny, selectorOf, truncate } from "./privacy";

type Cleanup = () => void;

function observe(type: string, cb: (entries: PerformanceEntry[]) => void, extra: Record<string, unknown> = {}): PerformanceObserver | null {
  try {
    if (typeof PerformanceObserver === "undefined") return null;
    const supported = (PerformanceObserver as unknown as { supportedEntryTypes?: string[] }).supportedEntryTypes;
    if (supported && supported.indexOf(type) < 0) return null;
    const po = new PerformanceObserver((list) => cb(list.getEntries()));
    po.observe({ type, buffered: true, ...extra } as PerformanceObserverInit);
    return po;
  } catch {
    return null;
  }
}

/** LCP, CLS, INP, FCP and TTFB (web.dev definitions), plus DOMContentLoaded and load times. Reported once per page
 * load when the page is hidden (LCP also on the first input), as the web-vitals library does. Route changes in a
 * single-page application do not produce new vitals: browsers measure them per document. */
export function vitals(rum: Recorder, onHidden: (fn: () => void) => Cleanup): Cleanup {
  const view = rum.currentView;
  const sent = new Set<string>();
  const report = (name: string, value: number) => {
    if (sent.has(name) || !(value >= 0) || !isFinite(value)) return;
    sent.add(name);
    rum.add({ t: "vital", ts: rum.env.now(), name, value: Math.round(value * 10000) / 10000, view });
  };
  const cleanups: Cleanup[] = [];

  // TTFB, DOMContentLoaded and load from navigation timing
  const nav = () => {
    const n = performance.getEntriesByType && (performance.getEntriesByType("navigation")[0] as PerformanceNavigationTiming | undefined);
    if (!n) return;
    const activation = (n as unknown as { activationStart?: number }).activationStart || 0;
    if (n.responseStart > 0) report("TTFB", Math.max(0, n.responseStart - activation));
    if (n.domContentLoadedEventEnd > 0) report("DCL", Math.max(0, n.domContentLoadedEventEnd - activation));
    if (n.loadEventEnd > 0) report("LOAD", Math.max(0, n.loadEventEnd - activation));
  };
  if (document.readyState === "complete") setTimeout(nav, 0);
  else {
    const onLoad = () => setTimeout(nav, 0);
    addEventListener("load", onLoad, { once: true });
    cleanups.push(() => removeEventListener("load", onLoad));
  }

  const fcp = observe("paint", (es) => {
    for (const e of es) if (e.name === "first-contentful-paint") report("FCP", e.startTime);
  });

  let lcp = -1;
  const lcpObs = observe("largest-contentful-paint", (es) => {
    const last = es[es.length - 1];
    if (last) lcp = last.startTime;
  });
  const finalLcp = () => {
    if (lcpObs) {
      lcpObs.takeRecords().forEach((e) => (lcp = e.startTime));
      lcpObs.disconnect();
    }
    if (lcp >= 0) report("LCP", lcp);
  };
  for (const ev of ["keydown", "pointerdown"]) {
    addEventListener(ev, finalLcp, { once: true, capture: true });
    cleanups.push(() => removeEventListener(ev, finalLcp, { capture: true }));
  }

  // CLS: largest session window (shifts less than 1 s apart, window at most 5 s), excluding shifts after input
  let cls = 0, win = 0, winStart = 0, winLast = 0;
  const clsObs = observe("layout-shift", (es) => {
    for (const e of es as unknown as { value: number; hadRecentInput: boolean; startTime: number }[]) {
      if (e.hadRecentInput) continue;
      if (win && e.startTime - winLast < 1000 && e.startTime - winStart < 5000) win += e.value;
      else { win = e.value; winStart = e.startTime; }
      winLast = e.startTime;
      cls = Math.max(cls, win);
    }
  });

  // INP: the longest interaction, ignoring one outlier per 50 interactions
  const longest = new Map<number, number>();
  let interactions = 0;
  const onEvents = (es: PerformanceEntry[]) => {
    for (const e of es as unknown as { interactionId?: number; duration: number }[]) {
      if (!e.interactionId) continue;
      const prev = longest.get(e.interactionId);
      if (prev === undefined) interactions++;
      if (prev === undefined || e.duration > prev) longest.set(e.interactionId, e.duration);
      if (longest.size > 50) {   // keep only the 10 longest
        const keep = Array.from(longest.entries()).sort((a, b) => b[1] - a[1]).slice(0, 10);
        longest.clear();
        keep.forEach(([k, v]) => longest.set(k, v));
      }
    }
  };
  const evObs = observe("event", onEvents, { durationThreshold: 40 });
  const fiObs = observe("first-input", onEvents);

  const final = () => {
    finalLcp();
    if (clsObs) { clsObs.takeRecords(); report("CLS", cls); }
    if (evObs || fiObs) {
      if (evObs) onEvents(evObs.takeRecords());
      const sorted = Array.from(longest.values()).sort((a, b) => b - a);
      const idx = Math.min(sorted.length - 1, Math.floor(interactions / 50));
      if (sorted.length) report("INP", sorted[idx]);
    }
    nav();
    void rum.flush();
  };
  cleanups.push(onHidden(final));
  return () => {
    cleanups.forEach((c) => c());
    [fcp, lcpObs, clsObs, evObs, fiObs].forEach((o) => o && o.disconnect());
  };
}

export function errors(rum: Recorder): Cleanup {
  const onError = (ev: Event) => {
    const target = ev.target as (Element & { src?: string; href?: string }) | null;
    if (target && target !== (window as unknown) && target.tagName) {   // a script, stylesheet or image failed to load
      const src = target.src || target.href || "";
      if (!src) return;
      rum.add({ t: "error", ts: rum.env.now(), kind: "resource", message: `Failed to load ${target.tagName.toLowerCase()}`, src: rum.url(src) });
      return;
    }
    const e = ev as ErrorEvent;
    const err = e.error as Error | undefined;
    const message = truncate((err && err.message) || e.message || "Script error", 1000);
    const stack = truncate((err && err.stack) || (e.filename ? `at ${e.filename}:${e.lineno}:${e.colno}` : ""), 8000);
    rum.add({ t: "error", ts: rum.env.now(), kind: "error", name: err && err.name ? truncate(err.name, 64) : "", message, stack });
  };
  const onRejection = (ev: PromiseRejectionEvent) => {
    const r = ev.reason as { message?: string; stack?: string; name?: string } | string | undefined;
    const message = typeof r === "string" ? r : (r && r.message) || "Unhandled promise rejection";
    rum.add({ t: "error", ts: rum.env.now(), kind: "unhandledrejection", name: typeof r === "object" && r && r.name ? truncate(r.name, 64) : "",
              message: truncate(message, 1000),
              stack: truncate(typeof r === "object" && r ? r.stack : "", 8000) });
  };
  addEventListener("error", onError, true);
  addEventListener("unhandledrejection", onRejection);
  let restoreConsole: Cleanup = () => {};
  if (rum.opts.captureConsoleErrors && typeof console !== "undefined") {
    const orig = console.error;
    console.error = function (...args: unknown[]) {
      try {
        const first = args.find((a) => a instanceof Error) as Error | undefined;
        rum.add({ t: "error", ts: rum.env.now(), kind: "console", message: truncate(first ? first.message : args.map(String).join(" "), 1000),
                  stack: truncate(first && first.stack, 8000) });
      } catch { /* never break the application's logging */ }
      return orig.apply(console, args as []);
    };
    restoreConsole = () => { console.error = orig; };
  }
  return () => {
    removeEventListener("error", onError, true);
    removeEventListener("unhandledrejection", onRejection);
    restoreConsole();
  };
}

/** fetch and XMLHttpRequest: method, sanitised URL, status, duration and response size. Bodies and headers are never read. */
export function requests(rum: Recorder): Cleanup {
  const skip = (url: string) => url.indexOf(rum.opts.endpoint) === 0 || matchesAny(url, rum.opts.excludeUrls);
  const record = (method: string, url: string, start: number, status: number, size: number, kind: string, error = "") => {
    rum.add({ t: "request", ts: rum.env.now(), method: method.toUpperCase(), target: rum.url(url), status,
              duration: Math.max(0, rum.env.now() - start), size, kind, error });
  };
  const cleanups: Cleanup[] = [];
  if (typeof fetch === "function") {
    const orig = fetch;
    const wrapped = function (input: RequestInfo | URL, init?: RequestInit) {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : (input as Request).url;
      const method = (init && init.method) || (typeof input === "object" && "method" in input ? (input as Request).method : "GET");
      if (skip(String(url))) return orig(input, init);
      const start = rum.env.now();
      return orig(input, init).then((res) => {
        record(method, String(url), start, res.status, Number(res.headers.get("content-length")) || 0, "fetch");
        return res;
      }, (err: unknown) => {
        record(method, String(url), start, 0, 0, "fetch", (err as { name?: string })?.name === "AbortError" ? "abort" : "network");
        throw err;
      });
    };
    window.fetch = wrapped as typeof fetch;
    cleanups.push(() => { if (window.fetch === (wrapped as typeof fetch)) window.fetch = orig; });
  }
  if (typeof XMLHttpRequest !== "undefined") {
    const proto = XMLHttpRequest.prototype;
    const open = proto.open, send = proto.send;
    type X = XMLHttpRequest & { __rum?: { m: string; u: string; s: number } };
    proto.open = function (this: X, method: string, url: string | URL, ...rest: unknown[]) {
      this.__rum = { m: method, u: String(url), s: 0 };
      return (open as (...a: unknown[]) => void).call(this, method, url, ...rest);
    } as typeof proto.open;
    proto.send = function (this: X, body?: Document | XMLHttpRequestBodyInit | null) {
      const info = this.__rum;
      if (info && !skip(info.u)) {
        info.s = rum.env.now();
        this.addEventListener("loadend", () => {
          const size = Number(this.getResponseHeader && this.getResponseHeader("content-length")) || 0;
          record(info.m, info.u, info.s, this.status, size, "xhr", this.status === 0 ? "network" : "");
        });
      }
      return send.call(this, body);
    };
    cleanups.push(() => { proto.open = open; proto.send = send; });
  }
  return () => cleanups.forEach((c) => c());
}

const KIND: Record<string, string> = { script: "script", link: "stylesheet", css: "stylesheet", img: "image", image: "image",
                                       video: "media", audio: "media", iframe: "document" };

export function resources(rum: Recorder): Cleanup {
  let count = 0, view = rum.currentView;
  const obs = observe("resource", (es) => {
    for (const e of es as PerformanceResourceTiming[]) {
      if (rum.currentView !== view) { view = rum.currentView; count = 0; }
      if (["fetch", "xmlhttprequest", "beacon"].indexOf(e.initiatorType) >= 0) continue;   // requests() covers these
      if (e.name.indexOf(rum.opts.endpoint) === 0 || matchesAny(e.name, rum.opts.excludeUrls) || ++count > 150) continue;
      const kind = /\.(woff2?|ttf|otf)(\?|$)/.test(e.name) ? "font" : KIND[e.initiatorType] || "other";
      rum.add({ t: "resource", ts: rum.env.now(), name: kind, src: rum.url(e.name), duration: Math.round(e.duration),
                size: e.transferSize || 0, status: (e as unknown as { responseStatus?: number }).responseStatus || 0 });
    }
  });
  return () => obs && obs.disconnect();
}

/** Clicks as selectors (never the element's text); three clicks on the same element within a second are a rage click.
 * "Same" is the element itself, not its selector: sibling buttons often share one. */
export function actions(rum: Recorder): Cleanup {
  let last: EventTarget | null = null, times: number[] = [];
  const onClick = (ev: MouseEvent) => {
    const sel = selectorOf(ev.target as Element);
    if (!sel) return;
    const now = rum.env.now();
    times = ev.target === last ? times.filter((t) => now - t < 1000).concat(now) : [now];
    last = ev.target;
    rum.add({ t: "action", ts: now, name: "click", target: sel });
    if (times.length === 3) rum.add({ t: "action", ts: now, name: "rage_click", target: sel });
  };
  addEventListener("click", onClick, true);
  return () => removeEventListener("click", onClick, true);
}

/** history.pushState / replaceState / popstate: a new view when the path changes (query and fragment changes are not
 * new pages). */
export function routes(rum: Recorder): Cleanup {
  let path = location.pathname;
  const check = (nav: string) => {
    if (location.pathname !== path) {
      path = location.pathname;
      rum.startView(location.href, nav);
    }
  };
  const push = history.pushState, replace = history.replaceState;
  history.pushState = function (this: History, ...a: Parameters<History["pushState"]>) {
    const r = push.apply(this, a);
    check("route");
    return r;
  };
  history.replaceState = function (this: History, ...a: Parameters<History["replaceState"]>) {
    const r = replace.apply(this, a);
    check("route");
    return r;
  };
  const onPop = () => check("back_forward");
  addEventListener("popstate", onPop);
  return () => {
    history.pushState = push;
    history.replaceState = replace;
    removeEventListener("popstate", onPop);
  };
}
