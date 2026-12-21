// Sentinel RUM: metric definitions, ratings and formatting (pure; tested in model.test.ts). The thresholds mirror
// backend/app/rum/model.py (Google web.dev, assessed at the 75th percentile).

export type Rating = "good" | "needs-improvement" | "poor" | "";
export type Metric = "LCP" | "INP" | "CLS" | "FCP" | "TTFB" | "DCL" | "LOAD";

export const VITALS: Record<string, { label: string; good: number | null; poor: number | null; unit: "ms" | ""; help: string }> = {
  LCP: { label: "Largest Contentful Paint", good: 2500, poor: 4000, unit: "ms", help: "When the main content finished rendering." },
  INP: { label: "Interaction to Next Paint", good: 200, poor: 500, unit: "ms", help: "How quickly the page responds to clicks, taps and keys." },
  CLS: { label: "Cumulative Layout Shift", good: 0.1, poor: 0.25, unit: "", help: "How much visible content moves unexpectedly." },
  FCP: { label: "First Contentful Paint", good: 1800, poor: 3000, unit: "ms", help: "When the first text or image appeared." },
  TTFB: { label: "Time to First Byte", good: 800, poor: 1800, unit: "ms", help: "Server and network time before the first byte of the page." },
  DCL: { label: "DOM Content Loaded", good: null, poor: null, unit: "ms", help: "HTML parsed and deferred scripts run." },
  LOAD: { label: "Page Load", good: null, poor: null, unit: "ms", help: "The load event: the page and its resources finished loading." },
};
export const CORE: Metric[] = ["LCP", "INP", "CLS"];
export const METRICS: Metric[] = ["LCP", "INP", "CLS", "FCP", "TTFB", "DCL", "LOAD"];
export const PERCENTILES = ["p50", "p75", "p90", "p95", "p99"] as const;
/** Bucket size in seconds of each range (backend/app/rum/analytics.py RANGES). */
export function stepOf(range: string): number {
  return ({ "15m": 60, "1h": 60, "6h": 300, "24h": 900, "7d": 10800, "30d": 86400 } as Record<string, number>)[range] || 900;
}

export const RANGES: [string, string][] = [["15m", "15 minutes"], ["1h", "1 hour"], ["6h", "6 hours"], ["24h", "24 hours"], ["7d", "7 days"], ["30d", "30 days"]];

export function rate(metric: string, value: number | null | undefined): Rating {
  const v = VITALS[metric];
  if (!v || v.good === null || v.poor === null || value === null || value === undefined || !Number.isFinite(value)) return "";
  return value <= v.good ? "good" : value > v.poor ? "poor" : "needs-improvement";
}

/** 1234 ms -> "1.23 s"; 87 ms -> "87 ms"; CLS 0.1234 -> "0.123". */
export function fmtMetric(metric: string, value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return "—";
  if (VITALS[metric]?.unit === "") return value.toFixed(3);
  return fmtMs(value);
}

export function fmtMs(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return "—";
  if (value >= 1000) return `${(value / 1000).toFixed(value >= 10000 ? 1 : 2)} s`;
  return `${Math.round(value)} ms`;
}

export const RATING_LABEL: Record<string, string> = { good: "Good", "needs-improvement": "Needs improvement", poor: "Poor", "": "No rating" };
export const RATING_CLS: Record<string, string> = { good: "text-emerald-400", "needs-improvement": "text-amber-400", poor: "text-red-400", "": "text-muted" };
export const RATING_BG: Record<string, string> = { good: "bg-emerald-500", "needs-improvement": "bg-amber-500", poor: "bg-red-500" };

export function scoreTone(score: number | null | undefined): "ok" | "warn" | "bad" | undefined {
  if (score === null || score === undefined) return undefined;
  return score >= 75 ? "ok" : score >= 50 ? "warn" : "bad";
}

/** Shares of a rating distribution, in percent (0 when empty). */
export function shares(d: Record<string, number> | undefined): { good: number; ni: number; poor: number; total: number } {
  const good = d?.good || 0, ni = d?.["needs-improvement"] || 0, poor = d?.poor || 0;
  const total = good + ni + poor;
  const pct = (n: number) => (total ? (100 * n) / total : 0);
  return { good: pct(good), ni: pct(ni), poor: pct(poor), total };
}

export const FILTER_KEYS = ["env", "release", "page", "browser", "os", "device", "country"] as const;
export type FilterKey = (typeof FILTER_KEYS)[number];
export const FILTER_LABEL: Record<FilterKey, string> = { env: "Environment", release: "Release", page: "Page", browser: "Browser", os: "OS",
  device: "Device", country: "Country" };

export const DIMENSIONS: [string, string][] = [["browser", "Browser"], ["os", "Operating system"], ["device", "Device class"], ["country", "Country"],
  ["region", "Region"], ["env", "Environment"], ["release", "Release"], ["page", "Page"], ["connection", "Connection"]];
export const BREAKDOWN_METRICS: [string, string][] = [["views", "Page views"], ["sessions", "Sessions"], ["errors", "Errors"],
  ["api_error_pct", "API error %"], ["lcp", "LCP p75"], ["inp", "INP p75"], ["cls", "CLS p75"], ["fcp", "FCP p75"], ["ttfb", "TTFB p75"], ["load", "Page load p75"]];

/** Format a breakdown value by its metric key. */
export function fmtBreakdown(metric: string, v: number | null | undefined): string {
  if (v === null || v === undefined) return "—";
  if (metric === "api_error_pct") return `${v.toFixed(1)}%`;
  const m = metric.toUpperCase();
  if (VITALS[m]) return fmtMetric(m, v);
  return Number(v).toLocaleString();
}

export function fmtDelta(cur: number | null | undefined, prev: number | null | undefined, lowerIsBetter = true): { text: string; tone: "ok" | "bad" | "" } {
  if (cur === null || cur === undefined || prev === null || prev === undefined || prev === 0) return { text: "", tone: "" };
  const d = ((cur - prev) / Math.abs(prev)) * 100;
  if (Math.abs(d) < 0.5) return { text: "±0%", tone: "" };
  const better = lowerIsBetter ? d < 0 : d > 0;
  return { text: `${d > 0 ? "+" : ""}${d.toFixed(0)}%`, tone: better ? "ok" : "bad" };
}

/** Snippet for the install guide. The client token is shown once, at creation; the guide uses a placeholder. */
export function snippet(kind: "npm" | "script", appKey: string, endpoint: string, env: string): string {
  const opts = `{\n  applicationId: "${appKey}",\n  clientToken: "<client token>",\n  endpoint: "${endpoint}",\n  environment: "${env}",\n  release: "<your release>",\n}`;
  if (kind === "script") {
    return `<script src="/vendor/sentinel-rum.min.js"></script>\n<script>\n  window.SentinelRUM.initSentinelRUM(${opts.replace(/\n/g, "\n  ")});\n</script>`;
  }
  return `import { initSentinelRUM } from "@sentinel/rum";\n\ninitSentinelRUM(${opts});`;
}
