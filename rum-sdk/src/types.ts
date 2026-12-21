/** Public options of initSentinelRUM (docs/RUM_SDK_INTEGRATION.md). */
export interface RUMOptions {
  /** The application key shown in Sentinel RUM (Applications), e.g. "rum_3f0c...". */
  applicationId: string;
  /** The client token created with the application. Public by design (it is shipped to browsers); rotate it in Sentinel. */
  clientToken: string;
  /** The ingestion URL, e.g. "https://sentinel.example.com/api/rum/ingest". */
  endpoint: string;
  /** Must be one of the application's environments (Applications -> Settings). Default "production". */
  environment?: string;
  /** Your build or version; used for release comparison and source maps. */
  release?: string;
  /** Share of sessions recorded, 0..1 (the server's setting wins when it is lower). Default 1. */
  sampleRate?: number;
  /** Record fetch / XMLHttpRequest calls. Default true. */
  trackRequests?: boolean;
  /** Record resource timings (scripts, stylesheets, images, fonts). Default true. */
  trackResources?: boolean;
  /** Record clicks (as element selectors, never text) and rage clicks. Default true. */
  trackActions?: boolean;
  /** Treat history.pushState / replaceState / popstate as page views (single-page applications). Default true. */
  trackRouteChanges?: boolean;
  /** Also report console.error calls as errors. Default false. */
  captureConsoleErrors?: boolean;
  /** Request URLs (substring or RegExp) never recorded. */
  excludeUrls?: (string | RegExp)[];
  /** Query parameter names kept in URLs; every other query parameter is removed before sending. Default []. */
  keepQueryKeys?: string[];
  /** Do not record when the browser sends Do Not Track or Global Privacy Control. Default true. */
  respectDoNotTrack?: boolean;
  /** Wait for setConsent(true) before recording anything. Default false. */
  requireConsent?: boolean;
  /** Attributes sent with every event (max 20, values up to 256 characters). Never put personal data here. */
  globalAttributes?: Record<string, string | number | boolean>;
  /** Called with each event before it is queued; return null to drop it, or a modified copy. */
  beforeSend?: (event: RUMEvent) => RUMEvent | null;
  /** Flush interval in milliseconds. Default 5000. */
  flushIntervalMs?: number;
  /** Events per request. Default 50 (server limit 500). */
  batchSize?: number;
  /** Write SDK diagnostics to the console. Default false. */
  debug?: boolean;
}

export type EventType = "view" | "vital" | "error" | "resource" | "request" | "action" | "custom";

export interface RUMEvent {
  t: EventType;
  ts: number;
  url?: string;
  view?: string;
  [key: string]: unknown;
}

export interface RemoteConfig {
  sample_rate?: number;
  error_sample_rate?: number;
  keep_query_keys?: string[];
  respect_dnt?: boolean;
  require_consent?: boolean;
}

/** The browser objects the SDK uses; injected so the core runs (and is tested) without a real browser. */
export interface Env {
  now(): number;
  location(): string;
  referrer(): string;
  userAgentDnt(): boolean;
  online(): boolean;
  /** Network Information API effective type ("4g", "3g", ...), "" where unsupported. */
  connection?(): string;
  storage: { get(key: string): string | null; set(key: string, value: string): void; remove(key: string): void } | null;
  local: { get(key: string): string | null; set(key: string, value: string): void; remove(key: string): void } | null;
  random(): number;
  randomId(): string;
  setTimeout(fn: () => void, ms: number): unknown;
  clearTimeout(handle: unknown): void;
  fetch?: (url: string, init: { method: string; body: string; headers: Record<string, string>; keepalive: boolean; credentials: "omit" }) =>
    Promise<{ status: number; json(): Promise<unknown> }>;
  sendBeacon?: (url: string, body: string) => boolean;
  log(...args: unknown[]): void;
}
