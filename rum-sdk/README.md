# @sentinel/rum — Sentinel RUM browser SDK

Real User Monitoring for web applications: Core Web Vitals (LCP, INP, CLS, FCP, TTFB), page load timings, JavaScript
errors, fetch/XHR calls, resource timings, clicks and rage clicks, and single-page-application route changes, sent to
Sentinel RUM. No runtime dependencies; about 17 KB minified (7 KB gzipped) as a script bundle.

```ts
import { initSentinelRUM } from "@sentinel/rum";

initSentinelRUM({
  applicationId: "rum_…",          // Sentinel → RUM → Applications
  clientToken: "rumc_…",           // shown once when the application or key is created
  endpoint: "https://sentinel.example.com/api/rum/ingest",
  environment: "production",
  release: "1.4.0",
});
```

Framework guides (React, Next.js, Vue, Angular, script tag), all options, source maps and CSP:
[`docs/RUM_SDK_INTEGRATION.md`](../docs/RUM_SDK_INTEGRATION.md). Privacy: [`docs/RUM_PRIVACY.md`](../docs/RUM_PRIVACY.md).

## Develop

```bash
npm ci
npm run typecheck
npm test           # vitest, no browser needed: browser objects are injected (src/types.ts Env)
npm run build      # dist/index.js (+ .d.ts) and dist/sentinel-rum.min.js (window.SentinelRUM)
```

In this repository the frontend's TypeScript, Vitest and esbuild can be used instead of installing them again
(`../frontend/node_modules/.bin/tsc -p .`, `../frontend/node_modules/.bin/vitest run`, `node scripts/bundle.mjs`).

## Layout

| File | Role |
|---|---|
| `src/index.ts` | `initSentinelRUM`, `getSentinelRUM`, browser wiring (listeners, page hide, online) |
| `src/core.ts` | `Recorder`: consent / Do Not Track / sampling, views, events, user hash, remote config |
| `src/collectors.ts` | PerformanceObserver vitals, errors, fetch/XHR, resources, clicks, routes |
| `src/transport.ts` | batching, retry (1 s, 5 s, 15 s), offline buffer (200 events, same session), `sendBeacon` |
| `src/privacy.ts` | URL sanitising (query strings, credentials, fragments, e-mail addresses), element selectors |
| `src/sampling.ts` | FNV-1a + fmix32 session hash, identical to the server (`backend/app/api/rum_ingest.py`) |
| `src/session.ts` | session id in `sessionStorage`: 30 minutes idle, 4 hours maximum |

## Guarantees

* Never throws into the host application after `initSentinelRUM` returns; collectors that fail are skipped.
* Never reads form values, page text, cookies or storage contents; never records the screen.
* The server can lower sampling and tighten privacy settings (returned with every batch); it can never raise them.
