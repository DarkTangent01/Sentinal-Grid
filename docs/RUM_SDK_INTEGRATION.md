# Sentinel RUM — SDK integration

How to add the Sentinel RUM browser SDK (`rum-sdk/`, package `@sentinel/rum`) to a web application. Architecture:
`SENTINEL_RUM_ARCHITECTURE.md`. Data it sends: `RUM_DATA_MODEL.md`. Privacy: `RUM_PRIVACY.md`.

## 1. Before you start

1. In Sentinel, **RUM → Applications → New application** (administrators). Enter the site's origins (for example
   `https://shop.example.com`, or `https://*.example.com` for every sub-domain) and environments.
2. Copy the **client token** from the dialog: it is shown once. It is public by design (browsers receive it), but it
   identifies the application; rotate it under **Keys** if it should stop working.
3. Note the **application key** (`rum_…`) and the **endpoint** shown under the application's **Install** tab
   (`https://<sentinel host>/api/rum/ingest`).

## 2. Getting the SDK

The SDK is in this repository (`rum-sdk/`); it is not published to a public registry. Build it once:

```bash
cd rum-sdk && npm install && npm run build
```

This produces `dist/index.js` (ES module, with `.d.ts` types) and `dist/sentinel-rum.min.js` (a script-tag bundle that
defines `window.SentinelRUM`, about 17 KB minified, 7 KB gzipped). Then either:

* add it to the application as a local dependency — `npm install ../path/to/rum-sdk` (or publish it to your private
  registry and `npm install @sentinel/rum`), or
* copy `dist/sentinel-rum.min.js` into the site's static files and load it with a `<script>` tag.

Sentinel does not serve the SDK file to customer sites.

## 3. Options

```ts
initSentinelRUM({
  applicationId: "rum_…",                 // required
  clientToken: "rumc_…",                  // required
  endpoint: "https://sentinel.example.com/api/rum/ingest",   // required
  environment: "production",              // must be one of the application's environments; default "production"
  release: "1.4.0",                       // your build id: release comparison and source maps
  sampleRate: 1,                          // 0..1 of sessions; the server's lower value wins
  trackRequests: true, trackResources: true, trackActions: true, trackRouteChanges: true,
  captureConsoleErrors: false,
  excludeUrls: [/\/health$/, "analytics.example.com"],   // requests never recorded
  keepQueryKeys: ["page"],                // query parameters kept; all others removed in the browser
  respectDoNotTrack: true, requireConsent: false,
  globalAttributes: { tenant_tier: "gold" },             // never personal data
  beforeSend: (e) => e,                   // return null to drop an event or a modified copy
  flushIntervalMs: 5000, batchSize: 50, debug: false,
});
```

The returned object (also `getSentinelRUM()`):

| Method | Use |
|---|---|
| `addError(error, attrs?)` | report a caught error (e.g. from an error boundary) |
| `addAction(name, attrs?)` | a business action ("checkout_submitted") |
| `addTiming(name, ms, attrs?)` | a custom duration ("search_results_rendered") |
| `setUser(id \| null)` | identify the user; the SDK sends a SHA-256 hash, and only if the application allows user ids |
| `setConsent(true \| false)` | with `requireConsent`, start or stop recording |
| `setGlobalAttribute(key, value)` | add an attribute to later events |
| `startView(url?)` | report a page view manually (when `trackRouteChanges` is off) |
| `flush()` / `stop()` | send now / stop recording and remove listeners |

Initialise **once**, as early as possible, in the browser only. A second call returns the running instance.

## 4. Frameworks

### Plain JavaScript (script tag)

```html
<script src="/vendor/sentinel-rum.min.js"></script>
<script>
  window.SentinelRUM.initSentinelRUM({
    applicationId: "rum_…", clientToken: "rumc_…",
    endpoint: "https://sentinel.example.com/api/rum/ingest",
    environment: "production", release: "1.4.0",
  });
</script>
```

Place it in `<head>` before other scripts so early errors and the LCP entry are captured.

### React (Vite, Create React App)

```tsx
// src/rum.ts
import { initSentinelRUM } from "@sentinel/rum";
export const rum = initSentinelRUM({
  applicationId: import.meta.env.VITE_RUM_APP, clientToken: import.meta.env.VITE_RUM_TOKEN,
  endpoint: import.meta.env.VITE_RUM_ENDPOINT, environment: import.meta.env.MODE, release: import.meta.env.VITE_RELEASE,
});

// src/main.tsx — import before rendering
import "./rum";

// Error boundary: errors React catches never reach window.onerror
class RumBoundary extends React.Component<{ children: React.ReactNode }> {
  componentDidCatch(error: Error) { rum.addError(error, { boundary: "root" }); }
  render() { return this.props.children; }
}
```

React Router, TanStack Router and other history-based routers are tracked automatically (`trackRouteChanges`).

### Next.js (App Router)

The SDK must run on the client only:

```tsx
// app/rum.tsx
"use client";
import { useEffect } from "react";
import { initSentinelRUM } from "@sentinel/rum";

export function RUM() {
  useEffect(() => {
    initSentinelRUM({
      applicationId: process.env.NEXT_PUBLIC_RUM_APP!, clientToken: process.env.NEXT_PUBLIC_RUM_TOKEN!,
      endpoint: process.env.NEXT_PUBLIC_RUM_ENDPOINT!, environment: process.env.NEXT_PUBLIC_ENV ?? "production",
      release: process.env.NEXT_PUBLIC_RELEASE,
    });
  }, []);
  return null;
}

// app/layout.tsx
import { RUM } from "./rum";
export default function RootLayout({ children }: { children: React.ReactNode }) {
  return <html lang="en"><body><RUM />{children}</body></html>;
}
```

Client-side navigations are page views. Report errors caught by `app/error.tsx` with
`getSentinelRUM()?.addError(error)`. Pages Router: call the same `useEffect` in `pages/_app.tsx`.

### Vue 3

```ts
// main.ts
import { createApp } from "vue";
import { initSentinelRUM } from "@sentinel/rum";
import App from "./App.vue";

const rum = initSentinelRUM({ applicationId: "rum_…", clientToken: "rumc_…",
  endpoint: "https://sentinel.example.com/api/rum/ingest", environment: "production", release: __APP_VERSION__ });
const app = createApp(App);
app.config.errorHandler = (err, _instance, info) => { rum.addError(err, { vue_info: info }); console.error(err); };
app.mount("#app");
```

Vue Router (history mode) is tracked automatically. Nuxt: initialise in a client-only plugin (`plugins/rum.client.ts`).

### Angular

```ts
// rum.ts
import { ErrorHandler, Injectable } from "@angular/core";
import { initSentinelRUM } from "@sentinel/rum";
import { environment } from "./environments/environment";

export const rum = initSentinelRUM({ applicationId: environment.rumApp, clientToken: environment.rumToken,
  endpoint: environment.rumEndpoint, environment: environment.name, release: environment.version });

@Injectable()
export class RumErrorHandler implements ErrorHandler {
  handleError(error: unknown) { rum.addError(error); console.error(error); }
}

// app.config.ts (standalone) or AppModule providers
providers: [{ provide: ErrorHandler, useClass: RumErrorHandler }]
```

Import `./rum` in `main.ts` before `bootstrapApplication`. Angular's error handler swallows errors, so the custom
`ErrorHandler` is needed to report them. With server-side rendering, initialise only when `isPlatformBrowser`.

## 5. Content Security Policy

If the site sends a CSP header, allow the Sentinel host:

```
connect-src 'self' https://sentinel.example.com;
```

With the script-tag bundle served from your own origin no `script-src` change is needed.

## 6. Source maps

Stack traces of minified bundles become readable when the release's source maps are uploaded. Build with source maps
(`build.sourcemap: "hidden"` in Vite, `productionBrowserSourceMaps` in Next.js, `"sourceMap": true` in Angular), keep the
`.map` files **off** the public site, and upload each one with the same `release` the SDK reports:

* UI: **Applications → (application) → Source maps**: enter the release and the bundle path, choose the `.map` file.
* API: `POST /api/rum/applications/{id}/sourcemaps` with JSON `{release, file_url, map}`. Sentinel's API uses
  session cookies with a CSRF token (there are no long-lived API tokens yet), so this suits scripts run by a signed-in
  application manager, not unattended CI. Upload tokens for CI are on the roadmap (`SENTINEL_MODERNIZATION_ROADMAP.md`
  R2.8).

`file_url` is the bundle's path (or full URL) as it appears in stack traces. Maps are limited to 8 MB each.

## 7. Checking the installation

Open the site, then **RUM → Ingestion Health**: accepted events appear within seconds. Refused batches are listed by
reason — `origin_not_allowed` (add the origin), `unknown_key` (wrong or revoked token), `unknown_environment` (add the
environment), `rate_limited`. With `debug: true` the SDK logs what it sends to the browser console.

## 8. What the SDK does not do

* It never reads form values, cookies, local storage contents or page text (clicks are reported as CSS selectors).
* It does not record the screen (no session replay).
* It does not block the page: batches are sent asynchronously, `sendBeacon` on page hide; failures are retried
  (1 s, 5 s, 15 s) and up to 200 events are kept for the current session while offline.
