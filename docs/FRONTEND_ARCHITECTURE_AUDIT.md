# Sentinel frontend architecture audit (2026-12-20)

Read-only audit of `frontend/` before the product-navigation and consistency work. Everything below was checked in
the source; numbers come from the commands named. Changes made afterwards are in `FRONTEND_CLEANUP_CHANGELOG.md`.

## 1. Stack

| Area | What is used | Where |
|---|---|---|
| Framework | React 18.3, TypeScript 5.6, Vite 6.4 | `package.json` |
| Routing | React Router 6.30, one `<Routes>` tree; every page lazy-loaded (`page()` = `React.lazy`) | `src/App.tsx` |
| Server state | TanStack Query 5 (`useQuery`; `useData` adds the global range / firewall filter and auto-refresh) | `src/lib/context.tsx` |
| Client state | React state + `localStorage` / `sessionStorage` (sidebar, range, last product). No global store | `context.tsx`, `products.ts`, `Sidebar.tsx` |
| API | one client `api()` (cookie session, CSRF header, `AbortSignal`, 401 → sign-in) | `src/lib/api.ts` |
| Styling | Tailwind 3.4 on CSS variables (RGB triplets) for every colour; component classes in `index.css` (`.card`, `.btn`, `.tbl`, `.input`, `.pill`, `.menu`) | `src/index.css`, `tailwind.config.js` |
| Themes | dark (default) / light / system, saved on the account; per-product accent via `html[data-product]` | `src/lib/theme.tsx`, `index.css` |
| Charts | ECharts 5.5, tree-shaken registration; shared wrappers `Chart`, `TimeChart`, `BarList`, … | `src/lib/echarts.ts`, `components/Chart.tsx`, `components/charts.tsx` |
| Icons | inline 24×24 stroke SVG set (`ICONS`, 48 glyphs); no icon library | `components/Sidebar.tsx` |
| Fonts | Inter Variable (self-hosted, `@fontsource-variable/inter`) | `main.tsx` |
| Tests | Vitest: pure logic (products, chart data, formatting, models) + static UI guards over every `.tsx` | `src/**/*.test.ts` |
| Builds | combined app, plus one-product builds (`build:grid|nms|rum`, `VITE_PRODUCT`) that drop the other products' routes | `vite.config.ts`, `App.tsx` `WITH_*` |

No UI library, no CSS-in-JS, no icon or date library: the dependency list is ten runtime packages.

## 2. Product model

Four products in one app and one session: **Sentinel Grid** (the SIEM), **Sentinel NMS**, **Sentinel SIM**,
**Sentinel RUM**. "Grid" is the product's established name for the SIEM and is kept (the brief's "SIEM").

* **Ownership.** `lib/products.ts` `OWN` maps path prefixes to a product; `productOfLocation()` resolves the product
  of a URL. Shared pages (alerts, reports, notifications, settings, assets, log sources, deployments) have no owner
  and keep the product the user was in (`sessionStorage`).
* **Access.** `/api/auth/me` returns the account's effective `products`. The shell (`App.tsx` `Shell`) refuses a page
  of a product the account may not use (`ProductDenied`). The API enforces the same boundary independently
  (`backend/app/products.py` `PATH_PRODUCT`, middleware), so hiding is never the control.
* **Switcher.** Sidebar header menu (`Sidebar.tsx`): product mark, name, kind, current marker; lists only the
  account's products; returns to the last page visited in that product (`lastPathOf`). `/select-product` is the
  full-screen selector (after sign-in when no default product is set). No re-login on switch.
* **Navigation.** `lib/products.ts` holds every product's groups (`ALL_NAV`) and one shared "Administration" group;
  `filterNav` drops items a single-product build does not serve; `activeItem` resolves the highlighted entry
  (path + `?tab=`). The breadcrumb and the document title come from the same definition.

### Route hierarchy (from `App.tsx`)

| Owner | Routes | Examples |
|---|---|---|
| Grid | 32 | `/grid`, `/soc`, `/incidents/:id`, `/explorer`, `/investigate/:ip`, `/hunting`, `/workbooks/:id` |
| NMS | 29 | `/nms`, `/nms/traffic`, `/switches/:id/interfaces/:ifindex`, `/isp`, `/wireless`, `/policies/:fw/:vdom/:pid` |
| SIM | 16 | `/sim`, `/sim/devices/:id`, `/sim/ipam/:tab`, `/sim/topology`, `/sim/reconciliation` |
| RUM | 16 | `/rum`, `/rum/applications/:id`, `/rum/errors/:gid`, `/rum/sessions/:sid` |
| Shared | 10 | `/alerts`, `/reports`, `/notifications`, `/settings`, `/admin/deployments`, `/select-product`, `/no-access`, `*` |

Complete list with sources: `FRONTEND_ROUTE_INVENTORY.md` (generated, 103 entries including redirects).

### Navigation size (from `lib/products.ts`)

| Product | Groups | Sidebar entries | Distinct pages behind them |
|---|---|---|---|
| Grid | 6 (+ Administration) | 29 | 29 |
| NMS | 14 (+ Administration) | 91 | 28 — most entries open a tab (`?tab=`) of one page |
| SIM | 6 (+ Administration) | 19 | 16 |
| RUM | 8 (+ Administration) | 15 | 13 |

### Component hierarchy

```
main.tsx → ThemeProvider → QueryClientProvider → BrowserRouter → App
  App: /auth/me → Login | SplashScreen | Routes
    /select-product → ProductSelect          /no-access → NoAccess
    * → Shell (product from URL) → FilterProvider → Layout
          Layout: Sidebar (switcher, nav, user) + header (breadcrumb, refresh, theme, global filters) + <main>
          main: ProductDenied | Pages (Suspense → lazy page)
pages/<product>/… use components/ui.tsx (Card, Kpi, Tabs, Modal, Drawer, Loading, Empty, TableWrap, Pager, SortTh, Field…)
                  and components/charts.tsx (TimeChart, BarList, Donut…) / Chart.tsx (raw ECharts option)
```

## 3. Findings

### 3.1 Navigation and product boundaries

| # | Finding | Evidence | Severity |
|---|---|---|---|
| N1 | The shared "Administration" group is the same in every product: **Log Sources** (firewall syslog, a Grid concern) appears in Sentinel SIM and Sentinel RUM; **Notifications** appears in SIM, which raises no alerts | `products.ts` `ALL_ADMIN` | medium — cross-product module in a product sidebar |
| N2 | Navigation knows only `admin` items. Real fine-grained permissions exist for NMS (`nms.*`, 20) and SIM (`sim.*`, 10) but the frontend cannot see them: `/auth/me` does not return them (only `/api/access/me` and `/api/sim/me` do) | `backend/app/access/rbac.py`, `sim/rbac.py`, `api/auth.py user_out` | medium — entries shown that end in a 403 (e.g. NMS Credential Vault, Access Audit, SIM Change History for a read-only account) |
| N3 | Admin-only pages opened directly by a non-admin (`/notifications`, `/admin/deployments`) render the page and then fail on its API calls instead of an access-denied state | `App.tsx` routes; API `require_admin` | low — backend refuses; UX only |
| N4 | One central file holds registry, ownership, four products' navigation and session helpers (266 lines); item records have no id, description, permission or feature field | `products.ts` | maintainability |
| N5 | NMS sidebar: 91 entries over 14 groups for 28 pages (tab deep links). Groups fold unless they hold the current page, so it is usable, but it is the densest navigation in the platform | `products.ts` NMS | design decision — see §5 |
| N6 | Feature availability is not modelled. The only server feature switches that change what a page can do are `nms_config_changes_enabled` and `access_terminal_enabled`; pages already explain the disabled state. No tenant model exists (single-tenant deployment; SIM "tenants" are IPAM objects) | `backend/app/config.py` | informational |
| N7 | `PUT /auth/me/preferences` rejects `default_product: "rum"`: a RUM user cannot start in RUM | `api/auth.py` `PrefsIn` pattern `^(grid|nms|sim|none)$` | bug |

### 3.2 Shared pages that mix products

| # | Finding | Evidence |
|---|---|---|
| S1 | `GET /api/alert-rules` returns every product's rules to any signed-in account; Settings → "Detection rules" therefore lists SIEM, NMS and RUM rules in every product (a RUM-only account sees SIEM rule thresholds) | `api/alerts.py:121` |
| S2 | The firewall "DEMO MODE" banner (synthetic firewall events) shows on SIM and RUM pages | `Layout.tsx` |
| S3 | Reports: Grid ("Security Reports") and NMS ("Network Reports") open the same page with the same definitions and a mixed section list. Report definitions have no product, so a clean split needs a backend field | `pages/Reports.tsx`, `SECTION_LABEL` |

### 3.3 UI consistency (details: `UI_CONSISTENCY_AUDIT.md`)

Shared components are already the norm (survey over 131 `.tsx` files, 21.7 k lines):
`Card` in 109 files, `Loading` 105, `Empty` 105, `.tbl` tables 104 (all tables, enforced by test), `TableWrap` 96,
`Kpi` 52, `Modal` 44, `Tabs` 40, `Pager` 32. A static test suite (`lib/uiConsistency.test.ts`) already forbids hex
colours, untokenised CSS variables, unstyled tables, private pagers, mouse-only table rows and unlabelled fields.

Remaining inconsistencies:

| # | Finding | Evidence |
|---|---|---|
| U1 | Three page-header conventions: Grid / NMS pages have no page heading (the header breadcrumb names the page; the page has **no `<h1>`**); SIM uses `PageHead` (`.page-title`, 22 px); RUM uses `RumHead` (18 px, its own classes); eight detail pages write their own `<h1>` | `sim/common.tsx:66`, `rum/common.tsx:98`, `grep '<h1'` |
| U2 | Two duplicate header components (`PageHead`, `RumHead`) with the same props | as above |
| U3 | One hand-built modal overlay (IaC change viewer) instead of `Modal` | `pages/iac/common.tsx:115` |
| U4 | NMS dashboard renders a literal "Loading…" instead of `Loading` | `pages/nms/NmsDashboard.tsx:137` |
| U5 | 50 `window.confirm()` calls (29 files) for destructive actions: native dialog, unthemed | `grep 'confirm('` |
| U6 | Access-denied and not-found notices are private to `App.tsx` (`Notice`) and not reusable by pages | `App.tsx` |

### 3.4 Not problems (checked)

* No orphan routes, no navigation entry to a missing route, no unreachable source file, no unused dependency
  (`FRONTEND_CLEANUP_PLAN.md`, re-checked with `backend/tools/frontend_routes.py`).
* Route-level code splitting is in place (58 chunks; entry 83 KB gzip — `FRONTEND_PERFORMANCE_REPORT.md`).
* Refresh and direct navigation work for every route: nginx serves `index.html` for unknown paths and the shell
  derives the product from the URL.
* Keyboard: skip link, tabs with arrow keys, focus-visible ring, `aria-current` in navigation, labelled icon buttons.

## 4. Changes made from this audit

Implemented incrementally, tests after each step (`FRONTEND_CLEANUP_CHANGELOG.md`, `FRONTEND_TEST_REPORT.md`):

1. Navigation moved to `src/lib/navigation/` (one file per product + `shared.ts`) with typed items (`id`, `label`,
   `to`, `icon`, `group`, `permission`, `adminOnly`, `feature`, `description`) and one resolver
   (`resolveNav`) that applies product, build, role, permission and feature availability (N1, N2, N4).
2. `/auth/me` returns the account's effective `permissions` (NMS + SIM) and `features`; navigation hides entries
   the account cannot use; admin / permission routes show an access-denied state (N2, N3, N6).
3. Administration group per product (N1); `default_product: "rum"` accepted (N7).
4. `/api/alert-rules` filtered to the account's products (+ `?product=`); Settings shows the current product's rules (S1).
5. Demo banner only in Grid and NMS (S2).
6. One `PageHeader` and shared `AccessDenied` / `NotFound` states; SIM and RUM headers use it (U1, U2, U6); U3, U4 fixed.

## 5. Left as decisions for the product owner

* **NMS navigation regrouping (N5).** The brief's suggested NMS grouping (Network Monitoring / Traffic Analytics /
  Discovery / Alerting / Reporting / Administration) would move most of the 91 entries; the current groups were
  requested feature by feature. Not changed without a decision; `PRODUCT_NAVIGATION_MATRIX.md` lists every entry.
* **Reports per product (S3)** needs a `product` field on report definitions (additive migration).
* **Confirm dialogs (U5):** replacing 50 native confirms with a themed `ConfirmDialog` touches 29 files; worth doing
  as its own change.
