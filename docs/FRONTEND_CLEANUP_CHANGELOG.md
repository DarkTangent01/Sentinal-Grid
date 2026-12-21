# Frontend modernization changelog (2026-12-20)

Findings referenced (N1, S1, U3…) are in `FRONTEND_ARCHITECTURE_AUDIT.md`. Not deployed, not committed.

## Navigation
- `src/lib/navigation/`: one file per product (`grid.ts`, `nms.ts`, `sim.ts`, `rum.ts`), `shared.ts` (administration per product), `types.ts`, `resolve.ts` (`resolveNav`, `navOf`, `entryAt`, `deniedAt`, `navEntries` with stable ids). Entries moved verbatim from `lib/products.ts` (N4).
- Entries can require a permission (`nms.*`, `sim.*`) or a server feature: NMS Device Access entries and SIM Change History now follow the API's own checks (N2); "Change Requests" is hidden while `nms_config_changes_enabled` is off.
- Administration per product (N1): SIM no longer shows Log Sources or Notifications; RUM no longer shows Log Sources, and its two admin groups merged into one.
- The unused `planned` entry type was removed (the brief forbids placeholders).
- A route guard shows "No access to …" for admin-only or permission-gated pages and tabs (N3). The API still refuses on its own.

## Backend (additive, no migration)
- `/api/auth/me` and the login response include `permissions` (NMS + SIM) and `features`.
- `PUT /auth/me/preferences` accepts `default_product: "rum"` (N7, bug).
- `GET /api/alert-rules` lists only the account's products' rules, with optional `?product=` (S1, a small product-boundary leak).

## UI consistency
- One `PageHeader`, plus `PageState` (access denied / not found) and `ConfirmDialog` (built on `Modal`) in `components/ui.tsx`. SIM `PageHead` and RUM `RumHead` are now aliases (U1, U2, U6). Deployments and both Interfaces pages converted. The IaC hand-built dialog was replaced (U3), and the NMS dashboard "Loading…" text now uses `Loading` (U4).
- Settings → Detection rules shows the current product's rules; it is hidden in SIM.
- The firewall DEMO MODE banner shows only in Grid and NMS (S2).
- New static guards in `uiConsistency.test.ts`: only `PageHeader` draws page titles; no hand-built overlays; navigation only in `lib/navigation/`.

## Not changed (decisions or larger follow-ups)
- NMS regrouping (91 entries, N5), Reports per product (S3, needs a backend field), replacing 50 `window.confirm` calls (U5), and in-page titles on Grid/NMS pages (their title is the header breadcrumb).

# UI/UX rebuild, pass 1 (2026-12-21)

Not deployed, not committed. Report: `UI_REBUILD_REPORT.md`.

## Design system
- Palette from the brief:
  - Day theme is the default.
  - One Sentinel blue (#2563EB / #1D4ED8) for all products.
  - #F8FAFC background, white cards, #111827 text, #64748B secondary text, #E2E8F0 borders.
  - Semantic colours: #16A34A, #D97706, #DC2626, #0284C7.
- Sidebar is #111827 in both themes (`.nav-dark`).
- Chart palette leads with blue.

## Shell
- Header gained:
  - search button and Ctrl/⌘ K palette;
  - notifications (open alerts per product);
  - help menu;
  - account menu (preferences, theme, switch workspace, sign out).
- Route error boundary with a page-shaped loading skeleton.
- Toast notifications: `toast()`, and mutations opt in with `meta.toast`.
- Workspace screen rebuilt:
  - four equal cards: mark, name, kind, description, four capabilities;
  - live open-alert status;
  - "Open workspace" action and the remember-workspace option.
- Sign-in screen names all four products.

## Components
- `DataTable`: sort, search, column visibility, pagination, selection, CSV export, and loading / empty / error states.
  Adopted on RUM Applications, with Monitoring, Data collection and Installation status from `/rum/summary`.
- `Dropdown` menu primitive.

## Fixes
- Settings → Preferences:
  - timezone and start-product saves now report failures;
  - RUM is no longer labelled "Sentinel SIM";
  - the password fields clear after a change.
- SIM IP Addresses accepts `?q=` (used by search results).

## Backend
- `/auth/me` permissions: products register their permission functions (`api/auth.py` `PERMISSION_SOURCES`), so shared code does not import NMS / SIM. This restores the product-boundary test.

## Removed
- Inline `GlobalSearch` in `Layout.tsx`, replaced by the palette.
- Per-product accent themes (`:root[data-product=…]` CSS and the indigo accent scale in `tailwind.config.js`).
- Decorative backdrop grid in `AuthShell`.
- The `msg` status line in Settings → Preferences, replaced by toasts.

No routes were removed.

# UI/UX rebuild, pass 2: Sentinel Grid (2026-12-21)

## Dashboard (`pages/Dashboard.tsx`)
- Added a "Security Dashboard" page header.
- Every KPI has an explanation (`Kpi hint`: tooltip and screen-reader text). No trends are shown, because the API
  returns none.
- New "Geographic traffic distribution" map (`/api/geo/summary`). The dashboard now has all 10 charts of the brief.
- New "Top talkers" table: source IPs, destination IPs, ports and applications, 50 rows each.
  - Sort, filter, column choice and CSV export.
  - Row actions: Investigate and Events.
  - A details drawer shows the entity's top counterparts, from `/analytics/top/*` filtered on the entity.
- New "Recent security alerts" table: open Grid alerts; each row opens the alert.

## Alerts (`pages/Alerts.tsx`)
- `DataTable` with server paging (50 per page). It previously loaded only the newest 200 of 659.
- Filters: severity and source IP (server-side).
- Column choice and CSV export of the current page.
- Bulk "Investigating" (assigns to you) and "Resolve". Each change goes through the existing audited
  `PATCH /alerts/{id}`, with toast feedback.
- Page title per product: Security Alerts, Network Alerts or RUM Alerts.

## Incidents (`pages/Incidents.tsx`)
- `DataTable` with server paging. It previously made one request capped at 200, so beyond 200 incidents the rest were never shown; there are 186 today.
- Filters: text search (API `q`) and severity.
- Column choice and CSV export.
- Page header.

## Page titles (all products)
- The shell renders the standard `PageHeader` (the navigation label) for pages that do not draw their own.
- Pages with `PageHeader`, or a detail page calling `useOwnPageHeader()`, suppress it before paint.
- 26 pages checked, one `<h1>` each.
- A guard test fails if a page draws an `<h1>` without telling the shell.

# UI/UX rebuild, pass 3: Sentinel NMS (2026-12-21)

## Network Dashboard (`pages/nms/NmsDashboard.tsx`)
- Page header, and a new "Network health" row with the brief's ten headline figures, each explained (`Kpi hint`):
  total / online / offline devices, polling failed / not polled, interface availability, network availability (30 d),
  active network alerts, interfaces over 80 % utilised, WAN links up, ISP availability (24 h).
- Every figure comes from an API the page already used, plus `/api/wan/summary?group=isp` for ISP availability.
- Interface availability counts only devices whose last poll is current. Stale devices are left out, so a
  disconnected network does not show its last-known interface states as live.
- The device tiles open the Devices list filtered by state.

## Devices and interfaces (`pages/switches/SwitchesPage.tsx`)
- Devices and Interfaces lists moved to `DataTable` (server paging, column choice, CSV export of the page).
  The existing filters, sort and the full "Export CSV" are unchanged.
- Secondary columns start hidden: firmware, serial, location, SNMP version, PoE, coverage; duplex, CRC, sample.

## Alert links
- Device and wireless AP alert links open the Network Alerts list (`product=nms`); the firewall alerts shown on a
  device's site open Security Alerts. TACACS+ alerts are security alerts by rule and keep their link.

## Shared
- `DataTable` headers no longer take the column's cell classes (headers were picking up monospace and small text).

# UI/UX rebuild, pass 4: Sentinel SIM (2026-12-21)

SIM already met most of the brief: measured overview KPIs and charts, server-side filters and sort, audited bulk edits,
NMS import, discovery reconciliation and change history. This pass moves its main lists onto the shared table.

- **Device Inventory** (`pages/sim/Devices.tsx`): `DataTable` with server sort (column headers, kept in the URL),
  server paging, row selection, column choice and CSV export of the page. The existing bulk bar (set status /
  lifecycle / role / site / owner, archive, restore, each confirmed and recorded in change history) now appears in
  the table's selection bar. The full "Export CSV" and filters are unchanged.
- **IPAM Prefixes and Addresses** (`pages/sim/Ipam.tsx`): `DataTable` with server paging, column choice and CSV
  export. Prefixes keep the server's tree order and depth indentation; Addresses keep the Edit action.

# UI/UX rebuild, pass 5: Sentinel RUM (2026-12-21)

RUM already had every page in the brief except reports and a separate geography page (backend items 8 and 9).
This pass moves its four main lists onto the shared table: sort, filter, column choice and CSV export.

- **Pages** (`pages/rum/Performance.tsx`): page groups with views, sessions, errors and 75th-percentile vitals.
  Most viewed first; vitals sort numerically with blanks last. The error count still opens that page's errors.
- **API Monitoring**: endpoints, busiest first, with p50 / p95 / p99 and error rate.
- **JavaScript Errors** (`pages/rum/Errors.tsx`): error groups; the status and message filters still run on the server.
- **Sessions** (`pages/rum/Sessions.tsx`): the latest 200 sessions; release starts hidden.
- The page-local `useSort` helper was removed (`DataTable` sorts).

# UI/UX rebuild, pass 6: tab strip and remaining SIM lists (2026-12-21)

## Tabs (`components/ui.tsx`, all products)
- Long tab strips no longer wrap onto a second row (Wireless has 18 tabs; Devices, SIM and others also wrapped on
  narrower screens). Tabs that fit stay on one line; the rest go into a "More" menu at the end.
- When the selected tab is in the menu, the menu button shows that tab's name, highlighted.
- Arrow keys, Home and End still move through every tab; Escape or a click outside closes the menu.
- Widths are measured from a hidden copy of the strip and recalculated on resize. At 375 px the Devices page shows
  three tabs and "More", with no sideways scrolling.

## SIM lists on `DataTable`
- VLANs, VRFs, circuits and providers: sort, column choice, CSV export; the existing server filters are unchanged.
  Rows keep their Edit action; a circuit row still opens its drawer.
- Provider portal links open only for http(s) addresses (the API already refuses other schemes).

## DataTable
- Empty text cells ("") show a dash, as null cells already did.

# Header filter bar only where it applies (2026-12-21)

- The time range, firewall, site and auto-refresh controls showed on almost every page, including pages that ignore
  them (Alerts, Incidents, SOC Overview, the NMS dashboard, Devices, Wireless, ISP, Settings).
- Pages now declare what they read (`lib/context.tsx`): `useData` declares all four controls, `useGlobal()` declares
  time range, firewall and site, and Workbooks also declares auto-refresh. The shell (`useGlobalControls`,
  `useScopeUsage`) shows only the declared controls and hides the row when none is declared.
- The hand-kept list of excluded paths (`OWN_FILTERS`) is gone; new pages get the right controls automatically.
- Checked on 19 pages: the Grid dashboard, Explorer and Geography show all four; Search, Firewall Health, VPN
  tunnels and BGP show time range, firewall and site (auto-refresh never affected them); the others show none.

# Sign-in page rebuild (2026-12-21)

- `pages/Login.tsx` rebuilt from the reference design: header (mark, Day / Night / System theme, live System Status),
  platform introduction with the four products in a 2 × 2 grid, the platform illustration, and the sign-in card.
- Authentication is unchanged: `POST /api/auth/login` (httpOnly session cookie + CSRF cookie), then `App` reloads
  `/auth/me` and routes by role and product access. The password stays in component state only and is cleared after a
  failed attempt.
- New components: `components/auth/` (`AuthHeader`, `AuthFooter`, `SystemStatus`, `AuthField`, `PasswordField`,
  `LoginForm`, `loginErrors.ts`) and `components/branding/` (`ProductCard`, `PlatformIllustration`, `WaveField`).
- Errors: required fields and the backend length limits are checked before sending; 401, 429, 5xx and network
  failures each get a plain message, and backend detail text is never shown (`loginErrors.test.ts`).
- System Status polls the public readiness probe `GET /api/ready` every 60 s (operational / degraded / unreachable).
- Not available in the backend, so not shown: SSO / SAML sign-in and self-service password recovery. "Forgot
  password?" explains that an administrator resets passwords (Settings → Users) and that a lock clears after 15 minutes.
- Product cards keep each product's established accent (Grid teal, NMS indigo, SIM amber, RUM rose) rather than the
  reference's blue Grid card, so a product has one colour everywhere.
- The illustration shows only on screens at least 1024 × 860, so the page fits without scrolling at 1280 × 800 and
  1024 × 768; below 1024 px the sign-in card comes first. Screenshots: `docs/ui/screenshots/login-*`.
