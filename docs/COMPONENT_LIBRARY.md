# Sentinel component library

The shared components every product uses (`frontend/src/components/`). Use these before writing markup; the static
guards in `src/lib/uiConsistency.test.ts` fail the build when a page draws its own page title or dialog overlay, or
defines navigation outside `lib/navigation/`. Design tokens: [SENTINEL_DESIGN_SYSTEM.md](SENTINEL_DESIGN_SYSTEM.md).

Usage counts are as of 2026-12-20, from the audit survey.

## Layout and navigation

| Component | File | Use |
|---|---|---|
| `Layout` | `Layout.tsx` | Application shell: sidebar, header, scope bar, `<main>`. Rendered once by `App`. |
| `Sidebar`, `ICONS` | `Sidebar.tsx` | Product navigation from `resolveNav()`. `ICONS` is the one icon set (inline SVG). |
| `CommandPalette` | `CommandPalette.tsx` | Global search (Ctrl/⌘ K): pages, live product results, Grid entity jumps, recent searches. Loaded lazily. |
| `Notifications`, `HelpMenu`, `ProfileMenu`, `SearchButton` | `HeaderMenus.tsx` | Header tools. Notifications list the product's open alerts (none in SIM). |
| `PageHeader` | `ui.tsx` | The page title (h1), one-line description and actions. The only place `.page-title` is drawn. SIM `PageHead` and RUM `RumHead` are aliases. |
| `PageTitle`, `useOwnPageHeader` | `ui.tsx` | The shell shows `PageTitle` (navigation label) for pages without a `PageHeader`; a detail page that draws its own `<h1>` calls `useOwnPageHeader()`. |
| `PageState` | `ui.tsx` | Whole-page state: no access, not found, page error. |
| `RouteErrorBoundary` | `ErrorBoundary.tsx` | Wraps every route; a page that throws, or a stale code chunk after a deploy, shows a recoverable message instead of a blank app. |
| `Tabs` | `ui.tsx` | One-line tab strip; tabs that do not fit go into a "More" menu, which shows the selected tab's name when it holds it. Arrow keys, Home, End. |

## Sign-in

| Component | File | Use |
|---|---|---|
| `AuthHeader`, `AuthFooter`, `SystemStatus` | `auth/AuthChrome.tsx` | Sign-in header (mark, theme, live status from `GET /api/ready`) and footer. |
| `AuthField`, `PasswordField` | `auth/AuthFields.tsx` | Labelled 48 px input with a leading icon and linked error text; password adds show / hide and a Caps Lock warning. |
| `LoginForm` | `auth/LoginForm.tsx` | The sign-in card on the existing session login. Messages from `auth/loginErrors.ts`. |
| `ProductCard`, `PlatformIllustration`, `WaveField` | `branding/` | Informational product tile in the product accent; decorative platform artwork (SVG on theme tokens). |

## Data display

| Component | File | Use |
|---|---|---|
| `Card` | `ui.tsx` | Every panel. `title`, `right` (actions), `bodyClass` (`!p-0` for tables). 109 uses. |
| `Kpi`, `StatStrip` | `ui.tsx` | Metric tiles with `tone` (ok / warn / bad), an optional `onClick` drill-down and `hint` (how the figure is computed). Never show a trend the API did not return. |
| `DataTable` | `DataTable.tsx` | **New standard table.** Sorting, search, column visibility (saved per table), client or server pagination, bulk selection with actions, CSV export (formula-safe), skeleton / empty / error states. Adopted on RUM Applications, Grid Alerts and Incidents (server paging) and the Grid dashboard tables; other tables move to it as they are touched. |
| `TableWrap`, `SortTh`, `Pager`, `rowProps` | `ui.tsx` | Low-level table pieces (used by `DataTable`, and by the ~100 existing tables). |
| `Sev`, `Action`, `Time`, `Trunc`, `IpLink`, `Bar` | `ui.tsx` | Severity pill, firewall action, timestamp in the display timezone, truncated text, IP drill-down, inline bar. |
| `Chart`, `charts.tsx` | `Chart.tsx`, `charts.tsx` | ECharts with the theme palette (`useChartTheme`); line, bar, donut, top-N and timeline helpers. |
| `WorldMap` | `WorldMap.tsx` | Geographic distribution. |
| `VendorMark` | `VendorMark.tsx` | Vendor logo from device identification. |

## Feedback and overlays

| Component | File | Use |
|---|---|---|
| `Loading`, `Empty`, `NoData` | `ui.tsx` | Skeleton while loading (with the error message on failure), empty state, and "no data collected for this category". |
| `Modal` | `ui.tsx` | Dialog: focus trap, Escape, focus restore. |
| `ConfirmDialog` | `ui.tsx` | Confirmation of a consequential action (`danger` for destructive actions). Replaces `window.confirm`, of which 50 calls remain. |
| `Drawer` | `ui.tsx` | Right-side details panel for a row. |
| `Dropdown` | `ui.tsx` | Header and toolbar menus (Escape, outside click). |
| `toast()`, `Toaster` | `Toast.tsx` | Short confirmations and failures. Mutations opt in with `meta: { toast: "Saved." }`. |

## Forms and filters

| Component | File | Use |
|---|---|---|
| `Field` | `ui.tsx` | Label, control and hint. |
| `.input`, `.btn`, `.btn-primary`, `.btn-ghost`, `.btn-danger`, `.btn-sm`, `.btn-icon`, `.pill`, `.chip`, `.label` | `index.css` | Control styles. |
| `LimitSelect`, `SortSelect`, `useDebounced`, `Collapsible` | `ui.tsx` | Top-N size, sort order, debounced search input, folding section. |
| Scope bar | `Layout.tsx`, `lib/context.tsx` | Time range, firewall, site and auto-refresh. Each control shows only while a page on screen reads it: `useData` declares all four, `useGlobal()` the first three (pass `["range","firewall","site","refresh"]` when the page follows auto-refresh), `useScopeFields` declares directly. With nothing declared the row is hidden. |

## Product-specific (kept independent on purpose)

- `pages/sim/forms.tsx` (`ObjForm`, `useList`): SIM's schema-driven create / edit forms and lists.
- `pages/rum/common.tsx`: RUM application picker and filters.
- `components/NetworkContext.tsx`, `SimContext.tsx`: product context providers.

These encode product business rules and are not shared.
