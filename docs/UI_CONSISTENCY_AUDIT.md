# UI consistency audit: all four products (2026-12-20/21)

The scope is all four products. The earlier Grid/NMS audit, [ui/UI_CONSISTENCY_AUDIT.md](ui/UI_CONSISTENCY_AUDIT.md),
still holds for the pages it covers. Architecture findings (N*, S*, U*) are in
[FRONTEND_ARCHITECTURE_AUDIT.md](FRONTEND_ARCHITECTURE_AUDIT.md).

## Survey (source scan of `frontend/src`, 131 .tsx files, 21.7k lines)

| Pattern | Count | Assessment |
|---|---|---|
| `Card` | 109 | One card component everywhere: consistent. |
| `Loading` / `Empty` | 105 / 105 | Shared states almost everywhere: consistent. |
| `.tbl` tables | 104 | One table style. The behaviour (sort, search, paging, export) was hand-built per page → `DataTable` added. |
| `TableWrap` / `Pager` | 96 / 32 | Many lists have no pagination; they rely on API limits. `DataTable` pages client-side at 50 rows. |
| `Kpi` | 52 | One KPI tile. |
| `Modal` / `Tabs` | 44 / 40 | Shared. |
| `window.confirm` | 50 calls in 29 files | Inconsistent with `ConfirmDialog`; open (decision U5). |
| Raw status text colours (`text-red-400` …) | 738 | Fine: the classes are theme-mirrored, so they meet AA in both themes. |
| Inline `style=` | 41 | Mostly chart sizing and data-driven widths; acceptable. |

## Inconsistencies found and their status

| # | Finding | Status |
|---|---|---|
| 1 | Four product accent themes (teal, indigo, amber, rose) made the products look like four apps. | **Fixed**: one Sentinel blue; product identity only in the mark. |
| 2 | Night was the default. The brief requires a light default and a #111827 sidebar. | **Fixed**: Day default; dark sidebar in both themes (`.nav-dark`). |
| 3 | Page titles: SIM and RUM had their own header components; three pages drew titles by hand. | **Fixed**: `PageHeader` only (guarded by a test). |
| 4 | Dialog overlays built by hand (IaC confirm). | **Fixed**: `Modal` / `ConfirmDialog` (guarded). |
| 5 | Header search existed only in Grid, as an inline text box. | **Fixed**: Ctrl/⌘ K palette in all products, with live results. |
| 6 | No notification centre, help or account menu in the header. | **Fixed**. |
| 7 | Sign-in screen named only NMS and Grid; the "no access" text named two products. | **Fixed**: four products. |
| 8 | Settings: timezone save had no error handling (failures were silent); RUM was labelled "Sentinel SIM" in the start-product list. | **Fixed**: toasts on success and failure, correct names. |
| 9 | No route error boundary: one page error blanked the app. | **Fixed**: `RouteErrorBoundary`. |
| 10 | Decorative backdrop grid on the launch screens. | **Removed**. |
| 11 | Grid / NMS pages showed their title only in the header breadcrumb (no h1 in the page). | **Fixed**: the shell adds the standard title (pass 2). |
| 12 | `window.confirm` (50 calls). | Open (U5). |
| 13 | Tables without search, column choice or export. | `DataTable` adopted on RUM Applications, Grid Alerts / Incidents / dashboard tables, NMS Devices and Interfaces, SIM Device Inventory, Prefixes, Addresses, VLANs, VRFs, circuits and providers, RUM Pages, API, Errors and Sessions. Others migrate when touched. |
| 14 | NMS navigation has 91 entries in 15 groups. | Open: needs a product-owner decision (N5). |

## Cross-product check (browser, 2026-12-21)

- **Products:** Grid, NMS, SIM and RUM were opened in Day theme. SIM was also checked in Night.
  - All four use the same sidebar, header, card, KPI, typography and button styles.
- **Breakpoints:** 1211 px, and 375 px with no horizontal page overflow.
- Screenshots are in `docs/ui/screenshots/rebuild-*`.
