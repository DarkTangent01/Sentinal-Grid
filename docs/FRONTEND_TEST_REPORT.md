# Frontend test report (2026-12-21)

Covers the frontend modernization (product navigation, 2026-12-20) and the first UI/UX rebuild pass (2026-12-21).
Run on the local development stack. Not deployed.

## 1. Automated

| Check | Command | Result |
|---|---|---|
| Type check | `frontend: node_modules/.bin/tsc -b --noEmit` | Clean |
| Unit tests | `frontend: node_modules/.bin/vitest run` | **22 files, 109 tests passed** (after the Grid pass) |
| Production build | `frontend: vite build` | OK. Entry 311.6 kB (96.6 kB gzip); search palette is a separate 2.8 kB gzip chunk. |
| Single-product builds | `VITE_PRODUCT=<p> vite build --mode <p>` (as `npm run build:grid` / `build:nms` / `build:rum`) | grid 96.0 kB, nms 95.6 kB, rum 94.3 kB gzip entry: all OK |
| Backend suite | `.venv/bin/python -m pytest backend/tests backend/tests_mcp` | **865 passed, 2 skipped** (5 min 48 s) |
| Lint (changed backend files) | `ruff check` `api/auth.py`, `api/alerts.py`, `access/rbac.py`, `sim/rbac.py` | Clean |

The first full backend run of this work found 1 failure: `test_products_do_not_import_each_other`. Shared
`api/auth.py` imported the NMS and SIM permission modules. It was fixed by having the products register their
permission functions, and the re-run is green.

Tests added:
- `src/lib/navigation/navigation.test.ts` (10): product-only modules, administration groups, permission and feature
  gating, unique ids, route protection, breadcrumbs, product switching.
- `src/components/DataTable.test.ts` (4):
  - sort order, with blanks last;
  - search;
  - CSV quoting and spreadsheet-formula neutralisation;
  - search jumps for Grid, and none for other products.
- `src/lib/uiConsistency.test.ts` guards:
  - only `PageHeader` draws a page title;
  - no hand-built dialog overlays;
  - navigation only in `lib/navigation/`.
- `backend/tests/test_products.py::test_me_carries_permissions_features_and_product_scoped_rules`.

## 2. Browser checks

Signed in as admin on the local development stack, at 1211 px unless noted.

| Area | Check | Result |
|---|---|---|
| Theme | Day default; Night toggle; account-saved preference | OK (restored to Day afterwards) |
| Shell | Dark sidebar, header tools, breadcrumb in Grid, NMS, SIM and RUM | Same layout in all four |
| Search | Ctrl/⌘ K: Grid "10.10" → 6 real assets and a "Search events" jump; NMS "sw01" → 2 devices; SIM "icx" → 2 devices, Enter opens `/sim/devices/1` | OK |
| Notifications | Grid bell → 656 open alerts, latest 6 listed with severity and age; NMS shows 34 | OK; no bell in SIM, by design |
| Workspace screen | Four cards, live alert status, Open workspace | OK |
| RUM Applications | `DataTable` with search, columns, CSV, Monitoring "Accepting data", Data collection "Receiving data" | OK |
| Mobile 375 px | Grid dashboard: `scrollWidth` 375 = viewport (no horizontal overflow); filters behind a button; theme in the account menu | OK |
| Console | No new errors after sign-in. Earlier entries were the pre-sign-in 401s and my own 404 endpoint probes. | OK |

## 2b. Grid pass (2026-12-21)

| Area | Check | Result |
|---|---|---|
| Dashboard | Header, KPI hints, map, Top talkers (50 source IPs), drawer for 10.10.10.88 showing real destinations / ports | OK |
| Alerts | 659 open across 14 pages; severity "low" → 8 (server filter); no console errors | OK |
| Incidents | 186 across 4 pages; search "10.10.20" → 55 (server `q`) | OK |
| Page titles | 26 pages in four products: exactly one `<h1>` each | OK |
| Bulk triage | Not run, to avoid changing alert states in the dev data. The calls are the existing audited PATCH. | Not verified |

## 2c. NMS pass (2026-12-21)

| Area | Check | Result |
|---|---|---|
| Network Dashboard | Ten headline tiles from live APIs; with all 4 dev devices stale, interface availability shows "—" (not the stale 73 %) | OK |
| Devices list | 4 devices on `DataTable`, vendor marks, row → device page | OK |
| Interfaces list | 30 interfaces, util / errors / VLAN columns | OK |
| Device page | One `<h1>`; alert link `/alerts?product=nms&id=…` | OK |
| Builds | all-products 97.2 kB gzip entry; grid 94.4, nms 93.9, rum 92.6 kB | OK |

## 2d. SIM pass (2026-12-21)

| Area | Check | Result |
|---|---|---|
| Device Inventory | 4 devices; Site header → `?sort=site`, rows FC-2, FC-2, Warehouse-1, Warehouse-1; selecting a row shows the bulk bar (not applied) | OK |
| Prefixes / Addresses | 3 prefixes, 1 address, one `<h1>` each; no console errors | OK |

## 2e. RUM pass (2026-12-21)

| Area | Check | Result |
|---|---|---|
| Pages | 13 page groups (7 d); Load header sorts with blanks last | OK |
| API Monitoring | 14 endpoints with percentiles and error rate | OK |
| JavaScript Errors | 1 open group, row opens the group | OK |
| Sessions | 1 session with views, errors, clicks, entry / exit page | OK |

## 2f. Tabs and SIM lists (2026-12-21)

| Area | Check | Result |
|---|---|---|
| Wireless tabs | One line, "More" holds 13 tabs; choosing Roaming shows "Roaming" in the menu slot, URL `?tab=roaming`, only it selected | OK |
| Mobile 375 px | Devices page: Overview, Devices, Topology, More; strip width = container width | OK |
| SIM VLANs | 6 VLANs with scope, interfaces, source, Edit | OK |
| SIM VRFs / circuits / providers | Temporary records created through the API, shown correctly (A side "FC-2", commit "100 Mbit/s", drawer opens), then deleted | OK |

## 3. Not covered

- A non-admin account in the browser. Permission filtering is covered by unit tests and the backend test.
- The 1024 px and 768 px layouts.
- Opening each of the 103 routes individually.
- Screen-reader testing.
- Visual regression baselines (there is no tool in the repository).
- The deployed server.

## 4. Regenerating the inventories

- `python3 backend/tools/frontend_routes.py` → `docs/FRONTEND_ROUTE_INVENTORY.md`
- `python3 backend/tools/nav_matrix.py` → `docs/PRODUCT_NAVIGATION_MATRIX.md`. It bundles the navigation config with
  the frontend's local esbuild; no network is needed.
