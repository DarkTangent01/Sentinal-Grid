# Sentinel UI/UX rebuild: status report (pass 1, 2026-12-21)

**Brief:** "Complete Sentinel UI/UX Rebuild", 8 phases.

**This pass:**
- Phase 1, audit;
- Phase 2, design system;
- Phase 3, global shell;
- the shared components the product phases need;
- QA of all four products.

**Product phases 4–7:** Grid, NMS, SIM and RUM done in passes 2–5 (2026-12-21). The status of each is listed below.

## Deliverables

| # | Deliverable | Where |
|---|---|---|
| 1 | Frontend audit | [FRONTEND_ARCHITECTURE_AUDIT.md](FRONTEND_ARCHITECTURE_AUDIT.md), [UI_CONSISTENCY_AUDIT.md](UI_CONSISTENCY_AUDIT.md) |
| 2 | Design system | [SENTINEL_DESIGN_SYSTEM.md](SENTINEL_DESIGN_SYSTEM.md) |
| 3 | Global layout | `components/Layout.tsx`, `Sidebar.tsx`, `HeaderMenus.tsx`, `CommandPalette.tsx` |
| 4 | Workspace selection | `pages/ProductSelect.tsx` |
| 5–8 | Product UIs | Partly done: see "Product phases" |
| 9 | Component library | [COMPONENT_LIBRARY.md](COMPONENT_LIBRARY.md) |
| 10 | Route structure | [FRONTEND_ROUTE_INVENTORY.md](FRONTEND_ROUTE_INVENTORY.md) (103 routes, 0 orphaned), [PRODUCT_NAVIGATION_MATRIX.md](PRODUCT_NAVIGATION_MATRIX.md) (167 entries) |
| 11 | Removed code | [FRONTEND_CLEANUP_CHANGELOG.md](FRONTEND_CLEANUP_CHANGELOG.md) → "Removed" |
| 12 | Missing backend integrations | [MISSING_BACKEND_INTEGRATIONS.md](MISSING_BACKEND_INTEGRATIONS.md) |
| 13 | Test results | [FRONTEND_TEST_REPORT.md](FRONTEND_TEST_REPORT.md) |
| 14 | Screenshots | Before: `docs/ui/screenshots/before-*`, `rum-page-header-and-admin-group.jpg`, `nms-interfaces-page-header.jpg` (old teal/indigo palette, night default). After: `docs/ui/screenshots/rebuild-*`. |

## Product phases

The pages already use the shared shell, tokens, cards, KPI tiles, charts and states, so the new palette and header
apply to every page today. What remains is page-by-page redesign against the brief.

| Product | Brief asks | State today | Remaining |
|---|---|---|---|
| Grid | Dashboard with 12 KPIs, 10 charts, top tables, scope filters | **Pass 2 done:** page header, KPI explanations, all 10 charts (geographic map added), Top talkers tables (4 dimensions) with actions and a details drawer, Recent security alerts table. Alerts and Incidents on `DataTable` with server paging, filters, export and bulk alert triage. Every page has a standard title. | KPI previous-period trend (backend item 1); dashboard customisation (item 2); SOC Overview, hunting and analytics pages are otherwise unchanged. |
| NMS | Dashboard KPIs, topology, 17 modules, device details | **Pass 3 done:** page header and a "Network health" row with the ten headline figures (explained, from existing APIs); Devices and Interfaces lists on `DataTable`; alert links open Network Alerts. Device detail already had interfaces, VLANs, hardware, events and alerts, SNMP health and access tabs. | Regroup the 91-entry navigation (decision N5); device groups (item 7); KPI trends (item 1). |
| SIM | NetBox-style DCIM / IPAM, forms, bulk import | **Pass 4 done:** all modules in the brief already existed with measured KPIs, audited bulk edits and import. Device Inventory, IPAM Prefixes and Addresses moved to `DataTable` (server sort / paging, selection with the bulk bar, column choice, export). | Subnet utilisation visual review. VLANs, VRFs, circuits and providers moved to `DataTable` in pass 6. |
| RUM | KPIs, vitals, pages, API, errors, sessions, journeys, geography, browsers, privacy, alerts | **Pass 5 done:** all pages present except reports (item 8) and geography as its own page (item 9). Applications, Pages, API Monitoring, JavaScript Errors and Sessions on `DataTable`. | Reports and a geography page (backend items 8, 9). |

## Quality checks (brief §18)

Checked in the browser on 2026-12-21, signed in as admin on the local dev stack.

| Check | Result |
|---|---|
| Design system, sidebar, header | Same across Grid, NMS, SIM and RUM. |
| Typography and colour | Shared tokens. Status colours are semantic. |
| Real backend | Every new element reads existing APIs: search, notifications, workspace status, application status. |
| States | Skeletons, empty and error states, route error boundary. |
| Resolutions | 1211 px and 375 px (no page overflow); Day and Night. |

Not checked:
- 1024 px and 768 px;
- a non-admin account in the browser (permission filtering is covered by unit tests);
- every one of the 103 routes individually;
- the screen-reader pass.
