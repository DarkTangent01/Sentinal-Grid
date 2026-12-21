# Sentinel technical debt (2026-12-20)

This file is the current debt view. It **carries forward** the detailed backlog in `TECHNICAL_DEBT_REGISTER.md`
(TD-01 … TD-27, written 2026-11, not re-verified item by item in this audit) and adds the findings of this audit
(prefix `TD-A`). Items fixed by this programme are marked **fixed** with the change in `CLEANUP_CHANGELOG.md`.

## 1. New findings

| ID | P | Area | Finding | Evidence | Action |
|---|---|---|---|---|---|
| TD-A1 | P2 | Dead code | Unused backend definitions `ingest.panos.NotPanos`, `policy.objects.ip_in`, `products.rules_of`; unused imports in `api/hunt.py` (`KINDS`) and `fgt_mcp/routing.py` (`Any`) | AST/identifier scan over `backend/` and `scripts/` (one occurrence = the definition); `ruff --select F401` | **fixed** (removed) |
| TD-A2 | P3 | Dead code | Unused frontend exports `PRODUCT_NAME` (Brand), `ProductMark` (Sidebar), `initialTheme` (theme), `useLocalState` (iac/common), `shortNum` (traffic/model) | Import-graph walk from `main.tsx` plus identifier search | **fixed** (removed) |
| TD-A3 | P3 | Duplicate API | `/api/nms/flows/summary|top` duplicate `/api/nms/traffic/*`; `/api/wireless/radios` overlaps `/api/wireless/rf/radios` | `API_ROUTE_INVENTORY.md` | Flows: **deprecation headers added**; radios: consolidate after a release (P3) |
| TD-A4 | P2 | Tests | Two tests fail on a clean checkout: `test_every_module_has_an_owner` (module `fgt_mcp` not classified) and `test_wireless_api_rbac_identity_and_views` (asserts an empty list) | `pytest` output | `fgt_mcp`: **fixed** (classified as NMS: it imports the FortiGate client and policy model); wireless: **fixed** (fixture date aged out of the 30-day window; made relative). Neither was a product defect |
| TD-A5 | P3 | Product registry | The product list is declared in four places (`products.PRODUCTS`, `composition.PRODUCTS`, `main.create_app` checks, `frontend/src/lib/products.ts`) | grep | Derive `composition`/`main` from `products.PRODUCTS` (done for RUM changes: all four updated and covered by `test_products`) |
| TD-A6 | P3 | Docs | 60+ overlapping audit / architecture documents from successive passes (`ARCHITECTURE.md`, `CURRENT_ARCHITECTURE.md`, `PROJECT_ARCHITECTURE_AUDIT.md`, `SENTINEL_ARCHITECTURE_AUDIT.md`, three security audits…) | `ls docs` | Index added (`docs/README` section in `SENTINEL_MODERNIZATION_ROADMAP.md` §5); archive superseded files in a later pass, not deleted |
| TD-A7 | P3 | SQL construction | 87 ClickHouse/SQL statements are f-strings; spot checks show identifiers from server-side allow-lists and values as bound parameters | grep `aquery(f"` | Add a test that fails when a request-derived value reaches an f-string query (lint by AST); keep the pattern |
| TD-A8 | P2 | Alert pass in combined mode | `COMBINED_AFTER_RUN` sends every product's alerts through SIEM correlation | `alerts/engine.py`, `alerts/combined.py` | RUM registers as a **standalone** alert product (own loop, own notifications), so it is not pulled into SIEM incident correlation |
| TD-A9 | P3 | Real-time | UIs poll (15–60 s); no push channel | `refetchInterval` usage | Acceptable at current scale; consider SSE for live views (RUM live, alerts) |
| TD-A10 | P3 | Split deployment | `docker-compose.products.yml` lacks SIM and RUM services | file | Add when the split layout is adopted |

## 2. Carried-forward backlog (summary)

From `TECHNICAL_DEBT_REGISTER.md`: polling scheduler barriers (TD-01), DB sessions across network I/O (TD-02),
per-interface UPDATEs (TD-03), alert watermarks for late events (TD-04), correlation N+1 (TD-05), notification
coupling (TD-06), ClickHouse index and partitioning items (TD-07, TD-19, TD-21), API full loads (TD-08 … TD-10),
oversized routers (TD-11), frontend list rendering (TD-12, TD-13), missing type checking / ESLint / E2E (TD-14,
TD-15), import cycles (TD-16), deep OFFSET paging (TD-17), insert dedup tokens (TD-18), metrics endpoints (TD-20),
NMS concurrency details (TD-22, TD-23), trap and shutdown durability (TD-24, TD-27), parser hardening (TD-25), image
pinning (TD-26, since addressed for compose images, which are digest-pinned).

## 3. Debt that was checked and is *not* present

| Concern from the brief | Result |
|---|---|
| Circular imports | None at module level (the app imports cleanly); ~40 function-level imports deliberately break cycles (TD-16) |
| Unreachable frontend pages | None: all 87 routes are in the navigation, linked, or redirects (`FRONTEND_ROUTE_INVENTORY.md`) |
| Unused frontend files | None: every source file is reachable from `main.tsx` |
| Unused dependencies | None: every backend requirement is imported or is a runtime dependency (`six` of `tacacs_plus`, `email-validator` of pydantic `EmailStr`); every frontend dependency is imported |
| Duplicate database models | None found; NMS and SIM device tables are intentionally separate (gap analysis §4) |
| Unhandled promise rejections | Mutations use TanStack Query error states; no bare `.then()` without handling found in pages |
| Inconsistent API errors | One error shape `{"detail": …}` (422 import errors: `{"detail": {"message", "errors"}}`), request id on 500 |
| Hard-coded credentials | None in code; secrets come from Docker secret files or environment (`secret_files.py`, `test_secret_files`) |
