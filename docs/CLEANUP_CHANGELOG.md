# Cleanup changelog (2026-12-20)

Every change below follows `API_CLEANUP_PLAN.md` / `FRONTEND_CLEANUP_PLAN.md`: only definitions with **no reference
anywhere** in the repository (code, tests, scripts) were removed; documented API contracts were deprecated, not
removed. No database table, column, migration, production data or configuration was removed. Each change is small
and independent, so each can be reverted on its own.

| # | Change | Files | Dependencies checked | Why it is safe | Tests run |
|---|---|---|---|---|---|
| C1 | Removed unused exception class `NotPanos` | `backend/app/ingest/panos.py` | Identifier search over `backend/`, `scripts/` (only the definition) | Never raised or caught | `test_paloalto`, `test_parsing`, full suite |
| C2 | Removed unused helper `ip_in` and the then-unused `ipaddress` import | `backend/app/policy/objects.py` | Same | Never called | `test_policy_engine`, `test_policy_integration` |
| C3 | Removed unused `rules_of` | `backend/app/products.py` | Same, plus docs | Never called; `product_rule_keys` / `alert_product` are the used helpers | `test_products`, `test_product_boundaries` |
| C4 | Removed unused import `KINDS` | `backend/app/api/hunt.py` | `ruff F401` | Import only | `test_hunt_api` |
| C5 | Removed unused frontend exports `PRODUCT_NAME`, `ProductMark`, `initialTheme`, `useLocalState` (and its now-unused `useState` import), `shortNum` | `components/Brand.tsx`, `components/Sidebar.tsx`, `lib/theme.tsx`, `pages/iac/common.tsx`, `pages/nms/traffic/model.ts` | Import graph from `main.tsx`; identifier search incl. tests | Not imported anywhere; not route components | `tsc -b`, `vitest` (84), `vite build` |
| C6 | Deprecated `GET /api/nms/flows/summary` and `/top`: responses carry `Deprecation: true` and `Link: </api/nms/traffic/overview>; rel="successor-version"` | `backend/app/api/flows.py`, `backend/tests/test_flows.py` | Documented compatibility API (`SENTINEL_API_REFERENCE.md`) | Behaviour unchanged; headers only | `test_flows` (asserts the headers) |
| C7 | Classified module `fgt_mcp` (FortiGate MCP tool server) as NMS in the module-ownership contract | `backend/tests/test_product_boundaries.py` | It imports `fortigate.client` and `policy.*` (NMS) | Test metadata only | `test_product_boundaries` (now 6/6) |
| C8 | Fixed a time-dependent fixture: the wireless API test seeded data on 2026-10-28 and queried a 30-day range, so it failed from late November | `backend/tests/test_wireless.py` | Every wireless test file | Test only; the fixture time is now two days ago | wireless suites (32/32) |
| C9 | Added generated inventories and their tools | `backend/tools/route_inventory.py`, `backend/tools/frontend_routes.py`, `docs/API_ROUTE_INVENTORY.md`, `docs/FRONTEND_ROUTE_INVENTORY.md` | — | New files | tools run cleanly |

**Not changed, on purpose**

* `backend/app/fgt_mcp/routing.py` has an unused `typing.Any` import, but the `fgt_mcp/` package is another
  workstream's uncommitted work in progress; it is left to its owner.
* 18 routes without consumer evidence are kept (`API_CLEANUP_PLAN.md` §1).
* No dependency was removed: all are used.
* Historical documents are kept and indexed (`SENTINEL_MODERNIZATION_ROADMAP.md` §5).
