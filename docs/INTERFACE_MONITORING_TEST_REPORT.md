# Interface monitoring test report

Date: 2026-12-02. Branch `feature/fortigate-mcp` (working tree, uncommitted). Local run on macOS:
- backend on SQLite plus embedded ClickHouse (chdb);
- frontend on Vite.

Production was not touched.

## Automated tests

| Suite | Result |
|---|---|
| New `backend/tests/test_interface_monitoring.py` | 5 passed |
| Existing `backend/tests/test_devices.py` (global filters, patch, export, bandwidth series / stats / rollups / comparison) | passed unchanged |
| Full backend suite | 794 passed, 2 skipped, 3 failed (see below); after fixing the stale migration test: 2 failures, neither in this module |
| Frontend unit tests (vitest) | 18 files, 72 tests passed, including the new `interfaces.test.ts` (8 tests) and `uiConsistency.test.ts` (tokens, shared table, pager, accessible rows) |
| TypeScript (`tsc -b --noEmit`) | clean |
| Production builds | `build:nms` and `build:grid` both succeed |
| Ruff on every changed backend file | clean (repo-wide warnings exist in files not touched by this work) |

**Full-suite failures:**

1. `test_deployments.py::test_migration_check_flags_destructive_upgrades_only`. The test hard-coded the revisions after
   0039 as `["0040", "0041"]`, so it was already stale once 0042 (theme) existed. It now asserts every later revision in
   order. Fixed; it passes.
2. `test_product_boundaries.py::test_every_module_has_an_owner`. The new `app.fgt_mcp` package (FortiGate MCP work
   already on this branch) is not classified in the product-boundary map. This is not related to interfaces and was
   left as is.
3. `test_wireless.py::test_wireless_api_rbac_identity_and_views`. It failed in the previous full run too, before this
   work. Not related.

## Scenario coverage

| # | Scenario | How it was verified |
|---|---|---|
| 1 | Global view lists interfaces from multiple devices | API test (32 rows from 2 devices, device on every row); browser: Device column with hostname + IP |
| 2 | Device A shows only A's interfaces | API test: 30 rows, all `switch_id = A`, though both devices have ifIndex 1; browser: WH1-DIST-SW01 → 8 rows, all its own |
| 3 | Device B shows only B's interfaces | API test: 2 rows; removed interface (`present = false`) excluded |
| 4 | Switching devices shows no stale rows | API test: disjoint names; browser: switching WH1-DIST-SW01 → FC2-ICX-01 replaced all 8 rows with FC2-ICX-01's 7, URL `?device=3`, panel closed; unit test: `selectDevice` resets page / open interface |
| 5 | Device filter with pagination and search | API test: pages 1 and 3 of 10 by ifIndex, totals stable, search scoped to the device, filters (admin, quick, kind) combined with the device |
| 6 | Interface details show the right parent device | API test `/{sid}/interfaces/{ifx}` for A and B; 404 for an unknown ifIndex; browser panel shows WH1-DIST-SW01 192.0.2.2, cisco C9300-48P |
| 7 | History uses the right device + interface | API test: same ifIndex on two devices returns each device's own series (≈1 Mbit/s vs ≈9 Gbit/s); browser: panel chart drawn from the stored 5-minute rollup |
| 8 | State changes reflected | API test: up ×3 then down ×3 → 1 change, 2 periods; other device 0 changes |
| 9 | Missing SNMP metrics are not zero | API test: unreported error / discard counters → `null` per point and in stats, reported zero stays 0; unit test: `sumKnown` / `fmtCount`; browser: "— / —" for a device without discard data |
| 10 | Existing monitoring keeps working | Full backend suite (poller, alerts, rollups, bandwidth, switches, dashboards); full interface page still builds and uses the same endpoint |
| 11 | Day and Night themes | Browser: page and panel checked in both; only design tokens used (guarded by `uiConsistency.test.ts`) |
| 12 | Access control | API test: a site-scoped user sees only its site in list, summary, selector and CSV; another site's device returns 404 on list, detail and states; PATCH stays admin-only; `limit` above maximum → 422 |
| — | Discards split in the collector | Unit test on `interface_rates`: inbound discards counted, unreported outbound stays `None` |
| — | Migration | 0043 applied on the dev SQLite database at start-up (`alembic_version = 0043`); migration safety check passes (additive only) |
| — | Responsive layout | Browser at 375 px: no horizontal page scroll (`scrollWidth = 375`); the table scrolls inside its own container |

## Not verified

- **No production deploy:** the migration was run only on the local dev database.
- **Large-scale timing:** 2,000 devices or tens of thousands of interfaces were not benchmarked. The queries are single
  SQL statements filtered by indexed `switch_id`, but they were not timed at that scale.
- **Live devices:** the local data is the demo/dev dataset from 28 Oct.
- **Custom range timezone:** the panel's custom range uses the browser's local time for its inputs, like the existing
  full interface page, while the axis follows the display timezone. This behaviour is unchanged and was not made
  consistent here.
