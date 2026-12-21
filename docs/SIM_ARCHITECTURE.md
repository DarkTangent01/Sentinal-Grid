# Sentinel Infrastructure Management (SIM): architecture assessment and plan

SIM is the third Sentinel product, next to Sentinel Grid (SIEM) and Sentinel NMS. It is the source of truth for
*what the network is*: sites, racks, device inventory, device types, interfaces, IP addressing, VLANs, VRFs, circuits
and documented topology. NMS remains the source of truth for *how the network is behaving*: availability, metrics,
flows and performance alerts. SIEM uses both for context.

This document is the Phase 1 audit, the target architecture, and the milestone plan. Each milestone updates the
**Status** section at the end.

## 1. Existing architecture assessment

| Area | What exists | Consequence for SIM |
|---|---|---|
| Frontend | React 18 + Vite 6 + TypeScript, Tailwind 3, React Router, TanStack Query 5, lazily loaded pages (`App.tsx` `page()`), shared UI kit in `components/ui.tsx` (Card, Kpi, StatStrip, Tabs, Modal, Drawer, Field, SortTh, Pager, Loading, Empty) | SIM pages use the same kit and the same lazy-route pattern; no new UI library. |
| Product shell | `lib/products.ts` (product registry, per-product navigation, `OWN` path ownership, `activeItem`), `Sidebar.tsx` product switcher, `ProductSelect.tsx` gate, `data-product` accent tokens in `index.css`, single-product builds through `VITE_PRODUCT` | SIM is added as product `sim` with home `/sim`, its own navigation and accent. |
| Backend | FastAPI, one router module per area under `app/api/`, async SQLAlchemy 2 on PostgreSQL (SQLite in development), Alembic migrations (`backend/migrations/versions`, 0043 is the latest), ClickHouse for time series | SIM tables go in PostgreSQL through additive Alembic migrations. SIM keeps no time series; NMS keeps metrics in ClickHouse. |
| Product boundary | `app/products.py`: `PRODUCTS`, `PATH_PRODUCT` (API prefix → product), `products_of(user)`; `current_user()` refuses and audits calls to a product the account may not use. `main.py` `PRODUCT_ROUTERS`, `composition.py`. `tests/test_product_boundaries.py` forbids cross-product imports. | `/api/sim` is owned by `sim`. SIM modules import only shared modules (database models, auth, products); the NMS link goes through shared database tables, not NMS code. |
| Authentication | Session cookie (JWT carrying a session version) + CSRF header on writes, per-user rate limit, lockout | Reused unchanged. |
| Authorization | `User.role` admin/analyst; product list `User.products`; NMS site scope `User.sites`; per-area role lists (`nms_roles` with `access/rbac.py` permissions, `iac_roles`, `tacacs_roles`) | SIM gets `User.sim_roles` and `app/sim/rbac.py` with the same shape as the NMS roles. |
| Audit | `audit_log` table with `audit()` helper in `api/deps.py` | Every SIM write is audited there and also recorded in SIM's object change history. |
| NMS device model | `switches` is the generic NMS device registry (any SNMP device since migration 0041): name, management address, vendor, model, serial, firmware, site/building/floor/rack strings, role, parent, poller state. `switch_interfaces`, `switch_vlans`, `switch_macs`, `switch_neighbors` (LLDP/CDP), `switch_networks` (authorised management subnets), `switch_discovery_runs`. Firewalls are in `firewalls`. | These are the monitoring targets. SIM links to them by foreign key, imports from them on request, and never writes them. |
| Discovery | NMS discovery (`app/switches/discovery.py`) is SNMP/ICMP/TCP/ARP, restricted to authorised management subnets. LLDP/CDP neighbours are collected by the poller. Encrypted credentials (`switch_credentials`, `device_ssh_credentials`). | SIM discovery (M5) reuses the authorised-subnet rule and the encrypted credential store rather than adding a second one. |
| Visualisation | ECharts 5 (`lib/echarts.ts`, `components/Chart.tsx`); NMS topology view on the switches page | SIM charts use ECharts. The topology canvas (M3) uses ECharts' graph series first; a dedicated graph library would need a separate decision. |
| Assets | `assets` (Grid): endpoints learned from FortiGate device identification | Not a network device inventory. SIEM enrichment (M7) resolves IPs through SIM IPAM first, then assets. |
| Deployment | Docker Compose; `scripts/deploy.sh` → `release.sh` rebuilds changed services with health gates and rollback; migrations run in the `migrate` step | SIM ships inside the existing api and ui images, with no new service. |
| Tests | pytest (async, SQLite + embedded ClickHouse), vitest | SIM adds backend API/RBAC/migration tests and frontend model tests. |

### Conflicts and risks found

* **Two device identities.** `switches` already holds site, rack, model and serial as free text. SIM must not
  become a second, diverging registry. Decision: the SIM device (`sim_devices.id`) is the canonical inventory identity;
  it links to at most one NMS monitoring target (`nms_device_id` → `switches.id`, unique) and at most one firewall
  (`firewall_id` → `firewalls.id`, unique). NMS rows are never created or changed by SIM in M1; M7 adds the
  "register with NMS" workflow through the existing NMS API.
* **Site names.** NMS uses free-text `site` strings, and user site scope (`User.sites`) matches them case-insensitively.
  SIM sites have a `name` that is matched the same way. That way the existing site scope applies to SIM without a
  second scoping model.
* **Product boundary tests** list every module. SIM modules are classified as a third product that imports neither
  Grid nor NMS code.
* **Free-text duplicates** from NMS (vendor and model spellings) are not copied blindly. An import maps them to
  catalogue entries, creating a manufacturer or device type only when no case-insensitive match exists, and the import
  is a reviewed action.

## 2. Proposed SIM architecture

```
frontend/src/pages/sim/      SIM pages (lazy routes under /sim)
frontend/src/lib/products.ts product "sim": navigation, ownership, accent
backend/app/sim/             SIM domain: rbac.py, catalog / validation helpers, change history, NMS link
backend/app/api/sim.py       /api/sim/* routes (one router, mounted for product "sim")
backend/migrations/versions/0044_sim_foundation.py   additive tables + users.sim_roles
```

* **Ownership.** SIM owns device identity, site hierarchy, device types, hardware facts, interface inventory, IP
  assignments, VLANs, VRFs, circuits and documented topology. NMS owns availability, CPU/memory, traffic, latency,
  SNMP time series and performance alerts.
* **Change history.** Every create, update, archive and restore writes a `sim_changes` row (object type, id, action,
  user, field-level before/after) in the same transaction as the change, plus an `audit_log` entry.
* **Lifecycle instead of deletion.** Devices and sites are archived (`archived_at`), not deleted, and they can be
  restored. Catalogue entries (manufacturers, device types, roles) can only be deleted while nothing references them
  (`ON DELETE RESTRICT`).
* **Nothing is overwritten silently.** Writes carry the client's last-seen `updated_at`; a stale write is refused with
  409. Imports from NMS only create new SIM records and links, and never change existing ones.

## 3. Database changes (all additive)

Migration 0044 adds `users.sim_roles` (JSON, default `[]`) and these tables:

| Table | Purpose / key constraints |
|---|---|
| `sim_regions` | Region tree (`parent_id` self-FK, RESTRICT); unique `slug` |
| `sim_sites` | Site: unique `name` and `slug`, `region_id`, status, facility, time zone, address, latitude/longitude, contact name/phone/email, description, custom fields, `archived_at` |
| `sim_locations` | Building / floor / room / area tree inside a site (`site_id` RESTRICT, `parent_id` self-FK); unique (site, parent, name) |
| `sim_manufacturers` | Unique `name` and `slug` |
| `sim_device_roles` | Unique `name` and `slug`, `category` (router, core_switch, … other), colour |
| `sim_device_types` | Model catalogue: `manufacturer_id` RESTRICT, unique (manufacturer, model), part number, U height, full depth, default platform |
| `sim_component_templates` | Interface / console / power port templates of a device type; unique (type, kind, name) |
| `sim_devices` | Canonical device: unique `name`, `site_id`, `location_id`, `device_type_id`, `role_id` (all RESTRICT), `parent_id`, hostname, management IP, serial, unique asset tag, hardware revision, firmware, OS, status, lifecycle, owner, description, custom fields, rack name and position (a rack table follows in M4), unique `nms_device_id` → `switches.id` (SET NULL), unique `firewall_id` → `firewalls.id` (SET NULL), last discovered / synchronised, created / updated, `archived_at`. Indexed by site, role, type, status and serial. |
| `sim_tags`, `sim_tag_assignments` | Tags, assigned by (object type, object id); unique per object |
| `sim_custom_fields` | Field definitions per object type (text, integer, boolean, date, select, url); values are validated and stored in each object's `custom_fields` |
| `sim_changes` | Object change history |

Later milestones add `sim_racks`, `sim_interfaces`, `sim_prefixes`, `sim_ip_addresses`, `sim_vlans`,
`sim_vlan_groups`, `sim_vrfs`, `sim_tenants`, `sim_cables`, `sim_providers`, `sim_circuits`,
`sim_circuit_terminations`, `sim_discovery_jobs` / `_results`, and `sim_reconciliation_jobs` / `_changes`. All of them
are additive.

## 4. Frontend routes

| Route | Screen | Milestone |
|---|---|---|
| `/sim` | Infrastructure Overview | M1 |
| `/sim/devices`, `/sim/devices/:id` | Device Inventory, Device Detail | M1 (tabs grow per milestone) |
| `/sim/sites`, `/sim/sites/:id` | Site Management (regions, sites, locations), Site Detail | M1 |
| `/sim/catalog?tab=manufacturers\|types\|roles` | Manufacturers, Device Types, Device Roles | M1 |
| `/sim/settings?tab=tags\|fields\|roles\|history` | SIM settings, tags, custom fields, SIM roles, change history | M1 |
| `/sim/ipam/:tab` (prefixes, addresses, vlans, vlan-groups, vrfs, tenants), `/sim/interfaces` (interfaces, cables), `/sim/topology`, `/sim/racks` (racks, power), `/sim/circuits` (circuits, providers), `/sim/discovery`, `/sim/reconciliation`, `/sim/reports` (reports, CSV import) | IPAM, connectivity, DCIM, automation and governance screens | M2–M8 |

## 5. Backend API (M1)

All routes are under `/api/sim` and are owned by product `sim`. They share these conventions: `limit`/`offset`
pagination with `total`, `sort` (`field` or `-field`), `q` search, field filters, 422 for validation errors, 404 for
missing objects, 409 for conflicts and stale writes, CSRF on writes, and audit for every write.

```
GET  /api/sim/dashboard
GET  /api/sim/me                         SIM roles and permissions of the caller
CRUD /api/sim/regions  /sites  /locations  /manufacturers  /device-types  /device-roles  /tags  /custom-fields
GET  /api/sim/device-types/{id}/components    POST/DELETE component templates
CRUD /api/sim/devices                    + POST /devices/bulk (status, role, site, archive), /devices/{id}/restore
GET  /api/sim/devices/export.csv
GET  /api/sim/changes?object_type&object_id
GET  /api/sim/nms/candidates             NMS devices not yet linked to a SIM device
POST /api/sim/nms/import                 create SIM devices from selected NMS devices (reviewed import)
POST /api/sim/devices/{id}/link          link / unlink an NMS device or firewall
GET  /api/sim/roles, PUT /api/sim/users/{id}/roles   (administrators)
```

API reference: `docs/SIM_API.md`.

## 6. RBAC

| SIM role | Permissions |
|---|---|
| SIM Administrator (`sim_admin`) | everything, including SIM settings, custom fields and roles |
| Network Administrator (`network_admin`) | create, modify and archive all infrastructure, plus catalogue and tags |
| Network Engineer (`network_engineer`) | manage devices (and interfaces, IPAM and topology in later milestones) |
| Network Operator (`network_operator`) | read inventory, run permitted discovery (M5) |
| Auditor (`auditor`) | read inventory and change history |

Every account with the SIM product can read inventory (`sim.view`). Sentinel administrators are SIM administrators.
User site scope applies to sites and devices: a scoped account sees and changes only its sites.

## 7. Integration strategy

* **NMS.** A device page shows the linked NMS target's live state (up/down, last poll) read from `switches`, with
  links to the NMS device page, interface analytics and alerts; interface tables show NMS oper state and utilisation
  beside the SIM record. The NMS import creates SIM devices from NMS devices on request. **Registration (M7) is a
  hand-off, not a SIM write:** SIM lists what NMS needs and any NMS target that already matches, and opens the NMS
  add form prefilled; an NMS administrator picks the credential, tests and saves, then links it. SIM never creates,
  changes or pauses NMS targets, so the "decommission pauses monitoring" step stays an NMS action; the
  `decommissioned_monitored` report lists devices retired in SIM whose NMS target is still active.
* **SIEM (M7).** `GET /api/sim/ipam/resolve` returns what SIM documents for an IP (address record → interface →
  device → site; containing prefixes with VLAN and VRF; devices managed at it). Grid's investigation page shows it
  for accounts that also have SIM. Nothing is inferred: an IP with no record shows "not documented".

## 8. Milestones

1. **M1 (this change):** audit; SIM product and navigation; database foundation; regions, sites and locations;
   manufacturers, device types and component templates; device roles; device inventory with change history, bulk
   actions, CSV export, NMS link and import; tags; custom fields; SIM roles.
2. **M2:** interfaces (from device type templates and NMS import), IPAM prefixes and IP addresses (IPv4/IPv6,
   hierarchy, utilisation, overlap detection per VRF), VLANs and VLAN groups, VRFs, tenants.
3. **M3:** cables and connections, topology canvas, LLDP/CDP import from NMS neighbours (discovered, documented and
   inferred links kept distinct), undocumented-link detection.
4. **M4:** racks and elevations, power, circuits and providers, hardware inventory (ENTITY-MIB).
5. **M5:** discovery engine (scheduler, job history). As built it reads the data NMS already collects from linked,
   approved targets instead of polling devices itself, so it needs no credential profiles or vendor adapters of its own.
6. **M6:** reconciliation and approval workflow.
7. **M7:** NMS registration and lifecycle; SIEM enrichment.
8. **M8:** reports (CSV/PDF through the existing report framework), dashboards, hardening.

## 9. Backward compatibility

* No existing table, column or route changes. The only change to an existing table is the new nullable/defaulted
  `users.sim_roles` column.
* No existing account gains SIM automatically. Administrators have it, and an administrator assigns it to other
  accounts. This differs from the NMS split (migration 0020), where existing accounts already used both products.
* Single-product builds (`VITE_PRODUCT`, `create_app(product=…)`) keep working. `sim` is a valid product value, and the
  combined app mounts all three products.

## Status

* **M1:** implemented. See the "M1 implementation notes" below.
* **M2–M8:** implemented. See the "M2–M8 implementation notes" below.

### M1 implementation notes

**Built**

* Migration `0044_sim_foundation` (additive: `users.sim_roles` plus the `sim_*` tables). It was applied on the dev database at start-up without touching existing tables.
* `app/sim/` (RBAC, vocabularies and seed, change history) and `app/api/sim.py` (53 routes, `docs/SIM_API.md`).
* The reference catalogue is seeded only into empty tables: 8 manufacturers and 12 device roles. No devices or sites are seeded.
* Product wiring: `products.py`, `main.py`, `composition.py`, `bootstrap.py`, the product picker, the per-product accent and the login copy. The global time and firewall bar is hidden on `/sim` pages.
* UI in `frontend/src/pages/sim/`: Overview, Device Inventory (filters, sort, paging, bulk edit, CSV export, NMS import), Device detail (overview, hardware compared with what NMS reports, monitoring links, history), Sites and Locations (region tree, site and location CRUD), Catalogue (types with port templates, manufacturers, roles), Settings (tags, custom fields, SIM roles, change history).
* Every write is versioned by `updated_at`. A stale edit returns 409, so inventory is never silently overwritten. Writes are recorded in `sim_changes` (field before → after) and in the platform audit log.

**Tests**

* `backend/tests/test_sim.py` has 9 tests: RBAC, seeding, the product boundary, the device lifecycle and conflicts, the catalogue and custom fields, site scope, NMS import and linking with the dashboard, bulk edit and CSV, and a real Alembic upgrade/downgrade of 0044 compared against the models.
* Product boundary, product app, product, API and traffic suites pass. The only failure is the existing unclassified `fgt_mcp` module in `test_every_module_has_an_owner`, which also failed before SIM.
* `frontend/src/pages/sim/model.test.ts` covers the helpers and the product registration. The full vitest suite and `tsc -b` pass.
* Checked in the browser against the dev backend: site creation, NMS import (a refusal listing the missing sites, then an import with site creation), the hardware comparison, a concurrent-edit 409, and device history.

**Known gaps (later milestones or follow-ups)**

* CSV import (export exists).
* A parent device can only be chosen from the same site.
* NMS alerts cannot be filtered per device, so the monitoring tab links to the product-level alert list.
* The standalone `VITE_PRODUCT=sim` build and an API container with only SIM were not built or run. The combined app was tested.
* ~~Interfaces, IPAM, VLANs, circuits, racks, discovery and reconciliation show as "planned"~~ (built in M2–M8).
* ~~CSV import~~ (built in M8).

### M2–M8 implementation notes

**Built**

* Migration `0045_sim_m2_m8` (additive): 19 tables (tenants, VRFs, VLAN groups, VLANs, prefixes, IP addresses,
  interfaces, ports, inventory items, providers, circuits, circuit terminations, cables, racks, power panels, power
  feeds, discovery jobs, discovery runs, reconciliation changes) and a nullable `sim_devices.rack_id` (the free-text
  `rack` column stays). Upgrade and downgrade to 0044 are tested and pass the expand-only check.
* Backend: `app/sim/ipam.py` (prefix arithmetic, utilisation, allocation), `app/sim/components.py` (template
  instantiation, interface kind), `app/sim/discovery.py` (proposals, recording, apply), `app/api/sim_crud.py`
  (shared CRUD with site scope, stale-write checks and history), `sim_ipam.py`, `sim_dcim.py`, `sim_ops.py`. Routes
  are listed in `docs/SIM_API.md`.
* New permissions `sim.ipam.manage`, `sim.discovery.manage` and `sim.reconcile.approve`, folded into the existing
  roles (engineers manage IPAM and approve; operators run discovery only).
* Worker: the `sim_discovery` loop (SIM product, shard 0) runs due discovery jobs every minute. `PRODUCT=sim` is a
  valid worker product. Production runs the combined worker, which includes it.
* Devices get their device type's interfaces and ports when created or imported; `components/sync` adds missing ones.
* Discovery never changes SIM by itself. Proposals are deduplicated by fingerprint; rejected ones are remembered;
  changed or vanished observations supersede pending ones; VLANs are proposed once per site; an interface proposal
  carries its VLAN when the switch reports that VLAN, so one approval round documents both.
* UI: IPAM (prefix hierarchy with utilisation and allocation, addresses, VLANs, groups, VRFs, tenants), Interfaces
  and cables, Network topology (ECharts graph with the four link classes drawn differently, and an undocumented-link
  list), Racks with front and rear elevations and power, Circuits and providers, Discovery (sources, run now,
  scheduled jobs, run history), Reconciliation (grouped by device, approve or reject with a note), Reports (12 reports,
  CSV, print to PDF) and CSV import with validation. Device detail gains Interfaces & IP, hardware items, console
  and power ports, a rack picker with overlap checks, and NMS registration. The overview shows the infrastructure
  counts. Grid's investigation page shows SIM context for an IP.

**Tests**

* `backend/tests/test_sim_m2.py` (9 tests): IPAM arithmetic, role permissions, interfaces from templates with VLAN
  rules and cables, prefixes and addresses (uniqueness per VRF, allocation, resolve), racks (overlap, fit, site),
  power and circuits, discovery and reconciliation end to end against seeded NMS tables (nothing applied before
  approval, rejection remembered, superseding, a stale change failing without blocking others, topology classes,
  scheduled job), one approval round with one VLAN per site, reports, CSV import and registration, and RBAC with
  site scope. `test_sim.py` now also checks migration 0045.
* Full backend suite: 841 passed; the failures were the two known ones (`fgt_mcp` unclassified, the wireless RBAC
  test that also fails on a clean checkout) plus the worker-plan test, which was updated for the SIM loop.
* Frontend: `tsc -b`, the full vitest suite (84 tests, including UI consistency) and a production build pass.
* Checked in the browser against the dev backend and its NMS demo data: discovery proposed 54 differences for 4 linked
  switches, approval applied them (with clear reasons for the genuine conflicts in the demo data), a re-run proposed
  nothing new and kept the rejected address rejected; IPAM, topology, device interfaces, rack elevation, reports and
  the overview rendered with that data.

**Known gaps**

* Discovery reads only what NMS collects. Devices not linked to an NMS target are not discovered, and fields NMS does
  not poll (for example tagged VLAN lists on trunks, or addresses in VRFs) are not compared.
* Reconciliation applies to the global table only for addresses; VRF-aware address discovery needs VRF data from NMS.
* Cable proposals come from LLDP/CDP only. MAC-learning links stay "inferred" on the topology and are never proposed.
* PDF export is the browser's print of a report page, not a server-rendered file.
* The split product layout (`docker-compose.products.yml`) has no SIM services yet; SIM runs in the combined services.
