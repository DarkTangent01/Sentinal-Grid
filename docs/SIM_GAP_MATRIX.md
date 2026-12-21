# Sentinel SIM: feature gap matrix

Product: **Sentinel SIM** (`sim`) = *Sentinel Infrastructure Management*: the documented source of truth for sites,
devices, catalogue, IP space, VLANs, interfaces, cabling, racks, power and circuits, kept honest by approval-gated
discovery from the data Sentinel NMS already polls (`docs/SIM_ARCHITECTURE.md`). It is **not** a security information
module. Assessed 2026-12-20. Evidence codes and vocabulary as in `SENTINEL_PRODUCT_GAP_ANALYSIS.md` §1.

**Purpose.** Answer "what should exist, where, and how is it connected" (documented intent), compare it with "what
NMS sees" (observed state), and let an engineer approve each difference. **Relationships.** NMS: SIM devices link to NMS
targets (`sim_devices.nms_device_id → switches.id`), discovery reads NMS polling tables read-only, registration hands
off to the NMS add form (no SIM write to NMS). SIEM: Grid's investigation page resolves an IP through
`GET /api/sim/ipam/resolve`. RUM: none (no shared entity).

| # | Feature | Status (evidence) | Frontend | Backend | API | Data | Integrations | Current limitations | Severity | Business impact | Recommended improvement | Cx | Pri | Acceptance criteria |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| M1 | Regions, sites, locations | Fully implemented (T: test_sim; P) | Sites & Locations | `api/sim.py` | `/api/sim/regions`, `/sites`, `/locations` | PG `sim_regions`, `sim_sites`, `sim_locations` | — | — | — | — | — | — | — | — |
| M2 | Catalogue (manufacturers, device types with templates, roles, tags, custom fields) | Fully implemented (T; P) | Catalogue, Settings | `api/sim.py` | `/api/sim/manufacturers`, `/device-types`, `/device-roles`, `/tags`, `/custom-fields` | PG | — | — | — | — | — | — | — | — |
| M3 | Device inventory, lifecycle, bulk edit, CSV import/export, history | Fully implemented (T; P) | Device Inventory, Device detail | `api/sim.py`, `sim/history.py` | `/api/sim/devices*`, `/api/sim/import/devices` | PG `sim_devices`, `sim_changes` | — | Parent device must be at the same site | Low | — | Allow cross-site parents for stacked/virtual chassis if needed | S | P3 | — |
| M4 | Interfaces, ports, hardware items | Fully implemented (T: test_sim_m2; P) | Interfaces & Cables, Device detail | `api/sim_dcim.py`, `sim/components.py` | `/api/sim/interfaces*`, `/ports`, `/inventory-items` | PG | NMS (state display) | — | — | — | — | — | — | — |
| M5 | IPAM: VRFs, prefixes (hierarchy, utilisation, duplicates), IP addresses, allocation | Fully implemented (T: test_sim_m2; P) | IPAM tabs | `sim/ipam.py`, `api/sim_ipam.py` | `/api/sim/prefixes*`, `/ip-addresses`, `/vrfs`, `/ipam/*` | PG | — | — | — | — | — | — | — | — |
| M6 | VLANs and VLAN groups, tenants | Fully implemented (T; P) | IPAM tabs | `api/sim_ipam.py` | `/api/sim/vlans`, `/vlan-groups`, `/tenants` | PG | — | `sim_tenants` is an assignment attribute, not access isolation | Low | Could be mistaken for multi-tenancy | Documented in this matrix and the architecture doc | S | P3 | — |
| M7 | Cables and topology (documented / confirmed / discovered / inferred) | Fully implemented (T; P) | Topology, Interfaces & Cables | `api/sim_dcim.py` | `/api/sim/cables`, `/api/sim/topology` | PG; NMS neighbour and MAC tables (read-only) | NMS | Inferred links (MAC learning) are display-only | — | — | — | — | — | — |
| M8 | Racks, elevations, power panels and feeds | Fully implemented (T; browser check) | Racks & Power | `api/sim_dcim.py` | `/api/sim/racks*`, `/power-*` | PG | — | No power-port to outlet cabling | Low | Power chain not modelled end to end | Model outlet → port connections | M | P3 | A device's power path shows its feed |
| M9 | Circuits and providers | Fully implemented (T) | Circuits | `api/sim_dcim.py` | `/api/sim/circuits`, `/providers`, `/circuit-terminations` | PG | — | — | — | — | — | — | — | — |
| M10 | Discovery (from NMS data) and scheduler | Fully implemented (T; P: `POST /api/sim/discovery/run`) | Discovery | `sim/discovery.py`, worker `sim_discovery` | `/api/sim/discovery/*` | PG; NMS tables (read-only) | NMS | Only devices linked to NMS targets; tagged VLAN lists and VRF addresses not compared | Medium | Unlinked devices drift silently | Report unlinked devices on the overview (done: sources KPI); add trunk VLAN comparison when NMS polls it | M | P2 | Trunk VLAN differences proposed |
| M11 | Reconciliation (approve / reject, remembered rejections) | Fully implemented (T; P: 16 decide calls) | Reconciliation | `sim/discovery.py`, `api/sim_ops.py` | `/api/sim/reconciliation*` | PG `sim_recon_changes` | — | — | — | — | — | — | — | — |
| M12 | NMS registration hand-off | Fully implemented (T) | Device detail → Monitoring | `api/sim_ops.py` | `GET /api/sim/devices/{id}/nms-registration` | PG | NMS UI | No automatic monitoring pause on decommission (NMS action by design) | Low | — | `decommissioned_monitored` report covers it | — | — | — |
| M13 | SIEM IP enrichment | Fully implemented (T) | Grid Investigate (SIM card) | `api/sim_ipam.py` | `GET /api/sim/ipam/resolve` | PG | Grid UI | — | — | — | — | — | — | — |
| M14 | Reports (12), CSV, print-to-PDF; CSV import | Fully implemented (T; P) | Reports & Import | `api/sim_ops.py` | `/api/sim/reports*`, `/api/sim/import/*` | PG | — | PDF is the browser print, not server-rendered | Low | — | Register SIM report sections with the platform report framework | M | P3 | SIM section in a scheduled PDF |
| M15 | RBAC and site scope | Fully implemented (T) | Settings → SIM roles | `sim/rbac.py` | `/api/sim/me`, `/api/sim/users*` | PG `users.sim_roles`, `users.sites` | — | — | — | — | — | — | — | — |
| M16 | SIM alerting | Missing | — | — | — | — | — | SIM raises no alerts (e.g. prefix utilisation > 90 %, circuit end date, warranty expiry) | Low | Capacity problems found only by reports | Register a small SIM alert rule set | M | P2 | Prefix at 95 % raises an alert |
| M17 | Split deployment | Partially implemented | — | `create_app(product="sim")` | — | — | — | `docker-compose.products.yml` has no SIM services | Low | — | Add when the split layout is adopted | S | P3 | — |
| M18 | Overlap with NMS inventory | Duplicate functionality (by design, documented) | — | — | — | — | — | NMS keeps the monitored-target list, SIM the documented inventory; they are linked, not merged | — | — | Keep separate; link in both UIs | — | — | — |
