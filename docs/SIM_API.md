# Sentinel SIM API

All routes live under `/api/sim`. They use the platform session cookie, and every write needs the CSRF header, like the rest of Sentinel. Sources: `backend/app/api/sim.py` (M1 inventory), `sim_ipam.py` (IPAM), `sim_dcim.py` (interfaces, cables, racks, power, circuits, topology), `sim_ops.py` (discovery, reconciliation, reports, import, NMS registration); the shared list/create/update/delete pattern is `sim_crud.py`. Design: `docs/SIM_ARCHITECTURE.md`.

## Conventions

* **Product gate:** the account needs the `sim` product. Without it, every route returns 403 and the denial is audited.
* **Permissions** (from `app/sim/rbac.py`; administrators hold all of them):
  `sim.view` (every SIM user), `sim.history.view`, `sim.device.manage` (devices, interfaces, ports, hardware items, cables), `sim.dcim.manage` (regions, sites, locations, racks, power, providers, circuits), `sim.ipam.manage` (tenants, VRFs, VLANs, prefixes, IP addresses), `sim.catalog.manage` (manufacturers, types, roles, tags), `sim.discovery.run` (run discovery), `sim.discovery.manage` (scheduled jobs), `sim.reconcile.approve` (approve or reject discovered differences), `sim.settings.manage` (custom fields).
* **Objects without a site** (tenants, VRFs, global VLANs and prefixes, providers, circuits): only accounts without a site scope can create or change them.
* **Site scope:** an account limited to sites (Settings → Users) sees and changes only objects at those sites. An object at another site returns 404.
* **Optimistic concurrency:** every object returns `version` (its `updated_at`). Send it back on `PUT`. If someone else saved in between, the API returns **409** and nothing is written.
* **Errors:**
  * 404: unknown or out-of-scope object.
  * 409: a uniqueness or reference conflict, or a stale version.
  * 422: validation failed. The NMS import returns `{"detail": {"message", "errors": [...]}}`.
* **Lists** take `limit` (default 50, max 500), `offset` and `sort` (field name; prefix `-` for descending), and return `{"items", "total"}`.
* **History:** every create, update, archive, restore, delete, link and import writes one `sim_changes` row (`changes = {field: [before, after]}`) and one platform audit entry `sim_<object>_<action>`.
* **Deletes** are refused (409) while anything references the object. Sites and devices are archived, not deleted.

## Session and vocabularies

| Method | Path | Permission | Purpose |
|---|---|---|---|
| GET | `/me` | view | The caller's SIM roles, permissions and site scope |
| GET | `/meta` | view | Every vocabulary used by forms and filters (device, prefix, IP, VLAN, cable, circuit, rack and feed statuses; interface kinds and modes; cable types; inventory kinds; discovery collect options …) plus role definitions |

## Regions, sites and locations

| Method | Path | Permission | Notes |
|---|---|---|---|
| GET | `/regions` | view | Flat list with `parent_id` and `site_count` |
| POST, PUT, DELETE | `/regions`, `/regions/{id}` | dcim | Cycles are refused. Delete is refused while it has child regions or sites. |
| GET | `/sites` | view | `q`, `region_id`, `status`, `archived`, `sort`, paging |
| GET | `/sites/{id}` | view | Includes `devices_by_role` and the tags |
| POST, PUT | `/sites`, `/sites/{id}` | dcim | `name` is unique and the slug is derived. Custom fields are validated. |
| POST | `/sites/{id}/archive`, `/restore` | dcim | Archive is refused (409) while active devices remain |
| GET | `/locations?site_id=` | view | Floors, rooms, cages and so on, with `parent_id` |
| POST, PUT, DELETE | `/locations`, `/locations/{id}` | dcim | The parent must be at the same site. Cycles are refused. |

## Catalogue

| Method | Path | Permission | Notes |
|---|---|---|---|
| GET, POST, PUT, DELETE | `/manufacturers[/{id}]` | view / catalog | Returns `type_count` and `device_count` |
| GET, POST, PUT, DELETE | `/device-roles[/{id}]` | view / catalog | `category` comes from the fixed vocabulary; `color` is `#rrggbb` |
| GET | `/device-types` | view | `q`, `manufacturer_id`; `components` holds counts per kind |
| GET | `/device-types/{id}` | view | Includes `component_templates` |
| POST, PUT, DELETE | `/device-types[/{id}]` | catalog | Unique per manufacturer and model |
| POST | `/device-types/{id}/components` | catalog | `{kind, names[], type, mgmt_only}`. A name may be a range such as `Gi1/0/[1-48]`; at most 512 after expansion. Duplicates are refused. |
| DELETE | `/device-types/{id}/components/{cid}` | catalog | |

## Devices

| Method | Path | Permission | Notes |
|---|---|---|---|
| GET | `/devices` | view | Filters: `q` (name, hostname, IP, serial, asset tag, model), `site_id`, `role_id`, `manufacturer_id`, `device_type_id`, `status` (repeatable), `lifecycle` (repeatable), `category`, `tag`, `monitored` (true/false), `archived`. Sort: `name`, `status`, `site`, `role`, `type`, `manufacturer`, `primary_ip`, `serial`, `lifecycle`, `updated_at`, `created_at`. |
| GET | `/devices/export.csv` | view | Same filters, up to 50 000 rows. Cells are neutralised against spreadsheet formulas. The export is audited. |
| GET | `/devices/{id}` | view | Full record, plus the NMS and firewall summary (state, reported model, serial and firmware), children and the type's components |
| POST | `/devices` | device | `name`, `site_id`, `device_type_id` and `role_id` are required. `primary_ip` is validated. The asset tag is unique. The serial is indexed but not unique; NMS import uses it to suggest matches. |
| PUT | `/devices/{id}` | device | Only the fields sent change, plus `version`. Changing the site clears the location. |
| POST | `/devices/{id}/archive`, `/restore` | device | |
| POST | `/devices/bulk` | device | `{ids[≤500], action: update\|archive\|restore, set: {status, lifecycle, role_id, site_id, owner}}`. All or nothing. |
| POST | `/devices/{id}/link` | device | `{nms_device_id?, firewall_id?}`; only the fields sent change and `null` unlinks. Returns 409 if that target is already linked to another device. |

## Sentinel NMS import

| Method | Path | Permission | Notes |
|---|---|---|---|
| GET | `/nms/candidates` | view | NMS targets and real (non-demo) firewalls not yet linked. Each includes the suggested manufacturer, site, role and category, plus `match` (an existing SIM device with the same name, serial or IP). |
| POST | `/nms/import` | device | `{items: [{source: nms\|firewall, id, action: create\|link, device_id?, name?, site_id?, role_id?, device_type_id?}], create_missing_sites, create_missing_types}`. All or nothing; every problem is listed. NMS tables are only read. |

## Tags, custom fields and history

| Method | Path | Permission | Notes |
|---|---|---|---|
| GET, POST, PUT, DELETE | `/tags[/{id}]` | view / catalog | `usage` counts assignments. Delete is refused while the tag is in use. |
| GET | `/custom-fields?object_type=` | view | |
| POST, PUT, DELETE | `/custom-fields[/{id}]` | settings | Types: text, integer, boolean, date, url, select. Objects: device, site. A field can be made required only once every existing object has a value. |
| GET | `/changes` | history | `object_type`, `object_id`, `user`, `action`, paging. A site-scoped account must name one visible site or device. |

## Dashboard and administration

| Method | Path | Permission | Notes |
|---|---|---|---|
| GET | `/dashboard` | view | KPIs (devices, active, offline status, sites, monitored, up/down/other, NMS targets not yet in SIM), breakdowns by status, lifecycle, site, role and vendor, recent changes, and `infrastructure` counts (interfaces, cabled, IP addresses, prefixes, VLANs, racks, active circuits, pending reconciliation, last discovery run) |
| GET | `/users` | admin | Accounts with their SIM roles, product access and site scope |
| PUT | `/users/{id}/roles` | admin | `{roles: [...]}`. Roles are validated and the change is audited. |

## IPAM (`sim_ipam.py`)

Every object below has `GET` (list), `GET /{id}`, `POST`, `PUT /{id}` and `DELETE /{id}` unless noted. Deletes are refused while the object is in use.

| Path | Permission | Notes |
|---|---|---|
| `/tenants` | ipam | Who a VRF, prefix, VLAN, address, rack or circuit is assigned to. Lists carry per-type counts. |
| `/vrfs` | ipam | `rd` is unique when set. `enforce_unique` refuses duplicate prefixes and addresses inside the VRF. The global table (no VRF) always refuses duplicates. |
| `/vlan-groups` | ipam | A VID range (`min_vid`–`max_vid`), optionally for one site. Lists carry VLAN count and range use. |
| `/vlans` | ipam | VID 1–4094. Unique per group, otherwise per site, otherwise among global VLANs. A VID must fall inside its group's range. Filters `site_id`, `group_id`, `status`, `tenant_id`, `vid`. A VLAN carried by an interface cannot be deleted. |
| `/prefixes` | ipam | `prefix` must be a network address (`10.0.0.5/24` is refused, naming `10.0.0.0/24`). The list is in address order with `depth`, `parent_id`, `child_count`, `utilisation` `{used, size, percent}` and `duplicate`. Containers are measured by child prefixes, others by documented addresses. `q` may be an address (returns every prefix containing it); `within` lists what is inside a prefix; `vrf_id=null` is the global table. `GET /{id}` adds `children`, `available` blocks, `parent` and `next_ips`. |
| `POST /prefixes/{id}/allocate-prefix` | ipam | `{prefix_length, …}`: creates the first free child of that length. 201 with the new prefix. |
| `POST /prefixes/{id}/allocate-ip` | ipam | Creates the first free address (not in containers). Network and broadcast are skipped unless the prefix is a pool. |
| `/ip-addresses` | ipam | `address` with mask. Duplicates are refused per VRF except for anycast, VIP and FHRP (VRRP, HSRP, GLBP) roles. `interface_id` binds it to an interface. The list adds the containing `prefix`; filters `vrf_id`, `prefix_id`, `device_id`, `interface_id`, `status`, `role`, `assigned`, `source`. |
| `GET /ipam/resolve?ip=` | view | What SIM documents about an address: IP records (interface, device, site), containing prefixes (VLAN, VRF, site) and devices managed at it. `documented: false` when there is nothing. Used by Grid's investigation page. |
| `GET /ipam/summary` | view | Counts and top-level prefixes with utilisation. |

## Interfaces, ports, hardware and cables (`sim_dcim.py`)

| Path | Permission | Notes |
|---|---|---|
| `/interfaces` | device | Unique name per device. `kind` (physical, lag, virtual, wireless) is guessed from the name when blank. `mode` access / tagged / tagged-all with `untagged_vlan_id` and `tagged_vlans`; VLANs must be usable at the device's site. LAG members must be on the same device. The list sorts naturally (Gi1/0/2 before Gi1/0/10) and adds VLANs, addresses, the cable peer and, for devices linked to NMS, the NMS state (`oper`, `admin`, speed, utilisation). Filters `device_id`, `site_id`, `kind`, `vlan_id`, `cabled`, `enabled`, `source`. Limit up to 2000. An interface with a cable cannot be deleted. |
| `POST /interfaces/bulk` | device | `{ids, set}` for enabled, mode, VLANs, MTU, description, mgmt_only on one device's interfaces (all or nothing). |
| `POST /devices/{id}/components/sync` | device | Adds the device type's template interfaces and ports the device is missing. Nothing is removed. Devices get their templates on creation and import. |
| `/ports` | device | Console ports, power ports and power outlets (`kind` is fixed after creation). Power ports carry `maximum_draw`, `allocated_draw` and `power_feed_id`. |
| `/inventory-items` | device | Chassis, modules, power supplies, fans, transceivers, stack members. Filter `serial` to find a part. |
| `/cables` | device | `a_interface_id` and exactly one of `b_interface_id` or `b_termination_id` (a circuit end). Both ends must be physical or wireless, neither may already have a cable, and an interface cannot be cabled to itself. The list shows both ends; filters `device_id`, `site_id`, `status`, `q`. |

## Racks, power and circuits (`sim_dcim.py`)

| Path | Permission | Notes |
|---|---|---|
| `/racks` | dcim | Unique name per site, 1–100 U, width 10/19/21/23. Lists add `used_units`, `utilisation`, `device_count` and `power` (available and allocated watts). Shrinking below a placed device is refused. A device is placed with `rack_id`, `rack_position` (lowest U) and `rack_face` on the device; the rack must be at the device's site, the device must fit, and overlapping devices on the same face are refused (full-depth devices occupy both faces). Changing a device's site clears its rack. |
| `GET /racks/{id}/elevation` | view | Placed devices with position, height, face and role colour, plus devices in the rack without a position. |
| `/power-panels` | dcim | Per site. |
| `/power-feeds` | dcim | Voltage, current, phase and usable share; `available_w` = V × A (× √3 for three phase) × share. `allocated_w` sums the power ports that draw from it. |
| `/providers` | dcim | `portal_url` must be http(s). A provider with circuits cannot be deleted. |
| `/circuits` | dcim | `cid` unique per provider. Lists add the provider and both terminations with what each is cabled to. |
| `/circuit-terminations` | dcim | Side A or Z, one each per circuit, at a site or in the provider network. |
| `GET /topology?site_id&include_inferred` | view | `nodes` (devices and circuits, with NMS state) and `edges` classed `documented` (a SIM cable), `confirmed` (a cable LLDP/CDP also reports), `discovered` (neighbours with no cable) and `inferred` (a SIM interface MAC learned on another device's port, with no neighbour or cable; off by default), plus `counts`. |

## Discovery and reconciliation (`sim_ops.py`)

Discovery reads only what Sentinel NMS has already collected from linked targets (interfaces, VLANs, LLDP/CDP neighbours, routed addresses, ENTITY-MIB inventory, identity). It sends nothing to the network and uses no credentials of its own. Each difference from SIM is stored as a proposed change. **Nothing in SIM changes until someone approves it.**

| Method | Path | Permission | Notes |
|---|---|---|---|
| CRUD | `/discovery/jobs` | discovery.manage | `{name, enabled, interval_minutes (0 = by hand, else ≥ 15), site_ids, device_ids, collect}`. `collect` is a subset of identity, interfaces, ip_addresses, vlans, inventory, cables. The worker runs due jobs every minute. |
| POST | `/discovery/jobs/{id}/run` | discovery.run | Run a job now. Unscoped accounts only (a job may span sites). |
| POST | `/discovery/run` | discovery.run | Ad hoc: `{site_ids, device_ids, collect}`. A site-scoped account is limited to its sites. Returns the run with `stats` (devices, new, kept, superseded, rejected_before, not_linked, no_data, by_type). |
| GET | `/discovery/runs` | view | Run history; filter `job_id`. |
| GET | `/discovery/sources` | view | Devices, how many are linked to NMS and polled, and which are not linked. |
| GET | `/reconciliation` | view | Proposed changes (`status` pending by default, or applied, rejected, failed, superseded, all) with `current` (SIM) and `observed` (NMS) values. Filters `device_id`, `object_type`, `action`, `run_id`, `q`. Returns `by_status` and `pending_by_type`. |
| POST | `/reconciliation/decide` | reconcile.approve | `{ids, decision: approve or reject, note}`. Approved changes apply one by one (VLANs first, then identity, interfaces, hardware, addresses, cables), each recorded in history under the approver. A change that can no longer apply is marked `failed` with the reason and the others still apply. A rejected difference is not proposed again while the observation stays the same. A pending proposal whose observation changes or disappears is superseded. |

What is compared: serial, firmware, OS, hostname and model; interfaces (new, changed and no-longer-reported ones that discovery itself created); routed addresses and the interface they are on; VLANs at the device's site (proposed once per site); ENTITY-MIB parts; and a cable for each LLDP/CDP neighbour pair between SIM devices where both interfaces exist and neither has a cable.

## Reports and CSV import (`sim_ops.py`)

| Method | Path | Permission | Notes |
|---|---|---|---|
| GET | `/reports` | view | The report catalogue. |
| GET | `/reports/{key}` | view | `format=json` (columns and up to 5000 rows) or `format=csv` (all rows, audited). `site_id` narrows; `threshold` (percent) applies to `ip_utilisation`. Keys: inventory, lifecycle, firmware, unmonitored, decommissioned_monitored, data_quality, ip_utilisation, vlan_usage, rack_utilisation, circuits, undocumented_links, reconciliation. Site-scoped accounts see their sites. PDF is the browser's print of the report page. |
| GET | `/import/templates` | view | Required and optional columns per kind, and the permission each needs. |
| POST | `/import/{kind}` | per kind | `kind` is devices, prefixes, ip_addresses or vlans. `{csv, dry_run, create_missing_types}`. Every row is validated first; if any row fails, nothing is imported and the 422 lists the problems by row number. Names are matched without regard to case. Existing objects are never changed. Up to 5000 rows. |

## NMS registration (`sim_ops.py`)

| Method | Path | Permission | Notes |
|---|---|---|---|
| GET | `/devices/{id}/nms-registration` | view | What NMS needs (`prefill`: name, address, site, vendor, role, rack, model), NMS targets that already match by name, address or serial (and whether another SIM device has them), and blocking `issues` (no management IP; device being decommissioned). SIM does not create NMS targets: the UI opens the NMS add form prefilled (`/switches?register=1&…`), where an administrator picks the credential, tests and saves, and then links the target in SIM. |
