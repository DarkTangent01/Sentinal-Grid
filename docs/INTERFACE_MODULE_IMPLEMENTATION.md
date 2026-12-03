# Interface module implementation (device-centric monitoring)

See `INTERFACE_MODULE_AUDIT.md` for the root cause and `INTERFACE_API_DOCUMENTATION.md` for the endpoints.

## Schema

**Migration `0043_interface_discards_split`** is additive. It adds two nullable columns to `switch_interfaces`:

| Column | Type | Meaning |
|---|---|---|
| `in_discards_delta` | BIGINT NULL | ifInDiscards increase over the last valid poll interval |
| `out_discards_delta` | BIGINT NULL | ifOutDiscards increase over the last valid poll interval |

- NULL means not reported, or no valid sample yet.
- `discards_delta` (in + out) is still written, so the alert rules and older readers are unchanged.
- The migration deletes and rewrites nothing.
- No index was added. Every interface query filters on `switch_id` first, and the existing unique `(switch_id, ifindex)`
  index and the partial `(switch_id) WHERE present` index already serve those queries.
- The downgrade drops only the two new columns.

## Collector

`switches/poller.py` now stores `rates["in_discards"]` and `rates["out_discards"]` separately; nothing else in
collection changed. The collector's IF-MIB / IF-X-MIB handling was audited:
- 64-bit counters are used where available.
- Deltas use the poll timestamps.
- Samples across a reset, reboot, discontinuity or index reuse are refused.
- Missing counters stay `None`.

The details are in the audit.

## Backend (`backend/app/api/devices.py`, `backend/app/switches/bandwidth.py`, `backend/app/products.py`)

**Filtering in the database.**
- `_iface_query()` now builds a single `select(SwitchInterface, Switch)` join.
- Site scope (the new `products.site_scope()`, the same rule as `site_allowed()`), device id, vendor, device type and
  every interface filter are SQL conditions.
- It no longer loads every device into Python.

**Device mode.**
- With exactly one `device_id`, `GET /api/devices/interfaces` checks access to the device. Unknown or out-of-scope
  devices return 404, so a stale selection can never show another device's ports.
- It returns a `device` block (hostname, management IP, vendor, model, state, last poll).

**New filters and sorts.**
- Filters:
  - `kind` (physical / lag / svi / virtual);
  - `admin`;
  - quick filters `admin_down` and `attention` (errors or high utilisation).
- Sorts: `ifindex`, `last_poll`, `oper`, `admin`.
- The global search also matches the device hostname and management IP.

**New endpoints.**
- `GET /api/devices/interfaces/summary`: two aggregate queries (devices, interfaces).
- `GET /api/devices/interfaces/devices`: the device selector. Its interface counts come from one grouped subquery, so
  there are no per-device queries.
- `GET /api/devices/{sid}/interfaces/{ifx}`: an interface with its parent device.
- `GET /api/devices/{sid}/interfaces/{ifx}/states`: admin and operational state periods from the stored per-poll
  samples.

**Missing is not zero.**
- The raw bandwidth series now returns `errors`, `discards` and the per-direction `in_errors`, `out_errors`,
  `in_discards`, `out_discards` as `null` for an interval where the device reported none of them.
- The statistics return `null` for a direction with no reported sample.
- Rollups (5-minute and hourly) store sums only, so they report what they have. This is documented as a limitation.

**Responses.**
- Interface rows now include `in_discards`, `out_discards`, `device_address`, `device_vendor` and `device_state`.
- The CSV export adds the management IP, ifIndex and per-direction discards.

## Frontend

**Page:** `frontend/src/pages/devices/InterfacesPage.tsx` (rewritten). URL state is handled by `interfaces.ts`, which
is unit-tested.

| Part | Behaviour |
|---|---|
| Overview | Six tiles from `/summary`: monitored devices, interfaces, up, down (admin up, oper not up), admin down, and errors or high utilisation. Clicking a tile applies the matching quick filter. |
| Device selector | Accessible combobox (arrow keys, Enter, Escape). Searches hostname, sysName, FQDN or management IP on the server. Vendor and device type filters. Each option shows hostname, IP, vendor, model, site, state and interface / down counts. |
| Selected device | A highlighted strip: name (linked to the device page), management IP, vendor, model, type, site, state, monitoring paused, last successful poll (amber when stale) and the device's own interface counts. "All devices" returns to global mode. |
| Inventory | Device mode hides the Device column and sorts by ifIndex. Global mode shows the device (hostname + IP) and sorts by utilisation. Columns: interface (name, ifIndex, type), description, admin, oper, speed, in, out, utilisation in / out, errors in / out, discards in / out, last poll (amber when stale). The toolbar has search, a quick filter, operational state and interface type. Paging and sorting are server-side, 50 rows a page. Bulk alert on / off (admins) and CSV export are kept. |
| Interface panel | A side drawer (`?if=<ifIndex>`; in global mode also `&ifdev=<device>`). It shows identity, the parent device and IP, the current state and counters, and range buttons (15 min, 1 h, 6 h, 24 h, 7 d, custom). It also shows a bandwidth chart with statistics, utilisation and per-direction error / discard charts, a state-change table, and a link to the full interface page. History loads only while the panel is open. |
| Stale data | Switching device builds new URL parameters (page and open interface reset). The list query keeps previous rows only while paging or sorting the same device; on a device change the table shows the loading state, never the previous device's rows. |
| Empty / error states | No interfaces discovered (global or device), no matches for filters, device removed or out of scope (with a link back to all devices), no stored samples for the range. |
| Theme | Design-system tokens and shared components only (`Card`, `Kpi`, `StatStrip`, `Drawer`, `SortTh`, `Pager`, `Chart`), so Day and Night follow the global theme. |

**Full interface page.** `InterfaceDetail.tsx`:
- now shows unreported error / discard totals as "—";
- charts errors and discards per direction;
- links its breadcrumb "Interfaces" back to the device-mode list.

## Performance notes

- One list request per page: one count and one page query, both with the device filter in SQL.
- The selector and summary are single aggregate queries.
- Device-mode paging stays on the `(switch_id, …)` indexes.
- History is lazy: it is fetched only for the interface whose panel is open. It is read from the finest ClickHouse
  table that covers the range (per poll up to 2 days, then the 5-minute and hourly rollups).
- Global sorting by utilisation or traffic over tens of thousands of rows is a sort of the filtered set in PostgreSQL.
  That is acceptable at the stated scale; an expression index is not justified by the current query mix.

## Deployment

- Migration 0043 runs at API start (additive, non-blocking `ADD COLUMN … NULL`).
- After the deploy, each interface's in / out discards show "—" until its next poll.
- No new service, container or port. The change ships with the normal backend and web release (deploy only on your
  go-ahead).
