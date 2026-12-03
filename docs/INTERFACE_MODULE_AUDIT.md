# Interface module audit (Sentinel NMS)

Date: 2026-12-02. Scope: the Interfaces page (`/nms/interfaces`), its API, the interface inventory in PostgreSQL, the
interface telemetry in ClickHouse and the SNMP collection that fills both.

## How interfaces flow today

| Stage | Where | What it does |
|---|---|---|
| Collection | `backend/app/switches/collect.py` `collect_interfaces()` | Walks IF-MIB `ifTable` (ifDescr, ifType, ifMtu, ifSpeed, ifPhysAddress, ifAdminStatus, ifOperStatus, ifLastChange, 32-bit octets, ifInDiscards/ifInErrors/ifOutDiscards/ifOutErrors) and IF-X-MIB `ifXTable` (ifName, ifHCIn/OutOctets and HC packet counters, ifHighSpeed, ifAlias, ifCounterDiscontinuityTime). EtherLike-MIB (FCS, duplex) and, on Cisco, CISCO-IF-EXTENSION (CRC, resets, carrier). Every row is keyed by the ifIndex of the device being polled. |
| Rates | `backend/app/switches/rates.py` `interface_rates()` | Counter deltas over the elapsed time between polls. 64-bit counters when both HC octet counters exist, 32-bit otherwise. A sample is refused (flag `counter_reset`) on a sysUpTime decrease (reboot), an ifCounterDiscontinuityTime change, a changed ifName on the same ifIndex (index reuse) or a counter-width change. Wraps are handled per counter width; deltas above line rate are refused. Utilisation is not computed without a speed or on virtual types. A counter that is absent stays `None`. |
| Inventory | `backend/app/switches/poller.py` `_interfaces()` → table `switch_interfaces` | One row per (switch_id, ifindex), `UNIQUE (switch_id, ifindex)`, FK to `switches` with `ON DELETE CASCADE`. Holds identity, state and the latest rates. Interfaces no longer reported are set `present = false` (history kept) and an `interface_removed` event is raised. |
| History | ClickHouse `switch_if_samples` (per poll, 35 d), `switch_if_5m` (90 d), `switch_if_hourly` (400 d) | Ordered by `(switch_id, ifindex, ts)`. Every history query in `switches/bandwidth.py` filters on both keys. |
| API | `backend/app/api/devices.py` (`/api/devices/interfaces`, `/{sid}/interfaces/{ifx}/bandwidth`, PATCH), `backend/app/api/switches.py` (`/{sid}/interfaces`, `/{sid}/interfaces/{ifindex}`) | Global list with filters (`device_id` already supported), per-interface history and the switch detail page's own interface tab. |
| UI | `frontend/src/pages/devices/InterfacesPage.tsx`, `InterfaceDetail.tsx` | One flat table of every interface plus a full-page interface view. |

## Root cause: why every device's interfaces were mixed together

The data model was correct: interfaces were always scoped to their device, ifIndex was never treated as globally
unique, and history was keyed by device + ifIndex. The problem was in the experience and the API around it:

1. **No device mode in the UI.** The Interfaces page only ever called `/api/devices/interfaces` without a device, so it
   showed one flat list across all devices. The API accepted `device_id`, but nothing on the page set it, and there was
   no device selector. The only device-level filter was the device type.
2. **No device selector source.** No endpoint returned "devices with their interface counts, searchable by hostname or
   IP". The device inventory endpoints are paged for other purposes and have no interface counts.
3. **No overview.** No endpoint returned infrastructure-wide interface counts (up, down, admin down, errors, high
   utilisation). The page showed only the row total.
4. **Device scope was filtered in Python.** `_iface_query()` loaded **every** `Switch` row on each request, then
   filtered site scope, vendor, type and device id in Python before building the interface query. It was correct, but
   at about 2,000 devices it does avoidable work on every page load and export.
5. **"Missing" became "zero" in history.** The raw bandwidth series summed `ifNull(in_errors, 0) + ifNull(out_errors, 0)`,
   and the statistics used `int(x or 0)`. A device that never reports error or discard counters therefore showed
   0 errors instead of "not reported".
6. **Inbound and outbound discards were merged.** The inventory row kept only `discards_delta = in + out`, so the list
   could not show input and output discards separately (ClickHouse already had them apart).

## Integrity checks

| Check | Result |
|---|---|
| Interface → device relationship | FK `switch_interfaces.switch_id → switches.id` (`ON DELETE CASCADE`), indexed. |
| Uniqueness within a device | `uq_switch_if (switch_id, ifindex)`. Names are not assumed to be unique. |
| Stable identifier | (switch_id, ifindex). This matches what every NMS sees over SNMP; ifIndex persistence is a device setting (e.g. `snmp-server ifindex persist`). |
| Renamed interface | Same ifIndex, new ifName: the row is updated in place and the next rate sample is refused as a reset, so no false spike. History stays on the ifIndex. |
| ifIndex renumbered after a reboot | The new ifIndex gets a new row; the old row becomes `present = false` with its history kept. sysUpTime decrease refuses the first delta. |
| Removed / rediscovered | Removed: `present = false`, event raised, history kept. Rediscovered on the same ifIndex: `present = true` again, same row. |
| History association | Every ClickHouse table is ordered and filtered by `(switch_id, ifindex)`. |
| Site / role access | `site_allowed()` (Python) on every device-scoped endpoint; out-of-scope devices return 404. |

## Collector review (IF-MIB / IF-X-MIB)

Collected and associated with the polled device: ifIndex, ifName, ifDescr, ifAlias, ifAdminStatus, ifOperStatus,
ifSpeed and ifHighSpeed, ifHCInOctets/ifHCOutOctets (with a 32-bit fallback), ifInErrors, ifOutErrors, ifInDiscards,
ifOutDiscards and ifLastChange. Bandwidth comes from counter deltas and poll timestamps. Resets, reboots and
discontinuities are refused, never estimated. No vendor assumption is made in the common model; vendor tables only add
optional counters. **No collector change was needed beyond storing the two discard directions separately.**

## Decisions

- Keep the existing tables, collector and endpoints. Extend `/api/devices/interfaces`; do not create new interface
  storage.
- Additive migration only (two nullable columns). No index change: every query leads with `switch_id`, and the
  existing `uq_switch_if` and `ix_switch_interfaces_present (switch_id) WHERE present` indexes cover them.
