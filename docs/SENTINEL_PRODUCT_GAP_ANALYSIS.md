# Sentinel product gap analysis

Assessed 2026-12-20. Per-feature detail: `SIEM_GAP_MATRIX.md`, `NMS_GAP_MATRIX.md`, `SIM_GAP_MATRIX.md`. RUM is new
in this programme; its acceptance results are in `POST_CLEANUP_VALIDATION.md` §5 and `SENTINEL_RUM_ARCHITECTURE.md`.

## 1. Method

* **Inventory first.** Routes, pages and dependencies were generated from the running code
  (`backend/tools/route_inventory.py`, `backend/tools/frontend_routes.py`), not from earlier documents.
* **End-to-end evidence.** A feature is *Fully implemented* only when an automated test drives it through the API
  (T) and, where it has a UI, production served it in the last access-log window (P, 2026-12-18 → 2026-12-20; the log
  only covers the time since the last API restart, so a missing P is *not* evidence of non-use). Code that exists
  without either is at most *Partially implemented*.
* **Status vocabulary:** Fully implemented · Partially implemented · Missing · Broken · Placeholder implementation ·
  Duplicate functionality · Deprecated · Not applicable · Requires external telemetry · Requires architectural
  redesign.
* **Priorities:** P0 critical security / data integrity / production reliability; P1 essential missing functionality;
  P2 important enhancement; P3 advanced feature or optimisation.

No feature was found **Broken** or **Placeholder**: every page in the navigation is backed by a working API (the 781
UI-used routes are exercised by pages; `docs/API_ROUTE_INVENTORY.md`). Earlier documents listed flow collection,
Cisco/Ruckus parsing and SIM M2–M8 as missing; they are now implemented.

## 2. Dimension scorecard

Scale: ● strong · ◐ adequate with named gaps · ○ weak / missing.

| # | Dimension | SIEM | NMS | SIM | Notes |
|---|---|---|---|---|---|
| 1 | Product functionality | ● | ● | ● | Gaps are specific (matrices), not structural |
| 2 | Feature completeness | ◐ | ● | ● | SIEM: custom parsers, cloud sources, MFA/SSO |
| 3 | Backend implementation | ● | ● | ● | Typed FastAPI routers, async SQLAlchemy, product registration |
| 4 | Frontend implementation | ● | ● | ● | Lazy routes, shared design system, consistency tests |
| 5 | API completeness | ● | ● | ● | 813 routes; 18 without a known consumer, kept (cleanup plan) |
| 6 | Database design | ● | ◐ | ● | NMS: some wide JSON columns (switch health) are queried in Python |
| 7 | Data ingestion | ◐ | ● | n/a | SIEM: no syslog-TLS, no user parsers |
| 8 | Data processing | ● | ● | ● | Pipeline with dead letter; rollups in ClickHouse |
| 9 | Real-time capabilities | ◐ | ● | ◐ | Polling UIs (15–60 s refetch); no push channel except the device terminal |
| 10 | Historical analytics | ● | ● | ◐ | SIM keeps change history, not metric history (by design) |
| 11 | Security | ◐ | ● | ● | Platform: no MFA/SSO (P1); see `SENTINEL_SECURITY_AUDIT.md` |
| 12 | Authentication | ◐ | ◐ | ◐ | Shared; strong session design, password-only |
| 13 | Authorisation | ● | ● | ● | Product gate on every call, per-product roles, site scope |
| 14 | Performance | ● | ● | ● | Benchmarks in `PERFORMANCE_BENCHMARKS.md`; rollups used for long ranges |
| 15 | Scalability | ◐ | ◐ | ● | Single host; ClickHouse single node; pollers shard |
| 16 | Reliability | ◐ | ● | ● | 2026-12-17 disk-full outage (fixed; P0 follow-up = disk alert) |
| 17 | Error handling | ● | ● | ● | Uniform `{"detail"}` errors; request id on 500s |
| 18 | User experience | ● | ● | ● | — |
| 19 | Dashboard quality | ● | ● | ● | All tiles from real data; empty states when no data |
| 20 | Documentation | ◐ | ● | ● | Many overlapping historical audit docs (debt TD-D1) |
| 21 | Testing | ● | ● | ● | 727 backend tests; 2 known failing tests (debt TD-T1) |
| 22 | Deployment readiness | ● | ● | ● | Versioned per-service releases, rollback, dry-run deploys |

## 3. Top gaps across products

| Priority | Gap | Product | Where tracked |
|---|---|---|---|
| P0 | Disk-usage alerting so retention cannot silently fail again | platform | SIEM S12, roadmap R0.1 |
| P1 | MFA for administrators, then SSO (OIDC) | platform | SIEM S15, security audit F-2 |
| P1 | Syslog over TLS and per-source silence alerts | SIEM | S1 |
| P1 | Administrator-defined parsers (DHCP/auditd first) | SIEM | S3 |
| P1 | ICX sFlow export (customer switch change) | NMS | N13 — requires external action |
| P2 | Scheduled report delivery | SIEM/NMS | S14 |
| P2 | TI feed staleness alert | SIEM | S9 |
| P2 | Response action lifecycle in the UI | SIEM | S17 |
| P2 | SIM alert rules (capacity, contracts) | SIM | M16 |
| P2 | Cloud log sources | SIEM | S21 |

## 4. Overlaps and consolidation

| Area | Finding | Decision |
|---|---|---|
| Device inventory (NMS `switches` vs SIM `sim_devices`) | Different purposes: monitored targets vs documented intent | Keep both, linked by `nms_device_id`; never merged |
| Topology (NMS discovered vs SIM documented) | SIM shows both classes side by side | Keep; link NMS topology to SIM view (P3) |
| Alerts | One shared alert framework, products register rules | Keep; RUM registers the same way |
| Flow APIs (`/api/nms/flows/*` vs `/api/nms/traffic/*`) | Legacy API kept for compatibility | Deprecated with headers; remove after a release with no usage |
| Wireless radio lists (`/api/wireless/radios` vs `/api/wireless/rf/radios`) | Overlapping | Consolidate after confirming no external caller (P3) |
| Tenancy (`sim_tenants`) | Name suggests isolation | Documented as an IPAM attribute only |
