# Sentinel modernization roadmap (2026-12-20)

Built from `SENTINEL_PRODUCT_GAP_ANALYSIS.md`, the three gap matrices, `SENTINEL_TECHNICAL_DEBT.md` and
`SENTINEL_SECURITY_AUDIT.md`. Each item names its acceptance criterion in the source document.

## 1. Principles (decisions)

| # | Decision | Reason |
|---|---|---|
| D1 | Stay a **modular monolith**: one backend image, several processes, products separated by ownership, gating and import contracts | It already scales to the deployment; microservices would add network failure modes with no current need |
| D2 | Products **register** with shared frameworks (alerts, reports, notifications) and never import each other | Enforced by `test_product_boundaries.py`; lets any product run alone (`create_app(product=…)`, `PRODUCT=` worker) |
| D3 | Cross-product features go through **public APIs or shared tables** (alerts, audit), never another product's internal tables | Keeps product schemas private; SIM discovery's read-only use of NMS polling tables is the one documented exception |
| D4 | **No new infrastructure** unless measured load requires it: no Kafka, no Redis | ClickHouse async inserts and PostgreSQL cover current and planned volumes (RUM sizing in `RUM_DEPLOYMENT.md`) |
| D5 | Cleanup removes only what has **zero evidence of use** and is not a documented contract; everything else is deprecated first | Production data and integrations must not break |
| D6 | Sentinel RUM is the **fourth product** on the same platform | Reuses auth, RBAC, alerts, notifications, audit, design system; own tables, APIs, SDK, worker loop |

## 2. Phases and status

| Phase | Content | Status |
|---|---|---|
| 1 | Repository audit, current architecture | **done** — `SENTINEL_CURRENT_ARCHITECTURE.md` |
| 2 | SIEM / NMS / SIM gap analysis | **done** — gap analysis + matrices |
| 3 | API inventory | **done** — `API_ROUTE_INVENTORY.md` (generated) |
| 4 | Frontend route inventory | **done** — `FRONTEND_ROUTE_INVENTORY.md` (generated) |
| 5 | Architecture and security audit | **done** — technical debt + security audit |
| 6 | Roadmap | **done** — this file |
| 7 | Safe cleanup | **done** — `CLEANUP_CHANGELOG.md` |
| 8 | Regression validation | **done** — `POST_CLEANUP_VALIDATION.md` |
| 9–15 | Sentinel RUM: architecture, ingestion, SDK, analytics, UI, alerts, application management, ecosystem integration | **done, not deployed** — `SENTINEL_RUM_ARCHITECTURE.md` and `RUM_*.md`; verified end to end in the development environment with the real SDK in a browser |
| 16 | Security, scalability and readiness tests | **partly done** — RUM security, privacy, isolation, refusal and alert tests; ingestion CPU benchmark (`RUM_DEPLOYMENT.md` §3). **Open:** end-to-end load test on production hardware; `nginx -t` of the new ingestion location (no nginx here) |

## 3. Next work, in priority order

| ID | Pri | Item | Product | Source |
|---|---|---|---|---|
| R0.1 | P0 | Disk-usage alert (80 %) and retention self-check | platform | SIEM S12 |
| R1.1 | P1 | TOTP MFA for administrators, then OIDC SSO | platform | security F-1 |
| R1.2 | P1 | Syslog over TLS; per-source silence alerts | SIEM | S1, F-3 |
| R1.3 | P1 | Administrator-defined parsers; DHCP and auditd parsers | SIEM | S3 |
| R1.4 | P1 | ICX sFlow export (customer switch configuration) | NMS | N13 |
| R2.1 | P2 | Scheduled report delivery (outbox `report.ready`) | SIEM, NMS | S14 |
| R2.2 | P2 | TI feed staleness alert | SIEM | S9 |
| R2.3 | P2 | Response action lifecycle in the UI | SIEM | S17 |
| R2.4 | P2 | SIM alert rules (prefix capacity, circuit/warranty dates) | SIM | M16 |
| R2.5 | P2 | Query-construction lint test | platform | F-5 |
| R2.6 | P2 | Carried debt TD-03/TD-04/TD-06 (metric writes, alert watermarks, notification coupling) | platform | debt register |
| R2.7 | P2 | RUM: session replay (opt-in, masked) — deliberately not built yet | RUM | `RUM_PRIVACY.md` |
| R2.8 | P2 | RUM: per-application upload tokens so CI can push source maps without a user session | RUM | `RUM_SDK_INTEGRATION.md` §6 |
| R2.9 | P2 | RUM: materialised views for 30-day queries once an application exceeds the sizes in `RUM_DEPLOYMENT.md` | RUM | `RUM_DEPLOYMENT.md` |
| R3.x | P3 | Wireless radio API consolidation; flows API removal after deprecation window; SIM power chain; NMS map from SIM coordinates; docs archive | all | matrices |

## 4. Sequencing rules

* P0 before any new feature work on the affected product.
* Every item lands with tests and its acceptance criterion demonstrated (API test or browser check), and a line in the
  product's documentation.
* Deploy with `scripts/deploy.sh` dry run, then `--apply`; additive migrations only.

## 5. Document index (current)

| Topic | Current document | Superseded / historical |
|---|---|---|
| Architecture | `SENTINEL_CURRENT_ARCHITECTURE.md` | `ARCHITECTURE.md`, `CURRENT_ARCHITECTURE.md`, `PROJECT_ARCHITECTURE_AUDIT.md`, `SENTINEL_ARCHITECTURE_AUDIT.md` |
| Gaps | `SENTINEL_PRODUCT_GAP_ANALYSIS.md`, `*_GAP_MATRIX.md` | `SIEM_GAP_ANALYSIS.md`, `EXISTING_FEATURES.md` |
| Debt | `SENTINEL_TECHNICAL_DEBT.md` (+ `TECHNICAL_DEBT_REGISTER.md` detail) | `TECHNICAL_DEBT.md`, `CODE_QUALITY_REPORT.md` |
| Security | `SENTINEL_SECURITY_AUDIT.md`, `security/` | `SECURITY_AUDIT.md`, `SECURITY_AUDIT_REPORT.md`, `SECURITY_REVIEW.md` |
| API | `API_ROUTE_INVENTORY.md`, product API references (`SIM_API.md`, `RUM_API_REFERENCE.md`, `nms/API_REFERENCE.md`) | `SENTINEL_API_REFERENCE.md` (traffic), `INTERFACE_API_DOCUMENTATION.md` |
| Products | `PRODUCTS.md`, `SIM_ARCHITECTURE.md`, `SENTINEL_RUM_ARCHITECTURE.md` | — |

Historical files are kept (they record decisions); moving them to `docs/archive/` is a P3 item.
