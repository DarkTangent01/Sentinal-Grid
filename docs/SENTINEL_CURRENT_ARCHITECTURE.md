# Sentinel: current architecture (as built)

Discovered from the repository on 2026-12-20 (branch `feature/fortigate-mcp`) and from the production host's running
containers. Numbers come from the code, not from earlier documents. Older architecture documents (`ARCHITECTURE.md`,
`CURRENT_ARCHITECTURE.md`, `PROJECT_ARCHITECTURE_AUDIT.md`, `SENTINEL_ARCHITECTURE_AUDIT.md`) describe earlier states;
where they disagree, this file is current.

## 1. Summary

Sentinel is **one modular monolith with several processes**, not a set of microservices. A single Python backend
package (`backend/app`, ~70 k lines) is started in different roles (API, worker, pollers, syslog, SNMP traps, flow
collector, device-access gateway, migrations). A single React single-page application (`frontend/src`, ~23 k lines)
serves every product. Products are separated by **ownership and gating**, not by deployment:

| Product | Code name | What it is | Backend owner modules | UI prefix |
|---|---|---|---|---|
| Sentinel SIEM | `grid` ("Sentinel Grid" in the UI) | Security analytics over firewall, network-device, Windows and CEF logs; detections, incidents, hunting, threat intel, compliance evidence | `analytics/`, `alerts/siem.py`, `detection/`, `enrich/`, `incidents.py`, `sigma.py`, `watchlists.py`, `api/{analytics,context,soc,hunt,ops,identity,yaml_rules,ingest,siem}.py` | `/grid`, `/soc`, `/search`, `/incidents` … |
| Sentinel NMS | `nms` | Network monitoring and management: firewalls, switches (SNMP), WAN/ISP probes, wireless controllers, TACACS+, flows, configuration backup, IaC, device access | `switches/`, `wireless/`, `tacacs/`, `traffic/`, `flows/`, `configs/`, `access/`, `iac/`, `nms/`, `netcompliance/`, `wan*.py`, `icmp.py`, `bgp*.py` and 20 API modules | `/nms`, `/switches`, `/wireless`, `/isp` … |
| Sentinel SIM | `sim` | **Infrastructure management** (source of truth for documented infrastructure): sites, device inventory, catalogue, IPAM, VLANs, interfaces, cables, racks, power, circuits, discovery from NMS data with approval-gated reconciliation | `sim/`, `api/sim*.py` | `/sim` |
| Sentinel RUM | `rum` | Real User Monitoring (added by this programme, see `SENTINEL_RUM_ARCHITECTURE.md`) | `rum/`, `api/rum*.py` | `/rum` |

"SIM" in this repository means *Sentinel Infrastructure Management* (`docs/SIM_ARCHITECTURE.md`). It is **not** a
security information module; security information management is the SIEM (`grid`).

## 2. Runtime topology

```mermaid
flowchart LR
  subgraph Clients
    B[Browser SPA]
    D[Network devices<br/>FortiGate, Cisco, Ruckus, PAN-OS]
    W[Wireless controllers]
    S[RUM browser SDK<br/>customer web apps]
  end
  subgraph Edge
    I[ingress<br/>rsyslog UDP/TCP 514]
    WEB[web nginx<br/>TLS, SPA, /api proxy]
  end
  subgraph Backend[fortisiem-backend image]
    API[api ×2<br/>FastAPI/uvicorn]
    WK[worker<br/>alerts, retention, polling loops]
    PL[poller ×3<br/>switch / firewall polling shards]
    SY[syslog<br/>parse + normalise]
    TR[traps<br/>SNMP traps]
    FL[flows<br/>NetFlow / IPFIX / sFlow]
    AC[access<br/>SSH / Telnet / NETCONF gateway]
    MG[migrate<br/>Alembic + ClickHouse DDL]
  end
  AN[ansible<br/>IaC runner]
  TQ[tacacs<br/>tac_plus-ng]
  PG[(PostgreSQL 16<br/>configuration, inventory,<br/>alerts, incidents)]
  CH[(ClickHouse 24.8<br/>events, metrics, flows)]
  B -->|HTTPS| WEB --> API
  S -->|HTTPS beacon| WEB
  D -->|syslog| I --> SY
  D -->|traps| TR
  D -->|flows| FL
  W -->|REST, webhooks| API
  PL -->|SNMP, REST| D
  AC -->|SSH| D
  API --> PG & CH
  WK --> PG & CH
  PL --> PG & CH
  SY --> CH
  TR --> CH
  FL --> CH
  API --> AN
  TQ -->|accounting| API
```

Production (single host, Docker Compose, `docker-compose.yml`) runs: `postgres`, `clickhouse`, `migrate` (one-shot),
`api` (2 replicas), `worker`, `poller` (3 shards), `access`, `ansible`, `syslog`, `traps`, `flows`, `ingress`, `web`,
`ui-release` (one-shot, publishes versioned UI releases), `tacacs`. Releases are tagged per service
(`scripts/release.sh`, rollback per service with `scripts/rollback.sh`). A Kubernetes layout exists in `k8s/` but is
not the production deployment. `docker-compose.products.yml` describes a split Grid/NMS layout that is **not
deployed** and has no SIM or RUM services.

## 3. Request path and platform services

```mermaid
sequenceDiagram
  participant UI as SPA (api.ts)
  participant N as web (nginx)
  participant A as API middleware
  participant D as deps.current_user
  participant P as products.required_product
  participant R as router handler
  UI->>N: /api/... cookie siem_session + X-CSRF-Token
  N->>A: proxy
  A->>D: request id, security headers, metrics
  D->>D: verify JWT (HS256), session_version, CSRF on writes
  D->>P: longest-prefix product of the path
  P-->>D: product or shared
  D->>R: user (403 + audit if product not allowed)
  R-->>UI: JSON
```

| Platform capability | Implementation | Shared by |
|---|---|---|
| Authentication | Local accounts, Argon2 hashes, JWT (HS256) in an `httpOnly`, `SameSite=Strict` cookie, CSRF double-submit token bound into the JWT, lockout after 5 failures, revocation by `users.session_version` (`security.py`, `api/auth.py`) | all |
| Authorisation | `users.role` (admin / analyst), `users.products`, per-product role lists (`nms_roles`, `sim_roles`, `iac_roles`, `tacacs_roles`, `rum` app membership), NMS/SIM site scope (`products.py`, `access/rbac.py`, `sim/rbac.py`) | all |
| Product gating | `PATH_PRODUCT` longest-prefix table checked on every authenticated call (`products.py`); UI gates with `WITH_*` build flags and `me.products` | all |
| Audit | `audit_log` table written by `deps.audit` on every state change and denial | all |
| Alerts | Alert framework (`alerts/engine.py`): products register rule sets; grouped, deduplicated alerts in PostgreSQL; acknowledgement, suppression, auto-resolve | grid, nms, rum |
| Notifications | Rules, quiet hours, de-duplication, persistent outbox, e-mail / Slack / Teams / webhook channels, SSRF guard (`notify.py`, `netguard.py`) | all |
| Reports | Report framework with product-registered sections, PDF via WeasyPrint (`reports.py`) | grid, nms |
| Secrets | `TOKEN_ENCRYPTION_KEY` (Fernet) for stored credentials; Docker secrets files (`secret_files.py`) | all |
| Observability | Request id, JSON access log, Prometheus text metrics (`/api/metrics`, admins), NMS self-monitoring (`selfmon.py`) | all |

There is **no tenant model** in the platform: one deployment serves one organisation. Isolation inside a deployment is
by product access, role and site scope (NMS, SIM) or application membership (RUM). SIM's `sim_tenants` table is an
IPAM attribute ("who an address is assigned to"), not an isolation boundary.

There is **no message broker or cache server**. Ingestion uses in-process queues with a file-backed dead-letter queue
(`ingest/pipeline.py`, `ingest/deadletter.py`) and ClickHouse batch inserts; coordination between processes is through
PostgreSQL. There are **no WebSocket endpoints** except the device-access terminal (`api/access.py`, `/api/nms/access`).

## 4. Data stores

```mermaid
erDiagram
  USERS ||--o{ AUDIT_LOG : writes
  USERS ||--o{ ALERTS : acknowledges
  ALERT_RULES ||--o{ ALERTS : raises
  ALERTS }o--o{ INCIDENTS : correlated
  FIREWALLS ||--o{ POLICIES : has
  SWITCHES ||--o{ SWITCH_INTERFACES : has
  SIM_SITES ||--o{ SIM_DEVICES : contains
  SIM_DEVICES |o--o| SWITCHES : "links (nms_device_id)"
  RUM_APPLICATIONS ||--o{ RUM_KEYS : authenticates
  RUM_APPLICATIONS ||--o{ RUM_ERROR_GROUPS : groups
```

| Store | Contents | Size of schema |
|---|---|---|
| PostgreSQL (`backend/app/db/models.py`, Alembic `backend/migrations`, 46 revisions before RUM) | Accounts, configuration, device inventory, policies, alerts, incidents, notifications, IaC, TACACS+, SIM (31 tables) | 159 mapped tables |
| ClickHouse (`backend/app/db/ch_schema.py`, applied by `migrate`) | Security events (`events`, rollups), device and switch metrics, interface samples, ICMP results, BGP, wireless, TACACS+ accounting, SNMP traps, flows and rollups, NMS self-metrics, ingest rejects | ~33 tables, TTL-based retention (`deploy/clickhouse/siem.xml`, `retention.py`) |
| Files | Dead-letter queue volume, GeoIP databases (`deploy/geoip`), certificates, UI release directories | — |

Cross-product data rule: products read their own tables. The documented exceptions are SIM discovery (reads the
NMS polling tables read-only, approval-gated) and the shared tables (users, alerts, audit, notifications, assets,
firewalls list).

## 5. Background processing

The worker (`app/worker.py`) runs named loops, each owned by a product (`LOOP_PRODUCT`); `PRODUCT=grid|nms|sim|rum`
runs only that product's loops plus the shared ones:

| Loop | Product | Interval / role |
|---|---|---|
| `loop_monitor`, `alert_evaluation`, `ngen_jobs`, `identity_index` | any | supervision, alert passes, report jobs, identity index |
| `retention` | shared | ClickHouse and PostgreSQL retention |
| `switch_polling`, `firewall_polling`, `policy_sync`, `icmp`, `tacacs`, `service_checks`, `iac`, `wireless_analytics`, `config_backup`, `network_compliance`, `wireless_integrations`, `traffic_enrichment` | nms | polling and analytics (pollers take shards) |
| `soc_summaries` | grid | SOC metrics rollups |
| `sim_discovery` | sim | due discovery jobs every minute |
| `rum_alerts` | rum | RUM alert rules, error-group housekeeping |

## 6. Frontend

* React 18, Vite 6, TypeScript 5.6, Tailwind 3, TanStack Query 5, React Router 6, ECharts 5 (tree-shaken registry in
  `lib/echarts.ts`), xterm.js for the device terminal.
* `App.tsx` lazy-loads 87 routes through `page()`; `components/Layout.tsx` and `Sidebar.tsx` render product-specific
  navigation from `lib/products.ts` (`GRID_NAV`, `NMS_NAV`, `SIM_NAV`, `RUM_NAV`).
* One API client (`lib/api.ts`): same-origin fetch, CSRF header on writes, global 401 handling.
* Design system: `index.css` tokens (Day/Night themes), `components/ui.tsx`, `components/Chart.tsx`
  (`docs/design-system.md`); `lib/uiConsistency.test.ts` enforces table, colour and form conventions.
* Inventories: `docs/FRONTEND_ROUTE_INVENTORY.md` (routes), `docs/API_ROUTE_INVENTORY.md` (API).

## 7. External integrations

| Integration | Direction | Module | Credentials |
|---|---|---|---|
| FortiGate REST API | poll (read-only, approval-gated IaC writes) | `fortigate/`, `fwhealth.py`, `policy/` | encrypted API tokens |
| PAN-OS XML API | poll | `paloalto.py` | encrypted |
| SNMP v1/v2c/v3 | poll | `switches/snmp.py` | encrypted communities / USM |
| SSH / Telnet / NETCONF / RESTCONF | operator sessions, config backup | `access/`, `configs/` | encrypted, host-key and certificate pinning |
| Wireless controllers (SmartZone, Mist, Meraki…) | REST poll and webhooks | `wireless/integrations.py` | encrypted |
| Syslog, SNMP traps, NetFlow/IPFIX/sFlow | push | `syslog_server.py`, `snmp_traps.py`, `flows/` | source allow-lists |
| Log-source HTTP ingest | push | `api/ingest.py` | per-source token |
| TACACS+ (tac_plus-ng), LDAP backend | AAA | `tacacs/` | encrypted |
| Ansible | IaC execution | `playbooks/`, `iac/` | runner container |
| Anthropic API (optional) | investigation briefs | `ai.py` | Docker secret |
| SMTP, Slack, Teams, webhooks | notifications | `notify.py` | encrypted, SSRF guard |
| GeoIP (MaxMind format) | enrichment | `enrich/`, `traffic/enrich.py` | — |
| FortiGate MCP server (`fgt_mcp/`) | separate read-only tool server for AI assistants | `fgt_mcp/` | tokens via environment / dotenv |

## 8. Build, test, CI and deployment

* Backend: Python 3.12, FastAPI 0.140, SQLAlchemy 2 async (asyncpg), Alembic, clickhouse-connect, pysnmp, asyncssh.
  70 test files, 727 tests (`backend/tests`, `backend/tests_mcp`); SQLite for unit/integration tests, a ClickHouse stub.
* Frontend: vitest (unit, model and UI-consistency tests), `tsc -b`, `vite build`.
* CI (`.github/workflows/ci.yml`): lint, type-check, tests, dependency audit, image build and scan, actions pinned by
  SHA; nothing is deployed from CI.
* Deployment: `scripts/deploy.sh` (dry run, then `--apply` with a confirmation) rsyncs the working tree to the host,
  builds tagged images, runs migrations and rolls services one by one; `scripts/backup.sh` / `restore.sh`;
  `security/PRODUCTION_DEPLOYMENT.md` is the hardening baseline.
