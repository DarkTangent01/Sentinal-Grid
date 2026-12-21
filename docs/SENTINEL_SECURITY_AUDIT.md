# Sentinel security audit (2026-12-20)

Scope: the platform (shared authentication, authorisation, product gating), the SIEM, NMS and SIM APIs as they are on
branch `feature/fortigate-mcp`, and the new Sentinel RUM product (its own section, §5). Method: source review of
every trust boundary listed below, the automated security tests (`test_security_regressions.py` 26 tests,
`test_secret_files.py` 22, `test_product_boundaries.py`, `test_products.py`), and the CI scanners. Earlier reports
(`SECURITY_AUDIT.md`, `SECURITY_AUDIT_REPORT.md`, `SECURITY_REVIEW.md`, `security/*.md`) were read for history; their
fixed findings were spot-checked, not all re-tested. No credentials or sensitive values appear in this document.

## 1. Findings

Severity is for this deployment (single organisation, management network). Status: **open** / **fixed** (this
programme) / **accepted** (documented risk).

| ID | Severity | Area | Finding | Status | Remediation |
|---|---|---|---|---|---|
| F-1 | High | Authentication | No multi-factor authentication. Administrator accounts of a security and network-control platform are protected by a password only (Argon2, lockout after 5 failures, 10 logins/min/IP). | open (P1) | TOTP enrolment for every account, required for `admin`; recovery codes; audit events. Then OIDC SSO with group → product/role mapping. |
| F-2 | Medium | Rate limiting | Login and API rate limits are in-process (`deps.RateLimiter`), so the effective limit is multiplied by the number of API replicas (2 in production). | accepted | Limits sized for it; move to a PostgreSQL- or Redis-backed counter if replicas grow. RUM ingestion applies its own per-application and per-client limits (§5). |
| F-3 | Medium | Transport | Syslog from devices is accepted in clear text (UDP/TCP 514); no TLS listener. | open (P1) | rsyslog `gtls` input on 6514 (SIEM S1). |
| F-4 | Low | Device TLS | RESTCONF disables CA validation (`access/netconf.py`) because devices use self-signed certificates; every TLS handshake is checked against a pinned certificate before credentials are sent. | accepted | Pinning is the control; a UI to accept a changed certificate is missing (NMS N19). |
| F-5 | Low | SQL construction | 87 SQL/ClickHouse statements are f-strings. Spot checks (traffic, analytics, wireless, TACACS+) show identifiers from server-side allow-lists and values bound as parameters; no request value reaches the SQL text in the sampled code. | open (P2) | An AST test that flags f-string queries containing names derived from request parameters (TD-A7). |
| F-6 | Info | XSS | One `dangerouslySetInnerHTML` (IaC YAML editor highlighting) escapes the input before adding markup. React escapes everything else. Strict CSP (`script-src 'self'`, no inline scripts, `frame-ancestors 'none'`). | ok | — |
| F-7 | Info | Test integrity | Two failing tests had been accepted as "known failures": the wireless RBAC/API test (a fixture date that aged out of the 30-day window, not an access-control defect) and the module-ownership test (`fgt_mcp` unclassified). Known-failing security tests hide real regressions. | fixed | Fixture time made relative; `fgt_mcp` classified (NMS). Both pass. |
| F-8 | Info | Repository hygiene | Untracked public CA certificates in `backend/` (`Fortinet_CA_*.pem`, `.cer`) are not git-ignored; `backend/fortigate-inventory.yaml` and `backend/.env` are ignored. | open (P3) | Ignore `backend/*.pem`/`*.cer` or move them to `deploy/certs`; gitleaks in CI already scans history. |

No critical vulnerabilities were found. No finding requires blocking the RUM work (the brief's rule "remediate critical
vulnerabilities first" is satisfied); F-1 is the highest-priority item on the roadmap.

## 2. Controls verified

| Area | Control | Evidence |
|---|---|---|
| Password storage | Argon2 (`argon2-cffi`); constant-cost check for unknown users | `security.py` |
| Session | JWT HS256 signed with `SECRET_KEY` (≥ 32 chars enforced at start-up), `httpOnly`, `Secure`, `SameSite=Strict`, 8 h TTL, revocation via `session_version` (logout, password/role change, disable) | `security.py`, `api/auth.py`, `config.py` |
| CSRF | Double-submit token bound into the JWT; required on every non-GET call | `deps.current_user`, `lib/api.ts` |
| CORS | None configured: the UI and API are same-origin. Only RUM ingestion answers cross-origin requests, and only for each application's allowed origins (§5) | `main.py`, `api/rum_ingest.py` |
| Authorisation | Product gate on every authenticated call (longest-prefix `PATH_PRODUCT`), audited 403; per-product roles; site scope (NMS, SIM); RUM application membership | `products.py`, `test_products.py`, `test_product_boundaries.py` |
| SSRF | Outbound requests (notifications, TI feeds, controllers) pass `netguard` (blocks private/link-local/metadata unless allow-listed) | `netguard.py`, tests |
| Command execution | Only `asyncio.create_subprocess_exec` with an argument vector (Ansible runner); no shell | `playbooks/runner.py` |
| Secrets | Docker secret files, Fernet-encrypted stored credentials with key rotation, secrets never returned by APIs | `secret_files.py`, `rotate_keys.py`, `test_secret_files.py` |
| Sensitive logging | Access log records method, route template, status, duration (no query strings or bodies); syslog redaction of credentials in device messages | `observability.py`, `ingest/netdev.py redact` |
| File uploads | No multipart endpoints; imports (SIM CSV, IaC YAML, RUM source maps) are JSON bodies with size limits | API modules |
| Security headers | CSP, HSTS (nginx), `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` on API | `main.py`, `frontend/nginx.conf` |
| API docs | `/api/docs` and OpenAPI disabled when `ENVIRONMENT=production` | `main.py` |
| Audit | Every change and every product denial written to `audit_log` | `deps.audit` |
| Supply chain | `pip-audit`, `npm audit --audit-level=high`, Trivy image and config scans, gitleaks, actions and images pinned by digest | `.github/workflows/ci.yml` |
| Tenant isolation | Not applicable to the platform (single organisation); inside RUM, every query is filtered by the caller's applications and the test suite checks cross-application denial | `rum/access.py`, `test_rum.py` |

## 3. Dependency status

CI runs `pip-audit` and `npm audit` on every push. This audit did not download new advisory data (no network
installs); the pinned versions in `backend/requirements.txt` and `frontend/package-lock.json` are what CI audits.
`passlib` 1.7.4 is unmaintained (used only for TACACS+ SHA-512-crypt); replacing it with a small `crypt`-compatible
implementation is a P3 item.

## 4. Priorities

1. F-1 MFA for administrators (P1), then SSO.
2. F-3 syslog over TLS (P1).
3. F-5 query-construction lint test (P2).
4. F-8 repository hygiene (P3).

## 5. Sentinel RUM security design (new product)

| Threat | Control |
|---|---|
| Forged or abusive ingestion | Public ingestion keys identify an application, are hashed at rest (SHA-256) and rotatable; the server never trusts browser-supplied identity: application, environment and allowed origin are checked server-side, client IP / geography / user agent are derived on the server |
| Cross-origin abuse | `Origin` must match the application's allowed origins (exact scheme://host[:port] or a `*.` sub-domain wildcard); otherwise 403 and no CORS headers |
| Flooding | Payload limit 256 KB, 500 events per batch, per-application and per-client-IP rate limits, per-field length caps |
| Personal data | URL query strings and fragments removed by default; configurable redaction patterns for path segments; IPs truncated (IPv4 /24, IPv6 /48) before storage unless the application opts out; no cookies, form values, keystrokes or request/response bodies collected; user id is hashed client-side when provided |
| Administrative credentials | The SDK holds only the public ingestion key. Management APIs need a Sentinel session with RUM access |
| Retention | Per-application retention (1–400 days) applied by ClickHouse row TTL; error groups pruned by the worker |
| Isolation between applications | Membership-based access on every analytics, error, session and alert query; administrators see all |
| Audit | Application create/update/delete, key rotation, membership and source-map uploads are audited |
