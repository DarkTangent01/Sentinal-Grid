# Missing backend integrations (UI/UX rebuild, 2026-12-21)

Features the UI brief asks for that the backend does not provide today. None of these is simulated in the UI: either
the feature is absent, or the UI uses only what the API returns.

| # | Feature (brief section) | What exists | What is missing | UI today |
|---|---|---|---|---|
| 1 | KPI trend / previous-period comparison (§6) | Grid dashboard KPIs for the selected range (`/api/analytics/*`) | No endpoint returns the previous period's value. | No trend arrows: values only. |
| 2 | Dashboard customisation (§6) | Per-user preferences (`/auth/me/preferences`: theme, timezone, start product) | No stored widget layout or visibility per user. | Not offered. |
| 3 | Unified global search (§11) | Per-product list APIs with `q` (`/assets`, `/devices/interfaces/devices`, `/sim/devices`, `/sim/sites`, `/sim/ip-addresses`, `/rum/applications`) and Grid event search (`/search`) | One cross-entity search endpoint (hostnames, domains, users across products); a user directory search for non-admins. | The palette fans out to those list APIs and offers Grid jumps (IP, domain, user, #incident, event query). Users and domains are searchable only as Grid jumps, not as typed results. |
| 4 | Server-side search history (§11) | — | Search history stored per account. | Recent searches are kept in this browser (8 per product). |
| 5 | Notification centre read / unread (§4B) | Open alerts per product (`/api/alerts?status=new&status=investigating&product=`) | Per-user notification state (seen, dismissed) and a SIM event feed. | The bell lists the product's open alerts and links to the alert. There is no bell in SIM. |
| 6 | Help / documentation (§4B) | OpenAPI at `/api/docs` outside production; RUM SDK setup page | In-app product documentation. | Help menu: keyboard shortcuts, RUM SDK setup, Grid log source setup, all workspaces. |
| 7 | NMS device groups (§7) | Device filters by site, vendor and type | A device-group entity. The only `DeviceGroup` model belongs to TACACS. | Not shown as a module. |
| 8 | RUM reports (§9) | Breakdowns, comparison, UX and correlation APIs | Report generation and scheduling for RUM. | Not shown. |
| 9 | RUM geography as a module (§9) | `country` dimension in `/rum/applications/{id}/breakdown` | A map-oriented geo endpoint. | Country is available in Breakdowns, not as its own page. |
| 10 | Product status on the workspace screen (§5) | Open alert counts for Grid, NMS and RUM | A per-product health or status endpoint; SIM has no alerts. | Cards show open alert counts (SIM shows "Inventory"). |
| 11 | Reports per product (audit S3) | One shared Reports module | A `product` field on report definitions. | Reports stays a Grid / NMS page. |
