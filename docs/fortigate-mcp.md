# FortiGate audit MCP server

`backend/app/fgt_mcp` is a [Model Context Protocol](https://modelcontextprotocol.io) server. It lets an MCP client
such as Claude Code or Claude Desktop audit FortiGate firewall policies and device configuration. It uses the same
read-only `FortiGateClient` as the SIEM and the same shadow-rule analyzer as the Policies page. The client only
sends HTTP GET requests, so the server **cannot change a firewall**.

## Tools

| Tool | What it returns |
|---|---|
| `list_firewalls` | Firewalls in the inventory and whether each one's token is set (never the token itself) |
| `check_connection` | Hostname, model, serial and FortiOS version; confirms that the token works |
| `get_policies` | Policies in evaluation order, with hit count and last-used time when the device reports them (paged) |
| `audit_policies` | Policy risk findings with a severity and a fix for each (see below) |
| `find_shadowed_rules` | Policies that are fully shadowed, redundant or overlapping, with evidence and steps to verify |
| `audit_system_config` | Hardening checks, each marked pass, fail or unknown |
| `audit_report` | All of the above for one firewall, with severity totals |

**Policy checks:**
- `ANY_ANY_ANY` (critical)
- `ANY_SOURCE_ANY_DESTINATION`, `ANY_SERVICE`, `RISKY_SERVICE` (Telnet, FTP, SMB, RDP, SNMP and similar)
- `ANY_SOURCE`, `ANY_DESTINATION`, `ANY_INTERFACE`, `NO_LOGGING`, `NO_SECURITY_PROFILES`
- `NO_SSL_INSPECTION_PROFILE`, `DISABLED`, `NEVER_HIT`, `STALE` (no hit in `unused_days`, default 90)
- `UNNAMED`, `NO_COMMENT`

A source counts as "any" only when it is not negated and the policy has no user or group identity. A destination
counts as "any" only when it is not negated and the policy uses no ISDB (Internet Service) objects. The usage checks
(`NEVER_HIT`, `STALE`) run only when the device reports hit counters. Counters reset on reboot, so treat these
findings as prompts to ask the rule's owner, not as proof the rule is unused.

**System checks:**
- `strong-crypto`, admin TLS versions, admin idle timeout, admin lockout, admin Telnet, HTTPS redirect, login banner
- Password policy and whether the default `admin` account still exists
- Trusted hosts and MFA for each admin; trusted hosts for each REST API user
- Cleartext management protocols (HTTP, Telnet) on any interface, and management access on WAN interfaces

When a setting is missing on the device, or the token can't read it, the check is reported as `unknown`, never
`pass`.

## 1. Create a read-only API token on each FortiGate

1. **System > Admin Profiles > Create New**: create `mcp-audit` with every permission set to **Read**.
2. **System > Administrators > Create New > REST API Admin**: assign `mcp-audit`, set **Trusted Hosts** to the
   address of the machine that runs the MCP server, and turn off PKI group.
3. Copy the token. Store it in a secrets manager or environment variable, never in the inventory file.

## 2. Install

The `mcp` package needs newer pydantic and starlette versions than the API pins in `requirements.txt`. Give the
MCP server its own virtualenv:

```bash
cd backend
python3.12 -m venv .venv-mcp
.venv-mcp/bin/pip install -r requirements-mcp.txt
cp fortigate-inventory.example.yaml fortigate-inventory.yaml   # then edit hosts and token_env names
```

## 3. Register with Claude Code

```bash
claude mcp add fortigate-audit \
  --env FGT_MCP_INVENTORY=/absolute/path/to/backend/fortigate-inventory.yaml \
  --env FGT_TOKEN_DC_FW1=<token> \
  -- /absolute/path/to/backend/.venv-mcp/bin/python -m app.fgt_mcp
```

The command must run with `backend/` as its working directory so that `app` can be imported. If your client can't
set a working directory, add `--env PYTHONPATH=/absolute/path/to/backend`. For Claude Desktop, add the same
command, arguments and environment variables under `mcpServers` in `claude_desktop_config.json`.

Example prompts:
- "Run an audit report on dc-fw1 and list the critical and high findings with fixes."
- "Which policies on dc-fw1 are shadowed by an earlier rule? Show the evidence."
- "Compare the hardening checks of dc-fw1 and branch-fw1."

For interactive debugging, open the MCP Inspector from `backend/`:
`npx @modelcontextprotocol/inspector .venv-mcp/bin/python -m app.fgt_mcp`.

## 4. Tests

```bash
cd backend
.venv-mcp/bin/python -m pytest tests_mcp
```

These tests mock the FortiOS API with respx. They live outside `tests/` because that suite's conftest needs the
database and ClickHouse. When `mcp` isn't installed, as in the API virtualenv, `tests_mcp/` skips itself.

## Security notes

- Every request is a GET with a bearer token in a header, never in the URL. The SIEM's outbound checks also apply:
  loopback, link-local and metadata addresses are refused.
- The inventory file refuses a `token` key, so tokens can't be committed by mistake.
- Tool results contain firewall configuration: policy names, address objects, admin account names. Treat the MCP
  client's conversation history as sensitive.
- The API token's access profile is the real limit on what the server can read. Keep it read-only.
