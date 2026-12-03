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
| `get_traffic_logs` | Traffic logs for a policy (or port), summarized by destination IP, hostname/SNI, port, protocol, app and action, with session/byte counts, distinct sources and a few raw samples |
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

**Traffic logs:** `get_traffic_logs` reads what the FortiGate exposes through its log API, so pick the `device` where
it keeps logs: `disk`, `memory` (a small recent buffer), `fortianalyzer` or `forticloud`. A `disk` 404 means the unit
doesn't log to disk. Limit the time range with `since` and `until`: a relative age (`30m`, `6h`, `2d`, `1w` before
now), an ISO date/time (`2026-12-01T18:30`, read as the MCP server's local time unless it has an offset) or epoch
seconds. They are sent as `_metadata.timestamp` filters, the time field FortiOS 7.4 accepts (`eventtime`, `itime` and
`date` filters return HTTP 500). The tool waits up to 90 s for the log search to finish, because until then
FortiAnalyzer returns only the newest few minutes of matches; `matching_lines` is the total the search found and
`search_complete` says whether it finished. Within the range the newest `max_records` (up to 10000) lines are read, so
on a busy policy check `window.oldest_record`, and narrow the range or add `dstport` to see rarer ports. How far back
FortiAnalyzer logs reach through the FortiGate depends on its retention (dc-fw1: between 16 and 20 hours). Hostnames (SNI) appear only when the policy has a web filter or SSL inspection profile;
otherwise destinations are IPs. Use it before narrowing a broad policy: the destinations and ports it reports become
the address and service objects that replace `all`/`ALL`.

## Setup

Run every command from the repository root (the `fortisiem` folder) unless a step says otherwise.

### 1. Create a read-only API token on each FortiGate

1. **System > Admin Profiles > Create New**: create `mcp-audit` with every permission set to **Read**.
2. **System > Administrators > Create New > REST API Admin**: assign `mcp-audit`, set **Trusted Hosts** to the
   address of the machine that runs the MCP server, and turn off PKI group.
3. Copy the token. Keep it out of files, chats and tickets: you'll type it into a hidden prompt in step 5.

### 2. Install the server

The `mcp` package needs newer pydantic and starlette versions than the API pins in `requirements.txt`. Give the
MCP server its own virtualenv, and don't install `mcp` into the API's `.venv`:

```bash
python3.12 -m venv backend/.venv-mcp
backend/.venv-mcp/bin/pip install -r backend/requirements-mcp.txt
```

### 3. Describe your firewalls

```bash
cp backend/fortigate-inventory.example.yaml backend/fortigate-inventory.yaml
```

Edit `backend/fortigate-inventory.yaml` (it is git-ignored). Example entry:

```yaml
firewalls:
  dc-fw1:
    host: 172.31.255.1            # management IP or hostname
    port: 9443                    # admin HTTPS port
    vdom: root
    token_env: FGT_TOKEN_DC_FW1   # the NAME of an environment variable, never the token itself
    verify_tls: true
    ca_bundle: /absolute/path/to/backend/siem-lab-ca.pem   # only if the firewall's certificate is from a private CA
```

`token_env` must be an upper-case variable name. If a token is pasted there, the server refuses to start rather than
use it. Delete example entries you don't have.

### 4. Trust the firewall's HTTPS certificate

Keep `verify_tls: true`. If `check_connection` later reports *TLS certificate verification failed*, the firewall's
certificate is signed by a CA this machine doesn't trust:

1. See who issued it:
   ```bash
   echo | openssl s_client -connect 172.31.255.1:9443 2>/dev/null | openssl x509 -noout -subject -issuer
   ```
2. Get that CA's certificate (a public `.pem`, never its private key) from whoever runs the CA, or from the
   FortiGate GUI under **System > Certificates**. If you own a lab CA, it is the `ca.pem` you created it with.
   Failing both, `backend/tools/fgt_fetch_ca.py` reads it from the firewall's API and prints a fingerprint for you to
   confirm before saving.
3. Check the firewall verifies against it. The last line must be `Verify return code: 0 (ok)`:
   ```bash
   echo | openssl s_client -connect 172.31.255.1:9443 -CAfile backend/siem-lab-ca.pem -verify_ip 172.31.255.1 2>&1 | grep "Verify return code"
   ```
4. Set `ca_bundle` for that firewall in the inventory to the file's absolute path.

### 5. Register the server with Claude Code

The `claude` command-line tool installs to `~/.local/bin/claude`. If `claude` isn't found, use that full path, or add
it to your PATH once:

```bash
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc && source ~/.zshrc
```

Then, **from the `fortisiem` folder** (the paths below use `$PWD`, so running from anywhere else registers paths
that don't exist):

1. Load each token into a variable through a hidden prompt. Paste the token and press Enter; nothing is shown:
   ```bash
   read -rs "FGT_TOKEN_DC_FW1?FortiGate API token: "
   ```
2. Register the server, adding one `--env FGT_TOKEN_<NAME>="$FGT_TOKEN_<NAME>"` per firewall:
   ```bash
   claude mcp add fortigate-audit --env FGT_MCP_INVENTORY="$PWD/backend/fortigate-inventory.yaml" --env FGT_TOKEN_DC_FW1="$FGT_TOKEN_DC_FW1" --env PYTHONPATH="$PWD/backend" -- "$PWD/backend/.venv-mcp/bin/python" -m app.fgt_mcp
   ```
3. Clear the variable and check the registration. It should show `✔ Connected` with no diagnostics warnings:
   ```bash
   unset FGT_TOKEN_DC_FW1; claude mcp list
   ```

The registration is scoped to this folder (`-s local`, the default) and stores the token in plain text in
`~/.claude.json`, which only your user can read. Add `-s user` to the `add` command to use the server from any
folder.

For Claude Desktop, add the same command, arguments and environment variables under `mcpServers` in
`claude_desktop_config.json`.

### 6. Use it

Start a **new** Claude Code session in the `fortisiem` folder (desktop app Code tab, or `claude` in a terminal).
Sessions load MCP servers when they start, so one that was already open won't have the tools. Then ask:

- "Check the connection to dc-fw1."
- "Run an audit report on dc-fw1 and list the critical and high findings with fixes."
- "Which policies on dc-fw1 are shadowed by an earlier rule? Show the evidence."
- "Audit the system hardening of dc-fw1, failed checks only."

In a terminal session, `/mcp` shows the server and its tools.

### Changing tokens, firewalls or settings

- **Inventory changes** (new firewall, host, port, CA) take effect in the next session; no re-registration needed.
- **New or rotated token:** remove and re-add the registration (steps 5.1 to 5.3):
  ```bash
  claude mcp remove fortigate-audit -s local
  ```
- **"already exists in local config"** when adding means a registration with that name exists for the current folder;
  remove it first as above.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `zsh: no such file or directory: token` | A placeholder like `<token>` was left in the command; `<` is shell redirection. Use the `read -rs` step. |
| `zsh: command not found: claude` | Use `~/.local/bin/claude`, or add `~/.local/bin` to PATH (step 5). |
| `claude mcp list` shows *Failed to connect* with `ENOENT` | It was registered from another folder, so `$PWD` paths are wrong. `claude mcp remove fortigate-audit -s local` in that folder, then repeat step 5 from `fortisiem`. |
| *Conflicting scopes* warning | The same name is registered twice (e.g. a `.mcp.json` and `claude mcp add`). Keep one: `claude mcp remove fortigate-audit -s project` or `-s local`. |
| *environment variable FGT_TOKEN_… is not set* | The registration lacks `--env` for that firewall's `token_env`. Re-register with it. |
| *token_env must be the NAME of an environment variable* | A token was pasted into the inventory. Replace it with the variable name, and regenerate that token. |
| *authentication failed* | Wrong or rotated token, or this machine isn't in the API admin's Trusted Hosts. |
| *TLS certificate verification failed* | Step 4. Don't set `verify_tls: false`. |
| *permission denied by access profile* | The API admin's profile lacks read access to that area; affected checks report `unknown`. |
| Homebrew or pip fails with *self-signed certificate in certificate chain* | A corporate proxy intercepts HTTPS. Point `SSL_CERT_FILE` / `CURL_CA_BUNDLE` / `PIP_CERT` at a bundle that includes the proxy's root CA; don't disable verification. |

For interactive debugging, open the MCP Inspector from `backend/`:
`npx @modelcontextprotocol/inspector .venv-mcp/bin/python -m app.fgt_mcp`.

## Tests

```bash
cd backend
.venv-mcp/bin/python -m pytest tests_mcp
```

These tests mock the FortiOS API with respx. They live outside `tests/` because that suite's conftest needs the
database and ClickHouse. When `mcp` isn't installed, as in the API virtualenv, `tests_mcp/` skips itself.

## Security notes

- Every request is a GET with a bearer token in a header, never in the URL. The SIEM's outbound checks also apply:
  loopback, link-local and metadata addresses are refused.
- The inventory holds variable names only; it rejects a `token` key and token-looking `token_env` values.
- Tool results contain firewall configuration: policy names, address objects, admin account names. Treat the MCP
  client's conversation history as sensitive.
- The API token's access profile is the real limit on what the server can read. Keep it read-only, and regenerate a
  token as soon as it has been pasted anywhere it shouldn't be.
