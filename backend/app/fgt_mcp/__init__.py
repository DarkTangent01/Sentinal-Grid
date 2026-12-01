"""Read-only MCP server for FortiGate policy and configuration audits.

Exposes audit tools to MCP clients (Claude Code, Claude Desktop) over stdio. Every FortiOS call goes through
`app.fortigate.client.FortiGateClient`, which implements HTTP GET only, so no tool can change a firewall.
Run with `python -m app.fgt_mcp` from the backend directory; see docs/fortigate-mcp.md.
"""
