"""FastMCP server exposing read-only FortiGate audit tools."""
from __future__ import annotations

import asyncio
import ipaddress
import logging
from contextlib import asynccontextmanager
from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.types import ToolAnnotations

from ..fortigate.client import FortiGateAuthError, FortiGateClient, FortiGateError, FortiGateNotSupported
from ..policy.model import normalize_policy
from ..policy.shadow import analyze as shadow_analyze
from . import audit, routing
from .inventory import FirewallEntry, InventoryError, load_inventory

log = logging.getLogger("fgt_mcp")

# same object set the policy collector reads (app/policy/collector.py), duplicated to avoid its database imports
OBJECT_PATHS = {
    "address": "/api/v2/cmdb/firewall/address", "addrgrp": "/api/v2/cmdb/firewall/addrgrp",
    "address6": "/api/v2/cmdb/firewall/address6", "addrgrp6": "/api/v2/cmdb/firewall/addrgrp6",
    "service_custom": "/api/v2/cmdb/firewall.service/custom", "service_group": "/api/v2/cmdb/firewall.service/group",
    "zone": "/api/v2/cmdb/system/zone",
}
# BGP, IPsec and SD-WAN endpoints: (path, send the vdom parameter)
ROUTING_PATHS = {
    "bgp": ("/api/v2/cmdb/router/bgp", True),
    "bgp_neighbors": ("/api/v2/monitor/router/bgp/neighbors", True),
    "bgp_paths": ("/api/v2/monitor/router/bgp/paths", True),
    "phase1": ("/api/v2/cmdb/vpn.ipsec/phase1-interface", True),
    "phase2": ("/api/v2/cmdb/vpn.ipsec/phase2-interface", True),
    "ipsec": ("/api/v2/monitor/vpn/ipsec", True),
    "interfaces": ("/api/v2/cmdb/system/interface", False),
    "sdwan": ("/api/v2/cmdb/system/sdwan", True),
    "sdwan_health": ("/api/v2/monitor/virtual-wan/health-check", True),
    "sdwan_members": ("/api/v2/monitor/virtual-wan/members", True),
}
READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True)

mcp = FastMCP(
    "fortigate-audit",
    instructions=(
        "Read-only audit tools for FortiGate firewalls. Start with list_firewalls, then audit_report for an overview, "
        "and drill down with audit_policies, find_shadowed_rules or audit_system_config. For site-to-site routing use "
        "get_bgp/audit_bgp, get_ipsec_tunnels/audit_ipsec and get_sdwan/audit_sdwan on one firewall, and "
        "vpn_topology to see which firewalls are connected to each other, single points of failure and missing "
        "shortcuts. Findings are evidence for a human reviewer: hit counters reset on reboot, and shadow analysis "
        "cannot model every match criterion, so say so when recommending a rule be removed. These tools cannot "
        "change firewall configuration."
    ),
)

_inventory: dict[str, FirewallEntry] | None = None


def set_inventory(inv: dict[str, FirewallEntry] | None) -> None:
    """Replace the cached inventory (None reloads from disk on next use). Used by tests."""
    global _inventory
    _inventory = inv


def _firewall(name: str) -> FirewallEntry:
    global _inventory
    try:
        if _inventory is None:
            _inventory = load_inventory()
    except InventoryError as e:
        raise ToolError(str(e)) from e
    fw = _inventory.get(name)
    if fw is None:
        raise ToolError(f"unknown firewall '{name}'; known: {', '.join(sorted(_inventory))}")
    return fw


@asynccontextmanager
async def _client(name: str, vdom: str | None = None):
    fw = _firewall(name)
    try:
        client = fw.client(vdom)
    except InventoryError as e:
        raise ToolError(str(e)) from e
    try:
        yield client
    except FortiGateError as e:
        raise ToolError(f"{name}: {e}") from e
    finally:
        await client.close()


async def _optional(client: FortiGateClient, path: str, params: dict | None = None, *, vdom: bool = True) -> Any:
    """`results` of a GET, or None when the endpoint is missing or the access profile forbids it (401 still raises)."""
    try:
        return (await client.get(path, params, vdom=vdom)).get("results")
    except FortiGateNotSupported:
        return None
    except FortiGateAuthError as e:
        if e.status == 401:
            raise
        return None


async def _policies(client: FortiGateClient) -> list[dict]:
    body = await client.get("/api/v2/cmdb/firewall/policy")
    raw = [p for p in body.get("results") or [] if isinstance(p, dict) and p.get("policyid") is not None]
    return [normalize_policy(p, seq) for seq, p in enumerate(raw, start=1)]


async def _counters(client: FortiGateClient) -> dict[int, dict] | None:
    res = await _optional(client, "/api/v2/monitor/firewall/policy")
    counters = audit.parse_counters(res)
    return counters if counters and any(c["hit_count"] is not None for c in counters.values()) else None


async def _policy_audit(name: str, vdom: str | None, unused_days: int) -> dict:
    async with _client(name, vdom) as c:
        pols = await _policies(c)
        counters = await _counters(c)
    findings = audit.audit_policies(pols, counters, unused_days=unused_days)
    return {"policies": len(pols), "counters_available": counters is not None, "findings": findings}


async def _shadow(name: str, vdom: str | None) -> dict:
    async with _client(name, vdom) as c:
        pols = await _policies(c)
        objects, unavailable = {}, []
        for kind, path in OBJECT_PATHS.items():
            res = await _optional(c, path)
            if res is None:
                unavailable.append(kind)
            objects[kind] = res or []
    result = shadow_analyze(pols, objects)
    return {"policies_analyzed": result["policies_analyzed"], "objects_unavailable": unavailable,
            "findings": result["findings"]}


async def _system(name: str) -> list[dict]:
    async with _client(name) as c:
        glob = await c.get("/api/v2/cmdb/system/global", vdom=False)
        admins = await _optional(c, "/api/v2/cmdb/system/admin", vdom=False)
        pwp = await _optional(c, "/api/v2/cmdb/system/password-policy", vdom=False)
        intfs = await _optional(c, "/api/v2/cmdb/system/interface", vdom=False)
        api_users = await _optional(c, "/api/v2/cmdb/system/api-user", vdom=False)
    # admins/api_users stay None when unreadable: audit_system reports None and [] as 'unknown', never as a pass
    return audit.audit_system(glob.get("results") or {}, admins, pwp if isinstance(pwp, dict) else None,
                              intfs or [], api_users)


async def _fetch(client: FortiGateClient, keys: tuple[str, ...]) -> tuple[dict[str, Any], list[str]]:
    """GET each ROUTING_PATHS key; unreadable or missing endpoints come back as None and are named in the list."""
    data, unavailable = {}, []
    for k in keys:
        path, vd = ROUTING_PATHS[k]
        data[k] = await _optional(client, path, vdom=vd)
        if data[k] is None:
            unavailable.append(k)
    return data, unavailable


def _min_sev(min_severity: str) -> None:
    try:
        audit.at_least([], min_severity)
    except ValueError as e:
        raise ToolError(str(e)) from e


def _graded(findings: list[dict], min_severity: str) -> dict:
    return {"summary": audit.summarize(findings), "findings": audit.at_least(findings, min_severity)}


async def _bgp(name: str, vdom: str | None, paths: bool = True) -> tuple[dict, list[str], list | None]:
    keys = ("bgp", "bgp_neighbors") + (("bgp_paths",) if paths else ())
    async with _client(name, vdom) as c:
        d, unavailable = await _fetch(c, keys)
    if d["bgp"] is None:
        raise ToolError(f"{name}: cannot read router/bgp (check the API profile has read access to Network/Router)")
    return routing.bgp_view(d["bgp"], d["bgp_neighbors"], d.get("bgp_paths")), unavailable, d.get("bgp_paths")


async def _ipsec(name: str, vdom: str | None) -> tuple[list[dict], list[str], list | None]:
    async with _client(name, vdom) as c:
        d, unavailable = await _fetch(c, ("phase1", "phase2", "ipsec", "interfaces"))
    if d["phase1"] is None:
        raise ToolError(f"{name}: cannot read vpn.ipsec/phase1-interface (check the API profile has VPN read access)")
    return routing.ipsec_view(d["phase1"], d["phase2"], d["ipsec"], d["interfaces"]), unavailable, d["interfaces"]


async def _sdwan(name: str, vdom: str | None) -> tuple[dict, list[str]]:
    async with _client(name, vdom) as c:
        d, unavailable = await _fetch(c, ("sdwan", "sdwan_health", "sdwan_members"))
    if d["sdwan"] is None:
        raise ToolError(f"{name}: cannot read system/sdwan")
    return routing.sdwan_view(d["sdwan"], d["sdwan_health"], d["sdwan_members"]), unavailable


# ----- tools -------------------------------------------------------------------------------------------------------
@mcp.tool(annotations=READ_ONLY)
def list_firewalls() -> list[dict]:
    """List the FortiGate firewalls in the inventory (name, host, default VDOM, whether a token is configured)."""
    global _inventory
    try:
        if _inventory is None:
            _inventory = load_inventory()
    except InventoryError as e:
        raise ToolError(str(e)) from e
    return [fw.public() for fw in _inventory.values()]


@mcp.tool(annotations=READ_ONLY)
async def check_connection(firewall: str) -> dict:
    """Verify the API token works and return the firewall's hostname, model, serial and FortiOS version."""
    async with _client(firewall) as c:
        return await c.system_status()


@mcp.tool(annotations=READ_ONLY)
async def get_policies(firewall: str, vdom: str | None = None, offset: int = 0, limit: int = 100) -> dict:
    """Firewall policies in evaluation order, with hit count and last-used time (epoch seconds) when the device
    exposes counters. Paged with offset/limit (limit max 500)."""
    limit = max(1, min(limit, 500))
    async with _client(firewall, vdom) as c:
        pols = await _policies(c)
        counters = await _counters(c)
    page = pols[max(0, offset):max(0, offset) + limit]
    for p in page:
        p["counters"] = (counters or {}).get(p["policyid"])
    return {"total": len(pols), "offset": offset, "counters_available": counters is not None, "policies": page}


@mcp.tool(annotations=READ_ONLY)
async def audit_policies(firewall: str, vdom: str | None = None, min_severity: str = "low",
                         unused_days: int = 90) -> dict:
    """Audit firewall policies for risky patterns: any/any/any accepts, ALL service, cleartext or remote-admin
    services, 'any' interfaces, missing logging, missing security profiles, disabled, never-hit and stale rules.
    min_severity: critical|high|medium|low|info."""
    result = await _policy_audit(firewall, vdom, unused_days)
    result["findings"] = audit.at_least(result["findings"], min_severity)
    result["summary"] = audit.summarize(result["findings"])
    return result


@mcp.tool(annotations=READ_ONLY)
async def find_shadowed_rules(firewall: str, vdom: str | None = None) -> dict:
    """Find policies that are fully shadowed, redundant or overlapping with an earlier policy, resolving address and
    service objects and groups. Each finding includes an explanation, evidence, assumptions and verification steps."""
    return await _shadow(firewall, vdom)


@mcp.tool(annotations=READ_ONLY)
async def audit_system_config(firewall: str, failed_only: bool = False) -> dict:
    """Audit device hardening: strong crypto, admin TLS versions, idle timeout, lockout, telnet, login banner,
    password policy, default 'admin' account, admin and API-user trusted hosts, admin MFA, and management access on
    interfaces (cleartext protocols, admin access on WAN)."""
    checks = await _system(firewall)
    if failed_only:
        checks = [c for c in checks if c["status"] != "pass"]
    failed = [c for c in checks if c["status"] == "fail"]
    unknown = [c["check"] for c in checks if c["status"] == "unknown"]
    return {"checks": checks, "failed": len(failed), "summary_failed": audit.summarize(failed),
            "not_checked": unknown}


LOG_DEVICES = ("disk", "memory", "fortianalyzer", "forticloud")
LOG_SEARCH_WAIT_S = 90.0


@mcp.tool(annotations=READ_ONLY)
async def get_traffic_logs(firewall: str, policyid: int | None = None, vdom: str | None = None, device: str = "disk",
                           subtype: str = "forward", dstport: int | None = None, since: str | int | None = None,
                           until: str | int | None = None, max_records: int = 2000, top: int = 50,
                           samples: int = 10, srcip: str | None = None, dstip: str | None = None) -> dict:
    """Read traffic logs stored on the FortiGate (newest first) and summarize them by destination: IP, hostname/SNI,
    port, protocol, service, application and action, with session and byte counts and distinct source counts.
    Use it to see what a policy actually carries before narrowing it (e.g. policyid=47).
    device: where the FortiGate keeps logs (disk|memory|fortianalyzer|forticloud). subtype: forward|local.
    since/until limit the time range: a relative age ("30m", "6h", "2d", "1w" before now), an ISO date/time
    ("2026-12-01T18:30", local time of the server unless it has an offset) or epoch seconds. Within the range the
    newest max_records lines are read, so for a long range check `window.oldest_record` and add dstport to see
    rarer ports. max_records caps how many log lines are read (max 10000); samples returns that many raw lines
    (max 50). srcip/dstip narrow the search to one source or destination IP address (e.g. what one device sends,
    or what policy 0 denied for it)."""
    if device not in LOG_DEVICES:
        raise ToolError(f"device must be one of {', '.join(LOG_DEVICES)}")
    if subtype not in ("forward", "local"):
        raise ToolError("subtype must be forward or local")
    filters = []
    if policyid is not None:
        if policyid < 0:
            raise ToolError("policyid must be a non-negative integer")
        filters.append(f"policyid=={int(policyid)}")
    if dstport is not None:
        if not 0 < dstport < 65536:
            raise ToolError("dstport must be 1-65535")
        filters.append(f"dstport=={int(dstport)}")
    ips: dict[str, str] = {}
    for field, value in (("srcip", srcip), ("dstip", dstip)):
        if value in (None, ""):
            continue
        try:
            ips[field] = str(ipaddress.ip_address(str(value).strip()))
        except ValueError as e:
            raise ToolError(f"{field} must be a single IP address") from e
        filters.append(f"{field}=={ips[field]}")
    try:
        t_since = audit.parse_time(since) if since not in (None, "") else None
        t_until = audit.parse_time(until) if until not in (None, "") else None
    except ValueError as e:
        raise ToolError(str(e)) from e
    if t_since is not None and t_until is not None and t_since >= t_until:
        raise ToolError("since must be earlier than until")
    # FortiOS 7.4 accepts range filters on _metadata.timestamp (epoch ms) for disk, memory and FortiAnalyzer logs;
    # eventtime, itime and date filters return HTTP 500 there
    if t_since is not None:
        filters.append(f"_metadata.timestamp>={t_since * 1000}")
    if t_until is not None:
        filters.append(f"_metadata.timestamp<={t_until * 1000 + 999}")
    max_records = max(1, min(max_records, 10_000))
    rows = min(500, max_records)
    records: list[dict] = []
    progress: dict = {}
    async with _client(firewall, vdom) as c:
        try:
            # wait for the search to finish: until then FortiAnalyzer returns only the newest few minutes of matches
            async for page in c.iter_logs(device, "traffic", subtype, rows=rows, max_pages=-(-max_records // rows),
                                          filters=filters, wait_complete=LOG_SEARCH_WAIT_S, progress=progress):
                records.extend(r for r in page if isinstance(r, dict))
                if len(records) >= max_records:
                    break
        except FortiGateNotSupported as e:
            raise ToolError(f"{firewall}: no '{device}' traffic logs via the API ({e}). If logs go to FortiAnalyzer "
                            "or FortiCloud, try device=fortianalyzer or device=forticloud.") from e
    total_lines = audit._int(progress.get("total_lines"))
    truncated = len(records) >= max_records or (total_lines is not None and total_lines > len(records))
    records = records[:max_records]
    # re-apply the filters locally: if a FortiOS build ignores a filter, results must still not mix policies or ports
    if policyid is not None:
        records = [r for r in records if audit._int(r.get("policyid")) == policyid]
    if dstport is not None:
        records = [r for r in records if audit._int(r.get("dstport")) == dstport]
    for field, value in ips.items():
        records = [r for r in records if str(r.get(field) or "").strip() == value]
    if t_since is not None or t_until is not None:
        lo, hi = t_since if t_since is not None else float("-inf"), t_until + 1 if t_until is not None else float("inf")
        records = [r for r in records if (e := audit.record_epoch(r)) is None or lo <= e < hi]
    out = audit.summarize_traffic(records, top=top)
    out.update({"firewall": firewall, "device": device, "subtype": subtype, "filters": filters,
                "truncated": truncated, "matching_lines": total_lines,
                "search_complete": progress.get("complete", True),
                "samples": audit.log_sample(records, max(0, min(samples, 50)))})
    stamps = [e for e in map(audit.record_epoch, records) if e is not None]
    out["window"] = {"since": audit.iso_local(t_since), "until": audit.iso_local(t_until),
                     "oldest_record": audit.iso_local(min(stamps)) if stamps else None,
                     "newest_record": audit.iso_local(max(stamps)) if stamps else None}
    if truncated and stamps:
        out["window_note"] = (f"Only the newest {len(records)} lines were read, so the results cover "
                              f"{out['window']['oldest_record']} onwards, not the whole range. Narrow since/until "
                              "or add dstport to cover older or rarer traffic.")
    if progress.get("complete") is False:
        out["search_note"] = (f"The log search was still running after {LOG_SEARCH_WAIT_S:.0f}s "
                              f"({progress.get('completed')}% done), so older matches may be missing. Narrow "
                              "since/until or add dstport and run it again.")
    if not records:
        out["note"] = ("No matching log lines. Check that the policy logs traffic (logtraffic all), that logs are kept "
                       f"on '{device}', and that the API admin's profile can read logs.")
    return out


@mcp.tool(annotations=READ_ONLY)
async def audit_report(firewall: str, vdom: str | None = None, min_severity: str = "medium") -> dict:
    """Full audit of one firewall: policy risks, shadowed/redundant rules and system hardening, with severity totals.
    Findings below min_severity are counted but not listed."""
    audit.at_least([], min_severity)  # validate before any API calls
    pol = await _policy_audit(firewall, vdom, 90)
    shadow = await _shadow(firewall, vdom)
    system = await _system(firewall)
    failed = [c for c in system if c["status"] == "fail"]
    return {
        "firewall": firewall,
        "vdom": vdom or _firewall(firewall).vdom,
        "totals": {
            "policies": pol["policies"],
            "policy_findings": audit.summarize(pol["findings"]),
            "shadow_findings": audit.summarize(shadow["findings"]),
            "system_failed_checks": audit.summarize(failed),
            "system_unknown_checks": sum(1 for c in system if c["status"] == "unknown"),
        },
        "counters_available": pol["counters_available"],
        "objects_unavailable": shadow["objects_unavailable"],
        "policy_findings": audit.at_least(pol["findings"], min_severity),
        "shadow_findings": audit.at_least(shadow["findings"], min_severity),
        "system_failed_checks": audit.at_least(failed, min_severity),
    }


@mcp.tool(annotations=READ_ONLY)
async def get_bgp(firewall: str, vdom: str | None = None, include_paths: bool = False, prefix: str | None = None,
                  path_limit: int = 200) -> dict:
    """BGP configuration and live state: local AS, router-id, multipath/graceful-restart/route-reflector settings,
    advertised networks, redistribution, neighbor groups and ranges, and every neighbor with its session state,
    filters (route-maps, prefix-lists), maximum-prefix, BFD, timers and whether a password is set (never the value).
    Also counts best paths per neighbor. include_paths lists BGP paths (best and backup), optionally only those whose
    prefix starts with `prefix`, up to path_limit (max 2000)."""
    view, unavailable, paths = await _bgp(firewall, vdom)
    view.update({"firewall": firewall, "unavailable": unavailable})
    if include_paths and paths is not None:
        rows = [p for p in paths if isinstance(p, dict)
                and (not prefix or str(p.get("nlri_prefix", "")).startswith(prefix.split("/")[0]))]
        limit = max(1, min(path_limit, 2000))
        view["paths"] = [{k: p.get(k) for k in ("nlri_prefix", "nlri_prefix_len", "learned_from", "next_hop",
                                                 "origin", "is_best", "local_pref", "med", "as_path")}
                         for p in rows[:limit]]
        view["paths_truncated"] = len(rows) > limit
    return view


@mcp.tool(annotations=READ_ONLY)
async def audit_bgp(firewall: str, vdom: str | None = None, min_severity: str = "low") -> dict:
    """Audit BGP: neighbors not Established, missing inbound/outbound filters and maximum-prefix, no password,
    slow failure detection (no BFD and long hold time), next-hop-self toward route-reflector clients (forces transit
    through this firewall and blocks ADVPN shortcuts), graceful restart, iBGP multipath and cluster-id.
    min_severity: critical|high|medium|low|info."""
    _min_sev(min_severity)
    view, unavailable, _ = await _bgp(firewall, vdom, paths=False)
    return {"firewall": firewall, "as": view["as"], "router_id": view["router_id"],
            "neighbors": len(view["neighbors"]), "unavailable": unavailable,
            **_graded(routing.audit_bgp(view), min_severity)}


@mcp.tool(annotations=READ_ONLY)
async def get_ipsec_tunnels(firewall: str, vdom: str | None = None, name: str | None = None) -> dict:
    """IPsec tunnels (phase1-interface) with live status: type (static/dial-up), WAN interface and address, remote
    gateway, IKE version, proposals, DH groups, DPD, tunnel interface IPs, ADVPN (auto-discovery) settings, phase 2
    selectors with PFS, phase 2 up/total, connected dial-up peers and traffic bytes. Pre-shared keys are never
    returned, only whether one is set. `name` returns one tunnel."""
    tunnels, unavailable, _ = await _ipsec(firewall, vdom)
    if name:
        tunnels = [t for t in tunnels if t["name"] == name]
        if not tunnels:
            raise ToolError(f"{firewall}: no IPsec tunnel named '{name}'")
    counts: dict[str, int] = {}
    for t in tunnels:
        counts[t["status"]] = counts.get(t["status"], 0) + 1
    return {"firewall": firewall, "status_counts": counts, "unavailable": unavailable, "tunnels": tunnels}


@mcp.tool(annotations=READ_ONLY)
async def audit_ipsec(firewall: str, vdom: str | None = None, min_severity: str = "low") -> dict:
    """Audit IPsec tunnels: tunnels down or partly down, IKEv1 (and aggressive mode with PSK), weak DH groups
    (1, 2, 5), weak proposals (DES/3DES/MD5/SHA1), DPD disabled, phase 2 without PFS, and static tunnels without
    tunnel IPs (no routing protocol possible). min_severity: critical|high|medium|low|info."""
    _min_sev(min_severity)
    tunnels, unavailable, _ = await _ipsec(firewall, vdom)
    return {"firewall": firewall, "tunnels": len(tunnels), "unavailable": unavailable,
            **_graded(routing.audit_ipsec(tunnels), min_severity)}


@mcp.tool(annotations=READ_ONLY)
async def get_sdwan(firewall: str, vdom: str | None = None) -> dict:
    """SD-WAN configuration and live state: zones, members (with link state and sessions), health checks with
    per-member latency, jitter, packet loss and SLA status, SD-WAN rules (mode, sources, destinations, members,
    health checks) and SD-WAN BGP neighbor bindings."""
    view, unavailable = await _sdwan(firewall, vdom)
    view.update({"firewall": firewall, "unavailable": unavailable})
    return view


@mcp.tool(annotations=READ_ONLY)
async def audit_sdwan(firewall: str, vdom: str | None = None, min_severity: str = "low") -> dict:
    """Audit SD-WAN: members down, members no health check probes, failing health checks, SLA targets not met,
    health checks that keep routes over failed members, rules with a single member (no failover), rules without a
    health check, and rules referencing missing health checks. min_severity: critical|high|medium|low|info."""
    _min_sev(min_severity)
    view, unavailable = await _sdwan(firewall, vdom)
    return {"firewall": firewall, "status": view["status"], "members": len(view["members"]),
            "rules": len(view["rules"]), "unavailable": unavailable,
            **_graded(routing.audit_sdwan(view), min_severity)}


async def _site(name: str) -> dict:
    async with _client(name) as c:
        d, unavailable = await _fetch(c, ("phase1", "phase2", "ipsec", "interfaces", "bgp", "bgp_neighbors"))
    if d["phase1"] is None or d["interfaces"] is None:
        raise ToolError(f"{name}: cannot read IPsec tunnels or interfaces")
    return {"interfaces": d["interfaces"],
            "tunnels": routing.ipsec_view(d["phase1"], d["phase2"], d["ipsec"], d["interfaces"]),
            "bgp": routing.bgp_view(d["bgp"], d["bgp_neighbors"], None) if d["bgp"] is not None else None,
            "unavailable": unavailable}


@mcp.tool(annotations=READ_ONLY)
async def vpn_topology(firewalls: list[str] | None = None, min_severity: str = "low") -> dict:
    """Map the site-to-site IPsec mesh across firewalls in the inventory (all of them by default): each tunnel is
    matched to the peer firewall's tunnel by public address, with tunnel status and the BGP session over it. Returns
    every firewall pair's state (connected, tunnel_up_no_bgp, configured_down, none), links, connection degree,
    single points of failure (a firewall whose loss splits the others), sites with one upstream, missing direct
    pairs, ADVPN sender/receiver tunnels and tunnels to peers outside the inventory. Use it before designing
    redundancy or BGP/ADVPN shortcuts."""
    _min_sev(min_severity)
    if not firewalls:
        names = [fw["name"] for fw in list_firewalls()]
    else:
        names = list(dict.fromkeys(firewalls))
        for n in names:
            _firewall(n)
    if len(names) < 2:
        raise ToolError("vpn_topology needs at least two firewalls")
    results = await asyncio.gather(*(_site(n) for n in names), return_exceptions=True)
    sites, unreachable = {}, {}
    for n, r in zip(names, results):
        if isinstance(r, BaseException):
            unreachable[n] = str(r)
        else:
            sites[n] = r
    if len(sites) < 2:
        raise ToolError(f"fewer than two firewalls could be read: {unreachable}")
    topo = routing.topology(sites)
    topo["findings"] = audit.at_least(topo["findings"], min_severity)
    topo["summary"] = audit.summarize(topo["findings"])
    topo["unreachable"] = unreachable
    topo["unavailable"] = {n: s["unavailable"] for n, s in sites.items() if s["unavailable"]}
    if unreachable:
        topo["note"] = ("Unreachable firewalls are left out, so their tunnels show as external and single points of "
                        "failure may be missing.")
    return topo


def main() -> None:
    logging.basicConfig(level=logging.WARNING)  # stdout carries the MCP protocol; logs go to stderr
    mcp.run()
