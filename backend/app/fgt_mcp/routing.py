"""Pure BGP, IPsec and SD-WAN analysis over FortiOS REST API data (no I/O, so it is unit-testable).

Inputs are raw `results` from the cmdb and monitor endpoints listed in server.py. Every view is built from an explicit
list of fields: pre-shared keys, BGP passwords and other secrets are never copied into tool output, only whether they
are set. A value the device did not return stays None and is never reported as a pass.
"""
from __future__ import annotations

import ipaddress
from collections import defaultdict
from itertools import combinations
from typing import Any

UNSET_TIMER = 4294967295  # FortiOS neighbor timer value meaning "inherit the global timer"
WEAK_DH = {"1", "2", "5"}
WEAK_INTEG = {"md5", "sha1", "prfmd5", "prfsha1"}
WEAK_ENC = {"des", "3des", "null"}


def _int(v) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _names(v) -> list[str]:
    return [str(x.get("name") or x.get("q_origin_key")) for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def _list(v) -> list[dict]:
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def _iface(value) -> ipaddress.IPv4Interface | None:
    """FortiOS 'a.b.c.d m.m.m.m' or 'a.b.c.d/len' -> interface; None for unset (0.0.0.0) or unparsable values."""
    s = str(value or "").strip().replace(" ", "/")
    if not s:
        return None
    try:
        itf = ipaddress.IPv4Interface(s)
    except ValueError:
        return None
    return None if itf.ip == ipaddress.IPv4Address(0) else itf


def _ip(value) -> str | None:
    itf = _iface(value)
    return str(itf.ip) if itf else None


def _finding(severity: str, check: str, obj: str | None, detail: str, fix: str) -> dict:
    return {"severity": severity, "check": check, "object": obj, "detail": detail, "remediation": fix}


def _secret_set(v) -> bool:
    return bool(str(v or "").strip())


# ----- BGP ---------------------------------------------------------------------------------------------------------
NEIGHBOR_FIELDS = ("remote-as", "interface", "update-source", "route-map-in", "route-map-out", "prefix-list-in",
                   "prefix-list-out", "distribute-list-in", "distribute-list-out", "filter-list-in", "filter-list-out",
                   "maximum-prefix", "bfd", "route-reflector-client", "next-hop-self", "soft-reconfiguration",
                   "ebgp-enforce-multihop", "ebgp-multihop-ttl", "capability-graceful-restart", "shutdown",
                   "additional-path", "link-down-failover", "description")


def _neighbor_view(n: dict, live: dict | None) -> dict:
    out = {"ip": n.get("ip"), **{k.replace("-", "_"): n.get(k) for k in NEIGHBOR_FIELDS},
           "password_set": _secret_set(n.get("password"))}
    for k in ("keep-alive-timer", "holdtime-timer"):
        v = _int(n.get(k))
        out[k.replace("-", "_")] = None if v in (None, UNSET_TIMER) else v
    out["state"] = (live or {}).get("state")
    out["local_ip"] = (live or {}).get("local_ip")
    return out


def bgp_view(cfg: dict | None, live: list | None, paths: list | None) -> dict:
    """BGP configuration merged with live neighbor state and a count of best paths per neighbor."""
    cfg = cfg if isinstance(cfg, dict) else {}
    live_by_ip = {str(n.get("neighbor_ip")): n for n in _list(live)}
    neighbors = [_neighbor_view(n, live_by_ip.get(str(n.get("ip")))) for n in _list(cfg.get("neighbor"))]
    configured = {n["ip"] for n in neighbors}
    # dynamic peers (neighbor-range / ADVPN) appear only in the live table
    dynamic = [{"ip": n.get("neighbor_ip"), "remote_as": n.get("remote_as"), "state": n.get("state"),
                "local_ip": n.get("local_ip")} for n in _list(live) if str(n.get("neighbor_ip")) not in configured]
    best: dict[str, int] = defaultdict(int)
    total = 0
    for p in _list(paths):
        total += 1
        if p.get("is_best"):
            best[str(p.get("learned_from"))] += 1
    return {
        "as": _int(cfg.get("as")) if cfg else None, "router_id": cfg.get("router-id"),
        "keepalive_timer": _int(cfg.get("keepalive-timer")), "holdtime_timer": _int(cfg.get("holdtime-timer")),
        **{k.replace("-", "_"): cfg.get(k) for k in (
            "ibgp-multipath", "ebgp-multipath", "additional-path", "graceful-restart", "cluster-id",
            "client-to-client-reflection", "recursive-next-hop", "always-compare-med", "bestpath-med-missing-as-worst")},
        "networks": [n.get("prefix") for n in _list(cfg.get("network"))],
        "redistribute": [r.get("name") for r in _list(cfg.get("redistribute")) if r.get("status") == "enable"],
        "neighbor_groups": [{"name": g.get("name"), "remote_as": g.get("remote-as"), "interface": g.get("interface"),
                             "update_source": g.get("update-source"),
                             "route_reflector_client": g.get("route-reflector-client"),
                             "next_hop_self": g.get("next-hop-self"), "bfd": g.get("bfd"),
                             "password_set": _secret_set(g.get("password"))} for g in _list(cfg.get("neighbor-group"))],
        "neighbor_ranges": [{"prefix": r.get("prefix"), "neighbor_group": r.get("neighbor-group"),
                             "max_neighbor_num": r.get("max-neighbor-num")} for r in _list(cfg.get("neighbor-range"))],
        "neighbors": neighbors, "dynamic_neighbors": dynamic,
        "paths_total": total if paths is not None else None,
        "best_paths_by_neighbor": dict(best) if paths is not None else None,
    }


def audit_bgp(view: dict) -> list[dict]:
    """Findings for one firewall's BGP from bgp_view(). Empty when BGP is not configured (AS 0)."""
    if not view.get("as"):
        return [_finding("info", "BGP_NOT_CONFIGURED", None, "BGP has no local AS configured.", "None needed.")]
    out: list[dict] = []
    nbrs = view["neighbors"]
    hold = view.get("holdtime_timer")
    if not view.get("router_id") or view.get("router_id") == "0.0.0.0":
        out.append(_finding("low", "NO_ROUTER_ID", None, "router-id is not set, so it changes if interface addresses do.",
                            "Set a fixed router-id, ideally a loopback address."))
    if view.get("graceful_restart") == "disable" and nbrs:
        out.append(_finding("low", "NO_GRACEFUL_RESTART", None,
                            "Graceful restart is off: a BGP or HA restart withdraws every route at once.",
                            "set graceful-restart enable under config router bgp."))
    ibgp = [n for n in nbrs if str(n.get("remote_as")) == str(view["as"])]
    if len(ibgp) > 1 and view.get("ibgp_multipath") == "disable":
        out.append(_finding("info", "NO_IBGP_MULTIPATH", None,
                            f"{len(ibgp)} iBGP neighbors but ibgp-multipath is off, so parallel tunnels are "
                            "active/standby only.", "set ibgp-multipath enable if equal paths should share load."))
    rr_clients = [n for n in nbrs if n.get("route_reflector_client") == "enable"]
    if rr_clients and view.get("cluster_id") in (None, "", "0.0.0.0"):
        out.append(_finding("info", "NO_CLUSTER_ID", None,
                            f"{len(rr_clients)} route-reflector clients and no cluster-id; with two reflectors "
                            "(dual hub) both need the same cluster-id.", "set cluster-id <hub loopback> on each hub."))
    for n in nbrs:
        ip = n["ip"]
        if n.get("shutdown") == "enable":
            out.append(_finding("low", "NEIGHBOR_SHUTDOWN", ip, "Neighbor is administratively shut down.",
                                "Remove it if it is no longer needed."))
            continue
        if n.get("state") is None:
            out.append(_finding("medium", "NEIGHBOR_STATE_UNKNOWN", ip, "Neighbor is configured but absent from the "
                                "live neighbor table.", "Check 'get router info bgp summary' on the firewall."))
        elif str(n["state"]).lower() != "established":
            out.append(_finding("high", "NEIGHBOR_DOWN", ip, f"Session state is {n['state']}, not Established.",
                                "Check the underlying tunnel or link, the remote AS and the peer's neighbor config."))
        if not any(n.get(k) for k in ("route_map_in", "prefix_list_in", "distribute_list_in", "filter_list_in")):
            out.append(_finding("medium", "NO_INBOUND_FILTER", ip,
                                "Every route the neighbor sends is accepted: a mistake at that site (e.g. a default "
                                "route or another site's prefix) is installed here and reflected onward.",
                                "Apply a prefix-list or route-map-in allowing only that site's prefixes."))
        if not any(n.get(k) for k in ("route_map_out", "prefix_list_out", "distribute_list_out", "filter_list_out")):
            out.append(_finding("low", "NO_OUTBOUND_FILTER", ip, "All routes are advertised to this neighbor.",
                                "Apply a route-map-out or prefix-list-out with the prefixes the peer should learn."))
        if not _int(n.get("maximum_prefix")):
            out.append(_finding("low", "NO_MAXIMUM_PREFIX", ip, "No maximum-prefix limit on this neighbor.",
                                "set maximum-prefix <expected x 2> (with maximum-prefix-warning-only first)."))
        if not n.get("password_set"):
            out.append(_finding("low", "NO_PASSWORD", ip, "No BGP (TCP MD5) password. Lower risk when the session "
                                "runs inside IPsec, but nothing stops a spoofed session elsewhere.",
                                "set password on both ends."))
        n_hold = n.get("holdtime_timer") or hold
        if n.get("bfd") != "enable" and (n_hold is None or n_hold > 30):
            out.append(_finding("low", "SLOW_FAILURE_DETECTION", ip,
                                f"BFD is off and the hold time is {n_hold}s, so a dead path can take that long to "
                                "be withdrawn.", "Enable BFD (and on the tunnel interface), or lower the timers "
                                "(e.g. keepalive 10, hold 30)."))
        if n.get("route_reflector_client") == "enable" and n.get("next_hop_self") == "enable":
            out.append(_finding("medium", "NEXT_HOP_SELF_ON_RR_CLIENT", ip,
                                "Routes reflected to this client carry this firewall as next hop, so client-to-client "
                                "traffic is forced through here and ADVPN shortcuts cannot form.",
                                "On a hub, set next-hop-self disable toward spokes (BGP on loopbacks with "
                                "recursive-next-hop), or keep it only where hub transit is intended."))
    return out


# ----- IPsec -------------------------------------------------------------------------------------------------------
def _weak_proposals(proposal) -> list[str]:
    weak = []
    for tok in str(proposal or "").split():
        enc, _, integ = tok.partition("-")
        if enc in WEAK_ENC or integ in WEAK_INTEG:
            weak.append(tok)
    return weak


def ipsec_view(phase1: list | None, phase2: list | None, state: list | None, interfaces: list | None) -> list[dict]:
    """One entry per phase1-interface: selected config, tunnel interface IPs, phase2 selectors and live status."""
    ifs = {i.get("name"): i for i in _list(interfaces)}
    p2_by_p1: dict[str, list[dict]] = defaultdict(list)
    for p in _list(phase2):
        p2_by_p1[str(p.get("phase1name"))].append(p)
    live = {str(t.get("name")): t for t in _list(state)}
    children: dict[str, list[dict]] = defaultdict(list)
    for t in _list(state):
        if t.get("parent"):
            children[str(t["parent"])].append(t)
    out = []
    for p in _list(phase1):
        name = str(p.get("name"))
        t = live.get(name, {})
        proxies = _list(t.get("proxyid"))
        dialup = p.get("type") == "dynamic"
        kids = children.get(name, [])
        up = sum(1 for q in proxies if q.get("status") == "up")
        if dialup:
            status = "dial-up"
        elif not t:
            status = "unknown"
        elif proxies and up == len(proxies):
            status = "up"
        elif up:
            status = "partial"
        else:
            status = "down"
        tif = ifs.get(name, {})
        out.append({
            "name": name, "type": p.get("type"), "interface": p.get("interface"),
            "local_gw": _ip(p.get("local-gw")), "remote_gw": p.get("remote-gw") if not dialup else None,
            "wan_ip": _ip(ifs.get(p.get("interface"), {}).get("ip")),
            "ike_version": str(p.get("ike-version")) if p.get("ike-version") is not None else None,
            "mode": p.get("mode"), "proposal": p.get("proposal"), "dhgrp": p.get("dhgrp"),
            "authmethod": p.get("authmethod"), "psk_set": _secret_set(p.get("psksecret")),
            "peertype": p.get("peertype"), "dpd": p.get("dpd"), "dpd_retryinterval": p.get("dpd-retryinterval"),
            "net_device": p.get("net-device"), "add_route": p.get("add-route"),
            "exchange_interface_ip": p.get("exchange-interface-ip"), "network_overlay": p.get("network-overlay"),
            "network_id": p.get("network-id"), "keylife": _int(p.get("keylife")),
            "auto_discovery_sender": p.get("auto-discovery-sender"),
            "auto_discovery_receiver": p.get("auto-discovery-receiver"),
            "auto_discovery_forwarder": p.get("auto-discovery-forwarder"),
            "tunnel_ip": tif.get("ip"), "tunnel_remote_ip": tif.get("remote-ip"),
            "phase2": [{"name": q.get("name"), "proposal": q.get("proposal"), "pfs": q.get("pfs"),
                        "dhgrp": q.get("dhgrp"), "auto_negotiate": q.get("auto-negotiate"),
                        "keylifeseconds": _int(q.get("keylifeseconds")),
                        "src": q.get("src-subnet") or q.get("src-name"), "dst": q.get("dst-subnet") or q.get("dst-name")}
                       for q in p2_by_p1.get(name, [])],
            "status": status, "phase2_up": up, "phase2_total": len(proxies),
            "connected_peers": len(kids) if dialup else None,
            "live_remote_gw": t.get("rgwy"), "incoming_bytes": _int(t.get("incoming_bytes")),
            "outgoing_bytes": _int(t.get("outgoing_bytes")),
            "comments": p.get("comments"),
        })
    return out


def audit_ipsec(tunnels: list[dict]) -> list[dict]:
    out: list[dict] = []
    for t in tunnels:
        name = t["name"]
        if t["status"] == "down":
            out.append(_finding("high", "TUNNEL_DOWN", name, f"No phase 2 selector is up (remote gateway "
                                f"{t['remote_gw']}). Selectors with auto-negotiate disabled stay down until traffic "
                                "needs them.", "Check 'diagnose vpn ike gateway list name <tunnel>' and the peer."))
        elif t["status"] == "partial":
            out.append(_finding("medium", "TUNNEL_PARTIAL", name,
                                f"{t['phase2_up']} of {t['phase2_total']} phase 2 selectors are up.",
                                "Check the selectors that are down, or remove unused ones."))
        if t["ike_version"] == "1":
            sev = "high" if t["mode"] == "aggressive" and t["authmethod"] == "psk" else "medium"
            check = "IKEV1_AGGRESSIVE_PSK" if sev == "high" else "IKEV1"
            out.append(_finding(sev, check, name, "Uses IKEv1" + (" aggressive mode with a pre-shared key, which "
                                "exposes a crackable PSK hash" if sev == "high" else "") + ".",
                                "Move to IKEv2 on both ends."))
        dh = set(str(t.get("dhgrp") or "").split())
        if dh & WEAK_DH:
            out.append(_finding("high", "WEAK_DH_GROUP", name, f"Phase 1 offers weak DH group(s) "
                                f"{', '.join(sorted(dh & WEAK_DH))}.", "Use DH 14 or higher (19/20/21 preferred)."))
        weak = _weak_proposals(t.get("proposal"))
        if weak:
            out.append(_finding("medium", "WEAK_PROPOSAL", name, f"Phase 1 offers {', '.join(weak)}.",
                                "Offer only SHA-256 or stronger with AES/AES-GCM."))
        if t.get("dpd") == "disable":
            out.append(_finding("medium", "DPD_DISABLED", name, "Dead peer detection is off, so a dead tunnel stays "
                                "'up' and routes over it are not withdrawn.", "set dpd on-idle."))
        if t["type"] == "static" and not _iface(t.get("tunnel_ip")):
            out.append(_finding("info", "NO_TUNNEL_IP", name, "Tunnel interface has no IP address, so a routing "
                                "protocol cannot peer over it.", "Assign tunnel IPs if BGP should run over it."))
        for q in t["phase2"]:
            if q.get("pfs") == "disable":
                out.append(_finding("medium", "P2_NO_PFS", f"{name}/{q['name']}", "Phase 2 has PFS disabled.",
                                    "set pfs enable with DH 14 or higher."))
            elif set(str(q.get("dhgrp") or "").split()) & WEAK_DH:
                out.append(_finding("high", "P2_WEAK_DH_GROUP", f"{name}/{q['name']}", "Phase 2 PFS uses a weak DH "
                                    "group.", "Use DH 14 or higher."))
            w = _weak_proposals(q.get("proposal"))
            if w:
                out.append(_finding("medium", "P2_WEAK_PROPOSAL", f"{name}/{q['name']}", f"Phase 2 offers "
                                    f"{', '.join(w)}.", "Offer only SHA-256 or stronger with AES/AES-GCM."))
    return out


# ----- SD-WAN ------------------------------------------------------------------------------------------------------
def sdwan_view(cfg: dict | None, health: dict | None, members_live: list | None) -> dict:
    cfg = cfg if isinstance(cfg, dict) else {}
    live_members = {str(m.get("interface")): m for m in _list(members_live)}
    members = []
    seq_to_if = {}
    for m in _list(cfg.get("members")):
        itf = str(m.get("interface"))
        seq_to_if[_int(m.get("seq-num"))] = itf
        lm = live_members.get(itf, {})
        members.append({"seq_num": _int(m.get("seq-num")), "interface": itf, "zone": m.get("zone"),
                        "gateway": m.get("gateway"), "status": m.get("status"), "cost": _int(m.get("cost")),
                        "priority": _int(m.get("priority")), "link": lm.get("link"),
                        "sessions": _int(lm.get("session"))})
    hcs = []
    health = health if isinstance(health, dict) else {}
    for h in _list(cfg.get("health-check")):
        name = str(h.get("name"))
        live = health.get(name) if isinstance(health.get(name), dict) else {}
        hcs.append({"name": name, "server": h.get("server"), "protocol": h.get("protocol"),
                    "interval_ms": _int(h.get("interval")), "failtime": _int(h.get("failtime")),
                    "recoverytime": _int(h.get("recoverytime")),
                    "update_static_route": h.get("update-static-route"),
                    "members": [seq_to_if.get(_int(x.get("seq-num")), x.get("seq-num")) for x in _list(h.get("members"))],
                    "sla": [{"id": s.get("id"), "latency": s.get("latency-threshold"), "jitter": s.get("jitter-threshold"),
                             "packet_loss": s.get("packetloss-threshold")} for s in _list(h.get("sla"))],
                    "live": {itf: {"status": v.get("status"), "latency": v.get("latency"), "jitter": v.get("jitter"),
                                   "packet_loss": v.get("packet_loss"), "sla_targets_met": v.get("sla_targets_met")}
                             for itf, v in live.items() if isinstance(v, dict)} if live else None})
    rules = [{"id": r.get("id"), "name": r.get("name"), "status": r.get("status"), "mode": r.get("mode"),
              "src": _names(r.get("src")), "dst": _names(r.get("dst")),
              "internet_service": r.get("internet-service"),
              "members": [seq_to_if.get(_int(x.get("seq-num")), x.get("seq-num")) for x in _list(r.get("priority-members"))],
              "zones": _names(r.get("priority-zone")),
              "health_checks": _names(r.get("health-check")) + [s.get("health-check") for s in _list(r.get("sla"))],
              "hold_down_time": _int(r.get("hold-down-time"))} for r in _list(cfg.get("service"))]
    return {"status": cfg.get("status") if cfg else None, "load_balance_mode": cfg.get("load-balance-mode"),
            "zones": _names(cfg.get("zone")), "members": members, "health_checks": hcs, "rules": rules,
            "neighbors": [{"ip": n.get("ip"), "member": n.get("member"), "health_check": n.get("health-check"),
                           "sla_id": n.get("sla-id"), "role": n.get("role")} for n in _list(cfg.get("neighbor"))]}


def audit_sdwan(view: dict) -> list[dict]:
    if view.get("status") != "enable":
        return [_finding("info", "SDWAN_DISABLED", None, "SD-WAN is not enabled.", "None needed.")]
    out: list[dict] = []
    hc_names = {h["name"] for h in view["health_checks"]}
    monitored = {m for h in view["health_checks"] for m in h["members"]}
    for m in view["members"]:
        if m.get("status") == "disable":
            continue
        if m.get("link") not in (None, "up"):
            out.append(_finding("high", "MEMBER_DOWN", m["interface"], f"SD-WAN member link is {m['link']}.",
                                "Check the WAN link or tunnel behind this member."))
        if m["interface"] not in monitored:
            out.append(_finding("low", "MEMBER_NOT_MONITORED", m["interface"], "No health check probes this member, "
                                "so SD-WAN cannot detect it failing and keeps steering traffic to it.",
                                "Add the member to a health check (for a tunnel, probe the peer's loopback)."))
    for h in view["health_checks"]:
        for itf, s in (h.get("live") or {}).items():
            if s.get("status") not in (None, "up"):
                out.append(_finding("high", "HEALTH_CHECK_FAILING", f"{h['name']}/{itf}",
                                    f"Health check reports {s.get('status')} (loss {s.get('packet_loss')}%).",
                                    "Check the member and that the probe target answers."))
            elif h["sla"] and not s.get("sla_targets_met"):
                out.append(_finding("medium", "SLA_NOT_MET", f"{h['name']}/{itf}",
                                    f"No SLA target met (latency {s.get('latency')}, jitter {s.get('jitter')}, "
                                    f"loss {s.get('packet_loss')}%).", "Investigate link quality or adjust the SLA."))
        if h.get("update_static_route") == "disable":
            out.append(_finding("low", "HC_KEEPS_ROUTES", h["name"], "update-static-route is off: routes over a failed "
                                "member stay installed.", "set update-static-route enable unless intended."))
    for r in view["rules"]:
        obj = f"{r['id']}:{r['name']}"
        if r.get("status") == "disable":
            out.append(_finding("info", "RULE_DISABLED", obj, "SD-WAN rule is disabled.", "Delete it if unused."))
            continue
        missing = [h for h in r["health_checks"] if h and h not in hc_names]
        if missing:
            out.append(_finding("medium", "RULE_MISSING_HEALTH_CHECK", obj, f"References unknown health check(s) "
                                f"{', '.join(missing)}.", "Fix the reference."))
        if len(r["members"]) == 1 and not r["zones"] and r.get("mode") != "manual":
            out.append(_finding("low", "RULE_SINGLE_MEMBER", obj, f"Only {r['members'][0]} is listed, so the rule "
                                "has no failover path.", "Add a second member or zone."))
        if r.get("mode") in ("priority", "sla", "load-balance") and not r["health_checks"]:
            out.append(_finding("medium", "RULE_NO_HEALTH_CHECK", obj, f"{r['mode']} rule has no health check, so it "
                                "cannot react to member quality.", "Attach a health check."))
    return out


# ----- multi-firewall VPN topology ---------------------------------------------------------------------------------
def _bgp_on_tunnel(tunnel: dict, bgp: dict | None) -> dict | None:
    """The BGP neighbor that peers across this tunnel: exact remote-ip match, else inside the tunnel subnet."""
    if not bgp:
        return None
    remote, local = _iface(tunnel.get("tunnel_remote_ip")), _iface(tunnel.get("tunnel_ip"))
    nbrs = bgp.get("neighbors", []) + bgp.get("dynamic_neighbors", [])
    for n in nbrs:
        if remote and str(n.get("ip")) == str(remote.ip):
            return n
    for n in nbrs:
        try:
            ip = ipaddress.IPv4Address(str(n.get("ip")))
        except ValueError:
            continue
        for itf in (remote, local):
            if itf and itf.network.prefixlen < 32 and ip in itf.network and ip != (local.ip if local else None):
                return n
    return None


def _connected(nodes: set[str], edges: set[frozenset]) -> bool:
    if len(nodes) <= 1:
        return True
    start = next(iter(nodes))
    seen, stack = {start}, [start]
    while stack:
        cur = stack.pop()
        for e in edges:
            if cur in e:
                (other,) = e - {cur} or {cur}
                if other in nodes and other not in seen:
                    seen.add(other)
                    stack.append(other)
    return seen == nodes


def topology(sites: dict[str, dict]) -> dict:
    """Cross-firewall IPsec/BGP map. `sites`: name -> {"interfaces": [...], "tunnels": ipsec_view(), "bgp": bgp_view()}.

    Tunnels are matched by public address: a static tunnel's remote-gw is looked up among every firewall's interface
    IPs, and the peer's tunnel is the one whose remote-gw is this side's WAN (or local-gw) address."""
    owner: dict[str, str] = {}
    for name, s in sites.items():
        for i in _list(s.get("interfaces")):
            ip = _ip(i.get("ip"))
            if ip:
                owner.setdefault(ip, name)
    links: dict[frozenset, dict] = {}
    external: list[dict] = []
    for a, s in sites.items():
        for t in s["tunnels"]:
            if t["type"] != "static" or not t.get("remote_gw"):
                continue
            b = owner.get(str(t["remote_gw"]))
            a_ip = t.get("local_gw") or t.get("wan_ip")
            if b is None or b == a:
                external.append({"firewall": a, "tunnel": t["name"], "remote_gw": t["remote_gw"], "status": t["status"]})
                continue
            peer_t = next((u for u in sites[b]["tunnels"] if u["type"] == "static" and str(u.get("remote_gw")) == a_ip
                           and (u.get("local_gw") or u.get("wan_ip")) == str(t["remote_gw"])), None)
            key = frozenset({(a, t["name"]), (b, peer_t["name"] if peer_t else f"?{t['remote_gw']}")})
            if key in links:
                continue
            na, nb = _bgp_on_tunnel(t, s.get("bgp")), _bgp_on_tunnel(peer_t, sites[b].get("bgp")) if peer_t else None
            links[key] = {
                "a": a, "a_tunnel": t["name"], "a_wan": f"{t['interface']} {a_ip}", "a_status": t["status"],
                "b": b, "b_tunnel": peer_t["name"] if peer_t else None,
                "b_wan": f"{peer_t['interface']} {t['remote_gw']}" if peer_t else str(t["remote_gw"]),
                "b_status": peer_t["status"] if peer_t else None,
                "up": t["status"] == "up" and (peer_t is None or peer_t["status"] == "up"),
                "bgp_a": {"neighbor": na["ip"], "state": na.get("state")} if na else None,
                "bgp_b": {"neighbor": nb["ip"], "state": nb.get("state")} if nb else None,
                "advpn": bool(t.get("auto_discovery_sender") == "enable" or t.get("auto_discovery_receiver") == "enable"),
            }
    names = sorted(sites)
    pairs = []
    usable: set[frozenset] = set()
    findings: list[dict] = []
    for a, b in combinations(names, 2):
        ls = [l for l in links.values() if {l["a"], l["b"]} == {a, b}]
        up = [l for l in ls if l["up"]]
        bgp_up = [l for l in up if any(x and str(x.get("state")).lower() == "established" for x in (l["bgp_a"], l["bgp_b"]))]
        if bgp_up or up:
            usable.add(frozenset({a, b}))
        state = ("connected" if bgp_up else "tunnel_up_no_bgp" if up else "configured_down" if ls else "none")
        pairs.append({"a": a, "b": b, "state": state, "tunnels_configured": len(ls), "tunnels_up": len(up),
                      "bgp_established": len(bgp_up)})
        if ls and not up:
            findings.append(_finding("medium", "PAIR_TUNNELS_DOWN", f"{a}<->{b}", f"{len(ls)} tunnel(s) configured "
                                     "between these firewalls, none up.", "Fix or remove the tunnel(s)."))
        elif len(up) == 1:
            findings.append(_finding("medium", "PAIR_SINGLE_TUNNEL", f"{a}<->{b}", "Only one tunnel is up between "
                                     "these firewalls, so one ISP failure cuts the direct path.",
                                     "Add a tunnel over the other WAN link on both sides."))
        for l in up:
            for side, nb in (("a", l["bgp_a"]), ("b", l["bgp_b"])):
                if nb and str(nb.get("state")).lower() != "established":
                    findings.append(_finding("high", "BGP_DOWN_ON_UP_TUNNEL", f"{l[side]}:{l[side + '_tunnel']}",
                                             f"Tunnel is up but BGP neighbor {nb['neighbor']} is {nb.get('state')}.",
                                             "Check the neighbor config on both ends."))
    for l in links.values():
        if l["b_tunnel"] is None:
            findings.append(_finding("medium", "ONE_SIDED_TUNNEL", f"{l['a']}:{l['a_tunnel']}",
                                     f"Points at {l['b']} ({l['b_wan']}) but {l['b']} has no static tunnel back to "
                                     f"{l['a_wan']}.", "Create or fix the matching tunnel on the peer."))
    nodes = set(names)
    degree = {n: sum(1 for e in usable if n in e) for n in names}
    spof = []
    if _connected(nodes, usable):
        for n in names:
            rest = nodes - {n}
            if len(rest) > 1 and not _connected(rest, {e for e in usable if n not in e}):
                spof.append(n)
                dependants = sorted(m for m in rest if degree[m] and all(n in e for e in usable if m in e))
                findings.append(_finding("high", "SINGLE_POINT_OF_FAILURE", n,
                                         f"If {n} fails, the remaining firewalls are split; "
                                         f"{', '.join(dependants) or 'some sites'} reach the others only through it.",
                                         "Add a second hub, or direct/ADVPN shortcut tunnels between the other sites."))
    else:
        findings.append(_finding("high", "NOT_FULLY_CONNECTED", None, "Some firewalls have no working tunnel path to "
                                 "the others.", "See `pairs` for which ones."))
    for n in names:
        if degree[n] == 1:
            (peer,) = [m for e in usable if n in e for m in e if m != n]
            findings.append(_finding("medium", "SINGLE_UPSTREAM", n, f"Connected only to {peer}.",
                                     "Connect it to a second hub or add shortcut tunnels."))
    # pairs without a working direct tunnel (none configured, or all down): candidates for shortcuts
    missing = [f"{p['a']}<->{p['b']}" for p in pairs if not p["tunnels_up"]]
    return {
        "firewalls": names, "links": list(links.values()), "pairs": pairs,
        "degree": degree, "single_points_of_failure": spof, "full_mesh": not missing, "missing_direct_pairs": missing,
        "advpn": {n: {"sender": [t["name"] for t in sites[n]["tunnels"] if t.get("auto_discovery_sender") == "enable"],
                      "receiver": [t["name"] for t in sites[n]["tunnels"] if t.get("auto_discovery_receiver") == "enable"]}
                  for n in names},
        "external_tunnels": external, "findings": findings,
    }
