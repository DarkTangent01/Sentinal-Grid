"""BGP, IPsec, SD-WAN and multi-firewall topology checks (app/fgt_mcp/routing.py) and their MCP tools."""
import json

import httpx
import pytest
import respx

from app.fgt_mcp import routing, server
from app.fgt_mcp.inventory import parse_inventory

PSK = "ENC SuperSecretPresharedKeyValue=="


def p1(name, iface, rgw, *, type_="static", ike=2, dh="14", proposal="aes256-sha256", **extra):
    return {"name": name, "type": type_, "interface": iface, "remote-gw": rgw, "ike-version": ike, "mode": "main",
            "proposal": proposal, "dhgrp": dh, "authmethod": "psk", "psksecret": PSK, "dpd": "on-idle",
            "local-gw": "0.0.0.0", **extra}


def p2(name, phase1, *, pfs="enable", dh="14", proposal="aes256-sha256"):
    return {"name": name, "phase1name": phase1, "pfs": pfs, "dhgrp": dh, "proposal": proposal}


def live(name, *ups, rgw="0.0.0.0"):
    return {"name": name, "rgwy": rgw, "proxyid": [{"status": s} for s in ups], "incoming_bytes": 1, "outgoing_bytes": 2}


def ifc(name, ip, remote=None):
    return {"name": name, "ip": ip, **({"remote-ip": remote} if remote else {})}


def bgp_cfg(asn, *neighbors, **extra):
    return {"as": asn, "router-id": "10.0.0.1", "keepalive-timer": 60, "holdtime-timer": 180,
            "graceful-restart": "disable", "ibgp-multipath": "disable", "cluster-id": "0.0.0.0",
            "neighbor": list(neighbors), "network": [{"prefix": "10.1.0.0 255.255.0.0"}], **extra}


def nbr(ip, asn=65000, **extra):
    base = {"ip": ip, "remote-as": str(asn), "password": "", "route-map-in": "", "prefix-list-in": "",
            "route-map-out": "", "maximum-prefix": 0, "bfd": "disable", "route-reflector-client": "enable",
            "next-hop-self": "enable", "keep-alive-timer": 4294967295, "holdtime-timer": 4294967295}
    return {**base, **extra}


# ----- BGP ---------------------------------------------------------------------------------------------------------
def test_bgp_view_merges_live_state_and_hides_password():
    cfg = bgp_cfg(65000, nbr("169.254.0.1", password="ENC abc"), nbr("169.254.0.5"))
    view = routing.bgp_view(cfg, [{"neighbor_ip": "169.254.0.1", "state": "Established", "remote_as": 65000},
                                  {"neighbor_ip": "10.254.0.9", "state": "Established", "remote_as": 65000}],
                            [{"learned_from": "169.254.0.1", "is_best": True}, {"learned_from": "169.254.0.1"}])
    n1, n2 = view["neighbors"]
    assert n1["state"] == "Established" and n1["password_set"] is True and "password" not in n1
    assert n2["state"] is None and n2["password_set"] is False
    assert n1["keep_alive_timer"] is None  # 4294967295 = inherit global
    assert view["dynamic_neighbors"] == [{"ip": "10.254.0.9", "remote_as": 65000, "state": "Established",
                                          "local_ip": None}]
    assert view["paths_total"] == 2 and view["best_paths_by_neighbor"] == {"169.254.0.1": 1}
    assert "ENC abc" not in json.dumps(view)


def test_audit_bgp_flags_down_unfiltered_and_next_hop_self():
    cfg = bgp_cfg(65000, nbr("169.254.0.1"), nbr("169.254.0.5", **{"route-map-in": "IN", "route-map-out": "OUT",
                                                                     "maximum-prefix": 100, "password": "ENC x",
                                                                     "bfd": "enable", "next-hop-self": "disable"}))
    view = routing.bgp_view(cfg, [{"neighbor_ip": "169.254.0.1", "state": "Connect"},
                                  {"neighbor_ip": "169.254.0.5", "state": "Established"}], None)
    checks = {(f["check"], f["object"]) for f in routing.audit_bgp(view)}
    for c in ("NEIGHBOR_DOWN", "NO_INBOUND_FILTER", "NO_OUTBOUND_FILTER", "NO_MAXIMUM_PREFIX", "NO_PASSWORD",
              "SLOW_FAILURE_DETECTION", "NEXT_HOP_SELF_ON_RR_CLIENT"):
        assert (c, "169.254.0.1") in checks
    assert not {c for c, o in checks if o == "169.254.0.5"}  # the well-configured neighbor is clean
    assert {("NO_GRACEFUL_RESTART", None), ("NO_IBGP_MULTIPATH", None), ("NO_CLUSTER_ID", None)} <= checks


def test_audit_bgp_not_configured():
    assert routing.audit_bgp(routing.bgp_view({"as": 0}, [], None))[0]["check"] == "BGP_NOT_CONFIGURED"


# ----- IPsec -------------------------------------------------------------------------------------------------------
def test_ipsec_view_status_and_no_secrets():
    tunnels = routing.ipsec_view(
        [p1("t-up", "wan1", "1.1.1.1"), p1("t-down", "wan2", "2.2.2.2"), p1("t-part", "wan1", "3.3.3.3"),
         p1("dial", "wan1", "0.0.0.0", type_="dynamic")],
        [p2("t-up", "t-up")],
        [live("t-up", "up"), live("t-down", "down"), live("t-part", "up", "down"), live("dial"),
         {"name": "dial_0", "parent": "dial", "proxyid": [{"status": "up"}]}],
        [ifc("wan1", "5.5.5.5 255.255.255.252"), ifc("t-up", "169.254.0.2 255.255.255.255", "169.254.0.1 255.255.255.252")])
    by = {t["name"]: t for t in tunnels}
    assert [by[n]["status"] for n in ("t-up", "t-down", "t-part", "dial")] == ["up", "down", "partial", "dial-up"]
    assert by["dial"]["connected_peers"] == 1 and by["dial"]["remote_gw"] is None
    assert by["t-up"]["wan_ip"] == "5.5.5.5" and by["t-up"]["psk_set"] is True
    assert by["t-up"]["phase2"][0]["pfs"] == "enable"
    blob = json.dumps(tunnels)
    assert PSK not in blob and "psksecret" not in blob


def test_audit_ipsec_crypto_and_state():
    tunnels = routing.ipsec_view(
        [p1("old", "wan1", "1.1.1.1", ike=1, dh="14 5", proposal="aes128-sha1 aes256-sha256", dpd="disable"),
         p1("agg", "wan1", "0.0.0.0", type_="dynamic", ike=1, mode="aggressive"),
         p1("good", "wan1", "2.2.2.2")],
        [p2("old-p2", "old", pfs="disable"), p2("good-p2", "good")],
        [live("old", "down"), live("good", "up")],
        [ifc("good", "169.254.1.2 255.255.255.255", "169.254.1.1 255.255.255.252")])
    checks = {(f["check"], f["object"]) for f in routing.audit_ipsec(tunnels)}
    assert {("TUNNEL_DOWN", "old"), ("IKEV1", "old"), ("WEAK_DH_GROUP", "old"), ("WEAK_PROPOSAL", "old"),
            ("DPD_DISABLED", "old"), ("NO_TUNNEL_IP", "old"), ("P2_NO_PFS", "old/old-p2"),
            ("IKEV1_AGGRESSIVE_PSK", "agg")} <= checks
    assert not [c for c in checks if c[1].startswith("good")]


# ----- SD-WAN ------------------------------------------------------------------------------------------------------
def test_audit_sdwan():
    cfg = {"status": "enable", "zone": [{"name": "virtual-wan-link"}],
           "members": [{"seq-num": 1, "interface": "wan1", "zone": "virtual-wan-link", "status": "enable"},
                       {"seq-num": 2, "interface": "wan2", "zone": "virtual-wan-link", "status": "enable"},
                       {"seq-num": 3, "interface": "vpn1", "zone": "virtual-wan-link", "status": "enable"}],
           "health-check": [{"name": "dns", "members": [{"seq-num": 1}, {"seq-num": 2}], "update-static-route": "disable",
                             "sla": [{"id": 1, "latency-threshold": 50}]}],
           "service": [{"id": 1, "name": "one", "status": "enable", "mode": "priority", "priority-members": [{"seq-num": 1}],
                        "health-check": [{"name": "dns"}]},
                       {"id": 2, "name": "nohc", "status": "enable", "mode": "sla", "priority-members": [{"seq-num": 1}, {"seq-num": 2}],
                        "sla": [{"health-check": "gone", "id": 1}]}]}
    view = routing.sdwan_view(cfg, {"dns": {"wan1": {"status": "up", "sla_targets_met": [1]},
                                            "wan2": {"status": "up", "sla_targets_met": []}}},
                              [{"interface": "wan1", "link": "up"}, {"interface": "wan2", "link": "down"}])
    assert view["rules"][0]["members"] == ["wan1"]
    checks = {(f["check"], f["object"]) for f in routing.audit_sdwan(view)}
    assert {("MEMBER_DOWN", "wan2"), ("MEMBER_NOT_MONITORED", "vpn1"), ("SLA_NOT_MET", "dns/wan2"),
            ("HC_KEEPS_ROUTES", "dns"), ("RULE_SINGLE_MEMBER", "1:one"), ("RULE_MISSING_HEALTH_CHECK", "2:nohc")} <= checks
    assert routing.audit_sdwan(routing.sdwan_view({"status": "disable"}, None, None))[0]["check"] == "SDWAN_DISABLED"


# ----- topology ----------------------------------------------------------------------------------------------------
# hub has two WANs (1.0.0.1, 1.0.1.1); spoke-a has two (2.0.0.1, 2.0.1.1); spoke-b one (3.0.0.1)
SITES = {
    "hub": {"interfaces": [ifc("wan1", "1.0.0.1 255.255.255.252"), ifc("wan2", "1.0.1.1 255.255.255.252"),
                           ifc("to-a1", "169.254.1.1 255.255.255.255", "169.254.1.2 255.255.255.252"),
                           ifc("to-a2", "169.254.2.1 255.255.255.255", "169.254.2.2 255.255.255.252"),
                           ifc("to-b", "169.254.3.1 255.255.255.255", "169.254.3.2 255.255.255.252")],
            "p1": [p1("to-a1", "wan1", "2.0.0.1"), p1("to-a2", "wan2", "2.0.1.1"), p1("to-b", "wan1", "3.0.0.1"),
                   p1("partner", "wan1", "9.9.9.9")],
            "state": [live("to-a1", "up"), live("to-a2", "down"), live("to-b", "up"), live("partner", "up")],
            "bgp": bgp_cfg(65000, nbr("169.254.1.2"), nbr("169.254.3.2")),
            "nbrs": [{"neighbor_ip": "169.254.1.2", "state": "Established"}, {"neighbor_ip": "169.254.3.2", "state": "Established"}]},
    "spoke-a": {"interfaces": [ifc("wan1", "2.0.0.1 255.255.255.252"), ifc("wan2", "2.0.1.1 255.255.255.252"),
                               ifc("hub1", "169.254.1.2 255.255.255.255", "169.254.1.1 255.255.255.252"),
                               ifc("hub2", "169.254.2.2 255.255.255.255", "169.254.2.1 255.255.255.252")],
                "p1": [p1("hub1", "wan1", "1.0.0.1"), p1("hub2", "wan2", "1.0.1.1"), p1("to-b", "wan1", "3.0.0.1")],
                "state": [live("hub1", "up"), live("hub2", "down"), live("to-b", "down")],
                "bgp": bgp_cfg(65000, nbr("169.254.1.1")), "nbrs": [{"neighbor_ip": "169.254.1.1", "state": "Established"}]},
    "spoke-b": {"interfaces": [ifc("wan1", "3.0.0.1 255.255.255.252"),
                               ifc("hub", "169.254.3.2 255.255.255.255", "169.254.3.1 255.255.255.252")],
                "p1": [p1("hub", "wan1", "1.0.0.1")], "state": [live("hub", "up")],
                "bgp": bgp_cfg(65000, nbr("169.254.3.1")), "nbrs": [{"neighbor_ip": "169.254.3.1", "state": "Established"}]},
}


def _sites():
    return {n: {"interfaces": s["interfaces"], "tunnels": routing.ipsec_view(s["p1"], [], s["state"], s["interfaces"]),
                "bgp": routing.bgp_view(s["bgp"], s["nbrs"], None)} for n, s in SITES.items()}


def test_topology_hub_and_spoke():
    t = routing.topology(_sites())
    pairs = {(p["a"], p["b"]): p for p in t["pairs"]}
    assert pairs[("hub", "spoke-a")] == {"a": "hub", "b": "spoke-a", "state": "connected", "tunnels_configured": 2,
                                         "tunnels_up": 1, "bgp_established": 1}
    assert pairs[("hub", "spoke-b")]["state"] == "connected"
    assert pairs[("spoke-a", "spoke-b")]["state"] == "configured_down"  # one-sided: spoke-b has no tunnel back
    assert t["single_points_of_failure"] == ["hub"] and t["degree"] == {"hub": 2, "spoke-a": 1, "spoke-b": 1}
    assert not t["full_mesh"] and t["missing_direct_pairs"] == ["spoke-a<->spoke-b"]
    assert t["external_tunnels"] == [{"firewall": "hub", "tunnel": "partner", "remote_gw": "9.9.9.9", "status": "up"}]
    link = next(l for l in t["links"] if {l["a_tunnel"], l["b_tunnel"]} == {"to-a1", "hub1"})
    assert link["up"] and {link["bgp_a"]["state"], link["bgp_b"]["state"]} == {"Established"}
    checks = {(f["check"], f["object"]) for f in t["findings"]}
    assert {("SINGLE_POINT_OF_FAILURE", "hub"), ("SINGLE_UPSTREAM", "spoke-a"), ("SINGLE_UPSTREAM", "spoke-b"),
            ("PAIR_SINGLE_TUNNEL", "hub<->spoke-a"), ("ONE_SIDED_TUNNEL", "spoke-a:to-b"),
            ("PAIR_TUNNELS_DOWN", "spoke-a<->spoke-b")} <= checks


def test_topology_full_mesh_has_no_spof():
    s = _sites()
    # give spoke-b a working tunnel back to spoke-a
    s["spoke-b"]["tunnels"] += routing.ipsec_view([p1("to-a", "wan1", "2.0.0.1")], [], [live("to-a", "up")],
                                                  SITES["spoke-b"]["interfaces"])
    for t in s["spoke-a"]["tunnels"]:
        if t["name"] == "to-b":
            t["status"] = "up"
    t = routing.topology(s)
    assert t["single_points_of_failure"] == []
    assert next(p for p in t["pairs"] if (p["a"], p["b"]) == ("spoke-a", "spoke-b"))["state"] == "tunnel_up_no_bgp"


# ----- MCP tools over a mocked API ---------------------------------------------------------------------------------
def ok(results):
    return httpx.Response(200, json={"status": "success", "http_status": 200, "results": results})


@pytest.fixture
def mesh(monkeypatch):
    monkeypatch.setenv("FGT_TOKEN_TEST", "test-token-0123456789")
    server.set_inventory(parse_inventory({"firewalls": {
        n: {"host": f"{n}.test.local", "token_env": "FGT_TOKEN_TEST"} for n in SITES}}))
    with respx.mock(assert_all_called=False) as r:
        for n, s in SITES.items():
            base = f"https://{n}.test.local:443"
            r.get(f"{base}/api/v2/cmdb/vpn.ipsec/phase1-interface").mock(return_value=ok(s["p1"]))
            r.get(f"{base}/api/v2/cmdb/vpn.ipsec/phase2-interface").mock(return_value=ok([]))
            r.get(f"{base}/api/v2/monitor/vpn/ipsec").mock(return_value=ok(s["state"]))
            r.get(f"{base}/api/v2/cmdb/system/interface").mock(return_value=ok(s["interfaces"]))
            r.get(f"{base}/api/v2/cmdb/router/bgp").mock(return_value=ok(s["bgp"]))
            r.get(f"{base}/api/v2/monitor/router/bgp/neighbors").mock(return_value=ok(s["nbrs"]))
            r.get(f"{base}/api/v2/monitor/router/bgp/paths").mock(return_value=ok(
                [{"nlri_prefix": "10.2.0.0", "nlri_prefix_len": 16, "learned_from": "169.254.1.2", "is_best": True}]))
            for path in ("cmdb/system/sdwan", "monitor/virtual-wan/health-check", "monitor/virtual-wan/members"):
                r.get(f"{base}/api/v2/{path}").mock(return_value=httpx.Response(403))
        yield r
    server.set_inventory(None)


async def test_vpn_topology_tool(mesh):
    out = await server.vpn_topology()
    assert out["single_points_of_failure"] == ["hub"] and out["unreachable"] == {}
    assert out["summary"]["high"] >= 1
    assert all(c.request.method == "GET" for c in mesh.calls)
    assert PSK not in json.dumps(out)


async def test_vpn_topology_reports_unreachable(mesh):
    mesh.get("https://spoke-b.test.local:443/api/v2/cmdb/vpn.ipsec/phase1-interface").mock(
        return_value=httpx.Response(401))
    out = await server.vpn_topology()
    assert "spoke-b" in out["unreachable"] and "note" in out


async def test_single_firewall_tools(mesh):
    bgp = await server.get_bgp("hub", include_paths=True, prefix="10.2")
    assert bgp["paths"][0]["nlri_prefix"] == "10.2.0.0" and bgp["best_paths_by_neighbor"] == {"169.254.1.2": 1}
    tun = await server.get_ipsec_tunnels("hub", name="to-a2")
    assert [t["status"] for t in tun["tunnels"]] == ["down"] and PSK not in json.dumps(tun)
    aud = await server.audit_ipsec("hub", min_severity="high")
    assert {f["check"] for f in aud["findings"]} == {"TUNNEL_DOWN"}
    assert (await server.audit_bgp("hub"))["summary"]["medium"] > 0


async def test_sdwan_unreadable_and_bad_severity(mesh):
    with pytest.raises(server.ToolError, match="system/sdwan"):
        await server.get_sdwan("hub")
    with pytest.raises(server.ToolError, match="min_severity"):
        await server.audit_bgp("hub", min_severity="urgent")
