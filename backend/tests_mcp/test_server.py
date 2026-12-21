import json

import httpx
import pytest
import respx

from app.fgt_mcp import server
from app.fgt_mcp.inventory import parse_inventory

BASE = "https://fgt.test.local:443"
TOKEN = "test-token-0123456789"

POLICIES = [
    {"policyid": 1, "name": "allow-web", "status": "enable", "action": "accept", "srcintf": [{"name": "lan"}],
     "dstintf": [{"name": "wan1"}], "srcaddr": [{"name": "LAN_NET"}], "dstaddr": [{"name": "all"}],
     "service": [{"name": "HTTP"}, {"name": "HTTPS"}], "logtraffic": "all", "utm-status": "enable",
     "webfilter-profile": "default", "ssl-ssh-profile": "certificate-inspection", "comments": "owner: it"},
    {"policyid": 2, "name": "allow-web-dup", "status": "enable", "action": "accept", "srcintf": [{"name": "lan"}],
     "dstintf": [{"name": "wan1"}], "srcaddr": [{"name": "LAN_NET"}], "dstaddr": [{"name": "all"}],
     "service": [{"name": "HTTPS"}], "logtraffic": "all", "utm-status": "enable", "webfilter-profile": "default",
     "ssl-ssh-profile": "certificate-inspection", "comments": "dup"},
    {"policyid": 3, "name": "temp-any", "status": "enable", "action": "accept", "srcintf": [{"name": "lan"}],
     "dstintf": [{"name": "dmz"}], "srcaddr": [{"name": "all"}], "dstaddr": [{"name": "all"}],
     "service": [{"name": "ALL"}], "logtraffic": "disable", "utm-status": "disable", "comments": ""},
]
OBJECTS = {
    "address": [{"name": "all", "type": "ipmask", "subnet": "0.0.0.0 0.0.0.0"},
                {"name": "LAN_NET", "type": "ipmask", "subnet": "10.1.0.0 255.255.0.0"}],
    "service_custom": [{"name": "HTTP", "protocol": "TCP/UDP/SCTP", "tcp-portrange": "80"},
                       {"name": "HTTPS", "protocol": "TCP/UDP/SCTP", "tcp-portrange": "443"},
                       {"name": "ALL", "protocol": "IP", "protocol-number": 0}],
}


def ok(results):
    return httpx.Response(200, json={"status": "success", "http_status": 200, "results": results})


@pytest.fixture
def fgt(monkeypatch):
    monkeypatch.setenv("FGT_TOKEN_TEST", TOKEN)
    server.set_inventory(parse_inventory({"firewalls": {"lab": {"host": "fgt.test.local", "token_env": "FGT_TOKEN_TEST"}}}))
    with respx.mock(assert_all_called=False) as r:
        r.get(f"{BASE}/api/v2/monitor/system/status").mock(return_value=httpx.Response(200, json={
            "status": "success", "serial": "FGTLAB", "version": "v7.4.4", "build": 2662,
            "results": {"hostname": "lab-fw", "model_name": "FortiGate", "model_number": "60F"}}))
        r.get(f"{BASE}/api/v2/cmdb/firewall/policy").mock(return_value=ok(POLICIES))
        r.get(f"{BASE}/api/v2/monitor/firewall/policy").mock(return_value=ok([
            {"policyid": 1, "hit_count": 500, "last_used": 1_900_000_000},
            {"policyid": 2, "hit_count": 0}, {"policyid": 3, "hit_count": 12, "last_used": 1_900_000_000}]))
        for kind, path in server.OBJECT_PATHS.items():
            if kind in OBJECTS:
                r.get(f"{BASE}{path}").mock(return_value=ok(OBJECTS[kind]))
            elif kind == "zone":
                r.get(f"{BASE}{path}").mock(return_value=httpx.Response(403))
            else:
                r.get(f"{BASE}{path}").mock(return_value=ok([]))
        r.get(f"{BASE}/api/v2/cmdb/system/global").mock(return_value=ok(
            {"strong-crypto": "enable", "admin-https-ssl-versions": "tlsv1-2 tlsv1-3", "admintimeout": 480,
             "admin-lockout-threshold": 3, "admin-https-redirect": "enable", "pre-login-banner": "disable"}))
        r.get(f"{BASE}/api/v2/cmdb/system/admin").mock(return_value=ok(
            [{"name": "admin", "trusthost1": "0.0.0.0 0.0.0.0", "two-factor": "disable"}]))
        r.get(f"{BASE}/api/v2/cmdb/system/password-policy").mock(return_value=ok({"status": "enable", "minimum-length": 12}))
        r.get(f"{BASE}/api/v2/cmdb/system/interface").mock(return_value=ok(
            [{"name": "wan1", "role": "wan", "allowaccess": "ping https"}]))
        r.get(f"{BASE}/api/v2/cmdb/system/api-user").mock(return_value=httpx.Response(404))
        yield r
    server.set_inventory(None)


def test_list_firewalls_hides_token(fgt):
    out = server.list_firewalls()
    assert out == [{"name": "lab", "host": "fgt.test.local", "port": 443, "vdom": "root", "verify_tls": True,
                    "token_configured": True}]


async def test_requests_are_get_with_bearer_token(fgt):
    ident = await server.check_connection("lab")
    assert ident["hostname"] == "lab-fw" and ident["version"] == "v7.4.4"
    req = fgt.calls.last.request
    assert req.method == "GET" and req.headers["authorization"] == f"Bearer {TOKEN}" and TOKEN not in str(req.url)


async def test_get_policies_paging_and_counters(fgt):
    out = await server.get_policies("lab", offset=1, limit=1)
    assert out["total"] == 3 and out["counters_available"] is True
    assert [p["policyid"] for p in out["policies"]] == [2]
    assert out["policies"][0]["counters"]["hit_count"] == 0


async def test_audit_policies(fgt):
    out = await server.audit_policies("lab", min_severity="medium")
    found = {(f["policyid"], f["check"]) for f in out["findings"]}
    assert (3, "ANY_ANY_ANY") in found and (3, "NO_LOGGING") in found and (3, "NO_SECURITY_PROFILES") in found
    assert (1, "ANY_DESTINATION") in found
    assert not any(f["severity"] in ("low", "info") for f in out["findings"])
    assert out["summary"]["critical"] == 1
    low = await server.audit_policies("lab", min_severity="low")
    assert (2, "NEVER_HIT") in {(f["policyid"], f["check"]) for f in low["findings"]}


async def test_find_shadowed_rules(fgt):
    out = await server.find_shadowed_rules("lab")
    assert out["objects_unavailable"] == ["zone"]
    pairs = {(f["earlier_policyid"], f["later_policyid"], f["classification"]) for f in out["findings"]}
    assert any(early == 1 and late == 2 and kind in ("full_shadow", "redundant") for early, late, kind in pairs), pairs


async def test_audit_system_config(fgt):
    out = await server.audit_system_config("lab", failed_only=True)
    failed = {c["check"] for c in out["checks"] if c["status"] == "fail"}
    assert failed == {"ADMIN_IDLE_TIMEOUT", "PRE_LOGIN_BANNER", "DEFAULT_ADMIN_RENAMED", "ADMIN_TRUSTED_HOSTS",
                      "ADMIN_MFA", "WAN_ADMIN_ACCESS"}
    assert out["summary_failed"]["critical"] == 1
    assert out["not_checked"] == ["API_USER_ACCOUNTS"]  # api-user endpoint is 404 in the fixture


async def test_audit_system_config_empty_admin_list_is_not_a_pass(fgt):
    fgt.get(f"{BASE}/api/v2/cmdb/system/admin").mock(return_value=ok([]))
    out = await server.audit_system_config("lab")
    status = {c["check"]: c["status"] for c in out["checks"]}
    assert status["DEFAULT_ADMIN_RENAMED"] == "unknown" and status["ADMIN_ACCOUNTS"] == "unknown"
    assert {"ADMIN_ACCOUNTS", "DEFAULT_ADMIN_RENAMED"} <= set(out["not_checked"])


async def test_audit_report_via_protocol(fgt):
    out = await server.mcp.call_tool("audit_report", {"firewall": "lab", "min_severity": "high"})
    content = out[0] if isinstance(out, tuple) else out  # (content, structured) or content, depending on return type
    report = json.loads(content[0].text)
    assert report["firewall"] == "lab" and report["vdom"] == "root"
    assert report["totals"]["policies"] == 3 and report["totals"]["policy_findings"]["critical"] == 1
    assert all(f["severity"] in ("critical", "high") for f in report["policy_findings"])


async def test_errors_become_tool_errors(fgt, monkeypatch):
    with pytest.raises(Exception, match="unknown firewall 'nope'"):
        await server.mcp.call_tool("audit_policies", {"firewall": "nope"})
    fgt.get(f"{BASE}/api/v2/cmdb/firewall/policy").mock(return_value=httpx.Response(401))
    with pytest.raises(Exception, match="authentication failed"):
        await server.mcp.call_tool("audit_policies", {"firewall": "lab"})
    monkeypatch.delenv("FGT_TOKEN_TEST")
    with pytest.raises(Exception, match="FGT_TOKEN_TEST is not set"):
        await server.mcp.call_tool("check_connection", {"firewall": "lab"})


TRAFFIC = [
    {"date": "2026-12-01", "time": "10:00:01", "policyid": 47, "srcip": "10.5.0.11", "dstip": "52.1.1.1",
     "dstport": 443, "proto": 6, "service": "HTTPS", "app": "SSL", "hostname": "api.vendor.example",
     "action": "accept", "sentbyte": 1000, "rcvdbyte": 4000},
    {"date": "2026-12-01", "time": "10:05:00", "policyid": 47, "srcip": "10.5.0.12", "dstip": "52.1.1.1",
     "dstport": 443, "proto": 6, "service": "HTTPS", "app": "SSL", "hostname": "api.vendor.example",
     "action": "accept", "sentbyte": 500, "rcvdbyte": 700},
    {"date": "2026-12-01", "time": "09:59:00", "policyid": 47, "srcip": "10.5.0.11", "dstip": "8.8.8.8",
     "dstport": 53, "proto": 17, "service": "DNS", "action": "accept", "sentbyte": 60, "rcvdbyte": 120},
    {"date": "2026-12-01", "time": "09:58:00", "policyid": 3, "srcip": "10.9.9.9", "dstip": "1.1.1.1",
     "dstport": 443, "proto": 6, "service": "HTTPS", "action": "accept"},  # other policy: must be dropped
]


async def test_get_traffic_logs_summarizes_one_policy(fgt):
    route = fgt.get(f"{BASE}/api/v2/log/disk/traffic/forward").mock(return_value=httpx.Response(200, json={
        "status": "success", "results": TRAFFIC, "session_id": 7}))
    out = await server.get_traffic_logs("lab", policyid=47, samples=2)
    params = route.calls[0].request.url.params
    assert params.get_list("filter") == ["policyid==47"] and params["vdom"] == "root"
    assert out["records"] == 3 and out["distinct_sources"] == 2 and out["truncated"] is False
    assert out["hostnames"] == ["api.vendor.example"]
    assert out["destination_ports"] == ["tcp/443", "udp/53"]
    top = out["top_destinations"][0]
    assert (top["dstip"], top["dstport"], top["sessions"], top["sentbyte"], top["distinct_sources"]) == \
        ("52.1.1.1", 443, 2, 1500, 2)
    assert (top["first_seen"], top["last_seen"]) == ("2026-12-01 10:00:01", "2026-12-01 10:05:00")
    assert len(out["samples"]) == 2 and all(s["policyid"] == 47 for s in out["samples"])


async def test_get_traffic_logs_ip_filters(fgt):
    route = fgt.get(f"{BASE}/api/v2/log/disk/traffic/forward").mock(return_value=httpx.Response(200, json={
        "status": "success", "results": TRAFFIC}))
    out = await server.get_traffic_logs("lab", srcip=" 10.5.0.11 ", dstip="52.1.1.1")
    assert route.calls[0].request.url.params.get_list("filter") == ["srcip==10.5.0.11", "dstip==52.1.1.1"]
    # a build that ignores the filters must still not leak other hosts
    assert out["records"] == 1 and out["top_destinations"][0]["dstip"] == "52.1.1.1"
    for bad in ({"srcip": "10.5.0.0/24"}, {"dstip": "10.5.0.11==1 or 1"}):
        with pytest.raises(Exception, match="single IP address"):
            await server.mcp.call_tool("get_traffic_logs", {"firewall": "lab", **bad})


async def test_get_traffic_logs_errors(fgt):
    fgt.get(f"{BASE}/api/v2/log/disk/traffic/forward").mock(return_value=httpx.Response(404))
    with pytest.raises(Exception, match="device=fortianalyzer"):
        await server.mcp.call_tool("get_traffic_logs", {"firewall": "lab", "policyid": 47})
    with pytest.raises(Exception, match="device must be one of"):
        await server.mcp.call_tool("get_traffic_logs", {"firewall": "lab", "device": "../../cmdb"})
    fgt.get(f"{BASE}/api/v2/log/memory/traffic/forward").mock(return_value=httpx.Response(200, json={
        "status": "success", "results": []}))
    out = await server.get_traffic_logs("lab", policyid=47, device="memory")
    assert out["records"] == 0 and "logtraffic" in out["note"]


async def test_all_tools_are_read_only():
    tools = await server.mcp.list_tools()
    assert {t.name for t in tools} == {"list_firewalls", "check_connection", "get_policies", "audit_policies",
                                       "find_shadowed_rules", "audit_system_config", "get_traffic_logs",
                                       "audit_report", "get_bgp", "audit_bgp", "get_ipsec_tunnels", "audit_ipsec",
                                       "get_sdwan", "audit_sdwan", "vpn_topology"}
    assert all(t.annotations.readOnlyHint and not t.annotations.destructiveHint for t in tools)


def test_parse_time_forms():
    from datetime import datetime, timezone
    from app.fgt_mcp import audit
    now = 1_796_183_000
    assert audit.parse_time("6h", now) == now - 6 * 3600
    assert audit.parse_time("2D", now) == now - 2 * 86400 and audit.parse_time("90m", now) == now - 5400
    assert audit.parse_time("1796180000") == 1_796_180_000 == audit.parse_time(1_796_180_000)
    assert audit.parse_time("2026-12-01T18:30:00+05:30") == \
        int(datetime(2026, 12, 1, 13, 0, tzinfo=timezone.utc).timestamp())
    assert audit.parse_time("2026-12-01T13:00:00Z") == audit.parse_time("2026-12-01T18:30:00+05:30")
    assert audit.parse_time("2026-12-01") == int(datetime(2026, 12, 1).timestamp())  # naive: local time
    for bad in ("yesterday", "", "6y", True):
        with pytest.raises(ValueError):
            audit.parse_time(bad)


def test_record_epoch_units():
    from app.fgt_mcp import audit
    assert audit.record_epoch({"_metadata": {"timestamp": 1796183376000}, "eventtime": 1}) == 1796183376.0
    assert audit.record_epoch({"eventtime": 1796183376485624545}) == pytest.approx(1796183376.485624545)
    assert audit.record_epoch({"eventtime": 1796183376485624}) == pytest.approx(1796183376.485624)
    assert audit.record_epoch({"eventtime": 1796183376485}) == pytest.approx(1796183376.485)
    assert audit.record_epoch({"eventtime": 1796183376}) == 1796183376
    assert audit.record_epoch({"date": "2026-12-01"}) is None


def _rec(ts: int, port: int = 443, policy: int = 47) -> dict:
    return {"policyid": policy, "srcip": "10.5.0.11", "dstip": "52.1.1.1", "dstport": port, "proto": 6,
            "action": "accept", "_metadata": {"timestamp": ts * 1000}}


async def test_get_traffic_logs_time_range(fgt):
    since, until = 1_796_100_000, 1_796_103_600
    route = fgt.get(f"{BASE}/api/v2/log/fortianalyzer/traffic/forward").mock(return_value=httpx.Response(200, json={
        "status": "success", "results": [
            _rec(until + 5),               # after the range: a build that ignored the filter must not leak it
            _rec(until, 7001), _rec(since + 60, 7002), _rec(since),
            _rec(since - 1, 21),           # before the range
            {"policyid": 47, "dstip": "52.1.1.1", "dstport": 80, "proto": 6},  # no timestamp: kept
        ]}))
    out = await server.get_traffic_logs("lab", policyid=47, device="fortianalyzer", since=str(since), until=until)
    params = route.calls[0].request.url.params
    assert params.get_list("filter") == ["policyid==47", f"_metadata.timestamp>={since * 1000}",
                                         f"_metadata.timestamp<={until * 1000 + 999}"]
    assert out["destination_ports"] == ["tcp/80", "tcp/443", "tcp/7001", "tcp/7002"] and out["records"] == 4
    w = out["window"]
    assert w["since"] == audit_iso(since) and w["until"] == audit_iso(until)
    assert (w["oldest_record"], w["newest_record"]) == (audit_iso(since), audit_iso(until))
    assert "window_note" not in out


async def test_get_traffic_logs_time_range_truncated_and_errors(fgt):
    fgt.get(f"{BASE}/api/v2/log/memory/traffic/forward").mock(return_value=httpx.Response(200, json={
        "status": "success", "results": [_rec(1_796_100_000 - i) for i in range(3)]}))
    out = await server.get_traffic_logs("lab", policyid=47, device="memory", since=1_795_000_000, max_records=2)
    assert out["truncated"] is True and out["window"]["oldest_record"] == audit_iso(1_796_100_000 - 1)
    assert "Narrow since/until" in out["window_note"]
    with pytest.raises(Exception, match="since must be earlier"):
        await server.mcp.call_tool("get_traffic_logs", {"firewall": "lab", "since": "1h", "until": "2h"})
    with pytest.raises(Exception, match="unrecognised time"):
        await server.mcp.call_tool("get_traffic_logs", {"firewall": "lab", "since": "last tuesday"})


def audit_iso(ts):
    from app.fgt_mcp import audit
    return audit.iso_local(ts)


async def test_get_traffic_logs_waits_for_search_to_complete(fgt):
    """FortiAnalyzer returns partial, newest-first results until completed=100; the tool must not stop there."""
    partial = {"status": "success", "session_id": 9, "ready": True, "completed": 20, "total_lines": 1,
               "results": [_rec(1_796_100_000)]}
    done = {"status": "success", "session_id": 9, "ready": True, "completed": 100, "total_lines": 3,
            "results": [_rec(1_796_100_000), _rec(1_796_000_000, 7002), _rec(1_795_990_000, 123)]}
    route = fgt.get(f"{BASE}/api/v2/log/fortianalyzer/traffic/forward").mock(side_effect=[
        httpx.Response(200, json={"status": "success", "session_id": 9, "ready": False, "completed": 0}),
        httpx.Response(200, json=partial), httpx.Response(200, json=done)])
    out = await server.get_traffic_logs("lab", policyid=47, device="fortianalyzer", since=1_795_000_000)
    assert route.call_count == 3 and route.calls[2].request.url.params["session_id"] == "9"
    assert out["records"] == 3 and out["matching_lines"] == 3 and out["search_complete"] is True
    assert out["destination_ports"] == ["tcp/123", "tcp/443", "tcp/7002"]


async def test_get_traffic_logs_reports_unfinished_search(fgt, monkeypatch):
    monkeypatch.setattr(server, "LOG_SEARCH_WAIT_S", 0.01)
    fgt.get(f"{BASE}/api/v2/log/fortianalyzer/traffic/forward").mock(return_value=httpx.Response(200, json={
        "status": "success", "session_id": 9, "ready": True, "completed": 40, "total_lines": 1,
        "results": [_rec(1_796_100_000)]}))
    out = await server.get_traffic_logs("lab", policyid=47, device="fortianalyzer")
    assert out["search_complete"] is False and out["records"] == 1 and "40% done" in out["search_note"]
