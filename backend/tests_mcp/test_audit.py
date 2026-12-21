import pytest

from app.fgt_mcp import audit
from app.fgt_mcp.inventory import InventoryError, parse_inventory
from app.policy.model import normalize_policy

NOW = 1_800_000_000


def pol(pid, seq=None, **kw):
    raw = {"policyid": pid, "name": f"p{pid}", "status": "enable", "action": "accept", "srcintf": [{"name": "lan"}],
           "dstintf": [{"name": "wan1"}], "srcaddr": [{"name": "LAN_NET"}], "dstaddr": [{"name": "WEB_SRV"}],
           "service": [{"name": "HTTPS"}], "logtraffic": "all", "utm-status": "enable", "av-profile": "default",
           "ssl-ssh-profile": "certificate-inspection", "comments": "owner: netops"}
    raw.update(kw)
    return normalize_policy(raw, seq or pid)


def checks(findings, pid=None):
    return {f["check"] for f in findings if pid is None or f["policyid"] == pid}


def test_clean_policy_has_no_findings():
    assert audit.audit_policies([pol(1)], {1: {"hit_count": 10, "last_used": NOW - 60, "bytes": 1}}, now=NOW) == []


def test_any_any_any_is_critical_only():
    p = pol(1, srcaddr=[{"name": "all"}], dstaddr=[{"name": "all"}], service=[{"name": "ALL"}])
    f = audit.audit_policies([p], None, now=NOW)
    assert checks(f) == {"ANY_ANY_ANY"}
    assert f[0]["severity"] == "critical"


def test_any_source_any_destination_and_any_service():
    f = audit.audit_policies([pol(1, srcaddr=[{"name": "all"}], dstaddr=[{"name": "all"}])], None, now=NOW)
    assert checks(f) == {"ANY_SOURCE_ANY_DESTINATION"}
    f = audit.audit_policies([pol(2, service=[{"name": "ALL"}])], None, now=NOW)
    assert checks(f) == {"ANY_SERVICE"}


def test_negated_or_identity_sources_are_not_any():
    p = pol(1, srcaddr=[{"name": "all"}], **{"srcaddr-negate": "enable"})
    assert "ANY_SOURCE" not in checks(audit.audit_policies([p], None, now=NOW))
    p = pol(2, srcaddr=[{"name": "all"}], groups=[{"name": "VPN_USERS"}])
    assert "ANY_SOURCE" not in checks(audit.audit_policies([p], None, now=NOW))


def test_risky_services_logging_profiles_interfaces():
    p = pol(1, service=[{"name": "TELNET"}, {"name": "HTTPS"}], logtraffic="disable", srcintf=[{"name": "any"}],
            **{"utm-status": "disable", "av-profile": None, "ssl-ssh-profile": None})
    f = audit.audit_policies([p], None, now=NOW)
    assert checks(f) == {"RISKY_SERVICE", "NO_LOGGING", "NO_SECURITY_PROFILES", "ANY_INTERFACE"}
    assert "TELNET" in next(x for x in f if x["check"] == "RISKY_SERVICE")["detail"]


def test_deny_policies_skip_accept_checks():
    p = pol(1, action="deny", srcaddr=[{"name": "all"}], dstaddr=[{"name": "all"}], service=[{"name": "ALL"}],
            logtraffic="disable")
    assert audit.audit_policies([p], None, now=NOW) == []


def test_disabled_policy_only_reports_disabled():
    p = pol(1, status="disable", srcaddr=[{"name": "all"}], dstaddr=[{"name": "all"}], service=[{"name": "ALL"}])
    assert checks(audit.audit_policies([p], {1: {"hit_count": 0}}, now=NOW)) == {"DISABLED"}


def test_usage_checks_need_counters():
    pols = [pol(1), pol(2), pol(3)]
    counters = {1: {"hit_count": 0, "last_used": None}, 2: {"hit_count": 5, "last_used": NOW - 200 * 86400},
                3: {"hit_count": 5, "last_used": NOW - 86400}}
    f = audit.audit_policies(pols, counters, unused_days=90, now=NOW)
    assert checks(f, 1) == {"NEVER_HIT"} and checks(f, 2) == {"STALE"} and checks(f, 3) == set()
    # no counters from the device: never report "unused"
    assert audit.audit_policies(pols, None, now=NOW) == []


def test_parse_counters_keeps_missing_as_none():
    c = audit.parse_counters([{"policyid": 1, "hit_count": 3, "last_used": 1700000000}, {"policyid": "2"}, {"x": 1}, "bad"])
    assert c == {1: {"hit_count": 3, "last_used": 1700000000, "bytes": None},
                 2: {"hit_count": None, "last_used": None, "bytes": None}}
    assert audit.parse_counters(None) == {}


def test_severity_filter_and_summary():
    fs = [{"severity": "critical"}, {"severity": "low"}, {"severity": "info"}]
    assert audit.at_least(fs, "low") == fs[:2]
    assert audit.summarize(fs) == {"critical": 1, "high": 0, "medium": 0, "low": 1, "info": 1}
    with pytest.raises(ValueError):
        audit.at_least(fs, "urgent")


GOOD_GLOBAL = {"strong-crypto": "enable", "admin-https-ssl-versions": "tlsv1-2 tlsv1-3", "admintimeout": 10,
               "admin-lockout-threshold": 3, "admin-https-redirect": "enable", "admin-telnet": "disable",
               "pre-login-banner": "enable"}
GOOD_ADMIN = {"name": "netadmin", "trusthost1": "10.10.0.0 255.255.255.0", "two-factor": "fortitoken"}


def by_check(results):
    return {(r["check"], r["detail"].split(":")[0]): r["status"] for r in results}


def test_hardened_system_passes():
    res = audit.audit_system(GOOD_GLOBAL, [GOOD_ADMIN], {"status": "enable", "minimum-length": 14},
                             [{"name": "port1", "role": "lan", "allowaccess": "ping https ssh"}],
                             [{"name": "siem", "trusthost": [{"ipv4-trusthost": "10.20.0.5 255.255.255.255"}]}])
    assert all(r["status"] == "pass" for r in res), [r for r in res if r["status"] != "pass"]


def test_weak_system_fails():
    glob = {"strong-crypto": "disable", "admin-https-ssl-versions": "tlsv1-1 tlsv1-2", "admintimeout": 480,
            "admin-lockout-threshold": 0, "admin-telnet": "enable"}
    admins = [{"name": "admin", "trusthost1": "0.0.0.0 0.0.0.0", "two-factor": "disable"}]
    intfs = [{"name": "wan1", "role": "wan", "allowaccess": "ping https http"}]
    api = [{"name": "auto", "trusthost": [{"ipv4-trusthost": "0.0.0.0 0.0.0.0"}]}]
    res = audit.audit_system(glob, admins, {"status": "disable", "minimum-length": 8}, intfs, api)
    failed = {r["check"] for r in res if r["status"] == "fail"}
    assert failed >= {"STRONG_CRYPTO", "ADMIN_TLS_VERSIONS", "ADMIN_IDLE_TIMEOUT", "ADMIN_LOCKOUT",
                      "ADMIN_TELNET_DISABLED", "PASSWORD_POLICY", "DEFAULT_ADMIN_RENAMED", "ADMIN_TRUSTED_HOSTS",
                      "ADMIN_MFA", "API_USER_TRUSTED_HOSTS", "INTERFACE_CLEARTEXT_ADMIN", "WAN_ADMIN_ACCESS"}
    wan = next(r for r in res if r["check"] == "WAN_ADMIN_ACCESS")
    assert wan["severity"] == "critical"
    # missing fields are unknown, not pass
    assert {r["check"]: r["status"] for r in res}["PRE_LOGIN_BANNER"] == "unknown"


@pytest.mark.parametrize("admins,api_users,reason", [([], [], "returned no"), (None, None, "not readable")])
def test_missing_account_lists_are_unknown_not_pass(admins, api_users, reason):
    # an access profile that hides System > Administrators returns [] (or 403): nothing may pass by default
    res = audit.audit_system(GOOD_GLOBAL, admins, {"status": "enable", "minimum-length": 14}, [], api_users)
    status = {r["check"]: r["status"] for r in res}
    assert status["ADMIN_ACCOUNTS"] == "unknown" and status["DEFAULT_ADMIN_RENAMED"] == "unknown"
    assert status["API_USER_ACCOUNTS"] == "unknown"
    assert reason in next(r for r in res if r["check"] == "ADMIN_ACCOUNTS")["detail"]
    assert not {"ADMIN_TRUSTED_HOSTS", "ADMIN_MFA", "API_USER_TRUSTED_HOSTS"} & set(status)


def test_remote_auth_admin_without_local_mfa_passes():
    res = audit.audit_system(GOOD_GLOBAL, [{**GOOD_ADMIN, "two-factor": "disable", "remote-auth": "enable"}], None)
    assert next(r for r in res if r["check"] == "ADMIN_MFA")["status"] == "pass"


def test_inventory_parsing():
    inv = parse_inventory({"firewalls": {"dc-fw1": {"host": "10.0.0.1", "token_env": "FGT_TOKEN_DC"}}})
    fw = inv["dc-fw1"]
    assert (fw.port, fw.vdom, fw.verify_tls) == (443, "root", True)
    for bad in ({"firewalls": {}}, {"firewalls": {"x": {"host": "h", "token_env": "T", "token": "secret"}}},
                {"firewalls": {"x": {"host": "h"}}}, {"firewalls": {"bad name": {"host": "h", "token_env": "T"}}},
                {"firewalls": {"x": {"host": "h", "token_env": "T", "verify_tls": "no"}}},
                {"firewalls": {"x": {"host": "h", "token_env": "T", "port": 70000}}}, None):
        with pytest.raises(InventoryError):
            parse_inventory(bad)


def test_token_pasted_into_token_env_is_rejected_without_echo():
    token = "nZ8kTq4rLp2wXy7vBc3mJh6sDf9gKa"
    with pytest.raises(InventoryError) as e:
        parse_inventory({"firewalls": {"dc": {"host": "10.0.0.1", "token_env": token}}})
    assert token not in str(e.value) and "NAME of an environment variable" in str(e.value)


def test_public_view_hides_token(monkeypatch):
    monkeypatch.setenv("FGT_TOKEN_DC", "super-secret-token")
    fw = parse_inventory({"firewalls": {"dc": {"host": "10.0.0.1", "token_env": "FGT_TOKEN_DC"}}})["dc"]
    assert "super-secret-token" not in str(fw.public()) and fw.public()["token_configured"] is True


def _env_file(tmp_path, monkeypatch, text, mode=0o600):
    p = tmp_path / ".env"
    p.write_text(text)
    p.chmod(mode)
    monkeypatch.setenv("FGT_MCP_ENV_FILE", str(p))
    return p


def test_parse_env_file():
    from app.fgt_mcp.inventory import parse_env_file
    env = parse_env_file('# comment\nexport FGT_A="q v"\nFGT_B=\'x\'\nFGT_C=plain # note\nnot a line\nlower=1\nFGT_D=')
    assert env == {"FGT_A": "q v", "FGT_B": "x", "FGT_C": "plain", "FGT_D": ""}


def test_token_from_env_file(tmp_path, monkeypatch):
    monkeypatch.delenv("FGT_TOKEN_DC", raising=False)
    _env_file(tmp_path, monkeypatch, "FGT_TOKEN_DC=file-secret-token\n")
    fw = parse_inventory({"firewalls": {"dc": {"host": "10.0.0.1", "token_env": "FGT_TOKEN_DC"}}})["dc"]
    assert fw.public()["token_configured"] is True and "file-secret-token" not in str(fw.public())
    assert fw.client().cfg.token == "file-secret-token"


def test_process_env_wins_over_env_file(tmp_path, monkeypatch):
    from app.fgt_mcp.inventory import lookup_secret
    _env_file(tmp_path, monkeypatch, "FGT_TOKEN_DC=from-file\n")
    monkeypatch.setenv("FGT_TOKEN_DC", "from-env")
    assert lookup_secret("FGT_TOKEN_DC") == "from-env"


def test_env_file_reread_without_restart(tmp_path, monkeypatch):
    from app.fgt_mcp.inventory import lookup_secret
    monkeypatch.delenv("FGT_TOKEN_DC", raising=False)
    p = _env_file(tmp_path, monkeypatch, "")
    assert lookup_secret("FGT_TOKEN_DC") == ""
    p.write_text("FGT_TOKEN_DC=rotated\n")
    assert lookup_secret("FGT_TOKEN_DC") == "rotated"


def test_env_file_must_be_private(tmp_path, monkeypatch):
    monkeypatch.delenv("FGT_TOKEN_DC", raising=False)
    _env_file(tmp_path, monkeypatch, "FGT_TOKEN_DC=leaky-secret\n", mode=0o644)
    fw = parse_inventory({"firewalls": {"dc": {"host": "10.0.0.1", "token_env": "FGT_TOKEN_DC"}}})["dc"]
    assert fw.public()["token_configured"] is False
    with pytest.raises(InventoryError) as e:
        fw.client()
    assert "chmod 600" in str(e.value) and "leaky-secret" not in str(e.value)


def test_default_env_file_next_to_inventory(tmp_path, monkeypatch):
    from app.fgt_mcp.inventory import env_file_path
    monkeypatch.delenv("FGT_MCP_ENV_FILE", raising=False)
    monkeypatch.setenv("FGT_MCP_INVENTORY", str(tmp_path / "inv.yaml"))
    assert env_file_path() == tmp_path / ".env"
