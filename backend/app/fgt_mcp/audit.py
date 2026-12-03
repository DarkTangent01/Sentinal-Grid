"""Pure audit checks over FortiOS REST API data (no I/O, so they are unit-testable).

Policy checks take policies normalized by `app.policy.model.normalize_policy` plus optional hit counters from
/api/v2/monitor/firewall/policy. System checks take raw cmdb results. Field names follow FortiOS 7.x; a field that is
missing on the device yields an "unknown" check rather than a pass or a fail.
"""
from __future__ import annotations

import re
import time
from datetime import datetime
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

ANY_ADDR = {"all", "all6"}
# FortiOS predefined services that carry cleartext credentials or remote administration
RISKY_SERVICES = {"TELNET", "FTP", "TFTP", "SNMP", "SAMBA", "SMB", "RDP", "VNC", "MS-SQL", "MYSQL", "NFS", "RLOGIN"}
WEAK_TLS = {"tlsv1-0", "tlsv1-1", "sslv3"}
OPEN_TRUSTHOST = {"", "0.0.0.0 0.0.0.0", "0.0.0.0/0", "::/0"}


def _int(v) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def parse_counters(results: Any) -> dict[int, dict]:
    """policyid -> {hit_count, last_used (epoch s), bytes}. Missing values stay None, never 0."""
    out: dict[int, dict] = {}
    for r in results if isinstance(results, list) else []:
        if not isinstance(r, dict) or _int(r.get("policyid")) is None:
            continue
        out[_int(r["policyid"])] = {"hit_count": _int(r.get("hit_count")), "last_used": _int(r.get("last_used")),
                                    "bytes": _int(r.get("bytes"))}
    return out


def at_least(findings: list[dict], min_severity: str) -> list[dict]:
    if min_severity not in SEV_RANK:
        raise ValueError(f"min_severity must be one of {', '.join(SEVERITIES)}")
    limit = SEV_RANK[min_severity]
    return [f for f in findings if SEV_RANK[f["severity"]] <= limit]


def summarize(findings: list[dict]) -> dict[str, int]:
    out = {s: 0 for s in SEVERITIES}
    for f in findings:
        out[f["severity"]] += 1
    return out


# ----- firewall policies ------------------------------------------------------------------------------------------
def audit_policies(policies: list[dict], counters: dict[int, dict] | None = None, *, unused_days: int = 90,
                   now: float | None = None) -> list[dict]:
    """Risk findings for each policy. `counters` is None when the device does not expose hit counters, in which case
    usage checks are skipped (absence of data is never reported as 'unused')."""
    now = time.time() if now is None else now
    findings: list[dict] = []
    for p in sorted(policies, key=lambda x: x["seq"]):
        pid, accept = p["policyid"], p["action"] == "accept"
        enabled = p["status"] == "enable"

        def add(severity: str, check: str, detail: str, fix: str) -> None:
            findings.append({"policyid": pid, "name": p["name"], "seq": p["seq"], "severity": severity,
                             "check": check, "detail": detail, "remediation": fix})

        if not enabled:
            add("low", "DISABLED", "Policy is disabled.", "Delete it if it is no longer needed, or document why it is kept.")
            continue
        if accept:
            src_any = bool(ANY_ADDR & set(p["srcaddr"])) and not p["negate"]["src"] and not p["identity"]
            dst_any = bool(ANY_ADDR & set(p["dstaddr"])) and not p["negate"]["dst"] and not p["isdb"]
            svc_any = "ALL" in p["service"] and not p["negate"]["service"]
            if src_any and dst_any and svc_any:
                add("critical", "ANY_ANY_ANY", "Accepts any source to any destination on any service.",
                    "Restrict source, destination and service to what the business flow needs.")
            else:
                if src_any and dst_any:
                    add("high", "ANY_SOURCE_ANY_DESTINATION", "Accepts any source to any destination.",
                        "Restrict source and destination address objects.")
                elif src_any:
                    add("medium", "ANY_SOURCE", "Accepts traffic from any source address.",
                        "Restrict the source to known networks, or add user/group identity.")
                elif dst_any:
                    add("medium", "ANY_DESTINATION", "Accepts traffic to any destination address.",
                        "Restrict the destination, or use Internet Service (ISDB) objects for internet access.")
                if svc_any:
                    add("high", "ANY_SERVICE", "Accepts all services/ports.", "Replace ALL with the specific services needed.")
            risky = sorted(set(p["service"]) & RISKY_SERVICES)
            if risky:
                add("high", "RISKY_SERVICE", f"Allows cleartext or remote-admin services: {', '.join(risky)}.",
                    "Remove them or replace with encrypted equivalents (SSH, SFTP, SNMPv3, RDP via a jump host).")
            if "any" in p["srcintf"] or "any" in p["dstintf"]:
                add("medium", "ANY_INTERFACE", "Uses the 'any' interface, which matches traffic from or to every zone.",
                    "Bind the policy to specific interfaces or zones.")
            if p["logtraffic"] == "disable":
                add("medium", "NO_LOGGING", "Accept policy does not log traffic.",
                    "Set logtraffic to 'all' (or 'utm' at minimum) so allowed sessions are auditable.")
            if p["utm_status"] != "enable" or not p["profiles"]:
                add("medium", "NO_SECURITY_PROFILES", "No security profiles (AV, IPS, web filter, app control) applied.",
                    "Apply security profiles appropriate to the traffic, especially for internet-bound or inbound flows.")
            elif "ssl-ssh-profile" not in p["profiles"]:
                add("low", "NO_SSL_INSPECTION_PROFILE", "Security profiles are set but no SSL/SSH inspection profile.",
                    "Set an SSL/SSH inspection profile (certificate-inspection at minimum).")
        if not p["name"]:
            add("info", "UNNAMED", "Policy has no name.", "Give the policy a descriptive name.")
        if not p["comments"]:
            add("info", "NO_COMMENT", "Policy has no comment documenting its purpose or owner.",
                "Add a comment with the business owner, ticket and review date.")
        c = (counters or {}).get(pid) if counters is not None else None
        if counters is not None and c is not None:
            hits, last = c.get("hit_count"), c.get("last_used")
            if hits == 0:
                add("low", "NEVER_HIT", "Policy has zero hits since its counters were last reset (reboot or manual reset).",
                    "Confirm with the owner and monitor longer before removing it.")
            elif last and last > 0 and now - last > unused_days * 86400:
                days = int((now - last) // 86400)
                add("low", "STALE", f"Last matched {days} days ago (threshold {unused_days}).",
                    "Confirm with the owner whether the flow is still needed.")
    return findings


# ----- traffic logs -----------------------------------------------------------------------------------------------
PROTO_NAMES = {1: "icmp", 6: "tcp", 17: "udp", 47: "gre", 50: "esp", 58: "icmp6", 132: "sctp"}
SAMPLE_FIELDS = ("date", "time", "srcip", "dstip", "dstport", "proto", "service", "app", "hostname", "action",
                 "sentbyte", "rcvdbyte", "policyid")


def _seen(r: dict) -> str | None:
    if r.get("date") and r.get("time"):
        return f"{r['date']} {r['time']}"
    return str(r["eventtime"]) if r.get("eventtime") is not None else None


_REL_TIME = re.compile(r"^(\d{1,6})\s*([smhdw])$", re.I)
_UNIT_S = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def parse_time(value: str | int, now: float | None = None) -> int:
    """Epoch seconds from a relative age ("90m", "6h", "2d", "1w": that long before now), epoch seconds, or an ISO
    8601 date/time ("2026-12-01", "2026-12-01T18:30", "2026-12-01 18:30+05:30"). An ISO value without an offset is
    read in the local time zone of the machine running the server. Raises ValueError otherwise."""
    if isinstance(value, bool):
        raise ValueError("expected a time, not a boolean")
    if isinstance(value, (int, float)):
        return int(value)
    s = str(value).strip()
    if not s:
        raise ValueError("empty time")
    m = _REL_TIME.match(s)
    if m:
        return int((time.time() if now is None else now) - int(m.group(1)) * _UNIT_S[m.group(2).lower()])
    if s.isdigit():
        return int(s)
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError(f"unrecognised time {value!r}: use e.g. 6h, 2d, 2026-12-01T18:30 or epoch seconds") from None
    return int(dt.timestamp())  # naive datetimes are local time


def iso_local(epoch: float | None) -> str | None:
    return None if epoch is None else datetime.fromtimestamp(epoch).astimezone().isoformat(timespec="seconds")


def record_epoch(r: dict) -> float | None:
    """Epoch seconds of a log record: `_metadata.timestamp` (ms) when present, else `eventtime` (s, ms, us or ns
    depending on the FortiOS build)."""
    meta = r.get("_metadata")
    ts = _int(meta.get("timestamp")) if isinstance(meta, dict) else None
    if ts is not None:
        return ts / 1000
    et = _int(r.get("eventtime"))
    if et is None:
        return None
    # any date after 1973 is >= 1e17 ns, 1e14 us, 1e11 ms; seconds stay below 1e11 until the year 5138
    for threshold, divisor in ((1e17, 1e9), (1e14, 1e6), (1e11, 1e3)):
        if et >= threshold:
            return et / divisor
    return float(et)


def summarize_traffic(records: list[dict], top: int = 50) -> dict:
    """Group traffic log records by destination (ip, hostname/SNI, port, protocol, service, app, action) with
    session and byte counts, so the destinations a policy really carries can be turned into narrow objects."""
    groups: dict[tuple, dict] = {}
    sources: set[str] = set()
    for r in records:
        if not isinstance(r, dict):
            continue
        proto = _int(r.get("proto"))
        key = (r.get("dstip"), r.get("hostname") or None, _int(r.get("dstport")),
               PROTO_NAMES.get(proto, str(proto) if proto is not None else None), r.get("service"), r.get("app"),
               r.get("action"))
        g = groups.get(key)
        if g is None:
            g = groups[key] = {"dstip": key[0], "hostname": key[1], "dstport": key[2], "proto": key[3],
                               "service": key[4], "app": key[5], "action": key[6], "sessions": 0, "sentbyte": 0,
                               "rcvdbyte": 0, "sources": set(), "first_seen": None, "last_seen": None}
        g["sessions"] += 1
        g["sentbyte"] += _int(r.get("sentbyte")) or 0
        g["rcvdbyte"] += _int(r.get("rcvdbyte")) or 0
        if r.get("srcip"):
            g["sources"].add(r["srcip"])
            sources.add(r["srcip"])
        seen = _seen(r)
        if seen:
            g["first_seen"] = min(filter(None, (g["first_seen"], seen)))
            g["last_seen"] = max(filter(None, (g["last_seen"], seen)))
    rows = sorted(groups.values(), key=lambda g: (-g["sessions"], -(g["sentbyte"] + g["rcvdbyte"])))
    for g in rows:
        g["distinct_sources"] = len(g.pop("sources"))
    ports = sorted({(g["proto"], g["dstport"]) for g in rows if g["dstport"] is not None},
                   key=lambda x: (str(x[0]), x[1]))
    return {
        "records": sum(g["sessions"] for g in rows),
        "distinct_destinations": len(rows),
        "distinct_sources": len(sources),
        "destination_ports": [f"{p}/{n}" for p, n in ports],
        "hostnames": sorted({g["hostname"] for g in rows if g["hostname"]}),
        "top_destinations": rows[:max(1, top)],
    }


def log_sample(records: list[dict], n: int = 20) -> list[dict]:
    return [{k: r.get(k) for k in SAMPLE_FIELDS if r.get(k) is not None} for r in records[:max(0, n)]
            if isinstance(r, dict)]


# ----- system configuration ---------------------------------------------------------------------------------------
def _check(out: list, check: str, severity: str, ok: bool | None, detail: str, fix: str) -> None:
    out.append({"check": check, "severity": severity,
                "status": "unknown" if ok is None else ("pass" if ok else "fail"), "detail": detail, "remediation": fix})


def _trusthosts(entry: dict) -> list[str]:
    hosts = [str(entry.get(f"trusthost{i}") or "").strip() for i in range(1, 11)]
    hosts += [str(entry.get(f"ip6-trusthost{i}") or "").strip() for i in range(1, 11)]
    for t in entry.get("trusthost") or []:  # api-user format: [{"ipv4-trusthost": "...", ...}]
        if isinstance(t, dict):
            hosts += [str(t.get("ipv4-trusthost") or "").strip(), str(t.get("ipv6-trusthost") or "").strip()]
    return [h for h in hosts if h not in OPEN_TRUSTHOST]


def _accounts_unavailable(kind: str, endpoint: str, accounts: list[dict] | None) -> str | None:
    """Why an account list can't be audited, or None when it can. A FortiGate always has at least one administrator,
    and the API token used for the audit belongs to an API user, so a readable list is never empty: an empty one means
    the token's access profile filtered the entries out, which must not be reported as a pass."""
    if accounts is None:
        return f"{endpoint} not readable by this API token's access profile"
    if not accounts:
        return (f"{endpoint} returned no {kind}; the token's access profile most likely hides them "
                f"(a FortiGate always has at least one)")
    return None


def audit_system(glob: dict, admins: list[dict] | None, password_policy: dict | None,
                 interfaces: list[dict] | None = None, api_users: list[dict] | None = None) -> list[dict]:
    """`admins` and `api_users` are None when the endpoint could not be read. None or an empty list makes the
    account checks 'unknown' instead of passing them."""
    out: list[dict] = []
    g = glob or {}

    sc = g.get("strong-crypto")
    _check(out, "STRONG_CRYPTO", "high", None if sc is None else sc == "enable", f"strong-crypto={sc}",
           "config system global / set strong-crypto enable")
    tls = g.get("admin-https-ssl-versions")
    weak = sorted(set(str(tls).split()) & WEAK_TLS) if tls is not None else []
    _check(out, "ADMIN_TLS_VERSIONS", "high", None if tls is None else not weak, f"admin-https-ssl-versions={tls}",
           "set admin-https-ssl-versions tlsv1-2 tlsv1-3")
    to = _int(g.get("admintimeout"))
    _check(out, "ADMIN_IDLE_TIMEOUT", "medium", None if to is None else to <= 15, f"admintimeout={to} minutes",
           "set admintimeout 15 (or less)")
    lt = _int(g.get("admin-lockout-threshold"))
    _check(out, "ADMIN_LOCKOUT", "medium", None if lt is None else 0 < lt <= 5, f"admin-lockout-threshold={lt}",
           "set admin-lockout-threshold 3 and admin-lockout-duration 900")
    redir = g.get("admin-https-redirect")
    _check(out, "ADMIN_HTTPS_REDIRECT", "low", None if redir is None else redir == "enable",
           f"admin-https-redirect={redir}", "set admin-https-redirect enable")
    telnet = g.get("admin-telnet")
    if telnet is not None:
        _check(out, "ADMIN_TELNET_DISABLED", "high", telnet == "disable", f"admin-telnet={telnet}", "set admin-telnet disable")
    banner = g.get("pre-login-banner")
    _check(out, "PRE_LOGIN_BANNER", "low", None if banner is None else banner == "enable", f"pre-login-banner={banner}",
           "set pre-login-banner enable (legal notice)")

    pp = password_policy or {}
    if pp:
        ml = _int(pp.get("minimum-length"))
        ok = pp.get("status") == "enable" and ml is not None and ml >= 12
        _check(out, "PASSWORD_POLICY", "medium", ok, f"status={pp.get('status')}, minimum-length={ml}",
               "config system password-policy / set status enable / set minimum-length 12")
    else:
        _check(out, "PASSWORD_POLICY", "medium", None, "password policy not readable", "Grant read access or check manually.")

    why = _accounts_unavailable("administrators", "system/admin", admins)
    if why:
        _check(out, "ADMIN_ACCOUNTS", "high", None,
               f"{why}: default 'admin' account, admin trusted hosts and admin MFA were not checked",
               "Give the API token's admin profile read access to System > Administrators, "
               "or review 'show system admin' manually.")
        _check(out, "DEFAULT_ADMIN_RENAMED", "medium", None, "administrator list unavailable",
               "Create a named super_admin account and delete or rename 'admin'.")
    else:
        names = [a.get("name") for a in admins]
        _check(out, "DEFAULT_ADMIN_RENAMED", "medium", "admin" not in names,
               "a local administrator named 'admin' exists" if "admin" in names else "no account named 'admin'",
               "Create a named super_admin account and delete or rename 'admin'.")
    for a in admins or []:
        n = a.get("name")
        _check(out, "ADMIN_TRUSTED_HOSTS", "high", bool(_trusthosts(a)), f"admin '{n}': "
               + ("trusted hosts restricted" if _trusthosts(a) else "can log in from any address"),
               f"config system admin / edit {n} / set trusthost1 <mgmt-subnet>")
        tf = a.get("two-factor")
        remote = a.get("remote-auth") == "enable"
        _check(out, "ADMIN_MFA", "high", None if tf is None else (tf != "disable" or remote),
               f"admin '{n}': two-factor={tf}" + (" (remote auth, MFA may be enforced upstream)" if remote else ""),
               f"config system admin / edit {n} / set two-factor fortitoken|email")
    why = _accounts_unavailable("API users", "system/api-user", api_users)
    if why:
        _check(out, "API_USER_ACCOUNTS", "medium", None, f"{why}: API-user trusted hosts were not checked",
               "Give the API token's admin profile read access to System > Administrators, "
               "or review 'show system api-user' manually.")
    for u in api_users or []:
        n = u.get("name")
        _check(out, "API_USER_TRUSTED_HOSTS", "high", bool(_trusthosts(u)),
               f"REST API user '{n}': " + ("trusted hosts restricted" if _trusthosts(u) else "usable from any address"),
               f"config system api-user / edit {n} / config trusthost")

    for i in interfaces or []:
        access = set(str(i.get("allowaccess") or "").split())
        n, role = i.get("name"), i.get("role")
        cleartext = sorted(access & {"http", "telnet"})
        if cleartext:
            _check(out, "INTERFACE_CLEARTEXT_ADMIN", "high", False, f"interface '{n}' allows {', '.join(cleartext)}",
                   f"config system interface / edit {n} / unselect allowaccess {' '.join(cleartext)}")
        mgmt = sorted(access & {"https", "ssh", "snmp", "fgfm"})
        if role == "wan" and mgmt:
            _check(out, "WAN_ADMIN_ACCESS", "critical" if {"https", "ssh"} & set(mgmt) else "high", False,
                   f"WAN interface '{n}' allows {', '.join(mgmt)}",
                   "Remove management access from WAN interfaces; manage over VPN or a dedicated management interface.")
    return out
