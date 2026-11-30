"""Regression tests for the security audit (run-2) high and medium findings: site scope, product scope, approval and
credential binding, and ingest / import availability. One test group per finding."""
import asyncio
import datetime as dt
import ssl
import struct
import time

import pytest

from app.access import vault
from app.db.models import (Alert, ConsoleServer, DeviceSshCredential, Incident, NmsDiagJob, NmsPlaybook, NmsPlaybookRun, Switch, SwitchNetwork,
                           TacServer, User)
from app.security import hash_password

from .test_api import PW, api, login  # noqa: F401  (api is a fixture)

NOW = dt.datetime.now(dt.timezone.utc)


async def _users(db, *rows):
    db.add_all([User(username=u, password_hash=hash_password(PW), role="analyst", **kw) for u, kw in rows])
    await db.commit()


async def _two_sites(db):
    db.add(SwitchNetwork(cidr="10.0.0.0/8", site="alpha"))
    a = Switch(name="dev-alpha", address="10.1.0.1", site="alpha")
    b = Switch(name="dev-beta", address="10.2.0.1", site="beta")
    db.add_all([a, b])
    await db.commit()
    return a, b


# ------------------------------------------------------------------ console servers: site scope + vault authority (high)
async def test_console_servers_respect_site_scope_and_credential_authority(api, db):  # noqa: F811
    _, b = await _two_sites(db)
    cred = DeviceSshCredential(name="beta-admin", username="betaadmin", kind="ssh", secret_ciphertext=vault.seal("ssh", {"password": "dummy"}))
    db.add(cred)
    await db.commit()
    srv = ConsoleServer(name="cons-beta", address="10.2.0.9", kind="opengear", method="ssh", credential_id=cred.id, site="beta", ssh_host_key="AAAA")
    db.add(srv)
    await db.commit()
    await _users(db, ("sadm_a", {"products": ["nms"], "nms_roles": ["site_admin"], "sites": ["alpha"]}))
    h = await login(api, "sadm_a")
    body = {"name": "cons-beta", "address": "10.2.0.99", "kind": "opengear", "method": "ssh", "credential_id": cred.id, "site": "beta"}
    assert (await api.put(f"/api/nms/access/console-servers/{srv.id}", json=body, headers=h)).status_code == 404
    assert (await api.delete(f"/api/nms/access/console-servers/{srv.id}", headers=h)).status_code == 404
    rogue = {**body, "name": "cons-alpha-x", "address": "10.1.0.88", "site": "alpha"}
    assert (await api.post("/api/nms/access/console-servers", json=rogue, headers=h)).status_code == 403   # vault credential needs credential.manage
    assert (await api.post("/api/nms/access/console-servers", json={**rogue, "site": "beta"}, headers=h)).status_code == 403
    ok = await api.post("/api/nms/access/console-servers", json={**rogue, "credential_id": None}, headers=h)
    assert ok.status_code == 201
    assert (await api.post(f"/api/nms/access/console-servers/{ok.json()['id']}/ports", json={"port": 1, "switch_id": b.id}, headers=h)).status_code == 422
    await db.refresh(srv)
    assert srv.address == "10.2.0.9" and srv.ssh_host_key == "AAAA"


# ------------------------------------------------------------------ diagnostics jobs: site scope
async def test_diagnostics_jobs_are_site_scoped(api, db):  # noqa: F811
    _, b = await _two_sites(db)
    j = NmsDiagJob(username="ops_b", device_ids=[b.id], kind="single", status="done")
    db.add(j)
    await db.commit()
    await _users(db, ("sadm_a", {"products": ["nms"], "nms_roles": ["site_admin"], "sites": ["alpha"]}),
                 ("nmsadm", {"products": ["nms"], "nms_roles": ["nms_admin"]}))
    h = await login(api, "sadm_a")
    assert (await api.get("/api/nms/access/jobs", headers=h)).json()["items"] == []
    for path in (f"/api/nms/access/jobs/{j.id}", f"/api/nms/access/jobs/{j.id}/export"):
        assert (await api.get(path, headers=h)).status_code == 404
    assert (await api.post(f"/api/nms/access/jobs/{j.id}/cancel", headers=h)).status_code == 404
    await login(api, "nmsadm")                                   # unscoped auditor still sees it
    assert (await api.get(f"/api/nms/access/jobs/{j.id}")).status_code == 200


# ------------------------------------------------------------------ playbook runs: site scope on approve / cancel / read
async def test_playbook_runs_are_site_scoped(api, db):  # noqa: F811
    _, b = await _two_sites(db)
    pb = NmsPlaybook(name="pb", content="- hosts: all\n  tasks: []\n", sha256="x" * 64)
    db.add(pb)
    await db.commit()
    run = NmsPlaybookRun(playbook_id=pb.id, playbook_sha256=pb.sha256, requested_by="eng_b", device_ids=[b.id], mode="run", status="pending_approval")
    db.add(run)
    await db.commit()
    await _users(db, ("sadm_a", {"products": ["nms"], "nms_roles": ["site_admin"], "sites": ["alpha"]}))
    h = await login(api, "sadm_a")
    assert (await api.post(f"/api/nms/access/playbooks/runs/{run.id}/approve", json={"comment": ""}, headers=h)).status_code == 404
    assert (await api.post(f"/api/nms/access/playbooks/runs/{run.id}/cancel", json={"comment": ""}, headers=h)).status_code == 404
    assert (await api.get(f"/api/nms/access/playbooks/runs/{run.id}", headers=h)).status_code == 404
    assert (await api.get("/api/nms/access/playbooks/runs", headers=h)).json()["items"] == []
    await db.refresh(run)
    assert run.status == "pending_approval" and not run.approved_by


# ------------------------------------------------------------------ traffic detections by id: site scope, rule-wide suppression
def _alert(rule, sites, **kw):
    return Alert(rule_key=rule, name=rule, severity="medium", group_key=f"{rule}:{sites}", first_seen=NOW, last_seen=NOW, sites=sites, **kw)


async def test_traffic_detections_by_id_are_site_scoped(api, db):  # noqa: F811
    beta, alpha = _alert("traffic_port_scan", ["beta"], src_ip="10.9.9.9"), _alert("traffic_port_scan", ["alpha"], src_ip="10.1.1.1")
    db.add_all([beta, alpha])
    await db.commit()
    await _users(db, ("ro_a", {"products": ["nms"], "nms_roles": ["read_only"], "sites": ["alpha"]}),
                 ("eng_a", {"products": ["nms"], "nms_roles": ["network_engineer"], "sites": ["alpha"]}))
    h = await login(api, "ro_a")
    assert (await api.get(f"/api/nms/traffic/detections/{beta.id}", headers=h)).status_code == 404
    assert (await api.patch(f"/api/nms/traffic/detections/{beta.id}", json={"status": "resolved"}, headers=h)).status_code == 404
    assert (await api.get(f"/api/nms/traffic/detections/{alpha.id}", headers=h)).status_code == 200
    h = await login(api, "eng_a")
    assert (await api.post(f"/api/nms/traffic/detections/{beta.id}/suppress", json={"scope": "group"}, headers=h)).status_code == 404
    assert (await api.post(f"/api/nms/traffic/detections/{alpha.id}/suppress", json={"scope": "rule"}, headers=h)).status_code == 403
    assert (await api.post(f"/api/nms/traffic/detections/{alpha.id}/suppress", json={"scope": "group"}, headers=h)).status_code == 200
    await db.refresh(beta)
    assert beta.status != "resolved"


# ------------------------------------------------------------------ alert brief / AI explain: per-alert product scope
async def test_alert_brief_applies_product_scope(api, db):  # noqa: F811
    grid, nms = _alert("port_scan", [], explanation="GRID-EXPL"), _alert("switch_port_down", [], explanation="NMS-EXPL")
    db.add_all([grid, nms])
    await db.commit()
    await _users(db, ("nmsonly", {"products": ["nms"]}), ("noprod", {"products": []}), ("gridonly", {"products": ["grid"]}))
    for u in ("nmsonly", "noprod"):
        await login(api, u)
        assert (await api.get(f"/api/alerts/{grid.id}/brief")).status_code == 404
    h = await login(api, "gridonly")
    assert (await api.get(f"/api/alerts/{nms.id}/brief")).status_code == 404
    assert (await api.post(f"/api/ai/alerts/{nms.id}/explain", headers=h)).status_code == 404
    r = await api.get(f"/api/alerts/{grid.id}/brief")
    assert r.status_code == 200 and all(x["name"] != "switch_port_down" for x in r.json()["related_alerts"])


# ------------------------------------------------------------------ WAN incidents are not reachable through Grid routes without NMS
async def test_wan_incidents_need_nms_on_grid_routes(api, db):  # noqa: F811
    wan = Incident(title="WAN-INC", entity_type="isp", entity="isp1", category="wan", status="open")
    db.add(wan)
    await db.commit()
    await _users(db, ("gridonly", {"products": ["grid"]}))
    h = await login(api, "gridonly")
    assert (await api.get("/api/incidents?category=wan")).status_code == 403
    assert (await api.get(f"/api/incidents/{wan.id}")).status_code == 404
    assert (await api.patch(f"/api/incidents/{wan.id}", json={"status": "closed"}, headers=h)).status_code == 404
    assert (await api.post(f"/api/incidents/{wan.id}/comments", json={"body": "x"}, headers=h)).status_code == 404
    assert (await api.post(f"/api/ai/incidents/{wan.id}/summary", headers=h)).status_code == 404
    await db.refresh(wan)
    assert wan.status == "open"
    await login(api, "analyst1")                                  # grid + nms keeps access
    assert (await api.get(f"/api/incidents/{wan.id}")).status_code == 200


# ------------------------------------------------------------------ TACACS+: LDAP bind password and the deploy approval gate
async def test_ldap_bind_password_does_not_follow_a_host_change(api):  # noqa: F811
    h = await login(api, "admin1")
    src = {"name": "ad", "kind": "ad", "hosts": ["ldaps://dc1.example.net:636"], "base": "dc=example,dc=net", "bind_dn": "cn=svc,dc=example,dc=net",
           "bind_password": "dummy-bind-pw"}
    r = await api.post("/api/tacacs/identity-sources", json=src, headers=h)
    assert r.status_code in (200, 201), r.text
    xid = r.json()["id"]
    moved = {k: v for k, v in src.items() if k != "bind_password"} | {"hosts": ["ldaps://dc9.attacker.example:636"]}
    r = await api.put(f"/api/tacacs/identity-sources/{xid}", json=moved, headers=h)
    assert r.status_code == 422 and "re-enter the bind password" in r.text
    assert (await api.put(f"/api/tacacs/identity-sources/{xid}", json={**moved, "bind_password": "new-pw"}, headers=h)).status_code == 200
    unchanged = {**moved, "name": "ad2"}
    assert (await api.put(f"/api/tacacs/identity-sources/{xid}", json=unchanged, headers=h)).status_code == 200


async def test_tacacs_requester_roles_cannot_remove_deploy_approval(api, db):  # noqa: F811
    db.add(TacServer(name="tac-live", kind="managed", management_address="tacacs", environment="production", agent={}, ingestion={}))
    await db.commit()
    await _users(db, ("dual", {"products": ["nms"], "tacacs_roles": ["policy_admin", "operator"]}))
    h = await login(api, "dual")
    assert (await api.put("/api/tacacs/settings", json={"require_approval": False}, headers=h)).status_code == 403
    sid = (await api.get("/api/tacacs/servers")).json()["items"][0]["id"]
    body = {"name": "tac-live", "kind": "managed", "management_address": "tacacs", "environment": "lab"}
    assert (await api.put(f"/api/tacacs/servers/{sid}", json=body, headers=h)).status_code == 403
    h = await login(api, "admin1")                                  # an administrator still can
    assert (await api.put("/api/tacacs/settings", json={"require_approval": False}, headers=h)).status_code == 200


# ------------------------------------------------------------------ RESTCONF: the pin is enforced on every TLS connection
def _cert(tmp_path, name):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    cert = (x509.CertificateBuilder().subject_name(subj).issuer_name(subj).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(NOW - dt.timedelta(days=1)).not_valid_after(NOW + dt.timedelta(days=1)).sign(key, hashes.SHA256()))
    c, k = tmp_path / f"{name}.crt", tmp_path / f"{name}.key"
    c.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    k.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    from app.access.netconf import cert_fingerprint
    return str(c), str(k), cert_fingerprint(cert.public_bytes(serialization.Encoding.DER))


async def test_restconf_pin_checked_on_every_connection(tmp_path):
    from app.access.gateway import AccessError
    from app.access.netconf import restconf
    pinned, other = _cert(tmp_path, "device"), _cert(tmp_path, "attacker")
    seen = []

    def ctx(c):
        x = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        x.load_cert_chain(c[0], c[1])
        return x
    ctxs = [ctx(pinned), ctx(other)]

    async def handle(reader, writer):
        req = await reader.readuntil(b"\r\n\r\n")
        seen.append(req)
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{}")
        await writer.drain()
        writer.close()

    # connection 1 presents the pinned certificate and closes after the probe; connection 2 presents another one
    conn = {"n": 0}

    async def accept(reader, writer):
        await handle(reader, writer)

    def sni(sock, name, _ctx):
        sock.context = ctxs[min(conn["n"], 1)]
        conn["n"] += 1
    base = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    base.load_cert_chain(pinned[0], pinned[1])
    base.sni_callback = sni
    srv = await asyncio.start_server(accept, "127.0.0.1", 0, ssl=base)
    port = srv.sockets[0].getsockname()[1]

    class T:
        host, switch = "127.0.0.1", None
    T.port = port
    try:
        with pytest.raises(AccessError) as e:
            await restconf(T, {"password": "DUMMY-PW"}, "dummy", "interfaces", pinned=pinned[2], timeout=5)
        assert e.value.status == 409
        assert not any(b"Authorization" in r for r in seen)          # no credential reached the other certificate
        conn["n"] = 0
        seen.clear()
        ctxs[1] = ctx(pinned)                                        # same certificate on reconnect: works
        res, fp = await restconf(T, {"password": "DUMMY-PW"}, "dummy", "interfaces", pinned=pinned[2], timeout=5)
        assert res["status"] == "ok" and fp == pinned[2]
    finally:
        srv.close()
        await srv.wait_closed()


# ------------------------------------------------------------------ flows, syslog, regex: ingest availability
def test_flow_zero_length_template_terminates():
    from app.flows.decode import Templates, decode
    hdr = struct.pack("!HHIIII", 9, 2, 0, int(time.time()), 1, 0)
    tpl = struct.pack("!HH", 0, 12) + struct.pack("!HHHH", 256, 1, 8, 0)
    data = struct.pack("!HH", 256, 12) + b"\x00" * 8
    t = time.perf_counter()
    decode(hdr + tpl + data, "192.0.2.20", Templates())
    assert time.perf_counter() - t < 1


def test_syslog_poison_line_does_not_escape_the_parser(clean_ch):
    from app.ingest.normalize import _int, parse_event_time
    from app.ingest.pipeline import DeviceRegistry, EventSink
    from app.syslog_server import InlineSink
    assert _int("inf") is None and parse_event_time({"eventtime": "²"})[1] is False and parse_event_time({"eventtime": "9" * 5000})[1] is False
    r = DeviceRegistry()
    r.load([{"id": 1, "name": "fw-dummy", "site": "Lab", "serial": "FGTDUMMY0001", "host": "192.0.2.10"}])
    sink = EventSink(clean_ch, r)
    line = ('date=2026-11-26 time=10:00:00 devname="fw-dummy" devid="FGTDUMMY0001" logid="0000000013" type="traffic" subtype="forward" '
            'srcip=10.0.0.1 srcport=inf dstip=10.0.0.2 dstport=443 proto=6 action="accept" eventtime=²')
    InlineSink(sink).submit(f"192.0.2.10 {line}".encode(), None)   # must not raise


def test_syslog_regexes_are_linear_before_attribution():
    from app.ingest import panos, parser
    t = time.perf_counter()
    panos.detect("1" * 65000 + ",2026/01/01 00:00:00,")
    try:
        parser.parse_kv("type=x " + "a" * 65000)
    except parser.ParseError:
        pass
    assert time.perf_counter() - t < 1


# ------------------------------------------------------------------ Sigma import: wildcard backtracking and YAML aliases
def test_sigma_wildcard_condition_is_linear():
    from app.sigma import SigmaError, convert
    t = time.perf_counter()
    with pytest.raises(SigmaError):
        convert("detection:\n  " + "a" * 60 + ":\n    msg: x\n  condition: 1 of " + "a*" * 30 + "b\n")
    assert time.perf_counter() - t < 1
    out = convert("title: t\nlogsource: {product: fortigate}\ndetection:\n  sel1:\n    msg: a\n  sel2:\n    msg: b\n  filter:\n    msg: c\n"
                  "  condition: 1 of sel* and not filter\n")
    assert '"a"' in out["query"] and '"b"' in out["query"]


def test_sigma_rejects_yaml_aliases():
    from app.sigma import SigmaError, convert
    y = "a: &a [x, x, x]\nb: &b [*a, *a, *a]\ndetection:\n  sel:\n    msg: *b\n  condition: sel\n"
    with pytest.raises(SigmaError, match="aliases"):
        convert(y)
    with pytest.raises(SigmaError):
        convert("detection:\n  sel:\n    msg: [[x, y]]\n  condition: sel\n")
