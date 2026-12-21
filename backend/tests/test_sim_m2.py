"""Sentinel SIM M2-M8: interfaces from templates, IPAM (VRF uniqueness, hierarchy, utilisation, allocation), VLANs,
cables, racks (placement and overlaps), power, circuits, discovery from NMS data with the reconciliation workflow
(nothing applied without approval, rejections remembered), topology link classes, reports, CSV import, IP resolve,
RBAC and site scope."""
from sqlalchemy import select

from app.db.models import SimChange, SimInterface, SimReconChange, Switch, SwitchInterface, SwitchMac, SwitchNeighbor, SwitchVlan, User
from app.security import hash_password
from app.sim import ipam as I
from app.sim import rbac

from .test_api import PW, api, login  # noqa: F401
from .test_iac import As
from .test_sim import sim  # noqa: F401


async def _setup(api):  # noqa: F811
    c = As(api, await login(api, "admin1"))
    site = (await c.post("/api/sim/sites", json={"name": "HQ"})).json()
    site2 = (await c.post("/api/sim/sites", json={"name": "Branch-1"})).json()
    mf = (await c.post("/api/sim/manufacturers", json={"name": "Acme Networks"})).json()
    dt = (await c.post("/api/sim/device-types", json={"manufacturer_id": mf["id"], "model": "AX-48", "u_height": 1})).json()
    r = await c.post(f"/api/sim/device-types/{dt['id']}/components", json={"kind": "interface", "names": ["ge-0/0/[1-4]"], "type": "1000base-t"})
    assert r.status_code in (200, 201), r.text
    await c.post(f"/api/sim/device-types/{dt['id']}/components", json={"kind": "interface", "names": ["vlan10"]})
    await c.post(f"/api/sim/device-types/{dt['id']}/components", json={"kind": "power_port", "names": ["PSU1"]})
    roles = (await c.get("/api/sim/device-roles")).json()["items"]
    core = next(x for x in roles if x["category"] == "core_switch")
    return c, site, site2, dt, core


async def _dev(c, name, site, dt, role, **kw):
    r = await c.post("/api/sim/devices", json={"name": name, "site_id": site["id"], "device_type_id": dt["id"], "role_id": role["id"], **kw})
    assert r.status_code == 201, r.text
    return r.json()


def test_ipam_arithmetic():
    net = I.parse_prefix("10.0.0.0/24")
    assert I.usable(net) == 254 and I.usable(net, is_pool=True) == 256 and I.usable(I.parse_prefix("10.0.0.0/31")) == 2
    try:
        I.parse_prefix("10.0.0.5/24")
        raise AssertionError
    except ValueError as e:
        assert "10.0.0.0/24" in str(e)
    pool = [(1, I.parse_prefix("10.0.0.0/16")), (2, I.parse_prefix("10.0.1.0/24")), (3, I.parse_prefix("10.0.1.0/26")), (4, I.parse_prefix("10.0.2.0/24"))]
    assert [i for i, _ in I.children(pool[0][1], pool)] == [2, 4]          # direct children only
    assert I.parent_of(pool[2][1], pool)[0] == 2 and I.depth_of(pool[2][1], pool) == 2
    assert str(I.first_available_prefix(pool[0][1], [pool[1][1], pool[3][1]], 24)) == "10.0.0.0/24"
    assert str(I.first_available_prefix(I.parse_prefix("10.0.0.0/24"), [I.parse_prefix("10.0.0.0/25")], 25)) == "10.0.0.128/25"
    assert I.first_available_ip(I.parse_prefix("10.0.0.0/29"), ["10.0.0.1", "10.0.0.2"], limit=2) == ["10.0.0.3", "10.0.0.4"]
    assert I.first_available_ip(I.parse_prefix("10.0.0.0/30"), ["10.0.0.1", "10.0.0.2"]) == []
    u = I.utilisation(I.parse_prefix("10.0.0.0/24"), [], ["10.0.0.1", "10.0.0.2", "10.9.9.9"], container=False)
    assert u == {"used": 2, "size": 254, "percent": 0.8}
    assert I.utilisation(pool[0][1], [pool[1][1], pool[3][1]], [], container=True)["used"] == 512
    v6 = I.parse_prefix("2001:db8::/64")
    assert I.first_available_ip(v6, [], limit=1) == ["2001:db8::1"]


def test_new_permissions_in_roles():
    eng = rbac.permissions_of(User(role="analyst", products=["sim"], sim_roles=["network_engineer"]))
    assert {"sim.ipam.manage", "sim.reconcile.approve", "sim.discovery.run"} <= eng and "sim.discovery.manage" not in eng
    adm = rbac.permissions_of(User(role="analyst", products=["sim"], sim_roles=["network_admin"]))
    assert "sim.discovery.manage" in adm and "sim.settings.manage" not in adm
    op = rbac.permissions_of(User(role="analyst", products=["sim"], sim_roles=["network_operator"]))
    assert "sim.discovery.run" in op and "sim.reconcile.approve" not in op and "sim.ipam.manage" not in op


async def test_interfaces_from_templates_vlans_and_cables(sim, db):  # noqa: F811
    c, site, site2, dt, core = await _setup(sim)
    a = await _dev(c, "core-a", site, dt, core)
    b = await _dev(c, "core-b", site, dt, core)
    ifs = (await c.get("/api/sim/interfaces", params={"device_id": a["id"]})).json()["items"]
    assert [i["name"] for i in ifs] == ["ge-0/0/1", "ge-0/0/2", "ge-0/0/3", "ge-0/0/4", "vlan10"]     # natural order
    assert {i["kind"] for i in ifs} == {"physical", "virtual"} and all(i["source"] == "template" for i in ifs)
    ports = (await c.get("/api/sim/ports", params={"device_id": a["id"]})).json()["items"]
    assert [p["name"] for p in ports] == ["PSU1"]
    # sync adds only what is missing
    assert (await c.post(f"/api/sim/devices/{a['id']}/components/sync")).json() == {"interfaces": 0, "ports": 0}
    # VLANs: unique per site, group range, site availability
    v10 = (await c.post("/api/sim/vlans", json={"vid": 10, "name": "users", "site_id": site["id"]})).json()
    assert (await c.post("/api/sim/vlans", json={"vid": 10, "name": "again", "site_id": site["id"]})).status_code == 409
    assert (await c.post("/api/sim/vlans", json={"vid": 10, "name": "branch", "site_id": site2["id"]})).status_code == 201
    g = (await c.post("/api/sim/vlan-groups", json={"name": "Voice", "min_vid": 100, "max_vid": 199})).json()
    assert (await c.post("/api/sim/vlans", json={"vid": 50, "group_id": g["id"]})).status_code == 422
    v20 = (await c.post("/api/sim/vlans", json={"vid": 20, "name": "global"})).json()
    other = (await c.post("/api/sim/vlans", json={"vid": 30, "site_id": site2["id"]})).json()
    i1, i2, i3 = ifs[0], ifs[1], ifs[2]
    r = await c.put(f"/api/sim/interfaces/{i1['id']}", json={"mode": "tagged", "untagged_vlan_id": v10["id"], "tagged_vlans": [v20["id"]],
                                                              "version": i1["version"]})
    assert r.status_code == 200, r.text
    assert r.json()["untagged_vlan"]["vid"] == 10 and [t["vid"] for t in r.json()["tagged"]] == [20]
    assert (await c.put(f"/api/sim/interfaces/{i2['id']}", json={"mode": "access", "untagged_vlan_id": other["id"]})).status_code == 422
    assert (await c.delete(f"/api/sim/vlans/{v10['id']}")).status_code == 409          # in use
    # cables: two physical interfaces, each cabled once, never a virtual one
    bifs = (await c.get("/api/sim/interfaces", params={"device_id": b["id"]})).json()["items"]
    cab = await c.post("/api/sim/cables", json={"a_interface_id": i1["id"], "b_interface_id": bifs[0]["id"], "type": "cat6", "label": "C-001"})
    assert cab.status_code == 201, cab.text
    assert (await c.post("/api/sim/cables", json={"a_interface_id": i1["id"], "b_interface_id": bifs[1]["id"]})).status_code == 409
    assert (await c.post("/api/sim/cables", json={"a_interface_id": i3["id"], "b_interface_id": ifs[4]["id"]})).status_code == 422
    assert (await c.post("/api/sim/cables", json={"a_interface_id": i3["id"], "b_interface_id": bifs[1]["id"], "type": "rope"})).status_code == 422
    got = (await c.get("/api/sim/interfaces", params={"device_id": a["id"], "cabled": True})).json()["items"]
    assert len(got) == 1 and got[0]["cable"]["peer"]["device"] == "core-b"
    assert (await c.delete(f"/api/sim/interfaces/{i1['id']}")).status_code == 409        # cabled: remove the cable first
    assert (await c.get("/api/sim/cables", params={"device_id": b["id"]})).json()["total"] == 1
    hist = (await db.execute(select(SimChange).where(SimChange.object_type == "cable"))).scalars().all()
    assert hist and hist[0].action == "create"


async def test_prefixes_and_addresses(sim, db):  # noqa: F811
    c, site, site2, dt, core = await _setup(sim)
    d = await _dev(c, "r1", site, dt, core)
    ifs = (await c.get("/api/sim/interfaces", params={"device_id": d["id"]})).json()["items"]
    top = (await c.post("/api/sim/prefixes", json={"prefix": "10.20.0.0/16", "status": "container"})).json()
    assert (await c.post("/api/sim/prefixes", json={"prefix": "10.20.0.0/16"})).status_code == 409        # global table is unique
    assert (await c.post("/api/sim/prefixes", json={"prefix": "10.20.0.5/24"})).status_code == 422
    vrf = (await c.post("/api/sim/vrfs", json={"name": "LAB", "enforce_unique": False})).json()
    assert (await c.post("/api/sim/prefixes", json={"prefix": "10.20.0.0/16", "vrf_id": vrf["id"]})).status_code == 201
    assert (await c.post("/api/sim/prefixes", json={"prefix": "10.20.0.0/16", "vrf_id": vrf["id"]})).status_code == 201    # not enforced
    r = await c.post(f"/api/sim/prefixes/{top['id']}/allocate-prefix", json={"prefix_length": 24, "site_id": site["id"]})
    assert r.status_code == 201 and r.json()["prefix"] == "10.20.0.0/24"
    sub = r.json()
    assert (await c.post(f"/api/sim/prefixes/{top['id']}/allocate-prefix", json={"prefix_length": 24})).json()["prefix"] == "10.20.1.0/24"
    a1 = await c.post(f"/api/sim/prefixes/{sub['id']}/allocate-ip", json={"interface_id": ifs[0]["id"]})
    assert a1.status_code == 201 and a1.json()["address"] == "10.20.0.1/24" and a1.json()["interface"]["device"] == "r1"
    assert (await c.post(f"/api/sim/prefixes/{top['id']}/allocate-ip", json={})).status_code == 422        # container
    assert (await c.post("/api/sim/ip-addresses", json={"address": "10.20.0.1/24"})).status_code == 409
    assert (await c.post("/api/sim/ip-addresses", json={"address": "10.20.0.1/24", "role": "vip"})).status_code == 201    # shared role
    assert (await c.post("/api/sim/ip-addresses", json={"address": "nonsense"})).status_code == 422
    lst = (await c.get("/api/sim/prefixes", params={"vrf_id": "null"})).json()["items"]
    assert [p["prefix"] for p in lst] == ["10.20.0.0/16", "10.20.0.0/24", "10.20.1.0/24"] and [p["depth"] for p in lst] == [0, 1, 1]
    assert lst[0]["utilisation"]["used"] == 512 and lst[1]["utilisation"]["used"] == 1
    det = (await c.get(f"/api/sim/prefixes/{sub['id']}")).json()
    assert det["parent"] == "10.20.0.0/16" and det["next_ips"][0] == "10.20.0.2"
    hit = {p["prefix"] for p in (await c.get("/api/sim/prefixes", params={"q": "10.20.1.7"})).json()["items"]}
    assert "10.20.1.0/24" in hit and "10.20.0.0/16" in hit and "10.20.0.0/24" not in hit
    ips = (await c.get("/api/sim/ip-addresses", params={"prefix_id": sub["id"]})).json()
    assert ips["total"] == 2 and ips["items"][0]["prefix"]["prefix"] == "10.20.0.0/24"
    res = (await c.get("/api/sim/ipam/resolve", params={"ip": "10.20.0.1"})).json()
    assert res["documented"] and res["addresses"][0]["site"]["name"] == "HQ" and [p["prefix"] for p in res["prefixes"]][:2] == ["10.20.0.0/24", "10.20.0.0/16"]
    assert (await c.get("/api/sim/ipam/resolve", params={"ip": "192.0.2.1"})).json()["documented"] is False
    assert (await c.delete(f"/api/sim/vrfs/{vrf['id']}")).status_code == 409
    summ = (await c.get("/api/sim/ipam/summary")).json()
    assert summ["counts"]["prefixes"] == 5 and summ["counts"]["ip_addresses"] == 2


async def test_racks_power_and_circuits(sim, db):  # noqa: F811
    c, site, site2, dt, core = await _setup(sim)
    big = (await c.post("/api/sim/device-types", json={"manufacturer_id": dt["manufacturer_id"], "model": "AX-9000", "u_height": 4})).json()
    rack = (await c.post("/api/sim/racks", json={"name": "R01", "site_id": site["id"], "u_height": 10})).json()
    far = (await c.post("/api/sim/racks", json={"name": "R01", "site_id": site2["id"]})).json()
    a = await _dev(c, "a", site, dt, core, rack_id=rack["id"], rack_position=1, rack_face="front")
    assert (await c.post("/api/sim/devices", json={"name": "b", "site_id": site["id"], "device_type_id": big["id"], "role_id": core["id"],
                                                   "rack_id": rack["id"], "rack_position": 1})).status_code == 409          # overlaps a
    assert (await c.post("/api/sim/devices", json={"name": "b", "site_id": site["id"], "device_type_id": big["id"], "role_id": core["id"],
                                                   "rack_id": rack["id"], "rack_position": 8})).status_code == 422          # does not fit
    assert (await c.post("/api/sim/devices", json={"name": "b", "site_id": site["id"], "device_type_id": big["id"], "role_id": core["id"],
                                                   "rack_id": far["id"], "rack_position": 2})).status_code == 422           # other site
    b = await _dev(c, "b", site, big, core, rack_id=rack["id"], rack_position=2)
    el = (await c.get(f"/api/sim/racks/{rack['id']}/elevation")).json()
    assert [(x["name"], x["position"], x["u_height"]) for x in el["devices"]] == [("a", 1, 1), ("b", 2, 4)]
    assert el["rack"]["used_units"] == 5 and el["rack"]["utilisation"] == 50.0
    assert (await c.put(f"/api/sim/racks/{rack['id']}", json={"u_height": 4})).status_code == 422                       # devices up to U5
    assert (await c.delete(f"/api/sim/racks/{rack['id']}")).status_code == 409
    moved = (await c.put(f"/api/sim/devices/{b['id']}", json={"site_id": site2["id"], "version": b["version"]})).json()
    assert moved["rack_id"] is None and moved["site"] == "Branch-1"                                                     # site change clears the rack
    # power: feed capacity and allocated draw
    panel = (await c.post("/api/sim/power-panels", json={"site_id": site["id"], "name": "PP-1"})).json()
    feed = (await c.post("/api/sim/power-feeds", json={"panel_id": panel["id"], "name": "A", "rack_id": rack["id"], "voltage": 230,
                                                      "amperage": 16, "max_utilization": 80})).json()
    assert feed["available_w"] == 2944
    psu = (await c.get("/api/sim/ports", params={"device_id": a["id"]})).json()["items"][0]
    r = await c.put(f"/api/sim/ports/{psu['id']}", json={"allocated_draw": 368, "power_feed_id": feed["id"]})
    assert r.status_code == 200, r.text
    assert (await c.get(f"/api/sim/power-feeds/{feed['id']}")).json()["utilisation"] == 12.5
    assert (await c.get(f"/api/sim/racks/{rack['id']}")).json()["power"] == {"available_w": 2944, "allocated_w": 368, "percent": 12.5}
    # circuits
    prov = (await c.post("/api/sim/providers", json={"name": "Carrier One", "portal_url": "https://portal.example"})).json()
    assert (await c.post("/api/sim/providers", json={"name": "Bad", "portal_url": "javascript:alert(1)"})).status_code == 422
    circ = (await c.post("/api/sim/circuits", json={"cid": "C-778", "provider_id": prov["id"], "type": "Internet", "commit_rate_kbps": 500000})).json()
    assert (await c.post("/api/sim/circuits", json={"cid": "C-778", "provider_id": prov["id"]})).status_code == 409
    term = (await c.post("/api/sim/circuit-terminations", json={"circuit_id": circ["id"], "term_side": "A", "site_id": site["id"]})).json()
    ifa = (await c.get("/api/sim/interfaces", params={"device_id": a["id"]})).json()["items"][3]
    assert (await c.post("/api/sim/cables", json={"a_interface_id": ifa["id"], "b_termination_id": term["id"]})).status_code == 201
    got = (await c.get(f"/api/sim/circuits/{circ['id']}")).json()
    assert got["provider"] == "Carrier One" and got["terminations"][0]["connected_to"]["device"] == "a"
    assert (await c.delete(f"/api/sim/providers/{prov['id']}")).status_code == 409
    topo = (await c.get("/api/sim/topology", params={"site_id": site["id"]})).json()
    assert any(n["id"] == f"c{circ['id']}" for n in topo["nodes"]) and topo["counts"]["documented"] == 1


async def _nms_fixture(db, sim_a, sim_b):
    sa = Switch(name="SW-A", address="10.0.0.1", vendor="cisco", model="AX-48", serial="SER-A", firmware="9.1", sys_name="sw-a.corp",
                state="up", monitoring="active", health={"routing": {"ip_interfaces": [{"ip": "10.9.0.1", "ifindex": 1, "mask": "255.255.255.0"}]},
                                                         "inventory": [{"class": "power_supply", "name": "PSU 1", "model": "PWR-1100", "serial": "PS1",
                                                                        "hw": "A0", "sw": "", "descr": "AC power supply"}]})
    sb = Switch(name="SW-B", address="10.0.0.2", vendor="cisco", model="AX-48", state="up", monitoring="active")
    db.add_all([sa, sb])
    await db.flush()
    from datetime import datetime, timezone
    sa.last_success_at = sb.last_success_at = datetime.now(timezone.utc)
    db.add_all([
        SwitchInterface(switch_id=sa.id, ifindex=1, name="ge-0/0/1", admin="up", oper="up", mtu=9000, speed_bps=1_000_000_000,
                        mac="00:11:22:33:44:01", alias="uplink to b", kind="physical", mode="access", access_vlan=10),
        SwitchInterface(switch_id=sa.id, ifindex=5, name="ge-0/0/9", admin="down", oper="down", kind="physical"),
        SwitchInterface(switch_id=sb.id, ifindex=1, name="ge-0/0/1", admin="up", oper="up", kind="physical", mac="00:11:22:33:44:99"),
        SwitchVlan(switch_id=sa.id, vlan_id=10, name="users"), SwitchVlan(switch_id=sa.id, vlan_id=77, name="cameras"),
        SwitchNeighbor(switch_id=sa.id, local_ifindex=1, local_port="ge-0/0/1", remote_key="sw-b", remote_name="SW-B", remote_port="ge-0/0/1"),
        SwitchMac(switch_id=sa.id, mac="00:11:22:33:44:99", vlan_id=10, ifindex=5, port_name="ge-0/0/9"),
    ])
    await db.commit()
    return sa, sb


async def test_discovery_and_reconciliation(sim, db):  # noqa: F811
    c, site, site2, dt, core = await _setup(sim)
    a = await _dev(c, "dev-a", site, dt, core)
    b = await _dev(c, "dev-b", site, dt, core)
    sa, sb = await _nms_fixture(db, a, b)
    for d, sw in ((a, sa), (b, sb)):
        assert (await c.post(f"/api/sim/devices/{d['id']}/link", json={"nms_device_id": sw.id})).status_code == 200
    await c.post("/api/sim/vlans", json={"vid": 10, "name": "staff", "site_id": site["id"]})
    before = (await c.get(f"/api/sim/devices/{a['id']}")).json()
    r = (await c.post("/api/sim/discovery/run", json={"device_ids": [a["id"], b["id"]]})).json()
    assert r["status"] == "done", r
    assert r["stats"]["devices"] == 2 and r["stats"]["new"] > 0
    # nothing changed in SIM yet
    after = (await c.get(f"/api/sim/devices/{a['id']}")).json()
    assert after["serial"] == before["serial"] == "" and after["last_discovered_at"]
    q = (await c.get("/api/sim/reconciliation", params={"device_id": a["id"]})).json()
    by = {x["key"]: x for x in q["items"]}
    assert by["device:identity"]["observed"] == {"serial": "SER-A", "firmware": "9.1", "hostname": "sw-a.corp"}
    assert by["interface:ge-0/0/1"]["action"] == "update" and by["interface:ge-0/0/1"]["observed"]["mtu"] == 9000
    assert by["interface:ge-0/0/1"]["observed"]["untagged_vid"] == 10
    assert by["interface:ge-0/0/9"]["action"] == "create"
    assert by["ip:10.9.0.1"]["observed"] == {"address": "10.9.0.1/24", "interface": "ge-0/0/1"}
    assert by["vlan:77"]["action"] == "create" and by["vlan:10"]["observed"] == {"name": "users"}
    assert by["inventory:PS1"]["observed"]["kind"] == "power_supply"
    cable = next(x for k, x in by.items() if k.startswith("cable:"))
    assert cable["observed"]["a"].startswith("dev-") and "no cable" in cable["summary"]
    # rerun: the same differences are kept, not duplicated
    r2 = (await c.post("/api/sim/discovery/run", json={"device_ids": [a["id"]]})).json()
    assert r2["stats"]["new"] == 0 and r2["stats"]["kept"] == len(q["items"])
    # an operator may run discovery but not approve
    db.add(User(username="op", password_hash=hash_password(PW), role="analyst", products=["sim"], sim_roles=["network_operator"]))
    await db.commit()
    op = await As.login(sim, "op")
    assert (await op.post("/api/sim/discovery/run", json={"device_ids": [a["id"]]})).status_code == 200
    assert (await op.post("/api/sim/reconciliation/decide", json={"ids": [by["vlan:77"]["id"]], "decision": "approve"})).status_code == 403
    # reject the VLAN rename: it stays rejected on the next run
    rj = await c.post("/api/sim/reconciliation/decide", json={"ids": [by["vlan:10"]["id"]], "decision": "reject", "note": "staff is right"})
    assert rj.json()["rejected"] == 1
    # approve the rest
    pend = [x["id"] for x in (await c.get("/api/sim/reconciliation", params={"device_id": a["id"]})).json()["items"]]
    res = (await c.post("/api/sim/reconciliation/decide", json={"ids": pend, "decision": "approve"})).json()
    assert res["failed"] == 0 and res["applied"] == len(pend), res
    dev = (await c.get(f"/api/sim/devices/{a['id']}")).json()
    assert dev["serial"] == "SER-A" and dev["firmware"] == "9.1" and dev["hostname"] == "sw-a.corp"
    ifs = {i["name"]: i for i in (await c.get("/api/sim/interfaces", params={"device_id": a["id"]})).json()["items"]}
    assert ifs["ge-0/0/1"]["mtu"] == 9000 and ifs["ge-0/0/1"]["untagged_vlan"]["vid"] == 10 and ifs["ge-0/0/1"]["ip_addresses"][0]["address"] == "10.9.0.1/24"
    assert ifs["ge-0/0/9"]["source"] == "discovered" and ifs["ge-0/0/9"]["enabled"] is False
    assert ifs["ge-0/0/1"]["cable"]["peer"]["device"] == "dev-b" and ifs["ge-0/0/1"]["nms"]["oper"] == "up"
    vl = {v["vid"]: v for v in (await c.get("/api/sim/vlans", params={"site_id": site["id"]})).json()["items"]}
    assert vl[10]["name"] == "staff" and vl[77]["name"] == "cameras" and vl[77]["source"] == "discovered"
    items = (await c.get("/api/sim/inventory-items", params={"device_id": a["id"]})).json()["items"]
    assert items[0]["serial"] == "PS1"
    # history records the approver
    ch = (await db.execute(select(SimChange).where(SimChange.object_type == "device", SimChange.object_id == a["id"], SimChange.action == "update"))).scalars().all()
    assert ch and ch[-1].username == "admin1" and ch[-1].changes["serial"] == ["", "SER-A"]
    r3 = (await c.post("/api/sim/discovery/run", json={"device_ids": [a["id"]]})).json()
    assert r3["stats"]["new"] == 0 and r3["stats"]["rejected_before"] == 1                    # rejected stays rejected
    # an observation that goes away supersedes its pending proposal
    await db.execute(SwitchVlan.__table__.update().where(SwitchVlan.vlan_id == 77).values(present=False))
    sw_if = (await db.execute(select(SwitchInterface).where(SwitchInterface.switch_id == sa.id, SwitchInterface.ifindex == 1))).scalar_one()
    sw_if.mtu = 1500
    await db.commit()
    await c.post("/api/sim/discovery/run", json={"device_ids": [a["id"]]})
    p = (await c.get("/api/sim/reconciliation", params={"device_id": a["id"]})).json()["items"]
    assert [x["key"] for x in p] == ["interface:ge-0/0/1"] and p[0]["observed"] == {"mtu": 1500}
    # a stale proposal that can no longer apply fails with a reason and does not block others
    iid = ifs["ge-0/0/9"]["id"]
    await db.execute(SimInterface.__table__.delete().where(SimInterface.id == iid))
    db.add(SimReconChange(device_id=a["id"], object_type="interface", object_id=iid, action="update", key="interface:gone", observed={"mtu": 1},
                          fingerprint="x" * 64))
    await db.commit()
    stale = (await db.execute(select(SimReconChange).where(SimReconChange.key == "interface:gone"))).scalar_one()
    res = (await c.post("/api/sim/reconciliation/decide", json={"ids": [stale.id, p[0]["id"]], "decision": "approve"})).json()
    assert res["applied"] == 1 and res["failed"] == 1 and "no longer exists" in res["errors"][0]
    # topology: documented (approved cable) confirmed by LLDP; MAC of dev-b learned on ge-0/0/9 is only inferred when no other link exists
    topo = (await c.get("/api/sim/topology")).json()
    assert topo["counts"]["confirmed"] == 1 and topo["counts"]["discovered"] == 0
    # scheduled job
    j = (await c.post("/api/sim/discovery/jobs", json={"name": "nightly", "interval_minutes": 60, "site_ids": [site["id"]]})).json()
    assert j["next_run_at"] is not None
    assert (await c.post("/api/sim/discovery/jobs", json={"name": "fast", "interval_minutes": 5})).status_code == 422
    from app.sim.discovery import run_due
    done = await run_due(None, db)
    assert done == {"nightly": "done"}
    assert (await c.get("/api/sim/discovery/runs", params={"job_id": j["id"]})).json()["total"] == 1
    assert (await run_due(None, db)) == {}                                                      # not due again yet
    src = (await c.get("/api/sim/discovery/sources")).json()
    assert src["linked"] == 2 and src["polled"] == 2


async def test_reports_csv_import_and_registration(sim, db):  # noqa: F811
    c, site, site2, dt, core = await _setup(sim)
    d = await _dev(c, "edge-1", site, dt, core, primary_ip="10.1.1.1", lifecycle="end_of_life")
    cat = (await c.get("/api/sim/reports")).json()["items"]
    assert len(cat) == 12
    for rep in cat:
        r = await c.get(f"/api/sim/reports/{rep['key']}")
        assert r.status_code == 200, (rep["key"], r.text)
        body = r.json()
        assert body["columns"] and isinstance(body["rows"], list)
        csv_r = await c.get(f"/api/sim/reports/{rep['key']}", params={"format": "csv"})
        assert csv_r.status_code == 200 and csv_r.headers["content-type"].startswith("text/csv")
    lc = (await c.get("/api/sim/reports/lifecycle")).json()["rows"]
    assert lc[0]["device"] == "edge-1" and lc[0]["lifecycle"] == "end_of_life"
    assert (await c.get("/api/sim/reports/unmonitored")).json()["rows"][0]["device"] == "edge-1"
    dq = (await c.get("/api/sim/reports/data_quality")).json()["rows"]
    assert "serial" in dq[0]["missing"] and "owner" in dq[0]["missing"]
    # CSV import: validated as a whole
    bad = "name,site,role,manufacturer,model,primary_ip\nn1,HQ,Core Switch,Acme Networks,AX-48,10.0.0.1\nn2,Nowhere,Core Switch,Acme Networks,AX-48,x\n"
    r = await c.post("/api/sim/import/devices", json={"csv": bad, "dry_run": False})
    assert r.status_code == 422 and len(r.json()["detail"]["errors"]) == 1 and "row 3" in r.json()["detail"]["errors"][0]
    assert (await c.get("/api/sim/devices", params={"q": "n1"})).json()["total"] == 0                    # nothing imported
    good = "name,site,role,manufacturer,model,serial\nn1,HQ,Core Switch,Acme Networks,AX-48,S1\nn2,hq,core switch,acme networks,NEW-1,S2\n"
    assert (await c.post("/api/sim/import/devices", json={"csv": good, "dry_run": False})).status_code == 422          # NEW-1 unknown
    ok = await c.post("/api/sim/import/devices", json={"csv": good, "dry_run": True, "create_missing_types": True})
    assert ok.json() == {"dry_run": True, "valid": 2, "created": 0}
    ok = await c.post("/api/sim/import/devices", json={"csv": good, "dry_run": False, "create_missing_types": True})
    assert ok.json()["created"] == 2
    n1 = (await c.get("/api/sim/devices", params={"q": "n1"})).json()["items"][0]
    assert (await c.get("/api/sim/interfaces", params={"device_id": n1["id"]})).json()["total"] == 5      # components from the type
    pf = "prefix,site,status\n10.50.0.0/24,HQ,active\n10.50.0.0/24,HQ,active\n"
    r = await c.post("/api/sim/import/prefixes", json={"csv": pf, "dry_run": False})
    assert r.status_code == 422 and "twice" in r.json()["detail"]["errors"][0]
    vl = "vid,name,site\n100,servers,HQ\n101,printers,HQ\n"
    assert (await c.post("/api/sim/import/vlans", json={"csv": vl, "dry_run": False})).json()["created"] == 2
    ipcsv = "address,device,interface\n10.50.0.10/24,n1,ge-0/0/1\n"
    assert (await c.post("/api/sim/import/ip_addresses", json={"csv": ipcsv, "dry_run": False})).json()["created"] == 1
    assert (await c.post("/api/sim/import/devices", json={"csv": "name,bogus\nx,y\n"})).status_code == 422
    # NMS registration hand-off
    reg = (await c.get(f"/api/sim/devices/{d['id']}/nms-registration")).json()
    assert reg["prefill"]["address"] == "10.1.1.1" and reg["prefill"]["vendor"] == "" and reg["linked"] is None
    db.add(Switch(name="EDGE-1", address="10.1.1.1", vendor="cisco", state="up"))
    await db.commit()
    reg = (await c.get(f"/api/sim/devices/{d['id']}/nms-registration")).json()
    assert reg["matches"][0]["name"] == "EDGE-1" and reg["matches"][0]["linked"] is False
    dash = (await c.get("/api/sim/dashboard")).json()["infrastructure"]
    assert dash["interfaces"] == 10          # edge-1 and n1; NEW-1 has no templates
    assert dash["vlans"] == 2 and dash["ip_addresses"] == 1


async def test_rbac_and_site_scope(sim, db):  # noqa: F811
    c, site, site2, dt, core = await _setup(sim)
    hq = await _dev(c, "hq-1", site, dt, core)
    br = await _dev(c, "br-1", site2, dt, core)
    db.add_all([User(username="aud", password_hash=hash_password(PW), role="analyst", products=["sim"], sim_roles=["auditor"]),
                User(username="brn", password_hash=hash_password(PW), role="analyst", products=["sim"], sim_roles=["network_admin"],
                     sites=["Branch-1"])])
    await db.commit()
    aud = await As.login(sim, "aud")
    assert (await aud.get("/api/sim/prefixes")).status_code == 200
    assert (await aud.post("/api/sim/prefixes", json={"prefix": "10.0.0.0/8"})).status_code == 403
    assert (await aud.post("/api/sim/racks", json={"name": "x", "site_id": site["id"]})).status_code == 403
    brn = await As.login(sim, "brn")
    names = {i["device"] for i in (await brn.get("/api/sim/interfaces")).json()["items"]}
    assert names == {"br-1"}
    hq_if = (await c.get("/api/sim/interfaces", params={"device_id": hq["id"]})).json()["items"][0]
    assert (await brn.get(f"/api/sim/interfaces/{hq_if['id']}")).status_code == 404
    assert (await brn.put(f"/api/sim/interfaces/{hq_if['id']}", json={"description": "x"})).status_code == 404
    assert {p["device_id"] for p in (await brn.get("/api/sim/ports")).json()["items"]} == {br["id"]}
    assert (await brn.post("/api/sim/racks", json={"name": "R9", "site_id": site["id"]})).status_code == 404
    assert (await brn.post("/api/sim/racks", json={"name": "R9", "site_id": site2["id"]})).status_code == 201
    assert (await brn.post("/api/sim/prefixes", json={"prefix": "10.0.0.0/8"})).status_code == 403                # no site: shared
    assert (await brn.post("/api/sim/prefixes", json={"prefix": "10.7.0.0/16", "site_id": site2["id"]})).status_code == 201
    assert (await brn.post("/api/sim/tenants", json={"name": "T"})).status_code == 403
    assert (await brn.post("/api/sim/discovery/run", json={"site_ids": [site["id"]]})).status_code == 403
    assert (await brn.post("/api/sim/discovery/run", json={})).status_code == 200
    assert (await brn.get(f"/api/sim/devices/{hq['id']}/nms-registration")).status_code == 404
    rows = (await brn.get("/api/sim/reports/inventory")).json()["rows"]
    assert {r["site"] for r in rows} == {"Branch-1"}
    topo = (await brn.get("/api/sim/topology")).json()
    assert {n["name"] for n in topo["nodes"]} == {"br-1"}


async def test_discovery_one_round_and_one_vlan_per_site(sim, db):  # noqa: F811
    """Two switches at one site report the same undocumented VLAN: it is proposed once, and approving everything in one
    round documents the VLAN and puts the interfaces in it, so the next run finds nothing new."""
    from datetime import datetime, timezone
    c, site, site2, dt, core = await _setup(sim)
    devs = [await _dev(c, f"acc-{n}", site, dt, core) for n in (1, 2)]
    for n, d in enumerate(devs, start=1):
        sw = Switch(name=f"ACC-{n}", address=f"10.0.1.{n}", vendor="cisco", model="AX-48", state="up", monitoring="active")
        db.add(sw)
        await db.flush()
        sw.last_success_at = datetime.now(timezone.utc)
        db.add_all([SwitchInterface(switch_id=sw.id, ifindex=1, name="ge-0/0/1", admin="up", oper="up", kind="physical", mode="access", access_vlan=30),
                    SwitchVlan(switch_id=sw.id, vlan_id=30, name="printers")])
        await db.commit()
        assert (await c.post(f"/api/sim/devices/{d['id']}/link", json={"nms_device_id": sw.id})).status_code == 200
    r = (await c.post("/api/sim/discovery/run", json={})).json()
    assert r["stats"]["by_type"]["vlan"] == 1, r["stats"]
    pend = (await c.get("/api/sim/reconciliation", params={"limit": 500})).json()["items"]
    res = (await c.post("/api/sim/reconciliation/decide", json={"ids": [x["id"] for x in pend], "decision": "approve"})).json()
    assert res["failed"] == 0, res
    for d in devs:
        ifs = {i["name"]: i for i in (await c.get("/api/sim/interfaces", params={"device_id": d["id"]})).json()["items"]}
        assert ifs["ge-0/0/1"]["untagged_vlan"]["vid"] == 30
    again = (await c.post("/api/sim/discovery/run", json={})).json()
    assert again["stats"]["new"] == 0, again["stats"]
