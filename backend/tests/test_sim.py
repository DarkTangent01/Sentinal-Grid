"""Sentinel SIM (infrastructure management) M1: product boundary, RBAC, site scope, CRUD with history, stale-write
protection, lifecycle, catalogue, custom fields, tags, NMS import / link, bulk actions, CSV export, dashboard."""
from sqlalchemy import select

from app.db.models import AuditLog, SimChange, SimDeviceRole, SimManufacturer, Switch, User
from app.security import hash_password
from app.sim import rbac

import pytest_asyncio

from app.sim.catalog import ensure_defaults

from .test_api import PW, api, login  # noqa: F401
from .test_iac import As


@pytest_asyncio.fixture
async def sim(api, db):  # noqa: F811
    """The API with the reference catalogue seeded (migrate's seed step does this in a deployment)."""
    await ensure_defaults(db)
    await ensure_defaults(db)        # idempotent: seeded once
    return api


async def _users(db):
    db.add_all([
        User(username="nosim", password_hash=hash_password(PW), role="analyst", products=["grid", "nms"]),
        User(username="viewer", password_hash=hash_password(PW), role="analyst", products=["sim"]),
        User(username="eng", password_hash=hash_password(PW), role="analyst", products=["sim"], sim_roles=["network_engineer"]),
        User(username="netadmin", password_hash=hash_password(PW), role="analyst", products=["sim"], sim_roles=["network_admin"]),
        User(username="scoped", password_hash=hash_password(PW), role="analyst", products=["sim"], sim_roles=["network_admin"],
             sites=["Branch-1"]),
    ])
    await db.commit()


async def _base(c):
    """A region, site, manufacturer, device type and role: what every device needs."""
    reg = (await c.post("/api/sim/regions", json={"name": "India North"})).json()
    site = (await c.post("/api/sim/sites", json={"name": "HQ", "region_id": reg["id"], "time_zone": "Asia/Kolkata"})).json()
    mf = (await c.post("/api/sim/manufacturers", json={"name": "Acme Networks"})).json()
    dt = (await c.post("/api/sim/device-types", json={"manufacturer_id": mf["id"], "model": "AX-48", "u_height": 1})).json()
    role = (await c.get("/api/sim/device-roles")).json()["items"]
    core = next(r for r in role if r["category"] == "core_switch")
    return reg, site, mf, dt, core


def test_roles_and_permissions():
    admin = User(role="admin", products=[])
    assert rbac.permissions_of(admin) == set(rbac.PERMISSIONS)
    assert rbac.permissions_of(User(role="analyst", products=["nms"], sim_roles=["sim_admin"])) == set()   # no product, no SIM
    assert rbac.permissions_of(User(role="analyst", products=["sim"], sim_roles=[])) == {"sim.view"}
    eng = rbac.permissions_of(User(role="analyst", products=["sim"], sim_roles=["network_engineer"]))
    assert "sim.device.manage" in eng and "sim.dcim.manage" not in eng and "sim.catalog.manage" not in eng
    aud = rbac.permissions_of(User(role="analyst", products=["sim"], sim_roles=["auditor"]))
    assert aud == {"sim.view", "sim.history.view"}


async def test_seed_reference_catalogue_once(sim, db):
    names = set((await db.execute(select(SimManufacturer.name))).scalars())
    assert {"Cisco", "Ruckus", "Fortinet", "Palo Alto Networks", "Juniper", "Aruba", "HPE", "Arista"} <= names
    cats = set((await db.execute(select(SimDeviceRole.category))).scalars())
    assert {"router", "core_switch", "distribution_switch", "access_switch", "firewall", "wireless_controller", "access_point",
            "load_balancer", "server", "storage", "appliance", "other"} <= cats
    assert len((await db.execute(select(SimManufacturer))).scalars().all()) == 8
    # deleting a seeded entry is respected: the seed only fills an empty table
    await db.delete((await db.execute(select(SimManufacturer).where(SimManufacturer.name == "HPE"))).scalar_one())
    await db.commit()
    await ensure_defaults(db)
    assert len((await db.execute(select(SimManufacturer))).scalars().all()) == 7


async def test_product_boundary_and_rbac(sim, db):
    api = sim  # noqa: F811
    await _users(db)
    nosim = await As.login(api, "nosim")
    assert (await nosim.get("/api/sim/devices")).status_code == 403          # product boundary (current_user)
    assert (await db.execute(select(AuditLog).where(AuditLog.username == "nosim", AuditLog.action == "product_access_denied"))).scalars().first()
    viewer = await As.login(api, "viewer")
    assert (await viewer.get("/api/sim/devices")).status_code == 200
    assert (await viewer.get("/api/sim/me")).json()["permissions"] == ["sim.view"]
    assert (await viewer.post("/api/sim/sites", json={"name": "X"})).status_code == 403
    assert (await viewer.get("/api/sim/changes")).status_code == 403
    eng = await As.login(api, "eng")
    assert (await eng.post("/api/sim/sites", json={"name": "X"})).status_code == 403        # engineers manage devices, not sites
    assert (await eng.post("/api/sim/manufacturers", json={"name": "X"})).status_code == 403
    na = await As.login(api, "netadmin")
    assert (await na.post("/api/sim/sites", json={"name": "X"})).status_code == 201
    assert (await na.post("/api/sim/custom-fields", json={"object_type": "device", "name": "x"})).status_code == 403   # settings: SIM admin
    # administrators manage SIM roles
    h = await login(api, "admin1")
    uid = (await db.execute(select(User.id).where(User.username == "viewer"))).scalar_one()
    assert (await viewer.put(f"/api/sim/users/{uid}/roles", json={"roles": ["sim_admin"]})).status_code == 403
    assert (await api.put(f"/api/sim/users/{uid}/roles", json={"roles": ["bogus"]}, headers=h)).status_code == 422
    assert (await api.put(f"/api/sim/users/{uid}/roles", json={"roles": ["network_engineer"]}, headers=h)).status_code == 200
    assert "sim.device.manage" in (await viewer.get("/api/sim/me")).json()["permissions"]      # applies immediately


async def test_device_lifecycle_history_and_conflicts(sim, db):
    api = sim  # noqa: F811
    h = await login(api, "admin1")
    c = As(api, h)
    reg, site, mf, dt, core = await _base(c)
    assert site["region"] == "India North" and site["slug"] == "hq"
    loc = (await c.post("/api/sim/locations", json={"site_id": site["id"], "name": "Building A", "kind": "building"})).json()
    floor = (await c.post("/api/sim/locations", json={"site_id": site["id"], "parent_id": loc["id"], "name": "F5", "kind": "floor"})).json()
    await c.post("/api/sim/tags", json={"name": "Critical", "color": "#ef4444"})
    body = {"name": "GGN03-F05-CORE", "site_id": site["id"], "location_id": floor["id"], "device_type_id": dt["id"], "role_id": core["id"],
            "primary_ip": "10.10.0.1", "serial": "SN123", "asset_tag": "A-1", "tags": ["critical"]}
    r = await c.post("/api/sim/devices", json=body)
    assert r.status_code == 201, r.text
    d = r.json()
    assert d["site"] == "HQ" and d["location"] == "F5" and d["manufacturer"]["name"] == "Acme Networks" and d["role"]["category"] == "core_switch"
    assert [t["slug"] for t in d["tags"]] == ["critical"] and d["monitoring"]["state"] == "not_monitored"
    # validation and uniqueness
    assert (await c.post("/api/sim/devices", json=body | {"name": "other", "primary_ip": "10.10.0.300"})).status_code == 422
    assert (await c.post("/api/sim/devices", json=body | {"asset_tag": None})).status_code == 409            # duplicate name
    assert (await c.post("/api/sim/devices", json=body | {"name": "dup-tag"})).status_code == 409             # duplicate asset tag
    assert (await c.post("/api/sim/devices", json=body | {"name": "x", "asset_tag": None, "tags": ["nope"]})).status_code == 422
    # IPv6 management address is normalised
    v6 = (await c.post("/api/sim/devices", json=body | {"name": "v6", "asset_tag": None, "primary_ip": "2001:DB8:0:0::1"})).json()
    assert v6["primary_ip"] == "2001:db8::1"
    # update with the version read, then a stale write is refused
    upd = await c.put(f"/api/sim/devices/{d['id']}", json={"firmware": "10.0.1", "version": d["version"]})
    assert upd.status_code == 200 and upd.json()["firmware"] == "10.0.1"
    assert (await c.put(f"/api/sim/devices/{d['id']}", json={"firmware": "x", "version": d["version"]})).status_code == 409
    # moving to another site clears the location (it belongs to the old site)
    other = (await c.post("/api/sim/sites", json={"name": "Branch-1"})).json()
    moved = (await c.put(f"/api/sim/devices/{d['id']}", json={"site_id": other["id"]})).json()
    assert moved["site"] == "Branch-1" and moved["location_id"] is None
    assert (await c.put(f"/api/sim/devices/{d['id']}", json={"location_id": floor["id"]})).status_code == 422   # wrong site
    # a device cannot be its own ancestor
    assert (await c.put(f"/api/sim/devices/{d['id']}", json={"parent_id": d["id"]})).status_code == 422
    # archive: hidden from the list, kept, restorable; in use catalogue entries cannot be deleted
    assert (await c.delete(f"/api/sim/device-types/{dt['id']}")).status_code == 409
    assert (await c.delete(f"/api/sim/locations/{loc['id']}")).status_code == 409       # has a child location
    assert (await c.post(f"/api/sim/devices/{d['id']}/archive")).status_code == 200
    names = [x["name"] for x in (await c.get("/api/sim/devices")).json()["items"]]
    assert "GGN03-F05-CORE" not in names
    assert [x["name"] for x in (await c.get("/api/sim/devices", params={"archived": "true"})).json()["items"]] == ["GGN03-F05-CORE"]
    assert (await c.post(f"/api/sim/devices/{d['id']}/restore")).status_code == 200
    # history: create, updates, archive, restore — with field diffs and the user
    hist = (await c.get("/api/sim/changes", params={"object_type": "device", "object_id": d["id"]})).json()["items"]
    assert [x["action"] for x in hist][::-1] == ["create", "update", "update", "archive", "restore"]
    fw = next(x for x in hist if x["action"] == "update" and "firmware" in x["changes"])
    assert fw["changes"]["firmware"] == ["", "10.0.1"] and fw["username"] == "admin1"
    assert (await db.execute(select(AuditLog).where(AuditLog.action == "sim_device_create"))).scalars().first()
    # a site with active devices cannot be archived
    assert (await c.post(f"/api/sim/sites/{other['id']}/archive")).status_code == 409


async def test_catalogue_components_custom_fields(sim, db):
    api = sim  # noqa: F811
    h = await login(api, "admin1")
    c = As(api, h)
    reg, site, mf, dt, core = await _base(c)
    r = await c.post(f"/api/sim/device-types/{dt['id']}/components", json={"kind": "interface", "names": ["ethernet1/[1-24]", "mgmt0"],
                                                                         "type": "1000base-t"})
    assert r.json() == {"added": 25}
    assert (await c.post(f"/api/sim/device-types/{dt['id']}/components", json={"kind": "interface", "names": ["mgmt0"]})).status_code == 409
    t = (await c.get(f"/api/sim/device-types/{dt['id']}")).json()
    assert t["components"] == {"interface": 25} and t["component_templates"][0]["name"] == "ethernet1/1"
    assert (await c.post("/api/sim/device-types", json={"manufacturer_id": mf["id"], "model": "AX-48"})).status_code == 409
    assert (await c.post("/api/sim/device-types", json={"manufacturer_id": mf["id"], "model": "Half", "u_height": 0.3})).status_code == 422
    # custom fields: typed, validated, required only when every object has a value
    assert (await c.post("/api/sim/custom-fields", json={"object_type": "device", "name": "Bad Name"})).status_code == 422
    assert (await c.post("/api/sim/custom-fields", json={"object_type": "device", "name": "tier", "type": "select"})).status_code == 422
    cf = (await c.post("/api/sim/custom-fields", json={"object_type": "device", "name": "tier", "type": "select", "choices": ["gold", "silver"]})).json()
    await c.post("/api/sim/custom-fields", json={"object_type": "device", "name": "warranty_end", "type": "date"})
    base = {"name": "d1", "site_id": site["id"], "device_type_id": dt["id"], "role_id": core["id"]}
    assert (await c.post("/api/sim/devices", json=base | {"custom_fields": {"tier": "bronze"}})).status_code == 422
    assert (await c.post("/api/sim/devices", json=base | {"custom_fields": {"unknown": 1}})).status_code == 422
    assert (await c.post("/api/sim/devices", json=base | {"custom_fields": {"warranty_end": "31-12-2027"}})).status_code == 422
    d = (await c.post("/api/sim/devices", json=base | {"custom_fields": {"tier": "gold", "warranty_end": "2027-12-31"}})).json()
    assert d["custom_fields"] == {"tier": "gold", "warranty_end": "2027-12-31"}
    assert (await c.put(f"/api/sim/custom-fields/{cf['id']}", json={"required": True})).status_code == 200
    assert (await c.post("/api/sim/devices", json=base | {"name": "d2"})).status_code == 422      # required on create now
    # region tree cannot loop
    child = (await c.post("/api/sim/regions", json={"name": "Delhi", "parent_id": reg["id"]})).json()
    assert (await c.put(f"/api/sim/regions/{reg['id']}", json={"parent_id": child["id"]})).status_code == 422
    assert (await c.delete(f"/api/sim/regions/{reg['id']}")).status_code == 409


async def test_site_scope(sim, db):
    api = sim  # noqa: F811
    await _users(db)
    h = await login(api, "admin1")
    c = As(api, h)
    reg, site, mf, dt, core = await _base(c)
    b1 = (await c.post("/api/sim/sites", json={"name": "Branch-1"})).json()
    for name, sid in (("hq-sw", site["id"]), ("b1-sw", b1["id"])):
        assert (await c.post("/api/sim/devices", json={"name": name, "site_id": sid, "device_type_id": dt["id"], "role_id": core["id"]})).status_code == 201
    sc = await As.login(api, "scoped")
    assert [x["name"] for x in (await sc.get("/api/sim/sites")).json()["items"]] == ["Branch-1"]
    assert [x["name"] for x in (await sc.get("/api/sim/devices")).json()["items"]] == ["b1-sw"]
    assert (await sc.get(f"/api/sim/sites/{site['id']}")).status_code == 403
    assert (await sc.post("/api/sim/devices", json={"name": "x", "site_id": site["id"], "device_type_id": dt["id"], "role_id": core["id"]})).status_code == 403
    assert (await sc.post("/api/sim/sites", json={"name": "Elsewhere"})).status_code == 403
    assert (await sc.get("/api/sim/changes")).status_code == 403                    # whole-history list: unscoped accounts only
    assert (await sc.get("/api/sim/changes", params={"object_type": "site", "object_id": b1["id"]})).status_code == 200
    assert (await sc.get("/api/sim/dashboard")).json()["kpis"]["devices"] == 1


async def test_nms_import_link_dashboard(sim, db):
    api = sim  # noqa: F811
    h = await login(api, "admin1")
    c = As(api, h)
    reg, site, mf, dt, core = await _base(c)
    db.add_all([Switch(name="ICX-CORE-1", address="10.1.1.1", vendor="ruckus", model="ICX7850-48F", serial="ABC1", firmware="10.0.10",
                       site="HQ", device_type="switch", role="core", state="up", monitoring="active"),
                Switch(name="EDGE-X", address="10.1.1.9", vendor="generic", device_type="router", site="New Site", state="down"),
                Switch(name="dup-me", address="10.1.1.5", vendor="cisco", model="C9300", device_type="switch", site="HQ", state="up")])
    await db.commit()
    existing = (await c.post("/api/sim/devices", json={"name": "dup-me", "site_id": site["id"], "device_type_id": dt["id"],
                                                         "role_id": core["id"]})).json()
    cands = {x["name"]: x for x in (await c.get("/api/sim/nms/candidates")).json()["items"]}
    icx = cands["ICX-CORE-1"]
    assert icx["manufacturer"] == "Ruckus" and icx["suggested_site_id"] == site["id"] and icx["suggested_category"] == "core_switch"
    assert icx["role_guessed"] is False and icx["match"] is None
    assert cands["EDGE-X"]["manufacturer"] == "Generic" and cands["EDGE-X"]["suggested_site_id"] is None
    assert cands["dup-me"]["match"]["id"] == existing["id"]                       # same box: link, do not create a second identity
    # all-or-nothing: one bad item refuses the import
    r = await c.post("/api/sim/nms/import", json={"items": [{"source": "nms", "id": icx["id"]}, {"source": "nms", "id": cands["EDGE-X"]["id"]},
                                                            {"source": "nms", "id": cands["dup-me"]["id"]}]})
    assert r.status_code == 422 and len(r.json()["detail"]["errors"]) == 2
    r = await c.post("/api/sim/nms/import", json={"create_missing_sites": True, "items": [
        {"source": "nms", "id": icx["id"]}, {"source": "nms", "id": cands["EDGE-X"]["id"]},
        {"source": "nms", "id": cands["dup-me"]["id"], "action": "link", "device_id": existing["id"]}]})
    assert r.status_code == 200, r.text
    assert len(r.json()["created"]) == 2 and r.json()["linked"] == [existing["id"]]
    devs = {x["name"]: x for x in (await c.get("/api/sim/devices")).json()["items"]}
    assert devs["ICX-CORE-1"]["manufacturer"]["name"] == "Ruckus" and devs["ICX-CORE-1"]["device_type"]["model"] == "ICX7850-48F"
    assert devs["ICX-CORE-1"]["primary_ip"] == "10.1.1.1" and devs["ICX-CORE-1"]["monitoring"] == {"source": "nms", "state": "up", "since": None}
    assert devs["EDGE-X"]["site"] == "New Site" and devs["EDGE-X"]["role"]["category"] == "router"
    assert devs["dup-me"]["nms_device_id"] is not None
    assert (await c.get("/api/sim/nms/candidates")).json()["total"] == 0
    # a target links to one SIM device only
    nid = devs["ICX-CORE-1"]["nms_device_id"]
    assert (await c.post(f"/api/sim/devices/{existing['id']}/link", json={"nms_device_id": nid})).status_code == 409
    detail = (await c.get(f"/api/sim/devices/{devs['ICX-CORE-1']['id']}")).json()
    assert detail["nms"]["name"] == "ICX-CORE-1" and detail["nms"]["state"] == "up"
    k = (await c.get("/api/sim/dashboard")).json()
    assert k["kpis"]["devices"] == 3 and k["kpis"]["monitored"] == 3 and k["kpis"]["monitored_up"] == 2 and k["kpis"]["monitored_down"] == 1
    assert k["kpis"]["nms_unlinked"] == 0 and {v["name"] for v in k["by_vendor"]} == {"Acme Networks", "Ruckus", "Generic"}
    # unlink keeps the SIM device and the NMS target
    assert (await c.post(f"/api/sim/devices/{existing['id']}/link", json={"nms_device_id": None})).json()["nms_device_id"] is None
    assert (await db.execute(select(Switch).where(Switch.name == "dup-me"))).scalar_one()


async def test_bulk_and_csv_export(sim, db):
    api = sim  # noqa: F811
    h = await login(api, "admin1")
    c = As(api, h)
    reg, site, mf, dt, core = await _base(c)
    ids = []
    for n in ("a1", "a2", "=cmd|calc"):
        ids.append((await c.post("/api/sim/devices", json={"name": n, "site_id": site["id"], "device_type_id": dt["id"], "role_id": core["id"],
                                                           "description": "=HYPERLINK(1)"})).json()["id"])
    r = await c.post("/api/sim/devices/bulk", json={"ids": ids, "action": "update", "set": {"status": "offline", "owner": "netops"}})
    assert r.json() == {"changed": 3, "total": 3}
    assert (await c.post("/api/sim/devices/bulk", json={"ids": ids, "action": "update", "set": {"name": "x"}})).status_code == 422
    assert (await c.post("/api/sim/devices/bulk", json={"ids": ids, "action": "update", "set": {"status": "bogus"}})).status_code == 422
    assert (await c.post("/api/sim/devices/bulk", json={"ids": ids + [99999], "action": "archive"})).status_code == 404
    assert (await c.get("/api/sim/devices", params={"status": "offline"})).json()["total"] == 3
    csv = (await c.get("/api/sim/devices/export.csv")).text
    assert csv.splitlines()[0].startswith("id,name,hostname") and "'=cmd|calc" in csv and "'=HYPERLINK(1)" in csv
    assert (await c.post("/api/sim/devices/bulk", json={"ids": ids[:2], "action": "archive"})).json()["changed"] == 2
    assert (await c.get("/api/sim/devices")).json()["total"] == 1
    n = (await db.execute(select(SimChange).where(SimChange.action == "update", SimChange.object_type == "device"))).scalars().all()
    assert len(n) == 3
    # sort and search
    assert (await c.get("/api/sim/devices", params={"sort": "bogus"})).status_code == 422
    assert (await c.get("/api/sim/devices", params={"q": "calc", "archived": "false"})).json()["total"] == 1


def test_sim_migrations_match_models_and_are_additive(tmp_path, monkeypatch):
    """Alembic upgrade to head on an empty database creates every SIM table and column the models define, the migration
    passes the deployment's expand-only check, and downgrade removes only what it added."""
    import os

    from alembic import command
    from alembic.config import Config
    from sqlalchemy import create_engine, inspect

    from app.db.models import Base
    from app.migrate_check import findings

    url = f"sqlite:///{tmp_path}/m.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{tmp_path}/m.db")
    from app.config import get_settings
    get_settings.cache_clear()
    base = os.path.join(os.path.dirname(__file__), "..")
    cfg = Config(os.path.join(base, "alembic.ini"))
    cfg.set_main_option("script_location", os.path.join(base, "migrations"))
    cfg.attributes["url"] = f"sqlite+aiosqlite:///{tmp_path}/m.db"
    try:
        command.upgrade(cfg, "head")      # env.py runs its own event loop: this test is synchronous
        insp = inspect(create_engine(url))
        for t in [t for t in Base.metadata.sorted_tables if t.name.startswith("sim_")]:
            assert t.name in insp.get_table_names(), t.name
            have = {c["name"] for c in insp.get_columns(t.name)}
            assert {c.name for c in t.columns} == have, t.name
            idx = {i["name"] for i in insp.get_indexes(t.name)}
            assert {i.name for i in t.indexes} <= idx, (t.name, {i.name for i in t.indexes} - idx)
        assert "sim_roles" in {c["name"] for c in insp.get_columns("users")}
        assert "rack_id" in {c["name"] for c in insp.get_columns("sim_devices")}
        for f in ("0044_sim_foundation.py", "0045_sim_m2_m8.py"):
            src = open(os.path.join(base, "migrations", "versions", f)).read()
            assert findings(src) == [], f
        command.downgrade(cfg, "0044")
        insp = inspect(create_engine(url))
        assert "sim_prefixes" not in insp.get_table_names() and "sim_devices" in insp.get_table_names()
        assert "rack_id" not in {c["name"] for c in insp.get_columns("sim_devices")}
        command.downgrade(cfg, "0043")
        insp = inspect(create_engine(url))
        assert not [t for t in insp.get_table_names() if t.startswith("sim_")] and "switches" in insp.get_table_names()
        assert "sim_roles" not in {c["name"] for c in insp.get_columns("users")}
    finally:
        get_settings.cache_clear()
