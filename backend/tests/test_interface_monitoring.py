"""Device-centric interface monitoring (/api/devices/interfaces*): global vs device mode, device isolation (the same
ifIndex on two devices), paging and search inside one device, summary counts, the device selector, interface detail
with its parent device, state history and bandwidth history per device + ifIndex, missing counters kept as unknown
(never 0), site scope and the poller keeping inbound / outbound discards apart."""
from datetime import datetime, timedelta, timezone

from app.db.models import Switch, SwitchInterface, User
from app.security import hash_password
from app.switches import poller as P
from app.switches import rates as R

from .test_api import PW, api, login  # noqa: F401  (fixture)
from .test_devices import _admin_with_profile, _row
from .test_iac import As


async def _two_devices(api, db):  # noqa: F811
    """Two devices with overlapping ifIndexes (1..N on each) and different sites."""
    admin, cid = await _admin_with_profile(api, db)
    now = datetime.now(timezone.utc)
    a = Switch(name="COMM-SW-1F-Access", address="192.0.2.11", credential_id=cid, site="WH1", vendor="cisco", model="C9300-48P",
               device_type="switch", state="up", capabilities={}, group_state={}, health={})
    b = Switch(name="CORE-RTR-2", address="192.0.2.22", credential_id=cid, site="Branch", vendor="juniper", model="MX204",
               device_type="router", state="down", capabilities={}, group_state={}, health={})
    db.add_all([a, b])
    await db.flush()
    rows = []
    for i in range(1, 31):                                     # 30 ports on A
        rows.append(SwitchInterface(switch_id=a.id, ifindex=i, name=f"Gi1/0/{i}", alias="AP Connection" if i == 1 else "", kind="physical",
                                    admin="down" if i == 30 else "up", oper="up" if i <= 20 else "down", speed_bps=1_000_000_000,
                                    rx_bps=1e6 * i, tx_bps=5e5 * i, rx_util=0.1 * i, tx_util=0.05 * i, last_sample_at=now, counters={},
                                    in_errors_delta=3 if i == 2 else 0, out_errors_delta=0, in_discards_delta=None, out_discards_delta=None))
    rows += [SwitchInterface(switch_id=b.id, ifindex=1, name="xe-0/0/0", alias="Uplink", kind="physical", admin="up", oper="up",
                             speed_bps=10_000_000_000, rx_bps=9e9, tx_bps=1e9, rx_util=90.0, tx_util=10.0, last_sample_at=now, counters={},
                             in_errors_delta=None, out_errors_delta=None),
             SwitchInterface(switch_id=b.id, ifindex=2, name="ae0", kind="lag", admin="up", oper="up", last_sample_at=None, counters={}),
             SwitchInterface(switch_id=b.id, ifindex=3, name="xe-0/0/9", kind="physical", admin="up", oper="up", counters={}, present=False)]
    db.add_all(rows)
    await db.commit()
    return admin, a, b


async def test_global_and_device_modes_are_isolated(api, db):  # noqa: F811
    admin, a, b = await _two_devices(api, db)
    analyst = await As.login(api, "analyst1")
    g = lambda **p: analyst.get("/api/devices/interfaces", params=p)  # noqa: E731
    # global: both devices, the device is on every row; removed interfaces are not listed
    r = (await g(limit=1000)).json()
    assert r["total"] == 32 and r["device"] is None
    assert {x["switch"] for x in r["items"]} == {a.name, b.name} and all("device_address" in x for x in r["items"])
    # device A only — never B's ifIndex 1, although both devices have one
    ra = (await g(device_id=a.id, limit=1000)).json()
    assert ra["total"] == 30 and {x["switch_id"] for x in ra["items"]} == {a.id}
    assert ra["device"]["name"] == a.name and ra["device"]["address"] == "192.0.2.11" and ra["device"]["model"] == "C9300-48P"
    rb = (await g(device_id=b.id, limit=1000)).json()
    assert rb["total"] == 2 and {x["name"] for x in rb["items"]} == {"xe-0/0/0", "ae0"}
    # switching device: the response describes the device asked for (no stale rows from the previous one)
    assert not {x["name"] for x in rb["items"]} & {x["name"] for x in ra["items"]}
    # paging and search inside one device
    p1 = (await g(device_id=a.id, sort="ifindex", desc=False, limit=10, offset=0)).json()
    p3 = (await g(device_id=a.id, sort="ifindex", desc=False, limit=10, offset=20)).json()
    assert [x["ifindex"] for x in p1["items"]] == list(range(1, 11)) and [x["ifindex"] for x in p3["items"]] == list(range(21, 31))
    assert p1["total"] == p3["total"] == 30
    s = (await g(device_id=a.id, q="Gi1/0/1")).json()                      # Gi1/0/1, Gi1/0/10..19
    assert s["total"] == 11 and all(x["switch_id"] == a.id for x in s["items"])
    assert (await g(device_id=b.id, q="Gi1/0/1")).json()["total"] == 0     # A's names never match on B
    assert (await g(device_id=a.id, q="AP Connection")).json()["items"][0]["ifindex"] == 1
    # filters combine with the device
    assert (await g(device_id=a.id, admin="down")).json()["total"] == 1
    assert (await g(device_id=a.id, quick="down")).json()["total"] == 9     # admin up, oper down: 21..29
    assert (await g(device_id=b.id, kind="lag")).json()["total"] == 1
    assert (await g(vendor="juniper")).json()["total"] == 2
    # global search also finds a device by name or management IP
    assert (await g(q="192.0.2.22")).json()["total"] == 2
    # unknown device: 404, not an empty list or another device's data
    assert (await g(device_id=99999)).status_code == 404
    assert (await g(device_id=a.id, sort="bogus")).status_code == 422


async def test_summary_and_device_selector(api, db):  # noqa: F811
    admin, a, b = await _two_devices(api, db)
    analyst = await As.login(api, "analyst1")
    s = (await analyst.get("/api/devices/interfaces/summary")).json()
    assert s["devices"]["total"] == 2 and s["devices"]["up"] == 1
    i = s["interfaces"]
    assert i["total"] == 32 and i["up"] == 22 and i["down"] == 9 and i["admin_down"] == 1
    assert i["errors"] == 1 and i["high_util"] == 1 and i["attention"] == 2 and i["no_data"] == 1
    sa = (await analyst.get("/api/devices/interfaces/summary", params={"device_id": a.id})).json()["interfaces"]
    assert sa["total"] == 30 and sa["high_util"] == 0
    d = (await analyst.get("/api/devices/interfaces/devices")).json()
    assert d["total"] == 2 and set(d["vendors"]) == {"cisco", "juniper"}
    by = {x["name"]: x for x in d["items"]}
    assert by[a.name]["interfaces"] == 30 and by[a.name]["up"] == 20 and by[a.name]["down"] == 9 and by[a.name]["with_errors"] == 1
    assert by[b.name]["interfaces"] == 2 and by[b.name]["state"] == "down" and by[b.name]["model"] == "MX204"
    assert [x["name"] for x in (await analyst.get("/api/devices/interfaces/devices", params={"q": "192.0.2.11"})).json()["items"]] == [a.name]
    assert [x["name"] for x in (await analyst.get("/api/devices/interfaces/devices", params={"q": "comm-sw"})).json()["items"]] == [a.name]
    assert [x["name"] for x in (await analyst.get("/api/devices/interfaces/devices", params={"device_type": "router"})).json()["items"]] == [b.name]


async def test_interface_detail_states_and_history_use_device_and_ifindex(api, db, ch):  # noqa: F811
    ch.command("TRUNCATE TABLE switch_if_samples")
    admin, a, b = await _two_devices(api, db)
    analyst = await As.login(api, "analyst1")
    now = datetime.now(timezone.utc).replace(microsecond=0)
    rows = []
    for k in range(6):
        ts = now - timedelta(minutes=10 - k)
        rows.append(_row(a.id, 1, ts, 1e6, 2e6, util=0.1, oper=1 if k < 3 else 0))     # A ifIndex 1 goes down after 3 polls
        rows.append(_row(b.id, 1, ts, 9e9, 1e9, util=90.0))                            # B ifIndex 1: different traffic, always up
    unreported = _row(a.id, 2, now - timedelta(minutes=2), 1e6, 1e6)
    unreported.update(in_errors=None, out_errors=None, in_discards=None, out_discards=None)
    rows.append(unreported)
    await ch.ainsert("switch_if_samples", rows, P.IF_COLS)
    info = (await analyst.get(f"/api/devices/{a.id}/interfaces/1")).json()
    assert info["device"]["name"] == a.name and info["device"]["address"] == "192.0.2.11" and info["interface"]["name"] == "Gi1/0/1"
    assert (await analyst.get(f"/api/devices/{b.id}/interfaces/1")).json()["interface"]["name"] == "xe-0/0/0"
    assert (await analyst.get(f"/api/devices/{a.id}/interfaces/999")).status_code == 404
    st = (await analyst.get(f"/api/devices/{a.id}/interfaces/1/states", params={"range": "1h"})).json()
    assert st["changes"] == 1 and [(p["oper"], p["samples"]) for p in st["periods"]] == [("up", 3), ("down", 3)]
    assert (await analyst.get(f"/api/devices/{b.id}/interfaces/1/states", params={"range": "1h"})).json()["changes"] == 0
    ba = (await analyst.get(f"/api/devices/{a.id}/interfaces/1/bandwidth", params={"range": "1h"})).json()
    bb = (await analyst.get(f"/api/devices/{b.id}/interfaces/1/bandwidth", params={"range": "1h"})).json()
    assert ba["device"]["id"] == a.id and bb["device"]["id"] == b.id
    assert max(p["rx_bps"] for p in ba["series"]["points"]) < 1e7 and min(p["rx_bps"] for p in bb["series"]["points"]) > 1e9
    # a device that did not report error / discard counters: unknown, not 0
    b2 = (await analyst.get(f"/api/devices/{a.id}/interfaces/2/bandwidth", params={"range": "1h"})).json()
    assert all(p["errors"] is None and p["in_discards"] is None for p in b2["series"]["points"])
    assert b2["stats"]["errors"] == {"in": None, "out": None} and b2["stats"]["discards"] == {"in": None, "out": None}
    assert ba["stats"]["errors"] == {"in": 0, "out": 0}                    # reported zero stays zero


async def test_site_scope_hides_other_sites(api, db):  # noqa: F811
    admin, a, b = await _two_devices(api, db)
    db.add(User(username="branch-eng", password_hash=hash_password(PW), role="analyst", products=["nms"], sites=["branch"]))
    await db.commit()
    h = await login(api, "branch-eng")
    r = (await api.get("/api/devices/interfaces", params={"limit": 1000}, headers=h)).json()
    assert {x["switch_id"] for x in r["items"]} == {b.id}
    assert (await api.get("/api/devices/interfaces", params={"device_id": a.id}, headers=h)).status_code == 404
    assert (await api.get(f"/api/devices/{a.id}/interfaces/1", headers=h)).status_code == 404
    assert (await api.get(f"/api/devices/{a.id}/interfaces/1/states", headers=h)).status_code == 404
    assert (await api.get("/api/devices/interfaces/summary", headers=h)).json()["interfaces"]["total"] == 2
    assert [x["id"] for x in (await api.get("/api/devices/interfaces/devices", headers=h)).json()["items"]] == [b.id]
    csv = await api.get("/api/devices/interfaces/export.csv", headers=h)
    assert a.name not in csv.text and "xe-0/0/0" in csv.text
    assert (await api.get("/api/devices/interfaces", params={"limit": 5000}, headers=h)).status_code == 422


def test_rates_keep_inbound_and_outbound_discards_apart():
    prev = {"name": "Gi1", "type": 6, "speed_bps": 1e9, "hc": True, "c": {"in_octets": 0, "out_octets": 0, "in_discards": 10, "out_discards": None}}
    cur = {"name": "Gi1", "type": 6, "speed_bps": 1e9, "hc": True, "c": {"in_octets": 7_500_000, "out_octets": 0, "in_discards": 14, "out_discards": None}}
    r = R.interface_rates(prev, cur, elapsed=60, uptime_prev=100, uptime_cur=6100, max_gap=300)
    assert r["in_discards"] == 4 and r["out_discards"] is None and r["rx_bps"] == 1_000_000
