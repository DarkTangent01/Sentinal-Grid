"""SIM discovery and reconciliation.

Discovery compares each SIM device with what Sentinel NMS last polled from its linked monitoring target (identity,
interfaces, interface IP addresses, VLANs, ENTITY-MIB hardware, LLDP/CDP neighbours). It never scans networks or
connects to devices: NMS already does that for approved targets with its own encrypted credentials, and SIM only reads
the results. Every difference becomes a reconciliation proposal (sim_recon_changes); nothing in SIM changes until a
person approves it. A rejected proposal is not raised again while the observation stays the same.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
from datetime import datetime, timedelta, timezone

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..db.models import (SimCable, SimDevice, SimDeviceType, SimDiscoveryJob, SimDiscoveryRun, SimInterface, SimInventoryItem,
                         SimIpAddress, SimReconChange, SimVlan, Switch, SwitchInterface, SwitchNeighbor, SwitchVlan)
from . import catalog as C
from . import history as H
from .components import kind_of

KEY_PREFIX = {"identity": "device:", "interfaces": "interface:", "ip_addresses": "ip:", "vlans": "vlan:",
              "inventory": "inventory:", "cables": "cable:"}
INV_KIND = {"chassis": "chassis", "module": "module", "power_supply": "power_supply", "fan": "fan", "stack": "stack_member",
            "port": "transceiver", "cpu": "module"}


def now() -> datetime:
    return datetime.now(timezone.utc)


def fingerprint(device_id: int, key: str, action: str, observed: dict) -> str:
    raw = json.dumps([device_id, key, action, observed], sort_keys=True, default=str)
    return hashlib.sha256(raw.encode()).hexdigest()[:64]


def _mac(v: str) -> str:
    h = "".join(c for c in (v or "").lower() if c in "0123456789abcdef")
    return ":".join(h[i:i + 2] for i in range(0, 12, 2)) if len(h) == 12 else ""


def _plen(mask: str, ip: str) -> int:
    try:
        return ipaddress.ip_network(f"{ip}/{mask}", strict=False).prefixlen if mask else (32 if ":" not in ip else 128)
    except ValueError:
        return 32 if ":" not in ip else 128


# ------------------------------------------------------------------ observation -> proposals
async def _vlan_index(s: AsyncSession, site_id: int) -> dict[int, SimVlan]:
    """VLANs a device at this site can use: the site's own, then global ones (no site, no group)."""
    rows = (await s.execute(select(SimVlan).where(or_(SimVlan.site_id == site_id, (SimVlan.site_id.is_(None)) & (SimVlan.group_id.is_(None))))
                            .order_by(SimVlan.site_id.is_(None)))).scalars().all()
    out: dict[int, SimVlan] = {}
    for v in rows:
        out.setdefault(v.vid, v)
    return out


async def propose(s: AsyncSession, d: SimDevice, sw: Switch, collect: set[str]) -> list[dict]:
    out: list[dict] = []

    def add(otype, oid, action, key, current, observed, summary):
        out.append({"object_type": otype, "object_id": oid, "action": action, "key": key, "current": current,
                    "observed": observed, "summary": summary[:255]})

    if "identity" in collect:
        obs = {"serial": sw.serial or "", "firmware": sw.firmware or "", "os": sw.os or "", "hostname": sw.sys_name or ""}
        cur = {"serial": d.serial, "firmware": d.firmware, "os": d.os, "hostname": d.hostname}
        dt = await s.get(SimDeviceType, d.device_type_id)
        if sw.model and dt and sw.model.strip().lower() != dt.model.strip().lower():
            obs["model"], cur["model"] = sw.model.strip(), dt.model
        diff = {k: v for k, v in obs.items() if v and v != cur.get(k)}
        if diff:
            add("device", d.id, "update", "device:identity", {k: cur.get(k) for k in diff}, diff,
                f"{d.name}: " + ", ".join(f"{k} {cur.get(k) or '—'} → {v}" for k, v in diff.items()))

    sifs = (await s.execute(select(SimInterface).where(SimInterface.device_id == d.id))).scalars().all()
    by_name = {i.name: i for i in sifs}
    nifs = (await s.execute(select(SwitchInterface).where(SwitchInterface.switch_id == sw.id, SwitchInterface.present.is_(True))
                            .order_by(SwitchInterface.ifindex))).scalars().all()
    ifname = {n.ifindex: (n.name or n.descr) for n in nifs}
    vlans = await _vlan_index(s, d.site_id)
    # VLANs the switch reports: an interface proposal may name one that is proposed in the same run (approvals apply
    # VLANs before interfaces), so a single approval round documents both.
    nv = (await s.execute(select(SwitchVlan).where(SwitchVlan.switch_id == sw.id, SwitchVlan.present.is_(True)))).scalars().all() \
        if "vlans" in collect else []
    reported_vids = {v.vlan_id for v in nv if 1 <= (v.vlan_id or 0) <= 4094}
    if "interfaces" in collect and nifs:
        seen = set()
        for n in nifs:
            name = (n.name or n.descr or "").strip()[:64]
            if not name or name in seen:
                continue
            seen.add(name)
            obs = {"name": name, "kind": {"svi": "virtual", "lag": "lag", "virtual": "virtual"}.get(n.kind or "", kind_of(name)),
                   "enabled": (n.admin or "up") != "down", "mtu": n.mtu, "speed_mbps": int(n.speed_bps // 1_000_000) if n.speed_bps else None,
                   "mac": _mac(n.mac), "description": (n.alias or "")[:255], "nms_ifindex": n.ifindex}
            vid = n.access_vlan if n.mode == "access" else n.native_vlan if n.mode == "trunk" else None
            if n.mode in ("access", "trunk"):
                obs["mode"] = "access" if n.mode == "access" else "tagged"
                if vid and (vid in vlans or vid in reported_vids):
                    obs["untagged_vid"] = vid
            cur_if = by_name.get(name)
            if cur_if is None:
                add("interface", None, "create", f"interface:{name}", {}, obs, f"{d.name}: new interface {name}")
                continue
            cur = {"enabled": cur_if.enabled, "mtu": cur_if.mtu, "speed_mbps": cur_if.speed_mbps, "mac": cur_if.mac,
                   "description": cur_if.description, "nms_ifindex": cur_if.nms_ifindex, "mode": cur_if.mode,
                   "untagged_vid": next((v.vid for v in vlans.values() if v.id == cur_if.untagged_vlan_id), None)}
            diff = {k: v for k, v in obs.items() if k in cur and v not in (None, "") and v != cur[k]}
            if diff:
                add("interface", cur_if.id, "update", f"interface:{name}", {k: cur[k] for k in diff}, diff,
                    f"{d.name} {name}: " + ", ".join(f"{k} {cur[k] if cur[k] not in (None, '') else '—'} → {v}" for k, v in diff.items()))
        for i in sifs:
            if i.source == "discovered" and i.name not in seen:
                add("interface", i.id, "remove", f"interface:{i.name}", {"name": i.name}, {},
                    f"{d.name}: interface {i.name} is no longer reported")

    if "ip_addresses" in collect:
        ips = ((sw.health or {}).get("routing") or {}).get("ip_interfaces") or []
        if_ids = {i.name: i.id for i in sifs}
        for a in ips:
            host = str(a.get("ip") or "")
            try:
                ipaddress.ip_address(host)
            except ValueError:
                continue
            iname = ifname.get(a.get("ifindex"), "")
            obs = {"address": f"{host}/{_plen(a.get('mask') or '', host)}", "interface": iname}
            rows = (await s.execute(select(SimIpAddress).where(SimIpAddress.host == host, SimIpAddress.vrf_id.is_(None)))).scalars().all()
            if not rows:
                add("ip_address", None, "create", f"ip:{host}", {}, obs, f"{d.name}: new address {obs['address']}" + (f" on {iname}" if iname else ""))
                continue
            r = rows[0]
            want_if = if_ids.get(iname)
            if iname and want_if and r.interface_id != want_if:
                cur_if = (await s.get(SimInterface, r.interface_id)) if r.interface_id else None
                add("ip_address", r.id, "update", f"ip:{host}", {"interface": cur_if.name if cur_if else ""}, {"interface": iname},
                    f"{d.name}: {host} is on {iname}" + (f" (SIM: {cur_if.name})" if cur_if else " (SIM: unassigned)"))

    if "vlans" in collect:
        # VLANs belong to the site: a VLAN another device at the site already proposes is not proposed again
        site_devs = select(SimDevice.id).where(SimDevice.site_id == d.site_id, SimDevice.id != d.id)
        others = set((await s.execute(select(SimReconChange.key).where(
            SimReconChange.object_type == "vlan", SimReconChange.status == "pending", SimReconChange.device_id.in_(site_devs)))).scalars())
        for v in nv:
            if not 1 <= (v.vlan_id or 0) <= 4094:
                continue
            obs = {"vid": v.vlan_id, "name": (v.name or "")[:128]}
            cur = vlans.get(v.vlan_id)
            if f"vlan:{v.vlan_id}" in others:
                continue
            if cur is None:
                add("vlan", None, "create", f"vlan:{v.vlan_id}", {}, obs, f"{d.name}: VLAN {v.vlan_id} {v.name or ''} is not documented at the site")
            elif v.name and cur.name != v.name and cur.site_id == d.site_id:
                add("vlan", cur.id, "update", f"vlan:{v.vlan_id}", {"name": cur.name}, {"name": v.name[:128]},
                    f"VLAN {v.vlan_id}: name {cur.name or '—'} → {v.name}")

    if "inventory" in collect:
        inv = (sw.health or {}).get("inventory") or []
        have = (await s.execute(select(SimInventoryItem).where(SimInventoryItem.device_id == d.id))).scalars().all()
        by_key = {(i.serial or i.name): i for i in have}
        seen = set()
        for it in inv:
            cls = it.get("class") or "other"
            if cls in ("sensor", "container", "backplane", "unknown", "other") and not it.get("serial"):
                continue
            name = (it.get("name") or it.get("descr") or "").strip()[:128]
            if not name:
                continue
            key = (it.get("serial") or name)
            if key in seen:
                continue
            seen.add(key)
            obs = {"name": name, "kind": INV_KIND.get(cls, "other"), "part_id": (it.get("model") or "")[:128], "serial": (it.get("serial") or "")[:128],
                   "hw_revision": (it.get("hw") or "")[:64], "sw_revision": (it.get("sw") or "")[:128], "description": (it.get("descr") or "")[:255]}
            cur = by_key.get(key)
            if cur is None:
                add("inventory_item", None, "create", f"inventory:{key}", {}, obs, f"{d.name}: hardware {name}" + (f" ({obs['serial']})" if obs["serial"] else ""))
                continue
            cur_d = {k: getattr(cur, k) for k in obs}
            diff = {k: v for k, v in obs.items() if v and v != cur_d[k]}
            if diff:
                add("inventory_item", cur.id, "update", f"inventory:{key}", {k: cur_d[k] for k in diff}, diff, f"{d.name} {name}: hardware details changed")
        for i in have:
            if i.source == "discovered" and (i.serial or i.name) not in seen and inv:
                add("inventory_item", i.id, "remove", f"inventory:{i.serial or i.name}", {"name": i.name, "serial": i.serial}, {},
                    f"{d.name}: hardware {i.name} is no longer reported")

    if "cables" in collect:
        out += await _cable_proposals(s, d, sw, by_name)
    return out


async def _cable_proposals(s: AsyncSession, d: SimDevice, sw: Switch, by_name: dict[str, SimInterface]) -> list[dict]:
    """An LLDP / CDP neighbour that is another SIM device, where both interfaces exist in SIM and neither is cabled."""
    out = []
    nbrs = (await s.execute(select(SwitchNeighbor).where(SwitchNeighbor.switch_id == sw.id, SwitchNeighbor.present.is_(True)))).scalars().all()
    if not nbrs:
        return out
    peers = (await s.execute(select(SimDevice, Switch).join(Switch, Switch.id == SimDevice.nms_device_id)
                             .where(SimDevice.archived_at.is_(None), SimDevice.id != d.id))).all()
    idx: dict[str, SimDevice] = {}
    for pd, psw in peers:
        for k in (pd.name, pd.hostname, psw.name, psw.sys_name, psw.address, pd.primary_ip):
            if k:
                idx.setdefault(k.lower().split(".")[0] if not k[0].isdigit() else k.lower(), pd)
    cabled = set((await s.execute(select(SimCable.a_interface_id))).scalars()) | \
        set(x for x in (await s.execute(select(SimCable.b_interface_id))).scalars() if x)
    for n in nbrs:
        peer = None
        for k in (n.remote_name, n.remote_mgmt_ip):
            if k:
                peer = idx.get(k.lower() if k[0].isdigit() else k.lower().split(".")[0])
                if peer:
                    break
        if peer is None:
            continue
        a = by_name.get(n.local_port)
        b = (await s.execute(select(SimInterface).where(SimInterface.device_id == peer.id,
                                                       SimInterface.name.in_([x for x in (n.remote_port, n.remote_port_desc) if x]))))
        b = b.scalars().first()
        if a is None or b is None or a.id in cabled or b.id in cabled:
            continue
        lo, hi = sorted([(d.name, a.name, a.id), (peer.name, b.name, b.id)])
        key = f"cable:{lo[0]}:{lo[1]}~{hi[0]}:{hi[1]}"
        out.append({"object_type": "cable", "object_id": None, "action": "create", "key": key[:255], "current": {},
                    "observed": {"a_interface_id": a.id, "b_interface_id": b.id, "a": f"{d.name} {a.name}", "b": f"{peer.name} {b.name}",
                                 "protocol": n.protocol},
                    "summary": f"{n.protocol.upper()} sees {d.name} {a.name} ↔ {peer.name} {b.name}; no cable is documented"[:255]})
    return out


# ------------------------------------------------------------------ runs
async def targets(s: AsyncSession, site_ids: list[int] | None = None, device_ids: list[int] | None = None) -> list[tuple[SimDevice, Switch | None]]:
    q = select(SimDevice, Switch).outerjoin(Switch, Switch.id == SimDevice.nms_device_id).where(SimDevice.archived_at.is_(None))
    if device_ids:
        q = q.where(SimDevice.id.in_(device_ids))
    elif site_ids:
        q = q.where(SimDevice.site_id.in_(site_ids))
    return list((await s.execute(q.order_by(SimDevice.name))).all())


async def record_proposals(s: AsyncSession, run_id: int | None, d: SimDevice, props: list[dict], collect: set[str]) -> dict:
    """Store proposals: same pending difference -> kept; changed observation -> the old one is superseded; a difference
    someone rejected stays rejected while the observation is the same; a pending difference that is gone is superseded."""
    stats = {"new": 0, "kept": 0, "superseded": 0, "rejected_before": 0}
    existing = (await s.execute(select(SimReconChange).where(SimReconChange.device_id == d.id,
                                                             SimReconChange.status.in_(("pending", "rejected"))))).scalars().all()
    pending = {}
    rejected = set()
    for c in existing:
        if c.status == "pending":
            pending.setdefault(c.key, []).append(c)
        else:
            rejected.add(c.fingerprint)
    keys = set()
    for p in props:
        fp = fingerprint(d.id, p["key"], p["action"], p["observed"])
        keys.add(p["key"])
        if fp in rejected:
            stats["rejected_before"] += 1
            continue
        same = [c for c in pending.get(p["key"], []) if c.fingerprint == fp]
        for c in pending.get(p["key"], []):
            if c.fingerprint != fp:
                c.status, c.decided_at, c.note = "superseded", now(), "a newer observation replaced it"
                stats["superseded"] += 1
        if same:
            stats["kept"] += 1
            continue
        s.add(SimReconChange(run_id=run_id, device_id=d.id, fingerprint=fp, **p))
        stats["new"] += 1
    prefixes = tuple(KEY_PREFIX[c] for c in collect)
    for key, rows in pending.items():
        if key not in keys and key.startswith(prefixes):
            for c in rows:
                c.status, c.decided_at, c.note = "superseded", now(), "no longer observed"
                stats["superseded"] += 1
    return stats


async def run(s: AsyncSession, *, requested_by: str, trigger: str = "manual", job: SimDiscoveryJob | None = None,
              site_ids: list[int] | None = None, device_ids: list[int] | None = None, collect: list[str] | None = None) -> SimDiscoveryRun:
    col = set(collect or (job.collect if job else None) or C.DISCOVERY_COLLECT) & set(C.DISCOVERY_COLLECT)
    r = SimDiscoveryRun(job_id=job.id if job else None, status="running", trigger=trigger, requested_by=requested_by, started_at=now())
    s.add(r)
    await s.flush()
    stats = {"devices": 0, "not_linked": 0, "no_data": 0, "new": 0, "kept": 0, "superseded": 0, "rejected_before": 0, "by_type": {},
             "collect": sorted(col)}
    try:
        for d, sw in await targets(s, site_ids if site_ids is not None else (job.site_ids if job else None),
                                   device_ids if device_ids is not None else (job.device_ids if job else None)):
            if sw is None:
                stats["not_linked"] += 1
                continue
            if sw.last_success_at is None:     # NMS has never polled it successfully: nothing to compare
                stats["no_data"] += 1
                continue
            props = await propose(s, d, sw, col)
            st = await record_proposals(s, r.id, d, props, col)
            for k in ("new", "kept", "superseded", "rejected_before"):
                stats[k] += st[k]
            for p in props:
                stats["by_type"][p["object_type"]] = stats["by_type"].get(p["object_type"], 0) + 1
            d.last_discovered_at = now()
            stats["devices"] += 1
        r.status = "done"
    except Exception as e:  # recorded on the run; the caller commits
        r.status, r.error = "failed", f"{type(e).__name__}: {e}"[:2000]
    r.finished_at, r.stats = now(), stats
    if job is not None:
        job.last_run_at = r.finished_at
        job.next_run_at = r.finished_at + timedelta(minutes=job.interval_minutes) if job.interval_minutes else None
    return r


async def run_due(ch, s: AsyncSession) -> dict:
    """Worker loop body: run the scheduled jobs that are due."""
    jobs = (await s.execute(select(SimDiscoveryJob).where(SimDiscoveryJob.enabled.is_(True), SimDiscoveryJob.interval_minutes > 0,
                                                          or_(SimDiscoveryJob.next_run_at.is_(None), SimDiscoveryJob.next_run_at <= now())))).scalars().all()
    done = {}
    for j in jobs:
        r = await run(s, requested_by="scheduler", trigger="schedule", job=j)
        await s.commit()
        done[j.name] = r.status
    return done


# ------------------------------------------------------------------ applying an approved proposal
class ApplyError(Exception):
    pass


async def apply(s: AsyncSession, c: SimReconChange, user, client_ip: str = "") -> None:
    """Apply one approved difference to SIM, recorded in sim_changes under the approver."""
    d = await s.get(SimDevice, c.device_id)
    if d is None:
        raise ApplyError("the device no longer exists")
    o = c.observed or {}
    ts = now()

    def rec(otype, oid, action, repr_, changes):
        H.record(s, user=user, action=action, object_type=otype, object_id=oid, repr_=repr_, changes=changes, client_ip=client_ip)

    vlans = await _vlan_index(s, d.site_id)
    if c.object_type == "device":
        before = H.snapshot(d)
        for k in ("serial", "firmware", "os", "hostname"):
            if k in o:
                setattr(d, k, o[k])
        if "model" in o:
            cur = await s.get(SimDeviceType, d.device_type_id)
            t = (await s.execute(select(SimDeviceType).where(SimDeviceType.manufacturer_id == cur.manufacturer_id,
                                                             SimDeviceType.model == o["model"]))).scalars().first()
            if t is None:
                t = SimDeviceType(manufacturer_id=cur.manufacturer_id, model=o["model"], slug=C.slugify(f"{cur.manufacturer_id}-{o['model']}"),
                                  u_height=cur.u_height, platform=cur.platform)
                s.add(t)
                await s.flush()
            d.device_type_id = t.id
        d.last_synced_at, d.updated_at = ts, ts
        rec("device", d.id, "update", d.name, H.diff(before, H.snapshot(d)))
    elif c.object_type == "interface":
        if c.action == "create":
            if (await s.execute(select(SimInterface.id).where(SimInterface.device_id == d.id, SimInterface.name == o["name"]))).first():
                raise ApplyError(f"interface {o['name']} already exists")
            v = vlans.get(o.get("untagged_vid"))
            i = SimInterface(device_id=d.id, name=o["name"], kind=o.get("kind") or "physical", enabled=o.get("enabled", True), mtu=o.get("mtu"),
                             speed_mbps=o.get("speed_mbps"), mac=o.get("mac") or "", description=o.get("description") or "",
                             nms_ifindex=o.get("nms_ifindex"), mode=o.get("mode") or "", untagged_vlan_id=v.id if v else None,
                             source="discovered", last_seen_at=ts)
            s.add(i)
            await s.flush()
            rec("interface", i.id, "create", f"{d.name} {i.name}", {k: [None, v] for k, v in o.items() if v not in (None, "")})
        else:
            i = await s.get(SimInterface, c.object_id) if c.object_id else None
            if i is None or i.device_id != d.id:
                raise ApplyError("the interface no longer exists")
            if c.action == "remove":
                if (await s.execute(select(SimCable.id).where(or_(SimCable.a_interface_id == i.id, SimCable.b_interface_id == i.id)))).first():
                    raise ApplyError(f"{i.name} has a documented cable; remove the cable first")
                snap = H.snapshot(i)
                await s.delete(i)
                rec("interface", c.object_id, "delete", f"{d.name} {snap['name']}", {k: [v, None] for k, v in snap.items() if v not in (None, "", [], {})})
            else:
                before = H.snapshot(i)
                for k in ("enabled", "mtu", "speed_mbps", "mac", "description", "nms_ifindex", "mode"):
                    if k in o:
                        setattr(i, k, o[k])
                if "untagged_vid" in o:
                    v = vlans.get(o["untagged_vid"])
                    i.untagged_vlan_id = v.id if v else i.untagged_vlan_id
                i.last_seen_at, i.updated_at = ts, ts
                rec("interface", i.id, "update", f"{d.name} {i.name}", H.diff(before, H.snapshot(i)))
    elif c.object_type == "ip_address":
        iface = (await s.execute(select(SimInterface).where(SimInterface.device_id == d.id, SimInterface.name == o.get("interface")))).scalars().first() \
            if o.get("interface") else None
        if c.action == "create":
            addr = ipaddress.ip_interface(o["address"])
            if (await s.execute(select(SimIpAddress.id).where(SimIpAddress.host == str(addr.ip), SimIpAddress.vrf_id.is_(None)))).first():
                raise ApplyError(f"{addr.ip} is already documented")
            a = SimIpAddress(address=addr.with_prefixlen, host=str(addr.ip), family=addr.version, interface_id=iface.id if iface else None,
                             source="discovered", last_seen_at=ts)
            s.add(a)
            await s.flush()
            rec("ip_address", a.id, "create", a.address, {"address": [None, a.address], "interface_id": [None, a.interface_id]})
        else:
            a = await s.get(SimIpAddress, c.object_id) if c.object_id else None
            if a is None:
                raise ApplyError("the address no longer exists")
            if iface is None:
                raise ApplyError(f"interface {o.get('interface')} is not documented on {d.name}")
            old = a.interface_id
            a.interface_id, a.last_seen_at, a.updated_at = iface.id, ts, ts
            rec("ip_address", a.id, "update", a.address, {"interface_id": [old, iface.id]})
    elif c.object_type == "vlan":
        if c.action == "create":
            if o["vid"] in vlans:
                raise ApplyError(f"VLAN {o['vid']} is already documented for this site")
            v = SimVlan(vid=o["vid"], name=o.get("name") or "", site_id=d.site_id, source="discovered")
            s.add(v)
            await s.flush()
            rec("vlan", v.id, "create", f"{v.vid} {v.name}", {"vid": [None, v.vid], "name": [None, v.name], "site_id": [None, v.site_id]})
        else:
            v = await s.get(SimVlan, c.object_id) if c.object_id else None
            if v is None:
                raise ApplyError("the VLAN no longer exists")
            old = v.name
            v.name, v.updated_at = o["name"], ts
            rec("vlan", v.id, "update", f"{v.vid} {v.name}", {"name": [old, v.name]})
    elif c.object_type == "inventory_item":
        if c.action == "create":
            it = SimInventoryItem(device_id=d.id, source="discovered", last_seen_at=ts, **{k: o.get(k) or "" for k in
                                  ("name", "kind", "part_id", "serial", "hw_revision", "sw_revision", "description")})
            it.kind = it.kind or "other"
            s.add(it)
            await s.flush()
            rec("inventory_item", it.id, "create", f"{d.name} {it.name}", {k: [None, v] for k, v in o.items() if v})
        else:
            it = await s.get(SimInventoryItem, c.object_id) if c.object_id else None
            if it is None:
                raise ApplyError("the hardware item no longer exists")
            if c.action == "remove":
                snap = H.snapshot(it)
                await s.delete(it)
                rec("inventory_item", c.object_id, "delete", f"{d.name} {snap['name']}", {k: [v, None] for k, v in snap.items() if v})
            else:
                before = H.snapshot(it)
                for k, v in o.items():
                    setattr(it, k, v)
                it.last_seen_at, it.updated_at = ts, ts
                rec("inventory_item", it.id, "update", f"{d.name} {it.name}", H.diff(before, H.snapshot(it)))
    elif c.object_type == "cable":
        a, b = o.get("a_interface_id"), o.get("b_interface_id")
        if not await s.get(SimInterface, a) or not await s.get(SimInterface, b):
            raise ApplyError("an interface of this link no longer exists")
        used = (await s.execute(select(SimCable.id).where(or_(SimCable.a_interface_id.in_([a, b]), SimCable.b_interface_id.in_([a, b]))))).first()
        if used:
            raise ApplyError("one of the interfaces already has a cable")
        cb = SimCable(a_interface_id=a, b_interface_id=b, status="connected", source="discovered",
                      description=f"from {o.get('protocol', 'lldp').upper()}"[:255])
        s.add(cb)
        await s.flush()
        rec("cable", cb.id, "create", f"{o.get('a')} ↔ {o.get('b')}", {"a_interface_id": [None, a], "b_interface_id": [None, b]})
    else:
        raise ApplyError(f"unknown object type {c.object_type}")
