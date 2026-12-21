"""Sentinel SIM DCIM (M2-M4): device interfaces, console / power ports and hardware items, cables, racks and their
elevations, power panels and feeds, providers, circuits and their terminations, and the topology graph.

The topology keeps documented links (SIM cables), discovered links (LLDP / CDP neighbours that Sentinel NMS polls) and
inferred links (a SIM interface MAC address learned on another device's port) apart, and never merges them silently.
No `from __future__ import annotations`: request models go to the CRUD factory (api/sim_crud.py).
"""
import re
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..db.models import (SimCable, SimCircuit, SimCircuitTermination, SimDevice, SimDeviceRole, SimDeviceType, SimInterface,
                         SimInventoryItem, SimIpAddress, SimLocation, SimPort, SimPowerFeed, SimPowerPanel, SimProvider, SimRack,
                         SimSite, SimTenant, SimVlan, Switch, SwitchInterface, SwitchMac, SwitchNeighbor, User)
from ..db.pg import get_session
from ..sim import catalog as C
from ..sim import components
from ..sim import history as H
from ..sim import rbac
from .deps import client_ip, iso
from .sim import MAX_LIMIT, VIEW, _commit, _get, now
from .sim_crud import Crud, by_device, check_site_id, ser, visible_site_ids

router = APIRouter(prefix="/api/sim", tags=["sim"])
DEV = rbac.require("sim.device.manage")


def _422(msg: str):
    raise HTTPException(422, msg)


def natural(v: str):
    return [int(t) if t.isdigit() else t.lower() for t in re.split(r"(\d+)", v or "")]


async def _device_site(s, data, obj) -> int | None:
    did = data.get("device_id", obj.device_id if obj is not None else None)
    d = await _get(s, SimDevice, did, "device")
    return d.site_id


def _mac(v: str) -> str:
    h = "".join(c for c in (v or "").lower() if c in "0123456789abcdef")
    if not v:
        return ""
    if len(h) != 12:
        _422(f"{v!r} is not a MAC address")
    return ":".join(h[i:i + 2] for i in range(0, 12, 2))


# ------------------------------------------------------------------ interfaces
class InterfaceIn(BaseModel):
    device_id: int
    name: str = Field(min_length=1, max_length=64)
    label: str = Field("", max_length=64)
    type: str = Field("", max_length=32)
    kind: str = ""
    enabled: bool = True
    mgmt_only: bool = False
    mtu: int | None = Field(None, ge=64, le=65536)
    speed_mbps: int | None = Field(None, ge=0, le=10_000_000)
    mac: str = Field("", max_length=32)
    description: str = Field("", max_length=255)
    mode: str = ""
    untagged_vlan_id: int | None = None
    tagged_vlans: list[int] = Field(default_factory=list, max_length=4094)
    lag_id: int | None = None


class InterfacePatch(BaseModel):
    name: str | None = Field(None, min_length=1, max_length=64)
    label: str | None = Field(None, max_length=64)
    type: str | None = Field(None, max_length=32)
    kind: str | None = None
    enabled: bool | None = None
    mgmt_only: bool | None = None
    mtu: int | None = Field(None, ge=64, le=65536)
    speed_mbps: int | None = Field(None, ge=0, le=10_000_000)
    mac: str | None = Field(None, max_length=32)
    description: str | None = Field(None, max_length=255)
    mode: str | None = None
    untagged_vlan_id: int | None = None
    tagged_vlans: list[int] | None = Field(None, max_length=4094)
    lag_id: int | None = None
    version: str | None = None


async def usable_vlans(s, site_id: int) -> dict[int, SimVlan]:
    """VLANs an interface at this site may carry: the site's, its groups', and global ones."""
    rows = (await s.execute(select(SimVlan).where(or_(SimVlan.site_id == site_id, SimVlan.site_id.is_(None))))).scalars().all()
    return {v.id: v for v in rows}


async def interface_check(s, data: dict, obj) -> dict:
    g = lambda k: data[k] if k in data else (getattr(obj, k) if obj is not None else None)  # noqa: E731
    d = await _get(s, SimDevice, g("device_id"), "device")
    if "name" in data:
        data["name"] = data["name"].strip()
    if data.get("kind") in ("", None) and obj is None:
        data["kind"] = components.kind_of(data["name"], data.get("type") or "")
    if data.get("kind") is not None and data["kind"] not in C.INTERFACE_KINDS:
        _422(f"kind must be one of {', '.join(C.INTERFACE_KINDS)}")
    if data.get("mode") is not None and data["mode"] not in C.INTERFACE_MODES:
        _422("mode must be access, tagged, tagged-all or empty")
    if "mac" in data:
        data["mac"] = _mac(data["mac"] or "")
    vlans = await usable_vlans(s, d.site_id)
    mode = g("mode") or ""
    if g("untagged_vlan_id") is not None and g("untagged_vlan_id") not in vlans:
        _422("the untagged VLAN is not available at this device's site")
    tagged = g("tagged_vlans") or []
    bad = [v for v in tagged if v not in vlans]
    if bad:
        _422(f"VLAN id(s) {', '.join(map(str, bad))} are not available at this device's site")
    if mode != "tagged" and tagged:
        data["tagged_vlans"] = []
    if not mode and g("untagged_vlan_id") is not None:
        _422("choose a mode (access or tagged) before assigning VLANs")
    if g("lag_id") is not None:
        lag = await _get(s, SimInterface, g("lag_id"), "LAG interface")
        if lag.device_id != d.id or lag.kind != "lag":
            _422("the parent LAG must be a LAG interface of the same device")
        if obj is not None and lag.id == obj.id:
            _422("an interface cannot be its own LAG")
    return data


async def _if_validate(s, user, data, obj):
    return await interface_check(s, data, obj)


async def interfaces_out(s, rows: list[SimInterface], items: list[dict]) -> list[dict]:
    if not rows:
        return items
    ids = [r.id for r in rows]
    devs = {d.id: d for d in (await s.execute(select(SimDevice).where(SimDevice.id.in_({r.device_id for r in rows})))).scalars()}
    vids = {r.untagged_vlan_id for r in rows if r.untagged_vlan_id} | {v for r in rows for v in (r.tagged_vlans or [])}
    vl = {v.id: v for v in (await s.execute(select(SimVlan).where(SimVlan.id.in_(vids)))).scalars()} if vids else {}
    lags = {i.id: i.name for i in (await s.execute(select(SimInterface).where(SimInterface.id.in_({r.lag_id for r in rows if r.lag_id})))).scalars()}
    ips: dict[int, list] = {}
    for a in (await s.execute(select(SimIpAddress).where(SimIpAddress.interface_id.in_(ids)))).scalars():
        ips.setdefault(a.interface_id, []).append({"id": a.id, "address": a.address, "role": a.role, "status": a.status})
    peers = await cable_peers(s, ids)
    nms: dict = {}
    sw_ids = {d.nms_device_id for d in devs.values() if d.nms_device_id}
    if sw_ids:
        for n in (await s.execute(select(SwitchInterface).where(SwitchInterface.switch_id.in_(sw_ids), SwitchInterface.present.is_(True)))).scalars():
            nms[(n.switch_id, n.ifindex)] = n
            nms.setdefault((n.switch_id, n.name), n)
    for r, it in zip(rows, items):
        d = devs.get(r.device_id)
        n = None
        if d and d.nms_device_id:
            n = nms.get((d.nms_device_id, r.nms_ifindex)) if r.nms_ifindex is not None else None
            n = n or nms.get((d.nms_device_id, r.name))
        it.update(device=d.name if d else None,
                  untagged_vlan={"id": r.untagged_vlan_id, "vid": vl[r.untagged_vlan_id].vid, "name": vl[r.untagged_vlan_id].name}
                  if r.untagged_vlan_id in vl else None,
                  tagged=[{"id": v, "vid": vl[v].vid, "name": vl[v].name} for v in (r.tagged_vlans or []) if v in vl],
                  lag=lags.get(r.lag_id), ip_addresses=ips.get(r.id, []), cable=peers.get(r.id), last_seen_at=iso(r.last_seen_at),
                  nms={"oper": n.oper, "admin": n.admin, "speed_mbps": int(n.speed_bps // 1_000_000) if n.speed_bps else None,
                       "rx_util": n.rx_util, "tx_util": n.tx_util, "ifindex": n.ifindex, "switch_id": n.switch_id} if n else None)
    return items


async def _if_decorate(s, rows, items, detail=False):
    return await interfaces_out(s, rows, items)


async def _if_delete_check(s, i):
    if (await s.execute(select(SimCable.id).where(or_(SimCable.a_interface_id == i.id, SimCable.b_interface_id == i.id)))).first():
        raise HTTPException(409, "the interface has a documented cable; remove the cable first")


IF_CRUD = Crud(router, "/interfaces", SimInterface, otype="interface", what="interface", perm="sim.device.manage", In=InterfaceIn,
               Patch=InterfacePatch, validate=_if_validate, decorate=_if_decorate, site_of=_device_site, with_list=False,
               delete_check=_if_delete_check, refs=[(SimInterface, SimInterface.lag_id, "LAG member interface(s)")])


@router.get("/interfaces")
async def interface_list(device_id: int | None = None, site_id: int | None = None, q: str | None = Query(None, max_length=128),
                         kind: str | None = Query(None, max_length=16), vlan_id: int | None = None, cabled: bool | None = None,
                         enabled: bool | None = None, source: str | None = Query(None, max_length=16),
                         limit: int = Query(100, ge=1, le=2000), offset: int = Query(0, ge=0),
                         user: User = Depends(VIEW), s: AsyncSession = Depends(get_session)):
    """Interfaces in natural order (Gi1/0/2 before Gi1/0/10), per device or across the inventory."""
    stmt = select(SimInterface, SimDevice.name).join(SimDevice, SimDevice.id == SimInterface.device_id).where(SimDevice.archived_at.is_(None))
    if device_id is not None:
        stmt = stmt.where(SimInterface.device_id == device_id)
    if site_id is not None:
        stmt = stmt.where(SimDevice.site_id == site_id)
    for col, v in ((SimInterface.kind, kind), (SimInterface.enabled, enabled), (SimInterface.source, source)):
        if v is not None:
            stmt = stmt.where(col == v)
    if q:
        pat = f"%{q.strip().lower()}%"
        stmt = stmt.where(or_(func.lower(SimInterface.name).like(pat), func.lower(SimInterface.description).like(pat),
                              func.lower(SimInterface.mac).like(pat), func.lower(SimDevice.name).like(pat)))
    vis = await visible_site_ids(s, user)
    if vis is not None:
        stmt = stmt.where(SimDevice.site_id.in_(vis or {-1}))
    rows = (await s.execute(stmt)).all()
    if vlan_id is not None:
        rows = [(i, n) for i, n in rows if i.untagged_vlan_id == vlan_id or vlan_id in (i.tagged_vlans or [])]
    if cabled is not None:
        used = set((await s.execute(select(SimCable.a_interface_id))).scalars()) | {x for x in (await s.execute(select(SimCable.b_interface_id))).scalars() if x}
        rows = [(i, n) for i, n in rows if (i.id in used) == cabled]
    rows.sort(key=lambda r: (natural(r[1]), natural(r[0].name)))
    page = [i for i, _ in rows[offset:offset + limit]]
    return {"items": await interfaces_out(s, page, [ser(i) for i in page]), "total": len(rows)}


class BulkIfIn(BaseModel):
    ids: list[int] = Field(min_length=1, max_length=1000)
    set: dict = Field(default_factory=dict)


@router.post("/interfaces/bulk")
async def interface_bulk(body: BulkIfIn, request: Request, user: User = Depends(DEV), s: AsyncSession = Depends(get_session)):
    """Set enabled, mode, VLANs, MTU or description on many interfaces of one device at once (all or nothing)."""
    allowed = {"enabled", "mode", "untagged_vlan_id", "tagged_vlans", "mtu", "description", "mgmt_only"}
    bad = set(body.set) - allowed
    if bad or not body.set:
        _422(f"bulk fields: {', '.join(sorted(allowed))}")
    rows = (await s.execute(select(SimInterface).where(SimInterface.id.in_(body.ids)))).scalars().all()
    if len(rows) != len(set(body.ids)):
        raise HTTPException(404, "interface not found")
    for i in rows:
        await check_site_id(s, user, await _device_site(s, {}, i))
    for i in rows:
        data = await interface_check(s, dict(body.set), i)
        before = H.snapshot(i)
        for k, v in data.items():
            setattr(i, k, v)
        ch = H.diff(before, H.snapshot(i))
        if ch:
            i.updated_at = now()
            H.record(s, user=user, action="update", object_type="interface", object_id=i.id, repr_=i.name, changes=ch, client_ip=client_ip(request))
    await _commit(s, "interface")
    return {"updated": len(rows)}


@router.post("/devices/{did}/components/sync")
async def components_sync(did: int, request: Request, user: User = Depends(DEV), s: AsyncSession = Depends(get_session)):
    """Add the device type's interfaces and ports that the device does not have yet. Nothing existing changes."""
    d = await _get(s, SimDevice, did, "device")
    await check_site_id(s, user, d.site_id)
    added = await components.instantiate(s, d.id, d.device_type_id)
    if sum(added.values()):
        H.record(s, user=user, action="update", object_type="device", object_id=d.id, repr_=d.name,
                 changes={"components": [None, f"added {added['interfaces']} interface(s), {added['ports']} port(s) from the device type"]},
                 client_ip=client_ip(request))
        await _commit(s, "device")
    return added


# ------------------------------------------------------------------ ports and hardware items
class PortIn(BaseModel):
    device_id: int
    kind: Literal["console", "power_port", "power_outlet"]
    name: str = Field(min_length=1, max_length=64)
    type: str = Field("", max_length=32)
    maximum_draw: int | None = Field(None, ge=0, le=100_000)
    allocated_draw: int | None = Field(None, ge=0, le=100_000)
    power_feed_id: int | None = None
    description: str = Field("", max_length=255)


class PortPatch(BaseModel):
    name: str | None = Field(None, min_length=1, max_length=64)
    type: str | None = Field(None, max_length=32)
    maximum_draw: int | None = Field(None, ge=0, le=100_000)
    allocated_draw: int | None = Field(None, ge=0, le=100_000)
    power_feed_id: int | None = None
    description: str | None = Field(None, max_length=255)
    version: str | None = None


async def _port_validate(s, user, data, obj):
    d = await _get(s, SimDevice, data.get("device_id", obj.device_id if obj else None), "device")
    fid = data.get("power_feed_id")
    if fid is not None:
        if (data.get("kind") or obj.kind) != "power_port":
            _422("only power ports connect to a power feed")
        f = await _get(s, SimPowerFeed, fid, "power feed")
        p = await s.get(SimPowerPanel, f.panel_id)
        if p.site_id != d.site_id:
            _422("the power feed is at another site")
    return data


async def _port_decorate(s, rows, items, detail=False):
    feeds = {f.id: f.name for f in (await s.execute(select(SimPowerFeed).where(SimPowerFeed.id.in_({r.power_feed_id for r in rows if r.power_feed_id})))).scalars()}
    for r, it in zip(rows, items):
        it["power_feed"] = feeds.get(r.power_feed_id)
    return items


Crud(router, "/ports", SimPort, otype="port", what="port", perm="sim.device.manage", In=PortIn, Patch=PortPatch,
     filters={"device_id": SimPort.device_id, "kind": SimPort.kind, "power_feed_id": SimPort.power_feed_id},
     sort={"name": SimPort.name, "kind": SimPort.kind}, validate=_port_validate, decorate=_port_decorate, site_of=_device_site,
     scope_filter=by_device(SimPort))


class ItemIn(BaseModel):
    device_id: int
    name: str = Field(min_length=1, max_length=128)
    kind: str = "other"
    part_id: str = Field("", max_length=128)
    serial: str = Field("", max_length=128)
    hw_revision: str = Field("", max_length=64)
    sw_revision: str = Field("", max_length=128)
    description: str = Field("", max_length=255)


class ItemPatch(BaseModel):
    name: str | None = Field(None, min_length=1, max_length=128)
    kind: str | None = None
    part_id: str | None = Field(None, max_length=128)
    serial: str | None = Field(None, max_length=128)
    hw_revision: str | None = Field(None, max_length=64)
    sw_revision: str | None = Field(None, max_length=128)
    description: str | None = Field(None, max_length=255)
    version: str | None = None


async def _item_validate(s, user, data, obj):
    if data.get("kind") is not None and data["kind"] not in C.INVENTORY_KINDS:
        _422(f"kind must be one of {', '.join(C.INVENTORY_KINDS)}")
    await _get(s, SimDevice, data.get("device_id", obj.device_id if obj else None), "device")
    return data


Crud(router, "/inventory-items", SimInventoryItem, otype="inventory_item", what="hardware item", perm="sim.device.manage", In=ItemIn,
     Patch=ItemPatch, filters={"device_id": SimInventoryItem.device_id, "kind": SimInventoryItem.kind, "serial": SimInventoryItem.serial},
     search=(SimInventoryItem.name, SimInventoryItem.serial, SimInventoryItem.part_id), sort={"name": SimInventoryItem.name,
     "kind": SimInventoryItem.kind, "serial": SimInventoryItem.serial}, validate=_item_validate, site_of=_device_site,
     scope_filter=by_device(SimInventoryItem))


# ------------------------------------------------------------------ cables
class CableIn(BaseModel):
    a_interface_id: int
    b_interface_id: int | None = None
    b_termination_id: int | None = None
    label: str = Field("", max_length=64)
    type: str = ""
    status: str = "connected"
    color: str = Field("", max_length=7)
    length: float | None = Field(None, ge=0, le=100_000)
    length_unit: str = "m"
    description: str = Field("", max_length=255)


class CablePatch(BaseModel):
    label: str | None = Field(None, max_length=64)
    type: str | None = None
    status: str | None = None
    color: str | None = Field(None, max_length=7)
    length: float | None = Field(None, ge=0, le=100_000)
    length_unit: str | None = None
    description: str | None = Field(None, max_length=255)
    version: str | None = None


async def cable_check(s, data: dict, obj) -> dict:
    for k, vocab in (("status", C.CABLE_STATUS), ("type", C.CABLE_TYPES), ("length_unit", C.LENGTH_UNITS)):
        if data.get(k) is not None and data[k] not in vocab:
            _422(f"{k} must be one of {', '.join(x or '(none)' for x in vocab)}")
    if data.get("color") and not C.COLOR.match(data["color"]):
        _422("colour must be #rrggbb")
    if obj is not None:
        return data
    a, b, t = data["a_interface_id"], data.get("b_interface_id"), data.get("b_termination_id")
    if (b is None) == (t is None):
        _422("connect the A interface to exactly one B interface or circuit termination")
    if a == b:
        _422("a cable needs two different interfaces")
    ends = [await _get(s, SimInterface, a, "A interface")] + ([await _get(s, SimInterface, b, "B interface")] if b else [])
    for i in ends:
        if i.kind in ("virtual", "lag"):
            _422(f"{i.name} is a {i.kind} interface and cannot be cabled")
    used = (await s.execute(select(SimCable.id).where(or_(SimCable.a_interface_id.in_([x.id for x in ends]),
                                                         SimCable.b_interface_id.in_([x.id for x in ends]))))).first()
    if used:
        raise HTTPException(409, "an interface of this cable is already cabled")
    if t is not None:
        await _get(s, SimCircuitTermination, t, "circuit termination")
        if (await s.execute(select(SimCable.id).where(SimCable.b_termination_id == t))).first():
            raise HTTPException(409, "the circuit termination is already cabled")
    return data


async def _cable_validate(s, user, data, obj):
    return await cable_check(s, data, obj)


async def _cable_site(s, data, obj):
    a = data.get("a_interface_id", obj.a_interface_id if obj is not None else None)
    i = await _get(s, SimInterface, a, "A interface")
    return (await _get(s, SimDevice, i.device_id, "device")).site_id


async def cables_out(s, rows: list[SimCable], items: list[dict]) -> list[dict]:
    ifs = {}
    ids = {r.a_interface_id for r in rows} | {r.b_interface_id for r in rows if r.b_interface_id}
    for i, d in (await s.execute(select(SimInterface, SimDevice).join(SimDevice, SimDevice.id == SimInterface.device_id).where(SimInterface.id.in_(ids)))).all():
        ifs[i.id] = {"interface_id": i.id, "interface": i.name, "device_id": d.id, "device": d.name}
    terms = {}
    for t, c, p in (await s.execute(select(SimCircuitTermination, SimCircuit, SimProvider).join(SimCircuit, SimCircuit.id == SimCircuitTermination.circuit_id)
                                    .join(SimProvider, SimProvider.id == SimCircuit.provider_id)
                                    .where(SimCircuitTermination.id.in_({r.b_termination_id for r in rows if r.b_termination_id})))).all():
        terms[t.id] = {"termination_id": t.id, "circuit_id": c.id, "circuit": c.cid, "provider": p.name, "side": t.term_side}
    for r, it in zip(rows, items):
        it.update(a=ifs.get(r.a_interface_id), b=ifs.get(r.b_interface_id) if r.b_interface_id else terms.get(r.b_termination_id))
    return items


async def cable_peers(s, if_ids: list[int]) -> dict[int, dict]:
    if not if_ids:
        return {}
    rows = (await s.execute(select(SimCable).where(or_(SimCable.a_interface_id.in_(if_ids), SimCable.b_interface_id.in_(if_ids))))).scalars().all()
    out = await cables_out(s, rows, [ser(r) for r in rows])
    peers = {}
    want = set(if_ids)
    for r, c in zip(rows, out):
        if r.a_interface_id in want:
            peers[r.a_interface_id] = {"cable_id": r.id, "status": r.status, "label": r.label, "peer": c["b"]}
        if r.b_interface_id in want:
            peers[r.b_interface_id] = {"cable_id": r.id, "status": r.status, "label": r.label, "peer": c["a"]}
    return peers


async def _cable_decorate(s, rows, items, detail=False):
    return await cables_out(s, rows, items)


CABLE_CRUD = Crud(router, "/cables", SimCable, otype="cable", what="cable", perm="sim.device.manage", In=CableIn, Patch=CablePatch,
                  label=lambda c: c.label or f"cable {c.id or ''}".strip(), validate=_cable_validate, decorate=_cable_decorate,
                  site_of=_cable_site, with_list=False)


@router.get("/cables")
async def cable_list(device_id: int | None = None, site_id: int | None = None, status: str | None = Query(None, max_length=16),
                     q: str | None = Query(None, max_length=64), limit: int = Query(100, ge=1, le=MAX_LIMIT), offset: int = Query(0, ge=0),
                     user: User = Depends(VIEW), s: AsyncSession = Depends(get_session)):
    stmt = select(SimCable).join(SimInterface, SimInterface.id == SimCable.a_interface_id).join(SimDevice, SimDevice.id == SimInterface.device_id)
    if device_id is not None:
        mine = select(SimInterface.id).where(SimInterface.device_id == device_id)
        stmt = stmt.where(or_(SimCable.a_interface_id.in_(mine), SimCable.b_interface_id.in_(mine)))
    if site_id is not None:
        stmt = stmt.where(SimDevice.site_id == site_id)
    if status:
        stmt = stmt.where(SimCable.status == status)
    if q:
        stmt = stmt.where(or_(func.lower(SimCable.label).like(f"%{q.lower()}%"), func.lower(SimDevice.name).like(f"%{q.lower()}%")))
    vis = await visible_site_ids(s, user)
    if vis is not None:
        stmt = stmt.where(SimDevice.site_id.in_(vis or {-1}))
    total = (await s.execute(select(func.count()).select_from(stmt.subquery()))).scalar_one()
    rows = (await s.execute(stmt.order_by(SimDevice.name, SimCable.id).limit(limit).offset(offset))).scalars().all()
    return {"items": await cables_out(s, rows, [ser(r) for r in rows]), "total": total}


# ------------------------------------------------------------------ racks
class RackIn(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    site_id: int
    location_id: int | None = None
    facility_id: str = Field("", max_length=64)
    status: str = "active"
    role: str = Field("", max_length=64)
    tenant_id: int | None = None
    u_height: int = Field(42, ge=1, le=100)
    desc_units: bool = False
    width: int = 19
    serial: str = Field("", max_length=64)
    asset_tag: str | None = Field(None, max_length=64)
    description: str = Field("", max_length=4000)


class RackPatch(BaseModel):
    name: str | None = Field(None, min_length=1, max_length=64)
    site_id: int | None = None
    location_id: int | None = None
    facility_id: str | None = Field(None, max_length=64)
    status: str | None = None
    role: str | None = Field(None, max_length=64)
    tenant_id: int | None = None
    u_height: int | None = Field(None, ge=1, le=100)
    desc_units: bool | None = None
    width: int | None = None
    serial: str | None = Field(None, max_length=64)
    asset_tag: str | None = Field(None, max_length=64)
    description: str | None = Field(None, max_length=4000)
    version: str | None = None


async def _rack_validate(s, user, data, obj):
    g = lambda k: data[k] if k in data else (getattr(obj, k) if obj is not None else None)  # noqa: E731
    if data.get("status") is not None and data["status"] not in C.RACK_STATUS:
        _422(f"status must be one of {', '.join(C.RACK_STATUS)}")
    if data.get("width") is not None and data["width"] not in C.RACK_WIDTHS:
        _422(f"width must be one of {', '.join(map(str, C.RACK_WIDTHS))} inches")
    if "asset_tag" in data:
        data["asset_tag"] = (data["asset_tag"] or "").strip() or None
    await _get(s, SimSite, g("site_id"), "site")
    if g("location_id") is not None:
        loc = await _get(s, SimLocation, g("location_id"), "location")
        if loc.site_id != g("site_id"):
            _422("the location belongs to another site")
    if data.get("tenant_id") is not None:
        await _get(s, SimTenant, data["tenant_id"], "tenant")
    if obj is not None:
        if "site_id" in data and data["site_id"] != obj.site_id:
            n = (await s.execute(select(func.count()).select_from(SimDevice).where(SimDevice.rack_id == obj.id))).scalar_one()
            if n:
                _422(f"{n} device(s) are in this rack; move them before changing its site")
        if "u_height" in data:
            hi = await _rack_top(s, obj.id)
            if hi > data["u_height"]:
                _422(f"devices occupy units up to U{hi:g}; the rack cannot be shorter")
    return data


async def _rack_top(s, rack_id: int) -> float:
    top = 0.0
    for pos, h in (await s.execute(select(SimDevice.rack_position, SimDeviceType.u_height).join(SimDeviceType, SimDeviceType.id == SimDevice.device_type_id)
                                   .where(SimDevice.rack_id == rack_id, SimDevice.rack_position.is_not(None)))).all():
        top = max(top, pos + (h or 0) - 1)
    return top


def feed_watts(f: SimPowerFeed) -> float:
    return f.voltage * f.amperage * (1.732 if f.phase == "three" else 1.0) * f.max_utilization / 100.0


async def _rack_decorate(s, rows, items, detail=False):
    ids = [r.id for r in rows]
    devs = (await s.execute(select(SimDevice, SimDeviceType).join(SimDeviceType, SimDeviceType.id == SimDevice.device_type_id)
                            .where(SimDevice.rack_id.in_(ids), SimDevice.archived_at.is_(None)))).all()
    used: dict[int, float] = {}
    count: dict[int, int] = {}
    for d, t in devs:
        count[d.rack_id] = count.get(d.rack_id, 0) + 1
        if d.rack_position is not None:
            used[d.rack_id] = used.get(d.rack_id, 0) + (t.u_height or 0)
    feeds: dict[int, float] = {}
    for f in (await s.execute(select(SimPowerFeed).where(SimPowerFeed.rack_id.in_(ids)))).scalars():
        feeds[f.rack_id] = feeds.get(f.rack_id, 0) + (feed_watts(f) if f.type == "primary" else 0)
    draw: dict[int, int] = {}
    for rid, a, m in (await s.execute(select(SimDevice.rack_id, SimPort.allocated_draw, SimPort.maximum_draw).join(SimDevice, SimDevice.id == SimPort.device_id)
                                      .where(SimDevice.rack_id.in_(ids), SimPort.kind == "power_port"))).all():
        draw[rid] = draw.get(rid, 0) + (a or m or 0)
    sites = {x.id: x.name for x in (await s.execute(select(SimSite).where(SimSite.id.in_({r.site_id for r in rows})))).scalars()}
    locs = {x.id: x.name for x in (await s.execute(select(SimLocation).where(SimLocation.id.in_({r.location_id for r in rows if r.location_id})))).scalars()}
    for r, it in zip(rows, items):
        u = used.get(r.id, 0)
        it.update(site=sites.get(r.site_id), location=locs.get(r.location_id), device_count=count.get(r.id, 0), used_units=u,
                  utilisation=round(100.0 * u / r.u_height, 1) if r.u_height else 0.0,
                  power={"available_w": round(feeds.get(r.id, 0)), "allocated_w": draw.get(r.id, 0),
                         "percent": round(100.0 * draw.get(r.id, 0) / feeds[r.id], 1) if feeds.get(r.id) else None})
    return items


Crud(router, "/racks", SimRack, otype="rack", what="rack", perm="sim.dcim.manage", In=RackIn, Patch=RackPatch,
     search=(SimRack.name, SimRack.facility_id, SimRack.serial, SimRack.description),
     filters={"site_id": SimRack.site_id, "location_id": SimRack.location_id, "status": SimRack.status},
     sort={"name": SimRack.name, "status": SimRack.status, "u_height": SimRack.u_height}, validate=_rack_validate,
     decorate=_rack_decorate, site_col=SimRack.site_id, refs=[(SimDevice, SimDevice.rack_id, "device(s)")])


@router.get("/racks/{rid}/elevation")
async def rack_elevation(rid: int, user: User = Depends(VIEW), s: AsyncSession = Depends(get_session)):
    """Front and rear faces unit by unit; full-depth devices show on both faces."""
    r = await _get(s, SimRack, rid, "rack")
    await check_site_id(s, user, r.site_id, write=False)
    rows = (await s.execute(select(SimDevice, SimDeviceType, SimDeviceRole).join(SimDeviceType, SimDeviceType.id == SimDevice.device_type_id)
                            .join(SimDeviceRole, SimDeviceRole.id == SimDevice.role_id)
                            .where(SimDevice.rack_id == rid, SimDevice.archived_at.is_(None)).order_by(SimDevice.rack_position))).all()
    placed, unplaced = [], []
    for d, t, role in rows:
        o = {"id": d.id, "name": d.name, "status": d.status, "model": t.model, "u_height": t.u_height, "full_depth": t.is_full_depth,
             "position": d.rack_position, "face": d.rack_face or "front", "role": role.name, "color": role.color}
        (placed if d.rack_position is not None and t.u_height else unplaced).append(o)
    return {"rack": (await _rack_decorate(s, [r], [ser(r)]))[0], "devices": placed, "unplaced": unplaced}


# ------------------------------------------------------------------ power
class PanelIn(BaseModel):
    site_id: int
    location_id: int | None = None
    name: str = Field(min_length=1, max_length=64)
    description: str = Field("", max_length=4000)


class PanelPatch(BaseModel):
    location_id: int | None = None
    name: str | None = Field(None, min_length=1, max_length=64)
    description: str | None = Field(None, max_length=4000)
    version: str | None = None


async def _panel_validate(s, user, data, obj):
    site_id = data.get("site_id", obj.site_id if obj else None)
    await _get(s, SimSite, site_id, "site")
    if data.get("location_id") is not None and (await _get(s, SimLocation, data["location_id"], "location")).site_id != site_id:
        _422("the location belongs to another site")
    return data


async def _panel_decorate(s, rows, items, detail=False):
    n = dict((await s.execute(select(SimPowerFeed.panel_id, func.count()).where(SimPowerFeed.panel_id.in_([r.id for r in rows])).group_by(SimPowerFeed.panel_id))).all())
    sites = {x.id: x.name for x in (await s.execute(select(SimSite).where(SimSite.id.in_({r.site_id for r in rows})))).scalars()}
    for r, it in zip(rows, items):
        it.update(feed_count=n.get(r.id, 0), site=sites.get(r.site_id))
    return items


Crud(router, "/power-panels", SimPowerPanel, otype="power_panel", what="power panel", perm="sim.dcim.manage", In=PanelIn, Patch=PanelPatch,
     filters={"site_id": SimPowerPanel.site_id}, search=(SimPowerPanel.name,), validate=_panel_validate, decorate=_panel_decorate,
     site_col=SimPowerPanel.site_id, refs=[(SimPowerFeed, SimPowerFeed.panel_id, "power feed(s)")])


class FeedIn(BaseModel):
    panel_id: int
    rack_id: int | None = None
    name: str = Field(min_length=1, max_length=64)
    status: str = "active"
    type: Literal["primary", "redundant"] = "primary"
    supply: Literal["ac", "dc"] = "ac"
    phase: Literal["single", "three"] = "single"
    voltage: int = Field(230, ge=1, le=1000)
    amperage: int = Field(16, ge=1, le=1000)
    max_utilization: int = Field(80, ge=1, le=100)
    description: str = Field("", max_length=4000)


class FeedPatch(BaseModel):
    rack_id: int | None = None
    name: str | None = Field(None, min_length=1, max_length=64)
    status: str | None = None
    type: Literal["primary", "redundant"] | None = None
    supply: Literal["ac", "dc"] | None = None
    phase: Literal["single", "three"] | None = None
    voltage: int | None = Field(None, ge=1, le=1000)
    amperage: int | None = Field(None, ge=1, le=1000)
    max_utilization: int | None = Field(None, ge=1, le=100)
    description: str | None = Field(None, max_length=4000)
    version: str | None = None


async def _feed_site(s, data, obj):
    p = await _get(s, SimPowerPanel, data.get("panel_id", obj.panel_id if obj is not None else None), "power panel")
    return p.site_id


async def _feed_validate(s, user, data, obj):
    if data.get("status") is not None and data["status"] not in C.POWER_FEED_STATUS:
        _422(f"status must be one of {', '.join(C.POWER_FEED_STATUS)}")
    site = await _feed_site(s, data, obj)
    if data.get("rack_id") is not None and (await _get(s, SimRack, data["rack_id"], "rack")).site_id != site:
        _422("the rack is at another site than the panel")
    return data


async def _feed_decorate(s, rows, items, detail=False):
    draw = {}
    for fid, a, m in (await s.execute(select(SimPort.power_feed_id, SimPort.allocated_draw, SimPort.maximum_draw)
                                      .where(SimPort.power_feed_id.in_([r.id for r in rows])))).all():
        draw[fid] = draw.get(fid, 0) + (a or m or 0)
    racks = {x.id: x.name for x in (await s.execute(select(SimRack).where(SimRack.id.in_({r.rack_id for r in rows if r.rack_id})))).scalars()}
    panels = {x.id: x.name for x in (await s.execute(select(SimPowerPanel).where(SimPowerPanel.id.in_({r.panel_id for r in rows})))).scalars()}
    for r, it in zip(rows, items):
        w = feed_watts(r)
        it.update(rack=racks.get(r.rack_id), panel=panels.get(r.panel_id), available_w=round(w), allocated_w=draw.get(r.id, 0),
                  utilisation=round(100.0 * draw.get(r.id, 0) / w, 1) if w else None)
    return items


Crud(router, "/power-feeds", SimPowerFeed, otype="power_feed", what="power feed", perm="sim.dcim.manage", In=FeedIn, Patch=FeedPatch,
     filters={"panel_id": SimPowerFeed.panel_id, "rack_id": SimPowerFeed.rack_id, "status": SimPowerFeed.status},
     search=(SimPowerFeed.name,), validate=_feed_validate, decorate=_feed_decorate, site_of=_feed_site,
     scope_filter=lambda stmt, vis: stmt.where(SimPowerFeed.panel_id.in_(select(SimPowerPanel.id).where(SimPowerPanel.site_id.in_(vis)))))


# ------------------------------------------------------------------ providers and circuits
class ProviderIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    slug: str | None = Field(None, max_length=128)
    account: str = Field("", max_length=64)
    portal_url: str = Field("", max_length=255)
    noc_contact: str = Field("", max_length=2000)
    description: str = Field("", max_length=4000)


class ProviderPatch(BaseModel):
    name: str | None = Field(None, min_length=1, max_length=128)
    slug: str | None = Field(None, max_length=128)
    account: str | None = Field(None, max_length=64)
    portal_url: str | None = Field(None, max_length=255)
    noc_contact: str | None = Field(None, max_length=2000)
    description: str | None = Field(None, max_length=4000)
    version: str | None = None


async def _provider_validate(s, user, data, obj):
    url = data.get("portal_url")
    if url and not re.match(r"^https?://", url):
        _422("the portal URL must start with http:// or https://")
    return data


async def _provider_decorate(s, rows, items, detail=False):
    n = dict((await s.execute(select(SimCircuit.provider_id, func.count()).where(SimCircuit.provider_id.in_([r.id for r in rows])).group_by(SimCircuit.provider_id))).all())
    for r, it in zip(rows, items):
        it["circuit_count"] = n.get(r.id, 0)
    return items


Crud(router, "/providers", SimProvider, otype="provider", what="provider", perm="sim.dcim.manage", In=ProviderIn, Patch=ProviderPatch,
     search=(SimProvider.name, SimProvider.account), validate=_provider_validate, decorate=_provider_decorate,
     refs=[(SimCircuit, SimCircuit.provider_id, "circuit(s)")])


DATE = re.compile(r"^$|^\d{4}-\d{2}-\d{2}$")


class CircuitIn(BaseModel):
    cid: str = Field(min_length=1, max_length=100)
    provider_id: int
    type: str = Field("", max_length=64)
    status: str = "active"
    tenant_id: int | None = None
    commit_rate_kbps: int | None = Field(None, ge=0)
    install_date: str = Field("", max_length=10)
    termination_date: str = Field("", max_length=10)
    description: str = Field("", max_length=4000)


class CircuitPatch(BaseModel):
    cid: str | None = Field(None, min_length=1, max_length=100)
    provider_id: int | None = None
    type: str | None = Field(None, max_length=64)
    status: str | None = None
    tenant_id: int | None = None
    commit_rate_kbps: int | None = Field(None, ge=0)
    install_date: str | None = Field(None, max_length=10)
    termination_date: str | None = Field(None, max_length=10)
    description: str | None = Field(None, max_length=4000)
    version: str | None = None


async def _circuit_validate(s, user, data, obj):
    if data.get("status") is not None and data["status"] not in C.CIRCUIT_STATUS:
        _422(f"status must be one of {', '.join(C.CIRCUIT_STATUS)}")
    for k in ("install_date", "termination_date"):
        if data.get(k) is not None and not DATE.match(data[k]):
            _422(f"{k} must be YYYY-MM-DD")
    if data.get("provider_id") is not None:
        await _get(s, SimProvider, data["provider_id"], "provider")
    if data.get("tenant_id") is not None:
        await _get(s, SimTenant, data["tenant_id"], "tenant")
    return data


async def _circuit_decorate(s, rows, items, detail=False):
    provs = {p.id: p.name for p in (await s.execute(select(SimProvider).where(SimProvider.id.in_({r.provider_id for r in rows})))).scalars()}
    terms: dict[int, list] = {}
    trows = (await s.execute(select(SimCircuitTermination).where(SimCircuitTermination.circuit_id.in_([r.id for r in rows])))).scalars().all()
    sites = {x.id: x.name for x in (await s.execute(select(SimSite).where(SimSite.id.in_({t.site_id for t in trows if t.site_id})))).scalars()}
    cab = {c.b_termination_id: c for c in (await s.execute(select(SimCable).where(SimCable.b_termination_id.in_([t.id for t in trows])))).scalars()}
    peers = {}
    if cab:
        out = await cables_out(s, list(cab.values()), [ser(c) for c in cab.values()])
        peers = {c.b_termination_id: o["a"] for c, o in zip(cab.values(), out)}
    for t in trows:
        terms.setdefault(t.circuit_id, []).append({**ser(t), "site": sites.get(t.site_id), "connected_to": peers.get(t.id)})
    for r, it in zip(rows, items):
        it.update(provider=provs.get(r.provider_id), terminations=sorted(terms.get(r.id, []), key=lambda x: x["term_side"]))
    return items


Crud(router, "/circuits", SimCircuit, otype="circuit", what="circuit", perm="sim.dcim.manage", In=CircuitIn, Patch=CircuitPatch,
     label=lambda c: c.cid, search=(SimCircuit.cid, SimCircuit.type, SimCircuit.description),
     filters={"provider_id": SimCircuit.provider_id, "status": SimCircuit.status, "type": SimCircuit.type, "tenant_id": SimCircuit.tenant_id},
     sort={"cid": SimCircuit.cid, "status": SimCircuit.status, "type": SimCircuit.type}, default_sort="cid",
     validate=_circuit_validate, decorate=_circuit_decorate)


class TermIn(BaseModel):
    circuit_id: int
    term_side: Literal["A", "Z"]
    site_id: int | None = None
    port_speed_kbps: int | None = Field(None, ge=0)
    xconnect_id: str = Field("", max_length=64)
    pp_info: str = Field("", max_length=128)
    description: str = Field("", max_length=255)


class TermPatch(BaseModel):
    site_id: int | None = None
    port_speed_kbps: int | None = Field(None, ge=0)
    xconnect_id: str | None = Field(None, max_length=64)
    pp_info: str | None = Field(None, max_length=128)
    description: str | None = Field(None, max_length=255)


async def _term_validate(s, user, data, obj):
    if data.get("circuit_id") is not None:
        await _get(s, SimCircuit, data["circuit_id"], "circuit")
    if data.get("site_id") is not None:
        await _get(s, SimSite, data["site_id"], "site")
    return data


Crud(router, "/circuit-terminations", SimCircuitTermination, otype="circuit_termination", what="circuit termination", perm="sim.dcim.manage",
     In=TermIn, Patch=TermPatch, label=lambda t: f"side {t.term_side}", filters={"circuit_id": SimCircuitTermination.circuit_id},
     sort={"term_side": SimCircuitTermination.term_side}, default_sort="term_side", validate=_term_validate,
     site_col=SimCircuitTermination.site_id,
     refs=[(SimCable, SimCable.b_termination_id, "cable(s)")])


# ------------------------------------------------------------------ topology
def _norm(k: str) -> str:
    k = (k or "").strip().lower()
    return k if k[:1].isdigit() else k.split(".")[0]


@router.get("/topology")
async def topology(site_id: int | None = None, include_inferred: bool = True, user: User = Depends(VIEW), s: AsyncSession = Depends(get_session)):
    """Devices and their links: documented (SIM cables), discovered (LLDP / CDP from NMS), confirmed (both), and
    inferred (a SIM interface MAC learned on another device's port without a neighbour). Circuits are nodes too."""
    vis = await visible_site_ids(s, user)
    q = (select(SimDevice, SimDeviceRole, SimSite).join(SimDeviceRole, SimDeviceRole.id == SimDevice.role_id)
         .join(SimSite, SimSite.id == SimDevice.site_id).where(SimDevice.archived_at.is_(None)))
    if site_id is not None:
        q = q.where(SimDevice.site_id == site_id)
    if vis is not None:
        q = q.where(SimDevice.site_id.in_(vis or {-1}))
    rows = (await s.execute(q)).all()
    devs = {d.id: d for d, _, _ in rows}
    sws = {sw.id: sw for sw in (await s.execute(select(Switch).where(Switch.id.in_({d.nms_device_id for d in devs.values() if d.nms_device_id})))).scalars()}
    nodes = [{"id": f"d{d.id}", "device_id": d.id, "name": d.name, "role": r.name, "category": r.category, "color": r.color, "site": st.name,
              "status": d.status, "monitoring": (sws[d.nms_device_id].state if sws[d.nms_device_id].monitoring == "active" else "paused")
              if d.nms_device_id in sws else None} for d, r, st in rows]
    ifs = {i.id: i for i in (await s.execute(select(SimInterface).where(SimInterface.device_id.in_(devs)))).scalars()} if devs else {}
    edges: dict[tuple, dict] = {}

    def key(a_dev, a_if, b_dev, b_if):
        x, y = (a_dev, a_if), (b_dev, b_if)
        return (x, y) if x <= y else (y, x)

    # documented
    cables = (await s.execute(select(SimCable).where(or_(SimCable.a_interface_id.in_(ifs), SimCable.b_interface_id.in_(ifs))))).scalars().all() if ifs else []
    term_nodes = {}
    for c in cables:
        a = ifs.get(c.a_interface_id)
        if a is None:
            continue
        if c.b_interface_id:
            b = ifs.get(c.b_interface_id)
            if b is None:
                continue
            k = key(f"d{a.device_id}", a.name, f"d{b.device_id}", b.name)
        else:
            t = await s.get(SimCircuitTermination, c.b_termination_id)
            circ = await s.get(SimCircuit, t.circuit_id)
            prov = await s.get(SimProvider, circ.provider_id)
            term_nodes[f"c{circ.id}"] = {"id": f"c{circ.id}", "circuit_id": circ.id, "name": f"{prov.name} {circ.cid}", "role": "Circuit",
                                         "category": "circuit", "color": "", "site": None, "status": circ.status, "monitoring": None}
            k = key(f"d{a.device_id}", a.name, f"c{circ.id}", f"side {t.term_side}")
        edges[k] = {"kind": "documented", "cable_id": c.id, "cable_status": c.status}
    # discovered
    name_idx: dict[str, int] = {}
    for d in devs.values():
        sw = sws.get(d.nms_device_id)
        for k in (d.name, d.hostname, d.primary_ip, sw.name if sw else "", sw.sys_name if sw else "", sw.address if sw else ""):
            if k:
                name_idx.setdefault(_norm(k), d.id)
    sw_dev = {d.nms_device_id: d.id for d in devs.values() if d.nms_device_id}
    lldp_ports: set = set()
    if sw_dev:
        for n in (await s.execute(select(SwitchNeighbor).where(SwitchNeighbor.switch_id.in_(sw_dev), SwitchNeighbor.present.is_(True)))).scalars():
            lldp_ports.add((n.switch_id, n.local_ifindex))
            peer = name_idx.get(_norm(n.remote_name)) or name_idx.get(_norm(n.remote_mgmt_ip))
            if peer is None or peer == sw_dev[n.switch_id]:
                continue
            k = key(f"d{sw_dev[n.switch_id]}", n.local_port, f"d{peer}", n.remote_port or n.remote_port_desc)
            if k in edges and edges[k]["kind"] in ("documented", "confirmed"):
                edges[k].update(kind="confirmed", protocol=n.protocol)
            else:
                edges.setdefault(k, {"kind": "discovered", "protocol": n.protocol})
    # inferred: MAC tables
    if include_inferred and sw_dev:
        macs = {i.mac: i for i in ifs.values() if i.mac}
        if macs:
            pairs = set()
            for m in (await s.execute(select(SwitchMac).where(SwitchMac.switch_id.in_(sw_dev), SwitchMac.present.is_(True),
                                                              SwitchMac.mac.in_(list(macs)[:5000])))).scalars():
                i = macs[m.mac]
                src = sw_dev[m.switch_id]
                if i.device_id == src or (m.switch_id, m.ifindex) in lldp_ports:
                    continue
                pair = tuple(sorted((src, i.device_id)))
                if pair in pairs:
                    continue
                pairs.add(pair)
                k = key(f"d{src}", m.port_name, f"d{i.device_id}", i.name)
                if not any({a[0], b[0]} == {f"d{pair[0]}", f"d{pair[1]}"} for a, b in edges):
                    edges[k] = {"kind": "inferred", "evidence": f"{m.mac} learned on {m.port_name or 'a port'}"}
    out = []
    for (a, b), e in edges.items():
        out.append({"source": a[0], "source_interface": a[1], "target": b[0], "target_interface": b[1], **e})
    counts = {k: sum(1 for e in out if e["kind"] == k) for k in ("documented", "confirmed", "discovered", "inferred")}
    return {"nodes": nodes + list(term_nodes.values()), "edges": out, "counts": counts}



