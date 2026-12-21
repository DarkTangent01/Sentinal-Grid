"""Sentinel SIM IPAM (M2): tenants, VRFs, VLAN groups, VLANs, prefixes and IP addresses; /api/sim/ipam/resolve for
SIEM enrichment (M7). docs/SIM_API.md.

No `from __future__ import annotations`: request models are passed to the CRUD factory (api/sim_crud.py).
"""
import ipaddress


from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..db.models import (SimDevice, SimInterface, SimIpAddress, SimPrefix, SimSite, SimTenant, SimVlan, SimVlanGroup, SimVrf, User)
from ..db.pg import get_session
from ..sim import catalog as C
from ..sim import ipam as I
from ..sim import rbac
from .deps import iso
from .sim import MAX_LIMIT, VIEW, _commit_new, _get
from .sim_crud import Crud, check_site_id, ser, visible_site_ids

router = APIRouter(prefix="/api/sim", tags=["sim"])
IPAM = rbac.require("sim.ipam.manage")


def _422(msg: str):
    raise HTTPException(422, msg)


async def _exists(s, model, oid, what):
    if oid is not None:
        await _get(s, model, oid, what)


# ------------------------------------------------------------------ tenants
class TenantIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    slug: str | None = Field(None, max_length=128)
    description: str = Field("", max_length=4000)


class TenantPatch(BaseModel):
    name: str | None = Field(None, min_length=1, max_length=128)
    slug: str | None = Field(None, max_length=128)
    description: str | None = Field(None, max_length=4000)
    version: str | None = None


async def _tenant_counts(s, rows, items, detail=False):
    ids = [r.id for r in rows]
    counts = {}
    for model in (SimVrf, SimPrefix, SimVlan, SimIpAddress):
        for tid, n in (await s.execute(select(model.tenant_id, func.count()).where(model.tenant_id.in_(ids)).group_by(model.tenant_id))).all():
            counts.setdefault(tid, {})[model.__tablename__.removeprefix("sim_")] = n
    for it in items:
        it["counts"] = counts.get(it["id"], {})
    return items


Crud(router, "/tenants", SimTenant, otype="tenant", what="tenant", perm="sim.ipam.manage", In=TenantIn, Patch=TenantPatch,
     search=(SimTenant.name, SimTenant.description), decorate=_tenant_counts)


# ------------------------------------------------------------------ VRFs
class VrfIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    rd: str | None = Field(None, max_length=32)
    tenant_id: int | None = None
    enforce_unique: bool = True
    description: str = Field("", max_length=4000)


class VrfPatch(BaseModel):
    name: str | None = Field(None, min_length=1, max_length=128)
    rd: str | None = Field(None, max_length=32)
    tenant_id: int | None = None
    enforce_unique: bool | None = None
    description: str | None = Field(None, max_length=4000)
    version: str | None = None


async def _vrf_validate(s, user, data, obj):
    if "rd" in data:
        data["rd"] = (data["rd"] or "").strip() or None
    await _exists(s, SimTenant, data.get("tenant_id"), "tenant")
    if data.get("name"):
        data["name"] = data["name"].strip()
    return data


async def _vrf_decorate(s, rows, items, detail=False):
    ids = [r.id for r in rows]
    np = dict((await s.execute(select(SimPrefix.vrf_id, func.count()).where(SimPrefix.vrf_id.in_(ids)).group_by(SimPrefix.vrf_id))).all())
    ni = dict((await s.execute(select(SimIpAddress.vrf_id, func.count()).where(SimIpAddress.vrf_id.in_(ids)).group_by(SimIpAddress.vrf_id))).all())
    tn = {t.id: t.name for t in (await s.execute(select(SimTenant).where(SimTenant.id.in_({r.tenant_id for r in rows if r.tenant_id})))).scalars()}
    for it in items:
        it.update(prefix_count=np.get(it["id"], 0), ip_count=ni.get(it["id"], 0), tenant=tn.get(it["tenant_id"]))
    return items


Crud(router, "/vrfs", SimVrf, otype="vrf", what="VRF", perm="sim.ipam.manage", In=VrfIn, Patch=VrfPatch, search=(SimVrf.name, SimVrf.rd),
     validate=_vrf_validate, decorate=_vrf_decorate,
     refs=[(SimPrefix, SimPrefix.vrf_id, "prefix(es)"), (SimIpAddress, SimIpAddress.vrf_id, "IP address(es)")])


# ------------------------------------------------------------------ VLAN groups and VLANs
class VlanGroupIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    slug: str | None = Field(None, max_length=128)
    site_id: int | None = None
    min_vid: int = Field(1, ge=1, le=4094)
    max_vid: int = Field(4094, ge=1, le=4094)
    description: str = Field("", max_length=4000)


class VlanGroupPatch(BaseModel):
    name: str | None = Field(None, min_length=1, max_length=128)
    slug: str | None = Field(None, max_length=128)
    site_id: int | None = None
    min_vid: int | None = Field(None, ge=1, le=4094)
    max_vid: int | None = Field(None, ge=1, le=4094)
    description: str | None = Field(None, max_length=4000)
    version: str | None = None


async def _group_validate(s, user, data, obj):
    lo = data.get("min_vid", obj.min_vid if obj else 1)
    hi = data.get("max_vid", obj.max_vid if obj else 4094)
    if lo > hi:
        _422("the first VID must not be above the last")
    await _exists(s, SimSite, data.get("site_id"), "site")
    if obj is not None:
        site = data.get("site_id", obj.site_id)
        bad = (await s.execute(select(func.count()).select_from(SimVlan).where(SimVlan.group_id == obj.id, or_(SimVlan.vid < lo, SimVlan.vid > hi)))).scalar_one()
        if bad:
            _422(f"{bad} VLAN(s) of this group are outside {lo}-{hi}")
        if "site_id" in data and site is not None:
            other = (await s.execute(select(func.count()).select_from(SimVlan).where(SimVlan.group_id == obj.id, SimVlan.site_id != site))).scalar_one()
            if other:
                _422("VLANs of this group belong to another site")
    return data


async def _group_decorate(s, rows, items, detail=False):
    ids = [r.id for r in rows]
    n = dict((await s.execute(select(SimVlan.group_id, func.count()).where(SimVlan.group_id.in_(ids)).group_by(SimVlan.group_id))).all())
    sites = {x.id: x.name for x in (await s.execute(select(SimSite).where(SimSite.id.in_({r.site_id for r in rows if r.site_id})))).scalars()}
    for it in items:
        size = it["max_vid"] - it["min_vid"] + 1
        it.update(vlan_count=n.get(it["id"], 0), site=sites.get(it["site_id"]), size=size,
                  utilisation=round(100.0 * n.get(it["id"], 0) / size, 1) if size else 0.0)
    return items


Crud(router, "/vlan-groups", SimVlanGroup, otype="vlan_group", what="VLAN group", perm="sim.ipam.manage", In=VlanGroupIn,
     Patch=VlanGroupPatch, search=(SimVlanGroup.name, SimVlanGroup.description), filters={"site_id": SimVlanGroup.site_id},
     validate=_group_validate, decorate=_group_decorate, site_col=SimVlanGroup.site_id,
     refs=[(SimVlan, SimVlan.group_id, "VLAN(s)")])


class VlanIn(BaseModel):
    vid: int = Field(ge=1, le=4094)
    name: str = Field("", max_length=128)
    group_id: int | None = None
    site_id: int | None = None
    tenant_id: int | None = None
    status: str = "active"
    role: str = Field("", max_length=64)
    description: str = Field("", max_length=4000)


class VlanPatch(BaseModel):
    vid: int | None = Field(None, ge=1, le=4094)
    name: str | None = Field(None, max_length=128)
    group_id: int | None = None
    site_id: int | None = None
    tenant_id: int | None = None
    status: str | None = None
    role: str | None = Field(None, max_length=64)
    description: str | None = Field(None, max_length=4000)
    version: str | None = None


async def vlan_check(s, data: dict, obj) -> dict:
    """VID range of the group, the group's site, and a VID unique within its group, else its site, else globally."""
    g = lambda k: data[k] if k in data else (getattr(obj, k) if obj is not None else None)  # noqa: E731
    if data.get("status") is not None and data["status"] not in C.VLAN_STATUS:
        _422(f"status must be one of {', '.join(C.VLAN_STATUS)}")
    vid, group_id, site_id = g("vid"), g("group_id"), g("site_id")
    await _exists(s, SimTenant, data.get("tenant_id"), "tenant")
    if group_id is not None:
        grp = await _get(s, SimVlanGroup, group_id, "VLAN group")
        if not grp.min_vid <= vid <= grp.max_vid:
            _422(f"VID {vid} is outside the group's range {grp.min_vid}-{grp.max_vid}")
        if grp.site_id is not None:
            if site_id not in (None, grp.site_id):
                _422("the VLAN group belongs to another site")
            data["site_id"] = site_id = grp.site_id
        dup = select(SimVlan.id).where(SimVlan.group_id == group_id, SimVlan.vid == vid)
    elif site_id is not None:
        await _get(s, SimSite, site_id, "site")
        dup = select(SimVlan.id).where(SimVlan.group_id.is_(None), SimVlan.site_id == site_id, SimVlan.vid == vid)
    else:
        dup = select(SimVlan.id).where(SimVlan.group_id.is_(None), SimVlan.site_id.is_(None), SimVlan.vid == vid)
    if obj is not None:
        dup = dup.where(SimVlan.id != obj.id)
    if (await s.execute(dup)).first():
        raise HTTPException(409, f"VLAN {vid} already exists in this " + ("group" if group_id else "site" if site_id else "global table"))
    return data


async def _vlan_validate(s, user, data, obj):
    return await vlan_check(s, data, obj)


async def _vlan_users(s, ids: list[int]) -> dict[int, int]:
    """Interfaces using each VLAN (untagged or tagged)."""
    out = dict((await s.execute(select(SimInterface.untagged_vlan_id, func.count()).where(SimInterface.untagged_vlan_id.in_(ids))
                                .group_by(SimInterface.untagged_vlan_id))).all())
    want = set(ids)
    for tv in (await s.execute(select(SimInterface.tagged_vlans).where(SimInterface.mode == "tagged"))).scalars():
        for v in tv or []:
            if v in want:
                out[v] = out.get(v, 0) + 1
    return out


async def _vlan_decorate(s, rows, items, detail=False):
    ids = [r.id for r in rows]
    sites = {x.id: x.name for x in (await s.execute(select(SimSite).where(SimSite.id.in_({r.site_id for r in rows if r.site_id})))).scalars()}
    groups = {x.id: x.name for x in (await s.execute(select(SimVlanGroup).where(SimVlanGroup.id.in_({r.group_id for r in rows if r.group_id})))).scalars()}
    tn = {t.id: t.name for t in (await s.execute(select(SimTenant).where(SimTenant.id.in_({r.tenant_id for r in rows if r.tenant_id})))).scalars()}
    pf = {}
    for vid, p in (await s.execute(select(SimPrefix.vlan_id, SimPrefix.prefix).where(SimPrefix.vlan_id.in_(ids)))).all():
        pf.setdefault(vid, []).append(p)
    users = await _vlan_users(s, ids)
    for it in items:
        it.update(site=sites.get(it["site_id"]), group=groups.get(it["group_id"]), tenant=tn.get(it["tenant_id"]),
                  prefixes=pf.get(it["id"], []), interface_count=users.get(it["id"], 0))
    if detail and rows:
        v = rows[0]
        q = select(SimInterface, SimDevice).join(SimDevice, SimDevice.id == SimInterface.device_id).where(
            or_(SimInterface.untagged_vlan_id == v.id, SimInterface.mode == "tagged")).order_by(SimDevice.name, SimInterface.name)
        items[0]["interfaces"] = [{"id": i.id, "name": i.name, "device_id": d.id, "device": d.name,
                                   "tagging": "untagged" if i.untagged_vlan_id == v.id else "tagged"}
                                  for i, d in (await s.execute(q)).all() if i.untagged_vlan_id == v.id or v.id in (i.tagged_vlans or [])][:500]
    return items


async def _vlan_delete_check(s, v):
    used = (await _vlan_users(s, [v.id])).get(v.id, 0)
    if used:
        raise HTTPException(409, f"in use by {used} interface(s); remove it from them first")


Crud(router, "/vlans", SimVlan, otype="vlan", what="VLAN", perm="sim.ipam.manage", In=VlanIn, Patch=VlanPatch,
     label=lambda v: f"{v.vid} {v.name}".strip(), search=(SimVlan.name, SimVlan.role, SimVlan.description),
     filters={"site_id": SimVlan.site_id, "group_id": SimVlan.group_id, "status": SimVlan.status, "tenant_id": SimVlan.tenant_id,
              "vid": SimVlan.vid},
     sort={"vid": SimVlan.vid, "name": SimVlan.name, "status": SimVlan.status}, default_sort="vid",
     validate=_vlan_validate, decorate=_vlan_decorate, site_col=SimVlan.site_id, delete_check=_vlan_delete_check)


# ------------------------------------------------------------------ prefixes
class PrefixIn(BaseModel):
    prefix: str = Field(min_length=3, max_length=64)
    vrf_id: int | None = None
    site_id: int | None = None
    vlan_id: int | None = None
    tenant_id: int | None = None
    status: str = "active"
    role: str = Field("", max_length=64)
    is_pool: bool = False
    mark_utilized: bool = False
    description: str = Field("", max_length=4000)


class PrefixPatch(BaseModel):
    prefix: str | None = Field(None, min_length=3, max_length=64)
    vrf_id: int | None = None
    site_id: int | None = None
    vlan_id: int | None = None
    tenant_id: int | None = None
    status: str | None = None
    role: str | None = Field(None, max_length=64)
    is_pool: bool | None = None
    mark_utilized: bool | None = None
    description: str | None = Field(None, max_length=4000)
    version: str | None = None


async def _enforce(s, vrf_id) -> bool:
    """Duplicates are refused in the global table and in VRFs that enforce uniqueness."""
    if vrf_id is None:
        return True
    return bool((await _get(s, SimVrf, vrf_id, "VRF")).enforce_unique)


async def prefix_check(s, data: dict, obj) -> dict:
    g = lambda k: data[k] if k in data else (getattr(obj, k) if obj is not None else None)  # noqa: E731
    if data.get("status") is not None and data["status"] not in C.PREFIX_STATUS:
        _422(f"status must be one of {', '.join(C.PREFIX_STATUS)}")
    if "prefix" in data:
        try:
            net = I.parse_prefix(data["prefix"])
        except ValueError as e:
            _422(str(e))
        data.update(prefix=str(net), family=net.version, prefix_length=net.prefixlen)
    net = ipaddress.ip_network(g("prefix"))
    vrf_id = g("vrf_id")
    await _exists(s, SimSite, data.get("site_id"), "site")
    await _exists(s, SimTenant, data.get("tenant_id"), "tenant")
    if g("vlan_id") is not None:
        v = await _get(s, SimVlan, g("vlan_id"), "VLAN")
        if v.site_id is not None and g("site_id") is not None and v.site_id != g("site_id"):
            _422("the VLAN belongs to another site")
    if await _enforce(s, vrf_id):
        q = select(SimPrefix.id).where(SimPrefix.prefix == str(net), SimPrefix.vrf_id.is_(None) if vrf_id is None else SimPrefix.vrf_id == vrf_id)
        if obj is not None:
            q = q.where(SimPrefix.id != obj.id)
        if (await s.execute(q)).first():
            raise HTTPException(409, f"{net} already exists in this VRF")
    return data


async def _prefix_validate(s, user, data, obj):
    return await prefix_check(s, data, obj)


async def _prefix_site(s, data, obj):
    return data.get("site_id", obj.site_id if obj is not None else None)


async def _vrf_nets(s, vrf_ids: set) -> dict:
    """{vrf_id: [(id, net, row)]} for the VRFs asked for (None = global)."""
    out: dict = {}
    conds = []
    if None in vrf_ids:
        conds.append(SimPrefix.vrf_id.is_(None))
    ids = {v for v in vrf_ids if v is not None}
    if ids:
        conds.append(SimPrefix.vrf_id.in_(ids))
    if not conds:
        return out
    for p in (await s.execute(select(SimPrefix).where(or_(*conds)))).scalars():
        out.setdefault(p.vrf_id, []).append((p.id, ipaddress.ip_network(p.prefix), p))
    return out


async def _vrf_hosts(s, vrf_ids: set) -> dict:
    out: dict = {}
    conds = []
    if None in vrf_ids:
        conds.append(SimIpAddress.vrf_id.is_(None))
    ids = {v for v in vrf_ids if v is not None}
    if ids:
        conds.append(SimIpAddress.vrf_id.in_(ids))
    if conds:
        for vrf, h in (await s.execute(select(SimIpAddress.vrf_id, SimIpAddress.host).where(or_(*conds)))).all():
            out.setdefault(vrf, []).append(h)
    return out


async def _prefix_decorate(s, rows, items, detail=False):
    if not rows:
        return items
    vrfs = {r.vrf_id for r in rows}
    nets = await _vrf_nets(s, vrfs)
    hosts = await _vrf_hosts(s, vrfs)
    names = {
        "vrf": {x.id: x.name for x in (await s.execute(select(SimVrf).where(SimVrf.id.in_({r.vrf_id for r in rows if r.vrf_id})))).scalars()},
        "site": {x.id: x.name for x in (await s.execute(select(SimSite).where(SimSite.id.in_({r.site_id for r in rows if r.site_id})))).scalars()},
        "tenant": {x.id: x.name for x in (await s.execute(select(SimTenant).where(SimTenant.id.in_({r.tenant_id for r in rows if r.tenant_id})))).scalars()},
    }
    vl = {x.id: x for x in (await s.execute(select(SimVlan).where(SimVlan.id.in_({r.vlan_id for r in rows if r.vlan_id})))).scalars()}
    for r, it in zip(rows, items):
        pool = [(i, n) for i, n, _ in nets.get(r.vrf_id, [])]
        net = ipaddress.ip_network(r.prefix)
        kids = I.children(net, pool)
        par = I.parent_of(net, pool)
        u = I.utilisation(net, [n for _, n in kids], hosts.get(r.vrf_id, []), container=r.status == "container",
                          is_pool=r.is_pool, mark_utilized=r.mark_utilized)
        it.update(vrf=names["vrf"].get(r.vrf_id), site=names["site"].get(r.site_id), tenant=names["tenant"].get(r.tenant_id),
                  vlan={"id": vl[r.vlan_id].id, "vid": vl[r.vlan_id].vid, "name": vl[r.vlan_id].name} if r.vlan_id in vl else None,
                  depth=I.depth_of(net, pool), parent_id=par[0] if par else None, child_count=len(kids), utilisation=u,
                  duplicate=bool(I.overlaps(net, [(i, n) for i, n in pool if i != r.id])))
        if detail:
            free = I.available_prefixes(net, [n for _, n in kids])
            it["children"] = [{"id": i, "prefix": str(n)} for i, n in sorted(kids, key=lambda x: (int(x[1].network_address), x[1].prefixlen))]
            it["available"] = [str(n) for n in free[:256]]
            it["available_count"] = len(free)
            it["parent"] = str(par[1]) if par else None
            it["next_ips"] = I.first_available_ip(net, hosts.get(r.vrf_id, []), r.is_pool, limit=5) if r.status != "container" else []
    return items


PREFIX_CRUD = Crud(router, "/prefixes", SimPrefix, otype="prefix", what="prefix", perm="sim.ipam.manage", In=PrefixIn, Patch=PrefixPatch,
                   label=lambda p: p.prefix, validate=_prefix_validate, decorate=_prefix_decorate, site_of=_prefix_site,
                   site_col=SimPrefix.site_id, with_list=False)


def _net_key(p: SimPrefix):
    n = ipaddress.ip_network(p.prefix)
    return (p.vrf_id or 0, n.version, int(n.network_address), n.prefixlen)


@router.get("/prefixes")
async def prefix_list(q: str | None = Query(None, max_length=64), vrf_id: str | None = Query(None, max_length=12), site_id: int | None = None,
                      vlan_id: int | None = None, tenant_id: int | None = None, status: str | None = Query(None, max_length=16),
                      family: int | None = Query(None, ge=4, le=6), within: str | None = Query(None, max_length=64),
                      limit: int = Query(100, ge=1, le=MAX_LIMIT), offset: int = Query(0, ge=0),
                      user: User = Depends(VIEW), s: AsyncSession = Depends(get_session)):
    """Prefixes in address order with depth (hierarchy), utilisation and duplicates. q matches a prefix that contains an
    address, a prefix text or the description; `within` lists what is inside a prefix."""
    stmt = select(SimPrefix)
    if vrf_id == "null":
        stmt = stmt.where(SimPrefix.vrf_id.is_(None))
    elif vrf_id:
        stmt = stmt.where(SimPrefix.vrf_id == int(vrf_id)) if vrf_id.isdigit() else _422("vrf_id must be a number or null")
    for col, v in ((SimPrefix.site_id, site_id), (SimPrefix.vlan_id, vlan_id), (SimPrefix.tenant_id, tenant_id), (SimPrefix.status, status),
                   (SimPrefix.family, family)):
        if v is not None:
            stmt = stmt.where(col == v)
    vis = await visible_site_ids(s, user)
    if vis is not None:
        stmt = stmt.where(or_(SimPrefix.site_id.in_(vis or {-1}), SimPrefix.site_id.is_(None)))
    rows = list((await s.execute(stmt)).scalars())
    if q:
        qs = q.strip()
        try:
            ip = ipaddress.ip_address(qs)
            rows = [r for r in rows if ip.version == r.family and ip in ipaddress.ip_network(r.prefix)]
        except ValueError:
            ql = qs.lower()
            rows = [r for r in rows if ql in r.prefix or ql in (r.description or "").lower() or ql in (r.role or "").lower()]
    if within:
        try:
            w = I.parse_prefix(within)
        except ValueError as e:
            _422(str(e))
        rows = [r for r in rows if r.family == w.version and ipaddress.ip_network(r.prefix).subnet_of(w)]
    rows.sort(key=_net_key)
    page = rows[offset:offset + limit]
    return {"items": await _prefix_decorate(s, page, [ser(p) for p in page]), "total": len(rows)}


class AllocPrefixIn(BaseModel):
    prefix_length: int = Field(ge=1, le=128)
    status: str = "active"
    site_id: int | None = None
    vlan_id: int | None = None
    role: str = Field("", max_length=64)
    description: str = Field("", max_length=4000)


@router.post("/prefixes/{pid}/allocate-prefix", status_code=201)
async def prefix_allocate(pid: int, body: AllocPrefixIn, request: Request, user: User = Depends(IPAM), s: AsyncSession = Depends(get_session)):
    """Create the first free child prefix of the given length."""
    p = await _get(s, SimPrefix, pid, "prefix")
    await check_site_id(s, user, body.site_id if body.site_id is not None else p.site_id)
    net = ipaddress.ip_network(p.prefix)
    pool = [(i, n) for i, n, _ in (await _vrf_nets(s, {p.vrf_id})).get(p.vrf_id, [])]
    nxt = I.first_available_prefix(net, [n for _, n in I.children(net, pool)], body.prefix_length)
    if nxt is None:
        raise HTTPException(409, f"no free /{body.prefix_length} left in {net}")
    data = await prefix_check(s, {"prefix": str(nxt), "vrf_id": p.vrf_id, "site_id": body.site_id if body.site_id is not None else p.site_id,
                                  "vlan_id": body.vlan_id, "tenant_id": p.tenant_id, "status": body.status, "role": body.role,
                                  "description": body.description}, None)
    o = SimPrefix(**data)
    s.add(o)
    await _commit_new(s, o, user, request, "prefix", o.prefix, "prefix")
    return await PREFIX_CRUD.get(o.id, user, s)


class AllocIpIn(BaseModel):
    status: str = "active"
    role: str = ""
    interface_id: int | None = None
    dns_name: str = Field("", max_length=255)
    description: str = Field("", max_length=4000)


# ------------------------------------------------------------------ IP addresses
class IpIn(BaseModel):
    address: str = Field(min_length=2, max_length=64)
    vrf_id: int | None = None
    tenant_id: int | None = None
    status: str = "active"
    role: str = ""
    interface_id: int | None = None
    dns_name: str = Field("", max_length=255)
    description: str = Field("", max_length=4000)


class IpPatch(BaseModel):
    address: str | None = Field(None, min_length=2, max_length=64)
    vrf_id: int | None = None
    tenant_id: int | None = None
    status: str | None = None
    role: str | None = None
    interface_id: int | None = None
    dns_name: str | None = Field(None, max_length=255)
    description: str | None = Field(None, max_length=4000)
    version: str | None = None


SHARED_ROLES = {"anycast", "vip", "vrrp", "hsrp", "glbp"}


async def ip_check(s, data: dict, obj) -> dict:
    g = lambda k: data[k] if k in data else (getattr(obj, k) if obj is not None else None)  # noqa: E731
    if data.get("status") is not None and data["status"] not in C.IP_STATUS:
        _422(f"status must be one of {', '.join(C.IP_STATUS)}")
    if data.get("role") is not None and data["role"] not in C.IP_ROLES:
        _422(f"role must be one of {', '.join(r or '(none)' for r in C.IP_ROLES)}")
    if "address" in data:
        try:
            a, h, f = I.norm_address(data["address"])
        except ValueError as e:
            _422(str(e))
        data.update(address=a, host=h, family=f)
    await _exists(s, SimTenant, data.get("tenant_id"), "tenant")
    if g("interface_id") is not None:
        await _get(s, SimInterface, g("interface_id"), "interface")
    vrf_id = g("vrf_id")
    if await _enforce(s, vrf_id) and g("role") not in SHARED_ROLES:
        q = select(SimIpAddress.address).where(SimIpAddress.host == g("host"), SimIpAddress.vrf_id.is_(None) if vrf_id is None else SimIpAddress.vrf_id == vrf_id,
                                               SimIpAddress.role.notin_(SHARED_ROLES))
        if obj is not None:
            q = q.where(SimIpAddress.id != obj.id)
        if (await s.execute(q)).first():
            raise HTTPException(409, f"{g('host')} is already documented in this VRF (use an anycast / VIP / FHRP role for shared addresses)")
    return data


async def _ip_validate(s, user, data, obj):
    return await ip_check(s, data, obj)


async def _ip_site(s, data, obj):
    iid = data["interface_id"] if "interface_id" in data else (obj.interface_id if obj is not None else None)
    if iid is None:
        return None
    i = await s.get(SimInterface, iid)
    d = await s.get(SimDevice, i.device_id) if i else None
    return d.site_id if d else None


async def _ip_decorate(s, rows, items, detail=False):
    if not rows:
        return items
    ifs = {}
    for i, d in (await s.execute(select(SimInterface, SimDevice).join(SimDevice, SimDevice.id == SimInterface.device_id)
                                 .where(SimInterface.id.in_({r.interface_id for r in rows if r.interface_id})))).all():
        ifs[i.id] = {"id": i.id, "name": i.name, "device_id": d.id, "device": d.name}
    vrfs = {r.vrf_id for r in rows}
    nets = await _vrf_nets(s, vrfs)
    vn = {x.id: x.name for x in (await s.execute(select(SimVrf).where(SimVrf.id.in_({r.vrf_id for r in rows if r.vrf_id})))).scalars()}
    for r, it in zip(rows, items):
        inside = I.contains_ip([(i, n) for i, n, _ in nets.get(r.vrf_id, [])], r.host)
        it.update(interface=ifs.get(r.interface_id), vrf=vn.get(r.vrf_id),
                  prefix={"id": inside[0][0], "prefix": str(inside[0][1])} if inside else None, last_seen_at=iso(r.last_seen_at))
    return items


IP_CRUD = Crud(router, "/ip-addresses", SimIpAddress, otype="ip_address", what="IP address", perm="sim.ipam.manage", In=IpIn, Patch=IpPatch,
               label=lambda a: a.address, validate=_ip_validate, decorate=_ip_decorate, site_of=_ip_site, with_list=False)


@router.get("/ip-addresses")
async def ip_list(q: str | None = Query(None, max_length=255), vrf_id: str | None = Query(None, max_length=12), prefix_id: int | None = None,
                  device_id: int | None = None, interface_id: int | None = None, status: str | None = Query(None, max_length=16),
                  role: str | None = Query(None, max_length=16), assigned: bool | None = None, source: str | None = Query(None, max_length=16),
                  limit: int = Query(100, ge=1, le=MAX_LIMIT), offset: int = Query(0, ge=0),
                  user: User = Depends(VIEW), s: AsyncSession = Depends(get_session)):
    stmt = select(SimIpAddress)
    if vrf_id == "null":
        stmt = stmt.where(SimIpAddress.vrf_id.is_(None))
    elif vrf_id:
        stmt = stmt.where(SimIpAddress.vrf_id == int(vrf_id)) if vrf_id.isdigit() else _422("vrf_id must be a number or null")
    for col, v in ((SimIpAddress.interface_id, interface_id), (SimIpAddress.status, status), (SimIpAddress.role, role), (SimIpAddress.source, source)):
        if v is not None:
            stmt = stmt.where(col == v)
    if assigned is not None:
        stmt = stmt.where(SimIpAddress.interface_id.is_not(None) if assigned else SimIpAddress.interface_id.is_(None))
    if device_id is not None:
        stmt = stmt.where(SimIpAddress.interface_id.in_(select(SimInterface.id).where(SimInterface.device_id == device_id)))
    if q:
        pat = f"%{q.strip().lower()}%"
        stmt = stmt.where(or_(SimIpAddress.host.like(pat), func.lower(SimIpAddress.dns_name).like(pat), func.lower(SimIpAddress.description).like(pat)))
    vis = await visible_site_ids(s, user)
    if vis is not None:
        on_site = select(SimInterface.id).join(SimDevice, SimDevice.id == SimInterface.device_id).where(SimDevice.site_id.in_(vis or {-1}))
        stmt = stmt.where(or_(SimIpAddress.interface_id.is_(None), SimIpAddress.interface_id.in_(on_site)))
    rows = list((await s.execute(stmt)).scalars())
    if prefix_id is not None:
        p = await _get(s, SimPrefix, prefix_id, "prefix")
        net = ipaddress.ip_network(p.prefix)
        rows = [r for r in rows if r.vrf_id == p.vrf_id and r.family == net.version and ipaddress.ip_address(r.host) in net]
    rows.sort(key=lambda r: (r.vrf_id or 0, r.family, int(ipaddress.ip_address(r.host))))
    page = rows[offset:offset + limit]
    return {"items": await _ip_decorate(s, page, [ser(a) for a in page]), "total": len(rows)}


@router.post("/prefixes/{pid}/allocate-ip", status_code=201)
async def ip_allocate(pid: int, body: AllocIpIn, request: Request, user: User = Depends(IPAM), s: AsyncSession = Depends(get_session)):
    """Create the first free address of a prefix."""
    p = await _get(s, SimPrefix, pid, "prefix")
    if p.status == "container":
        _422("addresses are allocated from a child prefix, not a container")
    net = ipaddress.ip_network(p.prefix)
    free = I.first_available_ip(net, (await _vrf_hosts(s, {p.vrf_id})).get(p.vrf_id, []), p.is_pool)
    if not free:
        raise HTTPException(409, f"no free address left in {net}")
    data = await ip_check(s, {"address": f"{free[0]}/{net.prefixlen}", "vrf_id": p.vrf_id, "tenant_id": p.tenant_id, "status": body.status,
                              "role": body.role, "interface_id": body.interface_id, "dns_name": body.dns_name,
                              "description": body.description}, None)
    o = SimIpAddress(**data)
    await check_site_id(s, user, await _ip_site(s, data, None))
    s.add(o)
    await _commit_new(s, o, user, request, "ip_address", o.address, "IP address")
    return await IP_CRUD.get(o.id, user, s)


# ------------------------------------------------------------------ resolve (SIEM enrichment)
@router.get("/ipam/resolve")
async def resolve(ip: str = Query(min_length=2, max_length=64), user: User = Depends(VIEW), s: AsyncSession = Depends(get_session)):
    """What SIM documents about an address: IP records (interface, device, site), containing prefixes (VLAN, VRF,
    site) and devices whose management address it is. Only documented records are returned; nothing is inferred."""
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        _422("not an IPv4 or IPv6 address")
    host = str(addr)
    vis = await visible_site_ids(s, user)
    out = {"ip": host, "addresses": [], "prefixes": [], "devices": []}
    rows = (await s.execute(select(SimIpAddress).where(SimIpAddress.host == host))).scalars().all()
    for a in (await _ip_decorate(s, rows, [ser(r) for r in rows])):
        if a["interface"]:
            d = await s.get(SimDevice, a["interface"]["device_id"])
            if vis is not None and d.site_id not in vis:
                continue
            site = await s.get(SimSite, d.site_id)
            a["site"] = {"id": site.id, "name": site.name}
        out["addresses"].append(a)
    allp = (await s.execute(select(SimPrefix).where(SimPrefix.family == addr.version))).scalars().all()
    inside = [p for p in allp if addr in ipaddress.ip_network(p.prefix) and (vis is None or p.site_id is None or p.site_id in vis)]
    inside.sort(key=lambda p: -p.prefix_length)
    out["prefixes"] = await _prefix_decorate(s, inside[:10], [ser(p) for p in inside[:10]])
    devs = (await s.execute(select(SimDevice, SimSite).join(SimSite, SimSite.id == SimDevice.site_id)
                            .where(SimDevice.primary_ip == host, SimDevice.archived_at.is_(None)))).all()
    out["devices"] = [{"id": d.id, "name": d.name, "site": st.name, "status": d.status} for d, st in devs if vis is None or d.site_id in vis]
    out["documented"] = bool(out["addresses"] or out["prefixes"] or out["devices"])
    return out


@router.get("/ipam/summary")
async def ipam_summary(user: User = Depends(VIEW), s: AsyncSession = Depends(get_session)):
    """Top-level prefixes per VRF with utilisation, for the IPAM overview."""
    rows = (await s.execute(select(SimPrefix))).scalars().all()
    by_vrf: dict = {}
    for p in rows:
        by_vrf.setdefault(p.vrf_id, []).append(p)
    tops = []
    for vrf, ps in by_vrf.items():
        pool = [(p.id, ipaddress.ip_network(p.prefix)) for p in ps]
        tops += [p for p in ps if I.parent_of(ipaddress.ip_network(p.prefix), pool) is None]
    tops.sort(key=_net_key)
    counts = {"prefixes": len(rows),
              "ip_addresses": (await s.execute(select(func.count(SimIpAddress.id)))).scalar_one(),
              "vlans": (await s.execute(select(func.count(SimVlan.id)))).scalar_one(),
              "vrfs": (await s.execute(select(func.count(SimVrf.id)))).scalar_one(),
              "unassigned_ips": (await s.execute(select(func.count(SimIpAddress.id)).where(SimIpAddress.interface_id.is_(None)))).scalar_one()}
    return {"counts": counts, "top_prefixes": await _prefix_decorate(s, tops[:50], [ser(p) for p in tops[:50]])}



