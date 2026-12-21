"""Sentinel SIM (infrastructure management) API: /api/sim (docs/SIM_ARCHITECTURE.md, docs/SIM_API.md).

Conventions: limit / offset pagination with total, sort=field or -field, q search, 404 missing, 409 conflict or stale
write (send the object's `version` from GET back on PUT), 422 validation, CSRF on writes. Every write is recorded in
sim_changes and audit_log in the same transaction. Devices and sites are archived, not deleted.
"""
from __future__ import annotations

import csv
import io
from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import and_, func, or_, select, true
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from ..db.models import (Firewall, SimChange, SimComponentTemplate, SimCustomField, SimDevice, SimDeviceRole, SimDeviceType,
                         SimLocation, SimManufacturer, SimRack, SimRegion, SimSite, SimTag, SimTagAssignment, Switch, User)
from ..db.pg import get_session
from ..products import site_scope
from ..sim import catalog as C
from ..sim import components
from ..sim import history as H
from ..sim import rbac
from .deps import client_ip, csv_safe, iso, require_admin

router = APIRouter(prefix="/api/sim", tags=["sim"])

VIEW = rbac.require("sim.view")
HIST = rbac.require("sim.history.view")
DEV = rbac.require("sim.device.manage")
DCIM = rbac.require("sim.dcim.manage")
CAT = rbac.require("sim.catalog.manage")
SETTINGS = rbac.require("sim.settings.manage")
MAX_LIMIT = 500


def now() -> datetime:
    return datetime.now(timezone.utc)


# ------------------------------------------------------------------ helpers
async def _commit(s: AsyncSession, what: str = "object"):
    try:
        await s.commit()
    except IntegrityError as e:
        await s.rollback()
        msg = str(e.orig).lower()
        if "unique" in msg or "duplicate" in msg:
            raise HTTPException(409, f"a {what} with the same name, slug or identifier already exists")
        raise HTTPException(409, f"{what} conflicts with existing data")


async def _get(s: AsyncSession, model, oid: int, what: str):
    obj = await s.get(model, oid)
    if obj is None:
        raise HTTPException(404, f"{what} not found")
    return obj


def _stale(obj, version: str | None):
    if version is not None and version != iso(obj.updated_at):
        raise HTTPException(409, "this object was changed by someone else since you opened it; reload and try again")


def _order(model, sort: str | None, allowed: dict, default: str):
    key = (sort or default)
    desc = key.startswith("-")
    col = allowed.get(key.lstrip("-"))
    if col is None:
        raise HTTPException(422, f"sort must be one of {', '.join(sorted(allowed))} (prefix - for descending)")
    return [col.desc() if desc else col.asc(), model.id.asc()]


async def _page(s: AsyncSession, q, limit: int, offset: int):
    total = (await s.execute(select(func.count()).select_from(q.order_by(None).subquery()))).scalar_one()
    rows = (await s.execute(q.limit(limit).offset(offset))).scalars().all()
    return rows, total


def _ilike(cols, q: str | None):
    if not q:
        return None
    pat = f"%{q.strip().lower()}%"
    return or_(*[func.lower(c).like(pat) for c in cols])


def _bad(e: Exception):
    raise HTTPException(422, str(e))


async def _tags_of(s: AsyncSession, otype: str, ids: list[int]) -> dict[int, list[dict]]:
    if not ids:
        return {}
    rows = (await s.execute(select(SimTagAssignment.object_id, SimTag).join(SimTag, SimTag.id == SimTagAssignment.tag_id)
                            .where(SimTagAssignment.object_type == otype, SimTagAssignment.object_id.in_(ids))
                            .order_by(SimTag.name))).all()
    out: dict[int, list[dict]] = {}
    for oid, t in rows:
        out.setdefault(oid, []).append({"id": t.id, "slug": t.slug, "name": t.name, "color": t.color})
    return out


async def _set_tags(s: AsyncSession, otype: str, oid: int, slugs: list[str]) -> tuple[list[str], list[str]]:
    want = sorted(set(slugs))
    tags = (await s.execute(select(SimTag).where(SimTag.slug.in_(want)))).scalars().all() if want else []
    missing = sorted(set(want) - {t.slug for t in tags})
    if missing:
        raise HTTPException(422, f"unknown tag(s): {', '.join(missing)}")
    cur = (await s.execute(select(SimTagAssignment, SimTag.slug).join(SimTag, SimTag.id == SimTagAssignment.tag_id)
                           .where(SimTagAssignment.object_type == otype, SimTagAssignment.object_id == oid))).all()
    before = sorted(slug for _, slug in cur)
    for a, slug in cur:
        if slug not in want:
            await s.delete(a)
    have = set(before)
    for t in tags:
        if t.slug not in have:
            s.add(SimTagAssignment(tag_id=t.id, object_type=otype, object_id=oid))
    return before, want


def _scope_sites(user: User):
    """SQL condition on SimSite for the caller's site scope (None = every site)."""
    scope = site_scope(user)
    return None if scope is None else func.lower(SimSite.name).in_(scope)


async def _site_visible(s: AsyncSession, user: User, site_id: int) -> SimSite:
    site = await _get(s, SimSite, site_id, "site")
    rbac.check_site(user, site.name)
    return site


# ------------------------------------------------------------------ identity
@router.get("/me")
async def me(user: User = Depends(VIEW)):
    return {"roles": rbac.roles_of(user), "permissions": sorted(rbac.permissions_of(user)), "site_scope": site_scope(user)}


@router.get("/meta")
async def meta(_: User = Depends(VIEW)):
    """Vocabularies for forms and filters."""
    return {"site_status": C.SITE_STATUS, "device_status": C.DEVICE_STATUS, "lifecycle": C.LIFECYCLE,
            "location_kinds": C.LOCATION_KINDS, "component_kinds": C.COMPONENT_KINDS,
            "categories": [{"key": k, "label": v} for k, v in C.CATEGORIES.items()],
            "custom_field_types": C.CUSTOM_FIELD_TYPES, "custom_field_objects": C.CUSTOM_FIELD_OBJECTS,
            "interface_kinds": C.INTERFACE_KINDS, "interface_modes": C.INTERFACE_MODES, "vlan_status": C.VLAN_STATUS,
            "prefix_status": C.PREFIX_STATUS, "ip_status": C.IP_STATUS, "ip_roles": C.IP_ROLES, "cable_status": C.CABLE_STATUS,
            "cable_types": C.CABLE_TYPES, "length_units": C.LENGTH_UNITS, "circuit_status": C.CIRCUIT_STATUS, "rack_status": C.RACK_STATUS,
            "rack_widths": C.RACK_WIDTHS, "power_feed_status": C.POWER_FEED_STATUS, "inventory_kinds": C.INVENTORY_KINDS,
            "discovery_collect": C.DISCOVERY_COLLECT,
            "roles": [{"key": k, "label": v["label"], "description": v["description"], "permissions": sorted(v["permissions"])}
                      for k, v in rbac.ROLES.items()]}


# ------------------------------------------------------------------ regions
class RegionIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    slug: str | None = Field(None, max_length=128)
    parent_id: int | None = None
    description: str = Field("", max_length=4000)
    version: str | None = None


class RegionPatch(BaseModel):
    name: str | None = Field(None, min_length=1, max_length=128)
    slug: str | None = Field(None, max_length=128)
    parent_id: int | None = None
    description: str | None = Field(None, max_length=4000)
    version: str | None = None


def _region_out(r: SimRegion, sites: int = 0) -> dict:
    return {"id": r.id, "name": r.name, "slug": r.slug, "parent_id": r.parent_id, "description": r.description,
            "site_count": sites, "version": iso(r.updated_at)}


@router.get("/regions")
async def regions(user: User = Depends(VIEW), s: AsyncSession = Depends(get_session)):
    rows = (await s.execute(select(SimRegion).order_by(SimRegion.name))).scalars().all()
    q = select(SimSite.region_id, func.count()).where(SimSite.archived_at.is_(None)).group_by(SimSite.region_id)
    if (cond := _scope_sites(user)) is not None:
        q = q.where(cond)
    counts = dict((await s.execute(q)).all())
    return {"items": [_region_out(r, counts.get(r.id, 0)) for r in rows], "total": len(rows)}


async def _check_region_parent(s: AsyncSession, rid: int | None, parent_id: int | None):
    if parent_id is None:
        return
    seen = set()
    p = await _get(s, SimRegion, parent_id, "parent region")
    while p is not None:
        if p.id == rid or p.id in seen:
            raise HTTPException(422, "a region cannot be its own ancestor")
        seen.add(p.id)
        p = await s.get(SimRegion, p.parent_id) if p.parent_id else None


@router.post("/regions", status_code=201)
async def region_create(body: RegionIn, request: Request, user: User = Depends(DCIM), s: AsyncSession = Depends(get_session)):
    await _check_region_parent(s, None, body.parent_id)
    r = SimRegion(name=body.name.strip(), slug=C.slugify(body.slug or body.name), parent_id=body.parent_id, description=body.description)
    s.add(r)
    await _commit_new(s, r, user, request, "region", r.name, "region")
    return _region_out(r)


async def _commit_new(s: AsyncSession, obj, user: User, request: Request, otype: str, repr_: str, what: str):
    try:
        await s.flush()
    except IntegrityError:
        await s.rollback()
        raise HTTPException(409, f"a {what} with the same name, slug or identifier already exists")
    H.record(s, user=user, action="create", object_type=otype, object_id=obj.id, repr_=repr_,
             changes={k: [None, v] for k, v in H.snapshot(obj).items() if v not in (None, "", {}, [])}, client_ip=client_ip(request))
    await _commit(s, what)


async def _commit_update(s: AsyncSession, obj, before: dict, user: User, request: Request, otype: str, repr_: str, what: str,
                         extra: dict | None = None) -> dict:
    changes = H.diff(before, H.snapshot(obj)) | (extra or {})
    if changes:
        obj.updated_at = now()
        try:
            await s.flush()
        except IntegrityError:
            await s.rollback()
            raise HTTPException(409, f"a {what} with the same name, slug or identifier already exists")
        H.record(s, user=user, action="update", object_type=otype, object_id=obj.id, repr_=repr_, changes=changes,
                 client_ip=client_ip(request))
    await _commit(s, what)
    return changes


@router.put("/regions/{rid}")
async def region_update(rid: int, body: RegionPatch, request: Request, user: User = Depends(DCIM), s: AsyncSession = Depends(get_session)):
    r = await _get(s, SimRegion, rid, "region")
    _stale(r, body.version)
    data = body.model_dump(exclude_unset=True, exclude={"version"})
    if "parent_id" in data:
        await _check_region_parent(s, rid, data["parent_id"])
    before = H.snapshot(r)
    for k, v in data.items():
        setattr(r, k, C.slugify(v) if k == "slug" and v else v.strip() if isinstance(v, str) and k == "name" else v)
    await _commit_update(s, r, before, user, request, "region", r.name, "region")
    return _region_out(r)


async def _delete(s: AsyncSession, obj, user: User, request: Request, otype: str, repr_: str, refs: list[tuple[Any, Any, str]]):
    for model, col, label in refs:
        n = (await s.execute(select(func.count()).select_from(model).where(col == obj.id))).scalar_one()
        if n:
            raise HTTPException(409, f"in use by {n} {label}; reassign or remove them first")
    snap = H.snapshot(obj)
    await s.delete(obj)
    H.record(s, user=user, action="delete", object_type=otype, object_id=obj.id, repr_=repr_,
             changes={k: [v, None] for k, v in snap.items() if v not in (None, "", {}, [])}, client_ip=client_ip(request))
    await _commit(s, otype)


@router.delete("/regions/{rid}", status_code=204)
async def region_delete(rid: int, request: Request, user: User = Depends(DCIM), s: AsyncSession = Depends(get_session)):
    r = await _get(s, SimRegion, rid, "region")
    await _delete(s, r, user, request, "region", r.name, [(SimRegion, SimRegion.parent_id, "child region(s)"),
                                                          (SimSite, SimSite.region_id, "site(s)")])


# ------------------------------------------------------------------ sites
class SiteIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    slug: str | None = Field(None, max_length=128)
    region_id: int | None = None
    status: str = "active"
    facility: str = Field("", max_length=128)
    time_zone: str = Field("", max_length=64)
    physical_address: str = Field("", max_length=2000)
    latitude: float | None = Field(None, ge=-90, le=90)
    longitude: float | None = Field(None, ge=-180, le=180)
    contact_name: str = Field("", max_length=128)
    contact_phone: str = Field("", max_length=64)
    contact_email: str = Field("", max_length=255)
    description: str = Field("", max_length=4000)
    custom_fields: dict = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list, max_length=50)

    @field_validator("status")
    @classmethod
    def _st(cls, v):
        if v not in C.SITE_STATUS:
            raise ValueError(f"status must be one of {', '.join(C.SITE_STATUS)}")
        return v

    @field_validator("time_zone")
    @classmethod
    def _tz(cls, v):
        if v:
            from zoneinfo import ZoneInfo
            try:
                ZoneInfo(v)
            except Exception:
                raise ValueError("unknown time zone")
        return v


class SitePatch(SiteIn):
    name: str | None = Field(None, min_length=1, max_length=128)   # type: ignore[assignment]
    status: str | None = None                                       # type: ignore[assignment]
    tags: list[str] | None = Field(None, max_length=50)             # type: ignore[assignment]
    version: str | None = None

    @field_validator("status")
    @classmethod
    def _st(cls, v):
        if v is not None and v not in C.SITE_STATUS:
            raise ValueError(f"status must be one of {', '.join(C.SITE_STATUS)}")
        return v


SITE_FIELDS = ("name", "slug", "region_id", "status", "facility", "time_zone", "physical_address", "latitude", "longitude",
               "contact_name", "contact_phone", "contact_email", "description")


async def _sites_out(s: AsyncSession, rows: list[SimSite]) -> list[dict]:
    ids = [r.id for r in rows]
    devs = dict((await s.execute(select(SimDevice.site_id, func.count()).where(SimDevice.site_id.in_(ids), SimDevice.archived_at.is_(None))
                                 .group_by(SimDevice.site_id))).all()) if ids else {}
    locs = dict((await s.execute(select(SimLocation.site_id, func.count()).where(SimLocation.site_id.in_(ids))
                                 .group_by(SimLocation.site_id))).all()) if ids else {}
    regions = {r.id: r.name for r in (await s.execute(select(SimRegion))).scalars()}
    tags = await _tags_of(s, "site", ids)
    out = []
    for r in rows:
        d = {k: getattr(r, k) for k in SITE_FIELDS}
        d.update(id=r.id, region=regions.get(r.region_id), custom_fields=r.custom_fields or {}, tags=tags.get(r.id, []),
                 device_count=devs.get(r.id, 0), location_count=locs.get(r.id, 0), archived_at=iso(r.archived_at),
                 created_at=iso(r.created_at), version=iso(r.updated_at))
        out.append(d)
    return out


@router.get("/sites")
async def sites(q: str | None = Query(None, max_length=200), region_id: int | None = None, status: list[str] = Query(default=[]),
                archived: bool = False, sort: str | None = None, limit: int = Query(100, ge=1, le=MAX_LIMIT), offset: int = Query(0, ge=0),
                user: User = Depends(VIEW), s: AsyncSession = Depends(get_session)):
    stmt = select(SimSite).where(SimSite.archived_at.is_not(None) if archived else SimSite.archived_at.is_(None))
    for cond in (_scope_sites(user), _ilike([SimSite.name, SimSite.facility, SimSite.physical_address, SimSite.description], q)):
        if cond is not None:
            stmt = stmt.where(cond)
    if region_id is not None:
        stmt = stmt.where(SimSite.region_id == region_id)
    if status:
        stmt = stmt.where(SimSite.status.in_(status))
    stmt = stmt.order_by(*_order(SimSite, sort, {"name": SimSite.name, "status": SimSite.status, "facility": SimSite.facility,
                                                "updated_at": SimSite.updated_at}, "name"))
    rows, total = await _page(s, stmt, limit, offset)
    return {"items": await _sites_out(s, list(rows)), "total": total}


@router.get("/sites/{sid}")
async def site_get(sid: int, user: User = Depends(VIEW), s: AsyncSession = Depends(get_session)):
    site = await _site_visible(s, user, sid)
    out = (await _sites_out(s, [site]))[0]
    roles = (await s.execute(select(SimDeviceRole.name, SimDeviceRole.color, func.count()).join(SimDevice, SimDevice.role_id == SimDeviceRole.id)
                             .where(SimDevice.site_id == sid, SimDevice.archived_at.is_(None)).group_by(SimDeviceRole.name, SimDeviceRole.color))).all()
    out["devices_by_role"] = [{"name": n, "color": c, "count": k} for n, c, k in sorted(roles, key=lambda x: -x[2])]
    return out


async def _site_apply(s: AsyncSession, site: SimSite, data: dict, user: User, creating: bool):
    if "region_id" in data and data["region_id"] is not None:
        await _get(s, SimRegion, data["region_id"], "region")
    if "name" in data and data["name"] is not None:
        data["name"] = data["name"].strip()
        rbac.check_site(user, data["name"])
    if "custom_fields" in data or creating:
        try:
            data["custom_fields"] = await C.check_custom_fields(s, "site", data.get("custom_fields") or {}, creating=creating,
                                                                current=site.custom_fields)
        except ValueError as e:
            _bad(e)
    if data.get("slug") or (creating and not data.get("slug")):
        data["slug"] = C.slugify(data.get("slug") or data.get("name") or site.name)
    for k, v in data.items():
        if v is None and k in ("name", "status", "slug"):
            continue
        setattr(site, k, v)


@router.post("/sites", status_code=201)
async def site_create(body: SiteIn, request: Request, user: User = Depends(DCIM), s: AsyncSession = Depends(get_session)):
    site = SimSite(custom_fields={})
    data = body.model_dump(exclude={"tags"})
    await _site_apply(s, site, data, user, creating=True)
    s.add(site)
    await _commit_new(s, site, user, request, "site", site.name, "site")
    if body.tags:
        await _set_tags(s, "site", site.id, body.tags)
        await _commit(s, "site")
    return (await _sites_out(s, [site]))[0]


@router.put("/sites/{sid}")
async def site_update(sid: int, body: SitePatch, request: Request, user: User = Depends(DCIM), s: AsyncSession = Depends(get_session)):
    site = await _site_visible(s, user, sid)
    _stale(site, body.version)
    data = body.model_dump(exclude_unset=True, exclude={"version", "tags"})
    before = H.snapshot(site)
    await _site_apply(s, site, data, user, creating=False)
    extra = {}
    if body.tags is not None:
        b, a = await _set_tags(s, "site", site.id, body.tags)
        if b != a:
            extra["tags"] = [b, a]
    await _commit_update(s, site, before, user, request, "site", site.name, "site", extra)
    return (await _sites_out(s, [site]))[0]


@router.post("/sites/{sid}/archive")
async def site_archive(sid: int, request: Request, user: User = Depends(DCIM), s: AsyncSession = Depends(get_session)):
    site = await _site_visible(s, user, sid)
    n = (await s.execute(select(func.count()).select_from(SimDevice).where(SimDevice.site_id == sid, SimDevice.archived_at.is_(None)))).scalar_one()
    if n:
        raise HTTPException(409, f"{n} active device(s) are at this site; move or archive them first")
    return await _set_archived(s, site, True, user, request, "site", site.name)


@router.post("/sites/{sid}/restore")
async def site_restore(sid: int, request: Request, user: User = Depends(DCIM), s: AsyncSession = Depends(get_session)):
    site = await _site_visible(s, user, sid)
    return await _set_archived(s, site, False, user, request, "site", site.name)


async def _set_archived(s: AsyncSession, obj, archive: bool, user: User, request: Request, otype: str, repr_: str) -> dict:
    if bool(obj.archived_at) == archive:
        return {"id": obj.id, "archived_at": iso(obj.archived_at)}
    old = iso(obj.archived_at)
    obj.archived_at = now() if archive else None
    obj.updated_at = now()
    H.record(s, user=user, action="archive" if archive else "restore", object_type=otype, object_id=obj.id, repr_=repr_,
             changes={"archived_at": [old, iso(obj.archived_at)]}, client_ip=client_ip(request))
    await _commit(s, otype)
    return {"id": obj.id, "archived_at": iso(obj.archived_at)}


# ------------------------------------------------------------------ locations
class LocationIn(BaseModel):
    site_id: int
    parent_id: int | None = None
    name: str = Field(min_length=1, max_length=128)
    kind: str = "room"
    description: str = Field("", max_length=4000)

    @field_validator("kind")
    @classmethod
    def _k(cls, v):
        if v not in C.LOCATION_KINDS:
            raise ValueError(f"kind must be one of {', '.join(C.LOCATION_KINDS)}")
        return v


class LocationPatch(BaseModel):
    parent_id: int | None = None
    name: str | None = Field(None, min_length=1, max_length=128)
    kind: str | None = None
    description: str | None = Field(None, max_length=4000)
    version: str | None = None

    @field_validator("kind")
    @classmethod
    def _k(cls, v):
        if v is not None and v not in C.LOCATION_KINDS:
            raise ValueError(f"kind must be one of {', '.join(C.LOCATION_KINDS)}")
        return v


def _loc_out(x: SimLocation, devices: int = 0) -> dict:
    return {"id": x.id, "site_id": x.site_id, "parent_id": x.parent_id, "name": x.name, "kind": x.kind, "description": x.description,
            "device_count": devices, "version": iso(x.updated_at)}


@router.get("/locations")
async def locations(site_id: int, user: User = Depends(VIEW), s: AsyncSession = Depends(get_session)):
    await _site_visible(s, user, site_id)
    rows = (await s.execute(select(SimLocation).where(SimLocation.site_id == site_id).order_by(SimLocation.name))).scalars().all()
    devs = dict((await s.execute(select(SimDevice.location_id, func.count()).where(SimDevice.site_id == site_id, SimDevice.archived_at.is_(None))
                                 .group_by(SimDevice.location_id))).all())
    return {"items": [_loc_out(x, devs.get(x.id, 0)) for x in rows], "total": len(rows)}


async def _check_loc_parent(s: AsyncSession, lid: int | None, site_id: int, parent_id: int | None):
    if parent_id is None:
        return
    p = await _get(s, SimLocation, parent_id, "parent location")
    if p.site_id != site_id:
        raise HTTPException(422, "the parent location belongs to another site")
    seen = set()
    while p is not None:
        if p.id == lid or p.id in seen:
            raise HTTPException(422, "a location cannot be its own ancestor")
        seen.add(p.id)
        p = await s.get(SimLocation, p.parent_id) if p.parent_id else None


@router.post("/locations", status_code=201)
async def location_create(body: LocationIn, request: Request, user: User = Depends(DCIM), s: AsyncSession = Depends(get_session)):
    site = await _site_visible(s, user, body.site_id)
    await _check_loc_parent(s, None, site.id, body.parent_id)
    x = SimLocation(**body.model_dump() | {"name": body.name.strip()})
    s.add(x)
    await _commit_new(s, x, user, request, "location", f"{site.name} / {x.name}", "location")
    return _loc_out(x)


@router.put("/locations/{lid}")
async def location_update(lid: int, body: LocationPatch, request: Request, user: User = Depends(DCIM), s: AsyncSession = Depends(get_session)):
    x = await _get(s, SimLocation, lid, "location")
    site = await _site_visible(s, user, x.site_id)
    _stale(x, body.version)
    data = body.model_dump(exclude_unset=True, exclude={"version"})
    if "parent_id" in data:
        await _check_loc_parent(s, lid, x.site_id, data["parent_id"])
    before = H.snapshot(x)
    for k, v in data.items():
        if v is not None or k == "parent_id":
            setattr(x, k, v.strip() if k == "name" else v)
    await _commit_update(s, x, before, user, request, "location", f"{site.name} / {x.name}", "location")
    return _loc_out(x)


@router.delete("/locations/{lid}", status_code=204)
async def location_delete(lid: int, request: Request, user: User = Depends(DCIM), s: AsyncSession = Depends(get_session)):
    x = await _get(s, SimLocation, lid, "location")
    site = await _site_visible(s, user, x.site_id)
    await _delete(s, x, user, request, "location", f"{site.name} / {x.name}",
                  [(SimLocation, SimLocation.parent_id, "child location(s)"), (SimDevice, SimDevice.location_id, "device(s)")])


# ------------------------------------------------------------------ manufacturers
class ManufacturerIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    slug: str | None = Field(None, max_length=128)
    description: str = Field("", max_length=4000)
    version: str | None = None


class ManufacturerPatch(BaseModel):
    name: str | None = Field(None, min_length=1, max_length=128)
    slug: str | None = Field(None, max_length=128)
    description: str | None = Field(None, max_length=4000)
    version: str | None = None


@router.get("/manufacturers")
async def manufacturers(q: str | None = Query(None, max_length=200), _: User = Depends(VIEW), s: AsyncSession = Depends(get_session)):
    stmt = select(SimManufacturer).order_by(SimManufacturer.name)
    if (cond := _ilike([SimManufacturer.name], q)) is not None:
        stmt = stmt.where(cond)
    rows = (await s.execute(stmt)).scalars().all()
    types = dict((await s.execute(select(SimDeviceType.manufacturer_id, func.count()).group_by(SimDeviceType.manufacturer_id))).all())
    devs = dict((await s.execute(select(SimDeviceType.manufacturer_id, func.count()).join(SimDevice, SimDevice.device_type_id == SimDeviceType.id)
                                 .where(SimDevice.archived_at.is_(None)).group_by(SimDeviceType.manufacturer_id))).all())
    return {"items": [{"id": m.id, "name": m.name, "slug": m.slug, "description": m.description, "type_count": types.get(m.id, 0),
                       "device_count": devs.get(m.id, 0), "version": iso(m.updated_at)} for m in rows], "total": len(rows)}


@router.post("/manufacturers", status_code=201)
async def manufacturer_create(body: ManufacturerIn, request: Request, user: User = Depends(CAT), s: AsyncSession = Depends(get_session)):
    m = SimManufacturer(name=body.name.strip(), slug=C.slugify(body.slug or body.name), description=body.description)
    s.add(m)
    await _commit_new(s, m, user, request, "manufacturer", m.name, "manufacturer")
    return {"id": m.id, "name": m.name, "slug": m.slug, "description": m.description, "version": iso(m.updated_at)}


@router.put("/manufacturers/{mid}")
async def manufacturer_update(mid: int, body: ManufacturerPatch, request: Request, user: User = Depends(CAT), s: AsyncSession = Depends(get_session)):
    m = await _get(s, SimManufacturer, mid, "manufacturer")
    _stale(m, body.version)
    before = H.snapshot(m)
    for k, v in body.model_dump(exclude_unset=True, exclude={"version"}).items():
        if v is not None:
            setattr(m, k, C.slugify(v) if k == "slug" else v.strip() if k == "name" else v)
    await _commit_update(s, m, before, user, request, "manufacturer", m.name, "manufacturer")
    return {"id": m.id, "name": m.name, "slug": m.slug, "description": m.description, "version": iso(m.updated_at)}


@router.delete("/manufacturers/{mid}", status_code=204)
async def manufacturer_delete(mid: int, request: Request, user: User = Depends(CAT), s: AsyncSession = Depends(get_session)):
    m = await _get(s, SimManufacturer, mid, "manufacturer")
    await _delete(s, m, user, request, "manufacturer", m.name, [(SimDeviceType, SimDeviceType.manufacturer_id, "device type(s)")])


# ------------------------------------------------------------------ device roles
class RoleIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    slug: str | None = Field(None, max_length=128)
    category: str = "other"
    color: str = "#64748b"
    description: str = Field("", max_length=4000)

    @field_validator("category")
    @classmethod
    def _c(cls, v):
        if v is not None and v not in C.CATEGORIES:
            raise ValueError(f"category must be one of {', '.join(C.CATEGORIES)}")
        return v

    @field_validator("color")
    @classmethod
    def _col(cls, v):
        if v is not None and not C.COLOR.match(v):
            raise ValueError("colour must be #rrggbb")
        return v


class RolePatch(RoleIn):
    name: str | None = Field(None, min_length=1, max_length=128)   # type: ignore[assignment]
    category: str | None = None                                     # type: ignore[assignment]
    color: str | None = None                                        # type: ignore[assignment]
    description: str | None = Field(None, max_length=4000)          # type: ignore[assignment]
    version: str | None = None


def _role_out(r: SimDeviceRole, n: int = 0) -> dict:
    return {"id": r.id, "name": r.name, "slug": r.slug, "category": r.category, "category_label": C.CATEGORIES.get(r.category, r.category),
            "color": r.color, "description": r.description, "device_count": n, "version": iso(r.updated_at)}


@router.get("/device-roles")
async def device_roles(_: User = Depends(VIEW), s: AsyncSession = Depends(get_session)):
    rows = (await s.execute(select(SimDeviceRole).order_by(SimDeviceRole.name))).scalars().all()
    devs = dict((await s.execute(select(SimDevice.role_id, func.count()).where(SimDevice.archived_at.is_(None)).group_by(SimDevice.role_id))).all())
    return {"items": [_role_out(r, devs.get(r.id, 0)) for r in rows], "total": len(rows)}


@router.post("/device-roles", status_code=201)
async def device_role_create(body: RoleIn, request: Request, user: User = Depends(CAT), s: AsyncSession = Depends(get_session)):
    r = SimDeviceRole(name=body.name.strip(), slug=C.slugify(body.slug or body.name), category=body.category, color=body.color,
                      description=body.description)
    s.add(r)
    await _commit_new(s, r, user, request, "device_role", r.name, "device role")
    return _role_out(r)


@router.put("/device-roles/{rid}")
async def device_role_update(rid: int, body: RolePatch, request: Request, user: User = Depends(CAT), s: AsyncSession = Depends(get_session)):
    r = await _get(s, SimDeviceRole, rid, "device role")
    _stale(r, body.version)
    before = H.snapshot(r)
    for k, v in body.model_dump(exclude_unset=True, exclude={"version"}).items():
        if v is not None:
            setattr(r, k, C.slugify(v) if k == "slug" else v.strip() if k == "name" else v)
    await _commit_update(s, r, before, user, request, "device_role", r.name, "device role")
    return _role_out(r)


@router.delete("/device-roles/{rid}", status_code=204)
async def device_role_delete(rid: int, request: Request, user: User = Depends(CAT), s: AsyncSession = Depends(get_session)):
    r = await _get(s, SimDeviceRole, rid, "device role")
    await _delete(s, r, user, request, "device_role", r.name, [(SimDevice, SimDevice.role_id, "device(s)")])


# ------------------------------------------------------------------ device types and component templates
class TypeIn(BaseModel):
    manufacturer_id: int
    model: str = Field(min_length=1, max_length=128)
    slug: str | None = Field(None, max_length=160)
    part_number: str = Field("", max_length=128)
    u_height: float = Field(1.0, ge=0, le=60)
    is_full_depth: bool = True
    platform: str = Field("", max_length=64)
    description: str = Field("", max_length=4000)

    @field_validator("u_height")
    @classmethod
    def _u(cls, v):
        if v is not None and (v * 2) != int(v * 2):
            raise ValueError("U height must be a multiple of 0.5")
        return v


class TypePatch(TypeIn):
    manufacturer_id: int | None = None                              # type: ignore[assignment]
    model: str | None = Field(None, min_length=1, max_length=128)   # type: ignore[assignment]
    part_number: str | None = Field(None, max_length=128)           # type: ignore[assignment]
    u_height: float | None = Field(None, ge=0, le=60)               # type: ignore[assignment]
    is_full_depth: bool | None = None                               # type: ignore[assignment]
    platform: str | None = Field(None, max_length=64)               # type: ignore[assignment]
    description: str | None = Field(None, max_length=4000)          # type: ignore[assignment]
    version: str | None = None


async def _types_out(s: AsyncSession, rows: list[SimDeviceType]) -> list[dict]:
    mf = {m.id: m.name for m in (await s.execute(select(SimManufacturer))).scalars()}
    ids = [t.id for t in rows]
    devs = dict((await s.execute(select(SimDevice.device_type_id, func.count()).where(SimDevice.device_type_id.in_(ids), SimDevice.archived_at.is_(None))
                                 .group_by(SimDevice.device_type_id))).all()) if ids else {}
    comps: dict[int, dict] = {}
    if ids:
        for tid, kind, n in (await s.execute(select(SimComponentTemplate.device_type_id, SimComponentTemplate.kind, func.count())
                                             .where(SimComponentTemplate.device_type_id.in_(ids))
                                             .group_by(SimComponentTemplate.device_type_id, SimComponentTemplate.kind))).all():
            comps.setdefault(tid, {})[kind] = n
    return [{"id": t.id, "manufacturer_id": t.manufacturer_id, "manufacturer": mf.get(t.manufacturer_id), "model": t.model, "slug": t.slug,
             "part_number": t.part_number, "u_height": t.u_height, "is_full_depth": t.is_full_depth, "platform": t.platform,
             "description": t.description, "device_count": devs.get(t.id, 0), "components": comps.get(t.id, {}),
             "version": iso(t.updated_at)} for t in rows]


@router.get("/device-types")
async def device_types(q: str | None = Query(None, max_length=200), manufacturer_id: int | None = None, sort: str | None = None,
                       limit: int = Query(200, ge=1, le=MAX_LIMIT), offset: int = Query(0, ge=0),
                       _: User = Depends(VIEW), s: AsyncSession = Depends(get_session)):
    stmt = select(SimDeviceType).join(SimManufacturer, SimManufacturer.id == SimDeviceType.manufacturer_id)
    if (cond := _ilike([SimDeviceType.model, SimDeviceType.part_number, SimManufacturer.name], q)) is not None:
        stmt = stmt.where(cond)
    if manufacturer_id is not None:
        stmt = stmt.where(SimDeviceType.manufacturer_id == manufacturer_id)
    stmt = stmt.order_by(*_order(SimDeviceType, sort, {"model": SimDeviceType.model, "manufacturer": SimManufacturer.name,
                                                      "u_height": SimDeviceType.u_height}, "manufacturer"))
    rows, total = await _page(s, stmt, limit, offset)
    return {"items": await _types_out(s, list(rows)), "total": total}


@router.get("/device-types/{tid}")
async def device_type_get(tid: int, _: User = Depends(VIEW), s: AsyncSession = Depends(get_session)):
    t = await _get(s, SimDeviceType, tid, "device type")
    out = (await _types_out(s, [t]))[0]
    rows = (await s.execute(select(SimComponentTemplate).where(SimComponentTemplate.device_type_id == tid)
                            .order_by(SimComponentTemplate.kind, SimComponentTemplate.id))).scalars().all()
    out["component_templates"] = [{"id": c.id, "kind": c.kind, "name": c.name, "type": c.type, "mgmt_only": c.mgmt_only,
                                   "description": c.description} for c in rows]
    return out


@router.post("/device-types", status_code=201)
async def device_type_create(body: TypeIn, request: Request, user: User = Depends(CAT), s: AsyncSession = Depends(get_session)):
    m = await _get(s, SimManufacturer, body.manufacturer_id, "manufacturer")
    t = SimDeviceType(**body.model_dump(exclude={"slug"}) | {"model": body.model.strip(),
                                                              "slug": C.slugify(body.slug or f"{m.name}-{body.model}")})
    s.add(t)
    await _commit_new(s, t, user, request, "device_type", f"{m.name} {t.model}", "device type")
    return (await _types_out(s, [t]))[0]


@router.put("/device-types/{tid}")
async def device_type_update(tid: int, body: TypePatch, request: Request, user: User = Depends(CAT), s: AsyncSession = Depends(get_session)):
    t = await _get(s, SimDeviceType, tid, "device type")
    _stale(t, body.version)
    data = body.model_dump(exclude_unset=True, exclude={"version"})
    if data.get("manufacturer_id") is not None:
        await _get(s, SimManufacturer, data["manufacturer_id"], "manufacturer")
    before = H.snapshot(t)
    for k, v in data.items():
        if v is not None:
            setattr(t, k, C.slugify(v) if k == "slug" else v.strip() if k == "model" else v)
    await _commit_update(s, t, before, user, request, "device_type", t.model, "device type")
    return (await _types_out(s, [t]))[0]


@router.delete("/device-types/{tid}", status_code=204)
async def device_type_delete(tid: int, request: Request, user: User = Depends(CAT), s: AsyncSession = Depends(get_session)):
    t = await _get(s, SimDeviceType, tid, "device type")
    await _delete(s, t, user, request, "device_type", t.model, [(SimDevice, SimDevice.device_type_id, "device(s)")])


class ComponentIn(BaseModel):
    kind: str
    names: list[str] = Field(min_length=1, max_length=512)
    type: str = Field("", max_length=32)
    mgmt_only: bool = False
    description: str = Field("", max_length=255)

    @field_validator("kind")
    @classmethod
    def _k(cls, v):
        if v not in C.COMPONENT_KINDS:
            raise ValueError(f"kind must be one of {', '.join(C.COMPONENT_KINDS)}")
        return v

    @field_validator("names")
    @classmethod
    def _n(cls, v):
        out = [x.strip() for x in v if x and x.strip()]
        if not out or any(len(x) > 64 for x in out):
            raise ValueError("names: 1 to 512 names of up to 64 characters")
        if len(set(out)) != len(out):
            raise ValueError("names must be unique")
        return out


def expand_range(pattern: str) -> list[str]:
    """'GigabitEthernet1/0/[1-48]' → 48 names; a pattern without brackets is itself. One numeric range per pattern."""
    import re
    m = re.search(r"\[(\d+)-(\d+)\]", pattern)
    if not m:
        return [pattern]
    a, b = int(m.group(1)), int(m.group(2))
    if b < a or b - a >= 512:
        raise ValueError("range must be ascending and at most 512 items")
    return [pattern[:m.start()] + str(i) + pattern[m.end():] for i in range(a, b + 1)]


@router.post("/device-types/{tid}/components", status_code=201)
async def components_add(tid: int, body: ComponentIn, request: Request, user: User = Depends(CAT), s: AsyncSession = Depends(get_session)):
    """Add component templates; each name may be a range pattern such as ethernet1/[1-24]."""
    t = await _get(s, SimDeviceType, tid, "device type")
    try:
        names = [n for p in body.names for n in expand_range(p)]
    except ValueError as e:
        _bad(e)
    if len(names) > 512 or len(set(names)) != len(names):
        raise HTTPException(422, "at most 512 unique names per request")
    existing = set((await s.execute(select(SimComponentTemplate.name).where(SimComponentTemplate.device_type_id == tid,
                                                                             SimComponentTemplate.kind == body.kind))).scalars())
    dup = sorted(set(names) & existing)
    if dup:
        raise HTTPException(409, f"already defined: {', '.join(dup[:10])}{'…' if len(dup) > 10 else ''}")
    for n in names:
        s.add(SimComponentTemplate(device_type_id=tid, kind=body.kind, name=n, type=body.type, mgmt_only=body.mgmt_only,
                                   description=body.description))
    t.updated_at = now()
    H.record(s, user=user, action="update", object_type="device_type", object_id=tid, repr_=t.model,
             changes={f"components.{body.kind}": [None, names[:50] + (["…"] if len(names) > 50 else [])]}, client_ip=client_ip(request))
    await _commit(s, "component")
    return {"added": len(names)}


@router.delete("/device-types/{tid}/components/{cid}", status_code=204)
async def component_delete(tid: int, cid: int, request: Request, user: User = Depends(CAT), s: AsyncSession = Depends(get_session)):
    t = await _get(s, SimDeviceType, tid, "device type")
    c = await _get(s, SimComponentTemplate, cid, "component template")
    if c.device_type_id != tid:
        raise HTTPException(404, "component template not found")
    await s.delete(c)
    t.updated_at = now()
    H.record(s, user=user, action="update", object_type="device_type", object_id=tid, repr_=t.model,
             changes={f"components.{c.kind}": [c.name, None]}, client_ip=client_ip(request))
    await _commit(s, "component")


# ------------------------------------------------------------------ devices
class DeviceIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    hostname: str = Field("", max_length=255)
    primary_ip: str = Field("", max_length=64)
    site_id: int
    location_id: int | None = None
    device_type_id: int
    role_id: int
    parent_id: int | None = None
    serial: str = Field("", max_length=128)
    asset_tag: str | None = Field(None, max_length=64)
    hardware_revision: str = Field("", max_length=64)
    firmware: str = Field("", max_length=128)
    os: str = Field("", max_length=64)
    status: str = "active"
    lifecycle: str = "in_service"
    owner: str = Field("", max_length=128)
    description: str = Field("", max_length=4000)
    rack: str = Field("", max_length=64)
    rack_position: float | None = Field(None, ge=0.5, le=100)
    rack_face: Literal["", "front", "rear"] = ""
    rack_id: int | None = None
    custom_fields: dict = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list, max_length=50)

    @field_validator("primary_ip")
    @classmethod
    def _ip(cls, v):
        return C.valid_ip(v) if v is not None else v

    @field_validator("status")
    @classmethod
    def _st(cls, v):
        if v is not None and v not in C.DEVICE_STATUS:
            raise ValueError(f"status must be one of {', '.join(C.DEVICE_STATUS)}")
        return v

    @field_validator("lifecycle")
    @classmethod
    def _lc(cls, v):
        if v is not None and v not in C.LIFECYCLE:
            raise ValueError(f"lifecycle must be one of {', '.join(C.LIFECYCLE)}")
        return v

    @field_validator("asset_tag")
    @classmethod
    def _at(cls, v):
        return (v or "").strip() or None


class DevicePatch(DeviceIn):
    name: str | None = Field(None, min_length=1, max_length=128)    # type: ignore[assignment]
    site_id: int | None = None                                       # type: ignore[assignment]
    device_type_id: int | None = None                                # type: ignore[assignment]
    role_id: int | None = None                                       # type: ignore[assignment]
    status: str | None = None                                        # type: ignore[assignment]
    lifecycle: str | None = None                                     # type: ignore[assignment]
    tags: list[str] | None = Field(None, max_length=50)              # type: ignore[assignment]
    version: str | None = None


DEVICE_FIELDS = ("name", "hostname", "primary_ip", "site_id", "location_id", "device_type_id", "role_id", "parent_id", "serial",
                 "asset_tag", "hardware_revision", "firmware", "os", "status", "lifecycle", "owner", "description", "rack",
                 "rack_position", "rack_face", "nms_device_id", "firewall_id", "custom_fields")


def _nms_summary(sw: Switch | None) -> dict | None:
    if sw is None:
        return None
    return {"id": sw.id, "name": sw.name, "address": sw.address, "state": sw.state, "state_since": iso(sw.state_since),
            "last_poll_at": iso(sw.last_poll_at), "last_success_at": iso(sw.last_success_at), "monitoring": sw.monitoring,
            "vendor": sw.vendor, "model": sw.model, "serial": sw.serial, "firmware": sw.firmware, "cpu_pct": sw.cpu_pct,
            "mem_pct": sw.mem_pct, "if_total": sw.if_total, "if_up": sw.if_up, "uptime_ticks": sw.uptime_ticks}


def _fw_summary(fw: Firewall | None) -> dict | None:
    if fw is None:
        return None
    return {"id": fw.id, "name": fw.name, "host": fw.host, "vendor": fw.vendor, "api_status": fw.api_status,
            "api_last_success": iso(fw.api_last_success), "model": fw.model, "serial": fw.serial,
            "version": fw.fortios_version_detected or fw.fortios_version_declared, "enabled": fw.enabled}


async def _devices_out(s: AsyncSession, rows: list[SimDevice], full: bool = False) -> list[dict]:
    if not rows:
        return []
    ids = [d.id for d in rows]
    sites = {x.id: x.name for x in (await s.execute(select(SimSite).where(SimSite.id.in_({d.site_id for d in rows})))).scalars()}
    locs = {x.id: x.name for x in (await s.execute(select(SimLocation).where(SimLocation.id.in_({d.location_id for d in rows if d.location_id})))).scalars()}
    types = {t.id: t for t in (await s.execute(select(SimDeviceType).where(SimDeviceType.id.in_({d.device_type_id for d in rows})))).scalars()}
    mfs = {m.id: m for m in (await s.execute(select(SimManufacturer).where(SimManufacturer.id.in_({t.manufacturer_id for t in types.values()})))).scalars()}
    roles = {r.id: r for r in (await s.execute(select(SimDeviceRole).where(SimDeviceRole.id.in_({d.role_id for d in rows})))).scalars()}
    parents = {p.id: p.name for p in (await s.execute(select(SimDevice).where(SimDevice.id.in_({d.parent_id for d in rows if d.parent_id})))).scalars()}
    racks = {x.id: x.name for x in (await s.execute(select(SimRack).where(SimRack.id.in_({d.rack_id for d in rows if d.rack_id})))).scalars()}
    sws = {x.id: x for x in (await s.execute(select(Switch).where(Switch.id.in_({d.nms_device_id for d in rows if d.nms_device_id})))).scalars()}
    fws = {x.id: x for x in (await s.execute(select(Firewall).where(Firewall.id.in_({d.firewall_id for d in rows if d.firewall_id})))).scalars()}
    tags = await _tags_of(s, "device", ids)
    out = []
    for d in rows:
        t = types.get(d.device_type_id)
        m = mfs.get(t.manufacturer_id) if t else None
        r = roles.get(d.role_id)
        sw = sws.get(d.nms_device_id) if d.nms_device_id else None
        fw = fws.get(d.firewall_id) if d.firewall_id else None
        o = {k: getattr(d, k) for k in DEVICE_FIELDS}
        o.update(id=d.id, site=sites.get(d.site_id), location=locs.get(d.location_id),
                 device_type={"id": t.id, "model": t.model, "u_height": t.u_height, "platform": t.platform} if t else None,
                 manufacturer={"id": m.id, "name": m.name} if m else None,
                 role={"id": r.id, "name": r.name, "category": r.category, "color": r.color} if r else None,
                 parent=parents.get(d.parent_id), tags=tags.get(d.id, []), rack_id=d.rack_id, rack_name=racks.get(d.rack_id),
                 monitoring=_monitoring_state(sw, fw),
                 last_discovered_at=iso(d.last_discovered_at), last_synced_at=iso(d.last_synced_at), created_by=d.created_by,
                 created_at=iso(d.created_at), archived_at=iso(d.archived_at), version=iso(d.updated_at))
        if full:
            o["nms"] = _nms_summary(sw)
            o["firewall"] = _fw_summary(fw)
        out.append(o)
    return out


def _monitoring_state(sw: Switch | None, fw: Firewall | None) -> dict:
    """NMS-owned availability of the linked target, reported as NMS says it (SIM never infers it)."""
    if sw is not None:
        return {"source": "nms", "state": sw.state if sw.monitoring == "active" else "paused", "since": iso(sw.state_since)}
    if fw is not None:
        return {"source": "firewall", "state": {"ok": "up", "unreachable": "down"}.get(fw.api_status, fw.api_status) if fw.enabled else "paused",
                "since": iso(fw.api_last_success)}
    return {"source": None, "state": "not_monitored", "since": None}


def _device_query(user: User, q: str | None, site_id: int | None, role_id: int | None, manufacturer_id: int | None,
                  device_type_id: int | None, status: list[str], lifecycle: list[str], category: str | None, tag: str | None,
                  monitored: bool | None, archived: bool):
    stmt = (select(SimDevice).join(SimSite, SimSite.id == SimDevice.site_id).join(SimDeviceType, SimDeviceType.id == SimDevice.device_type_id)
            .join(SimDeviceRole, SimDeviceRole.id == SimDevice.role_id)
            .join(SimManufacturer, SimManufacturer.id == SimDeviceType.manufacturer_id))
    stmt = stmt.where(SimDevice.archived_at.is_not(None) if archived else SimDevice.archived_at.is_(None))
    if (cond := _scope_sites(user)) is not None:
        stmt = stmt.where(cond)
    if (cond := _ilike([SimDevice.name, SimDevice.hostname, SimDevice.primary_ip, SimDevice.serial, SimDevice.asset_tag,
                        SimDevice.description, SimDeviceType.model], q)) is not None:
        stmt = stmt.where(cond)
    for col, v in ((SimDevice.site_id, site_id), (SimDevice.role_id, role_id), (SimDeviceType.manufacturer_id, manufacturer_id),
                   (SimDevice.device_type_id, device_type_id), (SimDeviceRole.category, category)):
        if v is not None:
            stmt = stmt.where(col == v)
    if status:
        stmt = stmt.where(SimDevice.status.in_(status))
    if lifecycle:
        stmt = stmt.where(SimDevice.lifecycle.in_(lifecycle))
    if monitored is not None:
        linked = or_(SimDevice.nms_device_id.is_not(None), SimDevice.firewall_id.is_not(None))
        stmt = stmt.where(linked if monitored else ~linked)
    if tag:
        stmt = stmt.where(SimDevice.id.in_(select(SimTagAssignment.object_id).join(SimTag, SimTag.id == SimTagAssignment.tag_id)
                                           .where(SimTagAssignment.object_type == "device", SimTag.slug == tag)))
    return stmt


DEVICE_SORT = {"name": SimDevice.name, "status": SimDevice.status, "site": SimSite.name, "role": SimDeviceRole.name,
               "type": SimDeviceType.model, "manufacturer": SimManufacturer.name, "primary_ip": SimDevice.primary_ip,
               "serial": SimDevice.serial, "lifecycle": SimDevice.lifecycle, "updated_at": SimDevice.updated_at,
               "created_at": SimDevice.created_at}


def _device_params(q: str | None = Query(None, max_length=200), site_id: int | None = None, role_id: int | None = None,
                   manufacturer_id: int | None = None, device_type_id: int | None = None, status: list[str] = Query(default=[]),
                   lifecycle: list[str] = Query(default=[]), category: str | None = Query(None, max_length=32),
                   tag: str | None = Query(None, max_length=64), monitored: bool | None = None, archived: bool = False) -> dict:
    return dict(q=q, site_id=site_id, role_id=role_id, manufacturer_id=manufacturer_id, device_type_id=device_type_id, status=status,
                lifecycle=lifecycle, category=category, tag=tag, monitored=monitored, archived=archived)


@router.get("/devices")
async def devices(p: dict = Depends(_device_params), sort: str | None = None, limit: int = Query(50, ge=1, le=MAX_LIMIT),
                  offset: int = Query(0, ge=0), user: User = Depends(VIEW), s: AsyncSession = Depends(get_session)):
    stmt = _device_query(user, **p).order_by(*_order(SimDevice, sort, DEVICE_SORT, "name"))
    rows, total = await _page(s, stmt, limit, offset)
    return {"items": await _devices_out(s, list(rows)), "total": total}


EXPORT_COLS = ("id", "name", "hostname", "primary_ip", "site", "location", "manufacturer", "model", "role", "category", "status",
               "lifecycle", "serial", "asset_tag", "hardware_revision", "firmware", "os", "owner", "rack", "rack_position",
               "monitoring", "tags", "description", "updated_at")


@router.get("/devices/export.csv")
async def devices_export(request: Request, p: dict = Depends(_device_params), sort: str | None = None, user: User = Depends(VIEW),
                         s: AsyncSession = Depends(get_session)):
    rows = (await s.execute(_device_query(user, **p).order_by(*_order(SimDevice, sort, DEVICE_SORT, "name")).limit(50_000))).scalars().all()
    data = await _devices_out(s, list(rows))
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(EXPORT_COLS)
    for d in data:
        w.writerow([csv_safe(v) for v in (
            d["id"], d["name"], d["hostname"], d["primary_ip"], d["site"], d["location"] or "", (d["manufacturer"] or {}).get("name", ""),
            (d["device_type"] or {}).get("model", ""), (d["role"] or {}).get("name", ""), (d["role"] or {}).get("category", ""),
            d["status"], d["lifecycle"], d["serial"], d["asset_tag"] or "", d["hardware_revision"], d["firmware"], d["os"], d["owner"],
            d["rack"], d["rack_position"] if d["rack_position"] is not None else "", d["monitoring"]["state"],
            ";".join(t["slug"] for t in d["tags"]), d["description"], d["version"])])
    s.add(H.audit_entry(user, "sim_device_export", f"{len(data)} rows", client_ip(request)))
    await s.commit()
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv",
                             headers={"Content-Disposition": 'attachment; filename="sim-devices.csv"'})


@router.get("/devices/{did}")
async def device_get(did: int, user: User = Depends(VIEW), s: AsyncSession = Depends(get_session)):
    d = await _get(s, SimDevice, did, "device")
    site = await _get(s, SimSite, d.site_id, "site")
    rbac.check_site(user, site.name)
    out = (await _devices_out(s, [d], full=True))[0]
    kids = (await s.execute(select(SimDevice).where(SimDevice.parent_id == did, SimDevice.archived_at.is_(None)).order_by(SimDevice.name))).scalars().all()
    out["children"] = [{"id": k.id, "name": k.name, "status": k.status} for k in kids]
    t = await s.get(SimDeviceType, d.device_type_id)
    comps = (await s.execute(select(SimComponentTemplate.kind, func.count()).where(SimComponentTemplate.device_type_id == d.device_type_id)
                             .group_by(SimComponentTemplate.kind))).all()
    out["type_components"] = dict(comps)
    out["u_height"] = t.u_height if t else None
    return out


async def _check_rack(s: AsyncSession, d: SimDevice, data: dict, site_id: int) -> None:
    """Rack placement: the rack is at the device's site, the device fits, and it overlaps no other device on that face
    (a full-depth device occupies both faces)."""
    rack_id = data["rack_id"] if "rack_id" in data else d.rack_id
    if rack_id is None:
        return
    rack = await _get(s, SimRack, rack_id, "rack")
    if rack.site_id != site_id:
        raise HTTPException(422, "the rack is at another site")
    pos = data["rack_position"] if "rack_position" in data else d.rack_position
    if pos is None:
        return
    face = (data["rack_face"] if "rack_face" in data else d.rack_face) or "front"
    t = await _get(s, SimDeviceType, data.get("device_type_id") or d.device_type_id, "device type")
    h = t.u_height or 0
    if h <= 0:
        return                                                   # zero-U devices (PDUs, cable managers) take no units
    if pos < 1 or pos + h - 1 > rack.u_height:
        raise HTTPException(422, f"a {h:g}U device does not fit at U{pos:g} in a {rack.u_height}U rack")
    others = (await s.execute(select(SimDevice, SimDeviceType).join(SimDeviceType, SimDeviceType.id == SimDevice.device_type_id)
                              .where(SimDevice.rack_id == rack.id, SimDevice.rack_position.is_not(None), SimDevice.archived_at.is_(None),
                                     SimDevice.id != (d.id or -1)))).all()
    for o, ot in others:
        oh = ot.u_height or 0
        if oh <= 0:
            continue
        faces_clash = face == (o.rack_face or "front") or t.is_full_depth or ot.is_full_depth
        if faces_clash and pos < o.rack_position + oh and o.rack_position < pos + h:
            raise HTTPException(409, f"U{pos:g}-U{pos + h - 1:g} overlaps {o.name} (U{o.rack_position:g}-U{o.rack_position + oh - 1:g})")


async def _device_validate(s: AsyncSession, user: User, d: SimDevice, data: dict, creating: bool):
    site_id = data.get("site_id") or d.site_id
    site = await _get(s, SimSite, site_id, "site")
    rbac.check_site(user, site.name)
    if "site_id" in data and data["site_id"] is not None and site.archived_at is not None:
        raise HTTPException(422, "the site is archived")
    if data.get("device_type_id") is not None:
        await _get(s, SimDeviceType, data["device_type_id"], "device type")
    if data.get("role_id") is not None:
        await _get(s, SimDeviceRole, data["role_id"], "device role")
    loc_id = data["location_id"] if "location_id" in data else d.location_id
    if loc_id is not None:
        loc = await _get(s, SimLocation, loc_id, "location")
        if loc.site_id != site_id:
            raise HTTPException(422, "the location belongs to another site")
    if data.get("parent_id") is not None:
        p = await _get(s, SimDevice, data["parent_id"], "parent device")
        seen = set()
        while p is not None:
            if (d.id is not None and p.id == d.id) or p.id in seen:
                raise HTTPException(422, "a device cannot be its own ancestor")
            seen.add(p.id)
            p = await s.get(SimDevice, p.parent_id) if p.parent_id else None
    await _check_rack(s, d, data, site_id)
    if "custom_fields" in data or creating:
        try:
            data["custom_fields"] = await C.check_custom_fields(s, "device", data.get("custom_fields") or {}, creating=creating,
                                                                current=d.custom_fields)
        except ValueError as e:
            _bad(e)


@router.post("/devices", status_code=201)
async def device_create(body: DeviceIn, request: Request, user: User = Depends(DEV), s: AsyncSession = Depends(get_session)):
    d = SimDevice(custom_fields={}, created_by=user.username)
    data = body.model_dump(exclude={"tags"})
    data["name"] = data["name"].strip()
    await _device_validate(s, user, d, data, creating=True)
    for k, v in data.items():
        setattr(d, k, v)
    s.add(d)
    await _commit_new(s, d, user, request, "device", d.name, "device")
    if sum((await components.instantiate(s, d.id, d.device_type_id)).values()):
        await _commit(s, "device")
    if body.tags:
        await _set_tags(s, "device", d.id, body.tags)
        await _commit(s, "device")
    return (await _devices_out(s, [d], full=True))[0]


@router.put("/devices/{did}")
async def device_update(did: int, body: DevicePatch, request: Request, user: User = Depends(DEV), s: AsyncSession = Depends(get_session)):
    d = await _get(s, SimDevice, did, "device")
    rbac.check_site(user, (await _get(s, SimSite, d.site_id, "site")).name)
    _stale(d, body.version)
    data = {k: v for k, v in body.model_dump(exclude_unset=True, exclude={"version", "tags"}).items()
            if v is not None or k in ("location_id", "parent_id", "asset_tag", "rack_position", "rack_id")}
    if "name" in data:
        data["name"] = data["name"].strip()
    if "site_id" in data and data["site_id"] != d.site_id:
        data.setdefault("location_id", None)    # a location and a rack belong to one site
        data.setdefault("rack_id", None)
    await _device_validate(s, user, d, data, creating=False)
    before = H.snapshot(d)
    for k, v in data.items():
        setattr(d, k, v)
    extra = {}
    if body.tags is not None:
        b, a = await _set_tags(s, "device", d.id, body.tags)
        if b != a:
            extra["tags"] = [b, a]
    await _commit_update(s, d, before, user, request, "device", d.name, "device", extra)
    return (await _devices_out(s, [d], full=True))[0]


@router.post("/devices/{did}/archive")
async def device_archive(did: int, request: Request, user: User = Depends(DEV), s: AsyncSession = Depends(get_session)):
    d = await _get(s, SimDevice, did, "device")
    rbac.check_site(user, (await _get(s, SimSite, d.site_id, "site")).name)
    return await _set_archived(s, d, True, user, request, "device", d.name)


@router.post("/devices/{did}/restore")
async def device_restore(did: int, request: Request, user: User = Depends(DEV), s: AsyncSession = Depends(get_session)):
    d = await _get(s, SimDevice, did, "device")
    rbac.check_site(user, (await _get(s, SimSite, d.site_id, "site")).name)
    return await _set_archived(s, d, False, user, request, "device", d.name)


class BulkIn(BaseModel):
    ids: list[int] = Field(min_length=1, max_length=500)
    action: Literal["update", "archive", "restore"]
    set: dict = Field(default_factory=dict)


BULK_FIELDS = {"status", "lifecycle", "role_id", "site_id", "owner"}


@router.post("/devices/bulk")
async def devices_bulk(body: BulkIn, request: Request, user: User = Depends(DEV), s: AsyncSession = Depends(get_session)):
    """Apply one change to many devices, all or nothing. Every device gets its own history entry."""
    if body.action == "update":
        bad = set(body.set) - BULK_FIELDS
        if bad or not body.set:
            raise HTTPException(422, f"bulk update can set: {', '.join(sorted(BULK_FIELDS))}")
        try:
            patch = DevicePatch(**body.set).model_dump(exclude_unset=True)
        except ValueError as e:
            raise HTTPException(422, str(e))
    rows = (await s.execute(select(SimDevice).where(SimDevice.id.in_(set(body.ids))))).scalars().all()
    if len(rows) != len(set(body.ids)):
        raise HTTPException(404, "some devices were not found")
    site_names = {x.id: x.name for x in (await s.execute(select(SimSite).where(SimSite.id.in_({d.site_id for d in rows})))).scalars()}
    for d in rows:
        rbac.check_site(user, site_names[d.site_id])
    changed = 0
    for d in rows:
        if body.action == "update":
            data = dict(patch)
            if "site_id" in data and data["site_id"] != d.site_id:
                data["location_id"] = None
                data["rack_id"] = None
            await _device_validate(s, user, d, data, creating=False)
            before = H.snapshot(d)
            for k, v in data.items():
                setattr(d, k, v)
            ch = H.diff(before, H.snapshot(d))
            if ch:
                d.updated_at = now()
                H.record(s, user=user, action="update", object_type="device", object_id=d.id, repr_=d.name, changes=ch,
                         client_ip=client_ip(request))
                changed += 1
        else:
            archive = body.action == "archive"
            if bool(d.archived_at) != archive:
                old = iso(d.archived_at)
                d.archived_at = now() if archive else None
                d.updated_at = now()
                H.record(s, user=user, action=body.action, object_type="device", object_id=d.id, repr_=d.name,
                         changes={"archived_at": [old, iso(d.archived_at)]}, client_ip=client_ip(request))
                changed += 1
    await _commit(s, "device")
    return {"changed": changed, "total": len(rows)}


class LinkIn(BaseModel):
    nms_device_id: int | None = None
    firewall_id: int | None = None


@router.post("/devices/{did}/link")
async def device_link(did: int, body: LinkIn, request: Request, user: User = Depends(DEV), s: AsyncSession = Depends(get_session)):
    """Link (or, with null, unlink) the NMS monitoring target and / or firewall of a device. Only the fields sent change."""
    d = await _get(s, SimDevice, did, "device")
    rbac.check_site(user, (await _get(s, SimSite, d.site_id, "site")).name)
    data = body.model_dump(exclude_unset=True)
    if data.get("nms_device_id") is not None:
        sw = await _get(s, Switch, data["nms_device_id"], "NMS device")
        rbac.check_site(user, sw.site)
    if data.get("firewall_id") is not None:
        fw = await _get(s, Firewall, data["firewall_id"], "firewall")
        rbac.check_site(user, fw.site)
    for col in ("nms_device_id", "firewall_id"):
        if data.get(col) is not None:
            other = (await s.execute(select(SimDevice).where(getattr(SimDevice, col) == data[col], SimDevice.id != did))).scalar_one_or_none()
            if other is not None:
                raise HTTPException(409, f"already linked to SIM device {other.name}")
    before = H.snapshot(d)
    for k, v in data.items():
        setattr(d, k, v)
    if data:
        d.last_synced_at = now()
    ch = H.diff(before, H.snapshot(d))
    ch.pop("last_synced_at", None)
    if ch:
        d.updated_at = now()
        H.record(s, user=user, action="link", object_type="device", object_id=d.id, repr_=d.name, changes=ch, client_ip=client_ip(request))
    await _commit(s, "device link")
    return (await _devices_out(s, [d], full=True))[0]


# ------------------------------------------------------------------ NMS import (reviewed: creates SIM records, never changes NMS)
VENDOR_NAMES = {"cisco": "Cisco", "fortinet": "Fortinet", "juniper": "Juniper", "ruckus": "Ruckus", "paloalto": "Palo Alto Networks",
                "aruba": "Aruba", "hpe": "HPE", "arista": "Arista"}
NMS_TYPE_CATEGORY = {"router": "router", "firewall": "firewall", "wlc": "wireless_controller", "ap": "access_point", "server": "server"}
NMS_ROLE_CATEGORY = {"core": "core_switch", "distribution": "distribution_switch", "access": "access_switch"}


def _suggest_category(kind: str, device_type: str, role: str) -> tuple[str, bool]:
    """(category, guessed): guessed is True when NMS gave no role/type and the suggestion needs review."""
    if kind == "firewall":
        return "firewall", False
    if device_type == "switch" or not device_type:
        cat = NMS_ROLE_CATEGORY.get((role or "").strip().lower())
        if cat:
            return cat, False
        return ("access_switch", True) if device_type == "switch" else ("other", True)
    return NMS_TYPE_CATEGORY.get(device_type, "other"), device_type not in NMS_TYPE_CATEGORY


@router.get("/nms/candidates")
async def nms_candidates(user: User = Depends(DEV), s: AsyncSession = Depends(get_session)):
    """NMS monitoring targets and firewalls that no SIM device is linked to yet, with suggested SIM attributes and any SIM
    device that looks like the same box (same name, serial or management address): link that one instead of creating."""
    linked_sw = set((await s.execute(select(SimDevice.nms_device_id).where(SimDevice.nms_device_id.is_not(None)))).scalars())
    linked_fw = set((await s.execute(select(SimDevice.firewall_id).where(SimDevice.firewall_id.is_not(None)))).scalars())
    sims = (await s.execute(select(SimDevice).where(SimDevice.archived_at.is_(None)))).scalars().all()
    by_name = {d.name.lower(): d for d in sims}
    by_serial = {d.serial.lower(): d for d in sims if d.serial}
    by_ip = {d.primary_ip: d for d in sims if d.primary_ip}
    sites = {x.name.lower(): x for x in (await s.execute(select(SimSite).where(SimSite.archived_at.is_(None)))).scalars()}
    roles = (await s.execute(select(SimDeviceRole).order_by(SimDeviceRole.id))).scalars().all()
    role_by_cat: dict[str, SimDeviceRole] = {}
    for r in roles:
        role_by_cat.setdefault(r.category, r)
    out = []

    def add(kind, oid, name, address, vendor, model, serial, firmware, site, nms_type, nms_role, state, sys_name=""):
        if not _site_ok(user, site):
            return
        cat, guessed = _suggest_category(kind, nms_type, nms_role)
        match = by_name.get((name or "").lower()) or (by_serial.get(serial.lower()) if serial else None) or by_ip.get(address or "")
        site_row = sites.get((site or "").strip().lower())
        role = role_by_cat.get(cat)
        out.append({"source": kind, "id": oid, "name": name, "address": address, "vendor": vendor,
                    "manufacturer": VENDOR_NAMES.get((vendor or "").lower(), "Generic" if vendor in ("", "generic", "unknown", None) else vendor.title()),
                    "model": model or "", "serial": serial or "", "firmware": firmware or "", "site": site or "", "hostname": sys_name or "",
                    "state": state, "suggested_site_id": site_row.id if site_row else None,
                    "suggested_role_id": role.id if role else None, "suggested_category": cat, "role_guessed": guessed,
                    "match": {"id": match.id, "name": match.name, "linked": bool(match.nms_device_id if kind == "nms" else match.firewall_id)}
                    if match else None})

    for sw in (await s.execute(select(Switch).where(Switch.id.not_in(linked_sw) if linked_sw else true()).order_by(Switch.name))).scalars():
        add("nms", sw.id, sw.name, sw.address, sw.vendor_override or sw.vendor, sw.model or sw.product_line, sw.serial, sw.firmware, sw.site,
            sw.device_type_override or sw.device_type, sw.role, sw.state, sw.sys_name)
    for fw in (await s.execute(select(Firewall).where(Firewall.id.not_in(linked_fw) if linked_fw else true(), Firewall.is_demo.is_(False))
                               .order_by(Firewall.name))).scalars():
        add("firewall", fw.id, fw.name, fw.host, fw.vendor, fw.model, fw.serial, fw.fortios_version_detected or fw.fortios_version_declared,
            fw.site, "firewall", "", fw.api_status, fw.hostname or "")
    return {"items": out, "total": len(out)}


def _site_ok(user: User, site: str | None) -> bool:
    from ..products import site_allowed
    return site_allowed(user, site)


class ImportItem(BaseModel):
    source: Literal["nms", "firewall"]
    id: int
    action: Literal["create", "link"] = "create"
    device_id: int | None = None          # link: the existing SIM device
    name: str | None = Field(None, min_length=1, max_length=128)
    site_id: int | None = None
    role_id: int | None = None
    device_type_id: int | None = None


class ImportIn(BaseModel):
    items: list[ImportItem] = Field(min_length=1, max_length=500)
    create_missing_sites: bool = False
    create_missing_types: bool = True


@router.post("/nms/import")
async def nms_import(body: ImportIn, request: Request, user: User = Depends(DEV), s: AsyncSession = Depends(get_session)):
    """Create SIM devices from NMS targets (or link them to existing SIM devices). All or nothing: any invalid item
    refuses the whole import with every problem listed. Existing SIM devices are never changed except to set the link."""
    cands = {(c["source"], c["id"]): c for c in (await nms_candidates(user, s))["items"]}
    errors: list[str] = []
    plan = []
    seen_names: set[str] = set()
    existing_names = {n.lower() for n in (await s.execute(select(SimDevice.name))).scalars()}
    for it in body.items:
        c = cands.get((it.source, it.id))
        if c is None:
            errors.append(f"{it.source} {it.id}: not found, already linked or outside your site scope")
            continue
        if it.action == "link":
            if it.device_id is None:
                errors.append(f"{c['name']}: choose the SIM device to link")
                continue
            plan.append((it, c))
            continue
        name = (it.name or c["name"]).strip()
        if name.lower() in existing_names or name.lower() in seen_names:
            errors.append(f"{name}: a SIM device with this name exists (link it instead, or import under another name)")
        seen_names.add(name.lower())
        site_id = it.site_id or c["suggested_site_id"]
        if site_id is None and not (body.create_missing_sites and c["site"]):
            errors.append(f"{name}: no SIM site {c['site']!r}; choose a site or allow creating missing sites")
        if (it.role_id or c["suggested_role_id"]) is None:
            errors.append(f"{name}: choose a device role")
        plan.append((it, c))
    if errors:
        raise HTTPException(422, {"message": "import refused", "errors": errors})

    created, linked = [], []
    mf_cache = {m.name.lower(): m for m in (await s.execute(select(SimManufacturer))).scalars()}
    site_cache = {x.name.lower(): x for x in (await s.execute(select(SimSite))).scalars()}
    for it, c in plan:
        col = "nms_device_id" if it.source == "nms" else "firewall_id"
        if it.action == "link":
            await device_link(it.device_id, LinkIn(**{col: it.id}), request, user, s)
            linked.append(it.device_id)
            continue
        site_id = it.site_id or c["suggested_site_id"]
        if site_id is None:
            site = site_cache.get(c["site"].strip().lower())
            if site is None:
                rbac.check_site(user, c["site"].strip())
                site = SimSite(name=c["site"].strip()[:128], slug=C.slugify(c["site"]), custom_fields={})
                s.add(site)
                await _commit_new(s, site, user, request, "site", site.name, "site")
                site_cache[site.name.lower()] = site
            site_id = site.id
        type_id = it.device_type_id
        if type_id is None:
            mname = c["manufacturer"]
            m = mf_cache.get(mname.lower())
            if m is None:
                m = SimManufacturer(name=mname, slug=C.slugify(mname))
                s.add(m)
                await _commit_new(s, m, user, request, "manufacturer", m.name, "manufacturer")
                mf_cache[mname.lower()] = m
            model = (c["model"] or "Unknown model").strip()[:128]
            t = (await s.execute(select(SimDeviceType).where(SimDeviceType.manufacturer_id == m.id,
                                                             func.lower(SimDeviceType.model) == model.lower()))).scalar_one_or_none()
            if t is None:
                if not body.create_missing_types:
                    raise HTTPException(422, {"message": "import refused", "errors": [f"{c['name']}: no device type {m.name} {model}"]})
                t = SimDeviceType(manufacturer_id=m.id, model=model, slug=C.slugify(f"{m.name}-{model}"))
                s.add(t)
                await _commit_new(s, t, user, request, "device_type", f"{m.name} {model}", "device type")
            type_id = t.id
        d = SimDevice(name=(it.name or c["name"]).strip(), hostname=c["hostname"], primary_ip=_ip_or_blank(c["address"]), site_id=site_id,
                      device_type_id=type_id, role_id=it.role_id or c["suggested_role_id"], serial=c["serial"], firmware=c["firmware"],
                      status="active", lifecycle="in_service", custom_fields={}, created_by=user.username, last_synced_at=now(),
                      **{col: it.id})
        await _device_validate(s, user, d, {"site_id": site_id}, creating=True)
        s.add(d)
        await _commit_new(s, d, user, request, "device", d.name, "device")
        if sum((await components.instantiate(s, d.id, d.device_type_id)).values()):
            await _commit(s, "device")
        created.append(d.id)
    return {"created": created, "linked": linked}


def _ip_or_blank(v: str | None) -> str:
    try:
        return C.valid_ip(v or "")
    except ValueError:
        return ""      # a host name (firewalls may be addressed by name): kept out of the IP field


# ------------------------------------------------------------------ tags
class TagIn(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    slug: str | None = Field(None, max_length=64)
    color: str = "#64748b"
    description: str = Field("", max_length=255)

    @field_validator("color")
    @classmethod
    def _col(cls, v):
        if v is not None and not C.COLOR.match(v):
            raise ValueError("colour must be #rrggbb")
        return v


class TagPatch(TagIn):
    name: str | None = Field(None, min_length=1, max_length=64)   # type: ignore[assignment]
    color: str | None = None                                       # type: ignore[assignment]
    description: str | None = Field(None, max_length=255)          # type: ignore[assignment]
    version: str | None = None


def _tag_out(t: SimTag, n: int = 0) -> dict:
    return {"id": t.id, "name": t.name, "slug": t.slug, "color": t.color, "description": t.description, "usage": n, "version": iso(t.updated_at)}


@router.get("/tags")
async def tags(_: User = Depends(VIEW), s: AsyncSession = Depends(get_session)):
    rows = (await s.execute(select(SimTag).order_by(SimTag.name))).scalars().all()
    use = dict((await s.execute(select(SimTagAssignment.tag_id, func.count()).group_by(SimTagAssignment.tag_id))).all())
    return {"items": [_tag_out(t, use.get(t.id, 0)) for t in rows], "total": len(rows)}


@router.post("/tags", status_code=201)
async def tag_create(body: TagIn, request: Request, user: User = Depends(CAT), s: AsyncSession = Depends(get_session)):
    t = SimTag(name=body.name.strip(), slug=C.slugify(body.slug or body.name)[:64], color=body.color, description=body.description)
    s.add(t)
    await _commit_new(s, t, user, request, "tag", t.name, "tag")
    return _tag_out(t)


@router.put("/tags/{tid}")
async def tag_update(tid: int, body: TagPatch, request: Request, user: User = Depends(CAT), s: AsyncSession = Depends(get_session)):
    t = await _get(s, SimTag, tid, "tag")
    _stale(t, body.version)
    before = H.snapshot(t)
    for k, v in body.model_dump(exclude_unset=True, exclude={"version"}).items():
        if v is not None:
            setattr(t, k, C.slugify(v)[:64] if k == "slug" else v.strip() if k == "name" else v)
    await _commit_update(s, t, before, user, request, "tag", t.name, "tag")
    return _tag_out(t)


@router.delete("/tags/{tid}", status_code=204)
async def tag_delete(tid: int, request: Request, user: User = Depends(CAT), s: AsyncSession = Depends(get_session)):
    t = await _get(s, SimTag, tid, "tag")
    await _delete(s, t, user, request, "tag", t.name, [(SimTagAssignment, SimTagAssignment.tag_id, "object(s); remove the tag from them first")])


# ------------------------------------------------------------------ custom fields
class CustomFieldIn(BaseModel):
    object_type: str
    name: str = Field(min_length=1, max_length=64)
    label: str = Field("", max_length=128)
    type: str = "text"
    choices: list[str] = Field(default_factory=list, max_length=100)
    required: bool = False
    description: str = Field("", max_length=255)

    @field_validator("object_type")
    @classmethod
    def _o(cls, v):
        if v not in C.CUSTOM_FIELD_OBJECTS:
            raise ValueError(f"object_type must be one of {', '.join(C.CUSTOM_FIELD_OBJECTS)}")
        return v

    @field_validator("name")
    @classmethod
    def _n(cls, v):
        if not C.FIELD_NAME.match(v):
            raise ValueError("name: lower-case letters, digits and _, starting with a letter")
        return v

    @field_validator("type")
    @classmethod
    def _t(cls, v):
        if v not in C.CUSTOM_FIELD_TYPES:
            raise ValueError(f"type must be one of {', '.join(C.CUSTOM_FIELD_TYPES)}")
        return v


class CustomFieldPatch(BaseModel):
    label: str | None = Field(None, max_length=128)
    choices: list[str] | None = Field(None, max_length=100)
    required: bool | None = None
    description: str | None = Field(None, max_length=255)
    version: str | None = None


def _cf_out(c: SimCustomField) -> dict:
    return {"id": c.id, "object_type": c.object_type, "name": c.name, "label": c.label or c.name, "type": c.type, "choices": c.choices or [],
            "required": c.required, "description": c.description, "version": iso(c.updated_at)}


@router.get("/custom-fields")
async def custom_fields(object_type: str | None = None, _: User = Depends(VIEW), s: AsyncSession = Depends(get_session)):
    stmt = select(SimCustomField).order_by(SimCustomField.object_type, SimCustomField.name)
    if object_type:
        stmt = stmt.where(SimCustomField.object_type == object_type)
    rows = (await s.execute(stmt)).scalars().all()
    return {"items": [_cf_out(c) for c in rows], "total": len(rows)}


@router.post("/custom-fields", status_code=201)
async def custom_field_create(body: CustomFieldIn, request: Request, user: User = Depends(SETTINGS), s: AsyncSession = Depends(get_session)):
    if body.type == "select" and not body.choices:
        raise HTTPException(422, "a select field needs choices")
    if body.required:
        model = SimDevice if body.object_type == "device" else SimSite
        n = (await s.execute(select(func.count()).select_from(model))).scalar_one()
        if n:
            raise HTTPException(422, f"{n} existing {body.object_type}(s) have no value: create the field as optional, fill it in, then make it required")
    c = SimCustomField(**body.model_dump())
    s.add(c)
    await _commit_new(s, c, user, request, "custom_field", f"{c.object_type}.{c.name}", "custom field")
    return _cf_out(c)


@router.put("/custom-fields/{cid}")
async def custom_field_update(cid: int, body: CustomFieldPatch, request: Request, user: User = Depends(SETTINGS), s: AsyncSession = Depends(get_session)):
    c = await _get(s, SimCustomField, cid, "custom field")
    _stale(c, body.version)
    data = {k: v for k, v in body.model_dump(exclude_unset=True, exclude={"version"}).items() if v is not None}
    if data.get("required") and not c.required:
        model = SimDevice if c.object_type == "device" else SimSite
        rows = (await s.execute(select(model.custom_fields))).scalars().all()
        missing = sum(1 for cf in rows if (cf or {}).get(c.name) in (None, ""))
        if missing:
            raise HTTPException(422, f"{missing} {c.object_type}(s) have no value for {c.name}; fill them in first")
    before = H.snapshot(c)
    for k, v in data.items():
        setattr(c, k, v)
    await _commit_update(s, c, before, user, request, "custom_field", f"{c.object_type}.{c.name}", "custom field")
    return _cf_out(c)


@router.delete("/custom-fields/{cid}", status_code=204)
async def custom_field_delete(cid: int, request: Request, user: User = Depends(SETTINGS), s: AsyncSession = Depends(get_session)):
    """Removes the definition; stored values stay on the objects (and in their history) but are no longer shown or editable."""
    c = await _get(s, SimCustomField, cid, "custom field")
    await _delete(s, c, user, request, "custom_field", f"{c.object_type}.{c.name}", [])


# ------------------------------------------------------------------ change history
OBJECT_MODELS = {"device": SimDevice, "site": SimSite, "region": SimRegion, "location": SimLocation, "manufacturer": SimManufacturer,
                 "device_type": SimDeviceType, "device_role": SimDeviceRole, "tag": SimTag, "custom_field": SimCustomField}


@router.get("/changes")
async def changes(object_type: str | None = Query(None, max_length=32), object_id: int | None = None, user_name: str | None = Query(None, alias="user", max_length=64),
                  action: str | None = Query(None, max_length=16), limit: int = Query(50, ge=1, le=MAX_LIMIT), offset: int = Query(0, ge=0),
                  user: User = Depends(HIST), s: AsyncSession = Depends(get_session)):
    """Object change history. A site-scoped account can read the history of one visible site or device only."""
    if site_scope(user) is not None:
        if object_type not in ("device", "site") or object_id is None:
            raise HTTPException(403, "site-scoped accounts can view the history of one site or device at a time")
        obj = await s.get(OBJECT_MODELS[object_type], object_id)
        if obj is not None:
            site = obj if object_type == "site" else await s.get(SimSite, obj.site_id)
            rbac.check_site(user, site.name if site else None)
    stmt = select(SimChange).order_by(SimChange.id.desc())
    if object_type:
        stmt = stmt.where(SimChange.object_type == object_type)
    if object_id is not None:
        stmt = stmt.where(SimChange.object_id == object_id)
    if user_name:
        stmt = stmt.where(SimChange.username == user_name)
    if action:
        stmt = stmt.where(SimChange.action == action)
    rows, total = await _page(s, stmt, limit, offset)
    return {"items": [{"id": c.id, "ts": iso(c.ts), "username": c.username, "action": c.action, "object_type": c.object_type,
                       "object_id": c.object_id, "object_repr": c.object_repr, "changes": c.changes, "request_id": c.request_id}
                      for c in rows], "total": total}


# ------------------------------------------------------------------ dashboard
@router.get("/dashboard")
async def dashboard(user: User = Depends(VIEW), s: AsyncSession = Depends(get_session)):
    """Infrastructure overview. Only measured figures, counted from SIM records (availability comes from NMS)."""
    scope = _scope_sites(user)
    live = and_(SimDevice.archived_at.is_(None), *( [scope] if scope is not None else []))
    base = select(SimDevice).join(SimSite, SimSite.id == SimDevice.site_id).where(live).subquery()

    async def grouped(*cols, join=None):
        q = select(*cols, func.count()).select_from(SimDevice).join(SimSite, SimSite.id == SimDevice.site_id)
        for j in join or []:
            q = q.join(*j)
        q = q.where(live).group_by(*cols)
        return (await s.execute(q)).all()

    total = (await s.execute(select(func.count()).select_from(base))).scalar_one()
    by_status = dict(await grouped(SimDevice.status))
    by_lifecycle = dict(await grouped(SimDevice.lifecycle))
    by_site = await grouped(SimSite.id, SimSite.name)
    by_role = await grouped(SimDeviceRole.name, SimDeviceRole.color, join=[(SimDeviceRole, SimDeviceRole.id == SimDevice.role_id)])
    by_vendor = await grouped(SimManufacturer.name, join=[(SimDeviceType, SimDeviceType.id == SimDevice.device_type_id),
                                                          (SimManufacturer, SimManufacturer.id == SimDeviceType.manufacturer_id)])
    # monitoring state of linked NMS targets / firewalls (NMS owns availability)
    sw_states = dict((await s.execute(select(Switch.state, func.count()).join(SimDevice, SimDevice.nms_device_id == Switch.id)
                                      .join(SimSite, SimSite.id == SimDevice.site_id).where(live, Switch.monitoring == "active")
                                      .group_by(Switch.state))).all())
    fw_states = dict((await s.execute(select(Firewall.api_status, func.count()).join(SimDevice, SimDevice.firewall_id == Firewall.id)
                                      .join(SimSite, SimSite.id == SimDevice.site_id).where(live, Firewall.enabled.is_(True))
                                      .group_by(Firewall.api_status))).all())
    linked = (await s.execute(select(func.count()).select_from(SimDevice).join(SimSite, SimSite.id == SimDevice.site_id)
                              .where(live, or_(SimDevice.nms_device_id.is_not(None), SimDevice.firewall_id.is_not(None))))).scalar_one()
    site_q = select(func.count()).select_from(SimSite).where(SimSite.archived_at.is_(None))
    if scope is not None:
        site_q = site_q.where(scope)
    sites_n = (await s.execute(site_q)).scalar_one()
    unlinked_nms = (await s.execute(select(func.count()).select_from(Switch).where(
        Switch.id.not_in(select(SimDevice.nms_device_id).where(SimDevice.nms_device_id.is_not(None)))))).scalar_one() \
        if scope is None else None
    recent = (await s.execute(select(SimChange).order_by(SimChange.id.desc()).limit(10))).scalars().all() \
        if rbac.has(user, "sim.history.view") and scope is None else []
    up = sw_states.get("up", 0) + fw_states.get("ok", 0)
    down = sw_states.get("down", 0) + fw_states.get("unreachable", 0)
    return {
        "kpis": {"devices": total, "active": by_status.get("active", 0), "offline_status": by_status.get("offline", 0) + by_status.get("failed", 0),
                 "sites": sites_n, "monitored": linked, "monitored_up": up, "monitored_down": down,
                 "monitored_other": linked - up - down, "nms_unlinked": unlinked_nms},
        "by_status": [{"key": k, "count": v} for k, v in sorted(by_status.items(), key=lambda x: -x[1])],
        "by_lifecycle": [{"key": k, "count": by_lifecycle.get(k, 0)} for k in C.LIFECYCLE if by_lifecycle.get(k)],
        "by_site": [{"id": i, "name": n, "count": c} for i, n, c in sorted(by_site, key=lambda x: -x[2])],
        "by_role": [{"name": n, "color": col, "count": c} for n, col, c in sorted(by_role, key=lambda x: -x[2])],
        "by_vendor": [{"name": n, "count": c} for n, c in sorted(by_vendor, key=lambda x: -x[1])],
        "recent_changes": [{"ts": iso(c.ts), "username": c.username, "action": c.action, "object_type": c.object_type,
                            "object_id": c.object_id, "object_repr": c.object_repr} for c in recent],
        "infrastructure": await _infra_counts(s, user),
    }


async def _infra_counts(s: AsyncSession, user: User) -> dict:
    """Interface, IPAM, VLAN, rack, circuit and reconciliation figures (site-scoped accounts: their sites' devices)."""
    from ..db.models import (SimCable, SimCircuit, SimDiscoveryRun, SimInterface, SimIpAddress, SimPrefix, SimRack, SimReconChange,
                             SimVlan)
    scope = _scope_sites(user)
    devs = select(SimDevice.id).join(SimSite, SimSite.id == SimDevice.site_id).where(SimDevice.archived_at.is_(None))
    if scope is not None:
        devs = devs.where(scope)
    ifs = select(SimInterface.id).where(SimInterface.device_id.in_(devs))

    async def n(q):
        return (await s.execute(q)).scalar_one()
    last = (await s.execute(select(SimDiscoveryRun).order_by(SimDiscoveryRun.id.desc()).limit(1))).scalars().first()
    return {
        "interfaces": await n(select(func.count()).select_from(SimInterface).where(SimInterface.device_id.in_(devs))),
        "interfaces_cabled": await n(select(func.count()).select_from(SimCable).where(SimCable.a_interface_id.in_(ifs))),
        "ip_addresses": await n(select(func.count()).select_from(SimIpAddress).where(or_(SimIpAddress.interface_id.in_(ifs), SimIpAddress.interface_id.is_(None)))),
        "prefixes": await n(select(func.count(SimPrefix.id))),
        "vlans": await n(select(func.count(SimVlan.id))),
        "racks": await n(select(func.count(SimRack.id))),
        "circuits": await n(select(func.count(SimCircuit.id)).where(SimCircuit.status == "active")),
        "reconciliation_pending": await n(select(func.count()).select_from(SimReconChange).where(SimReconChange.status == "pending",
                                                                                               SimReconChange.device_id.in_(devs))),
        "last_discovery": {"id": last.id, "status": last.status, "finished_at": iso(last.finished_at), "stats": last.stats} if last else None,
    }


# ------------------------------------------------------------------ SIM roles (administrators)
class RolesIn(BaseModel):
    roles: list[str] = Field(default_factory=list, max_length=10)


@router.get("/users")
async def sim_users(_: User = Depends(require_admin), s: AsyncSession = Depends(get_session)):
    from ..products import products_of
    users = (await s.execute(select(User).order_by(User.username))).scalars().all()
    return {"items": [{"id": u.id, "username": u.username, "role": u.role, "has_sim": "sim" in products_of(u), "is_active": u.is_active,
                       "sim_roles": rbac.roles_of(u), "permissions": sorted(rbac.permissions_of(u)), "sites": u.sites or []} for u in users]}


@router.put("/users/{uid}/roles")
async def sim_user_roles(uid: int, body: RolesIn, request: Request, admin: User = Depends(require_admin), s: AsyncSession = Depends(get_session)):
    u = await _get(s, User, uid, "user")
    try:
        new = rbac.validate_roles(body.roles)
    except ValueError as e:
        _bad(e)
    old = sorted(u.sim_roles or [])
    u.sim_roles = new
    s.add(H.audit_entry(admin, "sim_roles_change", u.username, client_ip(request), {"before": old, "after": new}))
    await s.commit()
    return {"id": u.id, "sim_roles": new}
