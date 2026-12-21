"""Sentinel RUM API: applications, keys, members, source maps, error groups, analytics and correlation
(docs/RUM_API_REFERENCE.md). Every route needs the Sentinel RUM product (/api/rum in app/products.py) and access to
the application (app/rum/access.py)."""
from __future__ import annotations

import re
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..db.ch import ClickHouse
from ..db.models import Alert, RumApplication, RumErrorGroup, RumKey, RumMember, RumSourceMap, User
from ..db.pg import get_session
from ..products import products_of, rule_clause
from ..rum import analytics as A
from ..rum import model as M
from ..rum.access import ROLES, alert_app_clause, app_for, is_admin, role_of, visible_app_ids
from ..rum.ingest import invalidate_cache
from ..rum.sanitize import hash_token, valid_origin_pattern
from ..rum.sourcemap import MAX_MAP_BYTES, SourceMap, symbolicate
from .deps import audit, ch_dep, current_user, iso, require_admin

router = APIRouter(prefix="/api/rum", tags=["rum"])

RANGE = Query("24h", pattern="^(" + "|".join(A.RANGES) + ")$")
_NAME = re.compile(r"^[\w .:/@()-]{1,128}$")
_ENV = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,31}$")


def _filters(env: str | None = None, page: str | None = None, browser: str | None = None, os: str | None = None,
             device: str | None = None, country: str | None = None, release: str | None = None) -> dict:
    out = {"env": env, "page": page, "browser": browser, "os": os, "device": device, "country": country, "release": release}
    for k, v in out.items():
        if v is not None and len(v) > 512:
            raise HTTPException(422, f"{k} filter too long")
    return out


# ------------------------------------------------------------------ applications
class PrivacyIn(BaseModel):
    anonymize_ip: bool = True
    strip_query: bool = True
    keep_query_keys: list[str] = Field(default_factory=list, max_length=20)
    redact_patterns: list[str] = Field(default_factory=list, max_length=20)
    collect_user_id: bool = False
    respect_dnt: bool = True
    require_consent: bool = False
    geo_precision: str = Field("region", pattern="^(country|region|none)$")

    @field_validator("redact_patterns")
    @classmethod
    def _regex(cls, v: list[str]) -> list[str]:
        for p in v:
            if len(p) > 200:
                raise ValueError("pattern too long")
            try:
                re.compile(p)
            except re.error as e:
                raise ValueError(f"invalid pattern {p!r}: {e}") from None
        return v

    @field_validator("keep_query_keys")
    @classmethod
    def _keys(cls, v: list[str]) -> list[str]:
        return [k[:64] for k in v if k]


class AppIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    description: str = Field("", max_length=2000)
    enabled: bool = True
    environments: list[str] = Field(default_factory=lambda: list(M.DEFAULT_ENVIRONMENTS), max_length=20)
    allowed_origins: list[str] = Field(default_factory=list, max_length=50)
    sample_rate: float = Field(1.0, ge=0, le=1)
    error_sample_rate: float = Field(1.0, ge=0, le=1)
    privacy: PrivacyIn = Field(default_factory=PrivacyIn)
    retention_days: int = Field(30, ge=M.RETENTION_MIN, le=M.RETENTION_MAX)
    url_groups: list[dict] = Field(default_factory=list, max_length=200)
    thresholds: dict = Field(default_factory=dict)

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        v = v.strip()
        if not _NAME.match(v):
            raise ValueError("letters, digits, spaces and . : / @ ( ) - _ only")
        return v

    @field_validator("environments")
    @classmethod
    def _envs(cls, v: list[str]) -> list[str]:
        out = sorted({e.strip().lower() for e in v if e.strip()})
        bad = [e for e in out if not _ENV.match(e)]
        if bad:
            raise ValueError(f"invalid environment name(s): {bad}")
        return out

    @field_validator("allowed_origins")
    @classmethod
    def _origins(cls, v: list[str]) -> list[str]:
        out = sorted({o.strip().lower().rstrip("/") for o in v if o.strip()})
        bad = [o for o in out if not valid_origin_pattern(o)]
        if bad:
            raise ValueError(f"origins must look like https://app.example.com or https://*.example.com: {bad}")
        return out

    @field_validator("url_groups")
    @classmethod
    def _groups(cls, v: list[dict]) -> list[dict]:
        out = []
        for g in v:
            pat, name = str((g or {}).get("pattern") or "").strip(), str((g or {}).get("name") or "").strip()
            if not pat.startswith("/") or len(pat) > 256 or len(name) > 128:
                raise ValueError("each URL group needs a pattern starting with / (and an optional name up to 128 characters)")
            out.append({"pattern": pat, "name": name or pat})
        return out

    @field_validator("thresholds")
    @classmethod
    def _thresholds(cls, v: dict) -> dict:
        from ..rum.alerts import DEFAULT_RULES
        defaults = {d["key"]: d["params"] for d in DEFAULT_RULES}
        out = {}
        for key, params in (v or {}).items():
            if key not in defaults or not isinstance(params, dict):
                raise ValueError(f"unknown RUM rule {key!r}")
            for k, val in params.items():
                if k not in defaults[key] or isinstance(val, bool) or not isinstance(val, (int, float)) or val < 0:
                    raise ValueError(f"{key}.{k} must be a known numeric parameter >= 0")
            out[key] = params
        return out


class AppPatch(AppIn):
    name: str | None = Field(None, min_length=1, max_length=128)   # type: ignore[assignment]


def _app_out(a: RumApplication, role: str | None = None) -> dict:
    return {"id": a.id, "name": a.name, "app_key": a.app_key, "description": a.description, "enabled": a.enabled,
            "environments": a.environments or [], "allowed_origins": a.allowed_origins or [], "sample_rate": a.sample_rate,
            "error_sample_rate": a.error_sample_rate, "privacy": M.privacy_of(a), "retention_days": a.retention_days,
            "url_groups": a.url_groups or [], "thresholds": a.thresholds or {}, "created_by": a.created_by,
            "created_at": iso(a.created_at), "updated_at": iso(a.updated_at), "role": role}


def _new_token() -> tuple[str, str]:
    t = "rumc_" + secrets.token_urlsafe(24)
    return t, t[:10]


@router.get("/applications")
async def list_apps(user: User = Depends(current_user), s: AsyncSession = Depends(get_session)):
    ids = await visible_app_ids(s, user)
    q = select(RumApplication).order_by(RumApplication.name)
    if ids is not None:
        q = q.where(RumApplication.id.in_(ids or [-1]))
    apps = (await s.execute(q)).scalars().all()
    roles = {} if is_admin(user) else dict((await s.execute(select(RumMember.app_id, RumMember.role).where(RumMember.user_id == user.id))).all())
    return [_app_out(a, "admin" if is_admin(user) else roles.get(a.id)) for a in apps]


@router.post("/applications", status_code=201)
async def create_app(body: AppIn, request: Request, admin: User = Depends(require_admin), s: AsyncSession = Depends(get_session)):
    if (await s.execute(select(RumApplication.id).where(RumApplication.name == body.name))).first():
        raise HTTPException(409, "an application with this name exists")
    data = body.model_dump()
    data["privacy"] = body.privacy.model_dump()
    a = RumApplication(**data, app_key="rum_" + secrets.token_hex(12), created_by=admin.username)
    s.add(a)
    await s.flush()
    token, prefix = _new_token()
    s.add(RumKey(app_id=a.id, name="default", prefix=prefix, key_hash=hash_token(token), created_by=admin.username))
    await s.commit()
    await audit(s, request, admin.username, "rum_app_create", str(a.id), {"name": a.name})
    return {**_app_out(a, "admin"), "client_token": token}


@router.get("/applications/{app_id}")
async def get_app(app_id: int, user: User = Depends(current_user), s: AsyncSession = Depends(get_session)):
    a = await app_for(s, user, app_id)
    return _app_out(a, await role_of(s, user, app_id))


@router.put("/applications/{app_id}")
async def update_app(app_id: int, body: AppPatch, request: Request, user: User = Depends(current_user), s: AsyncSession = Depends(get_session)):
    a = await app_for(s, user, app_id, manage=True)
    changes = body.model_dump(exclude_unset=True)
    if "name" in changes:
        if changes["name"] is None:
            changes.pop("name")
        elif (await s.execute(select(RumApplication.id).where(RumApplication.name == changes["name"], RumApplication.id != app_id))).first():
            raise HTTPException(409, "an application with this name exists")
    if "privacy" in changes:
        changes["privacy"] = body.privacy.model_dump()
    for k, v in changes.items():
        setattr(a, k, v)
    a.updated_at = datetime.now(timezone.utc)
    await s.commit()
    invalidate_cache()
    await audit(s, request, user.username, "rum_app_update", str(app_id), {"fields": sorted(changes)})
    return _app_out(a, await role_of(s, user, app_id))


@router.delete("/applications/{app_id}")
async def delete_app(app_id: int, request: Request, purge: bool = Query(False), admin: User = Depends(require_admin),
                     s: AsyncSession = Depends(get_session), ch: ClickHouse = Depends(ch_dep)):
    """Removes the application's configuration, keys, members, error groups and source maps. Its browser events age out
    with their retention; purge=true deletes them now (a ClickHouse mutation)."""
    a = await app_for(s, admin, app_id)
    for model in (RumKey, RumMember, RumErrorGroup, RumSourceMap):
        await s.execute(delete(model).where(model.app_id == app_id))
    await s.delete(a)
    await s.commit()
    invalidate_cache()
    if purge:
        await ch.acommand("ALTER TABLE rum_events DELETE WHERE app_id = {a:UInt32}", {"a": app_id})
    await audit(s, request, admin.username, "rum_app_delete", str(app_id), {"name": a.name, "purge": purge})
    return {"deleted": app_id, "purged": purge}


@router.get("/applications/{app_id}/snippet")
async def snippet(app_id: int, request: Request, user: User = Depends(current_user), s: AsyncSession = Depends(get_session)):
    a = await app_for(s, user, app_id)
    endpoint = str(request.base_url).rstrip("/") + "/api/rum/ingest"
    env = (a.environments or ["production"])[0]
    return {"endpoint": endpoint, "app_key": a.app_key, "environment": env,
            "npm": "import { initSentinelRUM } from '@sentinel/rum';\n\n"
                   f"initSentinelRUM({{\n  applicationId: '{a.app_key}',\n  clientToken: '<client token>',\n"
                   f"  endpoint: '{endpoint}',\n  environment: '{env}',\n  release: '<your release>',\n}});"}


# ------------------------------------------------------------------ keys
@router.get("/applications/{app_id}/keys")
async def list_keys(app_id: int, user: User = Depends(current_user), s: AsyncSession = Depends(get_session)):
    await app_for(s, user, app_id, manage=True)
    rows = (await s.execute(select(RumKey).where(RumKey.app_id == app_id).order_by(RumKey.id))).scalars()
    now = datetime.now(timezone.utc)
    return [{"id": k.id, "name": k.name, "prefix": k.prefix, "created_by": k.created_by, "created_at": iso(k.created_at),
             "last_used_at": iso(k.last_used_at), "revoked_at": iso(k.revoked_at),
             "active": k.revoked_at is None or _aware(k.revoked_at) > now} for k in rows]


class KeyIn(BaseModel):
    name: str = Field("", max_length=64)


@router.post("/applications/{app_id}/keys", status_code=201)
async def create_key(app_id: int, body: KeyIn, request: Request, user: User = Depends(current_user), s: AsyncSession = Depends(get_session)):
    await app_for(s, user, app_id, manage=True)
    if (await s.execute(select(func.count()).select_from(RumKey).where(RumKey.app_id == app_id, RumKey.revoked_at.is_(None)))).scalar_one() >= 10:
        raise HTTPException(409, "at most 10 active keys per application")
    token, prefix = _new_token()
    k = RumKey(app_id=app_id, name=body.name, prefix=prefix, key_hash=hash_token(token), created_by=user.username)
    s.add(k)
    await s.commit()
    await audit(s, request, user.username, "rum_key_create", f"{app_id}/{k.id}", {"prefix": prefix})
    return {"id": k.id, "prefix": prefix, "client_token": token}


@router.post("/applications/{app_id}/keys/{key_id}/rotate", status_code=201)
async def rotate_key(app_id: int, key_id: int, request: Request, grace_hours: int = Query(24, ge=0, le=720),
                     user: User = Depends(current_user), s: AsyncSession = Depends(get_session)):
    """A new token replaces the key; the old one keeps working for grace_hours so cached pages keep reporting."""
    await app_for(s, user, app_id, manage=True)
    old = await s.get(RumKey, key_id)
    if not old or old.app_id != app_id or old.revoked_at is not None:
        raise HTTPException(404, "key not found")
    token, prefix = _new_token()
    new = RumKey(app_id=app_id, name=old.name, prefix=prefix, key_hash=hash_token(token), created_by=user.username)
    old.revoked_at = datetime.now(timezone.utc) + timedelta(hours=grace_hours)
    s.add(new)
    await s.commit()
    invalidate_cache()
    await audit(s, request, user.username, "rum_key_rotate", f"{app_id}/{key_id}", {"grace_hours": grace_hours, "new_prefix": prefix})
    return {"id": new.id, "prefix": prefix, "client_token": token, "old_key_expires": iso(old.revoked_at)}


@router.delete("/applications/{app_id}/keys/{key_id}")
async def revoke_key(app_id: int, key_id: int, request: Request, user: User = Depends(current_user), s: AsyncSession = Depends(get_session)):
    await app_for(s, user, app_id, manage=True)
    k = await s.get(RumKey, key_id)
    if not k or k.app_id != app_id:
        raise HTTPException(404, "key not found")
    k.revoked_at = datetime.now(timezone.utc)
    await s.commit()
    invalidate_cache()
    await audit(s, request, user.username, "rum_key_revoke", f"{app_id}/{key_id}")
    return {"revoked": key_id}


# ------------------------------------------------------------------ members (administrators)
class MemberIn(BaseModel):
    user_id: int
    role: str = Field("viewer", pattern="^(" + "|".join(ROLES) + ")$")


@router.get("/applications/{app_id}/members")
async def list_members(app_id: int, admin: User = Depends(require_admin), s: AsyncSession = Depends(get_session)):
    await app_for(s, admin, app_id)
    rows = (await s.execute(select(RumMember, User).join(User, User.id == RumMember.user_id).where(RumMember.app_id == app_id))).all()
    return [{"user_id": u.id, "username": u.username, "role": m.role, "has_product": "rum" in products_of(u)} for m, u in rows]


@router.put("/applications/{app_id}/members")
async def set_member(app_id: int, body: MemberIn, request: Request, admin: User = Depends(require_admin), s: AsyncSession = Depends(get_session)):
    await app_for(s, admin, app_id)
    if not await s.get(User, body.user_id):
        raise HTTPException(404, "user not found")
    m = (await s.execute(select(RumMember).where(RumMember.app_id == app_id, RumMember.user_id == body.user_id))).scalar_one_or_none()
    if m:
        m.role = body.role
    else:
        s.add(RumMember(app_id=app_id, user_id=body.user_id, role=body.role))
    await s.commit()
    await audit(s, request, admin.username, "rum_member_set", f"{app_id}/{body.user_id}", {"role": body.role})
    return {"app_id": app_id, "user_id": body.user_id, "role": body.role}


@router.delete("/applications/{app_id}/members/{user_id}")
async def remove_member(app_id: int, user_id: int, request: Request, admin: User = Depends(require_admin), s: AsyncSession = Depends(get_session)):
    await app_for(s, admin, app_id)
    await s.execute(delete(RumMember).where(RumMember.app_id == app_id, RumMember.user_id == user_id))
    await s.commit()
    await audit(s, request, admin.username, "rum_member_remove", f"{app_id}/{user_id}")
    return {"removed": user_id}


# ------------------------------------------------------------------ source maps
class SourceMapIn(BaseModel):
    release: str = Field(..., min_length=1, max_length=128)
    file_url: str = Field(..., min_length=1, max_length=512)
    map: str = Field(..., min_length=2)


@router.get("/applications/{app_id}/sourcemaps")
async def list_sourcemaps(app_id: int, user: User = Depends(current_user), s: AsyncSession = Depends(get_session)):
    await app_for(s, user, app_id)
    rows = (await s.execute(select(RumSourceMap.id, RumSourceMap.release, RumSourceMap.file_url, RumSourceMap.size, RumSourceMap.uploaded_by,
                                   RumSourceMap.uploaded_at).where(RumSourceMap.app_id == app_id).order_by(RumSourceMap.uploaded_at.desc()))).all()
    return [{"id": r.id, "release": r.release, "file_url": r.file_url, "size": r.size, "uploaded_by": r.uploaded_by,
             "uploaded_at": iso(r.uploaded_at)} for r in rows]


@router.post("/applications/{app_id}/sourcemaps", status_code=201)
async def upload_sourcemap(app_id: int, body: SourceMapIn, request: Request, user: User = Depends(current_user), s: AsyncSession = Depends(get_session)):
    await app_for(s, user, app_id, manage=True)
    if len(body.map.encode()) > MAX_MAP_BYTES:
        raise HTTPException(413, f"source maps are limited to {MAX_MAP_BYTES // 1024 // 1024} MB")
    try:
        SourceMap(body.map)
    except (ValueError, TypeError, IndexError, KeyError) as e:
        raise HTTPException(422, f"invalid source map: {e}") from None
    path = body.file_url.split("?")[0]
    if "://" in path:
        path = "/" + path.split("://", 1)[1].split("/", 1)[-1]
    existing = (await s.execute(select(RumSourceMap).where(RumSourceMap.app_id == app_id, RumSourceMap.release == body.release,
                                                           RumSourceMap.file_url == path))).scalar_one_or_none()
    if existing:
        existing.content, existing.size, existing.uploaded_by = body.map, len(body.map), user.username
        existing.uploaded_at = datetime.now(timezone.utc)
        sm = existing
    else:
        sm = RumSourceMap(app_id=app_id, release=body.release, file_url=path, content=body.map, size=len(body.map), uploaded_by=user.username)
        s.add(sm)
    await s.commit()
    await audit(s, request, user.username, "rum_sourcemap_upload", f"{app_id}/{body.release}", {"file": path, "size": len(body.map)})
    return {"id": sm.id, "release": sm.release, "file_url": sm.file_url, "size": sm.size}


@router.delete("/applications/{app_id}/sourcemaps/{map_id}")
async def delete_sourcemap(app_id: int, map_id: int, request: Request, user: User = Depends(current_user), s: AsyncSession = Depends(get_session)):
    await app_for(s, user, app_id, manage=True)
    sm = await s.get(RumSourceMap, map_id)
    if not sm or sm.app_id != app_id:
        raise HTTPException(404, "source map not found")
    await s.delete(sm)
    await s.commit()
    await audit(s, request, user.username, "rum_sourcemap_delete", f"{app_id}/{map_id}")
    return {"deleted": map_id}


# ------------------------------------------------------------------ errors
@router.get("/applications/{app_id}/errors")
async def errors(app_id: int, range: str = RANGE, status: str | None = Query(None, pattern="^(open|resolved|ignored)$"),
                 q: str | None = Query(None, max_length=200), limit: int = Query(100, ge=1, le=500),
                 filters: dict = Depends(_filters), user: User = Depends(current_user), s: AsyncSession = Depends(get_session),
                 ch: ClickHouse = Depends(ch_dep)):
    await app_for(s, user, app_id)
    sc = A.scope(app_id, range, filters)
    counts = await A.error_counts(ch, sc)
    if not counts:
        return {"groups": [], "total_errors": 0}
    query = select(RumErrorGroup).where(RumErrorGroup.app_id == app_id, RumErrorGroup.fingerprint.in_(list(counts)))
    if status:
        query = query.where(RumErrorGroup.status == status)
    if q:
        query = query.where(RumErrorGroup.message.ilike(f"%{q}%"))
    groups = (await s.execute(query)).scalars().all()
    out = [{**_group_out(g), "events": counts[g.fingerprint]["n"], "sessions": counts[g.fingerprint]["sessions"]} for g in groups]
    out.sort(key=lambda g: -g["events"])
    return {"groups": out[:limit], "total_errors": sum(c["n"] for c in counts.values())}


def _group_out(g: RumErrorGroup) -> dict:
    return {"id": g.id, "fingerprint": g.fingerprint, "kind": g.kind, "message": g.message, "source": g.source,
            "first_seen": iso(g.first_seen), "last_seen": iso(g.last_seen), "count": g.count, "status": g.status,
            "last_release": g.last_release, "updated_by": g.updated_by}


async def _group(s, app_id: int, gid: int) -> RumErrorGroup:
    g = await s.get(RumErrorGroup, gid)
    if not g or g.app_id != app_id:
        raise HTTPException(404, "error group not found")
    return g


@router.get("/applications/{app_id}/errors/{gid}")
async def error_detail(app_id: int, gid: int, range: str = RANGE, user: User = Depends(current_user), s: AsyncSession = Depends(get_session),
                       ch: ClickHouse = Depends(ch_dep)):
    await app_for(s, user, app_id)
    g = await _group(s, app_id, gid)
    d = await A.error_detail(ch, A.scope(app_id, range, {}), g.fingerprint)
    release = (d["occurrences"][0]["release"] if d["occurrences"] else "") or g.last_release
    stack = (d["occurrences"][0]["stack"] if d["occurrences"] else "") or g.sample_stack
    maps = {}
    if release:
        for sm in (await s.execute(select(RumSourceMap).where(RumSourceMap.app_id == app_id, RumSourceMap.release == release))).scalars():
            try:
                maps[sm.file_url] = SourceMap(sm.content)
            except (ValueError, TypeError, IndexError, KeyError):
                continue
    return {**_group_out(g), **d, "release": release, "frames": symbolicate(stack, maps), "symbolicated": bool(maps)}


class ErrorPatch(BaseModel):
    status: str = Field(..., pattern="^(open|resolved|ignored)$")


@router.patch("/applications/{app_id}/errors/{gid}")
async def update_error(app_id: int, gid: int, body: ErrorPatch, request: Request, user: User = Depends(current_user),
                       s: AsyncSession = Depends(get_session)):
    await app_for(s, user, app_id, manage=True)
    g = await _group(s, app_id, gid)
    g.status, g.updated_by = body.status, user.username
    await s.commit()
    await audit(s, request, user.username, "rum_error_status", f"{app_id}/{gid}", {"status": body.status})
    return _group_out(g)


# ------------------------------------------------------------------ analytics
@router.get("/summary")
async def summary(range: str = RANGE, user: User = Depends(current_user), s: AsyncSession = Depends(get_session), ch: ClickHouse = Depends(ch_dep)):
    """Headline figures of every application the account may see (the RUM home page)."""
    ids = await visible_app_ids(s, user)
    q = select(RumApplication).order_by(RumApplication.name)
    if ids is not None:
        q = q.where(RumApplication.id.in_(ids or [-1]))
    apps = (await s.execute(q)).scalars().all()
    if not apps:
        return {"applications": []}
    sc = A.scope(0, range, {})
    rows = await ch.aquery(
        "SELECT app_id, countIf(type = 'view') AS views, uniqExact(session_id) AS sessions, countIf(type = 'error') AS errors, "
        "countIf(type = 'request') AS requests, countIf(type = 'request' AND ok = 0) AS failed, max(ts) AS last_event, "
        "quantileTDigestIf(0.75)(value, type = 'vital' AND name = 'LCP') AS lcp, quantileTDigestIf(0.75)(value, type = 'vital' AND name = 'INP') AS inp, "
        "quantileTDigestIf(0.75)(value, type = 'vital' AND name = 'CLS') AS cls, "
        "countIf(type = 'vital' AND name IN ('LCP','INP','CLS') AND rating = 'good') AS good, "
        "countIf(type = 'vital' AND name IN ('LCP','INP','CLS') AND rating = 'needs-improvement') AS ni, "
        "countIf(type = 'vital' AND name IN ('LCP','INP','CLS')) AS vitals "
        "FROM rum_events WHERE app_id IN {ids:Array(UInt32)} AND ts >= {t0:DateTime64(3)} AND ts < {t1:DateTime64(3)} GROUP BY app_id",
        {"ids": [a.id for a in apps], "t0": sc.t0, "t1": sc.t1})
    by = {r["app_id"]: A._clean(r) for r in rows}
    open_alerts = dict((await s.execute(select(Alert.group_key, func.count()).where(rule_clause("rum", Alert.rule_key),
                                                                                   Alert.status.in_(["new", "investigating"]))
                                        .group_by(Alert.group_key))).all())
    out = []
    for a in apps:
        r = by.get(a.id) or {}
        score = round(100 * (r["good"] + 0.5 * r["ni"]) / r["vitals"], 1) if r.get("vitals") else None
        alerts = sum(n for k, n in open_alerts.items() if k.startswith(f"app:{a.id}|"))
        out.append({"id": a.id, "name": a.name, "enabled": a.enabled, "environments": a.environments or [],
                    "views": r.get("views", 0), "sessions": r.get("sessions", 0), "errors": r.get("errors", 0),
                    "api_error_pct": round(100 * r["failed"] / r["requests"], 2) if r.get("requests") else None,
                    "lcp_p75": r.get("lcp"), "inp_p75": r.get("inp"), "cls_p75": r.get("cls"),
                    "ratings": {"LCP": M.rating("LCP", r["lcp"]) if r.get("lcp") is not None else "",
                                "INP": M.rating("INP", r["inp"]) if r.get("inp") is not None else "",
                                "CLS": M.rating("CLS", r["cls"]) if r.get("cls") is not None else ""},
                    "experience_score": score, "open_alerts": alerts, "last_event": r.get("last_event") if r.get("views") or r.get("errors") else None})
    return {"applications": out}


@router.get("/applications/{app_id}/overview")
async def overview(app_id: int, range: str = RANGE, filters: dict = Depends(_filters), user: User = Depends(current_user),
                   s: AsyncSession = Depends(get_session), ch: ClickHouse = Depends(ch_dep)):
    await app_for(s, user, app_id)
    return await A.overview(ch, A.scope(app_id, range, filters))


@router.get("/applications/{app_id}/vitals/{metric}")
async def vital(app_id: int, metric: str, range: str = RANGE, filters: dict = Depends(_filters), user: User = Depends(current_user),
                s: AsyncSession = Depends(get_session), ch: ClickHouse = Depends(ch_dep)):
    metric = metric.upper()
    if metric not in M.METRICS:
        raise HTTPException(404, "unknown metric")
    await app_for(s, user, app_id)
    return await A.vital_detail(ch, A.scope(app_id, range, filters), metric)


@router.get("/applications/{app_id}/pages")
async def pages(app_id: int, range: str = RANGE, filters: dict = Depends(_filters), limit: int = Query(100, ge=1, le=500),
                user: User = Depends(current_user), s: AsyncSession = Depends(get_session), ch: ClickHouse = Depends(ch_dep)):
    await app_for(s, user, app_id)
    return await A.pages(ch, A.scope(app_id, range, filters), limit)


@router.get("/applications/{app_id}/resources")
async def resources(app_id: int, range: str = RANGE, filters: dict = Depends(_filters), user: User = Depends(current_user),
                    s: AsyncSession = Depends(get_session), ch: ClickHouse = Depends(ch_dep)):
    await app_for(s, user, app_id)
    return await A.resources(ch, A.scope(app_id, range, filters))


@router.get("/applications/{app_id}/api")
async def api_requests(app_id: int, range: str = RANGE, filters: dict = Depends(_filters), user: User = Depends(current_user),
                       s: AsyncSession = Depends(get_session), ch: ClickHouse = Depends(ch_dep)):
    await app_for(s, user, app_id)
    return await A.api(ch, A.scope(app_id, range, filters))


@router.get("/applications/{app_id}/sessions")
async def sessions(app_id: int, range: str = RANGE, with_errors: bool = Query(False), limit: int = Query(100, ge=1, le=500),
                   filters: dict = Depends(_filters), user: User = Depends(current_user), s: AsyncSession = Depends(get_session),
                   ch: ClickHouse = Depends(ch_dep)):
    await app_for(s, user, app_id)
    return await A.sessions(ch, A.scope(app_id, range, filters), limit, with_errors)


@router.get("/applications/{app_id}/sessions/{session_id}")
async def session_detail(app_id: int, session_id: str, range: str = Query("7d", pattern="^(" + "|".join(A.RANGES) + ")$"),
                         user: User = Depends(current_user), s: AsyncSession = Depends(get_session), ch: ClickHouse = Depends(ch_dep)):
    if len(session_id) > 64:
        raise HTTPException(404, "session not found")
    await app_for(s, user, app_id)
    sc = A.scope(app_id, range, {})
    events = await A.session_timeline(ch, app_id, session_id, sc.t0, sc.t1)
    if not events:
        raise HTTPException(404, "session not found")
    return {"session_id": session_id, "events": events}


@router.get("/applications/{app_id}/breakdown")
async def breakdown(app_id: int, dimension: str = Query(..., pattern="^(" + "|".join(M.DIMENSIONS) + ")$"),
                    metric: str = Query("views", pattern="^(" + "|".join(A.METRIC_EXPR) + ")$"), range: str = RANGE,
                    filters: dict = Depends(_filters), user: User = Depends(current_user), s: AsyncSession = Depends(get_session),
                    ch: ClickHouse = Depends(ch_dep)):
    await app_for(s, user, app_id)
    return await A.breakdown(ch, A.scope(app_id, range, filters), dimension, metric)


@router.get("/applications/{app_id}/compare")
async def compare(app_id: int, by: str = Query("period", pattern="^(period|release)$"), a: str | None = Query(None, max_length=128),
                  b: str | None = Query(None, max_length=128), range: str = RANGE, filters: dict = Depends(_filters),
                  user: User = Depends(current_user), s: AsyncSession = Depends(get_session), ch: ClickHouse = Depends(ch_dep)):
    await app_for(s, user, app_id)
    sc = A.scope(app_id, range, filters)
    if by == "release":
        if not a or not b:
            raise HTTPException(422, "a and b (release names) are required")
        return {"by": "release", "results": await A.compare_releases(ch, sc, a, b)}
    return {"by": "period", **await A.compare_period(ch, sc)}


@router.get("/applications/{app_id}/ux")
async def ux(app_id: int, range: str = RANGE, filters: dict = Depends(_filters), user: User = Depends(current_user),
             s: AsyncSession = Depends(get_session), ch: ClickHouse = Depends(ch_dep)):
    await app_for(s, user, app_id)
    return await A.ux(ch, A.scope(app_id, range, filters))


@router.get("/applications/{app_id}/live")
async def live(app_id: int, user: User = Depends(current_user), s: AsyncSession = Depends(get_session), ch: ClickHouse = Depends(ch_dep)):
    await app_for(s, user, app_id)
    return await A.live(ch, app_id)


@router.get("/applications/{app_id}/ingestion")
async def ingestion(app_id: int, range: str = RANGE, user: User = Depends(current_user), s: AsyncSession = Depends(get_session),
                    ch: ClickHouse = Depends(ch_dep)):
    await app_for(s, user, app_id)
    return await A.ingestion(ch, app_id, range)


@router.get("/applications/{app_id}/facets")
async def facets(app_id: int, range: str = RANGE, user: User = Depends(current_user), s: AsyncSession = Depends(get_session),
                 ch: ClickHouse = Depends(ch_dep)):
    """Filter values seen in the range (environments, releases, browsers, ...), most frequent first."""
    await app_for(s, user, app_id)
    sc = A.scope(app_id, range, {})
    w, p = sc.where()
    out = {}
    for k, col in A.FILTER_COLUMNS.items():
        out[k] = [r["v"] for r in await ch.aquery(f"SELECT {col} AS v, count() AS n FROM rum_events WHERE {w} AND {col} != '' "
                                                  "GROUP BY v ORDER BY n DESC LIMIT 50", p)]
    return out


@router.get("/applications/{app_id}/correlation")
async def correlation(app_id: int, range: str = RANGE, user: User = Depends(current_user), s: AsyncSession = Depends(get_session)):
    """This application's RUM alerts, and alerts of the other products the account may use that overlap the same time
    range (an outage, an ISP problem, a security incident): links for the analyst, not a merged data pipeline."""
    a = await app_for(s, user, app_id)
    sc = A.scope(app_id, range, {})
    rum = (await s.execute(select(Alert).where(rule_clause("rum", Alert.rule_key), Alert.group_key.like(f"app:{app_id}|%"),
                                               Alert.last_seen >= sc.t0).order_by(Alert.last_seen.desc()).limit(50))).scalars().all()
    others = []
    for p in products_of(user):
        if p in ("grid", "nms"):
            rows = (await s.execute(select(Alert).where(rule_clause(p, Alert.rule_key), Alert.last_seen >= sc.t0,
                                                        Alert.severity.in_(["critical", "high"]))
                                    .order_by(Alert.last_seen.desc()).limit(20))).scalars().all()
            others += [{**_alert_brief(x), "product": p} for x in rows]
    return {"application": a.name, "rum_alerts": [_alert_brief(x) for x in rum], "other_products": others,
            "links": {"nms_traffic": "/nms/traffic" if "nms" in products_of(user) else None,
                      "grid_alerts": "/alerts" if "grid" in products_of(user) else None}}


def _alert_brief(x: Alert) -> dict:
    return {"id": x.id, "rule_key": x.rule_key, "name": x.name, "severity": x.severity, "status": x.status,
            "first_seen": iso(x.first_seen), "last_seen": iso(x.last_seen), "explanation": x.explanation, "link": f"/alerts?id={x.id}"}


@router.get("/alerts")
async def rum_alerts(app_id: int | None = Query(None), status: str | None = Query(None, pattern="^(new|investigating|resolved|suppressed)$"),
                     limit: int = Query(200, ge=1, le=1000), user: User = Depends(current_user), s: AsyncSession = Depends(get_session)):
    """RUM alerts of the applications the account may see."""
    q = select(Alert).where(rule_clause("rum", Alert.rule_key))
    scope = await alert_app_clause(s, user, Alert.group_key)
    if scope is not None:
        q = q.where(scope)
    if app_id is not None:
        await app_for(s, user, app_id)
        q = q.where(Alert.group_key.like(f"app:{app_id}|%"))
    if status:
        q = q.where(Alert.status == status)
    rows = (await s.execute(q.order_by(Alert.last_seen.desc()).limit(limit))).scalars().all()
    return [{**_alert_brief(x), "app_id": (x.evidence or {}).get("app_id"), "application": (x.evidence or {}).get("application"),
             "env": (x.evidence or {}).get("env"), "evidence": x.evidence, "event_count": x.event_count} for x in rows]


@router.get("/rules")
async def rules(user: User = Depends(current_user)):
    """The RUM alert rules and their default parameters (per-application overrides live in thresholds)."""
    from ..rum.alerts import DEFAULT_RULES
    return [{"key": d["key"], "name": d["name"], "severity": d["severity"], "description": d["description"], "params": d["params"]}
            for d in DEFAULT_RULES]


def _aware(d: datetime) -> datetime:
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
