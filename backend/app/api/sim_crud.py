"""Shared CRUD routes for SIM objects (M2-M8): list (q, filters, sort, paging, site scope), get, create, update (with
the stale-version check), delete (refused while referenced), each write in sim_changes and audit_log.

No `from __future__ import annotations` here: FastAPI must see the request-model classes the factory receives.
"""
from typing import Any, Awaitable, Callable

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..db.models import SimDevice, SimSite, User
from ..db.pg import get_session
from ..products import site_scope
from ..sim import catalog as C
from ..sim import history as H
from ..sim import rbac
from .deps import iso
from .sim import MAX_LIMIT, VIEW, _commit_new, _commit_update, _delete, _get, _ilike, _order, _page, _stale


def ser(o) -> dict:
    d = H.snapshot(o)
    d["id"] = o.id
    for k in ("created_at", "updated_at"):
        if hasattr(o, k):
            d[k] = iso(getattr(o, k))
    if hasattr(o, "updated_at"):
        d["version"] = iso(o.updated_at)
    return d


async def visible_site_ids(s: AsyncSession, user: User) -> set[int] | None:
    scope = site_scope(user)
    if scope is None:
        return None
    return set((await s.execute(select(SimSite.id).where(func.lower(SimSite.name).in_(scope)))).scalars())


async def check_site_id(s: AsyncSession, user: User, site_id: int | None, *, write: bool = True) -> None:
    """A scoped account may only use its own sites; objects without a site are shared and need an unscoped account to
    change them."""
    vis = await visible_site_ids(s, user)
    if vis is None:
        return
    if site_id is None:
        if write:
            raise HTTPException(403, "objects without a site can only be changed by accounts without a site scope")
        return
    if site_id not in vis:
        raise HTTPException(404, "not found")


Hook = Callable[..., Awaitable[Any]]


class Crud:
    def __init__(self, router: APIRouter, path: str, model, *, otype: str, what: str, perm: str, In: type[BaseModel],
                 Patch: type[BaseModel], label: Callable[[Any], str] = lambda o: o.name, filters: dict | None = None,
                 search: tuple = (), sort: dict | None = None, default_sort: str = "name", validate: Hook | None = None,
                 decorate: Hook | None = None, refs: list | None = None, site_of: Hook | None = None, site_col=None,
                 delete_check: Hook | None = None, with_list: bool = True, scope_filter: Callable | None = None):
        self.model, self.otype, self.what, self.label = model, otype, what, label
        self.validate, self.decorate, self.refs, self.site_of, self.site_col = validate, decorate, refs or [], site_of, site_col
        self.delete_check = delete_check
        WRITE = rbac.require(perm)
        filters = filters or {}
        if sort is None:
            sort = {"name": model.name} if hasattr(model, "name") else {"id": model.id}
            default_sort = default_sort if default_sort in sort else next(iter(sort))
        crud = self

        async def list_(request: Request, q: str | None = Query(None, max_length=200), sort_: str | None = Query(None, alias="sort", max_length=40),
                        limit: int = Query(50, ge=1, le=MAX_LIMIT), offset: int = Query(0, ge=0), user: User = Depends(VIEW),
                        s: AsyncSession = Depends(get_session)):
            stmt = select(model)
            cond = _ilike(search, q)
            if cond is not None:
                stmt = stmt.where(cond)
            for k, col in filters.items():
                v = request.query_params.get(k)
                if v in (None, ""):
                    continue
                if v == "null":
                    stmt = stmt.where(col.is_(None))
                else:
                    try:
                        stmt = stmt.where(col == (int(v) if str(col.type).upper().startswith(("INTEGER", "BIGINT")) else v))
                    except ValueError:
                        raise HTTPException(422, f"{k} must be a number")
            vis = await visible_site_ids(s, user)
            if vis is not None and site_col is not None:
                stmt = stmt.where(or_(site_col.in_(vis or {-1}), site_col.is_(None)))
            elif vis is not None and scope_filter is not None:
                stmt = scope_filter(stmt, vis or {-1})
            rows, total = await _page(s, stmt.order_by(*_order(model, sort_, sort, default_sort)), limit, offset)
            items = [ser(o) for o in rows]
            if decorate:
                items = await decorate(s, rows, items)
            return {"items": items, "total": total}

        async def get_(oid: int, user: User = Depends(VIEW), s: AsyncSession = Depends(get_session)):
            o = await _get(s, model, oid, what)
            await crud._scope(s, user, o, write=False)
            item = ser(o)
            if decorate:
                item = (await decorate(s, [o], [item], detail=True))[0]
            return item

        async def create_(body: In, request: Request, user: User = Depends(WRITE), s: AsyncSession = Depends(get_session)):  # type: ignore[valid-type]
            data = body.model_dump(exclude={"version"})
            if validate:
                data = await validate(s, user, data, None)
            if hasattr(model, "slug") and not data.get("slug"):
                data["slug"] = C.slugify(data.get("name", ""))
            await crud._scope_data(s, user, data, None)
            o = model(**data)
            s.add(o)
            await _commit_new(s, o, user, request, otype, label(o), what)
            return await get_(o.id, user, s)

        async def update_(oid: int, body: Patch, request: Request, user: User = Depends(WRITE), s: AsyncSession = Depends(get_session)):  # type: ignore[valid-type]
            o = await _get(s, model, oid, what)
            await crud._scope(s, user, o)
            _stale(o, getattr(body, "version", None))
            data = body.model_dump(exclude_unset=True, exclude={"version"})
            if validate:
                data = await validate(s, user, data, o)
            if "name" in data and hasattr(model, "slug") and "slug" not in data:
                data["slug"] = C.slugify(data["name"])
            await crud._scope_data(s, user, data, o)
            before = H.snapshot(o)
            for k, v in data.items():
                setattr(o, k, v)
            await _commit_update(s, o, before, user, request, otype, label(o), what)
            return await get_(o.id, user, s)

        async def delete_(oid: int, request: Request, user: User = Depends(WRITE), s: AsyncSession = Depends(get_session)):
            o = await _get(s, model, oid, what)
            await crud._scope(s, user, o)
            if delete_check:
                await delete_check(s, o)
            await _delete(s, o, user, request, otype, label(o), crud.refs)

        if with_list:
            router.add_api_route(path, list_, methods=["GET"])
        router.add_api_route(path + "/{oid}", get_, methods=["GET"])
        router.add_api_route(path, create_, methods=["POST"], status_code=201)
        router.add_api_route(path + "/{oid}", update_, methods=["PUT"])
        router.add_api_route(path + "/{oid}", delete_, methods=["DELETE"], status_code=204)
        self.get = get_

    async def _site(self, s, data: dict, obj) -> int | None:
        if self.site_of is not None:
            return await self.site_of(s, data, obj)
        if hasattr(self.model, "site_id"):
            return data.get("site_id", getattr(obj, "site_id", None) if obj is not None else None)
        return "n/a"   # type: ignore[return-value]

    async def _scope(self, s, user, o, write: bool = True):
        site = await self._site(s, {}, o)
        if site != "n/a":
            await check_site_id(s, user, site, write=write)
        elif write and site_scope(user) is not None and self.site_col is None and self.site_of is None:
            raise HTTPException(403, f"{self.what}s can only be changed by accounts without a site scope")

    async def _scope_data(self, s, user, data, obj):
        site = await self._site(s, data, obj)
        if site != "n/a":
            await check_site_id(s, user, site)
        elif site_scope(user) is not None:
            raise HTTPException(403, f"{self.what}s can only be changed by accounts without a site scope")


def by_device(model):
    """scope_filter for objects that belong to a device: only devices at the visible sites."""
    return lambda stmt, vis: stmt.where(model.device_id.in_(select(SimDevice.id).where(SimDevice.site_id.in_(vis))))
