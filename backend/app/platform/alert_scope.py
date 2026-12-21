"""Alert visibility beyond the product check, shared by every API that opens alerts (api/alerts.py, api/siem.py).

Sentinel RUM alerts belong to one monitored application (group key "app:<id>|<env>"): an account sees them only for
the applications it is a member of (administrators: all). Membership lives in rum_members (a shared table, owned by
Sentinel RUM); this module reads it so shared code never imports a product module.
"""
from __future__ import annotations

from sqlalchemy import false, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..db.models import Alert, RumMember, User
from ..products import alert_product, products_of


def _admin(user: User) -> bool:
    return getattr(user, "role", "") == "admin"


async def rum_app_ids(s: AsyncSession, user: User) -> list[int] | None:
    """The RUM applications an account is a member of; None = every application (administrator)."""
    if _admin(user):
        return None
    return list((await s.execute(select(RumMember.app_id).where(RumMember.user_id == user.id))).scalars())


async def rum_role(s: AsyncSession, user: User, app_id: int) -> str | None:
    if _admin(user):
        return "admin"
    return (await s.execute(select(RumMember.role).where(RumMember.app_id == app_id, RumMember.user_id == user.id))).scalar_one_or_none()


def alert_app_id(group_key: str | None) -> int | None:
    if group_key and group_key.startswith("app:"):
        try:
            return int(group_key[4:].split("|", 1)[0])
        except ValueError:
            return None
    return None


async def rum_alert_clause(s: AsyncSession, user: User, col):
    """SQL condition limiting RUM alerts to the account's applications; None = no limit."""
    ids = await rum_app_ids(s, user)
    if ids is None:
        return None
    if not ids:
        return false()
    return or_(*[col.like(f"app:{i}|%") for i in ids])


async def may_see(s: AsyncSession, user: User, a: Alert) -> bool:
    product = alert_product(a.rule_key)
    if product not in products_of(user):
        return False
    if product == "rum":
        app_id = alert_app_id(a.group_key)
        return app_id is not None and bool(await rum_role(s, user, app_id))
    return True
