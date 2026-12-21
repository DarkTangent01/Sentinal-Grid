"""Who may see or configure which RUM application (docs/RUM_PRIVACY.md "Access").

Administrators see and configure every application. Other accounts need the Sentinel RUM product and a membership
row: viewer (read analytics) or manager (also settings, keys, source maps, error status). An application an account
may not see answers 404, as if it did not exist. The membership reads are shared with the alerts API
(app/platform/alert_scope.py).
"""
from __future__ import annotations

from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from ..db.models import RumApplication, User
from ..platform.alert_scope import rum_alert_clause as alert_app_clause  # noqa: F401  (re-exported for api/rum.py)
from ..platform.alert_scope import rum_app_ids as visible_app_ids  # noqa: F401
from ..platform.alert_scope import rum_role as role_of

ROLES = ("viewer", "manager")


def is_admin(user: User) -> bool:
    return getattr(user, "role", "") == "admin"


async def app_for(s: AsyncSession, user: User, app_id: int, manage: bool = False) -> RumApplication:
    app = await s.get(RumApplication, app_id)
    role = await role_of(s, user, app_id) if app else None
    if not app or not role:
        raise HTTPException(404, "application not found")
    if manage and role not in ("admin", "manager"):
        raise HTTPException(403, "manager role on this application required")
    return app
