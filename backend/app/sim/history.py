"""Object change history (sim_changes) and the audit log entry for each SIM write, added to the caller's transaction."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import inspect as sa_inspect

from ..db.models import AuditLog, SimChange
from ..observability import request_id

SKIP = {"created_at", "updated_at", "id"}


def plain(v):
    if isinstance(v, datetime):
        return v.isoformat()
    return v


def snapshot(obj) -> dict:
    return {c.key: plain(getattr(obj, c.key)) for c in sa_inspect(obj).mapper.column_attrs if c.key not in SKIP}


def diff(before: dict, after: dict) -> dict:
    return {k: [before.get(k), after.get(k)] for k in sorted(set(before) | set(after)) if before.get(k) != after.get(k)}


def record(s, *, user, action: str, object_type: str, object_id: int, repr_: str, changes: dict, client_ip: str = "") -> None:
    s.add(SimChange(username=user.username, action=action, object_type=object_type, object_id=object_id,
                    object_repr=(repr_ or "")[:255], changes=changes, request_id=request_id.get() or ""))
    s.add(AuditLog(username=user.username, action=f"sim_{object_type}_{action}"[:64], target=f"{object_type}:{object_id} {repr_}"[:255],
                   detail={"fields": sorted(changes)[:50]}, client_ip=client_ip, success=True))


def audit_entry(user, action: str, target: str, ip: str = "", detail: dict | None = None) -> AuditLog:
    return AuditLog(username=user.username, action=action[:64], target=target[:255], detail=detail or {}, client_ip=ip, success=True)
