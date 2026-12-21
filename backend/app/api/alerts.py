from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import and_, false, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..alerts.engine import product_of
from ..db.models import Alert, AlertRule, Suppression, User
from ..db.pg import get_session
from ..products import ALERT_PRODUCTS, alert_product, products_of, rule_clause
from ..platform.alert_scope import may_see, rum_alert_clause
from .deps import audit, current_user, iso, require_admin

router = APIRouter(prefix="/api", tags=["alerts"])
STATUSES = ("new", "investigating", "resolved", "suppressed")
SEVERITIES = ("critical", "high", "medium", "low", "informational")


def alert_out(a: Alert) -> dict:
    return {"id": a.id, "rule_key": a.rule_key, "name": a.name, "severity": a.severity, "status": a.status,
            "group_key": a.group_key, "src_ip": a.src_ip, "dst_ip": a.dst_ip, "firewall_ids": a.firewall_ids,
            "sites": a.sites, "first_seen": iso(a.first_seen), "last_seen": iso(a.last_seen),
            "event_count": a.event_count, "explanation": a.explanation, "evidence": a.evidence,
            "event_filter": a.event_filter, "assignee": a.assignee, "notes": a.notes, "mitre": a.mitre or {},
            "incident_id": a.incident_id, "asset_criticality": a.asset_criticality, "base_severity": a.base_severity,
            "disposition": a.disposition}


@router.get("/alerts")
async def list_alerts(status: list[str] = Query(default=[]), severity: list[str] = Query(default=[]), rule_key: str | None = None,
                      rule_prefix: str | None = Query(None, pattern=r"^[a-z0-9_]{1,32}$"), src_ip: str | None = None, page: int = Query(1, ge=1), size: int = Query(50, ge=1, le=200),
                      product: str | None = Query(None, pattern=r"^(grid|nms|rum)$"),
                      user: User = Depends(current_user), s: AsyncSession = Depends(get_session)):
    """product: Sentinel Grid (security detections) or Sentinel NMS (network operations) alerts; an account only ever
    sees alerts of the products it may use."""
    q = await _product_scope(s, select(Alert), user, product)
    if status:
        q = q.where(Alert.status.in_(status))
    if severity:
        q = q.where(Alert.severity.in_(severity))
    if rule_key:
        q = q.where(Alert.rule_key == rule_key)
    if rule_prefix:
        q = q.where(Alert.rule_key.like(f"{rule_prefix}%"))
    if src_ip:
        q = q.where(Alert.src_ip == src_ip)
    total = (await s.execute(select(func.count()).select_from(q.subquery()))).scalar_one()
    rows = (await s.execute(q.order_by(Alert.last_seen.desc()).offset((page - 1) * size).limit(size))).scalars()
    counts = dict((await s.execute((await _product_scope(s, select(Alert.status, func.count()), user, product)).group_by(Alert.status))).all())
    return {"items": [alert_out(a) for a in rows], "total": total, "status_counts": counts}


async def _product_scope(s: AsyncSession, q, user: User, product: str | None):
    allowed = products_of(user)
    # alerts belong to Grid, NMS or RUM (alert_product); Sentinel SIM raises none
    want = [p for p in ([product] if product else allowed) if p in allowed and p in ALERT_PRODUCTS]
    if not want:
        return q.where(false())
    clauses = []
    for p in want:
        c = rule_clause(p, Alert.rule_key)
        if p == "rum":   # RUM alerts: only the applications the account may see (app/rum/access.py)
            apps = await rum_alert_clause(s, user, Alert.group_key)
            if apps is not None:
                c = and_(c, apps)
        clauses.append(c)
    return q.where(or_(*clauses))


async def _alert(s: AsyncSession, alert_id: int, user: User) -> Alert:
    a = await s.get(Alert, alert_id)
    if not a or not await may_see(s, user, a):
        raise HTTPException(404, "not found")
    return a


@router.get("/alerts/{alert_id}")
async def get_alert(alert_id: int, user: User = Depends(current_user), s: AsyncSession = Depends(get_session)):
    return alert_out(await _alert(s, alert_id, user))


class AlertPatch(BaseModel):
    status: str | None = Field(None, pattern=r"^(new|investigating|resolved|suppressed)$")
    notes: str | None = Field(None, max_length=10_000)
    assignee: str | None = Field(None, max_length=64)


@router.patch("/alerts/{alert_id}")
async def update_alert(alert_id: int, body: AlertPatch, request: Request, user: User = Depends(current_user),
                       s: AsyncSession = Depends(get_session)):
    """Analysts may triage alerts (status/notes); this does not change any firewall."""
    a = await _alert(s, alert_id, user)
    changes = body.model_dump(exclude_unset=True)
    for k, v in changes.items():
        setattr(a, k, v)
    await s.commit()
    await audit(s, request, user.username, "alert_update", str(alert_id), changes)
    return alert_out(a)


class SuppressIn(BaseModel):
    hours: int | None = Field(24, ge=1, le=24 * 365)
    reason: str = Field("", max_length=1000)


@router.post("/alerts/{alert_id}/suppress")
async def suppress(alert_id: int, body: SuppressIn, request: Request, user: User = Depends(require_admin),
                   s: AsyncSession = Depends(get_session)):
    a = await s.get(Alert, alert_id)
    if not a:
        raise HTTPException(404, "not found")
    until = datetime.now(timezone.utc) + timedelta(hours=body.hours) if body.hours else None
    s.add(Suppression(rule_key=a.rule_key, group_key=a.group_key, until=until, reason=body.reason, created_by=user.username))
    a.status = "suppressed"
    await s.commit()
    await audit(s, request, user.username, "alert_suppress", str(alert_id), {"until": iso(until)})
    return alert_out(a)


@router.get("/alert-rules")
async def rules(product: str | None = Query(None, pattern=r"^(grid|nms|rum)$"), user: User = Depends(current_user),
                s: AsyncSession = Depends(get_session)):
    """Detection rules of the products the account may use (one product with ?product=)."""
    mine = set(products_of(user))
    want = {product} & mine if product else mine
    return [{"key": r.key, "name": r.name, "description": r.description, "severity": r.severity, "enabled": r.enabled,
             "params": r.params, "mitre": r.mitre or {}, "product": alert_product(r.key)}
            for r in (await s.execute(select(AlertRule).order_by(AlertRule.key))).scalars() if alert_product(r.key) in want]


class RuleIn(BaseModel):
    enabled: bool | None = None
    severity: str | None = Field(None, pattern=r"^(critical|high|medium|low|informational)$")
    params: dict | None = None


@router.put("/alert-rules/{key}")
async def update_rule(key: str, body: RuleIn, request: Request, admin: User = Depends(require_admin), s: AsyncSession = Depends(get_session)):
    r = (await s.execute(select(AlertRule).where(AlertRule.key == key))).scalar_one_or_none()
    if not r:
        raise HTTPException(404, "not found")
    if body.params is not None:
        prod = product_of(key)
        defaults = next((d["params"] for d in prod.defaults if d["key"] == key), None) if prod else None
        if defaults is None:
            if not key.startswith("yml_"):
                raise HTTPException(422, "this rule has no tunable parameters here")
            defaults = {"threshold": 1.0, "interval_minutes": 5}   # custom YAML rules: threshold and cadence only
        unknown = set(body.params) - set(defaults)
        if unknown:
            raise HTTPException(422, f"unknown parameters: {sorted(unknown)}")
        for k, v in body.params.items():
            if type(defaults[k]) in (int, float) and not isinstance(v, (int, float)):
                raise HTTPException(422, f"{k} must be numeric")
            if isinstance(defaults[k], list) and not isinstance(v, list):
                raise HTTPException(422, f"{k} must be a list")
            if isinstance(v, (int, float)) and v < 0:
                raise HTTPException(422, f"{k} must be >= 0")
        r.params = {**r.params, **body.params}
    if body.enabled is not None:
        r.enabled = body.enabled
    if body.severity:
        r.severity = body.severity
    await s.commit()
    await audit(s, request, admin.username, "rule_update", key, body.model_dump(exclude_unset=True))
    return {"key": r.key, "enabled": r.enabled, "severity": r.severity, "params": r.params}


@router.get("/alert-rules/stats")
async def rule_stats(days: int = Query(90, ge=1, le=365), _: User = Depends(current_user), s: AsyncSession = Depends(get_session)):
    since = datetime.now(timezone.utc) - timedelta(days=days)
    rows = (await s.execute(select(Alert.rule_key, Alert.disposition, func.count()).where(Alert.created_at >= since)
                            .group_by(Alert.rule_key, Alert.disposition))).all()
    out: dict = {}
    for key, disp, n in rows:
        r = out.setdefault(key, {"rule_key": key, "alerts": 0, "true_positive": 0, "false_positive": 0, "benign": 0, "undetermined": 0})
        r["alerts"] += n
        r[disp if disp in ("true_positive", "false_positive", "benign") else "undetermined"] += n
    for r in out.values():
        decided = r["true_positive"] + r["false_positive"] + r["benign"]
        r["false_positive_rate"] = round(r["false_positive"] / decided, 3) if decided else None
    names = {x.key: x.name for x in (await s.execute(select(AlertRule))).scalars()}
    return sorted(({**r, "name": names.get(k, k)} for k, r in out.items()), key=lambda r: -(r["false_positive_rate"] or 0))
