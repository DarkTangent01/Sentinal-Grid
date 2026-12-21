"""Sentinel RUM alert rules (docs/SENTINEL_RUM_ARCHITECTURE.md §7).

Registered with the shared alert engine as the standalone product "rum": the worker's rum_alerts loop evaluates them
(run_rules(product="rum")); the SIEM correlation step never sees them. One alert per application and environment
(group key "app:<id>|<env>"); conditions resolve themselves when they no longer hold.

Each application can override a rule's parameters (rum_applications.thresholds[rule_key]); the rule's own parameters
(Settings -> Alert rules) are the defaults. Page availability is not measured here: RUM only sees pages that load, so
an unavailable page needs a synthetic check (NMS service checks).
"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..alerts import engine
from ..alerts.engine import Detection
from ..db.models import Alert, RumApplication
from . import model as M

log = logging.getLogger("rum.alerts")

_VITAL_RULES = {   # rule -> (metric, default threshold at p75 = web.dev "poor")
    "rum_lcp_poor": ("LCP", 4000), "rum_inp_poor": ("INP", 500), "rum_cls_poor": ("CLS", 0.25),
}

DEFAULT_RULES = [
    {"key": "rum_lcp_poor", "name": "RUM: Largest Contentful Paint poor", "severity": "medium", "mitre": {},
     "description": "The 75th percentile LCP of an application's page views is in Google's 'poor' range (above 4 s).",
     "params": {"window_minutes": 30, "threshold": 4000, "percentile": 0.75, "min_samples": 30}},
    {"key": "rum_inp_poor", "name": "RUM: Interaction to Next Paint poor", "severity": "medium", "mitre": {},
     "description": "The 75th percentile INP is in Google's 'poor' range (above 500 ms): interactions feel sluggish.",
     "params": {"window_minutes": 30, "threshold": 500, "percentile": 0.75, "min_samples": 30}},
    {"key": "rum_cls_poor", "name": "RUM: Cumulative Layout Shift poor", "severity": "low", "mitre": {},
     "description": "The 75th percentile CLS is in Google's 'poor' range (above 0.25): pages move while users read.",
     "params": {"window_minutes": 30, "threshold": 0.25, "percentile": 0.75, "min_samples": 30}},
    {"key": "rum_page_load_slow", "name": "RUM: page load slow", "severity": "medium", "mitre": {},
     "description": "The 75th percentile full page load time (load event) is above the threshold.",
     "params": {"window_minutes": 30, "threshold": 6000, "percentile": 0.75, "min_samples": 30}},
    {"key": "rum_api_latency", "name": "RUM: API latency high", "severity": "medium", "mitre": {},
     "description": "The 95th percentile duration of API requests made by the browser is above the threshold.",
     "params": {"window_minutes": 15, "threshold": 2000, "percentile": 0.95, "min_samples": 50}},
    {"key": "rum_api_error_rate", "name": "RUM: API error rate high", "severity": "high", "mitre": {},
     "description": "The share of browser API requests that failed (HTTP 4xx/5xx or network error) is above the threshold.",
     "params": {"window_minutes": 15, "threshold_pct": 5.0, "min_samples": 50}},
    {"key": "rum_js_error_spike", "name": "RUM: JavaScript error spike", "severity": "high", "mitre": {},
     "description": "JavaScript errors in the window are several times the hourly rate of the previous day (and above a minimum).",
     "params": {"window_minutes": 15, "factor": 3.0, "min_errors": 20, "baseline_hours": 24}},
    {"key": "rum_app_health", "name": "RUM: application experience degraded", "severity": "high", "mitre": {},
     "description": "The application's experience score (share of good Core Web Vitals) fell below the threshold.",
     "params": {"window_minutes": 30, "threshold": 50, "min_samples": 50}},
    {"key": "rum_no_data", "name": "RUM: application stopped reporting", "severity": "medium", "mitre": {},
     "description": "An application that sent page views during the previous day sent none in the window "
                    "(SDK removed, blocked by a content security policy, ingestion refused, or no traffic).",
     "params": {"window_minutes": 30, "min_daily_views": 200}},
]
AUTO_RESOLVE = {d["key"] for d in DEFAULT_RULES}


def _p(app: RumApplication, key: str, params: dict) -> dict:
    return {**params, **((app.thresholds or {}).get(key) or {})}


def _key(app_id: int, env: str) -> str:
    return f"app:{app_id}|{env}"


def _det(app: RumApplication, env: str, explanation: str, now: datetime, t0: datetime, n: int, evidence: dict, link: str) -> Detection:
    return Detection(group_key=_key(app.id, env), count=int(n), first_seen=t0, last_seen=now, explanation=explanation,
                     evidence={"app_id": app.id, "application": app.name, "env": env, "link": link, **evidence})


async def _apps(s: AsyncSession) -> dict[int, RumApplication]:
    return {a.id: a for a in (await s.execute(select(RumApplication).where(RumApplication.enabled.is_(True)))).scalars()}


def _window(params: dict, now: datetime) -> datetime:
    return now - timedelta(minutes=int(params.get("window_minutes", 30)))


async def _percentile_rule(ch, apps, key, now, params, *, where: str, extra: dict, label: str, unit: str, link: str):
    """Shared shape of the percentile rules: evaluated per application with that application's own parameters."""
    out = []
    for app in apps.values():
        p = _p(app, key, params)
        t0, q, thr = _window(p, now), float(p.get("percentile", 0.75)), float(p["threshold"])
        rows = await ch.aquery(
            f"SELECT env, quantileTDigest({q:.3f})(value) AS v, count() AS n FROM rum_events "
            f"WHERE app_id = {{a:UInt32}} AND ts >= {{t0:DateTime64(3)}} AND ts < {{t1:DateTime64(3)}} AND {where} "
            "GROUP BY env HAVING n >= {m:UInt32}", {"a": app.id, "t0": t0, "t1": now, "m": int(p.get("min_samples", 30)), **extra})
        for r in rows:
            v = float(r["v"])
            if v > thr:
                shown = f"{v:.3f}" if unit == "" else f"{v:.0f} {unit}"
                lim = f"{thr:g}" + (f" {unit}" if unit else "")
                out.append(_det(app, r["env"], f"{app.name} ({r['env']}): p{int(q * 100)} {label} is {shown} over "
                                f"{int(p.get('window_minutes', 30))} min ({r['n']} samples), above {lim}.", now, t0, r["n"],
                                {"value": round(v, 4), "threshold": thr, "percentile": q, "samples": r["n"]}, link.format(id=app.id)))
    return out


def _vital_factory(key: str):
    metric, _ = _VITAL_RULES[key]

    def factory(s, rule):
        async def fn(ch, now, params):
            return await _percentile_rule(ch, await _apps(s), key, now, params, where="type = 'vital' AND name = {mt:String}",
                                          extra={"mt": metric}, label=metric, unit="" if metric == "CLS" else "ms",
                                          link="/rum/performance?app={id}")
        return fn
    return factory


def _load_factory(s, rule):
    async def fn(ch, now, params):
        return await _percentile_rule(ch, await _apps(s), "rum_page_load_slow", now, params, where="type = 'vital' AND name = 'LOAD'",
                                      extra={}, label="page load time", unit="ms", link="/rum/pages?app={id}")
    return fn


def _api_latency_factory(s, rule):
    async def fn(ch, now, params):
        return await _percentile_rule(ch, await _apps(s), "rum_api_latency", now, params, where="type = 'request'",
                                      extra={}, label="API request duration", unit="ms", link="/rum/api?app={id}")
    return fn


def _api_errors_factory(s, rule):
    async def fn(ch, now, params):
        out = []
        for app in (await _apps(s)).values():
            p = _p(app, "rum_api_error_rate", params)
            t0 = _window(p, now)
            rows = await ch.aquery(
                "SELECT env, count() AS n, countIf(ok = 0) AS bad FROM rum_events WHERE app_id = {a:UInt32} AND type = 'request' "
                "AND ts >= {t0:DateTime64(3)} AND ts < {t1:DateTime64(3)} GROUP BY env HAVING n >= {m:UInt32}",
                {"a": app.id, "t0": t0, "t1": now, "m": int(p.get("min_samples", 50))})
            for r in rows:
                pct = 100.0 * r["bad"] / r["n"]
                if pct > float(p["threshold_pct"]):
                    top = await ch.aquery(
                        "SELECT method, endpoint, countIf(ok = 0) AS bad, count() AS n FROM rum_events WHERE app_id = {a:UInt32} "
                        "AND env = {e:String} AND type = 'request' AND ts >= {t0:DateTime64(3)} AND ts < {t1:DateTime64(3)} "
                        "GROUP BY method, endpoint HAVING bad > 0 ORDER BY bad DESC LIMIT 5", {"a": app.id, "e": r["env"], "t0": t0, "t1": now})
                    out.append(_det(app, r["env"], f"{app.name} ({r['env']}): {pct:.1f}% of {r['n']} API requests failed in "
                                    f"{int(p.get('window_minutes', 15))} min (threshold {float(p['threshold_pct']):g}%).", now, t0, r["bad"],
                                    {"error_rate_pct": round(pct, 2), "failed": r["bad"], "requests": r["n"], "top_endpoints": top},
                                    f"/rum/api?app={app.id}"))
        return out
    return fn


def _js_spike_factory(s, rule):
    async def fn(ch, now, params):
        out = []
        for app in (await _apps(s)).values():
            p = _p(app, "rum_js_error_spike", params)
            mins = int(p.get("window_minutes", 15))
            t0 = now - timedelta(minutes=mins)
            b0 = t0 - timedelta(hours=int(p.get("baseline_hours", 24)))
            rows = await ch.aquery(
                "SELECT env, countIf(ts >= {t0:DateTime64(3)}) AS cur, countIf(ts < {t0:DateTime64(3)}) AS base FROM rum_events "
                "WHERE app_id = {a:UInt32} AND type = 'error' AND ts >= {b0:DateTime64(3)} AND ts < {t1:DateTime64(3)} GROUP BY env",
                {"a": app.id, "t0": t0, "b0": b0, "t1": now})
            for r in rows:
                expected = r["base"] * mins / (60.0 * int(p.get("baseline_hours", 24)))
                if r["cur"] >= int(p.get("min_errors", 20)) and r["cur"] > float(p.get("factor", 3.0)) * max(expected, 1.0):
                    top = await ch.aquery(
                        "SELECT fingerprint, any(message) AS message, count() AS n FROM rum_events WHERE app_id = {a:UInt32} "
                        "AND env = {e:String} AND type = 'error' AND ts >= {t0:DateTime64(3)} AND ts < {t1:DateTime64(3)} "
                        "GROUP BY fingerprint ORDER BY n DESC LIMIT 5", {"a": app.id, "e": r["env"], "t0": t0, "t1": now})
                    out.append(_det(app, r["env"], f"{app.name} ({r['env']}): {r['cur']} JavaScript errors in {mins} min, "
                                    f"against about {expected:.1f} expected from the previous day.", now, t0, r["cur"],
                                    {"errors": r["cur"], "expected": round(expected, 2), "top_errors": top}, f"/rum/errors?app={app.id}"))
        return out
    return fn


def _health_factory(s, rule):
    async def fn(ch, now, params):
        out = []
        for app in (await _apps(s)).values():
            p = _p(app, "rum_app_health", params)
            t0 = _window(p, now)
            rows = await ch.aquery(
                "SELECT env, name, rating, count() AS n FROM rum_events WHERE app_id = {a:UInt32} AND type = 'vital' "
                "AND name IN ('LCP','INP','CLS') AND ts >= {t0:DateTime64(3)} AND ts < {t1:DateTime64(3)} GROUP BY env, name, rating",
                {"a": app.id, "t0": t0, "t1": now})
            by: dict[str, dict] = {}
            for r in rows:
                by.setdefault(r["env"], {}).setdefault(r["name"], {})[r["rating"]] = r["n"]
            for env, counts in by.items():
                n = sum(sum(c.values()) for c in counts.values())
                score = M.experience_score(counts)
                if score is not None and n >= int(p.get("min_samples", 50)) and score < float(p["threshold"]):
                    out.append(_det(app, env, f"{app.name} ({env}): experience score {score:.0f}/100 from {n} vitals samples, "
                                    f"below {float(p['threshold']):g}.", now, t0, n, {"score": score, "samples": n}, f"/rum?app={app.id}"))
        return out
    return fn


def _no_data_factory(s, rule):
    async def fn(ch, now, params):
        out = []
        apps = await _apps(s)
        if not apps:
            return out
        for app in apps.values():
            p = _p(app, "rum_no_data", params)
            t0 = _window(p, now)
            rows = await ch.aquery(
                "SELECT env, countIf(ts >= {t0:DateTime64(3)}) AS cur, countIf(ts < {t0:DateTime64(3)}) AS day FROM rum_events "
                "WHERE app_id = {a:UInt32} AND type = 'view' AND ts >= {d0:DateTime64(3)} AND ts < {t1:DateTime64(3)} GROUP BY env",
                {"a": app.id, "t0": t0, "d0": t0 - timedelta(days=1), "t1": now})
            for r in rows:
                if r["cur"] == 0 and r["day"] >= int(p.get("min_daily_views", 200)):
                    out.append(_det(app, r["env"], f"{app.name} ({r['env']}): no page views for {int(p.get('window_minutes', 30))} min "
                                    f"after {r['day']} in the previous day. Check the SDK, the site's content security policy "
                                    "and the RUM ingestion page.", now, t0, 0, {"previous_day_views": r["day"]}, f"/rum/admin/ingestion?app={app.id}"))
        return out
    return fn


RUNNERS = {k: _vital_factory(k) for k in _VITAL_RULES}
RUNNERS.update(rum_page_load_slow=_load_factory, rum_api_latency=_api_latency_factory, rum_api_error_rate=_api_errors_factory,
               rum_js_error_spike=_js_spike_factory, rum_app_health=_health_factory, rum_no_data=_no_data_factory)


async def _resolve(s: AsyncSession, rule_key: str, active: set, now) -> list:
    from ..notify import alert_resolved
    rows = (await s.execute(select(Alert).where(Alert.rule_key == rule_key, Alert.status.in_(["new", "investigating"])))).scalars().all()
    done = []
    for a in rows:
        if a.group_key in active:
            continue
        a.status = "resolved"
        a.notes = ((a.notes or "") + f"\n[{now:%Y-%m-%d %H:%M} UTC] auto-resolved: condition cleared").strip()
        done.append(a)
        await alert_resolved(s, a)
    return done


async def after_run(s: AsyncSession, ch, touched: list, now, result: dict) -> None:
    """Notify on new RUM alerts (no SIEM correlation: RUM alerts are not security incidents)."""
    from ..notify import alert_created
    try:
        for a, created in touched:
            if created:
                await alert_created(s, a)
        await s.commit()
    except Exception:
        await s.rollback()
        log.exception("notification failed")


engine.register("rum", rules={}, defaults=DEFAULT_RULES, runners=RUNNERS, auto_resolve=AUTO_RESOLVE, resolver=_resolve,
                after_run=after_run, standalone=True)
