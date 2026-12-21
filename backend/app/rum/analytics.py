"""Sentinel RUM analytics over ClickHouse rum_events (docs/RUM_API_REFERENCE.md "Analytics").

Every query is bound to one application (app_id) and a time range; optional filters narrow by environment, page group,
browser, OS, device class, country and release. Percentiles use quantilesTDigest (approximate, within ~1% at these
sample sizes). Nothing is computed from synthetic data: empty ranges return empty results.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from . import model as M

RANGES = {"15m": (timedelta(minutes=15), 60), "1h": (timedelta(hours=1), 60), "6h": (timedelta(hours=6), 300),
          "24h": (timedelta(hours=24), 900), "7d": (timedelta(days=7), 3600 * 3), "30d": (timedelta(days=30), 86400)}
FILTER_COLUMNS = {"env": "env", "page": "page_group", "browser": "browser", "os": "os", "device": "device",
                  "country": "country", "release": "release"}
_PCT = ",".join(str(p) for p in M.PERCENTILES)


@dataclass
class Scope:
    app_id: int
    t0: datetime
    t1: datetime
    step: int
    filters: dict

    def where(self, *extra: str) -> tuple[str, dict]:
        parts = ["app_id = {app:UInt32}", "ts >= {t0:DateTime64(3)}", "ts < {t1:DateTime64(3)}", *extra]
        params = {"app": self.app_id, "t0": self.t0, "t1": self.t1}
        for k, col in FILTER_COLUMNS.items():
            v = self.filters.get(k)
            if v:
                parts.append(f"{col} = {{f_{k}:String}}")
                params[f"f_{k}"] = v
        return " AND ".join(parts), params

    def previous(self) -> "Scope":
        d = self.t1 - self.t0
        return Scope(self.app_id, self.t0 - d, self.t0, self.step, self.filters)


def scope(app_id: int, range_: str, filters: dict, now: datetime | None = None) -> Scope:
    span, step = RANGES[range_]
    now = now or datetime.now(timezone.utc)
    return Scope(app_id, now - span, now, step, {k: v for k, v in filters.items() if k in FILTER_COLUMNS and v})


def _bucket(sc: Scope) -> str:
    return f"toStartOfInterval(ts, INTERVAL {int(sc.step)} SECOND)"


def fill(rows: list[dict], t0: datetime, t1: datetime, step: int, zero: tuple[str, ...]) -> list[dict]:
    """Every bucket of [t0, t1), aligned like toStartOfInterval: counts in `zero` become 0 in empty buckets, every other
    value (percentiles) None, so a chart shows a gap rather than a measured zero."""
    have = {int(_dt(r["t"]).timestamp()): r for r in rows}
    start = int(t0.timestamp()) // step * step
    out = []
    for b in range(start, int(t1.timestamp()) + 1, step):
        r = have.pop(b, None)
        if r is None:
            r = {k: 0 for k in zero}
            for k in (rows[0] if rows else {}):
                r.setdefault(k, None)
        out.append({**r, "t": datetime.fromtimestamp(b, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")})
    return out + [have[k] for k in sorted(have)]   # never drop a row (clock skew at the edges)


def _pcts(values: list | None) -> dict:
    vals = values or []
    return {f"p{int(p * 100)}": (round(float(v), 4) if v == v else None) for p, v in zip(M.PERCENTILES, vals)} if vals else \
        {f"p{int(p * 100)}": None for p in M.PERCENTILES}


async def vitals_summary(ch, sc: Scope) -> dict:
    w, p = sc.where("type = 'vital'")
    rows = await ch.aquery(f"SELECT name, count() AS n, quantilesTDigest({_PCT})(value) AS q, countIf(rating = 'good') AS good, "
                           f"countIf(rating = 'needs-improvement') AS ni, countIf(rating = 'poor') AS poor FROM rum_events "
                           f"WHERE {w} GROUP BY name", p)
    out = {}
    for r in rows:
        pc = _pcts(r["q"])
        out[r["name"]] = {"samples": r["n"], **pc, "rating": M.rating(r["name"], pc["p75"]) if pc["p75"] is not None else "",
                          "distribution": {"good": r["good"], "needs-improvement": r["ni"], "poor": r["poor"]},
                          "unit": M.VITALS.get(r["name"], (0, 0, "ms"))[2]}
    return out


async def overview(ch, sc: Scope) -> dict:
    w, p = sc.where()
    tot = (await ch.aquery(
        "SELECT countIf(type = 'view') AS views, uniqExact(session_id) AS sessions, uniqExactIf(user_hash, user_hash != '') AS users, "
        "countIf(type = 'error') AS errors, uniqExactIf(session_id, type = 'error') AS error_sessions, "
        "countIf(type = 'request') AS requests, countIf(type = 'request' AND ok = 0) AS failed_requests, "
        f"max(ts) AS last_event FROM rum_events WHERE {w}", p))[0]
    vit = await vitals_summary(ch, sc)
    score = M.experience_score({k: v["distribution"] for k, v in vit.items()})
    b = _bucket(sc)
    series = await ch.aquery(
        f"SELECT {b} AS t, countIf(type = 'view') AS views, countIf(type = 'error') AS errors, uniqExact(session_id) AS sessions, "
        "quantileTDigestIf(0.75)(value, type = 'vital' AND name = 'LCP') AS lcp_p75, "
        "quantileTDigestIf(0.75)(value, type = 'vital' AND name = 'INP') AS inp_p75, "
        "countIf(type = 'request' AND ok = 0) AS failed_requests, countIf(type = 'request') AS requests "
        f"FROM rum_events WHERE {w} GROUP BY t ORDER BY t", p)
    sessions = tot["sessions"] or 0
    return {
        "views": tot["views"], "sessions": sessions, "users": tot["users"], "errors": tot["errors"],
        "error_session_pct": round(100.0 * tot["error_sessions"] / sessions, 2) if sessions else None,
        "requests": tot["requests"], "failed_requests": tot["failed_requests"],
        "api_error_pct": round(100.0 * tot["failed_requests"] / tot["requests"], 2) if tot["requests"] else None,
        "last_event": tot["last_event"] if tot["views"] or tot["errors"] or tot["requests"] else None,
        "vitals": vit, "experience_score": score, "series": fill([_clean(r) for r in series], sc.t0, sc.t1, sc.step,
                       ("views", "errors", "sessions", "failed_requests", "requests")),
    }


def _clean(r: dict) -> dict:
    return {k: (None if isinstance(v, float) and v != v else (round(v, 3) if isinstance(v, float) else v)) for k, v in r.items()}


async def vital_detail(ch, sc: Scope, metric: str) -> dict:
    w, p = sc.where("type = 'vital'", "name = {m:String}")
    p["m"] = metric
    b = _bucket(sc)
    series = await ch.aquery(f"SELECT {b} AS t, count() AS n, quantilesTDigest({_PCT})(value) AS q FROM rum_events WHERE {w} "
                             "GROUP BY t ORDER BY t", p)
    pages = await ch.aquery(f"SELECT page_group AS page, count() AS n, quantileTDigest(0.75)(value) AS p75 FROM rum_events WHERE {w} "
                            "GROUP BY page ORDER BY n DESC LIMIT 20", p)
    hist = await ch.aquery(f"SELECT rating, count() AS n FROM rum_events WHERE {w} GROUP BY rating", p)
    good, poor, unit = M.VITALS.get(metric, (None, None, "ms"))
    return {"metric": metric, "unit": unit, "thresholds": {"good": good, "poor": poor},
            "summary": (await vitals_summary(ch, sc)).get(metric),
            "series": fill([{"t": r["t"], "n": r["n"], **_pcts(r["q"])} for r in series], sc.t0, sc.t1, sc.step, ("n",)),
            "pages": [{**_clean(r), "rating": M.rating(metric, r["p75"])} for r in pages],
            "distribution": {r["rating"] or "unrated": r["n"] for r in hist}}


async def pages(ch, sc: Scope, limit: int = 100) -> list[dict]:
    w, p = sc.where()
    rows = await ch.aquery(
        "SELECT page_group AS page, countIf(type = 'view') AS views, uniqExact(session_id) AS sessions, countIf(type = 'error') AS errors, "
        "quantileTDigestIf(0.75)(value, type = 'vital' AND name = 'LCP') AS lcp, quantileTDigestIf(0.75)(value, type = 'vital' AND name = 'INP') AS inp, "
        "quantileTDigestIf(0.75)(value, type = 'vital' AND name = 'CLS') AS cls, quantileTDigestIf(0.75)(value, type = 'vital' AND name = 'TTFB') AS ttfb, "
        "quantileTDigestIf(0.75)(value, type = 'vital' AND name = 'LOAD') AS load "
        f"FROM rum_events WHERE {w} AND page_group != '' GROUP BY page HAVING views > 0 ORDER BY views DESC LIMIT {int(limit)}", p)
    out = []
    for r in rows:
        r = _clean(r)
        r["ratings"] = {m: M.rating(m.upper(), r[m]) if r[m] is not None else "" for m in ("lcp", "inp", "cls", "ttfb")}
        out.append(r)
    return out


async def resources(ch, sc: Scope, limit: int = 50) -> dict:
    w, p = sc.where("type = 'resource'")
    kinds = await ch.aquery(f"SELECT name AS kind, count() AS n, quantileTDigest(0.75)(value) AS p75, avg(size) AS avg_size, "
                            f"sum(size) AS bytes FROM rum_events WHERE {w} GROUP BY kind ORDER BY n DESC", p)
    slow = await ch.aquery(f"SELECT name AS kind, url_host AS host, endpoint AS path, count() AS n, quantileTDigest(0.75)(value) AS p75, "
                           f"max(value) AS max, avg(size) AS avg_size FROM rum_events WHERE {w} GROUP BY kind, host, path "
                           f"ORDER BY p75 DESC LIMIT {int(limit)}", p)
    hosts = await ch.aquery(f"SELECT url_host AS host, count() AS n, quantileTDigest(0.75)(value) AS p75 FROM rum_events WHERE {w} "
                            "GROUP BY host ORDER BY n DESC LIMIT 20", p)
    return {"kinds": [_clean(r) for r in kinds], "slowest": [_clean(r) for r in slow], "hosts": [_clean(r) for r in hosts]}


async def api(ch, sc: Scope, limit: int = 100) -> dict:
    w, p = sc.where("type = 'request'")
    rows = await ch.aquery(
        "SELECT method, url_host AS host, endpoint, count() AS n, quantilesTDigest(0.5, 0.95, 0.99)(value) AS q, "
        "countIf(ok = 0) AS failed, groupArray(5)(status) AS sample_status, topK(3)(status) AS top_status "
        f"FROM rum_events WHERE {w} GROUP BY method, host, endpoint ORDER BY n DESC LIMIT {int(limit)}", p)
    b = _bucket(sc)
    series = await ch.aquery(f"SELECT {b} AS t, count() AS n, countIf(ok = 0) AS failed, quantileTDigest(0.95)(value) AS p95 "
                             f"FROM rum_events WHERE {w} GROUP BY t ORDER BY t", p)
    status = await ch.aquery(f"SELECT status, count() AS n FROM rum_events WHERE {w} GROUP BY status ORDER BY n DESC LIMIT 20", p)
    eps = []
    for r in rows:
        q = r.pop("q") or [None, None, None]
        r.pop("sample_status", None)
        eps.append({**_clean(r), "p50": q[0], "p95": q[1], "p99": q[2], "error_pct": round(100.0 * r["failed"] / r["n"], 2) if r["n"] else None})
    return {"endpoints": eps, "series": fill([_clean(r) for r in series], sc.t0, sc.t1, sc.step, ("n", "failed")), "status": status}


async def error_counts(ch, sc: Scope, fingerprints: list[str] | None = None) -> dict[str, dict]:
    extra = ["type = 'error'"]
    w, p = sc.where(*extra)
    if fingerprints is not None:
        if not fingerprints:
            return {}
        w += " AND fingerprint IN {fps:Array(String)}"
        p["fps"] = fingerprints
    rows = await ch.aquery(f"SELECT fingerprint, count() AS n, uniqExact(session_id) AS sessions, max(ts) AS last FROM rum_events "
                           f"WHERE {w} GROUP BY fingerprint", p)
    return {r["fingerprint"]: r for r in rows}


async def error_detail(ch, sc: Scope, fp: str) -> dict:
    w, p = sc.where("type = 'error'", "fingerprint = {fp:String}")
    p["fp"] = fp
    b = _bucket(sc)
    series = await ch.aquery(f"SELECT {b} AS t, count() AS n FROM rum_events WHERE {w} GROUP BY t ORDER BY t", p)
    dims = {}
    for d in ("browser", "os", "device", "release", "page_group", "env"):
        dims[d] = await ch.aquery(f"SELECT {d} AS k, count() AS n FROM rum_events WHERE {w} GROUP BY k ORDER BY n DESC LIMIT 8", p)
    recent = await ch.aquery(f"SELECT ts, session_id, view_id, page, browser, browser_version, os, release, message, stack "
                             f"FROM rum_events WHERE {w} ORDER BY ts DESC LIMIT 20", p)
    return {"series": fill(series, sc.t0, sc.t1, sc.step, ("n",)), "breakdowns": dims, "occurrences": recent}


async def sessions(ch, sc: Scope, limit: int = 100, with_errors: bool = False) -> list[dict]:
    w, p = sc.where()
    having = "HAVING errors > 0" if with_errors else ""
    rows = await ch.aquery(
        "SELECT session_id, min(ts) AS start, max(ts) AS end, countIf(type = 'view') AS views, countIf(type = 'error') AS errors, "
        "countIf(type = 'action') AS actions, any(browser) AS browser, any(os) AS os, any(device) AS device, any(country) AS country, "
        "any(env) AS env, any(release) AS release, argMin(page_group, ts) AS entry_page, argMax(page_group, ts) AS exit_page "
        f"FROM rum_events WHERE {w} GROUP BY session_id {having} ORDER BY start DESC LIMIT {int(limit)}", p)
    for r in rows:
        r["duration_s"] = round((_dt(r["end"]) - _dt(r["start"])).total_seconds(), 1)
    return rows


async def session_timeline(ch, app_id: int, session_id: str, t0: datetime, t1: datetime) -> list[dict]:
    return await ch.aquery(
        "SELECT ts, type, view_id, page, name, value, rating, method, endpoint, status, ok, message, browser, os, device, country "
        "FROM rum_events WHERE app_id = {app:UInt32} AND session_id = {sid:String} AND ts >= {t0:DateTime64(3)} AND ts < {t1:DateTime64(3)} "
        "ORDER BY ts LIMIT 2000", {"app": app_id, "sid": session_id, "t0": t0, "t1": t1})


METRIC_EXPR = {
    "views": "countIf(type = 'view')", "sessions": "uniqExact(session_id)", "errors": "countIf(type = 'error')",
    "api_error_pct": "if(countIf(type = 'request') = 0, NULL, 100 * countIf(type = 'request' AND ok = 0) / countIf(type = 'request'))",
    **{m.lower(): f"quantileTDigestIf(0.75)(value, type = 'vital' AND name = '{m}')" for m in M.METRICS},
}


async def breakdown(ch, sc: Scope, dimension: str, metric: str, limit: int = 25) -> list[dict]:
    col = M.DIMENSIONS[dimension]
    expr = METRIC_EXPR[metric]
    w, p = sc.where()
    rows = await ch.aquery(f"SELECT {col} AS k, {expr} AS v, countIf(type = 'view') AS views, uniqExact(session_id) AS sessions "
                           f"FROM rum_events WHERE {w} GROUP BY k HAVING views > 0 OR v > 0 ORDER BY sessions DESC LIMIT {int(limit)}", p)
    return [_clean(r) for r in rows]


async def compare_releases(ch, sc: Scope, a: str, b: str) -> dict:
    out = {}
    for rel in (a, b):
        s2 = Scope(sc.app_id, sc.t0, sc.t1, sc.step, {**sc.filters, "release": rel})
        o = await overview(ch, s2)
        o.pop("series", None)
        out[rel] = o
    return out


async def compare_period(ch, sc: Scope) -> dict:
    cur = await overview(ch, sc)
    prev = await overview(ch, sc.previous())
    cur.pop("series", None)
    prev.pop("series", None)
    return {"current": cur, "previous": prev}


async def ux(ch, sc: Scope) -> dict:
    """Navigation analytics: entry / exit pages, page-to-page transitions, session depth and length, frustration signals."""
    w, p = sc.where()
    sess = (f"SELECT session_id, arraySort(x -> x.1, groupArray((ts, page_group))) AS v, min(ts) AS s0, max(ts) AS s1 FROM rum_events "
            f"WHERE {w} AND type = 'view' GROUP BY session_id")
    entry = await ch.aquery(f"SELECT v[1].2 AS page, count() AS n FROM ({sess}) GROUP BY page ORDER BY n DESC LIMIT 10", p)
    exits = await ch.aquery(f"SELECT v[length(v)].2 AS page, count() AS n FROM ({sess}) GROUP BY page ORDER BY n DESC LIMIT 10", p)
    flows = await ch.aquery(
        f"SELECT pair.1 AS src, pair.2 AS dst, count() AS n FROM ({sess}) ARRAY JOIN "
        "arrayMap(i -> (v[i].2, v[i + 1].2), range(1, toUInt32(length(v)))) AS pair WHERE src != dst GROUP BY src, dst ORDER BY n DESC LIMIT 25", p)
    depth = await ch.aquery(f"SELECT least(length(v), 10) AS views, count() AS n FROM ({sess}) GROUP BY views ORDER BY views", p)
    length = await ch.aquery(
        f"SELECT multiIf(d < 10, '<10s', d < 60, '10-60s', d < 300, '1-5m', d < 1800, '5-30m', '30m+') AS bucket, count() AS n "
        f"FROM (SELECT dateDiff('second', s0, s1) AS d FROM ({sess})) GROUP BY bucket", p)
    w2, p2 = sc.where("type = 'action'")
    frustration = await ch.aquery(f"SELECT name, page_group AS page, count() AS n FROM rum_events WHERE {w2} "
                                  "AND name IN ('rage_click', 'dead_click', 'error_click') GROUP BY name, page ORDER BY n DESC LIMIT 20", p2)
    order = {"<10s": 0, "10-60s": 1, "1-5m": 2, "5-30m": 3, "30m+": 4}
    return {"entry_pages": entry, "exit_pages": exits, "flows": flows, "depth": depth,
            "session_length": sorted(length, key=lambda r: order.get(r["bucket"], 9)), "frustration": frustration}


async def live(ch, app_id: int, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    t0 = now - timedelta(minutes=5)
    p = {"app": app_id, "t0": t0, "t1": now + timedelta(minutes=1)}
    base = "app_id = {app:UInt32} AND ts >= {t0:DateTime64(3)} AND ts < {t1:DateTime64(3)}"
    tot = (await ch.aquery(f"SELECT uniqExact(session_id) AS active_sessions, countIf(type = 'view') AS views, "
                           f"countIf(type = 'error') AS errors, count() AS events FROM rum_events WHERE {base}", p))[0]
    per_min = await ch.aquery(f"SELECT toStartOfMinute(ts) AS t, count() AS events, countIf(type = 'error') AS errors FROM rum_events "
                              f"WHERE {base} GROUP BY t ORDER BY t", p)
    pages_now = await ch.aquery(f"SELECT page_group AS page, uniqExact(session_id) AS sessions FROM rum_events WHERE {base} "
                                "AND type = 'view' GROUP BY page ORDER BY sessions DESC LIMIT 10", p)
    errors = await ch.aquery(f"SELECT ts, message, page, browser FROM rum_events WHERE {base} AND type = 'error' ORDER BY ts DESC LIMIT 10", p)
    return {**tot, "per_minute": fill(per_min, t0, now, 60, ("events", "errors")), "pages": pages_now, "recent_errors": errors, "window_minutes": 5}


async def ingestion(ch, app_id: int, range_: str) -> dict:
    span, step = RANGES[range_]
    now = datetime.now(timezone.utc)
    p = {"app": app_id, "t0": now - span, "t1": now}
    base = "app_id = {app:UInt32} AND ts >= {t0:DateTime64(3)} AND ts < {t1:DateTime64(3)}"
    tot = (await ch.aquery(f"SELECT sum(accepted) AS accepted, sum(rejected) AS rejected, sum(bytes) AS bytes, countIf(rum_ingest_stats.bytes > 0) AS batches "
                           f"FROM rum_ingest_stats WHERE {base}", p))[0]
    reasons = await ch.aquery(f"SELECT reason, sum(rejected) AS n FROM rum_ingest_stats WHERE {base} AND rejected > 0 "
                              "GROUP BY reason ORDER BY n DESC", p)
    series = await ch.aquery(f"SELECT toStartOfInterval(ts, INTERVAL {int(step)} SECOND) AS t, sum(accepted) AS accepted, "
                             f"sum(rejected) AS rejected FROM rum_ingest_stats WHERE {base} GROUP BY t ORDER BY t", p)
    sdks = await ch.aquery(f"SELECT sdk, count() AS batches FROM rum_ingest_stats WHERE {base} AND sdk != '' GROUP BY sdk ORDER BY batches DESC LIMIT 10", p)
    last = await ch.aquery("SELECT max(received) AS last FROM rum_events WHERE app_id = {app:UInt32} AND ts >= {t0:DateTime64(3)}", p)
    stored = await ch.aquery(f"SELECT type, count() AS n FROM rum_events WHERE {base} GROUP BY type ORDER BY n DESC", p)
    return {**tot, "reasons": reasons, "series": fill(series, p["t0"], p["t1"], int(step), ("accepted", "rejected")), "sdk_versions": sdks, "stored_by_type": stored,
            "last_received": last[0]["last"] if last and stored else None}


def _dt(v) -> datetime:
    if isinstance(v, datetime):
        return v if v.tzinfo else v.replace(tzinfo=timezone.utc)
    return datetime.fromisoformat(str(v).replace("Z", "")).replace(tzinfo=timezone.utc)
