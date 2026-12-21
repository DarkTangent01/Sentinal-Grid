"""Aggregated read models for the traffic visualisations (docs/SENTINEL_GRAPH_API.md): a multi-metric time series with
an optional previous-period comparison, an hour-of-day × day-of-week profile, a traffic matrix and a Sankey path.

Everything is aggregated in ClickHouse through query.aggregate (the same four levels as every other traffic view:
per exporter → deduplicated across exporters → per dimension and bucket → per dimension), so totals here equal the
Overview's. Long tails are folded into "Other" inside the query, never dropped, so the cells / links of one response
always add up to the window's total. Nothing is fetched row by row.
"""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo, available_timezones

from . import registry as R
from .analytics import SOURCE_LABEL, _iso, _meta, _num, _run, context, trend_bucket
from .query import Filters, Sql, choose

RETENTION_DAYS = {"raw": 30, "conv": 35, "ifh": 400}       # TTL of each source table (db/ch_schema.py)
OTHER = "Other"

# ------------------------------------------------------------------ time series


def _grid(t0: datetime, t1: datetime, bucket: int) -> list[int]:
    a = int(t0.timestamp()) // bucket * bucket
    return list(range(a, int(t1.timestamp()), bucket))


def _epoch(v) -> int | None:
    s = _iso(v)
    if not s:
        return None
    return int(datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp())


async def _series_points(s, ch, ctx, f: Filters, src: str, bucket: int) -> list[dict]:
    t0, t1 = f.window()
    q = Sql(ctx, src)
    tdim = ("t", f"toStartOfInterval({q.t['ts']}, INTERVAL {bucket} SECOND)")
    rows = await _run(ch, q, f, [tdim], ["bytes", "packets", "flows", "sources", "destinations", "conversations"],
                      order="t", limit=500, bucket_seconds=bucket)
    by_dir: dict[int, dict[str, int]] = {}
    if q.t["ips"]:
        d = Sql(ctx, src)
        for r in await _run(ch, d, f, [("t", f"toStartOfInterval({d.t['ts']}, INTERVAL {bucket} SECOND)"), ("direction", d.direction())],
                            ["bytes"], order="t", limit=500, bucket_seconds=bucket):
            by_dir.setdefault(_epoch(r["t"]), {})[r["direction"]] = _num(r, "bytes")
    got = {_epoch(r["t"]): r for r in rows}
    grid = sorted(set(_grid(t0, t1, bucket)) | {k for k in got if k is not None})
    lo, hi = t0.timestamp(), t1.timestamp()
    out = []
    for b in grid:
        r = got.get(b, {})
        # rates over the part of the bucket that lies inside the window (the first / last buckets are partial)
        secs = max(1.0, min(b + bucket, hi) - max(b, lo))
        dirs = by_dir.get(b, {})
        hosts = bool(q.t["ips"])
        out.append({
            "t": datetime.fromtimestamp(b, tz=timezone.utc).isoformat(), "seconds": round(secs), "partial": secs < bucket,
            "bytes": _num(r, "bytes"), "bps": round(_num(r, "bytes") * 8 / secs, 1),
            "packets": _num(r, "packets"), "pps": round(_num(r, "packets") / secs, 2),
            "flows": _num(r, "flows"), "flow_rate": round(_num(r, "flows") / secs, 3),
            "sources": _num(r, "sources") if hosts else None, "destinations": _num(r, "destinations") if hosts else None,
            "conversations": _num(r, "conversations") if hosts else None,
            "inbound_bps": round(dirs.get("inbound", 0) * 8 / secs, 1), "outbound_bps": round(dirs.get("outbound", 0) * 8 / secs, 1),
            "internal_bps": round(dirs.get("east_west", 0) * 8 / secs, 1), "transit_bps": round(dirs.get("transit", 0) * 8 / secs, 1),
        })
    return out


async def series(s, ch, f: Filters, compare: bool) -> dict:
    """Throughput, packet rate, flow rate, active hosts / conversations and direction split per bucket; with compare,
    the same window one period earlier, aligned to the current buckets (its `t` is shifted forward by one period)."""
    ctx = await context(s)
    src = choose(f)
    bucket = trend_bucket(f, src)
    t0, t1 = f.window()
    points = await _series_points(s, ch, ctx, f, src, bucket)
    out = {**_meta(f, src), "bucket_seconds": bucket, "points": points, "hosts_available": src != "ifh",
           "notes": ["Rates are per bucket (bytes × 8 / seconds); the first and last buckets cover only part of their interval.",
                     "Active sources / destinations count distinct addresses seen in each bucket, not devices."]}
    if compare:
        span = t1 - t0
        pf = replace(f, range=f.range, start=t0 - span, end=t1 - span)
        prev = await _series_points(s, ch, ctx, pf, src, bucket)
        shift = int(span.total_seconds())
        for p in prev:
            p["t"] = (datetime.fromisoformat(p["t"]) + timedelta(seconds=shift)).isoformat()
        floor = datetime.now(timezone.utc) - timedelta(days=RETENTION_DAYS[src])
        out["previous"] = {"start": (t0 - span).isoformat(), "end": (t1 - span).isoformat(), "points": prev,
                           "complete": t0 - span >= floor,
                           "note": "" if t0 - span >= floor else f"The previous period starts before the {RETENTION_DAYS[src]}-day retention of "
                                                                 f"{SOURCE_LABEL[src]}: its earliest buckets are empty because the data has expired."}
    return out


# ------------------------------------------------------------------ hour-of-day × day-of-week profile
TIMEZONES = available_timezones()


async def heatmap(s, ch, f: Filters, metric: str, tz: str) -> dict:
    """Average traffic per hour slot (day of week × hour of day, in `tz`). Each cell is the total of that slot divided
    by the number of such hours in the window after collection started, so a short window or a gap in collection is not
    read as quiet hours."""
    if tz not in TIMEZONES:
        raise ValueError("unknown time zone")
    ctx = await context(s)
    src = choose(f)
    t0, t1 = f.window()
    q = Sql(ctx, src)
    local = f"toTimeZone({q.t['ts']}, '{tz}')"            # tz is validated against the IANA list above
    rows = await _run(ch, q, f, [("dow", f"toDayOfWeek({local})"), ("hod", f"toHour({local})")], ["bytes", "packets", "flows"],
                      order="", limit=200)
    first_rows = await _run(ch, Sql(ctx, src), f, [], ["first"], order="", limit=1)
    first = datetime.fromisoformat(_iso(first_rows[0].get("first")).replace("Z", "+00:00")) if first_rows and _iso(first_rows[0].get("first")) else None
    hours: dict[tuple[int, int], int] = {}
    if first:
        zi = ZoneInfo(tz)
        h = max(t0, first).replace(minute=0, second=0, microsecond=0)
        while h < t1:
            lt = h.astimezone(zi)
            k = (lt.isoweekday(), lt.hour)
            hours[k] = hours.get(k, 0) + 1
            h += timedelta(hours=1)
    cells = []
    for r in rows:
        k = (int(r["dow"]), int(r["hod"]))
        n = hours.get(k, 0) or 1
        total = _num(r, metric)
        cells.append({"dow": k[0], "hour": k[1], "total": total, "hours": hours.get(k, 0), "avg": round(total / n, 1),
                      "avg_bps": round(_num(r, "bytes") * 8 / (n * 3600), 1)})
    return {**_meta(f, src), "metric": metric, "tz": tz, "collection_start": first.isoformat() if first else None,
            "cells": cells, "slots": [{"dow": d, "hour": h, "hours": n} for (d, h), n in sorted(hours.items())],
            "notes": ["Each cell is an hourly average: the slot's total ÷ the number of those hours in the window since collection started."]
            + ([f"{SOURCE_LABEL[src].capitalize()} are kept per UTC hour; {tz} is offset by a fraction of an hour (a half-hour or "
                f"quarter-hour zone), so each hour of traffic is attributed to the local hour in which its UTC hour starts."]
               if src != "raw" and _fractional(tz, t1) else [])}


def _fractional(tz: str, at: datetime) -> bool:
    off = at.astimezone(ZoneInfo(tz)).utcoffset() or timedelta(0)
    return off.total_seconds() % 3600 != 0


# ------------------------------------------------------------------ dimensions for matrix / Sankey
DIMS = {
    "src_net": "Source network", "dst_net": "Destination network", "src_vlan": "Source VLAN", "dst_vlan": "Destination VLAN",
    "src_host": "Source host", "dst_host": "Destination host", "app": "Application", "category": "Category",
    "proto": "Protocol", "service": "Service port", "direction": "Direction",
}
NEEDS_IPS = {"src_net", "dst_net", "src_host", "dst_host", "direction", "src_vlan", "dst_vlan"}


def _dim_expr(q: Sql, dim: str) -> str:
    if dim in ("src_net", "dst_net"):
        col, tag = ("src_ip", "s") if dim == "src_net" else ("dst_ip", "d")
        name = q.net_attr(col, "name", f"v{tag}")
        return f"if(({name}) != '', {name}, if({q.internal(col, f'v{tag}')}, 'Internal (unassigned)', 'External'))"
    return {
        "src_vlan": lambda: f"toString({q.src_vlan()})", "dst_vlan": lambda: f"toString({q.dst_vlan()})",
        "src_host": lambda: "src_ip", "dst_host": lambda: "dst_ip", "app": q.app, "category": q.category,
        "proto": lambda: "toString(proto)", "service": q.port_label, "direction": q.direction,
    }[dim]()


def _label(dim: str, v: str) -> str:
    if dim == "proto" and str(v).isdigit():
        return R.PROTOCOLS.get(int(v), str(v))
    if dim in ("src_vlan", "dst_vlan"):
        return "no VLAN" if v in ("0", "") else f"VLAN {v}"
    return v or "—"


def _filter(ctx, dim: str, v: str) -> dict | None:
    """The traffic filter that narrows the views to one value of a dimension, when one exists."""
    if v == OTHER:
        return None
    if dim == "src_host":
        return {"src": v}
    if dim == "dst_host":
        return {"dst": v}
    if dim in ("app", "category", "direction"):
        return {dim: v}
    if dim == "proto" and str(v).isdigit():
        return {"proto": int(v)}
    if dim in ("src_vlan", "dst_vlan") and str(v).isdigit() and int(v):
        return {"vlan": int(v)}
    if dim in ("src_net", "dst_net"):
        nets = [n.cidr for n in ctx.nets.nets if n.name == v]
        if len(nets) == 1:
            return {"src" if dim == "src_net" else "dst": nets[0]}
    return None


async def _top_values(ch, ctx, src, f, dim, metric, n) -> list[str]:
    q = Sql(ctx, src)
    rows = await _run(ch, q, f, [("v", _dim_expr(q, dim))], [metric], order=f"{metric} DESC", limit=n)
    return [str(r["v"]) for r in rows]


def _check_dims(src: str, dims: list[str]) -> None:
    for d in dims:
        if d not in DIMS:
            raise ValueError(f"unknown dimension {d}")
        if src == "ifh" and d in NEEDS_IPS:
            raise ValueError(f"{DIMS[d]} needs address-level data: remove the interface filter or choose another dimension")


async def _folded(ch, ctx, src, f, dims: list[str], metric: str, top: int, metrics: list[str]) -> tuple[list[dict], dict[str, list[str]]]:
    """Rows grouped by `dims`, each dimension limited to its top values with the rest folded into 'Other'."""
    tops = {d: await _top_values(ch, ctx, src, f, d, metric, top) for d in dict.fromkeys(dims)}
    q = Sql(ctx, src)
    group = []
    for i, d in enumerate(dims):
        e = _dim_expr(q, d)
        q.p[f"top_{i}"] = tops[d] or ["-"]
        group.append((f"d{i}", f"if(({e}) IN {{top_{i}:Array(String)}}, toString({e}), '{OTHER}')"))
    rows = await _run(ch, q, f, group, metrics, order=f"{metric} DESC", limit=500)
    return rows, tops


async def matrix(s, ch, f: Filters, rows_dim: str, cols_dim: str, metric: str, top: int) -> dict:
    ctx = await context(s)
    src = choose(f)
    _check_dims(src, [rows_dim, cols_dim])
    rows, _ = await _folded(ch, ctx, src, f, [rows_dim, cols_dim], metric, top, ["bytes", "packets", "flows", "conversations"])
    hosts = Sql(ctx, src).t["ips"]
    cells, rtot, ctot = [], {}, {}
    for r in rows:
        a, b = str(r["d0"]), str(r["d1"])
        v = _num(r, metric)
        rtot[a] = rtot.get(a, 0) + v
        ctot[b] = ctot.get(b, 0) + v
        cells.append({"row": a, "col": b, "bytes": _num(r, "bytes"), "packets": _num(r, "packets"), "flows": _num(r, "flows"),
                      "conversations": _num(r, "conversations") if hosts else None})

    def axis(dim, tot):
        keys = sorted(tot, key=lambda k: (k == OTHER, -tot[k]))
        return [{"key": k, "label": _label(dim, k), "total": tot[k], "filter": _filter(ctx, dim, k)} for k in keys]
    return {**_meta(f, src), "rows_dim": rows_dim, "cols_dim": cols_dim, "metric": metric, "rows": axis(rows_dim, rtot),
            "cols": axis(cols_dim, ctot), "cells": cells, "total": sum(rtot.values()),
            "notes": [f"Values beyond the top {top} of each axis are folded into '{OTHER}', so the cells add up to the window's total."]}


async def sankey(s, ch, f: Filters, path: list[str], metric: str, top: int) -> dict:
    """Nodes per column (one column per dimension in `path`) and links between adjacent columns, all summed from one
    grouping by the whole path: every column carries the same total, so no traffic is counted twice."""
    if not 2 <= len(path) <= 4:
        raise ValueError("a Sankey path has 2 to 4 dimensions")
    ctx = await context(s)
    src = choose(f)
    _check_dims(src, path)
    rows, _ = await _folded(ch, ctx, src, f, path, metric, top, [metric])
    nodes: dict[str, dict] = {}
    links: dict[tuple[str, str], int] = {}
    total = 0
    for r in rows:
        v = _num(r, metric)
        total += v
        ids = [f"{i}|{r[f'd{i}']}" for i in range(len(path))]
        for i, nid in enumerate(ids):
            n = nodes.setdefault(nid, {"id": nid, "column": i, "dim": path[i], "key": str(r[f"d{i}"]),
                                       "label": _label(path[i], str(r[f"d{i}"])), "filter": _filter(ctx, path[i], str(r[f"d{i}"])), "value": 0})
            n["value"] += v
        for a, b in zip(ids, ids[1:]):
            links[(a, b)] = links.get((a, b), 0) + v
    return {**_meta(f, src), "path": path, "labels": [DIMS[d] for d in path], "metric": metric, "total": total,
            "nodes": sorted(nodes.values(), key=lambda n: (n["column"], -n["value"])),
            "links": [{"source": a, "target": b, "value": v} for (a, b), v in sorted(links.items(), key=lambda x: -x[1]) if v > 0],
            "notes": [f"Each column shows its top {top} values; the rest is '{OTHER}'. Every column adds up to the same total."]}
