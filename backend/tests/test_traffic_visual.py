"""Visualisation read models (app/traffic/visual.py) checked against the records they aggregate: totals equal the
Overview's, Sankey columns carry the same total (no double counting), the matrix folds the tail into 'Other' without
losing traffic, the previous period is aligned to the current buckets, and the hour-of-day profile averages per hour."""
from datetime import datetime, timedelta, timezone

import pytest

from app.traffic import analytics as A
from app.traffic import visual as V
from app.traffic.query import Filters

from .test_api import api  # noqa: F401  (fixture)
from .test_traffic import BASIC, row, seed, tch  # noqa: F401  (fixture)


async def test_series_totals_rates_and_direction(db, tch):  # noqa: F811
    await seed(db, tch, BASIC)
    f = Filters(range="1h")
    out = await V.series(db, tch, f, compare=False)
    pts = out["points"]
    total = sum(r["bytes"] for r in BASIC)
    assert sum(p["bytes"] for p in pts) == total == (await A.overview(db, tch, f))["kpis"]["bytes"]
    assert sum(p["packets"] for p in pts) == sum(r["packets"] for r in BASIC)
    assert out["bucket_seconds"] == 60 and 60 <= len(pts) <= 62                # zero-filled minute grid over the hour
    busy = max(pts, key=lambda p: p["bytes"])
    assert busy["bps"] == round(busy["bytes"] * 8 / busy["seconds"], 1) and busy["pps"] == round(busy["packets"] / busy["seconds"], 2)
    assert busy["sources"] == 6 and busy["conversations"] == 7
    # direction split adds up to throughput: outbound 8200 B, inbound 700 B, internal 29400 B in the same minute
    assert round(busy["outbound_bps"] * busy["seconds"] / 8) == 8200 and round(busy["inbound_bps"] * busy["seconds"] / 8) == 700
    assert round(busy["internal_bps"] * busy["seconds"] / 8) == 29400
    assert "previous" not in out


async def test_series_previous_period_is_aligned(db, tch):  # noqa: F811
    now = datetime.now(timezone.utc).replace(microsecond=0)
    old = row("10.1.1.10", "10.2.2.2", 40000, 443, b=5000, ts=now - timedelta(hours=1, minutes=10))   # 10 min into the previous hour
    cur = row("10.1.1.10", "10.2.2.2", 40000, 443, b=700, ts=now - timedelta(minutes=10))
    await seed(db, tch, [old, cur])
    out = await V.series(db, tch, Filters(range="1h"), compare=True)
    prev = out["previous"]
    assert prev["complete"] and sum(p["bytes"] for p in prev["points"]) == 5000
    p_hit = next(p for p in prev["points"] if p["bytes"])
    c_hit = next(p for p in out["points"] if p["bytes"])
    assert p_hit["t"] == c_hit["t"]                                              # shifted onto the current bucket


async def test_heatmap_hourly_average_in_viewer_time_zone(db, tch):  # noqa: F811
    now = datetime.now(timezone.utc).replace(minute=30, second=0, microsecond=0) - timedelta(hours=2)
    await seed(db, tch, [row("10.1.1.10", "10.2.2.2", 40000, 443, b=3600, ts=now)])
    out = await V.heatmap(db, tch, Filters(range="24h"), "bytes", "Asia/Tokyo")
    (cell,) = out["cells"]
    lt = now.astimezone(V.ZoneInfo("Asia/Tokyo"))
    assert (cell["dow"], cell["hour"]) == (lt.isoweekday(), lt.hour) and cell["total"] == 3600
    assert cell["hours"] >= 1 and cell["avg"] == round(3600 / cell["hours"], 1)
    assert not any("half-hour" in n for n in out["notes"])
    # 24 h reads hourly rollups (UTC hours): in a half-hour zone the rollup hour is attributed to the local hour it starts in
    ist = await V.heatmap(db, tch, Filters(range="24h"), "bytes", "Asia/Kolkata")
    (cell,) = ist["cells"]
    start = now.replace(minute=0).astimezone(V.ZoneInfo("Asia/Kolkata"))
    assert (cell["dow"], cell["hour"]) == (start.isoweekday(), start.hour)
    assert any("half-hour" in n for n in ist["notes"])
    with pytest.raises(ValueError):
        await V.heatmap(db, tch, Filters(range="24h"), "bytes", "Mars/Olympus")


async def test_sankey_columns_share_one_total(db, tch):  # noqa: F811
    await seed(db, tch, BASIC)
    f = Filters(range="1h")
    sk = await V.sankey(db, tch, f, ["src_host", "direction", "app"], "bytes", 3)
    total = sum(r["bytes"] for r in BASIC)
    assert sk["total"] == total
    for col in range(3):
        assert sum(n["value"] for n in sk["nodes"] if n["column"] == col) == total
    for a, b in ((0, 1), (1, 2)):
        assert sum(link["value"] for link in sk["links"] if link["source"].startswith(f"{a}|") and link["target"].startswith(f"{b}|")) == total
    src_nodes = [n for n in sk["nodes"] if n["column"] == 0]
    assert len(src_nodes) == 4 and any(n["key"] == "Other" and n["filter"] is None for n in src_nodes)   # top 3 + Other
    top = next(n for n in src_nodes if n["key"] == "10.2.2.2")
    assert top["filter"] == {"src": "10.2.2.2"} and top["value"] == 20000
    with pytest.raises(ValueError):
        await V.sankey(db, tch, f, ["app"], "bytes", 3)
    with pytest.raises(ValueError):
        await V.sankey(db, tch, f, ["app", "nonsense"], "bytes", 3)


async def test_matrix_folds_tail_without_losing_traffic(db, tch):  # noqa: F811
    await seed(db, tch, BASIC)
    mx = await V.matrix(db, tch, Filters(range="1h"), "src_host", "dst_host", "bytes", 2)
    total = sum(r["bytes"] for r in BASIC)
    assert mx["total"] == total == sum(c["bytes"] for c in mx["cells"])
    assert [r["key"] for r in mx["rows"]][-1] == "Other" and len(mx["rows"]) == 3
    cell = next(c for c in mx["cells"] if c["row"] == "10.2.2.2" and c["col"] == "10.1.1.12")
    assert (cell["bytes"], cell["packets"], cell["flows"], cell["conversations"]) == (20000, 10, 1, 1)
    proto = await V.matrix(db, tch, Filters(range="1h"), "proto", "direction", "flows", 5)
    assert {r["label"] for r in proto["rows"]} == {"TCP", "UDP"} and sum(c["flows"] for c in proto["cells"]) == len(BASIC)


async def test_visual_api_routes(api, db, tch):  # noqa: F811
    from .test_iac import As
    await seed(db, tch, BASIC)
    N = await As.login(api, "analyst1")
    assert (await N.get("/api/nms/traffic/series", params={"range": "1h", "compare": "true"})).json()["previous"]["points"]
    assert (await N.get("/api/nms/traffic/heatmap", params={"range": "24h", "tz": "UTC"})).status_code == 200
    assert (await N.get("/api/nms/traffic/heatmap", params={"tz": "Not/AZone"})).status_code in (400, 422)
    assert (await N.get("/api/nms/traffic/matrix", params={"rows": "app", "cols": "direction"})).json()["cells"]
    assert (await N.get("/api/nms/traffic/matrix", params={"rows": "evil"})).status_code == 422
    assert (await N.get("/api/nms/traffic/sankey", params={"path": "src_net,dst_net,app"})).json()["total"] == sum(r["bytes"] for r in BASIC)
    assert (await N.get("/api/nms/traffic/sankey", params={"path": "app,drop table"})).status_code in (400, 422)
