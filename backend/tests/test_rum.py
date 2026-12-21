"""Sentinel RUM: sanitisation and privacy, ingestion validation (origin, keys, limits, sampling, Do Not Track), per-row
retention, analytics on a real (embedded) ClickHouse, error grouping and source maps, application isolation, key
rotation, and the standalone alert product. All browser data here is synthetic test data."""
import json
import time
from datetime import datetime, timedelta, timezone

import pytest
import pytest_asyncio
from sqlalchemy import select

from app.alerts.engine import run_rules
from app.db.models import Alert, AlertRule, RumErrorGroup, User
from app.api.rum_ingest import bucket, fnv1a, sampled
from app.rum import ingest as I
from app.rum import model as M
from app.rum.analytics import fill
from app.rum.sanitize import clean_url, fingerprint, group_path, origin_allowed, valid_origin_pattern
from app.rum.sourcemap import SourceMap, symbolicate
from app.rum.ua import parse as parse_ua
from app.security import hash_password

from .test_api import PW, api, login  # noqa: F401
from .test_iac import As

ORIGIN = "https://shop.example.com"
CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
IPHONE = ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 "
          "Mobile/15E148 Safari/604.1")


# ------------------------------------------------------------------ pure functions
def test_vital_ratings_follow_web_dev_thresholds():
    assert M.rating("LCP", 2500) == "good" and M.rating("LCP", 2501) == "needs-improvement" and M.rating("LCP", 4001) == "poor"
    assert M.rating("INP", 200) == "good" and M.rating("INP", 500) == "needs-improvement" and M.rating("INP", 501) == "poor"
    assert M.rating("CLS", 0.1) == "good" and M.rating("CLS", 0.25) == "needs-improvement" and M.rating("CLS", 0.3) == "poor"
    assert M.rating("FCP", 1800) == "good" and M.rating("TTFB", 1801) == "poor"
    assert M.rating("LOAD", 99999) == ""        # no official rating
    assert M.experience_score({"LCP": {"good": 3, "poor": 1}, "CLS": {"needs-improvement": 2}}) == round(100 * (0.75 + 0.5) / 2, 1)
    assert M.experience_score({}) is None


def test_url_sanitisation_and_grouping():
    priv = M.PRIVACY_DEFAULTS
    host, path = clean_url("https://user:pw@Shop.Example.com/orders/12345?token=abc&utm=x#frag", priv)
    assert host == "shop.example.com" and path == "/orders/12345"               # query, fragment and credentials gone
    assert clean_url("/u/jane.doe@example.com/profile", priv)[1] == "/u/:email/profile"
    host, path = clean_url("/search?q=secret&page=2", {**priv, "keep_query_keys": ["page"]})
    assert path == "/search?page=2"
    assert clean_url("/search?q=secret", {**priv, "strip_query": False})[1] == "/search?q=:v"   # keys only, never values
    assert clean_url("/acct/9876-5432", {**priv, "redact_patterns": [r"\d{4}-\d{4}"]})[1] == "/acct/:redacted"
    assert group_path("/orders/12345/items/550e8400-e29b-41d4-a716-446655440000") == "/orders/:id/items/:id"
    assert group_path("/reset/eyJhbGciOiJIUzI1NiJ9abcdefghijkl") == "/reset/:token"
    assert group_path("/products/blue-shirt") == "/products/blue-shirt"
    assert group_path("/orders/77", [{"pattern": "/orders/*", "name": "Order detail"}]) == "Order detail"


def test_origin_matching():
    allowed = ["https://shop.example.com", "https://*.example.org", "http://localhost:5173"]
    assert origin_allowed("https://shop.example.com", allowed)
    assert origin_allowed("https://shop.example.com/", allowed)
    assert not origin_allowed("http://shop.example.com", allowed)              # scheme matters
    assert not origin_allowed("https://shop.example.com.evil.net", allowed)
    assert origin_allowed("https://a.b.example.org", allowed) and not origin_allowed("https://example.org", allowed)
    assert not origin_allowed("https://evilexample.org", allowed)
    assert origin_allowed("http://localhost:5173", allowed) and not origin_allowed("http://localhost:3000", allowed)
    assert not origin_allowed(None, allowed) and not origin_allowed("null", allowed) and not origin_allowed(ORIGIN, [])
    assert valid_origin_pattern("https://*.example.com") and not valid_origin_pattern("https://example.com/path")
    assert not valid_origin_pattern("ftp://example.com")


def test_error_fingerprint_is_stable_across_builds_and_values():
    a = fingerprint("error", "Cannot read properties of undefined (reading 'id') at 42",
                    "TypeError: x\n    at render (https://shop.example.com/assets/index-3f9a1c2b.js:1:2345)")
    b = fingerprint("error", "Cannot read properties of undefined (reading 'name') at 7",
                    "TypeError: x\n    at render (https://shop.example.com/assets/index-77aa00ff.js:1:2345)")
    c = fingerprint("error", "Network failure", "at f (https://shop.example.com/assets/index-3f9a1c2b.js:9:1)")
    assert a == b and a != c


def test_user_agent_classification():
    assert parse_ua(CHROME) == {"browser": "Chrome", "browser_version": "131", "os": "Windows", "device": "desktop", "bot": False}
    ios = parse_ua(IPHONE)
    assert (ios["browser"], ios["os"], ios["device"]) == ("Safari", "iOS", "mobile")
    edge = parse_ua(CHROME + " Edg/131.0.0.0")
    assert edge["browser"] == "Edge"
    assert parse_ua("Mozilla/5.0 (compatible; Googlebot/2.1)")["bot"]
    assert parse_ua("")["browser"] == "Unknown"


def test_sampling_hash_matches_the_sdk():
    assert fnv1a("") == 0x811C9DC5 and fnv1a("a") == 0xE40C292C          # published FNV-1a test vectors
    assert sampled("any", 1.0) and not sampled("any", 0.0)
    share = sum(sampled(f"s{i}", 0.25) for i in range(4000)) / 4000
    assert 0.22 < share < 0.28
    assert bucket("session-123") == 0x80396226   # the same vector is asserted by the SDK tests (rum-sdk/test/sampling.test.ts)


def _vlq(n: int) -> str:
    chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    v = (-n << 1) | 1 if n < 0 else n << 1
    out = ""
    while True:
        d = v & 31
        v >>= 5
        out += chars[d | (32 if v else 0)]
        if not v:
            return out


def _map() -> str:
    # generated line 1: column 0 -> src/cart.ts 10:4 "addItem"; column 120 -> src/cart.ts 42:2 "checkout"
    seg1 = "".join(_vlq(x) for x in (0, 0, 9, 4, 0))
    seg2 = "".join(_vlq(x) for x in (120, 0, 32, -2, 1))
    return json.dumps({"version": 3, "sources": ["src/cart.ts"], "names": ["addItem", "checkout"], "mappings": f"{seg1},{seg2}"})


def test_time_series_buckets_are_filled():
    t0 = datetime(2026, 12, 20, 10, 0, 30, tzinfo=timezone.utc)
    rows = [{"t": "2026-12-20 10:02:00", "views": 4, "lcp_p75": 1800.0}]
    out = fill(rows, t0, t0 + timedelta(minutes=5), 60, ("views",))
    assert [r["t"][-8:] for r in out] == ["10:00:00", "10:01:00", "10:02:00", "10:03:00", "10:04:00", "10:05:00"]
    assert [r["views"] for r in out] == [0, 0, 4, 0, 0, 0]
    assert [r["lcp_p75"] for r in out] == [None, None, 1800.0, None, None, None]   # a gap, not a measured zero
    assert fill([], t0, t0 + timedelta(minutes=1), 60, ("n",)) == [{"n": 0, "t": "2026-12-20 10:00:00"}, {"n": 0, "t": "2026-12-20 10:01:00"}]


def test_source_map_lookup_and_symbolication():
    sm = SourceMap(_map())
    assert sm.lookup(1, 1) == {"source": "src/cart.ts", "line": 10, "column": 5, "name": "addItem"}
    assert sm.lookup(1, 200) == {"source": "src/cart.ts", "line": 42, "column": 3, "name": "checkout"}
    assert sm.lookup(5, 1) is None
    frames = symbolicate("TypeError: boom\n    at checkout (https://shop.example.com/assets/app.js:1:150)", {"/assets/app.js": sm})
    assert frames[1]["original"]["name"] == "checkout" and frames[1]["original"]["line"] == 42
    with pytest.raises(ValueError):
        SourceMap('{"version": 2, "mappings": ""}')


# ------------------------------------------------------------------ API fixtures
@pytest_asyncio.fixture
async def rum(api, db, ch):  # noqa: F811
    ch.command("TRUNCATE TABLE rum_events")
    ch.command("TRUNCATE TABLE rum_ingest_stats")
    I.invalidate_cache()
    db.add_all([User(username="rumviewer", password_hash=hash_password(PW), role="analyst", products=["rum"]),
                User(username="rummanager", password_hash=hash_password(PW), role="analyst", products=["rum"]),
                User(username="rumother", password_hash=hash_password(PW), role="analyst", products=["rum"]),
                User(username="norum", password_hash=hash_password(PW), role="analyst", products=["grid", "nms"])])
    await db.commit()
    from app.alerts.engine import ensure_default_rules
    await ensure_default_rules(db, "rum")
    return api


async def _admin(api):  # noqa: F811
    return await As.login(api, "admin1")


async def _app(adm, **kw):
    body = {"name": kw.pop("name", "Shop"), "allowed_origins": [ORIGIN], "environments": ["production", "staging"], **kw}
    r = await adm.post("/api/rum/applications", json=body)
    assert r.status_code == 201, r.text
    return r.json()


def _now_ms(delta_s: float = 0) -> int:
    return int((time.time() + delta_s) * 1000)


def _batch(app, events, session="sess-1", **kw):
    return {"app": app["app_key"], "token": app["client_token"], "session": session, "env": "production", "release": "1.4.0",
            "sdk": "sentinel-rum-js/0.1.0", "events": events, **kw}


async def _send(api, body, origin=ORIGIN, ua=CHROME, ip="203.0.113.7", **headers):  # noqa: F811
    h = {"Content-Type": "text/plain", "User-Agent": ua, "X-Real-IP": ip, **headers}
    if origin:
        h["Origin"] = origin
    return await api.post("/api/rum/ingest", content=json.dumps(body), headers=h)


def _view(url="https://shop.example.com/orders/1001?email=a@b.c", view="v1", **kw):
    return {"t": "view", "ts": _now_ms(-60), "url": url, "view": view, "ref": "https://google.com/search?q=private", "nav": "navigate", **kw}


def _vital(name, value, url="https://shop.example.com/orders/1001", view="v1", **kw):
    return {"t": "vital", "ts": _now_ms(-50), "name": name, "value": value, "url": url, "view": view, **kw}


# ------------------------------------------------------------------ ingestion
async def test_ingest_validation_privacy_and_retention(rum, ch):
    adm = await _admin(rum)
    app = await _app(adm, retention_days=14)
    assert app["client_token"].startswith("rumc_") and app["app_key"].startswith("rum_")
    events = [_view(), _vital("LCP", 1800), _vital("CLS", 0.31), _vital("INP", 640), _vital("XYZ", 1),
              {"t": "request", "ts": _now_ms(-40), "url": "https://shop.example.com/orders/1001", "method": "POST",
               "target": "https://api.example.com/v1/orders/1001/pay?card=4111111111111111", "status": 502, "duration": 812},
              {"t": "error", "ts": _now_ms(-30), "url": "https://shop.example.com/orders/1001", "kind": "error",
               "message": "Cannot read properties of undefined (reading 'total')",
               "stack": "TypeError: x\n    at checkout (https://shop.example.com/assets/app.js:1:150)"},
              {"t": "error", "ts": _now_ms(-3 * 86400), "message": "too old"},       # outside the accepted time window
              {"t": "nonsense", "ts": _now_ms()}]
    r = await _send(rum, _batch(app, events))
    assert r.status_code == 202, r.text
    body = r.json()
    assert body["accepted"] == 6 and body["rejected"] == {"invalid_vital": 1, "bad_timestamp": 1, "unknown_type": 1}
    assert body["config"]["sample_rate"] == 1.0
    assert r.headers["access-control-allow-origin"] == ORIGIN
    rows = ch.query("SELECT type, page, page_group, referrer, endpoint, url_host, status, ok, browser, os, device, ttl_days, rating, name "
                    "FROM rum_events ORDER BY ts")
    assert len(rows) == 6 and {r["ttl_days"] for r in rows} == {14}
    view = next(r for r in rows if r["type"] == "view")
    assert view["page"] == "/orders/1001" and view["page_group"] == "/orders/:id" and view["referrer"] == "google.com/search"
    assert (view["browser"], view["os"], view["device"]) == ("Chrome", "Windows", "desktop")
    req = next(r for r in rows if r["type"] == "request")
    assert req["endpoint"] == "/v1/orders/:id/pay" and req["url_host"] == "api.example.com" and req["ok"] == 0
    assert "4111" not in json.dumps(rows)                                     # query values never stored
    assert next(r for r in rows if r["name"] == "CLS")["rating"] == "poor"
    cols = {c["name"] for c in ch.query("DESCRIBE TABLE rum_events")}
    assert not {"ip", "client_ip", "user_agent"} & cols                       # no address or raw user agent column
    ddl = ch.query("SHOW CREATE TABLE rum_events")[0]
    assert "ttl_days" in json.dumps(ddl)                                      # per-row retention
    stats = ch.query("SELECT sum(accepted) AS a, sum(rejected) AS r FROM rum_ingest_stats")[0]
    assert (stats["a"], stats["r"]) == (6, 3)
    by_reason = {r["reason"]: r["n"] for r in ch.query("SELECT reason, sum(rejected) AS n FROM rum_ingest_stats WHERE rejected > 0 GROUP BY reason")}
    assert by_reason == {"invalid_vital": 1, "bad_timestamp": 1, "unknown_type": 1}   # each refused event under its own reason
    assert ch.query("SELECT countIf(bytes > 0) AS b FROM rum_ingest_stats")[0]["b"] == 1  # still one batch


async def test_ingest_refusals(rum, monkeypatch):
    adm = await _admin(rum)
    app = await _app(adm)
    ok = _batch(app, [_view()])
    assert (await _send(rum, ok, origin="https://evil.example.net")).status_code == 403
    r = await _send(rum, ok, origin="https://evil.example.net")
    assert "access-control-allow-origin" not in r.headers                    # a refused origin cannot read the answer
    assert (await _send(rum, ok, origin=None)).status_code == 403
    assert (await _send(rum, {**ok, "token": "rumc_wrong"})).status_code == 401
    assert (await _send(rum, {**ok, "app": "rum_other"})).status_code == 401
    assert (await _send(rum, {**ok, "env": "qa"})).status_code == 422        # not one of the application's environments
    assert (await _send(rum, {**ok, "session": ""})).status_code == 422
    assert (await rum.post("/api/rum/ingest", content=b"{not json", headers={"Origin": ORIGIN})).status_code == 400
    big = _batch(app, [_view(url="https://shop.example.com/" + "x" * 400)] * 800)
    assert (await _send(rum, big)).status_code == 413                        # over 256 KB
    many = await _send(rum, _batch(app, [_view()] * 520))
    assert many.status_code == 202 and many.json()["rejected"]["too_many_events"] == 20
    bot = await _send(rum, ok, ua="Mozilla/5.0 (compatible; bingbot/2.0)")
    assert bot.status_code == 202 and bot.json()["reason"] == "bot"
    dnt = await _send(rum, ok, DNT="1")
    assert dnt.status_code == 202 and dnt.json()["reason"] == "do_not_track"
    gpc = await _send(rum, ok, **{"Sec-GPC": "1"})
    assert gpc.json()["reason"] == "do_not_track"
    monkeypatch.setattr(M, "RATE_PER_CLIENT_PER_MIN", 2)
    resps = [await _send(rum, ok, ip="198.51.100.99") for _ in range(3)]
    assert [r.status_code for r in resps] == [202, 202, 429] and resps[2].headers["retry-after"] == "60"
    bad_len = await rum.post("/api/rum/ingest", content=b"{}", headers={"Origin": ORIGIN, "Content-Length": "abc"})
    assert bad_len.status_code in (400, 422)                                  # never a server error
    pre = await rum.options("/api/rum/ingest", headers={"Origin": ORIGIN, "Access-Control-Request-Method": "POST"})
    assert pre.status_code == 204 and pre.headers["access-control-allow-methods"] == "POST"


async def test_sampling_disable_and_key_rotation(rum, ch):
    adm = await _admin(rum)
    app = await _app(adm)
    await adm.put(f"/api/rum/applications/{app['id']}", json={"sample_rate": 0.0})
    r = await _send(rum, _batch(app, [_view()]))
    assert r.status_code == 202 and r.json()["reason"] == "sampled_out"
    await adm.put(f"/api/rum/applications/{app['id']}", json={"sample_rate": 1.0, "enabled": False})
    assert (await _send(rum, _batch(app, [_view()]))).status_code == 403
    await adm.put(f"/api/rum/applications/{app['id']}", json={"enabled": True})
    keys = (await adm.get(f"/api/rum/applications/{app['id']}/keys")).json()
    assert len(keys) == 1 and "key_hash" not in keys[0] and "client_token" not in keys[0]
    rot = (await adm.post(f"/api/rum/applications/{app['id']}/keys/{keys[0]['id']}/rotate?grace_hours=1")).json()
    new = {**app, "client_token": rot["client_token"]}
    assert (await _send(rum, _batch(new, [_view()]))).status_code == 202
    assert (await _send(rum, _batch(app, [_view()]))).status_code == 202     # old key works during the grace period
    assert (await adm.delete(f"/api/rum/applications/{app['id']}/keys/{keys[0]['id']}")).status_code == 200
    assert (await _send(rum, _batch(app, [_view()]))).status_code == 401     # revoked now
    assert (await _send(rum, _batch(new, [_view()]))).status_code == 202


async def test_application_validation(rum):
    adm = await _admin(rum)
    bad = await adm.post("/api/rum/applications", json={"name": "X", "allowed_origins": ["https://a.com/path"]})
    assert bad.status_code == 422
    assert (await adm.post("/api/rum/applications", json={"name": "X", "privacy": {"redact_patterns": ["("]}})).status_code == 422
    assert (await adm.post("/api/rum/applications", json={"name": "X", "thresholds": {"rum_lcp_poor": {"nope": 1}}})).status_code == 422
    assert (await adm.post("/api/rum/applications", json={"name": "X", "retention_days": 1000})).status_code == 422
    await _app(adm, name="Dup")
    assert (await adm.post("/api/rum/applications", json={"name": "Dup"})).status_code == 409
    snip = (await adm.get(f"/api/rum/applications/{(await _app(adm, name='Snip'))['id']}/snippet")).json()
    assert "initSentinelRUM" in snip["npm"] and snip["endpoint"].endswith("/api/rum/ingest")


# ------------------------------------------------------------------ isolation
async def test_product_boundary_and_application_isolation(rum, db):
    adm = await _admin(rum)
    shop = await _app(adm, name="Shop")
    blog = await _app(adm, name="Blog")
    ids = {u.username: u.id for u in (await db.execute(select(User))).scalars()}
    await adm.put(f"/api/rum/applications/{shop['id']}/members", json={"user_id": ids["rumviewer"], "role": "viewer"})
    await adm.put(f"/api/rum/applications/{shop['id']}/members", json={"user_id": ids["rummanager"], "role": "manager"})
    norum = await As.login(rum, "norum")
    assert (await norum.get("/api/rum/applications")).status_code == 403       # no Sentinel RUM product
    viewer = await As.login(rum, "rumviewer")
    assert [a["name"] for a in (await viewer.get("/api/rum/applications")).json()] == ["Shop"]
    assert (await viewer.get(f"/api/rum/applications/{blog['id']}")).status_code == 404
    assert (await viewer.get(f"/api/rum/applications/{blog['id']}/overview")).status_code == 404
    assert (await viewer.get(f"/api/rum/applications/{shop['id']}/overview")).status_code == 200
    assert (await viewer.put(f"/api/rum/applications/{shop['id']}", json={"sample_rate": 0.5})).status_code == 403
    assert (await viewer.get(f"/api/rum/applications/{shop['id']}/keys")).status_code == 403
    assert (await viewer.post("/api/rum/applications", json={"name": "Mine"})).status_code == 403
    mgr = await As.login(rum, "rummanager")
    assert (await mgr.put(f"/api/rum/applications/{shop['id']}", json={"sample_rate": 0.5})).json()["sample_rate"] == 0.5
    assert (await mgr.get(f"/api/rum/applications/{shop['id']}/members")).status_code == 403   # membership: administrators
    other = await As.login(rum, "rumother")
    assert (await other.get("/api/rum/applications")).json() == []
    assert (await other.get("/api/rum/summary")).json() == {"applications": []}


# ------------------------------------------------------------------ analytics
async def _traffic(rum, app):  # noqa: F811
    """Two sessions: a desktop Chrome checkout with a failing API call and an error, and an iPhone browse."""
    s1 = [_view(url="https://shop.example.com/", view="a1"), _vital("LCP", 1900, url="https://shop.example.com/", view="a1"),
          _view(url="https://shop.example.com/orders/1001", view="a2"), _vital("LCP", 3100, view="a2"), _vital("INP", 180, view="a2"),
          _vital("CLS", 0.02, view="a2"), _vital("LOAD", 2400, view="a2"),
          {"t": "request", "ts": _now_ms(-45), "url": "https://shop.example.com/orders/1001", "method": "GET",
           "target": "/api/orders/1001", "status": 200, "duration": 140, "view": "a2"},
          {"t": "request", "ts": _now_ms(-44), "url": "https://shop.example.com/orders/1001", "method": "POST",
           "target": "/api/orders/1001/pay", "status": 503, "duration": 2900, "view": "a2"},
          {"t": "resource", "ts": _now_ms(-43), "url": "https://shop.example.com/orders/1001", "name": "script",
           "src": "https://cdn.example.com/assets/app.js", "duration": 320, "size": 180000},
          {"t": "error", "ts": _now_ms(-42), "url": "https://shop.example.com/orders/1001", "kind": "error", "view": "a2",
           "message": "Cannot read properties of undefined (reading 'total')",
           "stack": "TypeError: x\n    at checkout (https://shop.example.com/assets/app.js:1:150)"},
          {"t": "action", "ts": _now_ms(-41), "url": "https://shop.example.com/orders/1001", "name": "rage_click", "target": "button#pay"}]
    s2 = [_view(url="https://shop.example.com/", view="b1"), _vital("LCP", 5200, url="https://shop.example.com/", view="b1"),
          _vital("CLS", 0.3, url="https://shop.example.com/", view="b1")]
    assert (await _send(rum, _batch(app, s1, session="sess-desktop"))).status_code == 202
    assert (await _send(rum, _batch(app, s2, session="sess-phone", release="1.5.0"), ua=IPHONE)).status_code == 202


async def test_analytics_endpoints(rum):
    adm = await _admin(rum)
    app = await _app(adm)
    base = f"/api/rum/applications/{app['id']}"
    empty = (await adm.get(f"{base}/overview")).json()
    assert empty["views"] == 0 and empty["experience_score"] is None and empty["last_event"] is None   # no invented data
    await _traffic(rum, app)
    o = (await adm.get(f"{base}/overview?range=1h")).json()
    assert (o["views"], o["sessions"], o["errors"], o["requests"], o["failed_requests"]) == (3, 2, 1, 2, 1)
    assert o["api_error_pct"] == 50.0 and o["error_session_pct"] == 50.0
    assert o["vitals"]["LCP"]["samples"] == 3 and set(o["vitals"]["LCP"]) >= {"p50", "p75", "p90", "p95", "p99", "rating"}
    assert o["vitals"]["LCP"]["distribution"] == {"good": 1, "needs-improvement": 1, "poor": 1}
    assert 0 < o["experience_score"] < 100 and o["series"]
    lcp = (await adm.get(f"{base}/vitals/lcp?range=1h")).json()
    assert lcp["thresholds"] == {"good": 2500, "poor": 4000} and {p["page"] for p in lcp["pages"]} == {"/", "/orders/:id"}
    assert (await adm.get(f"{base}/vitals/bogus")).status_code == 404
    pages = (await adm.get(f"{base}/pages?range=1h")).json()
    assert pages[0]["page"] == "/" and pages[0]["views"] == 2
    api_ = (await adm.get(f"{base}/api?range=1h")).json()
    pay = next(e for e in api_["endpoints"] if e["endpoint"] == "/api/orders/:id/pay")
    assert pay["failed"] == 1 and pay["error_pct"] == 100.0
    res = (await adm.get(f"{base}/resources?range=1h")).json()
    assert res["kinds"][0]["kind"] == "script" and res["slowest"][0]["host"] == "cdn.example.com"
    sess = (await adm.get(f"{base}/sessions?range=1h")).json()
    assert {s["session_id"] for s in sess} == {"sess-desktop", "sess-phone"}
    assert [s["session_id"] for s in (await adm.get(f"{base}/sessions?range=1h&with_errors=true")).json()] == ["sess-desktop"]
    tl = (await adm.get(f"{base}/sessions/sess-desktop")).json()
    assert len(tl["events"]) == 12 and tl["events"][0]["type"] == "view"
    assert (await adm.get(f"{base}/sessions/nope")).status_code == 404
    by = (await adm.get(f"{base}/breakdown?dimension=device&metric=lcp&range=1h")).json()
    assert {r["k"] for r in by} == {"desktop", "mobile"}
    filt = (await adm.get(f"{base}/overview?range=1h&device=mobile")).json()
    assert filt["views"] == 1 and filt["sessions"] == 1
    cmp = (await adm.get(f"{base}/compare?by=release&a=1.4.0&b=1.5.0&range=1h")).json()
    assert cmp["results"]["1.4.0"]["views"] == 2 and cmp["results"]["1.5.0"]["views"] == 1
    period = (await adm.get(f"{base}/compare?range=1h")).json()
    assert period["previous"]["views"] == 0 and period["current"]["views"] == 3
    ux = (await adm.get(f"{base}/ux?range=1h")).json()
    assert {"src": "/", "dst": "/orders/:id", "n": 1} in ux["flows"]
    assert ux["frustration"][0]["name"] == "rage_click"
    live = (await adm.get(f"{base}/live")).json()
    assert live["active_sessions"] == 2
    ing = (await adm.get(f"{base}/ingestion?range=1h")).json()
    assert ing["accepted"] == 15 and ing["sdk_versions"][0]["sdk"] == "sentinel-rum-js/0.1.0"
    fac = (await adm.get(f"{base}/facets?range=1h")).json()
    assert set(fac["release"]) == {"1.4.0", "1.5.0"} and "iOS" in fac["os"]
    summ = (await adm.get("/api/rum/summary?range=1h")).json()["applications"][0]
    assert summ["views"] == 3 and summ["ratings"]["LCP"] in ("good", "needs-improvement", "poor")


async def test_error_groups_and_source_maps(rum, db):
    adm = await _admin(rum)
    app = await _app(adm)
    base = f"/api/rum/applications/{app['id']}"
    err = {"t": "error", "ts": _now_ms(-20), "url": "https://shop.example.com/cart", "kind": "error",
           "message": "Cannot read properties of undefined (reading 'qty') 3",
           "stack": "TypeError: x\n    at checkout (https://shop.example.com/assets/app.js:1:150)"}
    await _send(rum, _batch(app, [err, {**err, "message": "Cannot read properties of undefined (reading 'qty') 9"}]))
    groups = (await adm.get(f"{base}/errors?range=1h")).json()
    assert groups["total_errors"] == 2 and len(groups["groups"]) == 1 and groups["groups"][0]["events"] == 2
    gid = groups["groups"][0]["id"]
    d = (await adm.get(f"{base}/errors/{gid}?range=1h")).json()
    assert d["symbolicated"] is False and d["frames"][1]["file"] == "/assets/app.js"
    up = await adm.post(f"{base}/sourcemaps", json={"release": "1.4.0", "file_url": "https://shop.example.com/assets/app.js", "map": _map()})
    assert up.status_code == 201 and up.json()["file_url"] == "/assets/app.js"
    assert (await adm.post(f"{base}/sourcemaps", json={"release": "1.4.0", "file_url": "/x.js", "map": "{}"})).status_code == 422
    d = (await adm.get(f"{base}/errors/{gid}?range=1h")).json()
    assert d["symbolicated"] and d["frames"][1]["original"] == {"source": "src/cart.ts", "line": 42, "column": 3, "name": "checkout"}
    assert (await adm.patch(f"{base}/errors/{gid}", json={"status": "resolved"})).json()["status"] == "resolved"
    await _send(rum, _batch(app, [err]))                                       # happens again: reopened as a regression
    g = await db.get(RumErrorGroup, gid)
    await db.refresh(g)
    assert g.status == "open" and g.count == 3
    # the error class names the group, and two classes with the same message are two groups
    typed = {**err, "name": "TypeError"}
    await _send(rum, _batch(app, [typed, {**typed, "name": "RangeError"}, {**typed, "name": "bad name; DROP"}]))
    kinds = sorted(x["kind"] for x in (await adm.get(f"{base}/errors?range=1h")).json()["groups"])
    assert kinds == ["RangeError", "TypeError", "error"]                       # an invalid class name falls back to the kind


# ------------------------------------------------------------------ alerts
async def test_standalone_alert_product(rum, db, ch):
    adm = await _admin(rum)
    shop = await _app(adm, name="Shop")
    calm = await _app(adm, name="Calm", thresholds={"rum_lcp_poor": {"threshold": 9000}})
    poor = [_vital("LCP", 5000 + i, view=f"v{i}") for i in range(30)]
    await _send(rum, _batch(shop, poor))
    await _send(rum, _batch(calm, poor))
    now = datetime.now(timezone.utc)
    combined = await run_rules(ch, db, now=now)                               # the combined pass never runs RUM rules
    assert not any(k.startswith("rum_") for k in combined)
    res = await run_rules(ch, db, now=now, product="rum")
    assert res["rum_lcp_poor"]["created"] == 1                                 # Calm's own threshold (9 s) is not crossed
    a = (await db.execute(select(Alert).where(Alert.rule_key == "rum_lcp_poor"))).scalar_one()
    assert a.group_key == f"app:{shop['id']}|production" and a.evidence["application"] == "Shop" and "LCP" in a.explanation
    ids = {u.username: u.id for u in (await db.execute(select(User))).scalars()}
    await adm.put(f"/api/rum/applications/{calm['id']}/members", json={"user_id": ids["rumother"], "role": "viewer"})
    await adm.put(f"/api/rum/applications/{shop['id']}/members", json={"user_id": ids["rumviewer"], "role": "viewer"})
    viewer, other, norum = await As.login(rum, "rumviewer"), await As.login(rum, "rumother"), await As.login(rum, "norum")
    assert [x["id"] for x in (await viewer.get("/api/alerts", params={"product": "rum"})).json()["items"]] == [a.id]
    assert (await other.get("/api/alerts", params={"product": "rum"})).json()["items"] == []
    assert (await other.get(f"/api/alerts/{a.id}")).status_code == 404       # not a member of Shop
    assert (await norum.get(f"/api/alerts/{a.id}")).status_code == 404       # no Sentinel RUM
    assert all(not x["rule_key"].startswith("rum_") for x in (await norum.get("/api/alerts")).json()["items"])
    assert (await viewer.get(f"/api/alerts/{a.id}")).status_code == 200
    assert [x["id"] for x in (await viewer.get("/api/rum/alerts")).json()] == [a.id]
    corr = (await viewer.get(f"/api/rum/applications/{shop['id']}/correlation")).json()
    assert corr["rum_alerts"][0]["id"] == a.id and corr["other_products"] == []
    db.add(Alert(rule_key="port_scan", name="Port scan", severity="high", status="new", group_key="198.51.100.7",
                 first_seen=now, last_seen=now))                              # a Grid alert in the same period
    await db.commit()
    corr = (await adm.get(f"/api/rum/applications/{shop['id']}/correlation")).json()
    assert [(x["product"], x["rule_key"]) for x in corr["other_products"]] == [("grid", "port_scan")]
    assert corr["other_products"][0]["link"].startswith("/alerts?id=")
    assert (await viewer.get(f"/api/rum/applications/{shop['id']}/correlation")).json()["other_products"] == []   # no Grid access
    # the condition clears (no samples in the window any more): the alert resolves itself
    later = now + timedelta(hours=2)
    await run_rules(ch, db, now=later, product="rum")
    await db.refresh(a)
    assert a.status == "resolved"
    rule = (await db.execute(select(AlertRule).where(AlertRule.key == "rum_api_error_rate"))).scalar_one()
    assert rule.params["threshold_pct"] == 5.0


async def test_api_error_and_js_spike_rules(rum, db, ch):
    adm = await _admin(rum)
    app = await _app(adm)
    reqs = [{"t": "request", "ts": _now_ms(-30), "url": "https://shop.example.com/", "method": "GET", "target": "/api/cart",
             "status": 500 if i % 4 == 0 else 200, "duration": 100} for i in range(60)]
    errs = [{"t": "error", "ts": _now_ms(-20), "url": "https://shop.example.com/", "message": f"boom {i}", "stack": ""} for i in range(25)]
    await _send(rum, _batch(app, reqs + errs))
    res = await run_rules(ch, db, product="rum")
    assert res["rum_api_error_rate"]["created"] == 1 and res["rum_js_error_spike"]["created"] == 1
    a = (await db.execute(select(Alert).where(Alert.rule_key == "rum_api_error_rate"))).scalar_one()
    assert a.evidence["error_rate_pct"] == 25.0 and a.evidence["top_endpoints"][0]["endpoint"] == "/api/cart"


async def test_delete_application(rum, ch):
    adm = await _admin(rum)
    app = await _app(adm)
    await _send(rum, _batch(app, [_view()]))
    r = await adm.delete(f"/api/rum/applications/{app['id']}?purge=true")
    assert r.status_code == 200
    assert (await adm.get(f"/api/rum/applications/{app['id']}")).status_code == 404
    assert (await _send(rum, _batch(app, [_view()]))).status_code == 401
