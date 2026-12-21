"""Sentinel RUM ingestion: validate a browser batch, derive what the browser must not be trusted with (application,
client geography, user agent family), sanitise URLs, group errors, and write rows to ClickHouse.

Wire format: docs/RUM_API_REFERENCE.md ("Ingestion"). Every event is checked on its own: an invalid event is counted
as rejected and the rest of the batch is kept.
"""
from __future__ import annotations

import hashlib
import json
import logging
import math
import re
import time
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from ..db.models import RumApplication, RumErrorGroup, RumKey
from . import model as M
from .sanitize import anonymize_ip, clean_url, fingerprint, group_path, hash_token, origin_allowed, top_frame
from .ua import parse as parse_ua

log = logging.getLogger("rum")

COLUMNS = ["ts", "app_id", "env", "release", "session_id", "view_id", "user_hash", "type", "page", "page_group", "referrer",
           "name", "value", "rating", "nav_type", "method", "url_host", "endpoint", "status", "ok", "size", "message",
           "fingerprint", "stack", "browser", "browser_version", "os", "device", "country", "region", "conn", "attrs",
           "ttl_days"]
STAT_COLUMNS = ["ts", "app_id", "accepted", "rejected", "reason", "bytes", "sdk"]


class Reject(Exception):
    """The whole batch is refused (HTTP status, reason)."""
    def __init__(self, status: int, reason: str):
        super().__init__(reason)
        self.status, self.reason = status, reason


@dataclass
class AppConf:
    id: int
    app_key: str
    enabled: bool
    environments: list
    allowed_origins: list
    sample_rate: float
    error_sample_rate: float
    privacy: dict
    retention_days: int
    url_groups: list
    key_id: int


_KEYS: dict[str, tuple[float, AppConf | None]] = {}
_KEY_TTL = 60.0          # a revoked or changed key stops working within this many seconds
_LAST_USED: dict[int, float] = {}


def invalidate_cache() -> None:
    _KEYS.clear()


async def resolve_app(s: AsyncSession, app_key: str, token: str) -> AppConf:
    h = hash_token(token)
    hit = _KEYS.get(h)
    now = time.monotonic()
    if hit and hit[0] > now:
        conf = hit[1]
    else:
        row = (await s.execute(select(RumKey, RumApplication).join(RumApplication, RumApplication.id == RumKey.app_id)
                               .where(RumKey.key_hash == h, or_(RumKey.revoked_at.is_(None),
                                                                RumKey.revoked_at > datetime.now(timezone.utc))))).first()
        conf = None
        if row:
            k, a = row
            conf = AppConf(a.id, a.app_key, a.enabled, list(a.environments or []), list(a.allowed_origins or []),
                           float(a.sample_rate), float(a.error_sample_rate), M.privacy_of(a), int(a.retention_days),
                           list(a.url_groups or []), k.id)
        if len(_KEYS) > 10_000:
            _KEYS.clear()
        _KEYS[h] = (now + _KEY_TTL, conf)
    if conf is None or conf.app_key != app_key:
        raise Reject(401, "unknown_key")
    return conf


async def touch_key(s: AsyncSession, key_id: int) -> None:
    """last_used_at, at most every 5 minutes per key and process."""
    now = time.monotonic()
    if now - _LAST_USED.get(key_id, 0) < 300:
        return
    _LAST_USED[key_id] = now
    k = await s.get(RumKey, key_id)
    if k:
        k.last_used_at = datetime.now(timezone.utc)


def _s(v, n: int) -> str:
    return v[:n] if isinstance(v, str) else ""


def _num(v, lo: float = 0, hi: float = 3_600_000) -> float | None:
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v):
        return None
    return float(v) if lo <= v <= hi else None


def _attrs(d) -> dict[str, str]:
    out: dict[str, str] = {}
    if isinstance(d, dict):
        for k, v in list(d.items())[: M.MAX_ATTRS]:
            if isinstance(k, str) and k and isinstance(v, (str, int, float, bool)):
                out[k[: M.FIELD_MAX["attr_key"]]] = str(v)[: M.FIELD_MAX["attr_value"]]
    return out


def locate(ip: str, privacy: dict) -> tuple[str, str]:
    """(country, region) at the application's precision. The address is never stored."""
    prec = privacy.get("geo_precision", "region")
    if prec == "none" or not ip:
        return "", ""
    addr = anonymize_ip(ip) if privacy.get("anonymize_ip", True) else ip
    try:
        from ..platform.geoip import get_geo
        g = get_geo()
        db = g.city or g.country
        if not db or not g._public(addr):
            return "", ""
        r = db.get(addr) or {}
    except (ValueError, TypeError):
        return "", ""
    country = ((r.get("country") or r.get("registered_country") or {}).get("names") or {}).get("en", "")
    region = ""
    if prec == "region":
        subs = r.get("subdivisions") or []
        region = ((subs[0] if subs else {}).get("names") or {}).get("en", "")
    return country[:64], region[:96]


_ERROR_CLASS = re.compile(r"[A-Za-z_$][\w$.]{0,31}")   # fits rum_error_groups.kind (32)


def build_rows(conf: AppConf, payload: dict, *, client_ip: str, user_agent: str, now: datetime) -> tuple[list[dict], dict[str, int]]:
    """Validated rows for rum_events, and rejected counts by reason."""
    rejected: dict[str, int] = defaultdict(int)
    events = payload.get("events")
    if not isinstance(events, list):
        raise Reject(422, "events_missing")
    if len(events) > M.MAX_EVENTS:
        rejected["too_many_events"] += len(events) - M.MAX_EVENTS
        events = events[: M.MAX_EVENTS]
    env = _s(payload.get("env"), 32) or "production"
    if conf.environments and env not in conf.environments:
        raise Reject(422, "unknown_environment")
    session = _s(payload.get("session"), M.FIELD_MAX["session"])
    if not session:
        raise Reject(422, "session_missing")
    ua = parse_ua(user_agent)
    if ua["bot"]:
        raise Reject(202, "bot")
    privacy = conf.privacy
    user = _s(payload.get("user"), M.FIELD_MAX["user"]) if privacy.get("collect_user_id") else ""
    if user:   # stored as a hash even when the SDK already hashed it
        user = hashlib.sha256(f"{conf.id}:{user}".encode()).hexdigest()[:32]
    country, region = locate(client_ip, privacy)
    base = {
        "app_id": conf.id, "env": env, "release": _s(payload.get("release"), M.FIELD_MAX["release"]),
        "session_id": session, "user_hash": user, "browser": ua["browser"], "browser_version": ua["browser_version"],
        "os": ua["os"], "device": ua["device"], "country": country, "region": region,
        "conn": _s(payload.get("conn"), 16), "ttl_days": max(M.RETENTION_MIN, min(M.RETENTION_MAX, conf.retention_days)),
    }
    gattrs = _attrs(payload.get("attrs"))
    lo, hi = now - timedelta(hours=24), now + timedelta(minutes=5)
    rows = []
    for e in events:
        if not isinstance(e, dict):
            rejected["invalid_event"] += 1
            continue
        t = e.get("t")
        if t not in M.EVENT_TYPES:
            rejected["unknown_type"] += 1
            continue
        tsv = _num(e.get("ts"), 0, 1e13)
        if tsv is None:
            rejected["bad_timestamp"] += 1
            continue
        ts = datetime.fromtimestamp(tsv / 1000, tz=timezone.utc)
        if not lo <= ts <= hi:
            rejected["bad_timestamp"] += 1
            continue
        _, page = clean_url(_s(e.get("url"), 4096), privacy, M.FIELD_MAX["page"])
        row = {**base, "ts": ts, "type": t, "view_id": _s(e.get("view"), M.FIELD_MAX["view"]), "page": page,
               "page_group": group_path(page.split("?")[0], conf.url_groups) if page else "", "referrer": "", "name": "",
               "value": 0.0, "rating": "", "nav_type": "", "method": "", "url_host": "", "endpoint": "", "status": 0, "ok": 1,
               "size": 0, "message": "", "fingerprint": "", "stack": "", "attrs": {**gattrs, **_attrs(e.get("attrs"))}}
        if t == "view":
            rh, rp = clean_url(_s(e.get("ref"), 4096), privacy, M.FIELD_MAX["referrer"])
            row["referrer"] = f"{rh}{rp}" if rh else rp
            row["nav_type"] = _s(e.get("nav"), 16)
            dur = _num(e.get("duration"))
            row["value"] = dur or 0.0
        elif t == "vital":
            name = _s(e.get("name"), 8).upper()
            v = _num(e.get("value"), 0, 100 if name == "CLS" else 600_000)
            if name not in M.METRICS or v is None:
                rejected["invalid_vital"] += 1
                continue
            row.update(name=name, value=round(v, 4), rating=M.rating(name, v))
        elif t == "error":
            kind = _s(e.get("kind"), 32) or "error"
            if kind not in ("error", "unhandledrejection", "resource", "console", "custom"):
                kind = "error"
            msg = _s(e.get("message"), M.FIELD_MAX["message"])
            stack = _s(e.get("stack"), M.FIELD_MAX["stack"])
            if kind == "resource":   # failed script / stylesheet / image: the URL is the message
                h, p = clean_url(_s(e.get("src") or msg, 4096), privacy, 400)
                msg = f"Failed to load {h}{p}" if h or p else (msg or "Failed to load resource")
            if not msg and not stack:
                rejected["empty_error"] += 1
                continue
            cls = _s(e.get("name"), 64)   # the error's class (TypeError, ChunkLoadError, ...) when the SDK knows it
            label = cls if cls and _ERROR_CLASS.fullmatch(cls) else kind
            row.update(name=label, message=msg, stack=stack, fingerprint=fingerprint(label, msg, stack))
        elif t == "resource":
            h, p = clean_url(_s(e.get("src") or e.get("target"), 4096), privacy, M.FIELD_MAX["endpoint"])
            d = _num(e.get("duration"))
            if d is None:
                rejected["invalid_resource"] += 1
                continue
            row.update(name=_s(e.get("name"), 16) or "other", url_host=h, endpoint=group_path(p.split("?")[0]) if p else "",
                       value=d, size=int(_num(e.get("size"), 0, 1e12) or 0), status=int(_num(e.get("status"), 0, 999) or 0))
        elif t == "request":
            h, p = clean_url(_s(e.get("target"), 4096), privacy, M.FIELD_MAX["endpoint"])
            d = _num(e.get("duration"))
            method = _s(e.get("method"), 8).upper() or "GET"
            if d is None or not p or method not in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
                rejected["invalid_request"] += 1
                continue
            status = int(_num(e.get("status"), 0, 999) or 0)
            err = _s(e.get("error"), 16)
            row.update(method=method, url_host=h, endpoint=group_path(p.split("?")[0], conf.url_groups), value=d,
                       status=status, ok=0 if (err or status == 0 or status >= 400) else 1, message=err,
                       size=int(_num(e.get("size"), 0, 1e12) or 0), name=_s(e.get("kind"), 8) or "fetch")
        elif t == "action":
            d = _num(e.get("duration"))
            row.update(name=_s(e.get("name"), M.FIELD_MAX["name"]) or "click", value=d or 0.0,
                       message=_s(e.get("target"), 128))   # a CSS-like selector, never element text
        elif t == "custom":
            name = _s(e.get("name"), M.FIELD_MAX["name"])
            if not name:
                rejected["invalid_custom"] += 1
                continue
            row.update(name=name, value=_num(e.get("value"), -1e12, 1e12) or 0.0)
        rows.append(row)
    return rows, dict(rejected)


async def record_error_groups(s: AsyncSession, app_id: int, rows: list[dict]) -> int:
    """Upsert error groups for the batch's error rows. Returns the number of groups touched."""
    by: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        if r["type"] == "error":
            by[r["fingerprint"]].append(r)
    for fp, items in by.items():
        last = max(items, key=lambda r: r["ts"])
        first = min(r["ts"] for r in items)
        for attempt in (1, 2):
            g = (await s.execute(select(RumErrorGroup).where(RumErrorGroup.app_id == app_id, RumErrorGroup.fingerprint == fp))).scalar_one_or_none()
            if g is None:
                g = RumErrorGroup(app_id=app_id, fingerprint=fp, kind=last["name"], message=last["message"][:1000],
                                  source=top_frame(last["stack"])[:512], first_seen=first, last_seen=last["ts"], count=0,
                                  sample_stack=last["stack"][:8000])
                s.add(g)
            g.count = (g.count or 0) + len(items)
            if last["ts"] > _aware(g.last_seen):
                g.last_seen = last["ts"]
            if last["release"]:
                g.last_release = last["release"]
            if g.status == "resolved":   # a resolved error that happens again is reopened (regression)
                g.status = "open"
            try:
                await s.flush()
                break
            except IntegrityError:      # another API process created the group concurrently: update it instead
                await s.rollback()
                if attempt == 2:
                    raise
    return len(by)


def _aware(d: datetime) -> datetime:
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def parse_body(raw: bytes) -> dict:
    if len(raw) > M.MAX_BODY_BYTES:
        raise Reject(413, "payload_too_large")
    try:
        d = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise Reject(400, "invalid_json") from None
    if not isinstance(d, dict):
        raise Reject(400, "invalid_json")
    return d


def check_origin(conf: AppConf, origin: str | None) -> None:
    if not origin_allowed(origin, conf.allowed_origins):
        raise Reject(403, "origin_not_allowed")
