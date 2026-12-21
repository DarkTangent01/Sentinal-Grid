"""Sentinel RUM browser ingestion: POST /api/rum/ingest (docs/RUM_API_REFERENCE.md "Ingestion").

Public: browsers authenticate with the application key and a client token in the body (no user session, no cookies,
no CSRF token). The request must come from one of the application's allowed origins. The SDK sends text/plain, a
CORS "simple request", so no preflight is needed; OPTIONS is answered for clients that send JSON.
"""
from __future__ import annotations

import logging
import random
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy.ext.asyncio import AsyncSession

from ..db.ch import ClickHouse
from ..db.pg import get_session
from ..rum import ingest as I
from ..rum import model as M
from .deps import ch_dep, client_ip, limiter

log = logging.getLogger("rum.ingest")
router = APIRouter(tags=["rum-ingest"])


def fnv1a(text: str) -> int:
    """32-bit FNV-1a. bucket() is what the SDK computes to decide whether a session is sampled (rum-sdk/src/sampling.ts)."""
    h = 0x811C9DC5
    for b in text.encode():
        h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
    return h


def bucket(session: str) -> int:
    """FNV-1a with the murmur3 finaliser (fmix32): evenly spread even for sequential identifiers."""
    h = fnv1a(session)
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & 0xFFFFFFFF
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & 0xFFFFFFFF
    return h ^ (h >> 16)


def sampled(session: str, rate: float) -> bool:
    return rate >= 1 or (rate > 0 and bucket(session) / 2**32 < rate)


def _cors(resp: Response, origin: str | None) -> Response:
    if origin:
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Vary"] = "Origin"
    return resp


def _fail(status: int, reason: str, origin: str | None = None) -> Response:
    # 202 for refusals the browser should not retry (bot, Do Not Track, sampled out); errors otherwise
    resp = JSONResponse({"accepted": 0, "reason": reason}, status_code=status)
    if status == 429:
        resp.headers["Retry-After"] = "60"
    return _cors(resp, origin)


@router.options("/api/rum/ingest", include_in_schema=False)
async def preflight(request: Request):
    origin = request.headers.get("origin")
    resp = Response(status_code=204)
    if origin:
        resp.headers.update({"Access-Control-Allow-Origin": origin, "Access-Control-Allow-Methods": "POST",
                             "Access-Control-Allow-Headers": "Content-Type", "Access-Control-Max-Age": "86400", "Vary": "Origin"})
    return resp


@router.post("/api/rum/ingest")
async def ingest(request: Request, s: AsyncSession = Depends(get_session), ch: ClickHouse = Depends(ch_dep)):
    origin = request.headers.get("origin")
    ip = client_ip(request)
    if not limiter.check(f"rum-ip:{ip}", M.RATE_PER_CLIENT_PER_MIN * 5):     # before any database work
        return _fail(429, "rate_limited")
    try:
        length = int(request.headers.get("content-length") or 0)
    except ValueError:
        return _fail(400, "invalid_json")
    if length > M.MAX_BODY_BYTES:
        return _fail(413, "payload_too_large")
    raw = b""
    async for chunk in request.stream():
        raw += chunk
        if len(raw) > M.MAX_BODY_BYTES:
            return _fail(413, "payload_too_large")
    conf = None
    now = datetime.now(timezone.utc)
    try:
        body = I.parse_body(raw)
        app_key, token = body.get("app"), body.get("token")
        if not isinstance(app_key, str) or not isinstance(token, str) or not app_key or not token or len(token) > 128:
            raise I.Reject(401, "unknown_key")
        conf = await I.resolve_app(s, app_key, token)
        I.check_origin(conf, origin)
        if not conf.enabled:
            raise I.Reject(403, "application_disabled")
        if not limiter.check(f"rum-app-ip:{conf.id}:{ip}", M.RATE_PER_CLIENT_PER_MIN) or \
                not limiter.check(f"rum-app:{conf.id}", M.RATE_PER_APP_PER_MIN):
            raise I.Reject(429, "rate_limited")
        if conf.privacy.get("respect_dnt", True) and (request.headers.get("dnt") == "1" or request.headers.get("sec-gpc") == "1"):
            raise I.Reject(202, "do_not_track")
        session = body.get("session")
        if isinstance(session, str) and session and not sampled(session, conf.sample_rate):
            raise I.Reject(202, "sampled_out")
        rows, rejected = I.build_rows(conf, body, client_ip=ip, user_agent=request.headers.get("user-agent", ""), now=now)
        if conf.error_sample_rate < 1:
            kept = [r for r in rows if r["type"] != "error" or random.random() < conf.error_sample_rate]
            if len(kept) < len(rows):
                rejected["error_sampled_out"] = len(rows) - len(kept)
            rows = kept
    except I.Reject as e:
        if conf is not None:
            await _stats(ch, conf.id, now, 0, 1, e.reason, len(raw), "")
        allowed_origin = origin if conf is not None and e.status in (202, 429) else None
        return _fail(e.status, e.reason, allowed_origin)
    if rows:
        await ch.ainsert("rum_events", rows, I.COLUMNS)
        try:
            await I.record_error_groups(s, conf.id, rows)
            await I.touch_key(s, conf.key_id)
            await s.commit()
        except Exception:   # events are stored; a failed error-group update must not make the browser resend them
            await s.rollback()
            log.exception("RUM error group update failed for application %s", conf.id)
    nrej = sum(rejected.values())
    sdk = body.get("sdk") if isinstance(body.get("sdk"), str) else ""
    await _stats(ch, conf.id, now, len(rows), nrej, rejected, len(raw), sdk[:32])
    resp = JSONResponse({"accepted": len(rows), "rejected": rejected,
                         "config": {"sample_rate": conf.sample_rate, "error_sample_rate": conf.error_sample_rate,
                                    "strip_query": conf.privacy.get("strip_query", True),
                                    "keep_query_keys": conf.privacy.get("keep_query_keys") or [],
                                    "respect_dnt": conf.privacy.get("respect_dnt", True),
                                    "require_consent": conf.privacy.get("require_consent", False)}}, status_code=202)
    return _cors(resp, origin)


async def _stats(ch, app_id: int, now, accepted: int, rejected: int, reason: str | dict[str, int], size: int, sdk: str) -> None:
    """One row per batch (accepted count, size, SDK version), plus one row per further refusal reason so every refused
    event is counted under its own reason. Only the first row carries bytes, which is how batches are counted."""
    reasons = list(reason.items()) if isinstance(reason, dict) else [(reason, rejected)]
    reasons = reasons or [("", 0)]
    ts = now.replace(microsecond=0)
    rows = [{"ts": ts, "app_id": app_id, "accepted": accepted if i == 0 else 0, "rejected": n, "reason": r,
             "bytes": size if i == 0 else 0, "sdk": sdk if i == 0 else ""} for i, (r, n) in enumerate(reasons)]
    try:
        await ch.ainsert("rum_ingest_stats", rows, I.STAT_COLUMNS)
    except Exception:
        log.exception("RUM ingestion statistics write failed")
