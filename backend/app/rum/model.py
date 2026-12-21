"""Sentinel RUM vocabulary, limits and metric definitions (docs/RUM_DATA_MODEL.md).

Core Web Vitals thresholds are Google's (web.dev, as of 2026): a value is "good" at or below the first number, "poor"
above the second, "needs-improvement" in between. Assessed at the 75th percentile of page views, as web.dev does.
"""
from __future__ import annotations

EVENT_TYPES = ("view", "vital", "error", "resource", "request", "action", "custom")

# metric -> (good <=, poor >, unit)
VITALS: dict[str, tuple[float, float, str]] = {
    "LCP": (2500, 4000, "ms"),
    "INP": (200, 500, "ms"),
    "CLS": (0.1, 0.25, ""),
    "FCP": (1800, 3000, "ms"),
    "TTFB": (800, 1800, "ms"),
}
# navigation timings without an official rating: reported as values only
TIMINGS = ("DCL", "LOAD")
METRICS = tuple(VITALS) + TIMINGS
CORE = ("LCP", "INP", "CLS")

PERCENTILES = (0.5, 0.75, 0.9, 0.95, 0.99)

DIMENSIONS = {   # breakdown dimension -> rum_events column
    "browser": "browser", "os": "os", "device": "device", "country": "country", "region": "region",
    "env": "env", "release": "release", "page": "page_group", "connection": "conn",
}

PRIVACY_DEFAULTS = {
    "anonymize_ip": True,        # truncate client IPs (IPv4 /24, IPv6 /48) before geolocation and storage
    "strip_query": True,         # drop query strings from page, referrer and request URLs
    "keep_query_keys": [],       # query keys kept when strip_query is on (values of others are dropped)
    "redact_patterns": [],       # extra regexes replaced by ":redacted" in paths
    "collect_user_id": False,    # accept a (client-hashed) user identifier
    "respect_dnt": True,         # the SDK does not record when Do Not Track / Global Privacy Control is set
    "require_consent": False,    # the SDK waits for setConsent(true) before recording
    "geo_precision": "region",   # "country" | "region" | "none"
}
DEFAULT_ENVIRONMENTS = ["production", "staging", "development"]

# ingestion limits (docs/RUM_PRIVACY.md, docs/RUM_DEPLOYMENT.md)
MAX_BODY_BYTES = 256 * 1024
MAX_EVENTS = 500
MAX_ATTRS = 20
RATE_PER_CLIENT_PER_MIN = 1200    # batches per application and client address: ~100 browsers behind one NAT (1 batch / 5 s)
RATE_PER_APP_PER_MIN = 20_000     # batches per application (all clients)
FIELD_MAX = {"page": 512, "referrer": 512, "endpoint": 512, "message": 1000, "stack": 8000, "name": 64, "release": 128,
             "attr_key": 64, "attr_value": 256, "session": 64, "view": 64, "user": 64, "url_host": 255}

RETENTION_MIN, RETENTION_MAX = 1, 400


def rating(metric: str, value: float) -> str:
    t = VITALS.get(metric)
    if t is None or value is None:
        return ""
    good, poor, _ = t
    return "good" if value <= good else ("poor" if value > poor else "needs-improvement")


def privacy_of(app) -> dict:
    return {**PRIVACY_DEFAULTS, **(getattr(app, "privacy", None) or {})}


# Experience score (0-100), docs/RUM_DATA_MODEL.md: each Core Web Vital contributes the share of its samples rated good
# (1) or needs-improvement (0.5); the score is the mean over the vitals that have samples. It is a summary of measured
# vitals, not a measure of user satisfaction.
def experience_score(counts: dict[str, dict[str, int]]) -> float | None:
    parts = []
    for m in CORE:
        c = counts.get(m) or {}
        n = sum(c.values())
        if n:
            parts.append((c.get("good", 0) + 0.5 * c.get("needs-improvement", 0)) / n)
    return round(100 * sum(parts) / len(parts), 1) if parts else None
