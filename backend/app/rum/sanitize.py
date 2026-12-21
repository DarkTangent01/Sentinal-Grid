"""URL sanitisation, page / endpoint grouping, origin checks, IP anonymisation and error fingerprints.

Applied on the server to everything the browser sends, whatever the SDK already did: the browser is not trusted.
"""
from __future__ import annotations

import fnmatch
import hashlib
import ipaddress
import re
from urllib.parse import parse_qsl, urlencode, urlsplit

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_HEX = re.compile(r"^[0-9a-f]{16,}$", re.I)
_NUM = re.compile(r"^\d+$")
_EMAIL = re.compile(r"[^/@\s]+@[^/@\s]+\.[^/@\s]+")
_TOKENISH = re.compile(r"^[A-Za-z0-9_\-]{24,}$")      # long opaque segments (tokens, hashes, base64 ids)
_MIXED = re.compile(r"^(?=.*\d)(?=.*[A-Za-z])[A-Za-z0-9_\-]{12,}$")


def _segment(seg: str) -> str:
    if not seg:
        return seg
    if _NUM.match(seg) or _UUID.match(seg) or _HEX.match(seg):
        return ":id"
    if _EMAIL.fullmatch(seg):
        return ":email"
    if _TOKENISH.match(seg) or _MIXED.match(seg):
        return ":token"
    return seg


def group_path(path: str, groups: list[dict] | None = None) -> str:
    """Stable page / endpoint group: administrator patterns first (fnmatch, e.g. /orders/*), then id-like segments
    replaced (/orders/12345 -> /orders/:id)."""
    for g in groups or []:
        pat = (g or {}).get("pattern") or ""
        if pat and fnmatch.fnmatchcase(path, pat):
            return (g.get("name") or pat)[:512]
    return "/".join(_segment(s) for s in path.split("/"))[:512] or "/"


def clean_url(raw: str, privacy: dict, max_len: int = 512) -> tuple[str, str]:
    """(host, path[?kept query]) with fragments, credentials and (by default) query strings removed and sensitive
    path segments redacted. Relative URLs keep an empty host."""
    raw = (raw or "")[:4096].strip()
    if not raw:
        return "", ""
    try:
        u = urlsplit(raw)
    except ValueError:
        return "", ""
    host = (u.hostname or "").lower()[:255]
    path = u.path or "/"
    path = _EMAIL.sub(":email", path)
    for pat in privacy.get("redact_patterns") or []:
        try:
            path = re.sub(pat, ":redacted", path)
        except re.error:
            continue
    q = ""
    if u.query:
        if privacy.get("strip_query", True):
            keep = set(privacy.get("keep_query_keys") or [])
            kept = [(k, v[:64]) for k, v in parse_qsl(u.query, keep_blank_values=True) if k in keep]
            q = urlencode(kept)
        else:
            q = "&".join(f"{k}=:v" for k, _ in parse_qsl(u.query, keep_blank_values=True))   # keys only, never values
    out = path + (f"?{q}" if q else "")
    return host, out[:max_len]


def origin_allowed(origin: str | None, allowed: list[str]) -> bool:
    """Exact scheme://host[:port], or scheme://*.domain for any sub-domain (not the bare domain)."""
    if not origin:
        return False
    origin = origin.strip().lower().rstrip("/")
    try:
        o = urlsplit(origin)
    except ValueError:
        return False
    if o.scheme not in ("http", "https") or not o.hostname:
        return False
    for a in allowed or []:
        a = (a or "").strip().lower().rstrip("/")
        if not a:
            continue
        if a == origin:
            return True
        if "://*." in a:
            scheme, rest = a.split("://*.", 1)
            dom, _, port = rest.partition(":")
            if o.scheme == scheme and o.hostname.endswith("." + dom) and (str(o.port or "") == port if port else o.port is None):
                return True
    return False


def valid_origin_pattern(a: str) -> bool:
    try:
        u = urlsplit(a.replace("://*.", "://wildcard."))
    except ValueError:
        return False
    return u.scheme in ("http", "https") and bool(u.hostname) and not u.path.strip("/") and not u.query


def anonymize_ip(ip: str) -> str:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    net = ipaddress.ip_network(f"{a}/{24 if a.version == 4 else 48}", strict=False)
    return str(net.network_address)


_NUM_IN_MSG = re.compile(r"\b\d+\b")
_QUOTED = re.compile(r"(['\"]).{1,120}?\1")
_URL_IN_MSG = re.compile(r"https?://\S+")
_FRAME = re.compile(r"(?:at\s+)?(?:[^\s(]*\s+\()?((?:https?://|/)[^\s():]+):(\d+):(\d+)")


def normalize_message(msg: str) -> str:
    m = _URL_IN_MSG.sub("<url>", msg or "")
    m = _QUOTED.sub("<str>", m)
    return _NUM_IN_MSG.sub("<n>", m)[:300]


def top_frame(stack: str) -> str:
    """First frame with a file URL, as path:line (query strings dropped), or ''."""
    for line in (stack or "").splitlines()[:30]:
        m = _FRAME.search(line)
        if m:
            path = urlsplit(m.group(1)).path or m.group(1)
            return f"{path}:{m.group(2)}"
    return ""


def fingerprint(kind: str, message: str, stack: str) -> str:
    frame = re.sub(r"-[0-9a-f]{6,}\.", ".", top_frame(stack))   # hashed bundle names change on every build
    return hashlib.sha256(f"{kind}|{normalize_message(message)}|{frame}".encode()).hexdigest()[:32]


def hash_token(token: str) -> str:
    return hashlib.sha256((token or "").encode()).hexdigest()
