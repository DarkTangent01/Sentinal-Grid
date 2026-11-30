"""Read-only NETCONF (RFC 6241 over SSH, RFC 6242) and RESTCONF (RFC 8040) operations through the access gateway.

Only the operations in OPS run: fixed RPCs or GET paths, no edit-config, no commit, no arbitrary XML or URL from the API.
NETCONF connects to the device's management address on TCP 830 with the vault's netconf credential (else its ssh
credential) and the same pinned SSH host key as the terminal. RESTCONF connects to TCP 443 with the https credential;
the server certificate is pinned on first use (switches.https_cert_sha256) and checked, on an unauthenticated request,
before the credentials are sent.

Our NETCONF hello advertises base:1.0 only, so the session uses end-of-message framing (]]>]]>).
"""
from __future__ import annotations

import asyncio
import hashlib
import re
import time

from .gateway import AccessError, Target

EOM = "]]>]]>"
NS = "urn:ietf:params:xml:ns:netconf:base:1.0"
_XML_SECRET = re.compile(r"<((?:[\w-]+:)?[\w-]*(?:password|secret|community|pre-shared-key|psk|auth-key|key-string|passphrase)[\w-]*)(\s[^>]*)?>[^<]*</\1>", re.I)

NETCONF_OPS: dict[str, dict] = {
    "capabilities": {"title": "Capabilities (hello)", "rpc": None},
    "running_config": {"title": "Running configuration (masked)", "rpc": "<get-config><source><running/></source></get-config>"},
    "interfaces_state": {"title": "Interfaces (ietf-interfaces)", "rpc": '<get><filter type="subtree"><interfaces-state xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces"/></filter></get>'},
    "yang_library": {"title": "YANG modules (ietf-yang-library)", "rpc": '<get><filter type="subtree"><modules-state xmlns="urn:ietf:params:xml:ns:yang:ietf-yang-library"/></filter></get>'},
    "junos_interfaces": {"title": "Junos: interfaces terse", "rpc": "<get-interface-information><terse/></get-interface-information>", "platform": "junos"},
    "junos_chassis": {"title": "Junos: chassis inventory", "rpc": "<get-chassis-inventory/>", "platform": "junos"},
    "junos_bgp": {"title": "Junos: BGP summary", "rpc": "<get-bgp-summary-information/>", "platform": "junos"},
}
RESTCONF_OPS: dict[str, dict] = {
    "yang_library": {"title": "YANG library", "path": "/restconf/data/ietf-yang-library:modules-state"},
    "interfaces": {"title": "Interfaces (ietf-interfaces)", "path": "/restconf/data/ietf-interfaces:interfaces"},
    "interfaces_state": {"title": "Interface state (ietf-interfaces, deprecated tree)", "path": "/restconf/data/ietf-interfaces:interfaces-state"},
    "iosxe_version": {"title": "IOS-XE: version", "path": "/restconf/data/Cisco-IOS-XE-native:native/version", "platform": "cisco_ios"},
    "iosxe_hostname": {"title": "IOS-XE: hostname", "path": "/restconf/data/Cisco-IOS-XE-native:native/hostname", "platform": "cisco_ios"},
    "openconfig_interfaces": {"title": "OpenConfig interfaces", "path": "/restconf/data/openconfig-interfaces:interfaces"},
}
# every RPC above is a read (get / get-config / get-*-information): checked at import, like the CLI templates
for _k, _o in NETCONF_OPS.items():
    if _o["rpc"] and not re.match(r"^<(get|get-config|get-[\w-]+-information|get-chassis-inventory)\b", _o["rpc"]):
        raise RuntimeError(f"NETCONF operation {_k} is not a read")


def mask_xml(text: str) -> str:
    return _XML_SECRET.sub(lambda m: f"<{m.group(1)}{m.group(2) or ''}>&lt;masked&gt;</{m.group(1)}>", text)


def hello() -> str:
    return (f'<?xml version="1.0" encoding="UTF-8"?><hello xmlns="{NS}"><capabilities>'
            f"<capability>urn:ietf:params:netconf:base:1.0</capability></capabilities></hello>{EOM}")


def rpc(msg_id: int, body: str) -> str:
    return f'<?xml version="1.0" encoding="UTF-8"?><rpc message-id="{msg_id}" xmlns="{NS}">{body}</rpc>{EOM}'


async def _read_msg(stdout, timeout: float, limit: int = 8 << 20) -> str:
    buf = ""
    deadline = time.monotonic() + timeout
    while EOM not in buf:
        left = deadline - time.monotonic()
        if left <= 0:
            raise AccessError(504, "NETCONF: no complete reply in time", "timeout")
        chunk = await asyncio.wait_for(stdout.read(65536), left)
        if not chunk:
            raise AccessError(502, "NETCONF: the device closed the session", "connect_failed")
        buf += chunk
        if len(buf) > limit:
            raise AccessError(502, "NETCONF: reply larger than 8 MB", "too_large")
    return buf.split(EOM, 1)[0]


def capabilities(server_hello: str) -> list[str]:
    return re.findall(r"<(?:\w+:)?capability>\s*([^<]+?)\s*</(?:\w+:)?capability>", server_hello)


async def netconf(conn, op: str, timeout: float = 60) -> dict:
    """Run one read operation on an open asyncssh connection to port 830."""
    o = NETCONF_OPS[op]
    t0 = time.perf_counter()
    try:
        proc = await conn.create_process(subsystem="netconf", encoding="utf-8")
    except Exception as e:
        raise AccessError(502, f"NETCONF subsystem refused: {type(e).__name__}", "unsupported")
    try:
        proc.stdin.write(hello())
        server = await _read_msg(proc.stdout, timeout)
        caps = capabilities(server)
        out = "\n".join(caps) if o["rpc"] is None else ""
        status = "ok"
        if o["rpc"] is not None:
            proc.stdin.write(rpc(101, o["rpc"]))
            reply = await _read_msg(proc.stdout, timeout)
            out = mask_xml(reply)
            status = "error" if "<rpc-error" in reply else "ok"
        proc.stdin.write(rpc(102, "<close-session/>"))
        return {"operation": op, "status": status, "output": out, "capabilities": len(caps), "ms": round((time.perf_counter() - t0) * 1000)}
    finally:
        proc.close()


def cert_fingerprint(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


class _Pin:
    """Certificate pin shared by every TLS connection of one RESTCONF call."""
    def __init__(self, expected: str):
        self.expected = expected or ""
        self.mismatch = False
        self.missing = False


def _pinned_transport(pin: _Pin, timeout: float):
    """An httpx transport whose TLS handshakes are checked against the pin before any request byte is written.

    Certificate validation is off (devices use self-signed certificates); the pin replaces it. Every connection is
    checked, not only the first, so a reconnect between the probe and the credentialed request cannot reach a
    different certificate. The first connection of an unpinned device sets the value the later ones must match."""
    import ssl

    import httpcore
    import httpx

    class Stream(httpcore.AsyncNetworkStream):
        def __init__(self, inner):
            self._s = inner

        async def read(self, max_bytes, timeout=None):
            return await self._s.read(max_bytes, timeout)

        async def write(self, buffer, timeout=None):
            await self._s.write(buffer, timeout)

        async def aclose(self):
            await self._s.aclose()

        def get_extra_info(self, info):
            return self._s.get_extra_info(info)

        async def start_tls(self, ssl_context, server_hostname=None, timeout=None):
            tls = await self._s.start_tls(ssl_context, server_hostname, timeout)
            obj = tls.get_extra_info("ssl_object")
            der = obj.getpeercert(binary_form=True) if obj is not None else None
            fp = cert_fingerprint(der) if der else ""
            if not fp:
                pin.missing = True
            elif pin.expected and fp != pin.expected:
                pin.mismatch = True
            if pin.missing or pin.mismatch:
                await tls.aclose()
                raise httpcore.ConnectError("certificate pin check failed")
            pin.expected = pin.expected or fp
            return Stream(tls)

    class Backend(httpcore.AsyncNetworkBackend):
        def __init__(self):
            self._b = httpcore.AnyIOBackend()

        async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
            return Stream(await self._b.connect_tcp(host, port, timeout, local_address, socket_options))

        async def connect_unix_socket(self, path, timeout=None, socket_options=None):
            raise httpcore.ConnectError("unix sockets are not used")

        async def sleep(self, seconds):
            await self._b.sleep(seconds)

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    t = httpx.AsyncHTTPTransport(verify=False)
    t._pool = httpcore.AsyncConnectionPool(ssl_context=ctx, max_connections=1, max_keepalive_connections=1, network_backend=Backend())
    return t


async def restconf(t: Target, cred_values: dict, username: str, op: str, *, pinned: str, timeout: float = 30, transport=None) -> tuple[dict, str]:
    """GET one fixed RESTCONF path. Returns (result, server certificate SHA-256).

    Every TLS connection of the call is checked against the pinned certificate (or, for an unpinned device, against the
    certificate of the first connection) during the handshake, before credentials are written; a missing or different
    certificate refuses. `transport` replaces the network in tests (no TLS there, so no pin)."""
    import httpx
    o = RESTCONF_OPS[op]
    host = f"[{t.host}]" if ":" in t.host else t.host
    base = f"https://{host}:{t.port}"
    t0 = time.perf_counter()
    pin = _Pin(pinned)

    def refused() -> AccessError:
        if pin.missing:
            return AccessError(409, "the device did not present an HTTPS certificate that could be checked", "host_key_changed")
        return AccessError(409, "the device's HTTPS certificate changed since it was pinned; an administrator must accept the new one", "host_key_changed")
    tr = transport if transport is not None else _pinned_transport(pin, timeout)
    async with httpx.AsyncClient(verify=False, timeout=timeout, transport=tr, follow_redirects=False,
                                 limits=httpx.Limits(max_connections=1, max_keepalive_connections=1)) as c:
        try:
            await c.get(f"{base}/.well-known/host-meta", headers={"Accept": "application/xrd+xml"})
        except httpx.HTTPError as e:
            if pin.mismatch or pin.missing:
                raise refused()
            raise AccessError(502, f"RESTCONF connection failed: {type(e).__name__}", "connect_failed")
        try:
            r = await c.get(f"{base}{o['path']}", auth=(username, cred_values.get("password", "")), headers={"Accept": "application/yang-data+json"})
        except httpx.HTTPError as e:
            if pin.mismatch or pin.missing:
                raise refused()
            raise AccessError(502, f"RESTCONF request failed: {type(e).__name__}", "connect_failed")
        body = r.text[: 8 << 20]
        status = "ok" if r.status_code == 200 else ("unsupported" if r.status_code in (400, 404) else "auth_failed" if r.status_code in (401, 403) else "error")
        return ({"operation": op, "path": o["path"], "status": status, "http_status": r.status_code, "output": mask_xml(body) if "<" in body[:1] else _mask_json(body),
                 "ms": round((time.perf_counter() - t0) * 1000)}, pin.expected)


_JSON_SECRET = re.compile(r'("[\w:-]*(?:password|secret|community|pre-shared-key|psk|auth-key|key-string|passphrase)[\w-]*"\s*:\s*)"[^"]*"', re.I)


def _mask_json(text: str) -> str:
    return _JSON_SECRET.sub(r'\1"<masked>"', text)
