"""Flow export decoders: NetFlow v5, NetFlow v9, IPFIX (v10) and sFlow v5. Pure Python, no dependency.

Every decoder returns normalised records:
  {"ts", "version" (netflow5 | netflow9 | ipfix | sflow5), "in_if", "out_if", "src_ip", "dst_ip", "src_port", "dst_port", "proto", "bytes", "packets", "vlan", "sampling",
   "src_mac", "dst_mac", "tcp_flags", "dst_vlan", "l7", "flow_start", "icmp_type", "icmp_code", "tos", "flow_dir"}
  (MACs / flags / destination VLAN / ToS / direction only when the export carries them;
   l7 = protocol evidence from a sampled packet's payload head, sFlow only: quic-v1 | quic-v2 | quic-draft | quic-long | tls | http | ssh)
with bytes / packets already multiplied by the sampling rate when the exporter reports one (sFlow always does; NetFlow
v5 in its header; v9 / IPFIX from the record or, failing that, from the exporter's sampler options record), so totals
estimate the real traffic. Records seen before any sampling information keep sampling = 1 (reported as exact).

Time: `ts` is the flow's end and `flow_start` its start when the export carries them (v5 / v9 first / last as sysUptime
offsets, IPFIX flowStart / flowEnd seconds or milliseconds); otherwise both are the export time (sFlow: receive time).
Implausible clocks (an end more than 5 minutes after the export, or more than a day before it) fall back to the export
time.

ICMP / ICMPv6: type and code go to icmp_type / icmp_code and both ports are 0. NetFlow v5 and many v9 exporters encode
type × 256 + code in the destination port; that encoding is moved out of the port fields so it is never mistaken for a
service port.

Malformed input never raises out of decode(): a truncated or inconsistent packet yields the records parsed so far and
an error count. Templates (v9 / IPFIX) are cached per (exporter, observation domain, template id), bounded in size.
"""
from __future__ import annotations

import ipaddress
import struct
from collections import OrderedDict
from datetime import datetime, timedelta, timezone

# information elements (NetFlow v9 field types = IPFIX IE ids for these)
IE = {1: "bytes", 2: "packets", 4: "proto", 5: "tos", 6: "tcp_flags", 7: "src_port", 8: "src_ip", 10: "in_if", 11: "dst_port", 12: "dst_ip",
      14: "out_if", 21: "last", 22: "first", 23: "out_bytes", 24: "out_packets", 27: "src_ip", 28: "dst_ip", 32: "icmp_tc", 34: "sampling",
      48: "sampler_id", 50: "sampling_random", 56: "src_mac", 58: "vlan", 59: "dst_vlan", 61: "direction", 80: "dst_mac", 85: "bytes_total",
      86: "packets_total", 139: "icmp_tc", 150: "start_s", 151: "end_s", 152: "start_ms", 153: "end_ms", 176: "icmp_type", 177: "icmp_code",
      178: "icmp_type", 179: "icmp_code", 195: "dscp", 302: "sampler_id", 305: "sampling_ipfix", 306: "sampling_space"}
# options records: only the sampler elements are read (scope fields are skipped, their type numbers are not IEs)
OPT_IE = {34: "sampling", 48: "sampler_id", 50: "sampling_random", 302: "sampler_id", 305: "sampling_ipfix", 306: "sampling_space"}
MAX_TEMPLATES = 4096
MAX_SAMPLERS = 4096
ICMP = (1, 58)


class Templates:
    def __init__(self, limit: int = MAX_TEMPLATES):
        self.t: OrderedDict = OrderedDict()
        self.limit = limit
        self.samplers: OrderedDict = OrderedDict()     # (exporter, domain) → {sampler id or None: rate}

    def put_rate(self, key: tuple, sampler, rate: int) -> None:
        d = self.samplers.setdefault(key, {})
        d[sampler] = rate
        if sampler is not None and len([k for k in d if k is not None]) == 1:
            d[None] = rate                             # one sampler on this exporter: it is also the default
        self.samplers.move_to_end(key)
        while len(self.samplers) > MAX_SAMPLERS:
            self.samplers.popitem(last=False)

    def rate(self, key: tuple, sampler) -> int:
        d = self.samplers.get(key) or {}
        return d.get(sampler) or d.get(None) or 0

    def put(self, key: tuple, fields: list[tuple[int, int]]) -> None:
        self.t[key] = fields
        self.t.move_to_end(key)
        while len(self.t) > self.limit:
            self.t.popitem(last=False)

    def get(self, key: tuple):
        return self.t.get(key)


def _ip(b: bytes) -> str:
    return str(ipaddress.ip_address(b)) if len(b) in (4, 16) else ""


def _mac(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b) if len(b) == 6 and any(b) else ""


def _uint(b: bytes) -> int:
    return int.from_bytes(b, "big") if b else 0


def _rec(ts: datetime, version: str, **kw) -> dict:
    r = {"ts": ts, "version": version, "in_if": 0, "out_if": 0, "src_ip": "", "dst_ip": "", "src_port": 0, "dst_port": 0, "proto": 0,
         "bytes": 0, "packets": 0, "vlan": 0, "sampling": 1, "src_mac": "", "dst_mac": "", "tcp_flags": 0, "dst_vlan": 0, "l7": "",
         "flow_start": None, "icmp_type": 0, "icmp_code": 0, "tos": 0, "flow_dir": 255}
    r.update(kw)
    if r["flow_start"] is None or r["flow_start"] > r["ts"]:
        r["flow_start"] = r["ts"]
    if r["proto"] in ICMP:
        if not (r["icmp_type"] or r["icmp_code"]) and r["dst_port"] and not r["src_port"]:
            r["icmp_type"], r["icmp_code"] = r["dst_port"] >> 8, r["dst_port"] & 0xFF   # type × 256 + code in the port field
        r["src_port"] = r["dst_port"] = 0
    return r


def _when(export: datetime, t: datetime | None) -> datetime | None:
    """A flow time from the export, or None when it is implausible (bad exporter clock / sysUptime)."""
    if t is None:
        return None
    if t > export + timedelta(minutes=5) or t < export - timedelta(days=1):
        return None
    return t


def _uptime_time(secs: float, uptime_ms: int, at_ms: int) -> datetime | None:
    """sysUptime offset (v5 / v9 first / last) → absolute time, tolerating the 32-bit uptime wrap."""
    d = (uptime_ms - at_ms) & 0xFFFFFFFF
    if d > 0x7FFFFFFF:
        d -= 0x100000000
    try:
        return datetime.fromtimestamp(secs - d / 1000, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


# ------------------------------------------------------------------ NetFlow v5
def netflow_v5(data: bytes) -> tuple[list[dict], int]:
    if len(data) < 24:
        return [], 1
    _, count, uptime, secs, nsecs, _seq, _etype, _eid, samp = struct.unpack("!HHIIIIBBH", data[:24])
    rate = (samp & 0x3FFF) or 1
    ts = datetime.fromtimestamp(secs, tz=timezone.utc)
    fsecs = secs + nsecs / 1e9
    out, errors = [], 0
    for i in range(count):
        off = 24 + 48 * i
        if off + 48 > len(data):
            errors += 1
            break
        (src, dst, _nh, inp, outp, pk, octs, first, last, sport, dport, _p1, flags, proto, tos, _sas, _das, _sm, _dm, _p2) = \
            struct.unpack("!4s4s4sHHIIIIHHBBBBHHBBH", data[off:off + 48])
        end = _when(ts, _uptime_time(fsecs, uptime, last))
        start = _when(ts, _uptime_time(fsecs, uptime, first)) if end else None
        out.append(_rec(end or ts, "netflow5", in_if=inp, out_if=outp, src_ip=_ip(src), dst_ip=_ip(dst), src_port=sport, dst_port=dport, proto=proto,
                        bytes=octs * rate, packets=pk * rate, sampling=rate, tcp_flags=flags if proto == 6 else 0, tos=tos, flow_start=start))
    return out, errors


# ------------------------------------------------------------------ NetFlow v9 / IPFIX
def _data_record(fields: list[tuple[int, int]], buf: bytes, off: int, ipfix: bool) -> tuple[dict, int]:
    vals: dict = {}
    for fid, flen in fields:
        if flen == 65535:                       # IPFIX variable length
            ln = buf[off]
            off += 1
            if ln == 255:
                ln = struct.unpack("!H", buf[off:off + 2])[0]
                off += 2
            flen = ln
        raw = buf[off:off + flen]
        if len(raw) < flen:
            raise ValueError("truncated record")
        off += flen
        name = IE.get(fid)
        if name in ("src_ip", "dst_ip"):
            vals[name] = _ip(raw)
        elif name in ("src_mac", "dst_mac"):
            vals[name] = _mac(raw)
        elif name:
            vals[name] = _uint(raw)
    return vals, off


def _rate_of(vals: dict) -> int:
    """Sampling rate stated in a record (data or options): interval, random interval, or IPFIX interval + space."""
    if vals.get("sampling"):
        return int(vals["sampling"])
    if vals.get("sampling_random"):
        return int(vals["sampling_random"])
    n = int(vals.get("sampling_ipfix") or 0)
    if n:
        return (n + int(vals.get("sampling_space") or 0)) // n
    return 0


def _ms(v: int) -> datetime | None:
    try:
        return datetime.fromtimestamp(v / 1000, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def _s(v: int) -> datetime | None:
    try:
        return datetime.fromtimestamp(v, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def _normalise(vals: dict, ts: datetime, version: str, default_rate: int, clock: tuple[float, int] | None = None) -> dict | None:
    if not vals.get("src_ip") and not vals.get("dst_ip"):
        return None                              # not an IP flow (e.g. a layer-2 or options record)
    rate = _rate_of(vals) or default_rate or 1
    b = vals.get("bytes") or vals.get("bytes_total") or vals.get("out_bytes") or 0
    p = vals.get("packets") or vals.get("packets_total") or vals.get("out_packets") or 0
    end = start = None
    if vals.get("end_ms"):
        end = _ms(vals["end_ms"])
    elif vals.get("end_s"):
        end = _s(vals["end_s"])
    elif "last" in vals and clock:
        end = _uptime_time(clock[0], clock[1], vals["last"])
    if vals.get("start_ms"):
        start = _ms(vals["start_ms"])
    elif vals.get("start_s"):
        start = _s(vals["start_s"])
    elif "first" in vals and clock:
        start = _uptime_time(clock[0], clock[1], vals["first"])
    end = _when(ts, end)
    start = _when(ts, start) if end else None
    proto = vals.get("proto", 0)
    it, ic = vals.get("icmp_type", 0), vals.get("icmp_code", 0)
    if "icmp_tc" in vals:
        it, ic = (vals["icmp_tc"] >> 8) & 0xFF, vals["icmp_tc"] & 0xFF
    tos = vals.get("tos", 0) & 0xFF
    if not tos and vals.get("dscp"):
        tos = (vals["dscp"] & 0x3F) << 2
    d = vals.get("direction")
    return _rec(end or ts, version, in_if=vals.get("in_if", 0), out_if=vals.get("out_if", 0), src_ip=vals.get("src_ip", ""),
                dst_ip=vals.get("dst_ip", ""), src_port=vals.get("src_port", 0), dst_port=vals.get("dst_port", 0), proto=proto,
                bytes=b * rate, packets=p * rate, vlan=vals.get("vlan") or vals.get("dst_vlan") or 0, sampling=rate,
                src_mac=vals.get("src_mac", ""), dst_mac=vals.get("dst_mac", ""), tcp_flags=(vals.get("tcp_flags", 0) & 0xFF) if proto == 6 else 0,
                dst_vlan=vals.get("dst_vlan", 0) & 0x0FFF, flow_start=start, icmp_type=it & 0xFF, icmp_code=ic & 0xFF, tos=tos,
                flow_dir=d if d in (0, 1) else 255)


def _templates_v9(body: bytes, key0: tuple, cache: Templates, ipfix: bool) -> None:
    off = 0
    while off + 4 <= len(body):
        tid, count = struct.unpack("!HH", body[off:off + 4])
        off += 4
        fields = []
        for _ in range(count):
            if off + 4 > len(body):
                return
            fid, flen = struct.unpack("!HH", body[off:off + 4])
            off += 4
            if ipfix and fid & 0x8000:           # enterprise-specific element: skip its enterprise number, keep the length
                fid = 0x8000 | (fid & 0x7FFF)
                off += 4
            fields.append((fid, flen))
        if count and any(fl for _, fl in fields):    # a template whose records take no bytes could never be decoded
            cache.put(key0 + (tid,), fields)


def _options_v9(body: bytes, key0: tuple, cache: Templates) -> None:
    """NetFlow v9 options template flowset: id, scope length, option length (bytes), scope fields, option fields."""
    off = 0
    while off + 6 <= len(body):
        tid, slen, olen = struct.unpack("!HHH", body[off:off + 6])
        off += 6
        if slen % 4 or olen % 4 or off + slen + olen > len(body) or not (slen + olen):
            return
        scope = [struct.unpack("!HH", body[off + i:off + i + 4]) for i in range(0, slen, 4)]
        off += slen
        opts = [struct.unpack("!HH", body[off + i:off + i + 4]) for i in range(0, olen, 4)]
        off += olen
        cache.put(key0 + (tid,), ("opts", scope, opts))          # trailing padding (< 6 bytes) ends the loop


def _options_ipfix(body: bytes, key0: tuple, cache: Templates) -> None:
    """IPFIX options template set: id, field count, scope field count, field specifiers (scope first)."""
    off = 0
    while off + 6 <= len(body):
        tid, count, scount = struct.unpack("!HHH", body[off:off + 6])
        off += 6
        if not count or scount > count:
            return
        fields = []
        for _ in range(count):
            if off + 4 > len(body):
                return
            fid, flen = struct.unpack("!HH", body[off:off + 4])
            off += 4
            if fid & 0x8000:
                fid = 0x8000 | (fid & 0x7FFF)
                off += 4
            fields.append((fid, flen))
        cache.put(key0 + (tid,), ("opts", fields[:scount], fields[scount:]))


def _option_record(scope: list, opts: list, buf: bytes, off: int) -> tuple[dict, int]:
    vals: dict = {}
    for i, (fid, flen) in enumerate(scope + opts):
        if flen == 65535:
            ln = buf[off]
            off += 1
            if ln == 255:
                ln = struct.unpack("!H", buf[off:off + 2])[0]
                off += 2
            flen = ln
        raw = buf[off:off + flen]
        if len(raw) < flen:
            raise ValueError("truncated options record")
        off += flen
        if i >= len(scope) and fid in OPT_IE:
            vals[OPT_IE[fid]] = _uint(raw)
    return vals, off


def _flowsets(data: bytes, start: int, end: int, exporter: str, domain: int, cache: Templates, ts: datetime, version: int,
              template_ids: tuple[int, int], clock: tuple[float, int] | None = None) -> tuple[list[dict], int, int]:
    out, errors, missing = [], 0, 0
    off = start
    ipfix = version == 10
    while off + 4 <= end:
        sid, slen = struct.unpack("!HH", data[off:off + 4])
        if slen < 4 or off + slen > end:
            errors += 1
            break
        body = data[off + 4:off + slen]
        if sid == template_ids[0]:
            _templates_v9(body, (exporter, domain), cache, ipfix)
        elif sid == template_ids[1]:
            (_options_ipfix if ipfix else _options_v9)(body, (exporter, domain), cache)
        elif sid >= 256:
            fields = cache.get((exporter, domain, sid))
            if fields is None:
                missing += 1                       # data before its template: dropped until the exporter resends it
            elif isinstance(fields, tuple) and fields and fields[0] == "opts":
                _, scope, opts = fields
                width = sum(f[1] for f in scope + opts if f[1] != 65535)
                p = 0
                while p < len(body) and (len(body) - p) >= max(width, 1):
                    try:
                        vals, np_ = _option_record(scope, opts, body, p)
                    except (ValueError, IndexError, struct.error):
                        errors += 1
                        break
                    if np_ <= p:
                        errors += 1
                        break
                    p = np_
                    rate = _rate_of(vals)
                    if rate > 0:
                        cache.put_rate((exporter, domain), vals.get("sampler_id"), rate)
            else:
                fixed = sum(f[1] for f in fields if f[1] != 65535)
                p = 0
                while p < len(body) and (len(body) - p) >= max(fixed, 1):
                    try:
                        vals, np_ = _data_record(fields, body, p, ipfix)
                    except (ValueError, IndexError, struct.error):
                        errors += 1
                        break
                    if np_ <= p:                   # no progress (malformed template): stop instead of looping forever
                        errors += 1
                        break
                    p = np_
                    r = _normalise(vals, ts, "ipfix" if ipfix else "netflow9", cache.rate((exporter, domain), vals.get("sampler_id")), clock)
                    if r:
                        out.append(r)
        off += slen
    return out, errors, missing


def netflow_v9(data: bytes, exporter: str, cache: Templates) -> tuple[list[dict], int, int]:
    if len(data) < 20:
        return [], 1, 0
    _, _count, uptime, secs, _seq, source_id = struct.unpack("!HHIIII", data[:20])
    ts = datetime.fromtimestamp(secs, tz=timezone.utc)
    return _flowsets(data, 20, len(data), exporter, source_id, cache, ts, 9, (0, 1), (float(secs), uptime))


def ipfix(data: bytes, exporter: str, cache: Templates) -> tuple[list[dict], int, int]:
    if len(data) < 16:
        return [], 1, 0
    _, length, export_time, _seq, domain = struct.unpack("!HHIII", data[:16])
    ts = datetime.fromtimestamp(export_time, tz=timezone.utc)
    return _flowsets(data, 16, min(length, len(data)), exporter, domain, cache, ts, 10, (2, 3))


# ------------------------------------------------------------------ sFlow v5
def _packet_header(h: bytes) -> dict:
    """Ethernet (802.1Q) → IPv4 / IPv6 → TCP / UDP ports, from a sampled packet header."""
    out: dict = {}
    if len(h) < 14:
        return out
    out["dst_mac"], out["src_mac"] = _mac(h[0:6]), _mac(h[6:12])
    et, off = struct.unpack("!H", h[12:14])[0], 14
    if et == 0x8100 and len(h) >= 18:
        out["vlan"] = struct.unpack("!H", h[14:16])[0] & 0x0FFF
        et, off = struct.unpack("!H", h[16:18])[0], 18
    later_fragment = False
    if et == 0x0800 and len(h) >= off + 20:
        ihl = (h[off] & 0x0F) * 4
        out.update(proto=h[off + 9], src_ip=_ip(h[off + 12:off + 16]), dst_ip=_ip(h[off + 16:off + 20]), tos=h[off + 1])
        later_fragment = bool(struct.unpack("!H", h[off + 6:off + 8])[0] & 0x1FFF)   # no transport header in it
        l4 = off + ihl
    elif et == 0x86DD and len(h) >= off + 40:
        out.update(src_ip=_ip(h[off + 8:off + 24]), dst_ip=_ip(h[off + 24:off + 40]), tos=((h[off] & 0x0F) << 4) | (h[off + 1] >> 4))
        nh, l4 = h[off + 6], off + 40
        for _ in range(8):                     # extension headers: hop-by-hop, routing, destination options, fragment
            if nh in (0, 43, 60) and len(h) >= l4 + 2:
                nh, l4 = h[l4], l4 + (h[l4 + 1] + 1) * 8
            elif nh == 44 and len(h) >= l4 + 8:
                later_fragment = later_fragment or bool(struct.unpack("!H", h[l4 + 2:l4 + 4])[0] >> 3)
                nh, l4 = h[l4], l4 + 8
            else:
                break
        out["proto"] = nh
    else:
        return out
    if later_fragment:
        return out
    if out.get("proto") in (6, 17) and len(h) >= l4 + 4:
        out["src_port"], out["dst_port"] = struct.unpack("!HH", h[l4:l4 + 4])
    if out.get("proto") == 6 and len(h) >= l4 + 14:
        out["tcp_flags"] = h[l4 + 13]
    if out.get("proto") in ICMP and len(h) >= l4 + 2:
        out["icmp_type"], out["icmp_code"] = h[l4], h[l4 + 1]
    hint = _l7_hint(out, h, l4)
    if hint:
        out["l7"] = hint
    return out


HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ")


def _l7_hint(f: dict, h: bytes, l4: int) -> str:
    """Protocol evidence from the first payload bytes of a sampled packet (sFlow carries the packet's head). Only
    what the bytes prove: a QUIC long header (and its version), a TLS record, an HTTP/1.x request or response line, an
    SSH banner. Nothing is inferred about the application behind it."""
    proto = f.get("proto")
    if proto == 6:
        if len(h) < l4 + 13:
            return ""
        pay = h[l4 + ((h[l4 + 12] >> 4) * 4):]
    elif proto == 17:
        pay = h[l4 + 8:]
    else:
        return ""
    if len(pay) < 5:
        return ""
    if proto == 17 and 443 in (f.get("src_port"), f.get("dst_port")):
        if pay[0] & 0xC0 == 0xC0 and len(pay) >= 5:        # long header: form bit + fixed bit, then the version
            v = struct.unpack("!I", pay[1:5])[0]
            return "quic-v1" if v == 1 else "quic-v2" if v == 0x6B3343CF else "quic-draft" if v >> 8 == 0xFF0000 else "quic-long"
        return ""
    if proto == 6:
        if pay[0] == 0x16 and pay[1] == 0x03 and pay[2] <= 0x04:
            return "tls"
        if pay.startswith(HTTP_METHODS) or pay.startswith(b"HTTP/1."):
            return "http"
        if pay.startswith(b"SSH-"):
            return "ssh"
    return ""


def sflow_v5(data: bytes, now: datetime | None = None) -> tuple[list[dict], int]:
    ts = now or datetime.now(timezone.utc)
    try:
        version, atype = struct.unpack("!II", data[:8])
        off = 8 + (4 if atype == 1 else 16)
        _sub, _seq, _uptime, nsamples = struct.unpack("!IIII", data[off:off + 16])
        off += 16
    except struct.error:
        return [], 1
    out, errors = [], 0
    for _ in range(nsamples):
        try:
            fmt, slen = struct.unpack("!II", data[off:off + 8])
            body = data[off + 8:off + 8 + slen]
            off += 8 + slen
            kind = fmt & 0xFFF
            if (fmt >> 12) != 0 or kind not in (1, 3):
                continue                             # counter samples and vendor formats
            if kind == 1:
                _sseq, _src, rate, _pool, _drops, inp, outp, nrec = struct.unpack("!IIIIIIII", body[:32])
                p = 32
            else:
                _sseq, _st, _si, rate, _pool, _drops, _if, inp, _of, outp, nrec = struct.unpack("!IIIIIIIIIII", body[:44])
                p = 44
            f, frame_len, sw = None, 0, None
            for _r in range(nrec):
                rfmt, rlen = struct.unpack("!II", body[p:p + 8])
                rec = body[p + 8:p + 8 + rlen]
                p += 8 + rlen
                if rfmt == 1001 and len(rec) >= 16:  # extended switch data: the sampled port's input / output VLAN
                    src_vlan, _sp, dst_vlan, _dp = struct.unpack("!IIII", rec[:16])
                    sw = (src_vlan & 0x0FFF, dst_vlan & 0x0FFF)
                    continue
                if rfmt != 1:
                    continue                         # other flow records (extended router / gateway / user …) are not used
                proto_hdr, frame_len, _stripped, hlen = struct.unpack("!IIII", rec[:16])
                if proto_hdr != 1:
                    continue                         # not Ethernet
                f = _packet_header(rec[16:16 + hlen])
            if f and f.get("src_ip"):
                if sw:                               # weaker than a tag or the client's MAC: see flows/server.py vlan_of
                    f["_sw_vlan"], f["_sw_dst_vlan"] = sw
                out.append(_rec(ts, "sflow5", in_if=inp & 0x3FFFFFFF, out_if=outp & 0x3FFFFFFF, bytes=frame_len * (rate or 1), packets=rate or 1,
                                sampling=rate or 1, **f))
        except (struct.error, IndexError):
            errors += 1
            break
    if version != 5:
        return [], errors + 1
    return out, errors


def decode(data: bytes, exporter: str, cache: Templates, *, port_kind: str = "netflow") -> tuple[list[dict], dict]:
    """Decode one datagram. port_kind: 'netflow' (v5 / v9 / IPFIX by version field) or 'sflow'."""
    stats = {"errors": 0, "missing_template": 0, "version": None}
    try:
        if port_kind == "sflow":
            recs, err = sflow_v5(data)
            stats.update(errors=err, version="sflow5")
            return recs, stats
        if len(data) < 2:
            stats["errors"] = 1
            return [], stats
        v = struct.unpack("!H", data[:2])[0]
        stats["version"] = v
        if v == 5:
            recs, err = netflow_v5(data)
            stats["errors"] = err
            return recs, stats
        if v in (9, 10):
            recs, err, miss = (netflow_v9 if v == 9 else ipfix)(data, exporter, cache)
            stats.update(errors=err, missing_template=miss)
            return recs, stats
        stats["errors"] = 1
        return [], stats
    except Exception:                                # never let one datagram stop the receiver
        stats["errors"] += 1
        return [], stats

