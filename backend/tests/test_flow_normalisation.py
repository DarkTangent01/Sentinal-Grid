"""Flow normalisation fixes (docs/SENTINEL_ARCHITECTURE_AUDIT.md C1–C6) on hand-built datagrams with known values:
options-template sampling, flow start / end, ICMP type / code, ToS / DSCP, direction, IPv4 fragments and IPv6 extension
headers in sFlow samples, and the new columns on embedded ClickHouse."""
import socket
import struct
import time
from datetime import datetime, timezone

from app.flows import decode as D
from app.flows.server import FLOW_COLS

NOW = int(time.time()) - 60
UPTIME = 3_600_000                                  # exporter up for one hour (ms)


def ip4(a: str) -> bytes:
    return socket.inet_aton(a)


def ip6(a: str) -> bytes:
    return socket.inet_pton(socket.AF_INET6, a)


def at(secs: float) -> datetime:
    return datetime.fromtimestamp(secs, tz=timezone.utc)


# ------------------------------------------------------------------ builders
def v5(records, n_samp=0, uptime=UPTIME, secs=NOW):
    hdr = struct.pack("!HHIIIIBBH", 5, len(records), uptime, secs, 0, 1, 0, 0, n_samp)
    body = b""
    for r in records:
        body += struct.pack("!4s4s4sHHIIIIHHBBBBHHBBH", ip4(r["src"]), ip4(r["dst"]), ip4("0.0.0.0"), 1, 2, r.get("pk", 1), r.get("octs", 100),
                            r.get("first", uptime), r.get("last", uptime), r.get("sport", 0), r.get("dport", 0), 0, r.get("flags", 0),
                            r["proto"], r.get("tos", 0), 0, 0, 0, 0, 0)
    return hdr + body


def flowset(set_id: int, body: bytes) -> bytes:
    pad = (4 - (4 + len(body)) % 4) % 4
    return struct.pack("!HH", set_id, 4 + len(body) + pad) + body + b"\0" * pad


def v9(*sets, uptime=UPTIME, secs=NOW, source=7):
    return struct.pack("!HHIIII", 9, len(sets), uptime, secs, 1, source) + b"".join(sets)


def v9_template(tid, fields):
    return flowset(0, struct.pack("!HH", tid, len(fields)) + b"".join(struct.pack("!HH", a, b) for a, b in fields))


def v9_options(tid, scope, opts):
    body = struct.pack("!HHH", tid, 4 * len(scope), 4 * len(opts))
    body += b"".join(struct.pack("!HH", a, b) for a, b in scope + opts)
    return flowset(1, body)


def ipfix(*sets, secs=NOW, domain=3):
    body = b"".join(sets)
    return struct.pack("!HHIII", 10, 16 + len(body), secs, 1, domain) + body


def ipfix_set(set_id, body):
    return struct.pack("!HH", set_id, 4 + len(body)) + body


def sflow(header: bytes, rate=100, frame=1500):
    rec = struct.pack("!IIII", 1, frame, 4, len(header)) + header
    rec += b"\0" * ((4 - len(rec) % 4) % 4)
    flow_rec = struct.pack("!II", 1, len(rec)) + rec
    sample = struct.pack("!IIIIIIII", 1, 5, rate, 1000, 0, 12, 13, 1) + flow_rec
    return struct.pack("!II4sIIII", 5, 1, ip4("192.0.2.30"), 0, 1, 1000, 1) + struct.pack("!II", 1, len(sample)) + sample


def eth(ethertype: int) -> bytes:
    return bytes.fromhex("001122334455") + bytes.fromhex("66778899aabb") + struct.pack("!H", ethertype)


def ipv4_hdr(proto, src="10.1.1.40", dst="10.3.3.3", tos=0, frag=0):
    return struct.pack("!BBHHHBBH4s4s", 0x45, tos, 60, 1, frag, 64, proto, 0, ip4(src), ip4(dst))


def ipv6_hdr(nh, src="2001:db8::1", dst="2001:db8::2", tclass=0):
    first = (6 << 28) | (tclass << 20)
    return struct.pack("!IHBB", first, 40, nh, 64) + ip6(src) + ip6(dst)


# ------------------------------------------------------------------ C1: sampling from options templates
def test_v9_sampling_rate_from_options_template():
    cache = D.Templates()
    data_tmpl = v9_template(256, [(8, 4), (12, 4), (4, 1), (7, 2), (11, 2), (1, 4), (2, 4), (48, 1)])
    rec = ip4("10.1.1.20") + ip4("1.1.1.1") + struct.pack("!BHHIIB", 6, 50000, 443, 1500, 3, 1)
    # data before any sampling information: stored as measured (sampling 1), never guessed
    recs, st = D.decode(v9(data_tmpl, flowset(256, rec)), "192.0.2.1", cache)
    assert st["errors"] == 0 and (recs[0]["bytes"], recs[0]["packets"], recs[0]["sampling"]) == (1500, 3, 1)
    # options template + options data: sampler 1 = random 1:1000 (scope = system, 4 bytes)
    opt_tmpl = v9_options(257, [(1, 4)], [(48, 1), (49, 1), (50, 4)])
    opt_data = flowset(257, struct.pack("!IBBI", 0, 1, 2, 1000))
    recs, st = D.decode(v9(opt_tmpl, opt_data, flowset(256, rec)), "192.0.2.1", cache)
    assert st["errors"] == 0 and (recs[0]["bytes"], recs[0]["packets"], recs[0]["sampling"]) == (1_500_000, 3000, 1000)
    # another exporter (or observation domain) does not inherit that rate
    recs, _ = D.decode(v9(data_tmpl, flowset(256, rec), source=8), "192.0.2.1", cache)
    assert recs[0]["sampling"] == 1


def test_ipfix_sampling_interval_and_space_from_options():
    cache = D.Templates()
    # options template 300: scope observationDomainId (149, 4), then samplingPacketInterval 305 + samplingPacketSpace 306
    otmpl = ipfix_set(3, struct.pack("!HHH", 300, 3, 1) + struct.pack("!HHHHHH", 149, 4, 305, 4, 306, 4))
    odata = ipfix_set(300, struct.pack("!III", 3, 1, 99))                # 1 packet sampled out of every 100
    tmpl = ipfix_set(2, struct.pack("!HH", 400, 5) + struct.pack("!HHHHHHHHHH", 8, 4, 12, 4, 4, 1, 1, 8, 2, 8))
    data = ipfix_set(400, ip4("10.1.1.30") + ip4("9.9.9.9") + struct.pack("!BQQ", 17, 2000, 10))
    recs, st = D.decode(ipfix(otmpl, odata, tmpl, data), "192.0.2.1", cache)
    assert st["errors"] == 0 and (recs[0]["bytes"], recs[0]["packets"], recs[0]["sampling"]) == (200_000, 1000, 100)


def test_in_record_sampling_still_wins():
    cache = D.Templates()
    cache.put_rate(("192.0.2.1", 7), None, 1000)
    tmpl = v9_template(256, [(8, 4), (12, 4), (4, 1), (1, 4), (2, 4), (34, 4)])
    rec = ip4("10.0.0.1") + ip4("10.0.0.2") + struct.pack("!BIII", 17, 100, 1, 10)
    recs, _ = D.decode(v9(tmpl, flowset(256, rec)), "192.0.2.1", cache)
    assert recs[0]["sampling"] == 10 and recs[0]["bytes"] == 1000


# ------------------------------------------------------------------ C2: flow start / end
def test_v5_first_last_give_start_end_and_duration():
    # flow lasted 30 s and ended 10 s before the export
    recs, _ = D.decode(v5([{"src": "10.0.0.1", "dst": "10.0.0.2", "proto": 6, "sport": 40000, "dport": 443,
                            "first": UPTIME - 40_000, "last": UPTIME - 10_000}]), "192.0.2.1", D.Templates())
    r = recs[0]
    assert r["ts"] == at(NOW - 10) and r["flow_start"] == at(NOW - 40)
    assert (r["ts"] - r["flow_start"]).total_seconds() == 30


def test_v9_first_last_and_uptime_wrap():
    tmpl = v9_template(256, [(8, 4), (12, 4), (4, 1), (1, 4), (2, 4), (22, 4), (21, 4)])
    rec = ip4("10.0.0.1") + ip4("10.0.0.2") + struct.pack("!BIIII", 17, 100, 1, UPTIME - 5000, UPTIME - 1000)
    recs, _ = D.decode(v9(tmpl, flowset(256, rec)), "192.0.2.1", D.Templates())
    assert recs[0]["flow_start"] == at(NOW - 5) and recs[0]["ts"] == at(NOW - 1)
    # uptime wrapped (exporter at 2 s uptime, flow started 3 s earlier, before the wrap)
    rec = ip4("10.0.0.1") + ip4("10.0.0.2") + struct.pack("!BIIII", 17, 100, 1, 0xFFFFFFFF - 999, 2000)
    recs, _ = D.decode(v9(tmpl, flowset(256, rec), uptime=2000), "192.0.2.1", D.Templates())
    assert recs[0]["flow_start"] == at(NOW - 3) and recs[0]["ts"] == at(NOW)


def test_ipfix_start_end_milliseconds_and_bad_clock_falls_back():
    tmpl = ipfix_set(2, struct.pack("!HH", 400, 5) + struct.pack("!HHHHHHHHHH", 8, 4, 12, 4, 1, 8, 152, 8, 153, 8))
    good = ipfix_set(400, ip4("10.0.0.1") + ip4("10.0.0.2") + struct.pack("!QQQ", 500, (NOW - 20) * 1000, (NOW - 2) * 1000))
    recs, _ = D.decode(ipfix(tmpl, good), "192.0.2.1", D.Templates())
    assert recs[0]["flow_start"] == at(NOW - 20) and recs[0]["ts"] == at(NOW - 2)
    # an exporter clock a year ahead: the export time is used, start = end (duration unknown)
    bad = ipfix_set(400, ip4("10.0.0.1") + ip4("10.0.0.2") + struct.pack("!QQQ", 500, (NOW + 365 * 86400) * 1000, (NOW + 365 * 86400 + 5) * 1000))
    recs, _ = D.decode(ipfix(tmpl, bad), "192.0.2.1", D.Templates())
    assert recs[0]["ts"] == at(NOW) and recs[0]["flow_start"] == at(NOW)


# ------------------------------------------------------------------ C3 / C4 / C6: ICMP, ToS, direction
def test_v5_icmp_type_code_moved_out_of_ports_and_tos():
    recs, _ = D.decode(v5([{"src": "10.0.0.1", "dst": "10.0.0.2", "proto": 1, "dport": (8 << 8) | 0, "tos": 0xB8},
                           {"src": "10.0.0.2", "dst": "10.0.0.1", "proto": 1, "dport": (3 << 8) | 3}]), "192.0.2.1", D.Templates())
    assert [(r["icmp_type"], r["icmp_code"], r["src_port"], r["dst_port"]) for r in recs] == [(8, 0, 0, 0), (3, 3, 0, 0)]
    assert recs[0]["tos"] >> 2 == 46                    # DSCP EF


def test_v9_icmp_ie_dscp_and_direction():
    tmpl = v9_template(256, [(8, 4), (12, 4), (4, 1), (1, 4), (2, 4), (32, 2), (5, 1), (61, 1)])
    rec = ip4("10.0.0.1") + ip4("10.0.0.2") + struct.pack("!BIIHBB", 1, 84, 1, (11 << 8) | 0, 0xB8, 1)
    recs, _ = D.decode(v9(tmpl, flowset(256, rec)), "192.0.2.1", D.Templates())
    r = recs[0]
    assert (r["icmp_type"], r["icmp_code"], r["tos"] >> 2, r["flow_dir"]) == (11, 0, 46, 1)


def test_ipfix_icmpv6_type_code_and_dscp_element():
    tmpl = ipfix_set(2, struct.pack("!HH", 400, 6) + struct.pack("!HHHHHHHHHHHH", 27, 16, 28, 16, 4, 1, 1, 8, 178, 1, 179, 1))
    data = ipfix_set(400, ip6("2001:db8::1") + ip6("2001:db8::2") + struct.pack("!BQBB", 58, 64, 128, 0))
    recs, _ = D.decode(ipfix(tmpl, data), "192.0.2.1", D.Templates())
    assert (recs[0]["proto"], recs[0]["icmp_type"], recs[0]["icmp_code"], recs[0]["dst_ip"]) == (58, 128, 0, "2001:db8::2")
    tmpl = ipfix_set(2, struct.pack("!HH", 401, 4) + struct.pack("!HHHHHHHH", 8, 4, 12, 4, 1, 8, 195, 1))
    data = ipfix_set(401, ip4("10.0.0.1") + ip4("10.0.0.2") + struct.pack("!QB", 64, 34))   # AF41
    recs, _ = D.decode(ipfix(tmpl, data), "192.0.2.1", D.Templates())
    assert recs[0]["tos"] >> 2 == 34 and recs[0]["flow_dir"] == 255


# ------------------------------------------------------------------ C5: sFlow fragments / IPv6 extension headers / ICMP
def test_sflow_later_ipv4_fragment_has_no_ports():
    frag = ipv4_hdr(17, frag=185) + struct.pack("!HH", 53, 5353) + b"\0" * 8      # payload bytes, not a UDP header
    (r,), _ = D.decode(sflow(eth(0x0800) + frag), "192.0.2.30", D.Templates(), port_kind="sflow")
    assert (r["proto"], r["src_port"], r["dst_port"]) == (17, 0, 0)
    first = ipv4_hdr(17, frag=0x2000) + struct.pack("!HH", 5353, 53) + b"\0" * 4  # first fragment (MF set, offset 0)
    (r,), _ = D.decode(sflow(eth(0x0800) + first), "192.0.2.30", D.Templates(), port_kind="sflow")
    assert (r["src_port"], r["dst_port"]) == (5353, 53)


def test_sflow_ipv6_extension_headers_and_traffic_class():
    hop = bytes([6, 0]) + b"\0" * 6                     # hop-by-hop, next header TCP, 8 bytes
    tcp = struct.pack("!HHIIBBH", 51000, 443, 0, 0, 0x50, 0x02, 0) + b"\0" * 4
    (r,), _ = D.decode(sflow(eth(0x86DD) + ipv6_hdr(0, tclass=0xB8) + hop + tcp), "192.0.2.30", D.Templates(), port_kind="sflow")
    assert (r["proto"], r["src_port"], r["dst_port"], r["tcp_flags"], r["tos"] >> 2) == (6, 51000, 443, 0x02, 46)
    later = bytes([17, 0]) + struct.pack("!HI", 100 << 3, 1)                       # fragment header, offset 100
    (r,), _ = D.decode(sflow(eth(0x86DD) + ipv6_hdr(44) + later + b"\0" * 8), "192.0.2.30", D.Templates(), port_kind="sflow")
    assert (r["proto"], r["src_port"], r["dst_port"]) == (17, 0, 0)


def test_sflow_icmp_echo_and_sampling_estimate():
    icmp = struct.pack("!BBHHH", 8, 0, 0, 1, 1) + b"\0" * 8
    (r,), _ = D.decode(sflow(eth(0x0800) + ipv4_hdr(1) + icmp, rate=512, frame=98), "192.0.2.30", D.Templates(), port_kind="sflow")
    assert (r["icmp_type"], r["icmp_code"], r["src_port"], r["dst_port"]) == (8, 0, 0, 0)
    assert (r["bytes"], r["packets"], r["sampling"]) == (98 * 512, 512, 512)      # one sampled packet = rate packets (estimate)
    assert r["flow_start"] == r["ts"]


# ------------------------------------------------------------------ storage
def test_new_columns_round_trip_in_clickhouse(ch):
    ch.command("TRUNCATE TABLE flows")
    recs, _ = D.decode(v5([{"src": "10.0.0.1", "dst": "10.0.0.2", "proto": 1, "dport": 8 << 8, "tos": 0xB8,
                            "first": UPTIME - 40_000, "last": UPTIME - 10_000}]), "192.0.2.1", D.Templates())
    for r in recs:
        r["exporter"], r["device_id"] = "192.0.2.1", 1
    ch.insert("flows", recs, FLOW_COLS)
    (row,) = ch.query("SELECT dateDiff('second', flow_start, ts) AS dur, icmp_type, icmp_code, tos, flow_dir, dst_port FROM flows")
    assert (int(row["dur"]), int(row["icmp_type"]), int(row["icmp_code"]), int(row["tos"]), int(row["flow_dir"]), int(row["dst_port"])) == (30, 8, 0, 0xB8, 255, 0)
    idx = {r["name"] for r in ch.query("SELECT name FROM system.data_skipping_indices WHERE table = 'flows' AND database = currentDatabase()")}
    assert {"idx_flows_src_ip", "idx_flows_dst_ip"} <= idx
