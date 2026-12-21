"""IPAM arithmetic for SIM: parsing, prefix hierarchy, utilisation, overlaps and the next free prefix / address.

Prefixes and addresses are compared per VRF (None = the global table). Everything here is pure Python over rows the
caller loaded, so it works the same on PostgreSQL and SQLite.
"""
from __future__ import annotations

import ipaddress
from typing import Iterable

Net = ipaddress.IPv4Network | ipaddress.IPv6Network


def parse_prefix(v: str) -> Net:
    """'10.1.0.0/16' -> network. Host bits set are refused (10.1.2.3/16 is an address, not a prefix)."""
    v = (v or "").strip()
    if "/" not in v:
        raise ValueError("a prefix needs a length, e.g. 10.20.0.0/16")
    try:
        return ipaddress.ip_network(v, strict=True)
    except ValueError as e:
        if "host bits set" in str(e):
            raise ValueError(f"{v} has host bits set; the network is {ipaddress.ip_network(v, strict=False)}")
        raise ValueError(f"{v} is not a valid IPv4 or IPv6 prefix")


def parse_address(v: str) -> ipaddress.IPv4Interface | ipaddress.IPv6Interface:
    """'10.1.2.3/24' or '10.1.2.3' (host route: /32 or /128) -> interface address."""
    v = (v or "").strip()
    try:
        return ipaddress.ip_interface(v)
    except ValueError:
        raise ValueError(f"{v!r} is not a valid IPv4 or IPv6 address")


def norm_address(v: str) -> tuple[str, str, int]:
    """(address with mask, host, family)."""
    a = parse_address(v)
    return a.with_prefixlen, str(a.ip), a.version


def usable(net: Net, is_pool: bool = False) -> int:
    """Assignable addresses: IPv4 networks lose network and broadcast below /31 unless the prefix is a pool."""
    n = net.num_addresses
    if net.version == 4 and not is_pool and net.prefixlen < 31:
        return max(n - 2, 0)
    return n


def children(parent: Net, prefixes: Iterable[tuple[int, Net]]) -> list[tuple[int, Net]]:
    """Direct children: prefixes inside `parent` that no other prefix inside `parent` contains."""
    inside = [(i, p) for i, p in prefixes if p.version == parent.version and p != parent and p.subnet_of(parent)]
    return [(i, p) for i, p in inside
            if not any(q != p and q.prefixlen < p.prefixlen and p.subnet_of(q) for _, q in inside)]


def parent_of(net: Net, prefixes: Iterable[tuple[int, Net]]) -> tuple[int, Net] | None:
    """The smallest prefix that strictly contains `net`."""
    best = None
    for i, p in prefixes:
        if p.version == net.version and p != net and net.subnet_of(p) and (best is None or p.prefixlen > best[1].prefixlen):
            best = (i, p)
    return best


def depth_of(net: Net, prefixes: Iterable[tuple[int, Net]]) -> int:
    return sum(1 for _, p in prefixes if p.version == net.version and p != net and net.subnet_of(p))


def utilisation(net: Net, child_nets: list[Net], hosts: list[str], *, container: bool, is_pool: bool = False,
                mark_utilized: bool = False) -> dict:
    """A container is used by its child prefixes; any other prefix by its addresses."""
    if mark_utilized:
        return {"used": net.num_addresses, "size": net.num_addresses, "percent": 100.0}
    if container:
        merged = list(ipaddress.collapse_addresses(child_nets)) if child_nets else []
        used = sum(c.num_addresses for c in merged)
        size = net.num_addresses
    else:
        used = len({h for h in hosts if ipaddress.ip_address(h) in net})
        size = usable(net, is_pool)
    return {"used": used, "size": size, "percent": round(100.0 * used / size, 1) if size else 0.0}


def overlaps(net: Net, others: Iterable[tuple[int, Net]]) -> list[int]:
    """Ids of prefixes equal to `net` (duplicates). Nesting is the hierarchy, not an overlap."""
    return [i for i, p in others if p == net]


def available_prefixes(net: Net, child_nets: list[Net]) -> list[Net]:
    """The free space of `net`, as the largest aligned blocks."""
    free = [net]
    for c in ipaddress.collapse_addresses(child_nets) if child_nets else []:
        nxt = []
        for f in free:
            if c.subnet_of(f):
                nxt.extend(f.address_exclude(c))
            elif f.subnet_of(c):
                continue
            else:
                nxt.append(f)
        free = nxt
    return sorted(free, key=lambda n: (int(n.network_address), n.prefixlen))


def first_available_prefix(net: Net, child_nets: list[Net], length: int) -> Net | None:
    if length < net.prefixlen or length > net.max_prefixlen:
        return None
    for f in available_prefixes(net, child_nets):
        if f.prefixlen <= length:
            return next(f.subnets(new_prefix=length))
    return None


def first_available_ip(net: Net, hosts: Iterable[str], is_pool: bool = False, limit: int = 1) -> list[str]:
    """The lowest free addresses of `net` (skipping network / broadcast unless a pool)."""
    used = {ipaddress.ip_address(h) for h in hosts}
    out: list[str] = []
    first, last = int(net.network_address), int(net.broadcast_address)
    if net.version == 4 and not is_pool and net.prefixlen < 31:
        first, last = first + 1, last - 1
    elif net.version == 6 and not is_pool and net.prefixlen < 127:
        first += 1   # skip the subnet-router anycast address
    cur = first
    cls = ipaddress.IPv4Address if net.version == 4 else ipaddress.IPv6Address
    while cur <= last and len(out) < limit:
        a = cls(cur)
        if a not in used:
            out.append(str(a))
        cur += 1
        if cur - first > 1_000_000:   # a huge, almost full IPv6 block: stop scanning
            break
    return out


def contains_ip(prefixes: Iterable[tuple[int, Net]], host: str) -> list[tuple[int, Net]]:
    """Prefixes containing an address, most specific first."""
    ip = ipaddress.ip_address(host)
    return sorted([(i, p) for i, p in prefixes if p.version == ip.version and ip in p], key=lambda x: -x[1].prefixlen)
