"""SIM vocabularies, validation helpers, custom-field validation and the default catalogue."""
from __future__ import annotations

import ipaddress
import re
from datetime import date

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..db.models import SimCustomField, SimDeviceRole, SimManufacturer

SITE_STATUS = ("planned", "staging", "active", "decommissioning", "retired")
DEVICE_STATUS = ("planned", "staged", "active", "offline", "failed", "inventory", "decommissioning", "decommissioned")
LIFECYCLE = ("procured", "deployed", "in_service", "end_of_sale", "end_of_support", "end_of_life", "retired")
LOCATION_KINDS = ("building", "floor", "room", "area")
COMPONENT_KINDS = ("interface", "console", "power_port", "power_outlet")
CATEGORIES = {
    "router": "Router", "core_switch": "Core switch", "distribution_switch": "Distribution switch",
    "access_switch": "Access switch", "firewall": "Firewall", "wireless_controller": "Wireless controller",
    "access_point": "Wireless access point", "load_balancer": "Load balancer", "server": "Server",
    "storage": "Storage system", "appliance": "Network appliance", "other": "Other infrastructure",
}
CUSTOM_FIELD_TYPES = ("text", "integer", "boolean", "date", "select", "url")
CUSTOM_FIELD_OBJECTS = ("device", "site")
# M2-M8 vocabularies
INTERFACE_KINDS = ("physical", "lag", "virtual", "wireless")
INTERFACE_MODES = ("", "access", "tagged", "tagged-all")
VLAN_STATUS = ("active", "reserved", "deprecated")
PREFIX_STATUS = ("container", "active", "reserved", "deprecated")
IP_STATUS = ("active", "reserved", "deprecated", "dhcp", "slaac")
IP_ROLES = ("", "loopback", "secondary", "anycast", "vip", "vrrp", "hsrp", "glbp")
CABLE_STATUS = ("planned", "connected", "decommissioning")
CABLE_TYPES = ("", "cat5e", "cat6", "cat6a", "cat7", "dac-active", "dac-passive", "mmf", "mmf-om3", "mmf-om4", "smf",
               "smf-os2", "aoc", "coaxial", "power")
LENGTH_UNITS = ("m", "cm", "ft", "in")
CIRCUIT_STATUS = ("planned", "provisioning", "active", "offline", "deprovisioning", "decommissioned")
RACK_STATUS = ("planned", "active", "reserved", "deprecated")
RACK_WIDTHS = (10, 19, 21, 23)
POWER_FEED_STATUS = ("planned", "active", "offline", "failed")
INVENTORY_KINDS = ("chassis", "module", "power_supply", "fan", "transceiver", "stack_member", "other")
RECON_STATUS = ("pending", "approved", "rejected", "applied", "superseded", "failed")
DISCOVERY_COLLECT = ("identity", "interfaces", "ip_addresses", "vlans", "inventory", "cables")

COLOR = re.compile(r"^#[0-9a-fA-F]{6}$")
FIELD_NAME = re.compile(r"^[a-z][a-z0-9_]{0,63}$")

DEFAULT_MANUFACTURERS = ("Cisco", "Ruckus", "Fortinet", "Palo Alto Networks", "Juniper", "Aruba", "HPE", "Arista")
DEFAULT_ROLES = [  # (name, category, colour)
    ("Router", "router", "#0ea5e9"), ("Core Switch", "core_switch", "#6366f1"),
    ("Distribution Switch", "distribution_switch", "#8b5cf6"), ("Access Switch", "access_switch", "#a78bfa"),
    ("Firewall", "firewall", "#ef4444"), ("Wireless Controller", "wireless_controller", "#14b8a6"),
    ("Access Point", "access_point", "#2dd4bf"), ("Load Balancer", "load_balancer", "#f59e0b"),
    ("Server", "server", "#64748b"), ("Storage", "storage", "#78716c"), ("Network Appliance", "appliance", "#22c55e"),
    ("Other", "other", "#94a3b8"),
]


def slugify(v: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", (v or "").lower()).strip("-")
    return s[:120] or "item"


def valid_ip(v: str) -> str:
    """'' or a single IPv4 / IPv6 address (normalised)."""
    v = (v or "").strip()
    if not v:
        return ""
    try:
        return str(ipaddress.ip_address(v))
    except ValueError:
        raise ValueError("not an IPv4 or IPv6 address")


async def ensure_defaults(s: AsyncSession) -> None:
    """Seed the reference catalogue once (only while each table is empty, so deleting an entry is respected)."""
    if not (await s.execute(select(func.count(SimManufacturer.id)))).scalar_one():
        s.add_all([SimManufacturer(name=n, slug=slugify(n)) for n in DEFAULT_MANUFACTURERS])
    if not (await s.execute(select(func.count(SimDeviceRole.id)))).scalar_one():
        s.add_all([SimDeviceRole(name=n, slug=slugify(n), category=c, color=col) for n, c, col in DEFAULT_ROLES])
    await s.commit()


async def check_custom_fields(s: AsyncSession, object_type: str, values: dict, *, creating: bool, current: dict | None = None) -> dict:
    """Validate custom field values against their definitions; returns the merged, normalised dict. Unknown keys and
    wrong types are a ValueError; required fields must be set on create."""
    defs = {d.name: d for d in (await s.execute(select(SimCustomField).where(SimCustomField.object_type == object_type))).scalars()}
    out = dict(current or {})
    for k, v in (values or {}).items():
        d = defs.get(k)
        if d is None:
            raise ValueError(f"unknown custom field: {k}")
        if v is None or v == "":
            out.pop(k, None)
            continue
        out[k] = _cf_value(d, v)
    if creating or values:
        missing = [d.name for d in defs.values() if d.required and out.get(d.name) in (None, "")]
        if missing:
            raise ValueError(f"required custom field(s) missing: {', '.join(sorted(missing))}")
    return out


def _cf_value(d: SimCustomField, v):
    t = d.type
    if t == "text":
        if not isinstance(v, str) or len(v) > 1000:
            raise ValueError(f"{d.name}: text up to 1000 characters")
        return v
    if t == "integer":
        if isinstance(v, bool) or not isinstance(v, int):
            raise ValueError(f"{d.name}: integer expected")
        return v
    if t == "boolean":
        if not isinstance(v, bool):
            raise ValueError(f"{d.name}: true or false expected")
        return v
    if t == "date":
        try:
            return date.fromisoformat(str(v)).isoformat()
        except ValueError:
            raise ValueError(f"{d.name}: date YYYY-MM-DD expected")
    if t == "select":
        if v not in (d.choices or []):
            raise ValueError(f"{d.name}: one of {', '.join(map(str, d.choices or []))}")
        return v
    if t == "url":
        if not isinstance(v, str) or not re.match(r"^https?://[^\s]{1,2000}$", v):
            raise ValueError(f"{d.name}: http(s) URL expected")
        return v
    raise ValueError(f"{d.name}: unsupported field type {t}")
