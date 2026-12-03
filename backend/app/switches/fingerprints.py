"""Device fingerprint registry: sysObjectID / sysDescr → vendor, product family, device type, OS, version, model.

Identification order (most reliable first):
  1. sysObjectID subtree rules (an exact product subtree, e.g. FortiGate products under FORTINET-FORTIGATE-MIB fgModel).
  2. Enterprise number in sysObjectID (1.3.6.1.4.1.<n>.…) → vendor. Reliable for the vendor, not for the family.
  3. sysDescr patterns, only to refine the family / OS / version within the vendor already known, or — with low confidence —
     when sysObjectID is missing or belongs to a generic agent (net-snmp).
  4. Unknown → vendor "generic": baseline standard-MIB monitoring still applies.

Confidence: "exact" (sysObjectID product subtree), "family" (vendor from sysObjectID + family from sysDescr / model),
"vendor" (vendor only), "descr" (sysDescr only, no sysObjectID evidence), "unknown".
Administrators can override vendor and family per device (Switch.vendor_override / family_override); the poller then
reports when the device's own answers contradict the override (profile compatibility).

New vendors register an EnterpriseRule / OidRule / DescrRule here and an adapter in collect.ADAPTERS; the engine
does not change.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

DEVICE_TYPES = ("switch", "l3switch", "router", "firewall", "wlc", "ap", "server", "linux", "windows", "printer", "ups", "load_balancer",
                "storage", "hypervisor", "appliance", "iot", "other")
DEVICE_TYPE_LABELS = {"switch": "Switch", "l3switch": "Layer 3 switch", "router": "Router", "firewall": "Firewall", "wlc": "Wireless controller",
                      "ap": "Access point", "server": "Server", "linux": "Linux server", "windows": "Windows server", "printer": "Printer",
                      "ups": "UPS", "load_balancer": "Load balancer", "storage": "Storage system", "hypervisor": "Hypervisor",
                      "appliance": "Network appliance", "iot": "IoT / building device", "other": "Generic SNMP device"}
VENDORS = ("cisco", "fortinet", "juniper", "ruckus", "generic")


@dataclass(frozen=True)
class EnterpriseRule:
    enterprise: int
    vendor: str
    note: str = ""


@dataclass(frozen=True)
class OidRule:
    prefix: str             # sysObjectID subtree
    vendor: str
    family: str
    device_type: str
    source: str             # MIB that defines the subtree


@dataclass(frozen=True)
class DescrRule:
    vendor: str
    pattern: str            # regex on sysDescr
    family: str
    device_type: str
    os: str = ""


ENTERPRISES = [
    EnterpriseRule(9, "cisco", "ciscoProducts (CISCO-SMI)"),
    EnterpriseRule(12356, "fortinet", "fortinet (FORTINET-CORE-MIB)"),
    EnterpriseRule(2636, "juniper", "juniperMIB (JUNIPER-SMI)"),
    EnterpriseRule(1991, "ruckus", "foundry (FOUNDRY-SN-ROOT-MIB): Ruckus ICX / FastIron"),
    EnterpriseRule(25053, "ruckus", "ruckusRootMIB (RUCKUS-ROOT-MIB): Ruckus wireless (SmartZone / standalone AP)"),
]
ENTERPRISE = {e.enterprise: e for e in ENTERPRISES}

OID_RULES = [
    OidRule("1.3.6.1.4.1.12356.101.1", "fortinet", "FortiGate", "firewall", "FORTINET-FORTIGATE-MIB fgModel"),
    OidRule("1.3.6.1.4.1.12356.106.1", "fortinet", "FortiSwitch", "switch", "FORTINET-FORTISWITCH-MIB fsModel"),
    OidRule("1.3.6.1.4.1.2636.1.1.1", "juniper", "", "", "JUNIPER-CHASSIS-DEFINES-MIB jnxProductName (family from sysDescr)"),
]

DESCR_RULES = [
    # Cisco
    DescrRule("cisco", r"C9800|Catalyst\s+9800|C9800-CL", "Catalyst 9800 WLC", "wlc", "IOS-XE"),
    DescrRule("cisco", r"NX-OS|Nexus", "Nexus", "switch", "NX-OS"),
    DescrRule("cisco", r"Adaptive Security Appliance|Firepower", "ASA / Firepower", "firewall", "ASA"),
    DescrRule("cisco", r"\b(ISR|ASR|C8[0-9]{3})\b|Cisco IOS Software.*(ISR|ASR)", "ISR / ASR router", "router", "IOS-XE"),
    DescrRule("cisco", r"Catalyst|C9[0-9]{3}|C[23][0-9]{3}|IE-[0-9]{4}|Cisco IOS", "Catalyst", "switch", "IOS"),
    # Fortinet (when sysObjectID is not a product subtree)
    DescrRule("fortinet", r"FortiSwitch|FS-?[0-9]{3}", "FortiSwitch", "switch", "FortiSwitchOS"),
    DescrRule("fortinet", r"FortiGate|FGT|FortiOS", "FortiGate", "firewall", "FortiOS"),
    # Juniper: "Juniper Networks, Inc. ex4300-48p Ethernet Switch, kernel JUNOS 21.4R3-S4 ..."
    DescrRule("juniper", r"\bex[0-9]{4}", "EX", "switch", "Junos"),
    DescrRule("juniper", r"\bqfx[0-9]{4,5}", "QFX", "switch", "Junos"),
    DescrRule("juniper", r"\bsrx[0-9]{3,4}", "SRX", "firewall", "Junos"),
    DescrRule("juniper", r"\bmx[0-9]{2,4}", "MX", "router", "Junos"),
    # Ruckus
    DescrRule("ruckus", r"\bICX\s?[0-9]{4}", "ICX", "switch", "FastIron"),
    DescrRule("ruckus", r"SmartZone|vSZ|SZ-?[0-9]{3}", "SmartZone", "wlc", "SmartZone"),
    DescrRule("ruckus", r"Ruckus.*(R[0-9]{3}|T[0-9]{3}|ZoneFlex|Unleashed)", "Ruckus AP", "ap", "Ruckus AP"),
]

VERSION_PATTERNS = {
    "cisco": r"Version\s+([0-9][0-9A-Za-z.()]*)",
    "fortinet": r"\bv([0-9]+\.[0-9]+\.[0-9]+)",
    "juniper": r"JUNOS\s+([0-9][0-9A-Za-z.\-]*)",
    "ruckus": r"Version\s+([0-9]{2}\.[0-9]+\.[0-9]+[0-9A-Za-z]*)",
}
MODEL_PATTERNS = {
    "cisco": r"\b((?:WS-)?C\d{4}[A-Z]?(?:-[A-Z0-9+]+)*|C9\d{3}[A-Z]*(?:-[A-Z0-9+]+)*|IE-\d{4}[-A-Z0-9]*|N[3579]K-[A-Z0-9-]+)\b",
    "fortinet": r"\b(FortiGate-[0-9A-Z]+|FGT[0-9A-Z]+|FortiSwitch-[0-9A-Z-]+|FS-?[0-9]{3}[A-Z0-9-]*)\b",
    "juniper": r"\b((?:ex|qfx|srx|mx)[0-9][0-9a-z\-]*)",
    "ruckus": r"\b(ICX\s?\d{4}[A-Z0-9-]*)",
}


# Manufacturer and device category for every other SNMP device. These never select a vendor adapter (those exist only
# for the vendors above): such devices get standard-MIB monitoring (IF-MIB, HOST-RESOURCES, ENTITY, UPS-MIB, Printer-MIB).
# enterprise → (manufacturer, default category or "")
MANUFACTURERS: dict[int, tuple[str, str]] = {
    9: ("Cisco", ""), 12356: ("Fortinet", ""), 2636: ("Juniper", ""), 1991: ("Ruckus", ""), 25053: ("Ruckus", ""),
    8072: ("net-snmp", ""), 2021: ("net-snmp (UCD)", ""), 311: ("Microsoft", "windows"), 6876: ("VMware", "hypervisor"),
    318: ("APC (Schneider Electric)", "ups"), 534: ("Eaton", "ups"), 935: ("Vertiv / Liebert", "ups"), 4555: ("Socomec", "ups"),
    11: ("HP / HPE", ""), 47196: ("HPE Aruba", ""), 14823: ("Aruba", "wlc"), 674: ("Dell", "server"), 6027: ("Dell EMC Networking", "switch"),
    1602: ("Canon", "printer"), 2435: ("Brother", "printer"), 367: ("Ricoh", "printer"), 1347: ("Kyocera", "printer"), 253: ("Xerox", "printer"),
    641: ("Lexmark", "printer"), 18334: ("Konica Minolta", "printer"), 789: ("NetApp", "storage"), 6574: ("Synology", "storage"),
    24681: ("QNAP", "storage"), 3375: ("F5", "load_balancer"), 5951: ("Citrix NetScaler", "load_balancer"), 22610: ("A10 Networks", "load_balancer"),
    25461: ("Palo Alto Networks", "firewall"), 2620: ("Check Point", "firewall"), 8741: ("SonicWall", "firewall"), 14988: ("MikroTik", "router"),
    41112: ("Ubiquiti", ""), 30065: ("Arista", "switch"), 2011: ("Huawei", ""), 25506: ("H3C", "switch"), 1916: ("Extreme Networks", "switch"),
    4526: ("Netgear", "switch"), 171: ("D-Link", "switch"), 11863: ("TP-Link", "switch"), 12325: ("pfSense / BSD", "firewall"),
    2604: ("Sophos", "firewall"), 43: ("3Com", "switch"), 5624: ("Enterasys", "switch"), 3076: ("Cisco (Altiga)", "appliance"),
    10002: ("Ubiquiti (Frogfoot)", "ap"), 26543: ("IBM", "server"), 232: ("HPE (Compaq) servers", "server"), 2: ("IBM", "server"),
    5528: ("Netbotz (APC)", "iot"), 20916: ("AVTECH", "iot"), 21796: ("Raritan", "iot"), 13742: ("Raritan PDU", "iot"),
}
# sysDescr → category, for generic agents or vendors without a default category (first match wins)
CATEGORY_RULES: list[tuple[str, str, str]] = [
    (r"ESXi|VMware ESX", "hypervisor", "ESXi"),
    (r"Hardware:.*Software: Windows|Microsoft Windows|Windows Server", "windows", "Windows"),
    (r"LaserJet|OfficeJet|PageWide|Jetdirect|imageRUNNER|MFC-|HL-[0-9]|Aficio|ECOSYS|TASKalfa|WorkCentre|VersaLink|bizhub|Printer", "printer", ""),
    (r"\bUPS\b|Smart-UPS|Symmetra|Network Management Card|Powerware|Galaxy", "ups", ""),
    (r"ProCurve|Aruba.*Switch|JL[0-9]{3}A|Comware|Arista|EdgeSwitch|CRS[0-9]{3}|S[0-9]{4}.*Huawei", "switch", ""),
    (r"RouterOS|EdgeRouter|VyOS|Huawei.*AR[0-9]", "router", ""),
    (r"pfSense|OPNsense|PAN-OS|Palo Alto|SonicOS|Check Point|Gaia|Sophos", "firewall", ""),
    (r"BIG-IP|NetScaler|Citrix ADC|ACOS", "load_balancer", ""),
    (r"Data ONTAP|NetApp|Synology|DSM [0-9]|QTS|TrueNAS|FreeNAS", "storage", ""),
    (r"UniFi|\bUAP\b|AirOS|Access Point", "ap", ""),
    (r"Linux|Ubuntu|Debian|CentOS|Red Hat|Rocky|AlmaLinux|SUSE", "linux", "Linux"),
    (r"FreeBSD|OpenBSD|NetBSD|SunOS|Solaris|AIX|HP-UX", "server", ""),
]


def enterprise_of(oid: str) -> int | None:
    m = re.match(r"^\.?1\.3\.6\.1\.4\.1\.(\d+)(?:\.|$)", oid or "")
    return int(m.group(1)) if m else None


def identify(sys_object_id: str, sys_descr: str, *, vendor_override: str = "", family_override: str = "") -> dict:
    oid, d = (sys_object_id or "").lstrip("."), sys_descr or ""
    out = {"vendor": "generic", "family": "", "device_type": "other", "model": "", "firmware": "", "os": "", "confidence": "unknown",
           "matched_by": "", "enterprise": enterprise_of(oid)}
    ent = ENTERPRISE.get(out["enterprise"] or -1)
    if ent:
        out.update(vendor=ent.vendor, confidence="vendor", matched_by=f"sysObjectID enterprise {ent.enterprise} ({ent.note})")
    rule = next((r for r in OID_RULES if oid == r.prefix or oid.startswith(r.prefix + ".")), None)
    if rule:
        out.update(vendor=rule.vendor, confidence="exact" if rule.family else out["confidence"] if ent else "vendor",
                   matched_by=f"sysObjectID {rule.prefix} ({rule.source})")
        if rule.family:
            out.update(family=rule.family, device_type=rule.device_type)
    if not out["family"]:
        cands = [r for r in DESCR_RULES if (out["vendor"] == "generic" or r.vendor == out["vendor"]) and re.search(r.pattern, d, re.I)]
        if cands:
            r = cands[0]
            if out["vendor"] == "generic":
                out.update(vendor=r.vendor, confidence="descr", matched_by=f"sysDescr /{r.pattern}/ (no vendor sysObjectID)")
            else:
                out.update(confidence="family", matched_by=out["matched_by"] + f"; family from sysDescr /{r.pattern}/")
            out.update(family=r.family, device_type=r.device_type, os=r.os)
    if not out["os"]:
        out["os"] = next((r.os for r in DESCR_RULES if r.vendor == out["vendor"] and r.family == out["family"] and r.os), "")
    if out["vendor"] == "cisco" and out["family"] in ("Catalyst", "Catalyst 9800 WLC", "ISR / ASR router"):
        out["os"] = "IOS-XE" if re.search(r"IOS[ -]XE|IOSXE", d) else out["os"] or "IOS"
    vp = VERSION_PATTERNS.get(out["vendor"])
    if vp and (m := re.search(vp, d, re.I)):
        out["firmware"] = m.group(1).rstrip(",")
    mp = MODEL_PATTERNS.get(out["vendor"])
    if mp and (m := re.search(mp, d, re.I)):
        out["model"] = m.group(1).replace(" ", "")
    m = MANUFACTURERS.get(out["enterprise"] or -1)
    out["manufacturer"] = m[0] if m else ({"cisco": "Cisco", "fortinet": "Fortinet", "juniper": "Juniper", "ruckus": "Ruckus"}.get(out["vendor"], ""))
    if out["device_type"] in ("", "other"):
        cat = next(((t, os_) for pat, t, os_ in CATEGORY_RULES if re.search(pat, d, re.I)), None)
        if cat:
            out["device_type"] = cat[0]
            out["os"] = out["os"] or cat[1]
            out["matched_by"] = (out["matched_by"] + "; " if out["matched_by"] else "") + "device category from sysDescr"
        elif m and m[1]:
            out["device_type"] = m[1]
            out["matched_by"] = (out["matched_by"] + "; " if out["matched_by"] else "") + f"device category of enterprise {out['enterprise']} ({m[0]})"
    if vendor_override:
        if vendor_override != out["vendor"] and out["vendor"] != "generic":
            out["override_conflict"] = f"device identifies as {out['vendor']}, overridden to {vendor_override}"
        out.update(vendor=vendor_override, confidence="override", matched_by="administrator override")
    if family_override:
        out.update(family=family_override, confidence="override", matched_by="administrator override")
    return out


def catalogue() -> dict:
    return {"enterprises": [e.__dict__ for e in ENTERPRISES], "oid_rules": [r.__dict__ for r in OID_RULES],
            "descr_rules": [r.__dict__ for r in DESCR_RULES], "vendors": list(VENDORS), "device_types": list(DEVICE_TYPES),
            "device_type_labels": DEVICE_TYPE_LABELS, "manufacturers": {str(k): v[0] for k, v in MANUFACTURERS.items()}}


# Vendor image key per enterprise number (the UI draws one mark per key). Generic agents (net-snmp, UCD) are not a
# manufacturer, so they have no key: the device shows its device-type image instead.
BRAND_KEYS: dict[int, str] = {
    9: "cisco", 3076: "cisco", 12356: "fortinet", 2636: "juniper", 1991: "ruckus", 25053: "ruckus", 311: "microsoft",
    6876: "vmware", 318: "apc", 5528: "apc", 534: "eaton", 935: "vertiv", 4555: "socomec", 11: "hpe", 232: "hpe", 47196: "aruba",
    14823: "aruba", 674: "dell", 6027: "dell", 1602: "canon", 2435: "brother", 367: "ricoh", 1347: "kyocera", 253: "xerox",
    641: "lexmark", 18334: "konica", 789: "netapp", 6574: "synology", 24681: "qnap", 3375: "f5", 5951: "citrix", 22610: "a10",
    25461: "paloalto", 2620: "checkpoint", 8741: "sonicwall", 14988: "mikrotik", 41112: "ubiquiti", 10002: "ubiquiti",
    30065: "arista", 2011: "huawei", 25506: "h3c", 1916: "extreme", 4526: "netgear", 171: "dlink", 11863: "tplink",
    12325: "pfsense", 2604: "sophos", 43: "3com", 5624: "enterasys", 26543: "ibm", 2: "ibm", 20916: "avtech", 21796: "raritan",
    13742: "raritan",
}
_ADAPTER_NAME = {"cisco": "Cisco", "fortinet": "Fortinet", "juniper": "Juniper", "ruckus": "Ruckus"}


def brand(vendor: str, sys_object_id: str, *, vendor_override: str = "", manufacturer: str = "", confidence: str = "") -> dict:
    """Which vendor image a device gets, from its identification only (never from its name or address).

    Order: administrator vendor override → sysObjectID enterprise number → vendor identified from sysDescr → none.
    `key` is "" when the device is not identified as a known manufacturer; the UI then shows the device-type image."""
    if vendor_override in _ADAPTER_NAME:
        return {"key": vendor_override, "name": _ADAPTER_NAME[vendor_override], "source": "administrator override", "confidence": "override"}
    ent = enterprise_of(sys_object_id)
    if ent is not None and ent in BRAND_KEYS:
        name = MANUFACTURERS.get(ent, (_ADAPTER_NAME.get(BRAND_KEYS[ent], ""), ""))[0]
        return {"key": BRAND_KEYS[ent], "name": name, "source": f"sysObjectID enterprise {ent}", "confidence": confidence or "vendor"}
    if vendor in _ADAPTER_NAME:
        return {"key": vendor, "name": _ADAPTER_NAME[vendor], "source": "sysDescr", "confidence": confidence or "descr"}
    return {"key": "", "name": manufacturer or "", "source": "not identified" if vendor in ("", "unknown") else "no vendor match",
            "confidence": confidence or "unknown"}


def brand_of(sw) -> dict:
    """brand() for a Switch row."""
    ident = (sw.health or {}).get("identity") or {}
    return brand(sw.vendor or "", sw.sys_object_id or "", vendor_override=sw.vendor_override or "",
                 manufacturer=ident.get("manufacturer") or "", confidence=sw.id_confidence or "")
