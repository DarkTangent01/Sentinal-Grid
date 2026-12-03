"""Vendor image key comes from device identification only (override → sysObjectID enterprise → sysDescr vendor)."""
from types import SimpleNamespace

from app.switches.fingerprints import BRAND_KEYS, MANUFACTURERS, brand, brand_of


def test_enterprise_number_decides_the_image():
    b = brand("generic", "1.3.6.1.4.1.9.1.2494", confidence="exact")
    assert (b["key"], b["name"], b["source"]) == ("cisco", "Cisco", "sysObjectID enterprise 9")
    assert brand("ruckus", ".1.3.6.1.4.1.1991.1.3.62.2.3.1.1")["key"] == "ruckus"
    # a non-adapter manufacturer still gets its own image
    b = brand("generic", "1.3.6.1.4.1.318.1.3.27")
    assert (b["key"], b["name"]) == ("apc", "APC (Schneider Electric)")


def test_sysdescr_vendor_when_no_enterprise_and_override_wins():
    assert brand("juniper", "")["key"] == "juniper"
    assert brand("juniper", "")["source"] == "sysDescr"
    b = brand("cisco", "1.3.6.1.4.1.9.1.1", vendor_override="ruckus")
    assert (b["key"], b["source"]) == ("ruckus", "administrator override")


def test_unidentified_and_generic_agents_have_no_vendor_image():
    assert brand("unknown", "")["key"] == ""
    assert brand("unknown", "")["source"] == "not identified"
    # net-snmp is an agent, not a manufacturer
    b = brand("generic", "1.3.6.1.4.1.8072.3.2.10", manufacturer="net-snmp")
    assert b["key"] == "" and b["name"] == "net-snmp"


def test_every_brand_key_is_a_known_manufacturer_and_rows_work():
    assert set(BRAND_KEYS) <= set(MANUFACTURERS)
    sw = SimpleNamespace(vendor="fortinet", sys_object_id="1.3.6.1.4.1.12356.101.1.1000", vendor_override="", id_confidence="exact",
                         health={"identity": {"manufacturer": "Fortinet"}})
    assert brand_of(sw) == {"key": "fortinet", "name": "Fortinet", "source": "sysObjectID enterprise 12356", "confidence": "exact"}
