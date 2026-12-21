"""Device components from device type templates: interfaces (sim_interfaces) and console / power ports (sim_ports)."""
from __future__ import annotations

import re

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..db.models import SimComponentTemplate, SimInterface, SimPort


_LAG = re.compile(r"^(port-channel|portchannel|po\d|bond\d|ae\d|lag\d|trk\d|bridge-aggregation)", re.I)
_VIRTUAL = re.compile(r"^(vlan\d|vlanif|loopback|lo\d|ve\d|ve |svi|tunnel|tu\d|null|nve|irb|bvi|vif)", re.I)
_WIRELESS = re.compile(r"^(wlan|radio|wifi)", re.I)


def kind_of(name: str, type_: str = "") -> str:
    t = (type_ or "").lower()
    if t == "lag" or _LAG.match(name or ""):
        return "lag"
    if t == "virtual" or _VIRTUAL.match(name or ""):
        return "virtual"
    if t.startswith("ieee802.11") or _WIRELESS.match(name or ""):
        return "wireless"
    return "physical"


async def instantiate(s: AsyncSession, device_id: int, device_type_id: int) -> dict:
    """Add the type's components the device does not have yet (by name). Existing components are left as they are."""
    tpls = (await s.execute(select(SimComponentTemplate).where(SimComponentTemplate.device_type_id == device_type_id)
                            .order_by(SimComponentTemplate.id))).scalars().all()
    have_if = set((await s.execute(select(SimInterface.name).where(SimInterface.device_id == device_id))).scalars())
    have_port = {(k, n) for k, n in (await s.execute(select(SimPort.kind, SimPort.name).where(SimPort.device_id == device_id))).all()}
    added = {"interfaces": 0, "ports": 0}
    for t in tpls:
        if t.kind == "interface":
            if t.name in have_if:
                continue
            s.add(SimInterface(device_id=device_id, name=t.name, type=t.type, kind=kind_of(t.name, t.type), mgmt_only=t.mgmt_only,
                               description=t.description, source="template"))
            have_if.add(t.name)
            added["interfaces"] += 1
        else:
            if (t.kind, t.name) in have_port:
                continue
            s.add(SimPort(device_id=device_id, kind=t.kind, name=t.name, type=t.type, description=t.description, source="template"))
            have_port.add((t.kind, t.name))
            added["ports"] += 1
    return added
