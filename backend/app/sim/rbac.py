"""SIM roles and permissions, enforced on every /api/sim route.

Every account with the SIM product can read inventory (sim.view). Everything else needs a SIM role (User.sim_roles).
Sentinel administrators (User.role == "admin") are SIM administrators. User site scope (User.sites, products.site_scope)
also limits SIM: a scoped account sees and changes only the sites in its list, and the devices at those sites.
"""
from __future__ import annotations

from fastapi import Depends, HTTPException

from ..api.deps import current_user
from ..db.models import User
from ..products import products_of, site_allowed

PERMISSIONS = (
    "sim.view",              # inventory, sites, catalogue, IPAM, topology, reports, dashboard
    "sim.history.view",      # object change history
    "sim.device.manage",     # devices, their interfaces, ports, hardware items and cables; NMS link and import; CSV import
    "sim.dcim.manage",       # regions, sites, locations, racks, power, providers and circuits
    "sim.ipam.manage",       # VRFs, tenants, prefixes, IP addresses, VLAN groups and VLANs
    "sim.catalog.manage",    # manufacturers, device types and their components, device roles, tags
    "sim.discovery.run",     # run discovery jobs now
    "sim.discovery.manage",  # create, change and schedule discovery jobs
    "sim.reconcile.approve", # approve / reject discovered differences (reconciliation)
    "sim.settings.manage",   # custom fields, SIM settings
)
_ALL = set(PERMISSIONS)
_BASE = {"sim.view"}
ROLES: dict[str, dict] = {
    "sim_admin": {"label": "SIM Administrator", "permissions": _ALL,
                  "description": "Full SIM management, including settings and custom fields."},
    "network_admin": {"label": "Network Administrator", "permissions": _ALL - {"sim.settings.manage"},
                      "description": "Create and modify all infrastructure, schedule discovery and approve reconciliation."},
    "network_engineer": {"label": "Network Engineer", "permissions": _BASE | {
        "sim.history.view", "sim.device.manage", "sim.ipam.manage", "sim.discovery.run", "sim.reconcile.approve"},
        "description": "Manage devices, interfaces, cabling and IPAM; run discovery and review its differences."},
    "network_operator": {"label": "Network Operator", "permissions": _BASE | {"sim.history.view", "sim.discovery.run"},
                         "description": "Read inventory and run permitted discovery jobs."},
    "auditor": {"label": "Auditor", "permissions": _BASE | {"sim.history.view"},
                "description": "Read-only access to inventory and change history."},
}


def roles_of(user: User) -> list[str]:
    if getattr(user, "role", "") == "admin":
        return ["sim_admin"]
    return sorted(r for r in (getattr(user, "sim_roles", None) or []) if r in ROLES)


def permissions_of(user: User) -> set[str]:
    if getattr(user, "role", "") == "admin":
        return set(_ALL)
    if "sim" not in products_of(user):
        return set()
    out = set(_BASE)
    for r in roles_of(user):
        out |= ROLES[r]["permissions"]
    return out


def has(user: User, perm: str) -> bool:
    if perm not in _ALL:
        raise ValueError(f"unknown permission {perm}")
    return perm in permissions_of(user)


def require(perm: str):
    """Route dependency: the caller holds a SIM permission."""
    if perm not in _ALL:
        raise ValueError(f"unknown permission {perm}")

    async def dep(user: User = Depends(current_user)) -> User:
        if perm not in permissions_of(user):
            raise HTTPException(403, f"SIM permission required: {perm}")
        return user
    return dep


def check_site(user: User, site_name: str | None) -> None:
    """403 unless the caller's site scope includes the site."""
    if not site_allowed(user, site_name):
        raise HTTPException(403, "this site is outside your site scope")


def validate_roles(values: list[str]) -> list[str]:
    vals = sorted(set(values or []))
    bad = [v for v in vals if v not in ROLES]
    if bad:
        raise ValueError(f"unknown SIM role(s): {', '.join(bad)}")
    return vals


def _register() -> None:
    """/auth/me lists this product's permissions for the UI (navigation only; routes check with require())."""
    from ..api.auth import PERMISSION_SOURCES
    if permissions_of not in PERMISSION_SOURCES:
        PERMISSION_SOURCES.append(permissions_of)


_register()
