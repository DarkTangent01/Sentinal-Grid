"""Sentinel SIM operations (M5-M8): discovery jobs and runs, the reconciliation queue, reports (JSON / CSV), CSV import
and NMS registration hand-off. docs/SIM_API.md.

No `from __future__ import annotations`: request models are passed to the CRUD factory (api/sim_crud.py).
"""
import csv
import io

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..db.models import (SimCircuit, SimCircuitTermination, SimDevice, SimDeviceRole, SimDeviceType, SimDiscoveryJob, SimDiscoveryRun,
                         SimInterface, SimIpAddress, SimManufacturer, SimPrefix, SimProvider, SimRack, SimReconChange, SimSite,
                         SimVlan, SimVlanGroup, SimVrf, Switch, User)
from ..db.pg import get_session
from ..sim import catalog as C
from ..sim import discovery as D
from ..sim import history as H
from ..sim import rbac
from .deps import client_ip, csv_safe, iso
from .sim import MAX_LIMIT, VIEW, _commit, _device_validate, _get, now
from .sim_crud import Crud, check_site_id, ser, visible_site_ids
from .sim_dcim import _rack_decorate, topology
from .sim_ipam import _prefix_decorate, ip_check, prefix_check, vlan_check

router = APIRouter(prefix="/api/sim", tags=["sim"])
RUN = rbac.require("sim.discovery.run")
APPROVE = rbac.require("sim.reconcile.approve")


def _422(msg):
    raise HTTPException(422, msg)


# ------------------------------------------------------------------ discovery jobs
class JobIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    enabled: bool = True
    interval_minutes: int = Field(0, ge=0, le=7 * 24 * 60)
    site_ids: list[int] = Field(default_factory=list, max_length=500)
    device_ids: list[int] = Field(default_factory=list, max_length=5000)
    collect: list[str] = Field(default_factory=lambda: list(C.DISCOVERY_COLLECT))
    description: str = Field("", max_length=4000)


class JobPatch(BaseModel):
    name: str | None = Field(None, min_length=1, max_length=128)
    enabled: bool | None = None
    interval_minutes: int | None = Field(None, ge=0, le=7 * 24 * 60)
    site_ids: list[int] | None = Field(None, max_length=500)
    device_ids: list[int] | None = Field(None, max_length=5000)
    collect: list[str] | None = None
    description: str | None = Field(None, max_length=4000)
    version: str | None = None


async def _job_validate(s, user, data, obj):
    if data.get("collect") is not None:
        bad = set(data["collect"]) - set(C.DISCOVERY_COLLECT)
        if bad or not data["collect"]:
            _422(f"collect: one or more of {', '.join(C.DISCOVERY_COLLECT)}")
    iv = data.get("interval_minutes")
    if iv is not None and 0 < iv < 15:
        _422("scheduled jobs run at most every 15 minutes (NMS polls inventory hourly)")
    for k, model in (("site_ids", SimSite), ("device_ids", SimDevice)):
        ids = set(data.get(k) or [])
        if ids:
            have = set((await s.execute(select(model.id).where(model.id.in_(ids)))).scalars())
            if ids - have:
                _422(f"unknown {k[:-4]} id(s): {', '.join(map(str, sorted(ids - have)))}")
    if not obj:
        data["created_by"] = user.username
    enabled = data.get("enabled", obj.enabled if obj else True)
    interval = data.get("interval_minutes", obj.interval_minutes if obj else 0)
    data["next_run_at"] = now() if enabled and interval else None
    return data


async def _job_decorate(s, rows, items, detail=False):
    last = {}
    for r in (await s.execute(select(SimDiscoveryRun).where(SimDiscoveryRun.job_id.in_([x.id for x in rows])).order_by(SimDiscoveryRun.id.desc()))).scalars():
        last.setdefault(r.job_id, r)
    for r, it in zip(rows, items):
        lr = last.get(r.id)
        it.update(last_run_at=iso(r.last_run_at), next_run_at=iso(r.next_run_at),
                  last_run={"id": lr.id, "status": lr.status, "stats": lr.stats, "finished_at": iso(lr.finished_at)} if lr else None)
    return items


Crud(router, "/discovery/jobs", SimDiscoveryJob, otype="discovery_job", what="discovery job", perm="sim.discovery.manage", In=JobIn,
     Patch=JobPatch, search=(SimDiscoveryJob.name,), validate=_job_validate, decorate=_job_decorate)


def _run_out(r: SimDiscoveryRun, job_name: str | None = None) -> dict:
    return {"id": r.id, "job_id": r.job_id, "job": job_name, "status": r.status, "trigger": r.trigger, "requested_by": r.requested_by,
            "started_at": iso(r.started_at), "finished_at": iso(r.finished_at), "stats": r.stats, "error": r.error}


@router.post("/discovery/jobs/{jid}/run")
async def job_run(jid: int, request: Request, user: User = Depends(RUN), s: AsyncSession = Depends(get_session)):
    j = await _get(s, SimDiscoveryJob, jid, "discovery job")
    vis = await visible_site_ids(s, user)
    if vis is not None:
        raise HTTPException(403, "site-scoped accounts run discovery for their own sites (POST /discovery/run)")
    r = await D.run(s, requested_by=user.username, trigger="manual", job=j)
    s.add(H.audit_entry(user, "sim_discovery_run", f"job:{j.id} {j.name}", client_ip(request), {"run": r.id, "status": r.status}))
    await _commit(s, "discovery run")
    return _run_out(r, j.name)


class RunIn(BaseModel):
    site_ids: list[int] = Field(default_factory=list, max_length=500)
    device_ids: list[int] = Field(default_factory=list, max_length=5000)
    collect: list[str] = Field(default_factory=lambda: list(C.DISCOVERY_COLLECT))


@router.post("/discovery/run")
async def adhoc_run(body: RunIn, request: Request, user: User = Depends(RUN), s: AsyncSession = Depends(get_session)):
    """Discover now for some devices or sites (default: every device the caller can see that is linked to NMS)."""
    if set(body.collect) - set(C.DISCOVERY_COLLECT) or not body.collect:
        _422(f"collect: one or more of {', '.join(C.DISCOVERY_COLLECT)}")
    vis = await visible_site_ids(s, user)
    sites = body.site_ids
    if vis is not None:
        if set(sites) - vis:
            raise HTTPException(403, "a site is outside your site scope")
        sites = sites or sorted(vis) or [-1]
        if body.device_ids:
            ds = (await s.execute(select(SimDevice.site_id).where(SimDevice.id.in_(body.device_ids)))).scalars().all()
            if set(ds) - vis:
                raise HTTPException(403, "a device is outside your site scope")
    r = await D.run(s, requested_by=user.username, trigger="manual", site_ids=sites or None, device_ids=body.device_ids or None,
                    collect=body.collect)
    s.add(H.audit_entry(user, "sim_discovery_run", f"run:{r.id}", client_ip(request), {"status": r.status, "devices": r.stats.get("devices")}))
    await _commit(s, "discovery run")
    return _run_out(r)


@router.get("/discovery/runs")
async def run_list(job_id: int | None = None, limit: int = Query(50, ge=1, le=MAX_LIMIT), offset: int = Query(0, ge=0),
                   user: User = Depends(VIEW), s: AsyncSession = Depends(get_session)):
    q = select(SimDiscoveryRun, SimDiscoveryJob.name).outerjoin(SimDiscoveryJob, SimDiscoveryJob.id == SimDiscoveryRun.job_id)
    if job_id is not None:
        q = q.where(SimDiscoveryRun.job_id == job_id)
    total = (await s.execute(select(func.count()).select_from(q.subquery()))).scalar_one()
    rows = (await s.execute(q.order_by(SimDiscoveryRun.id.desc()).limit(limit).offset(offset))).all()
    return {"items": [_run_out(r, n) for r, n in rows], "total": total}


@router.get("/discovery/sources")
async def sources(user: User = Depends(VIEW), s: AsyncSession = Depends(get_session)):
    """Which SIM devices discovery can read (linked to an NMS target that has been polled)."""
    vis = await visible_site_ids(s, user)
    q = select(SimDevice, Switch).outerjoin(Switch, Switch.id == SimDevice.nms_device_id).where(SimDevice.archived_at.is_(None))
    if vis is not None:
        q = q.where(SimDevice.site_id.in_(vis or {-1}))
    rows = (await s.execute(q)).all()
    linked = [(d, sw) for d, sw in rows if sw is not None]
    return {"devices": len(rows), "linked": len(linked), "polled": sum(1 for _, sw in linked if sw.last_success_at),
            "never_discovered": sum(1 for d, sw in linked if d.last_discovered_at is None),
            "unlinked": [{"id": d.id, "name": d.name} for d, sw in rows if sw is None][:200]}


# ------------------------------------------------------------------ reconciliation
@router.get("/reconciliation")
async def recon_list(status: str = Query("pending", max_length=16), device_id: int | None = None, object_type: str | None = Query(None, max_length=32),
                     action: str | None = Query(None, max_length=16), run_id: int | None = None, q: str | None = Query(None, max_length=128),
                     limit: int = Query(100, ge=1, le=MAX_LIMIT), offset: int = Query(0, ge=0),
                     user: User = Depends(VIEW), s: AsyncSession = Depends(get_session)):
    base = select(SimReconChange, SimDevice.name).join(SimDevice, SimDevice.id == SimReconChange.device_id)
    vis = await visible_site_ids(s, user)
    if vis is not None:
        base = base.where(SimDevice.site_id.in_(vis or {-1}))
    counts_q = base
    if status != "all":
        base = base.where(SimReconChange.status == status)
    for col, v in ((SimReconChange.device_id, device_id), (SimReconChange.object_type, object_type), (SimReconChange.action, action),
                   (SimReconChange.run_id, run_id)):
        if v is not None:
            base = base.where(col == v)
    if q:
        base = base.where(func.lower(SimReconChange.summary).like(f"%{q.lower()}%"))
    total = (await s.execute(select(func.count()).select_from(base.subquery()))).scalar_one()
    rows = (await s.execute(base.order_by(SimDevice.name, SimReconChange.key, SimReconChange.id).limit(limit).offset(offset))).all()
    sub = counts_q.subquery()
    by_status = dict((await s.execute(select(sub.c.status, func.count()).group_by(sub.c.status))).all())
    pend = counts_q.where(SimReconChange.status == "pending").subquery()
    by_type = dict((await s.execute(select(pend.c.object_type, func.count()).group_by(pend.c.object_type))).all())
    return {"items": [{"id": c.id, "run_id": c.run_id, "device_id": c.device_id, "device": n, "object_type": c.object_type,
                       "object_id": c.object_id, "action": c.action, "key": c.key, "current": c.current, "observed": c.observed,
                       "summary": c.summary, "status": c.status, "created_at": iso(c.created_at), "decided_by": c.decided_by,
                       "decided_at": iso(c.decided_at), "note": c.note, "error": c.error} for c, n in rows],
            "total": total, "by_status": by_status, "pending_by_type": by_type}


class DecideIn(BaseModel):
    ids: list[int] = Field(min_length=1, max_length=1000)
    decision: str = Field(pattern="^(approve|reject)$")
    note: str = Field("", max_length=255)


@router.post("/reconciliation/decide")
async def recon_decide(body: DecideIn, request: Request, user: User = Depends(APPROVE), s: AsyncSession = Depends(get_session)):
    """Approve (apply to SIM) or reject differences. Each approved change is applied on its own: one that can no longer be
    applied is marked failed with the reason, and the others still apply."""
    rows = (await s.execute(select(SimReconChange).where(SimReconChange.id.in_(body.ids)))).scalars().all()
    if len(rows) != len(set(body.ids)):
        raise HTTPException(404, "change not found")
    for c in rows:
        d = await s.get(SimDevice, c.device_id)
        await check_site_id(s, user, d.site_id if d else None)
        if c.status != "pending":
            raise HTTPException(409, f"change {c.id} is already {c.status}")
    out = {"applied": 0, "rejected": 0, "failed": 0, "errors": []}
    ip = client_ip(request)
    for c in sorted(rows, key=lambda c: ({"vlan": 0, "device": 1, "interface": 2, "inventory_item": 3, "ip_address": 4, "cable": 5}.get(c.object_type, 9), c.id)):
        c.decided_by, c.decided_at, c.note = user.username, now(), body.note
        if body.decision == "reject":
            c.status = "rejected"
            out["rejected"] += 1
            continue
        try:
            async with s.begin_nested():
                await D.apply(s, c, user, ip)
            c.status = "applied"
            out["applied"] += 1
        except D.ApplyError as e:
            c.status, c.error = "failed", str(e)[:255]
            out["failed"] += 1
            out["errors"].append(f"{c.summary}: {e}")
    s.add(H.audit_entry(user, f"sim_reconcile_{body.decision}", f"{len(rows)} change(s)", ip, {k: v for k, v in out.items() if k != "errors"}))
    await _commit(s, "reconciliation")
    return out


# ------------------------------------------------------------------ NMS registration (M7)
NMS_VENDOR = {"cisco": "cisco", "ruckus": "ruckus", "fortinet": "fortinet", "juniper": "juniper", "aruba": "aruba", "hpe": "hpe",
              "arista": "arista", "palo alto networks": "paloalto"}


@router.get("/devices/{did}/nms-registration")
async def nms_registration(did: int, user: User = Depends(VIEW), s: AsyncSession = Depends(get_session)):
    """What NMS needs to start monitoring this device, and NMS targets that already look like it. SIM never creates NMS
    targets itself: NMS owns monitoring and its credentials, so registration is completed in NMS by someone with NMS
    access, then linked here."""
    d = await _get(s, SimDevice, did, "device")
    await check_site_id(s, user, d.site_id, write=False)
    site = await s.get(SimSite, d.site_id)
    t = await s.get(SimDeviceType, d.device_type_id)
    m = await s.get(SimManufacturer, t.manufacturer_id)
    role = await s.get(SimDeviceRole, d.role_id)
    conds = [func.lower(Switch.name) == d.name.lower()]
    if d.primary_ip:
        conds.append(Switch.address == d.primary_ip)
    if d.serial:
        conds.append(Switch.serial == d.serial)
    linked = set((await s.execute(select(SimDevice.nms_device_id).where(SimDevice.nms_device_id.is_not(None)))).scalars())
    matches = [{"id": sw.id, "name": sw.name, "address": sw.address, "linked": sw.id in linked}
               for sw in (await s.execute(select(Switch).where(or_(*conds)))).scalars()]
    issues = []
    if not d.primary_ip:
        issues.append("set a management IP first: NMS polls the device at that address")
    if d.status in ("decommissioning", "decommissioned") or d.lifecycle == "retired":
        issues.append("the device is being decommissioned; it should not be registered for monitoring")
    return {"linked": d.nms_device_id, "matches": matches, "issues": issues,
            "prefill": {"name": d.name, "address": d.primary_ip, "site": site.name if site else "", "vendor": NMS_VENDOR.get(m.name.lower(), ""),
                        "role": {"core_switch": "core", "distribution_switch": "distribution", "access_switch": "access"}.get(role.category, ""),
                        "rack": d.rack, "model": t.model}}


# ------------------------------------------------------------------ reports (M8)
REPORTS = {
    "inventory": ("Inventory by site and model", "Device counts per site, manufacturer and model."),
    "lifecycle": ("Lifecycle and end of life", "Devices past end of sale, support or life, or being decommissioned."),
    "firmware": ("Firmware distribution", "Firmware versions in use per model."),
    "unmonitored": ("Unmonitored devices", "Active devices not linked to an NMS target or firewall."),
    "decommissioned_monitored": ("Decommissioned but still monitored", "Devices retired in SIM whose NMS target is still actively monitored."),
    "data_quality": ("Data quality", "Active devices missing a serial, management IP, owner, rack or interfaces."),
    "ip_utilisation": ("IP utilisation", "Prefixes by utilisation, fullest first."),
    "vlan_usage": ("VLAN usage", "VLANs with their prefixes and how many interfaces carry them; unused VLANs stand out."),
    "rack_utilisation": ("Rack utilisation", "Rack units and power in use per rack."),
    "circuits": ("Circuits", "Circuits by provider with their terminations and commit rates."),
    "undocumented_links": ("Undocumented links", "LLDP / CDP neighbours between SIM devices without a documented cable."),
    "reconciliation": ("Reconciliation backlog", "Pending differences between SIM and discovery, per device."),
}


async def _report(s, key: str, user: User, site_id: int | None, threshold: float) -> tuple[list[tuple[str, str]], list[dict]]:
    vis = await visible_site_ids(s, user)

    def scoped(q, col):
        if site_id is not None:
            q = q.where(col == site_id)
        if vis is not None:
            q = q.where(col.in_(vis or {-1}))
        return q

    dq = scoped(select(SimDevice, SimSite.name, SimDeviceType, SimManufacturer.name, SimDeviceRole.name)
                .join(SimSite, SimSite.id == SimDevice.site_id).join(SimDeviceType, SimDeviceType.id == SimDevice.device_type_id)
                .join(SimManufacturer, SimManufacturer.id == SimDeviceType.manufacturer_id).join(SimDeviceRole, SimDeviceRole.id == SimDevice.role_id)
                .where(SimDevice.archived_at.is_(None)), SimDevice.site_id)
    if key == "inventory":
        agg = {}
        for d, site, t, mf, role in (await s.execute(dq)).all():
            k = (site, mf, t.model)
            a = agg.setdefault(k, {"site": site, "manufacturer": mf, "model": t.model, "devices": 0, "active": 0})
            a["devices"] += 1
            a["active"] += d.status == "active"
        return [("site", "Site"), ("manufacturer", "Manufacturer"), ("model", "Model"), ("devices", "Devices"), ("active", "Active")], \
            sorted(agg.values(), key=lambda r: (r["site"], -r["devices"]))
    if key == "lifecycle":
        rows = [{"device": d.name, "site": site, "model": f"{mf} {t.model}", "lifecycle": d.lifecycle, "status": d.status,
                 "firmware": d.firmware} for d, site, t, mf, _ in (await s.execute(dq)).all()
                if d.lifecycle in ("end_of_sale", "end_of_support", "end_of_life", "retired") or d.status in ("decommissioning", "decommissioned")]
        return [("device", "Device"), ("site", "Site"), ("model", "Model"), ("lifecycle", "Lifecycle"), ("status", "Status"), ("firmware", "Firmware")], rows
    if key == "firmware":
        agg = {}
        for d, _, t, mf, _ in (await s.execute(dq)).all():
            k = (f"{mf} {t.model}", d.firmware or "(not recorded)")
            agg[k] = agg.get(k, 0) + 1
        return [("model", "Model"), ("firmware", "Firmware"), ("devices", "Devices")], \
            [{"model": m, "firmware": f, "devices": n} for (m, f), n in sorted(agg.items())]
    if key == "unmonitored":
        rows = [{"device": d.name, "site": site, "role": role, "model": f"{mf} {t.model}", "primary_ip": d.primary_ip}
                for d, site, t, mf, role in (await s.execute(dq)).all() if d.status == "active" and not d.nms_device_id and not d.firewall_id]
        return [("device", "Device"), ("site", "Site"), ("role", "Role"), ("model", "Model"), ("primary_ip", "Management IP")], rows
    if key == "decommissioned_monitored":
        rows = []
        for d, site, t, mf, _ in (await s.execute(dq.where(SimDevice.nms_device_id.is_not(None)))).all():
            sw = await s.get(Switch, d.nms_device_id)
            if sw and sw.monitoring == "active" and (d.status in ("decommissioning", "decommissioned") or d.lifecycle == "retired"):
                rows.append({"device": d.name, "site": site, "status": d.status, "lifecycle": d.lifecycle, "nms_target": sw.name, "nms_state": sw.state})
        return [("device", "Device"), ("site", "Site"), ("status", "SIM status"), ("lifecycle", "Lifecycle"), ("nms_target", "NMS target"),
                ("nms_state", "NMS state")], rows
    if key == "data_quality":
        res = (await s.execute(dq)).all()
        ids = [d.id for d, *_ in res]
        has_if = set((await s.execute(select(SimInterface.device_id).where(SimInterface.device_id.in_(ids)).distinct())).scalars()) if ids else set()
        racked = set((await s.execute(select(SimRack.site_id).distinct())).scalars())
        rows = []
        for d, site, t, mf, _ in res:
            if d.status != "active":
                continue
            miss = [k for k, bad in (("serial", not d.serial), ("management IP", not d.primary_ip), ("owner", not d.owner),
                                     ("rack", d.site_id in racked and not d.rack_id and (t.u_height or 0) > 0), ("interfaces", d.id not in has_if)) if bad]
            if miss:
                rows.append({"device": d.name, "site": site, "model": f"{mf} {t.model}", "missing": ", ".join(miss), "count": len(miss)})
        rows.sort(key=lambda r: (-r["count"], r["device"]))
        return [("device", "Device"), ("site", "Site"), ("model", "Model"), ("missing", "Missing")], rows
    if key == "ip_utilisation":
        q = select(SimPrefix).where(SimPrefix.status != "container")
        if site_id is not None:
            q = q.where(SimPrefix.site_id == site_id)
        ps = (await s.execute(q)).scalars().all()
        items = await _prefix_decorate(s, list(ps), [ser(p) for p in ps])
        rows = [{"prefix": i["prefix"], "vrf": i["vrf"] or "global", "site": i["site"] or "", "status": i["status"],
                 "used": i["utilisation"]["used"], "size": i["utilisation"]["size"], "percent": i["utilisation"]["percent"]}
                for i in items if i["utilisation"]["percent"] >= threshold]
        rows.sort(key=lambda r: -r["percent"])
        return [("prefix", "Prefix"), ("vrf", "VRF"), ("site", "Site"), ("status", "Status"), ("used", "Used"), ("size", "Size"), ("percent", "Used %")], rows
    if key == "vlan_usage":
        from .sim_ipam import _vlan_decorate
        q = select(SimVlan)
        if site_id is not None:
            q = q.where(SimVlan.site_id == site_id)
        vs = (await s.execute(q.order_by(SimVlan.vid))).scalars().all()
        items = await _vlan_decorate(s, list(vs), [ser(v) for v in vs])
        return [("vid", "VID"), ("name", "Name"), ("site", "Site"), ("group", "Group"), ("prefixes", "Prefixes"), ("interfaces", "Interfaces")], \
            [{"vid": i["vid"], "name": i["name"], "site": i["site"] or "global", "group": i["group"] or "", "prefixes": " ".join(i["prefixes"]),
              "interfaces": i["interface_count"]} for i in items]
    if key == "rack_utilisation":
        rs = (await s.execute(scoped(select(SimRack), SimRack.site_id).order_by(SimRack.name))).scalars().all()
        items = await _rack_decorate(s, list(rs), [ser(r) for r in rs])
        return [("rack", "Rack"), ("site", "Site"), ("u_height", "Units"), ("used_units", "Used"), ("utilisation", "Used %"),
                ("devices", "Devices"), ("power_w", "Power W (allocated / available)")], \
            [{"rack": i["name"], "site": i["site"], "u_height": i["u_height"], "used_units": i["used_units"], "utilisation": i["utilisation"],
              "devices": i["device_count"], "power_w": f"{i['power']['allocated_w']} / {i['power']['available_w']}"} for i in items]
    if key == "circuits":
        rows = []
        for c, p in (await s.execute(select(SimCircuit, SimProvider.name).join(SimProvider, SimProvider.id == SimCircuit.provider_id).order_by(SimProvider.name, SimCircuit.cid))).all():
            ts = (await s.execute(select(SimCircuitTermination, SimSite.name).outerjoin(SimSite, SimSite.id == SimCircuitTermination.site_id)
                                  .where(SimCircuitTermination.circuit_id == c.id))).all()
            if site_id is not None and not any(t.site_id == site_id for t, _ in ts):
                continue
            rows.append({"provider": p, "circuit": c.cid, "type": c.type, "status": c.status, "commit_mbps": round((c.commit_rate_kbps or 0) / 1000, 1),
                         "a_side": next((n or "" for t, n in ts if t.term_side == "A"), ""), "z_side": next((n or "" for t, n in ts if t.term_side == "Z"), ""),
                         "installed": c.install_date})
        return [("provider", "Provider"), ("circuit", "Circuit"), ("type", "Type"), ("status", "Status"), ("commit_mbps", "Commit Mbps"),
                ("a_side", "A side"), ("z_side", "Z side"), ("installed", "Installed")], rows
    if key == "undocumented_links":
        topo = await topology(site_id=site_id, include_inferred=False, user=user, s=s)
        names = {n["id"]: n["name"] for n in topo["nodes"]}
        rows = [{"a_device": names.get(e["source"], e["source"]), "a_interface": e["source_interface"], "b_device": names.get(e["target"], e["target"]),
                 "b_interface": e["target_interface"], "protocol": (e.get("protocol") or "").upper()} for e in topo["edges"] if e["kind"] == "discovered"]
        return [("a_device", "Device A"), ("a_interface", "Interface A"), ("b_device", "Device B"), ("b_interface", "Interface B"), ("protocol", "Seen by")], rows
    if key == "reconciliation":
        q = scoped(select(SimDevice.name, SimReconChange.object_type, func.count()).join(SimDevice, SimDevice.id == SimReconChange.device_id)
                   .where(SimReconChange.status == "pending").group_by(SimDevice.name, SimReconChange.object_type), SimDevice.site_id)
        types = ("device", "interface", "ip_address", "vlan", "inventory_item", "cable")
        agg: dict[str, dict] = {}
        for name, ot, n in (await s.execute(q)).all():
            a = agg.setdefault(name, {"device": name, "total": 0, **{f"t_{t}": 0 for t in types}})
            a[f"t_{ot}"] = a.get(f"t_{ot}", 0) + n
            a["total"] += n
        cols = [("device", "Device"), ("total", "Pending")] + [(f"t_{t}", "Identity" if t == "device" else t.replace("_", " ").title()) for t in types]
        return cols, sorted(agg.values(), key=lambda r: -r["total"])
    raise HTTPException(404, "unknown report")


@router.get("/reports")
async def report_catalogue(_: User = Depends(VIEW)):
    return {"items": [{"key": k, "title": t, "description": d} for k, (t, d) in REPORTS.items()]}


@router.get("/reports/{key}")
async def report_run(key: str, request: Request, format: str = Query("json", pattern="^(json|csv)$"), site_id: int | None = None,
                     threshold: float = Query(0, ge=0, le=100), user: User = Depends(VIEW), s: AsyncSession = Depends(get_session)):
    if key not in REPORTS:
        raise HTTPException(404, "unknown report")
    cols, rows = await _report(s, key, user, site_id, threshold)
    if format == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow([label for _, label in cols])
        for r in rows:
            w.writerow([csv_safe(r.get(k, "")) for k, _ in cols])
        s.add(H.audit_entry(user, "sim_report_export", key, client_ip(request), {"rows": len(rows)}))
        await s.commit()
        return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv",
                                 headers={"Content-Disposition": f'attachment; filename="sim-{key}-{now():%Y%m%d}.csv"'})
    return {"key": key, "title": REPORTS[key][0], "description": REPORTS[key][1], "generated_at": iso(now()),
            "columns": [{"key": k, "label": label} for k, label in cols], "rows": rows[:5000], "total": len(rows)}


# ------------------------------------------------------------------ CSV import (M1 gap, M8)
IMPORTS = {
    "devices": ("sim.device.manage", ["name", "site", "role", "manufacturer", "model"],
                ["status", "lifecycle", "serial", "asset_tag", "primary_ip", "hostname", "owner", "description", "rack", "rack_position", "rack_face"]),
    "prefixes": ("sim.ipam.manage", ["prefix"], ["vrf", "site", "vlan", "status", "role", "is_pool", "description"]),
    "ip_addresses": ("sim.ipam.manage", ["address"], ["vrf", "status", "role", "device", "interface", "dns_name", "description"]),
    "vlans": ("sim.ipam.manage", ["vid"], ["name", "site", "group", "status", "role", "description"]),
}


class ImportIn(BaseModel):
    csv: str = Field(min_length=1, max_length=2_000_000)
    dry_run: bool = True
    create_missing_types: bool = False


def _bool(v: str) -> bool:
    return (v or "").strip().lower() in ("1", "true", "yes", "y")


@router.get("/import/templates")
async def import_templates(_: User = Depends(VIEW)):
    return {k: {"required": req, "optional": opt, "permission": perm} for k, (perm, req, opt) in IMPORTS.items()}


@router.post("/import/{kind}")
async def csv_import(kind: str, body: ImportIn, request: Request, user: User = Depends(VIEW), s: AsyncSession = Depends(get_session)):
    """Validate every row first; import only if all rows are valid (dry_run: validate and report only). Names are
    looked up case-insensitively; existing objects are never changed by an import."""
    if kind not in IMPORTS:
        raise HTTPException(404, "unknown import kind")
    perm, req, opt = IMPORTS[kind]
    if not rbac.has(user, perm):
        raise HTTPException(403, f"SIM permission required: {perm}")
    rdr = csv.DictReader(io.StringIO(body.csv.lstrip("﻿")))
    cols = [c.strip().lower() for c in (rdr.fieldnames or [])]
    missing = [c for c in req if c not in cols]
    unknown = [c for c in cols if c not in req + opt]
    if missing or unknown:
        _422("; ".join(x for x in (f"missing column(s): {', '.join(missing)}" if missing else "",
                                   f"unknown column(s): {', '.join(unknown)}" if unknown else "") if x))
    rows = [{(k or "").strip().lower(): (v or "").strip() for k, v in r.items()} for r in rdr]
    if not rows:
        _422("the file has no rows")
    if len(rows) > 5000:
        _422("at most 5000 rows per import")
    look = {
        "site": {x.name.lower(): x for x in (await s.execute(select(SimSite))).scalars()},
        "role": {x.name.lower(): x for x in (await s.execute(select(SimDeviceRole))).scalars()},
        "manufacturer": {x.name.lower(): x for x in (await s.execute(select(SimManufacturer))).scalars()},
        "vrf": {x.name.lower(): x for x in (await s.execute(select(SimVrf))).scalars()},
        "group": {x.slug: x for x in (await s.execute(select(SimVlanGroup))).scalars()},
    }
    vis = await visible_site_ids(s, user)
    errors, objs, seen = [], [], set()
    for n, r in enumerate(rows, start=2):
        try:
            for c in req:
                if not r.get(c):
                    raise ValueError(f"{c} is required")

            def ref(col, required=False):
                v = r.get(col, "")
                if not v:
                    if required:
                        raise ValueError(f"{col} is required")
                    return None
                o = look[col].get(v.lower()) or (look[col].get(C.slugify(v)) if col == "group" else None)
                if o is None:
                    raise ValueError(f"unknown {col} {v!r}")
                return o
            site = ref("site", kind == "devices") if "site" in req + opt else None
            if site is not None and vis is not None and site.id not in vis:
                raise ValueError(f"site {site.name} is outside your site scope")
            if kind == "devices":
                k = r["name"].lower()
                if k in seen:
                    raise ValueError(f"{r['name']} appears twice in the file")
                seen.add(k)
                if (await s.execute(select(SimDevice.id).where(func.lower(SimDevice.name) == k))).first():
                    raise ValueError(f"a device named {r['name']} already exists")
                mf = ref("manufacturer", True)
                t = (await s.execute(select(SimDeviceType).where(SimDeviceType.manufacturer_id == mf.id, func.lower(SimDeviceType.model) == r["model"].lower()))).scalars().first()
                if t is None and not body.create_missing_types:
                    raise ValueError(f"no device type {mf.name} {r['model']} (allow creating missing types, or add it to the catalogue)")
                rack = None
                if r.get("rack"):
                    rack = (await s.execute(select(SimRack).where(SimRack.site_id == site.id, func.lower(SimRack.name) == r["rack"].lower()))).scalars().first()
                    if rack is None:
                        raise ValueError(f"no rack {r['rack']} at {site.name}")
                for col, vocab in (("status", C.DEVICE_STATUS), ("lifecycle", C.LIFECYCLE)):
                    if r.get(col) and r[col] not in vocab:
                        raise ValueError(f"{col} must be one of {', '.join(vocab)}")
                data = {"name": r["name"], "site_id": site.id, "role_id": ref("role", True).id, "status": r.get("status") or "active",
                        "lifecycle": r.get("lifecycle") or "in_service", "serial": r.get("serial", ""), "asset_tag": r.get("asset_tag") or None,
                        "primary_ip": C.valid_ip(r.get("primary_ip", "")), "hostname": r.get("hostname", ""), "owner": r.get("owner", ""),
                        "description": r.get("description", ""), "rack_id": rack.id if rack else None,
                        "rack_position": float(r["rack_position"]) if r.get("rack_position") else None, "rack_face": r.get("rack_face", "")}
                objs.append(("device", data, (mf, r["model"], t)))
            elif kind == "prefixes":
                vrf = ref("vrf")
                vlan = None
                if r.get("vlan"):
                    if not r["vlan"].isdigit():
                        raise ValueError("vlan is a VID number")
                    vlan = (await s.execute(select(SimVlan).where(SimVlan.vid == int(r["vlan"]), or_(SimVlan.site_id == (site.id if site else None),
                                                                                                    SimVlan.site_id.is_(None))))).scalars().first()
                    if vlan is None:
                        raise ValueError(f"no VLAN {r['vlan']}" + (f" at {site.name}" if site else ""))
                data = await prefix_check(s, {"prefix": r["prefix"], "vrf_id": vrf.id if vrf else None, "site_id": site.id if site else None,
                                              "vlan_id": vlan.id if vlan else None, "status": r.get("status") or "active", "role": r.get("role", ""),
                                              "is_pool": _bool(r.get("is_pool", "")), "description": r.get("description", "")}, None)
                k = (data["vrf_id"], data["prefix"])
                if k in seen:
                    raise ValueError(f"{data['prefix']} appears twice in the file")
                seen.add(k)
                objs.append(("prefix", data, None))
            elif kind == "ip_addresses":
                vrf = ref("vrf")
                iface = None
                if r.get("device") or r.get("interface"):
                    dev = (await s.execute(select(SimDevice).where(func.lower(SimDevice.name) == r.get("device", "").lower()))).scalars().first()
                    if dev is None:
                        raise ValueError(f"no device {r.get('device')!r}")
                    if vis is not None and dev.site_id not in vis:
                        raise ValueError(f"{dev.name} is outside your site scope")
                    iface = (await s.execute(select(SimInterface).where(SimInterface.device_id == dev.id, SimInterface.name == r.get("interface", "")))).scalars().first()
                    if iface is None:
                        raise ValueError(f"no interface {r.get('interface')!r} on {dev.name}")
                elif vis is not None:
                    raise ValueError("site-scoped accounts import addresses on their devices' interfaces")
                data = await ip_check(s, {"address": r["address"], "vrf_id": vrf.id if vrf else None, "status": r.get("status") or "active",
                                          "role": r.get("role", ""), "interface_id": iface.id if iface else None, "dns_name": r.get("dns_name", ""),
                                          "description": r.get("description", "")}, None)
                k = (data["vrf_id"], data["host"])
                if k in seen and data["role"] not in ("anycast", "vip", "vrrp", "hsrp", "glbp"):
                    raise ValueError(f"{data['host']} appears twice in the file")
                seen.add(k)
                objs.append(("ip_address", data, None))
            elif kind == "vlans":
                if not r["vid"].isdigit() or not 1 <= int(r["vid"]) <= 4094:
                    raise ValueError("vid must be 1-4094")
                grp = ref("group")
                if site is None and grp is None and vis is not None:
                    raise ValueError("site-scoped accounts import VLANs for their sites")
                data = await vlan_check(s, {"vid": int(r["vid"]), "name": r.get("name", ""), "site_id": site.id if site else None,
                                            "group_id": grp.id if grp else None, "status": r.get("status") or "active", "role": r.get("role", ""),
                                            "description": r.get("description", "")}, None)
                k = (data.get("group_id"), data.get("site_id"), data["vid"])
                if k in seen:
                    raise ValueError(f"VLAN {data['vid']} appears twice in the file")
                seen.add(k)
                objs.append(("vlan", data, None))
        except HTTPException as e:
            errors.append(f"row {n}: {e.detail if isinstance(e.detail, str) else e.detail}")
        except ValueError as e:
            errors.append(f"row {n}: {e}")
        if len(errors) >= 200:
            errors.append("stopped after 200 errors")
            break
    if errors:
        raise HTTPException(422, {"message": f"import refused: {len(errors)} problem(s); nothing was imported", "errors": errors})
    if body.dry_run:
        return {"dry_run": True, "valid": len(objs), "created": 0}
    from ..sim import components
    ip = client_ip(request)
    created = 0
    model = {"device": SimDevice, "prefix": SimPrefix, "ip_address": SimIpAddress, "vlan": SimVlan}
    for otype, data, extra in objs:
        if otype == "device":
            mf, model_name, t = extra
            if t is None:
                t = (await s.execute(select(SimDeviceType).where(SimDeviceType.manufacturer_id == mf.id, SimDeviceType.model == model_name))).scalars().first()
            if t is None:
                t = SimDeviceType(manufacturer_id=mf.id, model=model_name, slug=C.slugify(f"{mf.name}-{model_name}"))
                s.add(t)
                await s.flush()
                H.record(s, user=user, action="create", object_type="device_type", object_id=t.id, repr_=f"{mf.name} {model_name}",
                         changes={"model": [None, model_name]}, client_ip=ip)
            d = SimDevice(device_type_id=t.id, custom_fields={}, created_by=user.username)
            data = {**data, "device_type_id": t.id}
            await _device_validate(s, user, d, data, creating=True)
            for k, v in data.items():
                setattr(d, k, v)
            s.add(d)
            await s.flush()
            await components.instantiate(s, d.id, t.id)
            obj, repr_ = d, d.name
        else:
            src = dict(data)
            if otype in ("vlan",):
                src["source"] = "import"
            obj = model[otype](**src)
            s.add(obj)
            await s.flush()
            repr_ = getattr(obj, "prefix", None) or getattr(obj, "address", None) or f"{obj.vid} {obj.name}"
        H.record(s, user=user, action="create", object_type=otype, object_id=obj.id, repr_=repr_,
                 changes={k: [None, v] for k, v in H.snapshot(obj).items() if v not in (None, "", {}, [])}, client_ip=ip)
        created += 1
    s.add(H.audit_entry(user, "sim_csv_import", kind, ip, {"rows": created}))
    await _commit(s, kind)
    return {"dry_run": False, "valid": len(objs), "created": created}



