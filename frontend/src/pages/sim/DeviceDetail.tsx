/** Sentinel SIM: Device Detail (/sim/devices/:id). SIM owns identity, placement, hardware, interfaces and addresses; the
 *  Monitoring tab shows what Sentinel NMS (or the firewall API) reports for the linked target, or how to register it. */
import { useState } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { useMe } from "../../lib/context";
import { fmtAgo } from "../../lib/format";
import { Card, Empty, Field, Loading, Modal, Tabs, Time } from "../../components/ui";
import { DeviceForm } from "./Devices";
import { ChangeList, ErrorBox, KV, Lifecycle, MonitorState, PageHead, StatusPill, TagChips, useSimMe } from "./common";
import { InventoryItems, NmsRegistration, Ports } from "./DeviceParts";
import { DeviceInterfaces } from "./Interfaces";

const TABS = [{ key: "overview", label: "Overview" }, { key: "hardware", label: "Hardware & software" }, { key: "monitoring", label: "Monitoring" },
  { key: "connectivity", label: "Interfaces & IP" }, { key: "security", label: "Security events" }, { key: "history", label: "Change history" }];

export function SimDeviceDetail() {
  const { id } = useParams();
  const [sp, setSp] = useSearchParams();
  const tab = sp.get("tab") || "overview";
  const qc = useQueryClient();
  const me = useSimMe();
  const q = useQuery<any>({ queryKey: ["sim-device", id], queryFn: () => api(`/sim/devices/${id}`) });
  const [editing, setEditing] = useState(false);
  const [confirm, setConfirm] = useState<null | "archive" | "restore">(null);
  const [linking, setLinking] = useState(false);
  const refresh = () => { qc.invalidateQueries({ queryKey: ["sim-device", id] }); qc.invalidateQueries({ queryKey: ["sim-devices"] }); qc.invalidateQueries({ queryKey: ["sim-changes"] }); };
  const arch = useMutation({ mutationFn: (a: string) => api(`/sim/devices/${id}/${a}`, { method: "POST" }), onSuccess: () => { setConfirm(null); refresh(); } });
  if (q.isLoading || q.error) return <div className="space-y-3"><Link className="link text-sm" to="/sim/devices">← Device Inventory</Link><Loading q={q} /></div>;
  const d = q.data;
  const canEdit = me.can("sim.device.manage");
  return <div className="space-y-4 min-w-0">
    <Link className="link text-sm" to="/sim/devices">← Device Inventory</Link>
    <PageHead title={d.name} sub={<span className="inline-flex flex-wrap items-center gap-2">
      <StatusPill s={d.status} /><MonitorState m={d.monitoring} /><span>{d.manufacturer?.name} {d.device_type?.model}</span><span>·</span>
      <span className="inline-flex items-center gap-1"><span className="w-2 h-2 rounded-full" style={{ background: d.role?.color }} aria-hidden />{d.role?.name}</span><span>·</span>
      <Link className="link" to={`/sim/sites/${d.site_id}`}>{d.site}</Link>{d.archived_at && <span className="pill text-amber-300">archived <Time v={d.archived_at} /></span>}
      <TagChips tags={d.tags} /></span>}
      right={canEdit && <>
        {!d.archived_at && <button type="button" className="btn" onClick={() => setLinking(true)}>NMS link</button>}
        {!d.archived_at && <button type="button" className="btn btn-primary" onClick={() => setEditing(true)}>Edit</button>}
        <button type="button" className={`btn ${d.archived_at ? "" : "btn-danger"}`} onClick={() => setConfirm(d.archived_at ? "restore" : "archive")}>{d.archived_at ? "Restore" : "Archive"}</button>
      </>} />
    <Tabs tabs={TABS} value={tab} onChange={(t) => setSp({ tab: t }, { replace: true })} />

    {tab === "overview" && <div className="grid gap-4 lg:grid-cols-2">
      <Card title="Identity"><KV rows={[["Name", d.name], ["Hostname", d.hostname], ["Management IP", d.primary_ip && <span className="font-mono">{d.primary_ip}</span>],
        ["Role", d.role?.name], ["Category", d.role?.category?.replace(/_/g, " ")], ["Status", <StatusPill key="s" s={d.status} />], ["Lifecycle", <Lifecycle key="l" s={d.lifecycle} />],
        ["Owner", d.owner], ["Description", d.description], ["SIM device ID", <span key="id" className="font-mono">{d.id}</span>]]} /></Card>
      <Card title="Placement"><KV rows={[["Site", <Link key="s" className="link" to={`/sim/sites/${d.site_id}`}>{d.site}</Link>], ["Location", d.location],
        ["Rack", d.rack_id ? <Link key="r" className="link" to="/sim/racks">{d.rack_name}</Link> : d.rack], ["Rack position", d.rack_position !== null ? `U${d.rack_position}${d.rack_face ? ` (${d.rack_face})` : ""}` : ""],
        ["Parent device", d.parent && <Link key="p" className="link" to={`/sim/devices/${d.parent_id}`}>{d.parent}</Link>],
        ["Child devices", d.children.length ? <span key="c" className="flex flex-wrap gap-2">{d.children.map((c: any) => <Link key={c.id} className="link" to={`/sim/devices/${c.id}`}>{c.name}</Link>)}</span> : ""]]} /></Card>
      {Object.keys(d.custom_fields || {}).length > 0 && <Card title="Custom fields"><KV rows={Object.entries(d.custom_fields).map(([k, v]) => [k, String(v)])} /></Card>}
      <Card title="Record"><KV rows={[["Created", <span key="c"><Time v={d.created_at} />{d.created_by && ` by ${d.created_by}`}</span>], ["Last changed", <Time key="u" v={d.version} />],
        ["Last discovered", d.last_discovered_at ? <Time v={d.last_discovered_at} /> : d.nms ? <Link key="ld" className="link" to="/sim/discovery">Never; run discovery</Link> : "Never (not linked to NMS)"],
        ["Last synchronised with NMS", d.last_synced_at ? <Time v={d.last_synced_at} /> : "Never"]]} /></Card>
    </div>}

    {tab === "hardware" && <div className="grid gap-4 lg:grid-cols-2">
      <Card title="Hardware (documented in SIM)"><KV rows={[["Manufacturer", d.manufacturer?.name], ["Model", d.device_type?.model], ["Serial number", d.serial && <span className="font-mono">{d.serial}</span>],
        ["Asset tag", d.asset_tag], ["Hardware revision", d.hardware_revision], ["Height", d.u_height !== null ? `${d.u_height} U` : ""],
        ["Component templates", Object.keys(d.type_components).length ? Object.entries(d.type_components).map(([k, n]) => `${n} ${k.replace("_", " ")}`).join(", ") : "None defined on the device type"]]} /></Card>
      <Card title="Software (documented in SIM)"><KV rows={[["Operating system", d.os || d.device_type?.platform], ["Firmware", d.firmware]]} /></Card>
      {(d.nms || d.firewall) && <Card title="As reported by monitoring" className="lg:col-span-2">
        <p className="text-xs text-muted mb-2">Values the linked target reports. A difference from SIM is shown, not copied: <Link className="link" to={`/sim/reconciliation?device_id=${d.id}`}>reconciliation</Link> reviews and applies changes.</p>
        <Compare rows={[["Serial", d.serial, d.nms?.serial ?? d.firewall?.serial], ["Model", d.device_type?.model, d.nms?.model ?? d.firewall?.model],
          ["Firmware", d.firmware, d.nms?.firmware ?? d.firewall?.version]]} /></Card>}
      <InventoryItems d={d} />
      <Ports d={d} />
    </div>}

    {tab === "monitoring" && <Monitoring d={d} onLink={canEdit ? () => setLinking(true) : undefined} />}

    {tab === "connectivity" && <DeviceInterfaces d={d} />}

    {tab === "security" && <SecurityLinks d={d} />}

    {tab === "history" && <Card title="Change history"><ChangeList objectType="device" objectId={d.id} /></Card>}

    {editing && <DeviceForm device={d} onClose={() => setEditing(false)} onSaved={() => { setEditing(false); refresh(); }} />}
    {linking && <LinkDialog d={d} onClose={() => setLinking(false)} onDone={() => { setLinking(false); refresh(); }} />}
    {confirm && <Modal title={confirm === "archive" ? `Archive ${d.name}?` : `Restore ${d.name}?`} onClose={() => setConfirm(null)}>
      <p className="text-sm">{confirm === "archive" ? "The device leaves the inventory list. Its record, history and NMS link are kept, monitoring is not changed, and you can restore it."
        : "The device returns to the inventory list."}</p>
      <ErrorBox error={arch.error} />
      <div className="flex justify-end gap-2 mt-3"><button type="button" className="btn" onClick={() => setConfirm(null)}>Cancel</button>
        <button type="button" className={`btn ${confirm === "archive" ? "btn-danger" : "btn-primary"}`} disabled={arch.isPending} onClick={() => arch.mutate(confirm)}>
          {confirm === "archive" ? "Archive" : "Restore"}</button></div>
    </Modal>}
  </div>;
}

function Compare({ rows }: { rows: [string, string | null | undefined, string | null | undefined][] }) {
  return <table className="tbl"><thead><tr><th>Field</th><th>SIM</th><th>Reported</th><th></th></tr></thead>
    <tbody>{rows.map(([k, a, b]) => { const differs = !!a && !!b && a.trim().toLowerCase() !== b.trim().toLowerCase();
      return <tr key={k}><td>{k}</td><td className="font-mono text-xs">{a || "—"}</td><td className="font-mono text-xs">{b || "—"}</td>
        <td>{differs ? <span className="pill text-amber-300">differs</span> : !a && b ? <span className="pill text-subtle">not documented</span> : null}</td></tr>; })}</tbody></table>;
}

function Monitoring({ d, onLink }: { d: any; onLink?: () => void }) {
  if (!d.nms && !d.firewall) return <div className="grid gap-4 lg:grid-cols-2">
    <Card title="Monitoring"><Empty text={<>This device is not linked to a Sentinel NMS monitoring target or firewall, so SIM shows no
      availability for it.{onLink && <> <button type="button" className="link" onClick={onLink}>Link a target</button>.</>}</>} /></Card>
    <NmsRegistration d={d} onLink={onLink} />
  </div>;
  const n = d.nms;
  const f = d.firewall;
  return <div className="grid gap-4 lg:grid-cols-2">
    {n && <Card title="Sentinel NMS target" right={<Link className="btn text-xs" to={`/switches/${n.id}`}>Open in NMS</Link>}>
      <KV rows={[["Target", n.name], ["Address", <span key="a" className="font-mono">{n.address}</span>], ["State", <MonitorState key="m" m={d.monitoring} />],
        ["Since", n.state_since ? <Time v={n.state_since} /> : ""], ["Last poll", n.last_poll_at ? `${fmtAgo(n.last_poll_at)}` : "never"],
        ["CPU / memory", n.cpu_pct !== null || n.mem_pct !== null ? `${n.cpu_pct ?? "—"} % / ${n.mem_pct ?? "—"} %` : ""],
        ["Interfaces up", n.if_total !== null ? `${n.if_up ?? "—"} of ${n.if_total}` : ""]]} />
      <div className="flex flex-wrap gap-2 mt-3 text-xs">
        <Link className="link" to={`/switches/${n.id}?tab=interfaces`}>Interfaces</Link>
        <Link className="link" to={`/nms/interfaces?device=${n.id}`}>Interface traffic</Link>
        <Link className="link" to={`/nms/analytics?tab=availability`}>Availability &amp; SLA</Link>
        <Link className="link" to="/alerts?product=nms">Network alerts</Link>
      </div></Card>}
    {f && <Card title="Firewall" right={<Link className="btn text-xs" to="/firewalls">Open firewalls</Link>}>
      <KV rows={[["Firewall", f.name], ["Address", <span key="a" className="font-mono">{f.host}</span>], ["API state", <MonitorState key="m" m={d.monitoring} />],
        ["Last API success", f.api_last_success ? <Time v={f.api_last_success} /> : "never"], ["Version", f.version]]} />
      <div className="flex flex-wrap gap-2 mt-3 text-xs"><Link className="link" to="/fw-health">Firewall health</Link><Link className="link" to="/alerts?product=nms">Network alerts</Link></div></Card>}
  </div>;
}

function SecurityLinks({ d }: { d: any }) {
  const me = useMe();
  const grid = me.products.includes("grid");
  return <Card title="Security events">
    {!d.primary_ip ? <Empty text="This device has no management IP documented, so there is nothing to look up in Sentinel Grid." />
      : !grid ? <Empty text="Your account has no access to Sentinel Grid, where security events are investigated." />
        : <p className="text-sm">Security events for the management address <span className="font-mono">{d.primary_ip}</span> are in Sentinel Grid:{" "}
          <Link className="link" to={`/investigate/${encodeURIComponent(d.primary_ip)}`}>Investigate {d.primary_ip}</Link>. The investigation page shows what SIM
          documents for an address (device, interface, site, prefix and VLAN).</p>}
  </Card>;
}

/** Link or unlink the NMS target / firewall. Candidates are targets no other SIM device is linked to. */
function LinkDialog({ d, onClose, onDone }: { d: any; onClose: () => void; onDone: () => void }) {
  const c = useQuery<any>({ queryKey: ["sim-nms-candidates"], queryFn: () => api("/sim/nms/candidates") });
  const [nms, setNms] = useState<string>(d.nms_device_id ? String(d.nms_device_id) : "");
  const [fw, setFw] = useState<string>(d.firewall_id ? String(d.firewall_id) : "");
  const m = useMutation({ mutationFn: () => api(`/sim/devices/${d.id}/link`, { method: "POST", body: { nms_device_id: nms ? Number(nms) : null, firewall_id: fw ? Number(fw) : null } }),
    onSuccess: onDone });
  const items: any[] = c.data?.items || [];
  const opt = (src: string, cur: any) => [...(cur ? [{ id: cur.id, name: cur.name, address: cur.address ?? cur.host, current: true }] : []),
    ...items.filter((x) => x.source === src)].map((x: any) => <option key={x.id} value={x.id}>{x.name} ({x.address}){x.current ? " — current" : ""}
      {x.match?.id === d.id ? " — matches this device" : ""}</option>);
  return <Modal title={`Monitoring link for ${d.name}`} onClose={onClose}>
    <p className="text-xs text-muted mb-3">SIM reads availability from the linked target. Linking changes nothing in NMS; unlinking keeps the NMS target and its history.</p>
    {(c.isLoading || c.error) ? <Loading q={c} /> : <div className="space-y-3">
      <Field label="Sentinel NMS target"><select className="input w-full" value={nms} onChange={(e) => setNms(e.target.value)}><option value="">Not linked</option>{opt("nms", d.nms)}</select></Field>
      <Field label="Firewall"><select className="input w-full" value={fw} onChange={(e) => setFw(e.target.value)}><option value="">Not linked</option>{opt("firewall", d.firewall)}</select></Field>
    </div>}
    <ErrorBox error={m.error} />
    <div className="flex justify-end gap-2 mt-3"><button type="button" className="btn" onClick={onClose}>Cancel</button>
      <button type="button" className="btn btn-primary" disabled={m.isPending} onClick={() => m.mutate()}>Save link</button></div>
  </Modal>;
}
