/** Infrastructure context for an IP from Sentinel SIM (documented device, interface, site, prefix, VLAN), shown on
 *  Grid's investigation page for accounts that also have SIM. Only documented records; nothing is inferred. */
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api } from "../lib/api";
import { useMe } from "../lib/context";
import { Card } from "./ui";

export function SimContext({ ip }: { ip: string }) {
  const me = useMe();
  const has = me.products.includes("sim");
  const q = useQuery<any>({ queryKey: ["sim-resolve", ip], enabled: has && !!ip, staleTime: 60_000,
    queryFn: () => api("/sim/ipam/resolve", { params: { ip } }).catch(() => null) });
  const r = q.data;
  if (!has || !r) return null;
  if (!r.documented) return <Card title="Infrastructure (SIM)"><p className="text-sm text-muted">This address is not documented in Sentinel SIM.</p></Card>;
  const p = r.prefixes[0];
  return <Card title="Infrastructure (SIM)">
    <div className="grid grid-cols-2 gap-x-4 gap-y-1 text-sm">
      {r.devices.map((d: any) => <span key={`d${d.id}`} className="contents"><span className="text-muted">Management IP of</span>
        <span><Link className="link" to={`/sim/devices/${d.id}`}>{d.name}</Link> <span className="text-xs text-subtle">{d.site}</span></span></span>)}
      {r.addresses.slice(0, 3).map((a: any) => <span key={`a${a.id}`} className="contents"><span className="text-muted">Assigned to</span>
        <span>{a.interface ? <Link className="link" to={`/sim/devices/${a.interface.device_id}?tab=connectivity`}>{a.interface.device} {a.interface.name}</Link> : "no interface"}
          {a.site && <span className="text-xs text-subtle"> {a.site.name}</span>}{a.dns_name && <span className="text-xs text-subtle"> · {a.dns_name}</span>}</span></span>)}
      {p && <><span className="text-muted">Prefix</span><span className="font-mono text-xs">{p.prefix}{p.vrf ? ` (${p.vrf})` : ""}{p.role ? <span className="font-sans text-subtle"> {p.role}</span> : null}</span></>}
      {p?.site && <><span className="text-muted">Site</span><span>{p.site}</span></>}
      {p?.vlan && <><span className="text-muted">VLAN</span><span>{p.vlan.vid} {p.vlan.name}</span></>}
    </div>
  </Card>;
}
