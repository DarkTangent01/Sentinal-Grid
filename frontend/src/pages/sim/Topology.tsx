/** Sentinel SIM: Network Topology (/sim/topology). Devices and circuits as nodes; links classed as documented (a SIM
 *  cable), confirmed (a cable LLDP/CDP also reports), discovered (neighbours with no cable) or inferred (MAC learning
 *  only). The classes are drawn differently and never merged, so a guess is never shown as a fact. */
import { useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { useTheme } from "../../lib/theme";
import { CHART_THEME, Chart, PALETTES, SERIES_ROLE, STATUS_HEX, statusColor } from "../../components/Chart";
import { Card, Empty, Loading, TableWrap } from "../../components/ui";
import { LINK_KIND } from "./model";
import { PageHead, useLookups } from "./common";

export function SimTopology() {
  const nav = useNavigate();
  const lk = useLookups();
  const { theme } = useTheme();
  const [site, setSite] = useState("");
  const [inferred, setInferred] = useState(false);
  const [hidden, setHidden] = useState<string[]>([]);
  const q = useQuery<any>({ queryKey: ["sim-topology", site, inferred], queryFn: () => api("/sim/topology", { params: { site_id: site, include_inferred: inferred } }) });
  const d = q.data;
  const toneHex = (t: string) => t === "ok" ? STATUS_HEX[theme].ok : t === "warn" ? STATUS_HEX[theme].warn : t === "muted" ? STATUS_HEX[theme].unknown : PALETTES[theme][1];
  const edges = useMemo(() => (d?.edges || []).filter((e: any) => !hidden.includes(e.kind)), [d, hidden]);
  const option = useMemo(() => {
    if (!d) return {};
    const linked = new Set(edges.flatMap((e: any) => [e.source, e.target]));
    return {
      tooltip: { trigger: "item", confine: true, formatter: (p: any) => p.dataType === "edge"
        ? `${p.data.sname} ${p.data.source_interface} ↔ ${p.data.tname} ${p.data.target_interface}<br/>${LINK_KIND[p.data.kind]?.label || p.data.kind}${p.data.evidence ? `<br/>${p.data.evidence}` : ""}${p.data.protocol ? ` (${String(p.data.protocol).toUpperCase()})` : ""}`
        : `${p.data.name}<br/>${p.data.role}${p.data.site ? ` · ${p.data.site}` : ""}${p.data.monitoring ? `<br/>NMS: ${p.data.monitoring}` : ""}` },
      series: [{
        type: "graph", layout: "force", roam: true, draggable: true, force: { repulsion: 420, edgeLength: [90, 220], gravity: 0.06 }, zoom: 1.2,
        label: { show: true, position: "bottom", fontSize: 11, color: CHART_THEME[theme].strong },
        emphasis: { focus: "adjacency", lineStyle: { width: 3 } },
        data: d.nodes.map((n: any) => ({ ...n, symbolSize: n.category === "circuit" ? 14 : linked.has(n.id) ? 18 : 10, symbol: n.category === "circuit" ? "diamond" : "circle",
          itemStyle: { color: n.color || SERIES_ROLE[theme].muted, borderColor: n.monitoring ? statusColor(theme, n.monitoring) : "transparent", borderWidth: n.monitoring ? 3 : 0 } })),
        links: edges.map((e: any) => {
          const k = LINK_KIND[e.kind];
          return { ...e, sname: d.nodes.find((n: any) => n.id === e.source)?.name, tname: d.nodes.find((n: any) => n.id === e.target)?.name,
            lineStyle: { color: toneHex(k?.tone || "primary"), type: k?.line || "solid", width: e.kind === "inferred" ? 1 : 2, opacity: e.kind === "inferred" ? 0.6 : 0.9, curveness: 0.05 } };
        }),
      }],
    };
  }, [d, edges, theme]);
  const undocumented = (d?.edges || []).filter((e: any) => e.kind === "discovered");
  const nameOf = (id: string) => d?.nodes.find((n: any) => n.id === id)?.name || id;
  return <div className="space-y-4 min-w-0">
    <PageHead title="Network Topology" sub="Documented cables beside what LLDP/CDP and MAC learning report. Click a device to open it."
      right={<>
        <select className="input" aria-label="Site" value={site} onChange={(e) => setSite(e.target.value)}><option value="">All sites</option>
          {lk.sites.map((s: any) => <option key={s.id} value={s.id}>{s.name}</option>)}</select>
        <label className="inline-flex items-center gap-2 text-sm"><input type="checkbox" checked={inferred} onChange={(e) => setInferred(e.target.checked)} />Show inferred links</label></>} />
    {(q.isLoading || q.error) && <Loading q={q} />}
    {d && <>
      <section aria-label="Link classes" className="flex flex-wrap gap-2">{Object.entries(LINK_KIND).filter(([k]) => inferred || k !== "inferred").map(([k, v]) => {
        const off = hidden.includes(k);
        return <button key={k} type="button" aria-pressed={!off} title={v.help} className={`pill inline-flex items-center gap-2 ${off ? "opacity-50" : ""}`}
          onClick={() => setHidden(off ? hidden.filter((x) => x !== k) : [...hidden, k])}>
          <svg width="22" height="6" aria-hidden><line x1="0" y1="3" x2="22" y2="3" stroke={toneHex(v.tone)} strokeWidth="2" strokeDasharray={v.line === "dashed" ? "5 3" : v.line === "dotted" ? "1 3" : undefined} /></svg>
          {v.label} <b className="tabular-nums">{d.counts[k] ?? 0}</b></button>;
      })}</section>
      <Card bodyClass="!p-0">{d.nodes.length ? <Chart option={option} height={560} ariaLabel="Network topology graph"
        onClick={(p) => { if (p.dataType === "node" && p.data.device_id) nav(`/sim/devices/${p.data.device_id}?tab=connectivity`); if (p.dataType === "node" && p.data.circuit_id) nav("/sim/circuits"); }} />
        : <div className="p-3"><Empty text="No devices to draw. Add devices, document cables, or run discovery to read LLDP/CDP neighbours from NMS." /></div>}</Card>
      {undocumented.length > 0 && <Card title={`Undocumented links (${undocumented.length})`}
        right={<Link className="link text-xs" to="/sim/reconciliation?object_type=cable">Review proposed cables</Link>}>
        <p className="text-xs text-muted mb-2">Neighbours LLDP/CDP reports between SIM devices with no cable documented. Discovery proposes a cable for each where both interfaces exist and neither is cabled.</p>
        <TableWrap maxH="max-h-80"><table className="tbl"><thead><tr><th>Device A</th><th>Interface</th><th>Device B</th><th>Interface</th><th>Seen by</th></tr></thead>
          <tbody>{undocumented.map((e: any, i: number) => <tr key={i}><td>{nameOf(e.source)}</td><td className="font-mono text-xs">{e.source_interface}</td>
            <td>{nameOf(e.target)}</td><td className="font-mono text-xs">{e.target_interface}</td><td className="text-xs">{(e.protocol || "").toUpperCase()}</td></tr>)}</tbody></table></TableWrap>
      </Card>}
    </>}
  </div>;
}
