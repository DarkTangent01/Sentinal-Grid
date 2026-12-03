/** Interface monitoring, device first (/nms/interfaces).
 *  - Overview: infrastructure-wide counts from /api/devices/interfaces/summary (latest collected state).
 *  - Device selector: search by hostname or management IP, filter by vendor / type (/api/devices/interfaces/devices).
 *  - Device mode (?device=<id>): only that device's interfaces; global mode: every in-scope device, device as a column.
 *  - Interface panel (?if=<ifIndex>): identity, current counters, bandwidth / utilisation / error history and state
 *    changes for that device + ifIndex, loaded only when the panel opens.
 *  Filtering, sorting and paging run in the database; a counter the device did not report shows "—", never 0. */
import { KeyboardEvent, ReactNode, useEffect, useId, useMemo, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, downloadUrl } from "../../lib/api";
import { useMe } from "../../lib/context";
import { getTimezone } from "../../lib/format";
import { Card, Drawer, Empty, Kpi, Loading, Pager, SortTh, StatStrip, TableWrap, Time, rowProps, useDebounced } from "../../components/ui";
import { Bps, Flags, KV, Oper, SeriesChart, Util } from "../switches/common";
import { type Brand, VendorMark } from "../../components/VendorMark";
import { BandwidthChart } from "./InterfaceDetail";
import { RANGE_OPTIONS, SOURCE_LABEL, peakOf, resolveUnit } from "./bandwidth";
import { KINDS, OPER, PAGE_SIZE, QUICK, STATE_TONE, fmtCount, hasFilters, ifaceQuery, inOut, isStale, selectDevice, sumKnown } from "./interfaces";

type Dev = { id: number; name: string; address: string; vendor: string; model: string; product_line?: string; device_type: string; site: string;
  state: string; monitoring?: string; last_poll_at?: string; last_success_at?: string; poll_interval_seconds?: number;
  interfaces?: number; up?: number; down?: number; with_errors?: number; brand?: Brand };

export function InterfacesPage() {
  const [sp, setSp] = useSearchParams();
  const [q, setQ] = useState(sp.get("q") || "");
  const dq = useDebounced(q, 300);
  const query = ifaceQuery(sp, dq);
  const device = query.device_id;
  const openIf = Number(sp.get("if")) || null;

  const update = (fn: (n: URLSearchParams) => void, keepPage = false) => {
    const n = new URLSearchParams(sp); fn(n); if (!keepPage) n.delete("page"); setSp(n, { replace: true });
  };
  const setParam = (k: string, v: string) => update((n) => { if (v) n.set(k, v); else n.delete(k); });
  useEffect(() => { if ((sp.get("q") || "") !== dq) setParam("q", dq); }, [dq]);  // eslint-disable-line react-hooks/exhaustive-deps
  const choose = (id: number | null) => { setQ(sp.get("q") || ""); setSp(selectDevice(sp, id)); };

  const summary = useQuery<any>({ queryKey: ["if-summary"], queryFn: ({ signal }) => api("/devices/interfaces/summary", { signal }), refetchInterval: 60_000 });
  const list = useQuery<any>({
    queryKey: ["if-list", query], refetchInterval: 60_000,
    queryFn: ({ signal }) => api("/devices/interfaces", { signal, params: { ...query } as any }),
    // keep the previous page on screen while paging or sorting the SAME device; never across devices
    placeholderData: (prev: any, prevQ: any) => prevQ?.queryKey?.[1]?.device_id === device ? prev : undefined,
  });
  const dev: Dev | null = list.data?.device ?? null;
  const items: any[] = list.data?.items || [];
  const s = summary.data?.interfaces;
  const quickTile = (k: string) => () => setParam("quick", query.quick === k ? "" : k);

  return <div className="space-y-4 min-w-0">
    <div className="flex flex-wrap items-end justify-between gap-2">
      <div><h1 className="page-title">Interfaces</h1>
        <p className="text-xs text-muted mt-0.5">Choose a device to see only its interfaces, or browse every monitored interface.</p></div>
      {summary.data && <span className="text-2xs text-subtle">Latest collected state · <Time v={summary.data.at} /></span>}
    </div>

    <section aria-label="Interface overview" className="grid gap-2 grid-cols-2 sm:grid-cols-3 xl:grid-cols-6">
      <Kpi label="Monitored devices" value={summary.data ? fmtCount(summary.data.devices.monitored) : "…"}
        sub={summary.data ? `${fmtCount(summary.data.devices.total)} in inventory · ${fmtCount(summary.data.devices.not_up)} not up` : undefined}
        tone={summary.data?.devices.not_up ? "warn" : undefined} />
      <Kpi label="Interfaces" value={s ? fmtCount(s.total) : "…"} sub={s ? `${fmtCount(s.physical)} physical` : undefined} onClick={quickTile("")} />
      <Kpi label="Up" value={s ? fmtCount(s.up) : "…"} tone={s ? "ok" : undefined} sub={s?.no_data ? `${fmtCount(s.no_data)} without recent data` : undefined} />
      <Kpi label="Down" value={s ? fmtCount(s.down) : "…"} tone={s?.down ? "bad" : undefined} sub="admin up, oper not up" onClick={quickTile("down")} />
      <Kpi label="Admin down" value={s ? fmtCount(s.admin_down) : "…"} sub="shut by configuration" onClick={quickTile("admin_down")} />
      <Kpi label="Errors or high utilisation" value={s ? fmtCount(s.attention) : "…"} tone={s?.attention ? "warn" : undefined}
        sub={s ? `${fmtCount(s.errors)} with errors · ${fmtCount(s.high_util)} ≥ ${summary.data.high_util_pct}%` : undefined} onClick={quickTile("attention")} />
    </section>
    {summary.error && <div role="alert" className="text-sm text-red-400">{(summary.error as Error).message}</div>}

    <DevicePicker selected={dev} selectedId={device} onSelect={choose} vendor={sp.get("vendor") || ""} type={sp.get("type") || ""}
      setVendor={(v) => setParam("vendor", v)} setType={(v) => setParam("type", v)} />

    {device && list.error && <Card><div role="alert" className="text-sm text-red-400">This device is not available: it was removed, or it is outside your
      site scope. <button type="button" className="link" onClick={() => choose(null)}>Show all devices</button></div></Card>}

    {(!device || !list.error) && <InterfaceTable query={query} dev={dev} list={list} items={items} q={q} setQ={setQ} setParam={setParam} sp={sp}
      onOpen={(x) => update((n) => { n.set("if", String(x.ifindex)); if (!device) n.set("ifdev", String(x.switch_id)); else n.delete("ifdev"); }, true)}
      onPage={(p) => update((n) => n.set("page", String(p)), true)}
      onSort={(k, desc) => update((n) => { n.set("sort", k); n.set("desc", desc ? "1" : "0"); })}
      clear={() => { setQ(""); setSp(selectDevice(new URLSearchParams(), device ?? null)); }} />}

    {openIf != null && <InterfacePanel sid={device ?? Number(sp.get("ifdev"))} ifx={openIf} inDeviceMode={!!device}
      onClose={() => update((n) => { n.delete("if"); n.delete("ifdev"); }, true)} onDevice={(id) => choose(id)} />}

    <p className="text-2xs text-subtle">Rates come from counter deltas between the last two valid polls (64-bit counters where the device has them); samples across a
      counter reset, discontinuity or restart are dropped, not estimated. "—" means not reported or no valid sample yet. Logical interfaces (port-channels,
      VLAN interfaces, tunnels) carry their members' traffic: filter by type instead of adding them up.</p>
  </div>;
}

/* ------------------------------------------------------------------ device selector */
function DevicePicker({ selected, selectedId, onSelect, vendor, type, setVendor, setType }: {
  selected: Dev | null; selectedId?: number; onSelect: (id: number | null) => void; vendor: string; type: string;
  setVendor: (v: string) => void; setType: (v: string) => void;
}) {
  const [text, setText] = useState("");
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const dtext = useDebounced(text, 200);
  const listId = useId();
  const box = useRef<HTMLDivElement>(null);
  const r = useQuery<any>({
    queryKey: ["if-devices", dtext, vendor, type], enabled: open, placeholderData: keepPreviousData, staleTime: 30_000,
    queryFn: ({ signal }) => api("/devices/interfaces/devices", { signal, params: { q: dtext || undefined, vendor: vendor || undefined,
      device_type: type || undefined, limit: 25 } }),
  });
  const meta = useQuery<any>({ queryKey: ["if-devices-meta"], queryFn: () => api("/devices/interfaces/devices", { params: { limit: 1 } }), staleTime: 300_000 });
  const opts: Dev[] = r.data?.items || [];
  useEffect(() => setActive(0), [dtext, vendor, type]);
  useEffect(() => {
    if (!open) return;
    const away = (e: MouseEvent) => { if (!box.current?.contains(e.target as Node)) setOpen(false); };
    document.addEventListener("mousedown", away);
    return () => document.removeEventListener("mousedown", away);
  }, [open]);
  const pick = (d: Dev) => { onSelect(d.id); setOpen(false); setText(""); };
  const onKey = (e: KeyboardEvent) => {
    if (e.key === "ArrowDown") { e.preventDefault(); setOpen(true); setActive((a) => Math.min(a + 1, Math.max(0, opts.length - 1))); }
    else if (e.key === "ArrowUp") { e.preventDefault(); setActive((a) => Math.max(0, a - 1)); }
    else if (e.key === "Enter" && open && opts[active]) { e.preventDefault(); pick(opts[active]); }
    else if (e.key === "Escape") setOpen(false);
  };
  return <Card className="overflow-visible" bodyClass="p-3">
    <div className="flex flex-wrap items-center gap-2">
      <div ref={box} className="relative flex-1 min-w-[16rem]">
        <label htmlFor={`${listId}-in`} className="sr-only">Find a device by hostname or management IP</label>
        <input id={`${listId}-in`} role="combobox" aria-expanded={open} aria-controls={listId} aria-autocomplete="list"
          aria-activedescendant={open && opts[active] ? `${listId}-${opts[active].id}` : undefined}
          className="input w-full" placeholder={selectedId ? "Switch to another device…" : "Select a device: hostname or management IP"}
          value={text} onChange={(e) => { setText(e.target.value); setOpen(true); }} onFocus={() => setOpen(true)} onKeyDown={onKey} />
        {open && <div id={listId} role="listbox" aria-label="Devices"
          className="absolute left-0 right-0 z-30 mt-1 max-h-[22rem] overflow-auto rounded-md border border-line bg-elevated shadow-pop">
          {r.isLoading && <div className="p-3 text-xs text-muted">Searching…</div>}
          {r.error && <div className="p-3 text-xs text-red-400">{(r.error as Error).message}</div>}
          {r.data && !opts.length && <div className="p-3 text-xs text-muted">No device matches.</div>}
          {opts.map((d, i) => <div key={d.id} id={`${listId}-${d.id}`} role="option" aria-selected={i === active}
            className={`flex cursor-pointer items-center gap-3 px-3 py-2 text-sm ${i === active ? "bg-hover" : ""} ${d.id === selectedId ? "ring-1 ring-inset ring-line-strong" : ""}`}
            onMouseEnter={() => setActive(i)} onMouseDown={(e) => { e.preventDefault(); pick(d); }}>
            <StateDot s={d.state} />
            <VendorMark brand={d.brand} deviceType={d.device_type} size={26} />
            <div className="min-w-0 flex-1"><div className="truncate font-medium text-slate-100">{d.name}</div>
              <div className="truncate text-2xs text-subtle"><span className="mono">{d.address}</span> · {d.brand?.name || d.vendor || "unknown"}{d.model ? ` ${d.model}` : ""}
                {d.site ? ` · ${d.site}` : ""}</div></div>
            <div className="text-right text-2xs text-muted whitespace-nowrap">{fmtCount(d.interfaces)} interfaces
              {d.down ? <div className="text-red-300">{d.down} down</div> : null}</div>
          </div>)}
          {r.data && r.data.total > opts.length && <div className="px-3 py-2 text-2xs text-subtle border-t border-line">
            {r.data.total - opts.length} more: refine the search.</div>}
        </div>}
      </div>
      {!selectedId && <>
        <select aria-label="Vendor" className="input py-1" value={vendor} onChange={(e) => setVendor(e.target.value)}>
          <option value="">All vendors</option>{(meta.data?.vendors || []).map((v: string) => <option key={v} value={v}>{v}</option>)}</select>
        <select aria-label="Device type" className="input py-1" value={type} onChange={(e) => setType(e.target.value)}>
          <option value="">All device types</option>{(meta.data?.device_types || []).map((t: any) => <option key={t.key} value={t.key}>{t.label}</option>)}</select>
      </>}
      {selectedId && <button type="button" className="btn btn-sm" onClick={() => onSelect(null)}>All devices</button>}
    </div>
    {selectedId ? <SelectedDevice d={selected} /> :
      <p className="mt-2 text-xs text-muted">Showing interfaces from <b className="text-slate-200">all devices</b>{vendor || type ? " matching the vendor / type filter" : ""}.
        Select a device to monitor its interfaces only.</p>}
  </Card>;
}

function SelectedDevice({ d }: { d: Dev | null }) {
  const s = useQuery<any>({ queryKey: ["if-summary", d?.id], enabled: !!d, refetchInterval: 60_000,
    queryFn: ({ signal }) => api("/devices/interfaces/summary", { signal, params: { device_id: d!.id } }) });
  if (!d) return <div className="mt-3 h-12 animate-pulse rounded-md bg-hover" aria-hidden />;
  const i = s.data?.interfaces;
  const stale = isStale(d.last_success_at, d.poll_interval_seconds);
  return <div className="mt-3 rounded-md border border-line-strong bg-tile px-3 py-2.5" aria-live="polite">
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
      <StateDot s={d.state} />
      <VendorMark brand={d.brand} deviceType={d.device_type} size={32} />
      <Link to={`/switches/${d.id}`} className="text-base font-semibold text-slate-100 hover:underline">{d.name}</Link>
      <span className="mono text-sm text-muted">{d.address}</span>
      <span className="pill text-muted">{d.brand?.name || d.vendor || "unknown vendor"}{d.model ? ` · ${d.model}` : ""}</span>
      {d.device_type && <span className="pill text-muted">{d.device_type}</span>}
      {d.site && <span className="text-xs text-subtle">{d.site}</span>}
      <span className={`text-xs ${d.state === "up" ? "text-emerald-300" : "text-red-300"}`}>{d.state}</span>
      {d.monitoring === "paused" && <span className="pill text-amber-300">monitoring paused</span>}
      <span className={`ml-auto text-xs ${stale ? "text-amber-300" : "text-subtle"}`}>Last successful poll <Time v={d.last_success_at} /></span>
    </div>
    {i && <div className="mt-2"><StatStrip items={[["Interfaces", fmtCount(i.total)], ["Up", fmtCount(i.up)], ["Down", fmtCount(i.down)],
      ["Admin down", fmtCount(i.admin_down)], ["With errors", fmtCount(i.errors)], [`≥ ${s.data.high_util_pct}% utilisation`, fmtCount(i.high_util)],
      ["No recent data", fmtCount(i.no_data)]]} /></div>}
  </div>;
}

function StateDot({ s }: { s?: string }) {
  return <span className={`dot ${STATE_TONE[s || "unknown"] || STATE_TONE.unknown}`} role="img" aria-label={`device ${s || "unknown"}`} />;
}

/* ------------------------------------------------------------------ inventory table */
function InterfaceTable({ query, dev, list, items, q, setQ, setParam, sp, onOpen, onPage, onSort, clear }: {
  query: ReturnType<typeof ifaceQuery>; dev: Dev | null; list: any; items: any[]; q: string; setQ: (v: string) => void;
  setParam: (k: string, v: string) => void; sp: URLSearchParams; onOpen: (x: any) => void; onPage: (p: number) => void;
  onSort: (k: string, desc: boolean) => void; clear: () => void;
}) {
  const me = useMe();
  const qc = useQueryClient();
  const admin = me.role === "admin";
  const global = !query.device_id;
  const [sel, setSel] = useState<Set<string>>(new Set());
  useEffect(() => setSel(new Set()), [query.device_id]);
  const sort = { key: query.sort, desc: query.desc };
  const setSort = (v: { key: string; desc: boolean }) => onSort(v.key, v.desc);
  const key = (x: any) => `${x.switch_id}:${x.ifindex}`;
  const allOn = items.length > 0 && items.every((x) => sel.has(key(x)));
  const bulk = useMutation({
    mutationFn: async (monitored: boolean) => { for (const k of sel) { const [s, i] = k.split(":"); await api(`/devices/${s}/interfaces/${i}`, { method: "PATCH", body: { monitored } }); } },
    onSuccess: () => { setSel(new Set()); qc.invalidateQueries({ queryKey: ["if-list"] }); },
  });
  const page = query.offset / PAGE_SIZE + 1;
  const exportParams = { ...query, limit: undefined, offset: undefined, sort: undefined, desc: undefined } as any;
  const title = global ? "All devices" : dev ? dev.name : "…";
  const now = Date.now();
  return <Card bodyClass="p-0" title={<span>{title} <span className="text-subtle font-normal">· {list.data ? `${list.data.total.toLocaleString()} interfaces` : "loading"}</span></span>}
    right={<a className="btn btn-sm" href={downloadUrl("/devices/interfaces/export.csv", exportParams)}>Export CSV</a>}>
    <div className="flex flex-wrap items-center gap-2 border-b border-line px-3 py-2">
      <input aria-label="Search interfaces" className="input py-1 w-56" placeholder={global ? "Interface, description, device or IP" : "Interface name or description"}
        value={q} onChange={(e) => setQ(e.target.value)} />
      <select aria-label="Quick filter" className="input py-1" value={query.quick || ""} onChange={(e) => setParam("quick", e.target.value)}>
        {QUICK.map(([k, l]) => <option key={k} value={k}>{k ? l : "All interfaces"}</option>)}</select>
      <select aria-label="Operational state" className="input py-1" value={query.oper || ""} onChange={(e) => setParam("oper", e.target.value)}>
        {OPER.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select>
      <select aria-label="Interface type" className="input py-1" value={query.kind || ""} onChange={(e) => setParam("kind", e.target.value)}>
        {KINDS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select>
      {hasFilters(sp) && <button type="button" className="btn btn-ghost btn-sm" onClick={clear}>Clear filters</button>}
    </div>
    {admin && sel.size > 0 && <div className="flex items-center gap-2 px-4 py-2 border-b border-line text-xs">
      <span>{sel.size} selected</span><button className="btn btn-sm" disabled={bulk.isPending} onClick={() => bulk.mutate(false)}>Turn alerts off</button>
      <button className="btn btn-sm" disabled={bulk.isPending} onClick={() => bulk.mutate(true)}>Turn alerts on</button>
      <button className="btn btn-ghost btn-sm" onClick={() => setSel(new Set())}>Clear</button>{bulk.error && <span className="text-red-400">{(bulk.error as Error).message}</span>}</div>}
    <Loading q={list} />
    {list.error && !query.device_id && <div role="alert" className="p-4 text-sm text-red-400">{(list.error as Error).message}</div>}
    {list.data && (!items.length ? <div className="p-4"><Empty text={hasFilters(sp) ? "No interfaces match these filters." :
      global ? "No interfaces discovered yet. They appear after the first successful SNMP poll of a device." :
        "No interfaces discovered on this device yet. They appear after its first successful SNMP poll."} /></div> :
      <TableWrap><table className="tbl"><thead><tr>
        {admin && <th className="w-8"><input type="checkbox" aria-label="Select all on this page" checked={allOn}
          onChange={() => setSel(allOn ? new Set() : new Set(items.map(key)))} /></th>}
        {global && <SortTh k="device" label="Device" sort={sort} setSort={setSort} />}
        <SortTh k={global ? "name" : "ifindex"} label="Interface" sort={sort} setSort={setSort} />
        <th>Description</th><SortTh k="admin" label="Admin" sort={sort} setSort={setSort} /><SortTh k="oper" label="Oper" sort={sort} setSort={setSort} />
        <SortTh k="speed" label="Speed" sort={sort} setSort={setSort} className="num" />
        <SortTh k="traffic" label="In" sort={sort} setSort={setSort} className="num" /><th className="num">Out</th>
        <SortTh k="util" label="Util in / out" sort={sort} setSort={setSort} className="num" />
        <SortTh k="errors" label="Errors in / out" sort={sort} setSort={setSort} className="num" />
        <SortTh k="discards" label="Discards in / out" sort={sort} setSort={setSort} className="num" />
        <SortTh k="last_poll" label="Last poll" sort={sort} setSort={setSort} /></tr></thead>
        <tbody>{items.map((x) => {
          const errs = sumKnown(x.in_errors, x.out_errors, x.crc);
          const stale = isStale(x.last_sample_at, dev?.poll_interval_seconds, now);
          return <tr key={key(x)} {...rowProps(() => onOpen(x))} aria-label={`${x.switch} ${x.name}`}>
            {admin && <td onClick={(e) => e.stopPropagation()}><input type="checkbox" aria-label={`Select ${x.switch} ${x.name}`} checked={sel.has(key(x))}
              onChange={() => { const n = new Set(sel); if (n.has(key(x))) n.delete(key(x)); else n.add(key(x)); setSel(n); }} /></td>}
            {global && <td className="whitespace-nowrap"><div className="flex items-center gap-2">
              <VendorMark brand={x.device_brand} deviceType={x.device_type} size={22} />
              <div><span className="text-slate-200">{x.switch}</span><div className="text-2xs text-subtle mono">{x.device_address}</div></div></div></td>}
            <td className="whitespace-nowrap"><span className="mono text-slate-100">{x.name}</span>
              <div className="text-2xs text-subtle">ifIndex {x.ifindex} · {x.kind || "—"}{x.lag_ifindex ? " member" : ""}{x.monitored === false ? " · alerts off" : ""}</div></td>
            <td className="max-w-[16rem] truncate text-muted" title={x.alias || x.descr}>{x.alias || <span className="text-subtle">{x.descr || "—"}</span>}</td>
            <td><Oper s={x.admin} /></td><td><Oper s={x.oper} /></td>
            <td className="num"><Bps v={x.speed_bps} /></td><td className="num"><Bps v={x.rx_bps} /></td><td className="num"><Bps v={x.tx_bps} /></td>
            <td className="num whitespace-nowrap"><Util v={x.rx_util} /> <span className="text-subtle">/</span> <Util v={x.tx_util} /></td>
            <td className={`num whitespace-nowrap ${errs ? "text-amber-300" : ""}`} title={x.crc != null ? `CRC / FCS ${x.crc}` : undefined}>{inOut(x.in_errors, x.out_errors)}</td>
            <td className={`num whitespace-nowrap ${sumKnown(x.in_discards, x.out_discards) ? "text-amber-300" : ""}`}>{inOut(x.in_discards, x.out_discards)}</td>
            <td className={`whitespace-nowrap ${stale ? "text-amber-300" : ""}`}>{x.last_sample_at ? <Time v={x.last_sample_at} /> : <span className="text-subtle">never</span>}</td>
          </tr>;
        })}</tbody></table></TableWrap>)}
    {list.data && list.data.total > PAGE_SIZE && <Pager page={page} size={PAGE_SIZE} total={list.data.total} onPage={onPage} />}
  </Card>;
}

/* ------------------------------------------------------------------ interface panel */
const PANEL_RANGES = RANGE_OPTIONS.filter(([k]) => ["15m", "1h", "6h", "24h", "7d", "custom"].includes(k));

function InterfacePanel({ sid, ifx, inDeviceMode, onClose, onDevice }: { sid: number; ifx: number; inDeviceMode: boolean; onClose: () => void; onDevice: (id: number) => void }) {
  const [range, setRange] = useState("1h");
  const [start, setStart] = useState("");
  const [end, setEnd] = useState("");
  const custom = range === "custom";
  const params = custom ? (start && end ? { start: new Date(start).toISOString(), end: new Date(end).toISOString() } : null) : { range };
  const ok = Number.isInteger(sid) && sid > 0;
  const info = useQuery<any>({ queryKey: ["if-info", sid, ifx], enabled: ok, refetchInterval: 60_000,
    queryFn: ({ signal }) => api(`/devices/${sid}/interfaces/${ifx}`, { signal }) });
  const bw = useQuery<any>({ queryKey: ["if-bw", sid, ifx, params], enabled: ok && !!params, refetchInterval: custom ? false : 60_000,
    queryFn: ({ signal }) => api(`/devices/${sid}/interfaces/${ifx}/bandwidth`, { signal, params: params! }) });
  const st = useQuery<any>({ queryKey: ["if-states", sid, ifx, params], enabled: ok && !!params,
    queryFn: ({ signal }) => api(`/devices/${sid}/interfaces/${ifx}/states`, { signal, params: params! }) });
  const d = info.data?.device, x = info.data?.interface;
  const pts = bw.data?.series?.points || [];
  const unit = useMemo(() => resolveUnit("auto", peakOf(pts)), [pts]);
  const title = x ? `${x.name} · ${d?.name}` : `Interface ${ifx}`;
  return <Drawer title={title} onClose={onClose}>
    {!ok && <Empty text="This interface link has no device: open it from the list." />}
    <Loading q={info} />
    {info.error && <div role="alert" className="text-sm text-red-400">{(info.error as Error).message}</div>}
    {x && d && <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <span className="mono text-lg font-semibold text-slate-100">{x.name}</span>{x.alias && <span className="text-muted">{x.alias}</span>}
        <span className="text-xs">admin <Oper s={x.admin} /> · oper <Oper s={x.oper} /></span>
        {isStale(x.last_sample_at, d.poll_interval_seconds) && <span className="text-xs text-amber-300">stale: last sample <Time v={x.last_sample_at} /></span>}
        <Link className="btn btn-sm ml-auto" to={`/switches/${d.id}/interfaces/${x.ifindex}`}>Open full page</Link>
      </div>
      <div className="grid gap-3 md:grid-cols-2">
        <Section title="Identity"><KV rows={[
          ["Device", <span key="d">{inDeviceMode ? d.name : <button type="button" className="link" onClick={() => onDevice(d.id)}>{d.name}</button>}
            {" "}<span className="mono text-subtle">{d.address}</span></span>],
          ["Vendor / model", <span key="v" className="inline-flex items-center gap-2"><VendorMark brand={d.brand} deviceType={d.device_type} size={20} />
            {d.brand?.name || d.vendor || "—"}{d.model ? ` · ${d.model}` : ""}</span>], ["ifIndex", x.ifindex], ["ifName", <span key="n" className="mono">{x.name}</span>],
          ["ifAlias", x.alias || "—"], ["ifDescr", x.descr || "—"], ["Type", `${x.kind || "—"} · ifType ${x.type ?? "—"}`], ["MAC", <span key="m" className="mono">{x.mac || "—"}</span>]]} /></Section>
        <Section title="Current state"><KV rows={[
          ["Speed", x.speed_bps ? <span key="s"><Bps v={x.speed_bps} /> <span className="text-subtle">({x.speed_source || "reported"})</span></span> : "unknown (not reported)"],
          ["Duplex / MTU", `${x.duplex || "—"} · ${x.mtu ?? "—"}`],
          ["Traffic in / out", <span key="t"><Bps v={x.rx_bps} /> / <Bps v={x.tx_bps} /></span>],
          ["Utilisation in / out", <span key="u"><Util v={x.rx_util} /> / <Util v={x.tx_util} /></span>],
          ["Errors in / out", inOut(x.in_errors, x.out_errors)], ["CRC / FCS", fmtCount(x.crc)], ["Discards in / out", inOut(x.in_discards, x.out_discards)],
          ["Last state change", <Time key="c" v={x.last_change_at} />], ["Last poll", <span key="p"><Time v={x.last_sample_at} /> <Flags f={x.flags} /></span>],
          ["Device last successful poll", <Time key="l" v={d.last_success_at} />]]} />
          <p className="mt-2 text-2xs text-subtle">Errors and discards are increments over the last poll interval.</p></Section>
      </div>
      <div className="flex flex-wrap items-center gap-2" role="group" aria-label="History range">
        {PANEL_RANGES.map(([k, l]) => <button key={k} type="button" aria-pressed={range === k}
          className={`btn btn-sm ${range === k ? "border-line-strong bg-hover text-slate-100" : "text-muted"}`} onClick={() => setRange(k)}>{l.replace("Last ", "")}</button>)}
        {custom && <><input aria-label="Start" type="datetime-local" className="input py-1" value={start} onChange={(e) => setStart(e.target.value)} />
          <span className="text-subtle">→</span><input aria-label="End" type="datetime-local" className="input py-1" value={end} onChange={(e) => setEnd(e.target.value)} /></>}
        {bw.data && <span className="ml-auto text-2xs text-subtle">{SOURCE_LABEL[bw.data.series.source] || bw.data.series.source} · {getTimezone()}</span>}
      </div>
      {custom && !params && <p className="text-xs text-muted">Choose a start and an end.</p>}
      <Section title="Bandwidth"><Loading q={bw} />{bw.error && <div role="alert" className="text-sm text-red-400">{(bw.error as Error).message}</div>}
        {bw.data && (!pts.length ? <Empty text="No stored samples for this interface in this range." /> :
          <BandwidthChart pts={pts} cpts={[]} unit={unit} bucket={bw.data.series.bucket_seconds} />)}
        {bw.data?.stats && <div className="mt-2"><StatStrip items={[["Average in / out", <span key="a"><Bps v={bw.data.stats.rx.avg} /> / <Bps v={bw.data.stats.tx.avg} /></span>],
          ["Peak in / out", <span key="p"><Bps v={bw.data.stats.rx.max} /> / <Bps v={bw.data.stats.tx.max} /></span>],
          ["Errors in / out", inOut(bw.data.stats.errors.in, bw.data.stats.errors.out)], ["Discards in / out", inOut(bw.data.stats.discards.in, bw.data.stats.discards.out)],
          ["Valid samples", `${fmtCount(bw.data.stats.rated_samples)} of ${fmtCount(bw.data.stats.samples)}`]]} /></div>}</Section>
      {bw.data && pts.length > 0 && <div className="grid gap-3 md:grid-cols-2">
        <Section title="Utilisation (peak per interval)">{x.speed_bps ? <SeriesChart points={pts} unit="pct" yMax={100} bucket={bw.data.series.bucket_seconds} height={180}
          series={[{ key: "rx_util", name: "In %" }, { key: "tx_util", name: "Out %" }]} /> : <Empty text="Speed unknown: utilisation is not calculated." />}</Section>
        <Section title="Errors and discards (per interval)"><SeriesChart points={pts} unit="count" bucket={bw.data.series.bucket_seconds} height={180}
          series={[{ key: "in_errors", name: "Err in", bar: true, color: "alert" }, { key: "out_errors", name: "Err out", bar: true },
            { key: "in_discards", name: "Disc in", bar: true, color: "muted" }, { key: "out_discards", name: "Disc out", bar: true }]} /></Section>
      </div>}
      <Section title={`State changes${st.data ? ` (${st.data.changes})` : ""}`}><Loading q={st} />
        {st.error && <div role="alert" className="text-sm text-red-400">{(st.error as Error).message}</div>}
        {st.data && (!st.data.periods.length ? <Empty text="No stored samples for this interface in this range." /> :
          <TableWrap maxH="16rem"><table className="tbl"><thead><tr><th>From</th><th>Last seen</th><th>Admin</th><th>Oper</th><th className="num">Polls</th></tr></thead>
            <tbody>{[...st.data.periods].reverse().map((p: any) => <tr key={p.from}><td><Time v={p.from} /></td><td><Time v={p.last_seen} /></td>
              <td><Oper s={p.admin} /></td><td><Oper s={p.oper} /></td><td className="num">{p.samples}</td></tr>)}</tbody></table></TableWrap>)}
        {st.data && <p className="mt-1 text-2xs text-subtle">From per-poll samples since <Time v={st.data.covered_from} />; a change between two polls shows at the second poll.</p>}
      </Section>
    </div>}
  </Drawer>;
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return <section className="rounded-md border border-line p-3"><h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-subtle">{title}</h3>{children}</section>;
}
