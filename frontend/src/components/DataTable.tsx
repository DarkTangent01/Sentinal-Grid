import { ReactNode, useEffect, useMemo, useState } from "react";
import { Dropdown, Empty, Pager, TableWrap, rowProps } from "./ui";

/** The Sentinel data table: one implementation of sorting, search, column visibility, pagination, bulk selection,
 *  CSV export and the loading / empty / error states, on the shared table styles (.tbl, TableWrap, Pager).
 *
 *  Client mode (default): give all rows; the table sorts, filters and pages them (50 per page, so thousands of rows
 *  never render at once). Server mode: pass `server` with the API's page / size / total and its sort; the table then
 *  shows exactly the rows given and asks the caller for another page or order. */
export type Column<T> = {
  key: string;
  label: string;
  /** cell content; defaults to the value */
  render?: (row: T) => ReactNode;
  /** sortable / searchable / exported value; defaults to row[key] */
  value?: (row: T) => string | number | null | undefined;
  sortable?: boolean;
  num?: boolean;
  /** column starts hidden (the user can show it) */
  hidden?: boolean;
  className?: string;   // body cells only; headers keep the standard style
};
export type Sort = { key: string; desc: boolean };
export type ServerPaging = { page: number; size: number; total?: number; hasMore?: boolean; onPage: (p: number) => void;
  sort?: Sort; onSort?: (s: Sort) => void };

export const cellValue = <T,>(c: Column<T>, r: T) => (c.value ? c.value(r) : (r as Record<string, unknown>)[c.key] as string | number | null | undefined);

/** Empty cells (null, undefined or "") show a dash. */
const blankDash = (v: string | number | null | undefined) => (v === null || v === undefined || v === "" ? "—" : v);

export function sortRows<T>(rows: T[], cols: Column<T>[], sort: Sort | null): T[] {
  const c = sort && cols.find((x) => x.key === sort.key);
  if (!c || !sort) return rows;
  const dir = sort.desc ? -1 : 1;
  return [...rows].sort((a, b) => {
    const x = cellValue(c, a), y = cellValue(c, b);
    if (x === y) return 0;
    if (x === null || x === undefined || x === "") return 1;          // blanks last in either direction
    if (y === null || y === undefined || y === "") return -1;
    return (typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y), undefined, { numeric: true })) * dir;
  });
}

export function filterRows<T>(rows: T[], cols: Column<T>[], q: string): T[] {
  const t = q.trim().toLowerCase();
  if (!t) return rows;
  return rows.filter((r) => cols.some((c) => String(cellValue(c, r) ?? "").toLowerCase().includes(t)));
}

const csvCell = (v: unknown) => { const s = v === null || v === undefined ? "" : String(v); return /[",\n\r]/.test(s) || /^[=+\-@]/.test(s) ? `"${(/^[=+\-@]/.test(s) ? "'" : "") + s.replace(/"/g, '""')}"` : s; };
/** CSV of the given rows and columns. Cells that a spreadsheet would run as a formula (= + - @) are quoted and prefixed. */
export function toCsv<T>(rows: T[], cols: Column<T>[]): string {
  return [cols.map((c) => csvCell(c.label)).join(","), ...rows.map((r) => cols.map((c) => csvCell(cellValue(c, r))).join(","))].join("\r\n");
}

const COLS = <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden><rect x="3" y="4" width="18" height="16" rx="2" /><path d="M9 4v16M15 4v16" /></svg>;
const PAGE = 50;

export function DataTable<T>({ id, rows, columns, rowKey, loading, error, onRowClick, server, search = true, searchPlaceholder = "Search…",
  empty = "No records.", exportName, selectable, bulkActions, toolbar, maxH }: {
  /** stable id: keeps the column choice per table in this browser */
  id: string; rows: T[] | undefined; columns: Column<T>[]; rowKey: (r: T) => string | number;
  loading?: boolean; error?: unknown; onRowClick?: (r: T) => void; server?: ServerPaging;
  search?: boolean; searchPlaceholder?: string; empty?: ReactNode; exportName?: string;
  selectable?: boolean; bulkActions?: (selected: T[], clear: () => void) => ReactNode; toolbar?: ReactNode; maxH?: string;
}) {
  const storeKey = `sentinel.table.${id}.hidden`;
  const [hidden, setHidden] = useState<string[]>(() => {
    try { const v = JSON.parse(localStorage.getItem(storeKey) || "null"); if (Array.isArray(v)) return v; } catch { /* ignore */ }
    return columns.filter((c) => c.hidden).map((c) => c.key);
  });
  useEffect(() => { try { localStorage.setItem(storeKey, JSON.stringify(hidden)); } catch { /* ignore */ } }, [hidden, storeKey]);
  const [q, setQ] = useState("");
  const [localSort, setLocalSort] = useState<Sort | null>(null);
  const [page, setPage] = useState(1);
  const [sel, setSel] = useState<Set<string | number>>(new Set());
  useEffect(() => { setPage(1); }, [q]);

  const visible = columns.filter((c) => !hidden.includes(c.key));
  const sort = server ? server.sort ?? null : localSort;
  const all = rows || [];
  const filtered = useMemo(() => (server ? all : filterRows(all, columns, q)), [all, columns, q, server]);
  const sorted = useMemo(() => (server ? filtered : sortRows(filtered, columns, sort)), [filtered, columns, sort, server]);
  const shown = server ? sorted : sorted.slice((page - 1) * PAGE, page * PAGE);
  const selected = all.filter((r) => sel.has(rowKey(r)));
  const allShownSelected = shown.length > 0 && shown.every((r) => sel.has(rowKey(r)));
  const setSort = (s: Sort) => (server?.onSort ? server.onSort(s) : setLocalSort(s));
  const exportCsv = () => {
    const blob = new Blob([toCsv(sorted, visible)], { type: "text/csv;charset=utf-8" });
    const a = Object.assign(document.createElement("a"), { href: URL.createObjectURL(blob), download: `${exportName || id}.csv` });
    a.click(); URL.revokeObjectURL(a.href);
  };

  return (
    <div className="min-w-0">
      <div className="flex flex-wrap items-center gap-2 px-3 py-2 border-b border-line">
        {search && !server && <input className="input py-1 w-full sm:w-64" placeholder={searchPlaceholder} aria-label={searchPlaceholder} value={q} onChange={(e) => setQ(e.target.value)} />}
        {toolbar}
        {selectable && selected.length > 0 && <div className="flex items-center gap-2 text-xs">
          <span className="text-muted tabular-nums">{selected.length} selected</span>{bulkActions?.(selected, () => setSel(new Set()))}
          <button type="button" className="btn btn-sm btn-ghost" onClick={() => setSel(new Set())}>Clear</button></div>}
        <span className="flex-1" />
        {!server && rows && <span className="text-xs text-subtle tabular-nums">{filtered.length === all.length ? `${all.length} row${all.length === 1 ? "" : "s"}` : `${filtered.length} of ${all.length}`}</span>}
        <Dropdown label="Columns" trigger={COLS} width="w-52">{() => <>
          <div className="menu-label">Columns</div>
          {columns.map((c) => <label key={c.key} className="menu-item cursor-pointer">
            <input type="checkbox" className="accent-[rgb(var(--solid-brand))]" checked={!hidden.includes(c.key)} disabled={!hidden.includes(c.key) && visible.length === 1}
              onChange={(e) => setHidden(e.target.checked ? hidden.filter((k) => k !== c.key) : [...hidden, c.key])} />{c.label}</label>)}
        </>}</Dropdown>
        {exportName !== undefined && <button type="button" className="btn btn-sm" onClick={exportCsv} disabled={!sorted.length} title={server ? "Export this page as CSV" : "Export the rows shown (all pages) as CSV"}>Export CSV</button>}
      </div>
      {loading && !rows && <div role="status" aria-label="Loading" className="p-3 space-y-2">{[0, 1, 2, 3, 4].map((i) => <div key={i} className="skeleton h-7" />)}</div>}
      {!!error && <div role="alert" className="m-3 rounded-md border border-red-500/30 bg-red-500/5 px-3 py-2 text-sm text-red-400">Could not load: {(error as Error).message}</div>}
      {rows && !shown.length && <Empty text={q ? `No rows match “${q}”.` : empty} />}
      {rows && shown.length > 0 && <TableWrap maxH={maxH}><table className="tbl">
        <thead><tr>
          {selectable && <th className="w-8"><input type="checkbox" aria-label="Select all rows on this page" checked={allShownSelected}
            onChange={(e) => { const n = new Set(sel); shown.forEach((r) => (e.target.checked ? n.add(rowKey(r)) : n.delete(rowKey(r)))); setSel(n); }} /></th>}
          {visible.map((c) => {
            const on = sort?.key === c.key;
            return <th key={c.key} className={c.num ? "text-right" : undefined} aria-sort={c.sortable ? (on ? (sort!.desc ? "descending" : "ascending") : "none") : undefined}>
              {c.sortable ? <button type="button" className="inline-flex items-center gap-0.5 hover:text-slate-200" onClick={() => setSort({ key: c.key, desc: on ? !sort!.desc : !!c.num })}>
                {c.label}<span className="text-2xs w-2" aria-hidden>{on ? (sort!.desc ? "▼" : "▲") : ""}</span></button> : c.label}</th>;
          })}
        </tr></thead>
        <tbody>{shown.map((r) => {
          const k = rowKey(r);
          return <tr key={k} {...(onRowClick ? rowProps(() => onRowClick(r)) : {})}>
            {selectable && <td onClick={(e) => e.stopPropagation()}><input type="checkbox" aria-label="Select row" checked={sel.has(k)}
              onChange={(e) => { const n = new Set(sel); if (e.target.checked) n.add(k); else n.delete(k); setSel(n); }} /></td>}
            {visible.map((c) => <td key={c.key} className={`${c.num ? "text-right tabular-nums" : ""} ${c.className || ""}`}>{c.render ? c.render(r) : blankDash(cellValue(c, r))}</td>)}
          </tr>;
        })}</tbody>
      </table></TableWrap>}
      {server ? <Pager page={server.page} size={server.size} total={server.total} hasMore={server.hasMore} onPage={server.onPage} />
        : <Pager page={page} size={PAGE} total={filtered.length} onPage={setPage} />}
    </div>
  );
}
