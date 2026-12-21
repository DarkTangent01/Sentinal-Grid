// Sentinel RUM: application / time-range / filter state (kept in the URL), shared hooks and small components.
import { useEffect, useMemo } from "react";
import { Chart, STATUS_HEX, axisStyle, seriesColor } from "../../components/Chart";
import { axisTime } from "../../components/charts";
import { useTheme } from "../../lib/theme";
import { escHtml, fmtTime } from "../../lib/format";
import { Link, useSearchParams } from "react-router-dom";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { Card, Empty, Loading, PageHeader } from "../../components/ui";
import { useMe } from "../../lib/context";
import { FILTER_KEYS, FILTER_LABEL, FilterKey, RANGES, RATING_BG, RATING_CLS, RATING_LABEL, VITALS, fmtMetric, shares } from "./model";

/** Percentile lines over time. Buckets without samples are gaps, never zero (a zero would read as "fast"). Optional
 *  dashed threshold lines mark the good / poor limits. */
export function PctChart({ points, series, metric, bucket, height = 240, thresholds }: {
  points: any[]; series: { key: string; name: string; color?: string }[]; metric: string; bucket: number; height?: number;
  thresholds?: { good: number | null; poor: number | null };
}) {
  const { theme } = useTheme();
  const key = JSON.stringify(series);
  const option = useMemo(() => ({
    legend: { top: 0, itemWidth: 10, itemHeight: 8, textStyle: { fontSize: 11 } },
    grid: { left: 8, right: 16, top: 28, bottom: 8, containLabel: true },
    xAxis: { type: "time", ...axisStyle, axisLabel: { ...axisStyle.axisLabel, formatter: (v: number) => axisTime(v, bucket) } },
    yAxis: { type: "value", ...axisStyle, axisLabel: { ...axisStyle.axisLabel, formatter: (v: number) => fmtMetric(metric, v) } },
    tooltip: { trigger: "axis", confine: true, formatter: (ps: any[]) => ps.length ? `<b>${fmtTime(new Date(ps[0].value[0]))}</b>` +
      ps.map((p) => `<br/>${p.marker}${escHtml(p.seriesName)}: <b>${p.value[1] === null ? "no samples" : fmtMetric(metric, p.value[1])}</b>`).join("") : "" },
    series: series.map((s, i) => ({
      name: s.name, type: "line", showSymbol: true, symbol: "circle", symbolSize: 5, connectNulls: false, lineStyle: { width: 1.5 },
      itemStyle: { color: seriesColor(theme, s.color, i, s.name) },
      // a measured bucket between two empty ones has no line to draw: give it a dot (others none)
      data: points.map((p, j) => {
        const v = p[s.key] ?? null;
        const alone = v !== null && (points[j - 1]?.[s.key] ?? null) === null && (points[j + 1]?.[s.key] ?? null) === null;
        return { value: [Date.parse(String(p.t).replace(" ", "T") + (/[zZ]|[+-]\d\d:?\d\d$/.test(String(p.t)) ? "" : "Z")), v], symbol: alone ? "circle" : "none" };
      }),
      markLine: i === 0 && thresholds && thresholds.good !== null ? { silent: true, symbol: "none", label: { fontSize: 10, formatter: "{b}" },
        data: [{ name: "good", yAxis: thresholds.good, lineStyle: { color: STATUS_HEX[theme].ok, type: "dashed" } },
          { name: "poor", yAxis: thresholds.poor, lineStyle: { color: STATUS_HEX[theme].bad, type: "dashed" } }] } : undefined,
    })),
  }), [points, key, metric, bucket, theme, thresholds?.good, thresholds?.poor]);
  if (!points.some((p) => series.some((s) => p[s.key] !== null && p[s.key] !== undefined))) return <div style={{ height }} className="flex items-center justify-center"><Empty text="No samples in the selected time range." /></div>;
  return <Chart height={height} option={option} />;
}

export interface RumApp {
  id: number; name: string; app_key: string; description: string; enabled: boolean; environments: string[]; allowed_origins: string[];
  sample_rate: number; error_sample_rate: number; privacy: Record<string, any>; retention_days: number; url_groups: { pattern: string; name: string }[];
  thresholds: Record<string, Record<string, number>>; role: "admin" | "manager" | "viewer" | null; created_at: string; created_by: string;
}

const APP_KEY = "rum.app";

export function useRumApps() {
  return useQuery<RumApp[]>({ queryKey: ["rum-apps"], queryFn: () => api("/rum/applications"), staleTime: 30_000 });
}

/** The selected application, range and filters, from the URL (?app=&range=&env=...). The application is remembered
 *  for the session so moving between RUM pages keeps it. */
export function useRumScope(defaultRange = "24h") {
  const [sp, setSp] = useSearchParams();
  const apps = useRumApps();
  const list = apps.data || [];
  const fromUrl = Number(sp.get("app")) || null;
  let remembered: number | null = null;
  try { remembered = Number(sessionStorage.getItem(APP_KEY)) || null; } catch { /* ignore */ }
  const appId = [fromUrl, remembered].find((x) => x && list.some((a) => a.id === x)) ?? list[0]?.id ?? null;
  const app = list.find((a) => a.id === appId) || null;
  useEffect(() => { if (appId) try { sessionStorage.setItem(APP_KEY, String(appId)); } catch { /* ignore */ } }, [appId]);
  const range = sp.get("range") || defaultRange;
  const filters = useMemo(() => {
    const f: Partial<Record<FilterKey, string>> = {};
    for (const k of FILTER_KEYS) { const v = sp.get(k); if (v) f[k] = v; }
    return f;
  }, [sp]);
  const set = (changes: Record<string, string | null>) => {
    const next = new URLSearchParams(sp);
    for (const [k, v] of Object.entries(changes)) { if (v) next.set(k, v); else next.delete(k); }
    setSp(next, { replace: true });
  };
  const params = { range, ...filters };
  return { apps, list, app, appId, range, filters, params, set, sp };
}

export type Scope = ReturnType<typeof useRumScope>;

/** GET an application's analytics `path` (the full API path, e.g. `/rum/applications/${scope.appId}/overview`, written
 *  out at each call site so route inventories find it) with the page's range and filters. */
export function useRumQuery<T = any>(scope: Scope, path: string, extra: Record<string, any> = {}, opts: { refetch?: number; enabled?: boolean } = {}) {
  return useQuery<T>({
    queryKey: ["rum", scope.appId, path, scope.params, extra],
    queryFn: () => api(path, { params: { ...scope.params, ...extra } }),
    enabled: !!scope.appId && opts.enabled !== false, placeholderData: keepPreviousData, refetchInterval: opts.refetch,
  });
}

/** RUM pages use the platform page header (components/ui.tsx PageHeader). */
export const RumHead = PageHeader;

/** Application, range and filter bar. `noFilters` hides the dimension filters (pages that do not take them). */
export function RumToolbar({ scope, noFilters, noRange }: { scope: Scope; noFilters?: boolean; noRange?: boolean }) {
  const facets = useQuery<Record<string, string[]>>({ queryKey: ["rum-facets", scope.appId, scope.range],
    queryFn: () => api(`/rum/applications/${scope.appId}/facets`, { params: { range: scope.range } }), enabled: !!scope.appId && !noFilters, staleTime: 60_000 });
  const active = Object.entries(scope.filters);
  return <div className="flex flex-wrap items-center gap-2" role="group" aria-label="Application and filters">
    <label className="sr-only" htmlFor="rum-app">Application</label>
    <select id="rum-app" className="input py-1 text-sm max-w-[16rem]" value={scope.appId ?? ""} onChange={(e) => scope.set({ app: e.target.value })}>
      {scope.list.map((a) => <option key={a.id} value={a.id}>{a.name}{a.enabled ? "" : " (disabled)"}</option>)}
    </select>
    {!noRange && <><label className="sr-only" htmlFor="rum-range">Time range</label>
      <select id="rum-range" className="input py-1 text-sm" value={scope.range} onChange={(e) => scope.set({ range: e.target.value })}>
        {RANGES.map(([k, l]) => <option key={k} value={k}>Last {l}</option>)}</select></>}
    {!noFilters && FILTER_KEYS.map((k) => {
      const vals = facets.data?.[k] || [];
      if (!vals.length && !scope.filters[k]) return null;
      return <select key={k} className="input py-1 text-xs max-w-[11rem]" aria-label={FILTER_LABEL[k]} value={scope.filters[k] || ""}
        onChange={(e) => scope.set({ [k]: e.target.value || null })}>
        <option value="">{FILTER_LABEL[k]}: all</option>
        {Array.from(new Set([...(scope.filters[k] ? [scope.filters[k] as string] : []), ...vals])).map((v) => <option key={v} value={v}>{v}</option>)}
      </select>;
    })}
    {active.length > 0 && !noFilters && <button type="button" className="link text-xs" onClick={() => scope.set(Object.fromEntries(active.map(([k]) => [k, null])))}>Clear filters</button>}
  </div>;
}

/** Shown instead of a page when no application exists or the account may see none. */
export function NoApps({ scope }: { scope: Scope }) {
  const me = useMe();
  if (scope.apps.isLoading || scope.apps.error) return <Loading q={scope.apps} />;
  if (scope.list.length) return null;
  return <Card title="No applications"><Empty text={me.role === "admin"
    ? <>No web application is monitored yet. <Link className="link" to="/rum/applications">Create an application</Link>, then add the SDK to the site (<Link className="link" to="/rum/setup">SDK setup</Link>).</>
    : "Your account is not a member of any monitored application. Ask a Sentinel administrator to add you to one."} /></Card>;
}

export function RatingText({ metric, value }: { metric: string; value: number | null | undefined }) {
  const r = rateOf(metric, value);
  return <span className={`tabular-nums ${RATING_CLS[r]}`} title={RATING_LABEL[r]}>{fmtMetric(metric, value)}</span>;
}

function rateOf(metric: string, value: number | null | undefined) {
  const v = VITALS[metric];
  if (!v || v.good === null || v.poor === null || value === null || value === undefined) return "";
  return value <= v.good ? "good" : value > v.poor ? "poor" : "needs-improvement";
}

/** Good / needs improvement / poor shares as a stacked bar with an accessible text equivalent. */
export function RatingBar({ dist, className = "" }: { dist?: Record<string, number>; className?: string }) {
  const s = shares(dist);
  if (!s.total) return <div className={`text-2xs text-muted ${className}`}>No samples</div>;
  const label = `Good ${s.good.toFixed(0)}%, needs improvement ${s.ni.toFixed(0)}%, poor ${s.poor.toFixed(0)}%`;
  return <div className={className}>
    <div className="flex h-1.5 rounded-full overflow-hidden bg-chip" role="img" aria-label={label} title={label}>
      <div className={RATING_BG.good} style={{ width: `${s.good}%` }} /><div className={RATING_BG["needs-improvement"]} style={{ width: `${s.ni}%` }} />
      <div className={RATING_BG.poor} style={{ width: `${s.poor}%` }} /></div>
    <div className="flex justify-between text-2xs text-subtle mt-1 tabular-nums"><span>{s.good.toFixed(0)}% good</span><span>{s.poor.toFixed(0)}% poor</span></div>
  </div>;
}

/** A Core Web Vital tile: p75 value, rating, distribution and sample count. */
export function VitalTile({ metric, v, onClick }: { metric: string; v?: any; onClick?: () => void }) {
  const def = VITALS[metric];
  const r = v?.rating || "";
  const body = <>
    <div className="flex items-baseline justify-between gap-2"><span className="text-xs font-medium text-subtle" title={def.label}>{metric}</span>
      <span className={`text-2xs ${RATING_CLS[r]}`}>{v ? RATING_LABEL[r] : ""}</span></div>
    <div className={`text-2xl font-semibold tabular-nums mt-1 ${RATING_CLS[r]}`}>{v ? fmtMetric(metric, v.p75) : "—"}</div>
    <div className="text-2xs text-subtle mb-2">{v ? `p75 of ${Number(v.samples).toLocaleString()} samples` : "no samples in range"}</div>
    {def.good !== null && <RatingBar dist={v?.distribution} />}
  </>;
  return onClick ? <button type="button" className="card !block p-3 text-left hover:border-line-strong transition-colors" onClick={onClick}>{body}</button>
    : <div className="card !block p-3">{body}</div>;
}

export function Code({ children }: { children: string }) {
  return <pre className="text-xs bg-chip rounded p-3 overflow-x-auto whitespace-pre font-mono select-all">{children}</pre>;
}
