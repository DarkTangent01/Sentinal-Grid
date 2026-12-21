// Product registry: Sentinel Grid (SIEM), Sentinel NMS (network monitoring), Sentinel SIM (infrastructure management)
// and Sentinel RUM (real user monitoring) share one app, session and API.
// Which page belongs to which product, build filtering and active-item matching live here (pure, tested in
// products.test.ts); each product's navigation is in lib/navigation/. The backend enforces the same boundary (backend/app/products.py); this file only shapes the UI.

import type { NavGroup } from "./navigation/types";

export type Product = "grid" | "nms" | "sim" | "rum";
export const ALL_PRODUCTS: Product[] = ["grid", "nms", "sim", "rum"];

/** Build-time product (npm run build:grid | build:nms set VITE_PRODUCT): that product's app alone, served on its
 *  own address with its own API (docs/architecture/FRONTEND_SEPARATION.md). null = the combined app with both. */
export const BUILD_PRODUCT: Product | null = toProduct(import.meta.env.VITE_PRODUCT);

export function toProduct(v: string | undefined | null): Product | null {
  return v === "grid" || v === "nms" || v === "sim" || v === "rum" ? v : null;
}

/** The products this build offers to an account: its allowed products, narrowed to the build's product. */
export function buildProducts(allowed: Product[], build: Product | null = BUILD_PRODUCT): Product[] {
  return build ? allowed.filter((p) => p === build) : allowed;
}

/** Pages shared in the combined app whose API belongs to Sentinel Grid (assets inventory, log sources): a
 *  Sentinel NMS build leaves them out. */
export const GRID_SERVED = ["/assets", "/log-sources"];

export function servedBy(path: string, build: Product | null = BUILD_PRODUCT): boolean {
  const p = path.split("?")[0];
  if (build === "nms" && GRID_SERVED.some((x) => p === x || p.startsWith(x + "/"))) return false;
  const owner = productOfLocation(p);
  return !build || !owner || owner === build;
}

export function filterNav(groups: NavGroup[], build: Product | null = BUILD_PRODUCT): NavGroup[] {
  return groups.map((g) => ({ ...g, items: g.items.filter((it) => servedBy(it.to, build)) })).filter((g) => g.items.length);
}

export const PRODUCT: Record<Product, { name: string; accent: string; kind: string; tagline: string; home: string; features: string[] }> = {
  grid: {
    name: "Sentinel Grid", accent: "Grid", kind: "Security Intelligence Platform", home: "/grid",
    tagline: "Security monitoring, threat detection, incident response, security analytics and threat hunting.",
    features: ["Alerts & incidents", "Threat intelligence", "Hunting & search", "Identity security", "Compliance evidence"],
  },
  nms: {
    name: "Sentinel NMS", accent: "NMS", kind: "Network Monitoring & Intelligence", home: "/nms",
    tagline: "Network visibility, ISP / WAN monitoring, device health, traffic intelligence, configuration management and network operations.",
    features: ["ISP / WAN & SD-WAN", "Traffic & application intelligence", "Wireless (Cisco WLC)", "Cisco, Fortinet, Juniper, Ruckus & any SNMP device",
      "Service checks & SLA analytics", "BGP, VPN tunnels & TACACS+", "Policy & config management"],
  },
  sim: {
    name: "Sentinel SIM", accent: "SIM", kind: "Infrastructure Management", home: "/sim",
    tagline: "Source of truth for the network: sites, device inventory, device types, IP addressing, VLANs, racks, circuits and topology.",
    features: ["Sites & locations", "Device inventory & lifecycle", "Manufacturer & device type catalogue", "NMS-linked device identity",
      "Change history & audit"],
  },
  rum: {
    name: "Sentinel RUM", accent: "RUM", kind: "Real User Monitoring", home: "/rum",
    tagline: "How real users experience your web applications: Core Web Vitals, page and API performance, JavaScript errors, sessions and journeys.",
    features: ["Core Web Vitals (LCP, INP, CLS)", "Page, API & resource performance", "JavaScript errors with source maps", "Sessions & user journeys",
      "Privacy controls per application"],
  },
};

export type { NavGroup, NavItem } from "./navigation/types";

const OWN: Record<Product, string[]> = {
  grid: ["/grid", "/incidents", "/sources", "/destinations", "/ports", "/web", "/dns", "/geo", "/explorer", "/security", "/threat-intel", "/detections",
    "/watchlists", "/searches", "/search", "/hunting", "/graph", "/workbooks", "/automation", "/vpn", "/identity", "/compliance", "/investigate",
    "/soc", "/attack", "/risk", "/response", "/network-security"],
  sim: ["/sim"],
  rum: ["/rum"],
  nms: ["/nms", "/snmp", "/isp", "/wireless", "/firewalls", "/fw-health", "/vpn-tunnels", "/bgp", "/switches", "/tacacs", "/policies", "/drift", "/iac", "/hardening", "/network-compliance"],
};

const under = (path: string, p: string) => path === p || path.startsWith(p + "/");

/** Product that owns a page; null for shared pages (alerts, reports, assets, administration) unless the URL says. */
export function productOfLocation(pathname: string, search = ""): Product | null {
  for (const p of ALL_PRODUCTS) if (OWN[p].some((x) => under(pathname, x))) return p;
  if (under(pathname, "/alerts")) {
    const v = new URLSearchParams(search).get("product");
    return v === "grid" || v === "nms" || v === "rum" ? v : null;   // alerts belong to Grid, NMS or RUM
  }
  return null;
}

/** The nav item to highlight: an item whose query (e.g. ?tab=sdwan) matches beats a plain path match; longest path wins. */
export function activeItem(groups: NavGroup[], pathname: string, search: string): string | null {
  const sp = new URLSearchParams(search);
  let best: { to: string; score: number } | null = null;
  for (const g of groups) for (const it of g.items) {
    const [path, qs] = it.to.split("?");
    if (!(it.end ? pathname === path : under(pathname, path))) continue;
    let score = path.length * 10;
    if (qs) {
      const want = new URLSearchParams(qs);
      const ok = [...want.entries()].every(([k, v]) => sp.get(k) === v);
      if (!ok) continue;
      score += 5 * [...want.keys()].length;  // the more specific query wins (/alerts?product=nms&rule_prefix=… over ?product=nms)
    }
    if (!best || score > best.score) best = { to: it.to, score };
  }
  if (best) return best.to;
  // e.g. /isp with no tab: the path's primary item, else its first item
  const cands = groups.flatMap((g) => g.items).filter((it) => under(pathname, it.to.split("?")[0]));
  return (cands.find((it) => it.primary) || cands[0])?.to ?? null;
}

/** Where to land after sign-in at "/": selector, the only product, or the user's chosen default. */
export function entryTarget(me: { products: Product[]; default_product?: Product | null }): string {
  if (!me.products.length) return "/no-access";
  if (me.products.length === 1) return PRODUCT[me.products[0]].home;
  if (me.default_product && me.products.includes(me.default_product)) return PRODUCT[me.default_product].home;
  return "/select-product";
}

const LAST = "siem.product.last";
const LAST_PATH = "siem.product.lastPath.";
export function rememberProduct(p: Product, path?: string) {
  try { sessionStorage.setItem(LAST, p); if (path) sessionStorage.setItem(LAST_PATH + p, path); } catch { /* ignore */ }
}
export function lastProduct(allowed: Product[]): Product | null {
  try { const v = sessionStorage.getItem(LAST) as Product | null; if (v && allowed.includes(v)) return v; } catch { /* ignore */ }
  return allowed[0] ?? null;
}
export function forgetProducts() {
  try { for (const k of Object.keys(sessionStorage)) if (k.startsWith("siem.product.")) sessionStorage.removeItem(k); } catch { /* ignore */ }
}
/** Last page visited in a product during this session (the switcher returns there), else its dashboard. */
export function lastPathOf(p: Product): string {
  try {
    const v = sessionStorage.getItem(LAST_PATH + p);
    if (v && productOfLocation(v.split("?")[0], v.includes("?") ? v.slice(v.indexOf("?")) : "") === p) return v;
  } catch { /* ignore */ }
  return PRODUCT[p].home;
}

// Navigation per product (sidebar, breadcrumb, route guard): lib/navigation/ (resolveNav, navOf, entryAt, deniedAt).
