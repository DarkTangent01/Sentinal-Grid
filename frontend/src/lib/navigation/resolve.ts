// Navigation resolver: product → its groups (+ its administration group) → what this build serves → what this account
// may use (role, permission) → what the server has switched on (feature). The sidebar, breadcrumb, document title
// and route guard all read from here, so they cannot disagree.
import { ALL_PRODUCTS, BUILD_PRODUCT, Product, activeItem, filterNav } from "../products";
import { GRID_NAV } from "./grid";
import { NMS_NAV } from "./nms";
import { RUM_NAV } from "./rum";
import { ADMIN_NAV } from "./shared";
import { SIM_NAV } from "./sim";
import type { NavAccess, NavGroup, NavItem } from "./types";

export type { NavAccess, NavGroup, NavItem } from "./types";

const PRODUCT_NAV: Record<Product, NavGroup[]> = { grid: GRID_NAV, nms: NMS_NAV, sim: SIM_NAV, rum: RUM_NAV };

/** Each product's own groups (without administration), as this build serves them. */
export const NAV: Record<Product, NavGroup[]> = { grid: filterNav(GRID_NAV), nms: filterNav(NMS_NAV), sim: filterNav(SIM_NAV), rum: filterNav(RUM_NAV) };
export { ADMIN_NAV } from "./shared";

/** A product's complete navigation (its groups and its administration group), as this build serves it. */
export function navOf(product: Product, build: Product | null = BUILD_PRODUCT): NavGroup[] {
  return filterNav([...PRODUCT_NAV[product], ADMIN_NAV[product]], build);
}

/** May this account open the entry? Administrators hold every permission (backend rbac). */
export function permitted(it: NavItem, a: NavAccess): boolean {
  if (a.role === "admin") return true;
  if (it.admin) return false;
  return !it.permission || (a.permissions || []).includes(it.permission);
}

/** Is the entry's feature switched on? Unknown (an older API without "features") counts as on. */
export function available(it: NavItem, a: NavAccess): boolean {
  return !it.feature || a.features?.[it.feature] !== false;
}

/** The sidebar for this account: entries it may use and that are switched on; empty groups dropped. */
export function resolveNav(product: Product, a: NavAccess, build: Product | null = BUILD_PRODUCT): NavGroup[] {
  return navOf(product, build).map((g) => ({ ...g, items: g.items.filter((it) => permitted(it, a) && available(it, a)) }))
    .filter((g) => g.items.length);
}

/** The entry that describes a location (same matching as the highlighted item), from the full navigation. */
export function entryAt(product: Product, pathname: string, search: string, build: Product | null = BUILD_PRODUCT): { group: string; item: NavItem } | null {
  const groups = navOf(product, build);
  const to = activeItem(groups, pathname, search);
  for (const g of groups) for (const it of g.items) if (it.to === to) return { group: g.title, item: it };
  return null;
}

/** The entry this account may not open at a location (for an access-denied page), else null. A feature that is off
 *  is not a refusal: the page explains it. */
export function deniedAt(product: Product, pathname: string, search: string, a: NavAccess, build: Product | null = BUILD_PRODUCT): NavItem | null {
  // a shared page this product does not list (e.g. Notifications from Sentinel SIM) is judged by the product that lists it
  const e = entryAt(product, pathname, search, build)
    || ALL_PRODUCTS.map((p) => entryAt(p, pathname, search, build)).find((x) => x && x.item.to.split("?")[0] === pathname) || null;
  return e && !permitted(e.item, a) ? e.item : null;
}

const slug = (s: string) => s.toLowerCase().replace(/&/g, "and").replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");

/** Flat, ordered list with stable ids (product.group.label), for the navigation matrix and tests. */
export function navEntries(product: Product, build: Product | null = BUILD_PRODUCT) {
  let order = 0;
  return navOf(product, build).flatMap((g) => g.items.map((it) => ({ ...it, id: `${product}.${slug(g.title)}.${slug(it.label)}`, product, group: g.title,
    order: order++ })));
}
