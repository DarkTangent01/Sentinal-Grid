/// <reference types="vite/client" />
// Product-aware navigation: each product shows only its own modules, filtered by role, permission and server features;
// the route guard refuses what the sidebar would not offer. The API enforces all of it independently (backend tests).
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { ALL_PRODUCTS, lastPathOf, productOfLocation, rememberProduct } from "../products";
import { ADMIN_NAV, deniedAt, entryAt, navEntries, navOf, resolveNav } from "./resolve";
import type { NavAccess } from "./types";

const ADMIN: NavAccess = { role: "admin" };
const ANALYST: NavAccess = { role: "analyst", permissions: [], features: {} };
// what /auth/me returns for an NMS account without an NMS role (backend app/access/rbac.py _BASE)
const NMS_BASE: NavAccess = { role: "analyst", permissions: ["nms.device.view", "nms.traffic.view", "nms.traffic.detections.view"],
  features: { nms_config_changes: false, access_terminal: true } };
// network_operator (rbac.py ROLES) + SIM auditor
const OPERATOR: NavAccess = { role: "analyst", features: { nms_config_changes: true },
  permissions: [...NMS_BASE.permissions!, "nms.device.access.view", "nms.device.access.ssh", "nms.device.access.diagnostics",
    "nms.device.access.command_execute", "sim.view", "sim.history.view"] };

const paths = (groups: { items: { to: string }[] }[]) => groups.flatMap((g) => g.items.map((i) => i.to));

describe("product navigation", () => {
  it("shows only the selected product's modules and shared platform pages", () => {
    for (const p of ALL_PRODUCTS) for (const to of paths(resolveNav(p, ADMIN))) {
      const [path, qs = ""] = to.split("?");
      const owner = productOfLocation(path, qs ? `?${qs}` : "");
      expect(owner === null || owner === p, `${p} sidebar links to ${owner} page ${to}`).toBe(true);
    }
    expect(paths(resolveNav("rum", ADMIN)).every((to) => !to.startsWith("/sim") && !to.startsWith("/nms"))).toBe(true);
  });

  it("gives every product an administration group with only what concerns it", () => {
    expect(paths([ADMIN_NAV.grid])).toEqual(["/log-sources", "/notifications", "/settings", "/admin/deployments"]);
    expect(paths([ADMIN_NAV.sim])).toEqual(["/settings", "/admin/deployments"]);          // no alerts, no log sources
    expect(paths([ADMIN_NAV.rum])).toEqual(["/rum/ingestion", "/rum/setup", "/notifications", "/settings", "/admin/deployments"]);
    expect(navOf("sim").at(-1)!.title).toBe("Administration");
  });

  it("hides administrator entries from other roles", () => {
    expect(paths(resolveNav("grid", ADMIN))).toContain("/notifications");
    expect(paths(resolveNav("grid", ANALYST))).not.toContain("/notifications");
    expect(paths(resolveNav("grid", ANALYST))).not.toContain("/admin/deployments");
    expect(paths(resolveNav("grid", ANALYST))).toContain("/settings");
    expect(paths(resolveNav("nms", ANALYST))).not.toContain("/nms/access?tab=roles");
  });

  it("shows permission-gated entries only to accounts with the permission", () => {
    const base = paths(resolveNav("nms", NMS_BASE));
    expect(base.some((to) => to.startsWith("/nms/access"))).toBe(false);                // no NMS role: no device access at all
    expect(resolveNav("nms", NMS_BASE).map((g) => g.title)).not.toContain("Device Access");   // empty group dropped
    expect(base).toContain("/nms/traffic?tab=overview");                                  // base NMS permissions
    const op = paths(resolveNav("nms", OPERATOR));
    expect(op).toContain("/nms/access?tab=devices");
    expect(op).toContain("/nms/access?tab=sessions");
    expect(op).not.toContain("/nms/access?tab=vault");                                    // credential.manage
    expect(op).not.toContain("/nms/access?tab=audit");                                    // access.audit.view
    expect(op).not.toContain("/nms/access?tab=bulk");                                     // automation.execute
    expect(paths(resolveNav("sim", OPERATOR))).toContain("/sim/settings?tab=history");
    expect(paths(resolveNav("sim", { role: "analyst", permissions: ["sim.view"] }))).not.toContain("/sim/settings?tab=history");
    expect(paths(resolveNav("nms", ADMIN))).toContain("/nms/access?tab=vault");          // administrators hold every permission
  });

  it("applies server features", () => {
    expect(paths(resolveNav("nms", OPERATOR))).toContain("/nms/access?tab=changes");
    expect(paths(resolveNav("nms", { ...OPERATOR, features: { nms_config_changes: false } }))).not.toContain("/nms/access?tab=changes");
    expect(paths(resolveNav("nms", { ...OPERATOR, features: undefined }))).toContain("/nms/access?tab=changes");   // unknown = on
  });

  it("gives every entry a unique, stable id", () => {
    const all = ALL_PRODUCTS.flatMap((p) => navEntries(p, null));
    expect(new Set(all.map((e) => e.id)).size).toBe(all.length);
    expect(all.find((e) => e.to === "/nms/traffic?tab=overview")!.id).toBe("nms.application-and-protocol-intelligence.traffic-overview");
    expect(navEntries("rum", null).map((e) => e.order)).toEqual([...navEntries("rum", null).keys()]);
  });
});

describe("route protection", () => {
  it("refuses a page or tab the account's role or permissions do not cover", () => {
    expect(deniedAt("nms", "/nms/access", "?tab=vault", OPERATOR)?.label).toBe("Credential Vault");
    expect(deniedAt("nms", "/nms/access", "?tab=devices", OPERATOR)).toBeNull();
    expect(deniedAt("nms", "/nms/access", "", NMS_BASE)?.label).toBe("Device Access & SSH");   // no tab: the page's primary entry
    expect(deniedAt("grid", "/notifications", "", ANALYST)?.label).toBe("Notifications");
    expect(deniedAt("sim", "/notifications", "", ANALYST)?.label).toBe("Notifications");    // shared page not in SIM's sidebar
    expect(deniedAt("grid", "/admin/deployments", "", ADMIN)).toBeNull();
  });

  it("never refuses pages that are open to every account of the product", () => {
    expect(deniedAt("grid", "/incidents/12", "", ANALYST)).toBeNull();
    expect(deniedAt("nms", "/switches/4", "", NMS_BASE)).toBeNull();
    expect(deniedAt("rum", "/rum/errors/3", "", ANALYST)).toBeNull();
    expect(deniedAt("grid", "/no-such-page", "", ANALYST)).toBeNull();                     // not found is the router's answer
    expect(deniedAt("nms", "/nms/access", "?tab=changes", { ...OPERATOR, features: { nms_config_changes: false } })).toBeNull();   // off is explained, not refused
  });

  it("names the page for breadcrumbs and titles from the same definition", () => {
    expect(entryAt("nms", "/switches/4/interfaces/2", "")?.item.label).toBe("Devices");
    expect(entryAt("rum", "/rum/sessions/abc", "")).toMatchObject({ group: "Sessions", item: { label: "Sessions" } });
    expect(entryAt("sim", "/settings", "")).toMatchObject({ group: "Administration", item: { label: "Settings" } });
  });
});

describe("product switching", () => {
  const store: Record<string, string> = {};
  beforeEach(() => {
    (globalThis as any).sessionStorage = { getItem: (k: string) => store[k] ?? null, setItem: (k: string, v: string) => { store[k] = v; },
      removeItem: (k: string) => { delete store[k]; } };
  });
  afterEach(() => { for (const k of Object.keys(store)) delete store[k]; delete (globalThis as any).sessionStorage; });

  it("returns to the last page of the product, else its dashboard", () => {
    expect(lastPathOf("rum")).toBe("/rum");
    rememberProduct("rum", "/rum/errors?app=2");
    expect(lastPathOf("rum")).toBe("/rum/errors?app=2");
    rememberProduct("nms", "/settings");            // a shared page is not a product page: switching back lands on the dashboard
    expect(lastPathOf("nms")).toBe("/nms");
  });
});
