import { describe, expect, it } from "vitest";
import { LINK_KIND, diffBody, errorLines, expandRange, formBody, monitorTone, rackUnits, showValue, sortParam, statusTone, treeOrder, utilTone } from "./model";
import { activeItem, productOfLocation, servedBy, toProduct } from "../../lib/products";
import { NAV } from "../../lib/navigation/resolve";

describe("SIM model helpers", () => {
  it("colours only states that need attention", () => {
    expect(statusTone("active")).toBe("ok");
    expect(statusTone("offline")).toBe("bad");
    expect(statusTone("planned")).toBe("warn");
    expect(statusTone("inventory")).toBe("muted");
    expect(monitorTone("down")).toBe("bad");
    expect(monitorTone("not_monitored")).toBe("muted");
  });

  it("builds the API sort value", () => {
    expect(sortParam({ key: "name", desc: false })).toBe("name");
    expect(sortParam({ key: "site", desc: true })).toBe("-site");
  });

  it("sends only changed fields on edit and nulls blank nullable ids", () => {
    const orig = { name: "a", location_id: "3", serial: "" };
    expect(diffBody({ name: "a", location_id: "", serial: "x" }, orig, ["location_id"])).toEqual({ location_id: null, serial: "x" });
    expect(diffBody({ name: "b", location_id: "" }, null, ["location_id"])).toEqual({ name: "b", location_id: null });
  });

  it("orders a parent tree depth-first by name and keeps orphans as roots", () => {
    const rows = [{ id: 1, parent_id: null, name: "B" }, { id: 2, parent_id: 1, name: "z" }, { id: 3, parent_id: 1, name: "a" },
      { id: 4, parent_id: null, name: "A" }, { id: 5, parent_id: 99, name: "orphan" }];
    expect(treeOrder(rows).map((r) => [r.name, r.depth])).toEqual([["A", 0], ["B", 0], ["a", 1], ["z", 1], ["orphan", 0]]);
    // a cycle does not loop forever
    expect(treeOrder([{ id: 1, parent_id: 2, name: "x" }, { id: 2, parent_id: 1, name: "y" }])).toEqual([]);
  });

  it("expands port ranges like the API", () => {
    expect(expandRange("ge-0/0/[1-3]")).toEqual(["ge-0/0/1", "ge-0/0/2", "ge-0/0/3"]);
    expect(expandRange("mgmt0")).toEqual(["mgmt0"]);
    expect(expandRange("x[5-1]")).toEqual([]);
  });

  it("splits a refused import into its listed problems", () => {
    expect(errorLines(new Error(JSON.stringify({ message: "import refused", errors: ["a", "b"] })))).toEqual(["import refused", "a", "b"]);
    expect(errorLines(new Error("plain"))).toEqual(["plain"]);
    expect(showValue(null)).toBe("—");
    expect(showValue(["x", "y"])).toBe("x, y");
  });
});

describe("SIM product registration", () => {
  it("owns /sim pages and has its own navigation", () => {
    expect(productOfLocation("/sim")).toBe("sim");
    expect(productOfLocation("/sim/devices/4")).toBe("sim");
    expect(productOfLocation("/simulate")).toBeNull();
    expect(toProduct("sim")).toBe("sim");
    expect(servedBy("/sim/devices", "nms")).toBe(false);
    expect(servedBy("/sim/devices", "sim")).toBe(true);
    expect(activeItem(NAV.sim, "/sim/catalog", "")).toBe("/sim/catalog?tab=types");
    expect(activeItem(NAV.sim, "/sim/catalog", "?tab=roles")).toBe("/sim/catalog?tab=roles");
    expect(activeItem(NAV.sim, "/sim/devices/12", "")).toBe("/sim/devices");
    expect(activeItem(NAV.sim, "/sim/ipam/vlans", "")).toBe("/sim/ipam/vlans");
    expect(activeItem(NAV.sim, "/sim/reconciliation", "?run_id=3")).toBe("/sim/reconciliation");
  });

  it("turns form values into an API body", () => {
    const specs = [{ k: "name" }, { k: "vid", type: "number" }, { k: "site_id", type: "id" }, { k: "on", type: "bool" }, { k: "status", type: "select" }];
    expect(formBody(specs, { name: "x", vid: "10", site_id: "", on: true, status: "active" }, null)).toEqual({ name: "x", vid: 10, on: true, status: "active" });
    // edit: unchanged fields drop; clearing an id sends null
    expect(formBody(specs, { name: "x", vid: "10", site_id: "", on: true, status: "active" }, { name: "x", vid: 10, site_id: 4, on: true, status: "active" }))
      .toEqual({ site_id: null });
    expect(formBody([{ k: "width", type: "select" }], { width: "23" }, { width: 19 })).toEqual({ width: 23 });
  });

  it("classifies utilisation and lays out rack units", () => {
    expect([utilTone(null), utilTone(10), utilTone(80), utilTone(95)]).toEqual(["muted", "ok", "warn", "bad"]);
    expect(rackUnits(3, false)).toEqual([3, 2, 1]);
    expect(rackUnits(3, true)).toEqual([1, 2, 3]);
    expect(Object.keys(LINK_KIND)).toEqual(["confirmed", "documented", "discovered", "inferred"]);
    expect(LINK_KIND.inferred.line).not.toBe(LINK_KIND.documented.line);                        // guesses never look like facts
  });
});
