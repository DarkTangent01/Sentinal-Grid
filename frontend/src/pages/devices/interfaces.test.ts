import { describe, expect, it } from "vitest";
import { deviceLabel, fmtCount, hasFilters, ifaceQuery, inOut, isStale, selectDevice, sumKnown } from "./interfaces";

const sp = (s: string) => new URLSearchParams(s);

describe("interface page state", () => {
  it("global mode has no device and sorts busiest first", () => {
    const q = ifaceQuery(sp("quick=down&vendor=cisco&type=switch"), "");
    expect(q.device_id).toBeUndefined();
    expect([q.sort, q.desc, q.vendor, q.device_type, q.offset]).toEqual(["util", true, "cisco", "switch", 0]);
  });

  it("device mode sends only that device, in ifIndex order, without device-level filters", () => {
    const q = ifaceQuery(sp("device=17&vendor=cisco&type=switch&page=3&q=x"), "Gi1/0/1");
    expect(q.device_id).toBe(17);
    expect([q.sort, q.desc, q.vendor, q.device_type, q.q, q.offset]).toEqual(["ifindex", false, undefined, undefined, "Gi1/0/1", 100]);
  });

  it("an invalid device id falls back to global mode", () => {
    for (const v of ["0", "-3", "abc", "1.5", ""]) expect(ifaceQuery(sp(`device=${v}`), "").device_id).toBeUndefined();
  });

  it("switching device resets page and open interface, keeps interface filters", () => {
    const n = selectDevice(sp("device=1&if=5&page=4&quick=errors&kind=physical&q=uplink&sort=name"), 2);
    expect(n.get("device")).toBe("2");
    expect([n.get("if"), n.get("page"), n.get("sort")]).toEqual([null, null, null]);
    expect([n.get("quick"), n.get("kind"), n.get("q")]).toEqual(["errors", "physical", "uplink"]);
  });

  it("clearing the device returns to global mode", () => {
    const n = selectDevice(sp("device=9&if=2&oper=down"), null);
    expect(n.has("device")).toBe(false);
    expect(n.get("oper")).toBe("down");
    expect(hasFilters(n)).toBe(true);
    expect(hasFilters(sp("device=9&page=2"))).toBe(false);
  });
});

describe("missing counters are not zero", () => {
  it("sums only reported values", () => {
    expect(sumKnown(null, undefined)).toBeNull();
    expect(sumKnown(0, null)).toBe(0);
    expect(sumKnown(2, 3, null)).toBe(5);
  });

  it("formats unknown as a dash", () => {
    expect(fmtCount(null)).toBe("—");
    expect(fmtCount(0)).toBe("0");
    expect(inOut(4, null)).toBe("4 / —");
  });
});

describe("misc", () => {
  it("staleness uses three poll intervals", () => {
    const now = Date.parse("2026-12-02T10:00:00Z");
    expect(isStale("2026-12-02T09:58:00Z", 60, now)).toBe(false);
    expect(isStale("2026-12-02T09:56:00Z", 60, now)).toBe(true);
    expect(isStale("2026-12-02T09:50:00Z", 300, now)).toBe(false);
    expect(isStale(null, 60, now)).toBe(true);
  });

  it("labels a device with its management IP", () => {
    expect(deviceLabel({ name: "SW1", address: "10.0.0.1" })).toBe("SW1 (10.0.0.1)");
    expect(deviceLabel({ name: "10.0.0.1", address: "10.0.0.1" })).toBe("10.0.0.1");
    expect(deviceLabel(null)).toBe("");
  });
});
