import { describe, expect, it } from "vitest";
import { fmtBreakdown, fmtDelta, fmtMetric, fmtMs, rate, scoreTone, shares, snippet } from "./model";
import { PRODUCT, productOfLocation, toProduct } from "../../lib/products";
import { NAV, navOf } from "../../lib/navigation/resolve";

describe("RUM ratings (web.dev thresholds, same as backend/app/rum/model.py)", () => {
  it("rates at the boundaries", () => {
    expect(rate("LCP", 2500)).toBe("good");
    expect(rate("LCP", 2501)).toBe("needs-improvement");
    expect(rate("LCP", 4000)).toBe("needs-improvement");
    expect(rate("LCP", 4001)).toBe("poor");
    expect(rate("INP", 200)).toBe("good");
    expect(rate("INP", 501)).toBe("poor");
    expect(rate("CLS", 0.1)).toBe("good");
    expect(rate("CLS", 0.26)).toBe("poor");
    expect(rate("FCP", 1800)).toBe("good");
    expect(rate("TTFB", 1801)).toBe("poor");
  });
  it("gives no rating without a threshold or a value", () => {
    expect(rate("LOAD", 9000)).toBe("");
    expect(rate("LCP", null)).toBe("");
    expect(rate("LCP", NaN)).toBe("");
  });
});

describe("RUM formatting", () => {
  it("formats durations and layout shift", () => {
    expect(fmtMs(87.4)).toBe("87 ms");
    expect(fmtMs(1234)).toBe("1.23 s");
    expect(fmtMs(12345)).toBe("12.3 s");
    expect(fmtMetric("CLS", 0.12345)).toBe("0.123");
    expect(fmtMetric("LCP", null)).toBe("—");
    expect(fmtBreakdown("api_error_pct", 4.25)).toBe("4.3%");
    expect(fmtBreakdown("lcp", 2600)).toBe("2.60 s");
    expect(fmtBreakdown("views", 1200)).toBe((1200).toLocaleString());
  });
  it("computes rating shares and score tones", () => {
    expect(shares({ good: 3, "needs-improvement": 1, poor: 0 })).toEqual({ good: 75, ni: 25, poor: 0, total: 4 });
    expect(shares(undefined).total).toBe(0);
    expect([scoreTone(90), scoreTone(60), scoreTone(10), scoreTone(null)]).toEqual(["ok", "warn", "bad", undefined]);
  });
  it("marks changes as better or worse by direction", () => {
    expect(fmtDelta(2000, 2500)).toEqual({ text: "-20%", tone: "ok" });       // LCP went down: better
    expect(fmtDelta(120, 100, false)).toEqual({ text: "+20%", tone: "ok" });  // more views: better
    expect(fmtDelta(100, 0).text).toBe("");                                   // no baseline
  });
  it("never puts a real client token in a snippet", () => {
    const s = snippet("npm", "rum_abc", "https://siem.example/api/rum/ingest", "production");
    expect(s).toContain('applicationId: "rum_abc"');
    expect(s).toContain("<client token>");
    expect(snippet("script", "rum_abc", "https://x/api/rum/ingest", "staging")).toContain("window.SentinelRUM.initSentinelRUM");
  });
});

describe("RUM product registration", () => {
  it("owns /rum pages and RUM alerts", () => {
    expect(toProduct("rum")).toBe("rum");
    expect(productOfLocation("/rum")).toBe("rum");
    expect(productOfLocation("/rum/errors/4")).toBe("rum");
    expect(productOfLocation("/alerts", "?product=rum")).toBe("rum");
    expect(PRODUCT.rum.home).toBe("/rum");
  });
  it("has the navigation groups of the brief", () => {
    const titles = NAV.rum.map((g) => g.title);
    for (const t of ["Overview", "Applications", "Performance", "Errors", "Sessions", "Analytics", "Alerts"]) expect(titles).toContain(t);
    expect(navOf("rum").filter((g) => /Administration/.test(g.title)).map((g) => g.items.map((i) => i.to)))
      .toEqual([["/rum/ingestion", "/rum/setup", "/notifications", "/settings", "/admin/deployments"]]);   // one administration group
    expect(NAV.rum.flatMap((g) => g.items).every((i) => i.to.startsWith("/rum"))).toBe(true);
  });
});
