import { describe, expect, it } from "vitest";

import { actions } from "../src/collectors";
import { Recorder } from "../src/core";
import { sanitizeUrl, selectorOf } from "../src/privacy";
import { bucket, fnv1a, isSampled } from "../src/sampling";
import { IDLE_MS, Session } from "../src/session";
import { fakeEnv, OPTS } from "./helpers";

describe("sampling", () => {
  it("matches the server's hash (backend/tests/test_rum.py)", () => {
    expect(fnv1a("")).toBe(0x811c9dc5);
    expect(fnv1a("a")).toBe(0xe40c292c);
    expect(bucket("session-123")).toBe(0x80396226);
  });
  it("samples about the requested share", () => {
    let n = 0;
    for (let i = 0; i < 4000; i++) if (isSampled(`s${i}`, 0.25)) n++;
    expect(n / 4000).toBeGreaterThan(0.22);
    expect(n / 4000).toBeLessThan(0.28);
    expect(isSampled("x", 1)).toBe(true);
    expect(isSampled("x", 0)).toBe(false);
  });
});

describe("privacy", () => {
  it("drops fragments, credentials and query parameters, and masks e-mail addresses", () => {
    const base = "https://shop.example.com/";
    expect(sanitizeUrl("https://u:p@shop.example.com/a?token=x&page=2#f", base)).toBe("https://shop.example.com/a");
    expect(sanitizeUrl("/a?token=x&page=2", base, ["page"])).toBe("https://shop.example.com/a?page=2");
    expect(sanitizeUrl("/users/jane@example.com/edit", base)).toBe("https://shop.example.com/users/:email/edit");
    expect(sanitizeUrl("javascript:alert(1)", base)).toBe("");
  });
  it("describes clicked elements by selector, never by text", () => {
    const el = (tag: string, attrs: Record<string, string>, parent: any = null): any => ({
      tagName: tag.toUpperCase(), getAttribute: (k: string) => attrs[k] ?? null, parentElement: parent, textContent: "Card 4111 1111",
    });
    const form = el("form", { id: "checkout" });
    const btn = el("button", { class: "btn primary big" }, el("div", { class: "row" }, form));
    expect(selectorOf(btn)).toBe("form#checkout > div.row > button.btn.primary");
    expect(selectorOf(btn)).not.toContain("4111");
  });
});

describe("clicks", () => {
  it("reports rage clicks on one element, not on siblings that share a selector", () => {
    const f = fakeEnv();
    const rum = new Recorder(OPTS, f.env);
    const events: any[] = [];
    rum.add = (e) => { events.push(e); };
    let handler: (ev: any) => void = () => {};
    const g = globalThis as any;
    const saved = [g.addEventListener, g.removeEventListener];
    g.addEventListener = (_t: string, fn: any) => { handler = fn; };
    g.removeEventListener = () => {};
    try {
      const stop = actions(rum);
      const mk = (): any => ({ tagName: "BUTTON", getAttribute: (k: string) => (k === "class" ? "nav-group" : null), parentElement: null });
      const siblings = [mk(), mk(), mk()];
      siblings.forEach((target) => handler({ target }));                  // three different buttons, same selector
      expect(events.filter((e) => e.name === "rage_click")).toHaveLength(0);
      const one = mk();
      [1, 2, 3].forEach(() => handler({ target: one }));                   // one button, three times within a second
      expect(events.filter((e) => e.name === "rage_click")).toHaveLength(1);
      expect(events.filter((e) => e.name === "click")).toHaveLength(6);
      stop();
    } finally {
      [g.addEventListener, g.removeEventListener] = saved;
    }
  });
});

describe("session", () => {
  it("is kept across pages and renewed after 30 minutes of inactivity", async () => {
    const f = fakeEnv();
    const s1 = new Session(f.env);
    const s2 = new Session(f.env);   // the next page of the same tab
    expect(s2.id).toBe(s1.id);
    await f.advance(IDLE_MS + 1);
    const [id, renewed] = s2.touch();
    expect(renewed).toBe(true);
    expect(id).not.toBe(s1.id);
  });
});

describe("recorder and transport", () => {
  it("sends sanitised, batched events with the application's identity", async () => {
    const f = fakeEnv();
    const rum = new Recorder({ ...OPTS, keepQueryKeys: ["page"], globalAttributes: { tier: "gold" } }, f.env);
    rum.startView();
    rum.add({ t: "vital", ts: f.env.now(), name: "LCP", value: 1234 });
    rum.addError(new Error("boom"));
    rum.addAction("checkout");
    expect(f.requests).toHaveLength(0);          // waits for the flush interval
    await f.advance(5000);
    expect(f.requests).toHaveLength(1);
    const b = f.requests[0].body;
    expect(b).toMatchObject({ app: "rum_abc", token: "rumc_token", env: "staging", release: "2.0.1", attrs: { tier: "gold" } });
    expect(b.sdk).toMatch(/^sentinel-rum-js\//);
    expect(b.conn).toBe("4g");
    expect(b.events.map((e: any) => e.t)).toEqual(["view", "vital", "error", "action"]);
    expect(b.events[0].url).toBe("https://shop.example.com/orders/42?page=2");   // e-mail and fragment gone
    expect(b.events[0].ref).toBe("https://www.google.com/search");
    expect(new Set(b.events.map((e: any) => e.view)).size).toBe(1);
  });

  it("sends only a SHA-256 hash of the user id", async () => {
    const f = fakeEnv();
    const rum = new Recorder(OPTS, f.env);
    await rum.setUser("alice@example.com");
    rum.startView();
    await f.advance(5000);
    const b = f.requests[0].body;
    expect(b.user).toBe("ff8d9819fc0e12bf0d24892e45987e24");   // sha256("alice@example.com"), 32 hex
    expect(JSON.stringify(f.requests)).not.toContain("alice");
    await rum.setUser(null);
    rum.startView();
    await f.advance(5000);
    expect(f.requests[1].body.user).toBeUndefined();
  });

  it("flushes at the batch size", async () => {
    const f = fakeEnv();
    const rum = new Recorder({ ...OPTS, batchSize: 3 }, f.env);
    for (let i = 0; i < 7; i++) rum.addAction(`a${i}`);
    await f.advance(0);
    // a full batch starts a send; the send drains what queued meanwhile, never more than batchSize per request
    expect(f.requests.map((r) => r.body.events.length)).toEqual([3, 3, 1]);
    expect(rum.transport.pending).toBe(0);
  });

  it("retries server errors and network failures, and drops refused batches", async () => {
    const f = fakeEnv();
    let calls = 0;
    f.respond(() => (++calls < 3 ? (calls === 1 ? -1 : 503) : 202));
    const rum = new Recorder(OPTS, f.env);
    rum.addAction("x");
    await f.advance(5000);
    await f.advance(1000);
    await f.advance(5000);
    expect(calls).toBe(3);
    expect(rum.transport.sent).toBe(1);
    f.respond(() => 403);
    rum.addAction("y");
    await f.advance(5000);
    expect(rum.transport.dropped).toBe(1);
    expect(rum.transport.pending).toBe(0);
  });

  it("buffers while offline and sends the buffer from the next page", async () => {
    const f = fakeEnv();
    f.setOnline(false);
    const rum = new Recorder(OPTS, f.env);
    rum.addAction("offline-1");
    rum.addAction("offline-2");
    await f.advance(5000);
    expect(f.requests).toHaveLength(0);
    f.setOnline(true);
    const next = new Recorder(OPTS, f.env);        // same tab, same session
    await f.advance(5000);
    expect(next.transport.sent).toBe(2);
    expect(f.requests[0].body.events.map((e: any) => e.name)).toEqual(["offline-1", "offline-2"]);
  });

  it("uses sendBeacon for what is left when the page is hidden", () => {
    const f = fakeEnv();
    const rum = new Recorder(OPTS, f.env);
    rum.addAction("last");
    rum.transport.beacon();
    expect(f.beacons).toHaveLength(1);
    expect(f.beacons[0].body.events[0].name).toBe("last");
  });

  it("records nothing with Do Not Track, without consent, or outside the sample", async () => {
    const f = fakeEnv();
    f.setDnt(true);
    const dnt = new Recorder(OPTS, f.env);
    dnt.addAction("x");
    expect(dnt.active).toBe(false);
    f.setDnt(false);
    const consent = new Recorder({ ...OPTS, requireConsent: true }, f.env);
    consent.addAction("x");
    expect(consent.transport.pending).toBe(0);
    consent.setConsent(true);
    consent.addAction("y");
    expect(consent.transport.pending).toBe(2);    // the view started on consent, and the action
    const none = new Recorder({ ...OPTS, sampleRate: 0 }, f.env);
    none.addAction("x");
    expect(none.transport.pending).toBe(0);
  });

  it("lets the server lower the sample rate and narrow kept query keys, never raise them", () => {
    const f = fakeEnv();
    const rum = new Recorder({ ...OPTS, keepQueryKeys: ["page", "sort"] }, f.env);
    rum.applyRemote({ sample_rate: 0, keep_query_keys: ["page"] });
    expect(rum.active).toBe(false);
    expect(rum.opts.keepQueryKeys).toEqual(["page"]);
    const r2 = new Recorder({ ...OPTS, sampleRate: 0 }, f.env);
    r2.applyRemote({ sample_rate: 1 });
    expect(r2.active).toBe(false);
  });

  it("applies beforeSend and survives a throwing hook", async () => {
    const f = fakeEnv();
    const rum = new Recorder({ ...OPTS, beforeSend: (e) => (e.name === "secret" ? null : e.name === "bad" ? (() => { throw new Error("x"); })() : e) }, f.env);
    rum.addAction("secret");
    rum.addAction("bad");
    rum.addAction("ok");
    await f.advance(5000);
    expect(f.requests[0].body.events.map((e: any) => e.name)).toEqual(["bad", "ok"]);
  });

  it("refuses to start without the required options", () => {
    expect(() => new Recorder({ ...OPTS, clientToken: "" }, fakeEnv().env)).toThrow(/required/);
  });
});
