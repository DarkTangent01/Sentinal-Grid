import type { Env } from "../src/types";

/** An in-memory browser environment with a controllable clock, timers, network and storage. */
export function fakeEnv(over: Partial<Env> = {}) {
  let t = 1_750_000_000_000;
  let id = 0;
  const timers: { at: number; fn: () => void }[] = [];
  const mem = () => {
    const m = new Map<string, string>();
    return { get: (k: string) => m.get(k) ?? null, set: (k: string, v: string) => void m.set(k, v), remove: (k: string) => void m.delete(k), m };
  };
  const session = mem(), local = mem();
  const requests: { url: string; body: any }[] = [];
  const beacons: { url: string; body: any }[] = [];
  let responder: (body: any) => number = () => 202;
  let onlineFlag = true;
  let dnt = false;
  const env: Env & Record<string, any> = {
    now: () => t,
    location: () => "https://shop.example.com/orders/42?email=a@b.co&page=2#top",
    referrer: () => "https://www.google.com/search?q=secret",
    userAgentDnt: () => dnt,
    online: () => onlineFlag,
    connection: () => "4g",
    storage: session,
    local,
    random: () => 0.5,
    randomId: () => `id-${++id}`,
    setTimeout: (fn: () => void, ms: number) => { timers.push({ at: t + ms, fn }); return timers.length; },
    clearTimeout: () => {},
    fetch: async (url: string, init: any) => {
      const body = JSON.parse(init.body);
      requests.push({ url, body });
      const status = responder(body);
      if (status < 0) throw new TypeError("Failed to fetch");
      return { status, json: async () => ({ accepted: body.events.length, config: { sample_rate: 1 } }) };
    },
    sendBeacon: (url: string, body: string) => { beacons.push({ url, body: JSON.parse(body) }); return true; },
    log: () => {},
    ...over,
  };
  return {
    env,
    requests,
    beacons,
    session,
    local,
    advance: async (ms: number) => {
      t += ms;
      for (;;) {
        const due = timers.filter((x) => x.at <= t).sort((a, b) => a.at - b.at);
        if (!due.length) break;
        for (const d of due) {
          timers.splice(timers.indexOf(d), 1);
          d.fn();
        }
        await new Promise((r) => setTimeout(r, 0));
      }
      await new Promise((r) => setTimeout(r, 0));
    },
    respond: (fn: (body: any) => number) => { responder = fn; },
    setOnline: (v: boolean) => { onlineFlag = v; },
    setDnt: (v: boolean) => { dnt = v; },
  };
}

export const OPTS = { applicationId: "rum_abc", clientToken: "rumc_token", endpoint: "https://sentinel.example.com/api/rum/ingest",
                      environment: "staging", release: "2.0.1" };
