import type { Env, RemoteConfig, RUMEvent } from "./types";

/** Batches events and delivers them as text/plain (a CORS "simple request": no preflight). Retries network errors,
 * HTTP 5xx and 429 with backoff; keeps up to MAX_BUFFER undelivered events in localStorage while offline and sends
 * them when the browser is back online. On page hide the rest goes out with navigator.sendBeacon. */
export const MAX_BUFFER = 200;
const BUFFER_KEY = "sentinel_rum_buffer";
const RETRIES = [1000, 5000, 15000];
const MAX_BODY = 240 * 1024;   // under the server's 256 KB

export interface BatchMeta {
  app: string;
  token: string;
  session: string;
  env: string;
  release: string;
  sdk: string;
  conn?: string;
  attrs?: Record<string, string>;
}

export class Transport {
  private queue: RUMEvent[] = [];
  private timer: unknown = null;
  private sending = false;
  onConfig: (c: RemoteConfig) => void = () => {};
  sent = 0;
  dropped = 0;

  constructor(private env: Env, private endpoint: string, private meta: () => BatchMeta,
              private batchSize = 50, private intervalMs = 5000) {
    this.restore();
  }

  push(e: RUMEvent): void {
    this.queue.push(e);
    if (this.queue.length > MAX_BUFFER * 5) {
      this.dropped += this.queue.length - MAX_BUFFER * 5;
      this.queue.splice(0, this.queue.length - MAX_BUFFER * 5);
    }
    if (this.queue.length >= this.batchSize) void this.flush();
    else this.schedule();
  }

  get pending(): number {
    return this.queue.length;
  }

  private schedule(): void {
    if (this.timer == null) this.timer = this.env.setTimeout(() => { this.timer = null; void this.flush(); }, this.intervalMs);
  }

  private body(events: RUMEvent[]): string {
    return JSON.stringify({ ...this.meta(), events });
  }

  /** Split so that each request stays below the size limit. */
  private take(): RUMEvent[] {
    const batch = this.queue.splice(0, this.batchSize);
    while (batch.length > 1 && this.body(batch).length > MAX_BODY) this.queue.unshift(batch.pop() as RUMEvent);
    return batch;
  }

  async flush(): Promise<void> {
    if (this.sending || !this.queue.length) return;
    if (!this.env.online()) {
      this.persist();
      return;
    }
    if (!this.env.fetch) {   // very old browsers: beacon only
      this.beacon();
      return;
    }
    this.sending = true;
    try {
      while (this.queue.length) {
        const batch = this.take();
        const ok = await this.deliver(batch);
        if (!ok) {
          this.queue.unshift(...batch);
          this.persist();
          break;
        }
      }
    } finally {
      this.sending = false;
    }
  }

  private async deliver(batch: RUMEvent[]): Promise<boolean> {
    for (let attempt = 0; attempt <= RETRIES.length; attempt++) {
      try {
        const r = await this.env.fetch!(this.endpoint, {
          method: "POST", body: this.body(batch), headers: { "Content-Type": "text/plain" }, keepalive: true, credentials: "omit",
        });
        if (r.status === 202 || r.status === 200) {
          this.sent += batch.length;
          try {
            const j = (await r.json()) as { config?: RemoteConfig };
            if (j && j.config) this.onConfig(j.config);
          } catch {
            /* a response without a body (opaque or empty) is fine */
          }
          return true;
        }
        if (r.status !== 429 && r.status < 500) {   // refused for good (key, origin, payload): do not retry or keep
          this.dropped += batch.length;
          this.env.log("Sentinel RUM: batch refused with HTTP", r.status);
          return true;
        }
      } catch {
        /* network error: retry */
      }
      if (attempt < RETRIES.length) await new Promise<void>((res) => this.env.setTimeout(res, RETRIES[attempt]));
    }
    return false;
  }

  /** Last chance on page hide: send what is queued with sendBeacon (fire and forget). */
  beacon(): void {
    if (!this.queue.length) return;
    if (!this.env.sendBeacon) {
      this.persist();
      return;
    }
    while (this.queue.length) {
      const batch = this.take();
      if (!this.env.sendBeacon(this.endpoint, this.body(batch))) {
        this.queue.unshift(...batch);
        this.persist();
        return;
      }
      this.sent += batch.length;
    }
  }

  private persist(): void {
    if (!this.env.local) return;
    try {
      const session = this.meta().session;
      const old = this.readBuffer(session);
      const all = old.concat(this.queue).slice(-MAX_BUFFER);
      this.dropped += old.length + this.queue.length - all.length;
      this.env.local.set(BUFFER_KEY, JSON.stringify({ s: session, e: all }));
      this.queue = [];
    } catch {
      /* storage full or blocked */
    }
  }

  /** Buffered events of this session only: events of another (ended) session are not sent under this one. */
  private readBuffer(session: string): RUMEvent[] {
    try {
      const raw = this.env.local && this.env.local.get(BUFFER_KEY);
      const v = raw ? JSON.parse(raw) : null;
      return v && v.s === session && Array.isArray(v.e) ? v.e : [];
    } catch {
      return [];
    }
  }

  /** Events buffered while offline (by this or an earlier page of the same session) go first. Events older than a day
   * are dropped: the server refuses them anyway. */
  restore(): void {
    const old = this.readBuffer(this.meta().session).filter((e) => this.env.now() - e.ts < 23 * 3600 * 1000);
    if (this.env.local) this.env.local.remove(BUFFER_KEY);
    if (old.length) {
      this.queue = old.concat(this.queue);
      this.schedule();
    }
  }
}
