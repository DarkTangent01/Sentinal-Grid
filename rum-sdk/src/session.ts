import type { Env } from "./types";

/** A session ends after 30 minutes without activity or 4 hours in all. Kept in sessionStorage (per tab, no cookies);
 * without storage each page load is its own session. */
export const IDLE_MS = 30 * 60 * 1000;
export const MAX_MS = 4 * 60 * 60 * 1000;
const KEY = "sentinel_rum_session";

export interface SessionState {
  id: string;
  start: number;
  last: number;
}

export class Session {
  private state: SessionState;

  constructor(private env: Env) {
    this.state = this.load() || this.fresh();
    this.save();
  }

  private fresh(): SessionState {
    const now = this.env.now();
    return { id: this.env.randomId(), start: now, last: now };
  }

  private load(): SessionState | null {
    try {
      const raw = this.env.storage && this.env.storage.get(KEY);
      if (!raw) return null;
      const s = JSON.parse(raw) as SessionState;
      const now = this.env.now();
      if (typeof s.id !== "string" || now - s.last > IDLE_MS || now - s.start > MAX_MS) return null;
      return s;
    } catch {
      return null;
    }
  }

  private save(): void {
    try {
      if (this.env.storage) this.env.storage.set(KEY, JSON.stringify(this.state));
    } catch {
      /* storage full or blocked: the session lives in memory */
    }
  }

  /** The current session id; renews the session when it expired. Returns [id, renewed]. */
  touch(): [string, boolean] {
    const now = this.env.now();
    let renewed = false;
    if (now - this.state.last > IDLE_MS || now - this.state.start > MAX_MS) {
      this.state = this.fresh();
      renewed = true;
    }
    this.state.last = now;
    this.save();
    return [this.state.id, renewed];
  }

  get id(): string {
    return this.state.id;
  }
}
