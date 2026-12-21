/** Session sampling, identical to the server (backend/app/api/rum_ingest.py bucket()): FNV-1a 32-bit over the UTF-8
 * bytes of the session id, then the murmur3 finaliser. A session is recorded when bucket / 2^32 < sample rate, so the
 * browser and the server always agree on which sessions are in the sample. */
export function fnv1a(text: string): number {
  let h = 0x811c9dc5;
  const bytes = new TextEncoder().encode(text);
  for (let i = 0; i < bytes.length; i++) {
    h ^= bytes[i];
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h >>> 0;
}

export function bucket(session: string): number {
  let h = fnv1a(session);
  h ^= h >>> 16;
  h = Math.imul(h, 0x85ebca6b) >>> 0;
  h ^= h >>> 13;
  h = Math.imul(h, 0xc2b2ae35) >>> 0;
  h ^= h >>> 16;
  return h >>> 0;
}

export function isSampled(session: string, rate: number): boolean {
  if (rate >= 1) return true;
  if (!(rate > 0)) return false;
  return bucket(session) / 4294967296 < rate;
}
