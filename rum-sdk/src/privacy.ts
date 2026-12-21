/** Privacy filters applied in the browser before anything is queued. The server applies its own (stricter or equal)
 * filters again: the SDK is a first line, not the guarantee. */

const EMAIL = /[^/@\s?#&=]+@[^/@\s?#&=]+\.[^/@\s?#&=]+/g;

/** Absolute URL without fragment and credentials, with only the allowed query parameters, and e-mail addresses masked. */
export function sanitizeUrl(raw: string, base: string, keepQueryKeys: string[] = []): string {
  let u: URL;
  try {
    u = new URL(raw, base);
  } catch {
    return "";
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return "";
  u.username = "";
  u.password = "";
  u.hash = "";
  const keep = new URLSearchParams();
  u.searchParams.forEach((v, k) => {
    if (keepQueryKeys.indexOf(k) >= 0) keep.append(k, v.slice(0, 64));
  });
  u.search = keep.toString();
  const path = u.pathname.replace(EMAIL, ":email");
  return `${u.origin}${path}${u.search}`;
}

export function matchesAny(url: string, patterns: (string | RegExp)[]): boolean {
  for (const p of patterns) {
    if (typeof p === "string" ? url.indexOf(p) >= 0 : p.test(url)) return true;
  }
  return false;
}

/** A CSS-like selector for a clicked element: tag, id and up to two classes, at most three levels. Never text content. */
export function selectorOf(el: Element | null): string {
  const parts: string[] = [];
  let cur: Element | null = el;
  while (cur && parts.length < 3 && cur.tagName && cur.tagName.toLowerCase() !== "html") {
    let s = cur.tagName.toLowerCase();
    const id = cur.getAttribute && cur.getAttribute("id");
    if (id && /^[A-Za-z][\w-]{0,40}$/.test(id)) {
      parts.unshift(`${s}#${id}`);
      break;
    }
    const cls = (cur.getAttribute && cur.getAttribute("class")) || "";
    const names = cls.split(/\s+/).filter((c) => /^[A-Za-z][\w-]{0,40}$/.test(c)).slice(0, 2);
    if (names.length) s += "." + names.join(".");
    parts.unshift(s);
    cur = cur.parentElement;
  }
  return parts.join(" > ").slice(0, 128);
}

export function truncate(v: unknown, n: number): string {
  return typeof v === "string" ? v.slice(0, n) : v == null ? "" : String(v).slice(0, n);
}
