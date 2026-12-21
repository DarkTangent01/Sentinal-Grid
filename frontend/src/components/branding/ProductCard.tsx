/** Informational product tile for the launch screens (not a link). Tinted with the product's accent from Brand.tsx so
 *  each product keeps the colour it has everywhere else in Sentinel. */
import { ReactNode } from "react";
import type { Product } from "../../lib/products";
import { PRODUCT } from "../../lib/products";
import { MARK_COLOR, PRODUCT_TAGLINE } from "../Brand";

const icon = (d: ReactNode) => (
  <svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden>{d}</svg>
);

export const PRODUCT_ICON: Record<Product, ReactNode> = {
  grid: icon(<><path d="M12 3l7.5 3v5.5c0 4.6-3.2 8.2-7.5 9.5-4.3-1.3-7.5-4.9-7.5-9.5V6L12 3z" /><path d="M8.8 12.2l2.2 2.2 4.3-4.4" /></>),
  nms: icon(<><circle cx="12" cy="5" r="2.2" /><circle cx="5" cy="18.5" r="2.2" /><circle cx="19" cy="18.5" r="2.2" /><path d="M10.9 6.9L6.1 16.6M13.1 6.9l4.8 9.7M7.2 18.5h9.6" /></>),
  sim: icon(<><path d="M12 3l9 4.5-9 4.5-9-4.5L12 3z" /><path d="M3 12l9 4.5 9-4.5" /><path d="M3 16.5L12 21l9-4.5" /></>),
  rum: icon(<><path d="M4 20V13M9.3 20V8M14.7 20v-6M20 20V4" /></>),
};

export function ProductCard({ product }: { product: Product }) {
  const c = MARK_COLOR[product];
  return (
    <div className="flex w-full items-start gap-4 rounded-2xl border p-5 transition-colors lg:gap-3 lg:p-4 xl:gap-4 xl:p-5"
      style={{ background: `color-mix(in srgb, ${c} 7%, rgb(var(--surface)))`, borderColor: `color-mix(in srgb, ${c} 18%, rgb(var(--border)))` }}>
      <span className="inline-flex h-12 w-12 lg:h-10 lg:w-10 xl:h-12 xl:w-12 shrink-0 items-center justify-center rounded-xl bg-panel shadow-card ring-1 ring-line" style={{ color: c }}>
        {PRODUCT_ICON[product]}
      </span>
      <div className="min-w-0 pt-0.5">
        <p className="text-[16px] font-semibold leading-tight text-slate-100">{PRODUCT[product].name}</p>
        <p className="mt-1 text-sm leading-snug text-muted">{PRODUCT_TAGLINE[product]}</p>
      </div>
    </div>
  );
}
