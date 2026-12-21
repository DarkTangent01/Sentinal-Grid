/** Decorative artwork for the sign-in screen: the Sentinel mark on a stacked platform, with the four product domains
 *  (security, infrastructure, analytics, network) around it, and a faint wave field for the page background.
 *  Pure SVG on theme tokens, no images, no animation, hidden from assistive technology. */
import { MARK_NODES, MARK_PATHS } from "../Brand";

const SURFACE = "rgb(var(--surface))";
const LINE = "rgb(var(--border))";
const BRAND = "rgb(var(--solid-brand))";
const BRAND_DEEP = "rgb(var(--solid-brand-hover))";
const tint = (pct: number) => `color-mix(in srgb, ${BRAND} ${pct}%, white)`;
const fade = (a: number) => `rgb(var(--solid-brand) / ${a})`;

function Slab({ t, top, side, edge }: { t: number; top: string; side: string; edge?: string }) {
  return (
    <g>
      <path d={`M140 ${120 + t} L240 ${170 + t} L340 ${120 + t} L340 ${136 + t} L240 ${186 + t} L140 ${136 + t} Z`} style={{ fill: side }} />
      <path d={`M240 ${70 + t} L340 ${120 + t} L240 ${170 + t} L140 ${120 + t} Z`} style={{ fill: top, stroke: edge ?? "none", strokeWidth: 1 }} />
    </g>
  );
}

function Tile({ x, y, children }: { x: number; y: number; children: React.ReactNode }) {
  return (
    <g transform={`translate(${x} ${y})`}>
      <rect x="-27" y="-27" width="54" height="54" rx="14" style={{ fill: SURFACE, stroke: LINE }} filter="url(#pi-shadow)" />
      <g transform="translate(-12 -12)" fill="none" style={{ stroke: BRAND }} strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">{children}</g>
    </g>
  );
}

export function PlatformIllustration({ className = "" }: { className?: string }) {
  return (
    <svg viewBox="0 0 480 300" className={className} aria-hidden focusable="false">
      <defs>
        <linearGradient id="pi-top" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" style={{ stopColor: tint(62) }} /><stop offset="1" style={{ stopColor: BRAND }} />
        </linearGradient>
        <radialGradient id="pi-glow" cx="0.5" cy="0.5" r="0.5">
          <stop offset="0" style={{ stopColor: BRAND, stopOpacity: 0.2 }} /><stop offset="1" style={{ stopColor: BRAND, stopOpacity: 0 }} />
        </radialGradient>
        <filter id="pi-shadow" x="-30%" y="-30%" width="160%" height="170%">
          <feDropShadow dx="0" dy="4" stdDeviation="5" style={{ floodColor: BRAND_DEEP, floodOpacity: 0.12 }} />
        </filter>
      </defs>
      <ellipse cx="240" cy="190" rx="200" ry="80" fill="url(#pi-glow)" />
      <ellipse cx="240" cy="192" rx="178" ry="58" fill="none" style={{ stroke: BRAND }} strokeOpacity="0.22" strokeDasharray="3 6" />
      <ellipse cx="240" cy="192" rx="120" ry="38" fill="none" style={{ stroke: BRAND }} strokeOpacity="0.14" />
      <Slab t={56} top={fade(0.18)} side={fade(0.26)} />
      <Slab t={28} top={fade(0.38)} side={fade(0.5)} />
      <Slab t={0} top="url(#pi-top)" side={BRAND_DEEP} edge="rgb(255 255 255 / 0.35)" />
      {/* the Sentinel mark laid on the top face */}
      <g transform="translate(240 118) scale(2.3 1.25) translate(-16 -16)">
        <g fill="none" stroke="white" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round">{MARK_PATHS.map((d) => <path key={d} d={d} />)}</g>
        {MARK_NODES.map(([cx, cy, r]) => <circle key={`${cx}-${cy}`} cx={cx} cy={cy} r={r * 0.9} fill="white" />)}
      </g>
      <Tile x={92} y={72}><path d="M12 3l7.5 3v5.5c0 4.6-3.2 8.2-7.5 9.5-4.3-1.3-7.5-4.9-7.5-9.5V6L12 3z" /><path d="M8.8 12.2l2.2 2.2 4.3-4.4" /></Tile>
      <Tile x={392} y={66}><path d="M4 20V13M9.3 20V8M14.7 20v-6M20 20V4" /></Tile>
      <Tile x={70} y={222}><rect x="4" y="3.5" width="16" height="6" rx="1.5" /><rect x="4" y="14.5" width="16" height="6" rx="1.5" /><path d="M7.5 6.5h.01M7.5 17.5h.01" /></Tile>
      <Tile x={410} y={222}><circle cx="12" cy="12" r="8.5" /><path d="M3.5 12h17M12 3.5c2.4 2.3 3.6 5.1 3.6 8.5s-1.2 6.2-3.6 8.5c-2.4-2.3-3.6-5.1-3.6-8.5S9.6 5.8 12 3.5z" /></Tile>
    </svg>
  );
}

/** Faint flowing lines anchored to the bottom-left of the page. */
export function WaveField({ className = "" }: { className?: string }) {
  const lines = Array.from({ length: 14 }, (_, i) => i);
  return (
    <svg viewBox="0 0 1200 420" preserveAspectRatio="none" className={className} aria-hidden focusable="false">
      <defs>
        <linearGradient id="wf-fill" x1="0" y1="0" x2="1" y2="0">
          <stop offset="0" style={{ stopColor: BRAND, stopOpacity: 0.12 }} /><stop offset="0.7" style={{ stopColor: BRAND, stopOpacity: 0.03 }} /><stop offset="1" style={{ stopColor: BRAND, stopOpacity: 0 }} />
        </linearGradient>
      </defs>
      <path d="M0 250 C 220 170, 420 330, 700 270 S 1050 230, 1200 300 L1200 420 L0 420 Z" fill="url(#wf-fill)" />
      {lines.map((i) => (
        <path key={i} d={`M0 ${200 + i * 12} C 240 ${130 + i * 14}, 460 ${320 + i * 6}, 720 ${260 + i * 9} S 1060 ${220 + i * 10}, 1200 ${290 + i * 8}`}
          fill="none" style={{ stroke: BRAND }} strokeOpacity={0.05 + (i % 4) * 0.025} strokeWidth="1" />
      ))}
    </svg>
  );
}
