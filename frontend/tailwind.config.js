/** @type {import('tailwindcss').Config} */
import plugin from "tailwindcss/plugin";
import twColors from "tailwindcss/colors";

// Sentinel design system (docs/design-system.md). Colours reference CSS variables so the UI switches between night
// and day themes, and between the two products' accents, without component changes.
//
// - Neutrals: "slate" is the cool slate scale (graphite night, cool-grey day); semantic surfaces (bg / panel / line)
//   live in src/index.css.
// - brand: the product accent. Sentinel Grid = teal, Sentinel NMS = indigo, switched by <html data-product="…">.
//   Primary actions are teal in both products (solid-brand). Components only ever say "brand" / "solid-brand".
// - Status hues are fixed in meaning: emerald = healthy, amber = warning, red = critical, sky = informational,
//   slate = unknown / disabled. Red / orange / amber are never used for decoration.
// The day theme mirrors each scale (400 → 600 …), so classes written for the night UI (light text on dark surfaces)
// keep AA contrast on light surfaces.
const v = (name) => `rgb(var(--${name}) / <alpha-value>)`;
const HUES = ["slate", "sky", "emerald", "red", "amber", "orange", "teal", "violet", "indigo", "brand"];
const SCALES = {
  slate: twColors.slate, sky: twColors.sky, emerald: twColors.green, red: twColors.red, amber: twColors.amber, orange: twColors.orange,
  teal: twColors.teal, violet: twColors.violet, indigo: twColors.indigo,
};
const ACCENT = { grid: twColors.teal, nms: twColors.indigo };
const SHADES = [50, 100, 200, 300, 400, 500, 600, 700, 800, 900, 950];
const rgb = (hex) => { const n = parseInt(hex.slice(1), 16); return `${(n >> 16) & 255} ${(n >> 8) & 255} ${n & 255}`; };
const mirror = (scale, i) => scale[SHADES[Math.min(SHADES.length - 1, SHADES.length - i)]];

const paletteColors = Object.fromEntries(HUES.map((h) => [h, Object.fromEntries(SHADES.map((s) => [s, v(`c-${h}-${s}`)]))]));
const nightVars = {}, dayVars = {}, accentVars = { nms: [{}, {}], grid: [{}, {}] };
for (const h of HUES.filter((x) => x !== "brand")) {
  SHADES.forEach((s, i) => {
    nightVars[`--c-${h}-${s}`] = rgb(SCALES[h][s]);
    dayVars[`--c-${h}-${s}`] = rgb(mirror(SCALES[h], i));
  });
}
for (const [p, scale] of Object.entries(ACCENT)) {
  SHADES.forEach((s, i) => {
    accentVars[p][0][`--c-brand-${s}`] = rgb(scale[s]);
    accentVars[p][1][`--c-brand-${s}`] = rgb(mirror(scale, i));
  });
}
Object.assign(nightVars, accentVars.grid[0], { "--c-white": "255 255 255" });
Object.assign(dayVars, accentVars.grid[1], { "--c-white": rgb(twColors.slate[900]) });

export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  darkMode: ["class", ":root:not(.light)"],
  theme: {
    extend: {
      colors: {
        ...paletteColors,
        white: v("c-white"),
        bg: v("bg"), panel: v("surface"), panel2: v("surface-2"), elevated: v("surface-3"), hover: v("surface-hover"), line: v("border"),
        tile: v("surface-tile"), chip: v("chip"), "chip-strong": v("chip-strong"), code: v("code"), "accent-2": v("accent-2"),
        nav: { DEFAULT: v("nav"), active: v("nav-active"), indicator: v("nav-indicator") },
        "line-strong": v("border-strong"), disabled: v("text-disabled"),
        scrim: v("scrim"), muted: v("text-muted"), subtle: v("text-subtle"), accent: v("accent"), ok: v("ok"), warn: v("warn"), bad: v("bad"), info: v("info"),
        sev: { critical: v("sev-critical"), high: v("sev-high"), medium: v("sev-medium"), low: v("sev-low"), info: v("sev-info") },
        // solid fills carrying text (primary buttons, badges, logo tiles): per product and theme, tokens in index.css
        solid: { brand: v("solid-brand"), "brand-hover": v("solid-brand-hover"), on: v("solid-on") },
      },
      fontFamily: {
        sans: ["Inter Variable", "Inter", "-apple-system", "BlinkMacSystemFont", "Segoe UI", "Roboto", "Helvetica Neue", "Arial", "sans-serif"],
        mono: ["JetBrains Mono", "ui-monospace", "SFMono-Regular", "Menlo", "Consolas", "monospace"],
      },
      fontSize: { "2xs": ["0.6875rem", "1rem"] },
      borderRadius: { card: "0.625rem" },
      boxShadow: {
        card: "0 1px 2px 0 rgb(var(--shadow) / var(--shadow-card))",
        pop: "0 12px 32px -12px rgb(var(--shadow) / 0.45), 0 2px 6px -2px rgb(var(--shadow) / 0.2)",
      },
      transitionTimingFunction: { out: "cubic-bezier(0.2, 0.8, 0.2, 1)" },
      keyframes: {
        "fade-in": { from: { opacity: "0" }, to: { opacity: "1" } },
        "pop-in": { from: { opacity: "0", transform: "translateY(4px) scale(0.98)" }, to: { opacity: "1", transform: "none" } },
        "slide-in": { from: { transform: "translateX(16px)", opacity: "0" }, to: { transform: "none", opacity: "1" } },
        shimmer: { "0%": { backgroundPosition: "-200% 0" }, "100%": { backgroundPosition: "200% 0" } },
      },
      animation: { "fade-in": "fade-in .15s ease-out", "pop-in": "pop-in .16s cubic-bezier(0.2,0.8,0.2,1)", "slide-in": "slide-in .2s cubic-bezier(0.2,0.8,0.2,1)",
                   shimmer: "shimmer 1.6s linear infinite" },
      screens: { xs: "480px", hd: "1360px" },  // hd: 1366×768 laptops (header fits one row from here)
    },
  },
  plugins: [plugin(({ addBase }) => addBase({
    ":root": nightVars, ":root.light": dayVars,
    ':root[data-product="nms"]': accentVars.nms[0], ':root.light[data-product="nms"]': accentVars.nms[1],
  }))],
};
