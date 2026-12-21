# Sentinel design system

One design language for Sentinel Grid, NMS, SIM and RUM. Every value below is a token in code; components never use
raw hex colours. Component usage is in [COMPONENT_LIBRARY.md](COMPONENT_LIBRARY.md); the older Grid/NMS reference
[ui/DESIGN_SYSTEM.md](ui/DESIGN_SYSTEM.md) remains valid for layout patterns, but its colour section predates the
2026-12-21 palette below.

Where it lives:
- tokens: `frontend/src/index.css` (`:root` night, `:root.light` day, `.nav-dark` sidebar);
- palette scales: `frontend/tailwind.config.js`;
- chart colours: `frontend/src/components/Chart.tsx`;
- theme state: `frontend/src/lib/theme.tsx`, with `public/theme-init.js` applying the theme before first paint.

## 1. Theme

- **Day (light) is the default.** Night is optional. The choice is saved on the account and in the browser, and
  "System" follows the OS.
- Both themes use the same components. Only token values differ; there are no dark-only components.
- **The sidebar is #111827 in both themes.** The `nav-dark` class re-declares the night tokens for its subtree, so
  sidebar code is written once.

## 2. Colour

| Role | Day | Night | Token / class |
|---|---|---|---|
| Primary action | #2563EB, hover #1D4ED8, white text (5.2:1) | same | `--solid-brand`, `.btn-primary`, `bg-solid-brand` |
| Accent (links, selected tab, focus) | #2563EB | #60A5FA | `--accent`, `text-brand-400`, `--focus` |
| Sidebar | #111827 | #111827 | `--nav` in `.nav-dark` |
| Page background | #F8FAFC | #111827 | `--bg`, `bg-bg` |
| Card | #FFFFFF | #1A2333 | `--surface`, `.card`, `bg-panel` |
| Primary text | #111827 | #F1F5F9 | `--text`, `text-slate-100` |
| Secondary text | #64748B (4.8:1 on white) | #94A3B8 | `--text-subtle`, `text-subtle` |
| Secondary emphasis | #475569 | #CBD5E1 | `--text-muted`, `text-muted` |
| Border | #E2E8F0 | #2E3B51 | `--border`, `border-line` |
| Success | #16A34A | #22C55E | `--ok`, `text-emerald-400` (mirrored to 600 in day) |
| Warning | #D97706 | #F59E0B | `--warn`, `text-amber-400` |
| Critical | #DC2626 | #EF4444 | `--bad`, `text-red-400` |
| Information | #0284C7 | #38BDF8 | `--info`, `text-sky-400` |

Rules:
- **One accent for all four products.** The product-specific accent themes (teal, indigo, amber, rose) were removed.
- **Product identity is small:** the product mark colour, and the 3 px top edge of the product's workspace card. It is
  never a theme.
- **Status colours mean status.** Red, amber and orange are never used as decoration.
- Day-theme colour scales are mirrored (a `-400` class renders the `-600` shade on light surfaces), so one class pair
  meets AA contrast in both themes.

## 3. Typography

Inter Variable throughout; JetBrains Mono for identifiers, keys and code.

| Use | Size / weight | Class |
|---|---|---|
| Page title | 22 px / 600 | `.page-title` (via `PageHeader`) |
| Page description | 12 px, secondary | `.page-sub` |
| Section heading | 15 px / 600 | `.section-title` |
| Card heading | 13 px / 600 | `.card-h` (via `Card title`) |
| Body, table cells | 13 px / 12.5 px | body, `.tbl` |
| Metadata, table headers | 11–12 px | `text-xs`, `text-2xs`, `.tbl th` |
| KPI value | 20–22 px / 600, tabular | `.metric` (via `Kpi`) |

## 4. Spacing, radius, elevation

- 4 px grid. The page padding is 12 px on phones and 20 px from `sm`; card bodies are 16 px; the gap between cards is
  10–16 px.
- Radius: cards 10 px (`rounded-card`), controls 6 px (`rounded-md`), pills full.
- Elevation: cards use `shadow-card` (hairline); menus, dialogs and toasts use `shadow-pop`. No glass, no gradients
  on surfaces, no neon.
- Motion: 100–200 ms colour and opacity transitions only; no decorative animation (the backdrop grid on the sign-in
  screens was removed).

## 5. Layout

- **Shell:** a fixed, collapsible sidebar (product switcher, product navigation in collapsible groups, active
  indicator, icons, tooltips when collapsed, user and sign-out) and a sticky header.
- **Header:**
  - breadcrumb;
  - last refresh time;
  - search (Ctrl/⌘ K);
  - refresh;
  - notifications (open alerts of the product);
  - help;
  - theme;
  - account menu.
- **Scope bar** (time range, firewall, site, auto-refresh), on pages that use the global scope.
- **Page:** `PageHeader` (title, optional one-line description, actions on the right), then KPI row, then charts or
  tables in `Card`s. Avoid nesting a card in a card, except tiles.
- **Responsive:**
  - From `lg` the sidebar is inline and can collapse to a rail; below `lg` it is a drawer.
  - KPI grids use `auto-fill` columns.
  - Tables scroll horizontally inside their card; the page itself never scrolls sideways (checked at 375 px).

## 6. Data visualisation

- ECharts 5 (tree-shaken, `lib/echarts.ts`), wrapped by `components/Chart.tsx` and `charts.tsx`.
- Categorical palette — day: #2563EB, #0D9488, #7C3AED, #64748B, #DB2777, #0891B2, #A16207, #1E293B.
  Night uses the lighter counterparts.
- The first series is the primary blue.
- Status series use the status colours; "Other" and "Unknown" are slate.
- The sequential scale is blue.
- Axes, grid lines and tooltips follow the theme tokens.

## 7. Interaction and accessibility

- Visible focus ring (`--focus`) on every control. A skip link leads to the content.
- Dialogs (`Modal`, `Drawer`, `ConfirmDialog`, search palette) trap focus, close on Escape and restore focus.
- Menus (`Dropdown`) close on Escape and on an outside click.
- Keyboard: Ctrl/⌘ K or `/` opens search; arrow keys and Enter work in results.
- Loading shows the shape of the content (skeletons). Empty and error states say what happened and what to do.
- Feedback: confirmations use toasts (bottom right; errors stay until closed). Consequential actions use
  `ConfirmDialog`.
