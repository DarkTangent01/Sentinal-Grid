# Sentinel design system

Sentinel is one platform with two products. They share every foundation (surfaces, type, spacing, components, status
colours) and differ only in name and accent.

| Product | Tagline | Accent |
|---|---|---|
| **Sentinel Grid** | Security Intelligence Platform | teal `#2DD4BF` night / `#0F766E` day (restrained: selected navigation, own chart series, the mark) |
| **Sentinel NMS** | Network Monitoring & Intelligence | indigo `#818CF8` night / `#4F46E5` day (same restraint) |

Primary actions are **teal in both products**: teal is the platform's action colour, the product accent tells the
two apart.

Use exactly these names. Not "Sentinel SIEM", "Grid SIEM" or "Sentinel Security".

## 1. Brand identity

Sentinel stands for visibility, intelligence, protection, precision and operational control. The voice is calm and
exact: say what is measured, what is estimated, and what is not known. The visual language is **operational
graphite**: slate / graphite surfaces at night and a cool-slate canvas with white surfaces by day, one hairline
border and a faint card shadow, teal actions, restrained product accents, status colours only for status, compact
density, and no gradients, glows, glassmorphism or decorative animation in the app.

## 2. Logo

**The mark.** A hexagonal frame (the protective structure) split into two interlocking halves that meet in a central
node. It reads as an **S**, as a guarded perimeter, and as a three-node network: the two open ends are nodes, and the
centre is the sentinel's eye and core. It is drawn on a 32-unit grid with 2.6-unit round strokes and stays legible at
16 px.

**Sources** (change them together):
- `frontend/scripts/generate-brand.py`: the geometry and all static assets.
- `frontend/src/components/Brand.tsx` (`MARK_PATHS`, `MARK_NODES`): the same geometry for the UI.

| Asset | File / component | Use |
|---|---|---|
| Primary logo, dark background | `public/brand/sentinel-logo-dark.svg` · `<SentinelLogo />` | documentation, launch screens |
| Primary logo, light background | `public/brand/sentinel-logo-light.svg` | documents, light pages |
| Monochrome | `public/brand/sentinel-logo-mono.svg`, `sentinel-mark-mono.svg` · `<SentinelMark tone="mono" />` | single-colour print, embossing; inherits `currentColor` |
| Icon only | `public/brand/sentinel-mark.svg` · `<SentinelMark />` | small spaces |
| Sentinel NMS | `public/brand/sentinel-nms-dark.svg`, `-light.svg` · `<SentinelLogo product="nms" tagline />` | product headers |
| Sentinel Grid | `public/brand/sentinel-grid-dark.svg`, `-light.svg` · `<SentinelLogo product="grid" tagline />` | product headers |
| App tile / sidebar compact | `public/brand/sentinel-tile.svg`, `sentinel-icon-512.png` · `<SentinelTile tone="nms" />` | sidebar, collapsed rail, launcher, loading screen |
| Favicon | `public/favicon.svg`, `favicon.ico` (16–64 px), `apple-touch-icon.png` | browser, home screen |
| Login | `<SentinelLogo size={30} />` on `AuthShell` | sign-in, product selection |

**Colour** (solid, no gradients):

| Use | Dark background | Light background |
|---|---|---|
| Platform | `#F5F5F5` | `#09090B` |
| NMS | `#38BDF8` | `#0284C7` |
| Grid | `#A78BFA` | `#7C3AED` |

The tile is `#0A0A0A` with a 1 px `#292929` border, no shadow.

**Rules:**
- Keep clear space of at least the centre node's diameter around the mark.
- Minimum size is 16 px (mark) and 96 px wide (logo with wordmark).
- Don't rotate, outline, add effects to, re-colour outside the defined colours, or place the mark on a busy image. On colour, use the mono mark.
- The wordmark is Inter Semibold with −2 % tracking. "Sentinel" is set in the text colour; the product word is set in
  its accent.

Regenerate the static assets after a geometry change with:

```bash
cd frontend && python3 scripts/generate-brand.py   # needs Pillow
```

## 3. Colour

Every colour is a token: CSS variables in `src/index.css` and Tailwind names in `tailwind.config.js`.
- **Components never use hex literals.** `src/lib/uiConsistency.test.ts` enforces this. The only allowlisted files
  are the logo (`Brand.tsx`) and the chart palette (`Chart.tsx`). Launch screens use tokens like every other page.
- **Themes.** Day, Night and System (section 11). Day mirrors every Tailwind scale (400 → 600 …) so the same classes
  keep AA contrast, and redefines the semantic tokens below.
- **Accent switch.** `<html data-product="grid|nms">` switches `--accent` / `brand-*`, `--chart-primary` and
  `--nav-indicator`. Primary buttons (`--solid-brand`) stay teal in both products.

### Foundation

| Token | Night | Day | Tailwind |
|---|---|---|---|
| Application background `--bg` | `#111827` | `#F1F4F8` | `bg-bg` |
| Sidebar / header `--surface-2`, `--nav` | `#0C121F` | `#FFFFFF` | `bg-panel2`, `bg-nav` |
| Surface (cards) `--surface` | `#1A2333` | `#FFFFFF` | `bg-panel` |
| Tile in a card, row hover `--surface-tile` | `#212C3F` | `#F7F9FB` | `bg-tile` |
| Elevated (menus, dialogs, tooltips) `--surface-3` | `#273449` | `#FFFFFF` | `bg-elevated` |
| Hover `--surface-hover` | `#2B3950` | `#EEF2F6` | `bg-hover` |
| Chip / bar track `--chip`, `--chip-strong` | `#2C3A51`, `#3D4D66` | `#E8EDF3`, `#D6DEE8` | `bg-chip`, `bg-chip-strong` |
| Code / transcript `--code` | `#0D1422` | `#F6F8FB` | `bg-code` |
| Border `--border` / strong | `#2E3B51` / `#42526C` | `#DEE4EC` / `#C8D1DD` | `border-line`, `border-line-strong` |
| Primary text `--text` | `#F1F5F9` | `#0F172A` | `text-slate-100` |
| Secondary text `--text-muted` | `#CBD5E1` | `#334155` | `text-muted` |
| Muted text `--text-subtle` | `#94A3B8` | `#5C6A7F` | `text-subtle` |
| Disabled `--text-disabled` | `#64748B` | `#94A3B8` | `text-disabled` |
| Primary action `--solid-brand` / `--solid-on` | `#14B8A6` / `#042F2E` | `#0F766E` / `#FFFFFF` | `bg-solid-brand text-solid-on` |
| Focus ring `--focus` | `#2DD4BF` | `#0D9488` | `:focus-visible` |
| Selected navigation `--nav-active` / indicator | `#212C3F` / product accent | teal- or indigo-tinted / product accent | `bg-nav-active`, `bg-nav-indicator` |
| Secondary accent `--accent-2` | `#818CF8` | `#4F46E5` | `text-accent-2` |

Contrast (measured): muted text on cards 6.2:1 night, 5.5:1 day; button text 5.8:1 night, 5.5:1 day; product accent
on cards 8.5:1 night, 5.5:1 day.

The `slate-*` scale is Tailwind's cool `slate`; `teal-*` is Tailwind teal.

### Product accent: where it appears, and nowhere else

- the active navigation item's 2 px bar;
- the product's own chart series (`SERIES_ROLE.primary`, read from `--chart-primary`);
- the product word on launch screens, and the logo mark;
- a meaningful highlight, sparingly.

- the selected tab's underline.

Not on buttons (teal for both products), links, focus rings (teal), pills or badges: links are neutral and underlined
(teal underline on hover) and pills are neutral chips.

### Status (one meaning everywhere)

| State | Colour | Tailwind / class |
|---|---|---|
| Healthy / operational | `#22C55E` | `emerald-*` (mapped to green), `text-ok`, `.dot-ok` |
| Warning / degraded | `#F59E0B` | `amber-*`, `text-warn`, `.dot-warn` |
| Critical / down | `#EF4444` | `red-*`, `text-bad`, `.dot-bad` |
| Informational | `#38BDF8` | `sky-*`, `.dot-info` |
| Unknown / disabled | `#64748B` | `slate-500`, `.dot-unknown` |

**Severity** (`<Sev>`, `.sev-*`): a small dot plus the coloured word, no tinted background. Critical `#EF4444`, high
`#F97316`, medium `#F59E0B`, low `#38BDF8`, informational `#64748B`.

**Status pills** (alert state, compliance result, health and so on) are neutral chips (`.pill`) with the state's text
colour; no tinted fill or ring. Status dots never pulse.

Never convey state by colour alone. A status dot sits beside a text label: `<Kpi tone>` adds a dot with an accessible
name, and pills carry the word.

### Charts (`components/Chart.tsx`)

- **Categorical palette.** Teal and indigo first, then sky, slate, pink, violet, sand and a light / deep slate; avoids
  green, red, amber and orange so a category is never read as a status. Night:
  `#2DD4BF #818CF8 #38BDF8 #94A3B8 #F472B6 #C084FC #E7C58F #CBD5E1`; day:
  `#0F766E #4F46E5 #0284C7 #64748B #DB2777 #9333EA #A16207 #1E293B`. "Other" and "Unknown" are always the muted grey.
- **Sequential (magnitude) ramp:** one teal hue, low → high.
- **More than 8 series:** fold the rest into "Other".
- **Roles:** `primary` (product accent), `alert` (`#EF4444`), `warn` (`#F59E0B`, dashed beside alert), `muted`.
- **Status:** `STATUS_HEX` and `statusColor(theme, state)`.
- **Chrome:** tooltips on the elevated surface (`#273449` night / white day) with a strong border and a soft shadow,
  axes on `--border`, grid lines one step fainter, labels in muted text. Topology and graph nodes use `STATUS_HEX`. Lines are 1.5 px and straight (no smoothing); area fills are 6 % opacity.

## 4. Typography

**Fonts:**
- Inter Variable, self-hosted (`@fontsource-variable/inter`, bundled: the CSP allows `font-src 'self'` only).
- Monospace: JetBrains Mono if installed, else the system monospace.

| Role | Size / weight | Class |
|---|---|---|
| Page title | 22 px semibold | `.page-title` |
| Section title | 15 px semibold | `.section-title` |
| Card title | 13 px semibold | `.card-h` (via `<Card title>`) |
| Body | 13 px regular | default |
| Table | 12.5 px; heads 12 px medium, normal case, muted, no shaded band | `.tbl` |
| Metadata / labels | 11–12 px | `.eyebrow`, `text-xs`, `text-2xs` |
| Metrics | 20 → 22 px semibold, tabular | `.metric` (responsive) |

**Usage:**
- Use tabular numerals (`tabular-nums`, automatic in `<time>`, `.num` cells and metrics) for counters, traffic,
  timestamps and IP tables.
- Use monospace (`.mono`, `font-mono`) only for IPs, MACs, ports, IDs, hashes and CLI output.
- Avoid extra bold: use semibold for emphasis and medium for active navigation.

## 5. Spacing, shape and elevation

- **Spacing:** a 4 px base. Card padding is 16 px (`.card-b`); KPI gaps are 10 px, card gaps 12 px; page padding 12 px
  on phones and 20 px from `sm`.
- **Radius:** 8 px for cards (`rounded-card`), 6 px for controls, 4 px for pills, 24 % for the logo tile.
- **Elevation:** none on cards (`shadow-card` is `none`). Menus, dialogs and drawers use `shadow-pop` and the elevated
  surface; scrims have no blur.
- **Borders:** 1 px `border-line`; hover raises it to `border-line-strong`.
- **No boxes in boxes:** a `.card` inside a `.card` loses its border and becomes a flat `#161616` tile (CSS rule in
  `index.css`), so KPI cards inside a section card do not draw nested frames.
- **Density:** about four KPI cards per row at most (`.kpi-grid`, or `grid-cols-2 lg:grid-cols-4`); secondary figures go
  in one `<StatStrip>` row instead of more cards.

## 6. Components (`src/components/ui.tsx`, `src/index.css`)

| Component | API / classes | Notes |
|---|---|---|
| Card | `<Card title right bodyClass>` · `.card .card-h .card-b` | default; `card-interactive` for clickable cards |
| Metric card | `<Kpi label value sub tone onClick>` | 12 px label, tabular value (red / amber only for a problem), context line, status dot with text; clickable = drill-down |
| Stat strip | `<StatStrip items>` · `.stat-strip` | a quiet row of secondary figures (label over value); values can be links |
| Buttons | `.btn` (secondary), `.btn-primary`, `.btn-ghost`, `.btn-danger`, `.btn-icon`, `.btn-sm` | hover, active press, focus ring, disabled; loading = `<Spinner />` + "…ing" label |
| Inputs | `.input`, `.label`, `.help`, `.field-error`, `<Field label hint>` | the label wraps the control; neutral focus border; checkboxes use the text colour |
| Tables | `.tbl` in `<TableWrap maxH>` | compact rows (5 px), normal-case muted heads, sticky head with `maxH`, hover, `.num` right-aligned tabular, `rowProps()` for keyboard-accessible rows, `<SortTh>`, `<Pager>` |
| States | `<Loading q>` (skeleton / error), `<Empty text>` | every list has all three |
| Tabs | `<Tabs>` | neutral white underline; arrow keys, Home, End |
| Modal / Drawer | `<Modal>`, `<Drawer>` | scrim, pop / slide-in, focus trap, Escape, focus returns to the opener |
| Pills | `.pill`, `<Sev>`, `.sev-*` | neutral chip; severity is dot + word |
| Status dot | `.dot .dot-ok/-warn/-bad/-info/-unknown` | always beside a label |
| Skeleton | `.skeleton` | shimmer, disabled with reduced motion |
| Tooltip | `.tip[data-tip]` | hover and keyboard focus; use `title` inside scroll containers |
| Logo | `<SentinelMark>`, `<SentinelTile>`, `<SentinelLogo>`, `<SplashScreen>` | `components/Brand.tsx` |
| Launch surfaces | `<AuthShell>`, `AUTH.*` | always plain black, no pattern or gradient: login, product selection, no access |

## 7. Application shell

**Sidebar** (`components/Sidebar.tsx`), 240 px, `#0A0A0A`:
- the product mark (no tile), "Sentinel NMS" / "Sentinel Grid" in neutral text, tagline / status, product switcher;
- grouped navigation: **groups are collapsed by default except the one holding the current page**; a group the user
  opens or closes keeps that choice (per product, in the browser);
- active item: neutral `#222222` row, white text and icon, and a 2 px product-accent bar;
- badges for open alerts and incidents: a neutral chip with a red count (accessible names kept);
- collapse to a 64 px rail (native tooltips, `aria-label`s); user block with a neutral avatar and sign-out;
- on phones it becomes a drawer with a scrim.

**Header** (`components/Layout.tsx`), on the page background with one bottom border, no blur:
- one title line (product / section / page, no icon), last updated, refresh and theme toggle;
- the global scope row (time range, firewall, site, search, auto-refresh), hidden on pages with their own filters
  (Traffic Intelligence) and folded behind "Filters" on phones;
- "Skip to content" link; the document title follows the page.

**Content:** fluid width, 20 px padding, cards in responsive grids (`.kpi-grid`, `.grid-cards`).

## 8. Iconography

One set: the inline 24 px stroke icons in `components/Sidebar.tsx` (`ICONS`), with a 1.8 stroke, round caps and
joins, and `currentColor`.
- No icon dependency and no emoji. Unicode symbols are not used as icons in the shell. Some page bodies still use
  arrows (→) in text links.
- Navigation icon names are set in `lib/products.ts` (`icon:` on each item).
- Common actions: refresh, filter, close and chevrons use the same stroke style (Layout, ui).

## 9. Motion

Motion is short and purposeful: 100–150 ms colour and border transitions, a quick pop-in for menus and dialogs, the
drawer slide and the skeleton shimmer. No hover lift, glow, pulsing status dot or animated background.
`prefers-reduced-motion` turns all of it off (`index.css`).

## 10. Accessibility

- **Contrast:** AA on text in both themes. Secondary text `#A1A1AA` on `#111111` is about 7.5:1; the neutral
  primary button is black on near-white (about 18:1).
- **Focus:** a visible 1.5 px neutral focus ring on every control.
- **Keyboard:**
  - keyboard-operable rows (`rowProps`), tabs and menus;
  - dialogs trap focus and return it to the opener;
  - a skip link.
- **Labels:** form captions are real labels, and icon-only buttons have `aria-label`s.
- **Colour:** status is never colour-only.

## 11. Theme rules

**Modes.** Day, Night and System, chosen with the segmented control in the header (and on the launch screens).
It is a radio group: arrow keys move the choice, each option has an accessible name, and the group announces the
theme in effect.

**Priority.** 1. the user's choice, 2. the operating system's light / dark setting while System is chosen, 3. Night.

**Persistence.**
- Browser: `localStorage["siem.theme"]` (`light` | `dark` | `system`), shared by both products and every tab
  (a change in one tab applies in the others).
- Account: `users.theme` (migration 0042), saved through `PUT /api/auth/me/preferences {"theme": …}` on every switch
  (`keepalive`, so a reload right after switching still saves it) and returned by `/api/auth/me`. The account value is
  applied once per browser session (sign-in or a new tab), so the choice follows the user to other browsers; after
  that the browser's own choice wins.

**No flash.** `public/theme-init.js` runs before the first paint (CSP-safe external script) and applies the same
rule, including System, and sets `<meta name="theme-color">`. The provider (`src/lib/theme.tsx`) takes over after
that, listens to OS changes while in System mode and never reloads the app.

**Transitions.** Switching adds `html.theme-switching` for about 200 ms, which cross-fades only colour properties.
Off with `prefers-reduced-motion`.

**Re-rendering.** Only components that call `useTheme()` re-render on a switch (charts, graphs and maps that need hex
colours; they re-create their ECharts instance with the matching registered theme). Everything else follows the CSS
variables without a React update.

**Scrollbars** (`src/index.css`): slim (10 px, 6 px in the sidebar, menus, dialogs and code), no arrow buttons, a
rounded `--chip-strong` thumb on a transparent track that darkens on hover and while dragged; the main page scroller
has a faint track. The sidebar's bar appears only on hover. Firefox gets the same colours through `scrollbar-color`.

**Dropdowns.** Every native `<select>` has the theme chevron (drawn with token-coloured gradients, no image), a strong
border on hover and a teal focus ring; the open list uses the elevated surface and the selected option the
navigation highlight where the platform allows styling options (macOS draws its own menu in the page's colour
scheme). Date / time pickers follow the colour scheme. Custom popover lists use `.menu`, `.menu-label`,
`.menu-item` (`aria-checked="true"` = current) and `.menu-sep`.

- **Do:** use tokens (`bg-panel`, `bg-tile`, `bg-chip`, `bg-code`, `text-muted`, `border-line`, `brand-*`, status hues).
- **Don't:**
  - use hex literals in components;
  - use `var(--token)` directly as a colour (tokens are RGB triplets: use `rgb(var(--token) / a)` in CSS);
  - use `bg-slate-800` / `bg-slate-950` for chips or code (they disappear on night cards): use `bg-chip` / `bg-code`;
  - set product colours outside `brand-*`, or use red / orange / amber for anything but severity and status.

## 12. Examples

```tsx
<Card title="Top applications" right={<ExportLink … />}>
  <Loading q={q} />
  {q.data && (q.data.items.length ? <TableWrap maxH="max-h-96"><table className="tbl">…</table></TableWrap> : <Empty text="No traffic in this window." />)}
</Card>

<div className="kpi-grid">
  <Kpi label="Devices online" value="128 / 130" tone="warn" sub="2 unreachable" onClick={() => nav("/switches?state=down")} />
</div>

<button className="btn btn-primary"><Spinner /> Saving…</button>
<span className="inline-flex items-center gap-1.5"><span className="dot dot-bad" aria-hidden />Down</span>
```
