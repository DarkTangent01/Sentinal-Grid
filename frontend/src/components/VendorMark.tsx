/** Vendor image for a monitored device. The image comes only from the device's identification (backend
 *  switches/fingerprints.brand(): administrator override → sysObjectID enterprise number → vendor from sysDescr),
 *  never from its hostname. A device that is not identified as a known manufacturer shows its device-type image.
 *
 *  Marks are neutral monogram tiles in each vendor's brand colour (mid-tones that read on both themes), not the
 *  vendors' trademarked logos. Brand colours are the only hex values here (allowed in uiConsistency.test.ts). */

export type Brand = { key: string; name: string; source: string; confidence?: string };

type Mark = { text: string; color: string };
export const VENDOR_MARKS: Record<string, Mark> = {
  cisco: { text: "Ci", color: "#049FD9" }, fortinet: { text: "Ft", color: "#DA291C" }, juniper: { text: "Jn", color: "#5B9A32" },
  ruckus: { text: "Rk", color: "#E87722" }, microsoft: { text: "Ms", color: "#0078D4" }, vmware: { text: "Vm", color: "#607078" },
  apc: { text: "APC", color: "#3DA44A" }, eaton: { text: "Ea", color: "#005EB8" }, vertiv: { text: "Vt", color: "#E35205" },
  socomec: { text: "So", color: "#D2001A" }, hpe: { text: "HPE", color: "#01A982" }, aruba: { text: "Ar", color: "#F28500" },
  dell: { text: "Dell", color: "#007DB8" }, canon: { text: "Cn", color: "#CC0000" }, brother: { text: "Br", color: "#2F5BD3" },
  ricoh: { text: "Ri", color: "#CF142B" }, kyocera: { text: "Ky", color: "#E60012" }, xerox: { text: "Xx", color: "#D52B1E" },
  lexmark: { text: "Lx", color: "#2E9E4F" }, konica: { text: "KM", color: "#0057B8" }, netapp: { text: "NA", color: "#0067C5" },
  synology: { text: "Sy", color: "#5A6B7B" }, qnap: { text: "Qn", color: "#2A7DE1" }, f5: { text: "F5", color: "#E21D38" },
  citrix: { text: "Cx", color: "#6D4AB8" }, a10: { text: "A10", color: "#0094CF" }, paloalto: { text: "PA", color: "#F04E23" },
  checkpoint: { text: "CP", color: "#D6006E" }, sonicwall: { text: "SW", color: "#F26B1D" }, mikrotik: { text: "Mt", color: "#5B6B7A" },
  ubiquiti: { text: "Ub", color: "#0559C9" }, arista: { text: "As", color: "#2F6BB0" }, huawei: { text: "Hw", color: "#CF0A2C" },
  h3c: { text: "H3C", color: "#C8000F" }, extreme: { text: "Ex", color: "#7F35B2" }, netgear: { text: "Ng", color: "#7B4BB5" },
  dlink: { text: "DL", color: "#1A8FA0" }, tplink: { text: "TP", color: "#1FA3B0" }, pfsense: { text: "pf", color: "#2D5FA8" },
  sophos: { text: "So", color: "#0075C9" }, "3com": { text: "3C", color: "#1E7F3E" }, enterasys: { text: "En", color: "#6B3FA0" },
  ibm: { text: "IBM", color: "#0F62FE" }, avtech: { text: "Av", color: "#5A6B7B" }, raritan: { text: "Ra", color: "#2F6AA8" },
};

/** Device-type images (stroke paths on a 24 × 24 grid) for devices without an identified manufacturer. */
const TYPE_PATHS: Record<string, string[]> = {
  switch: ["M3 8h18v8H3z", "M6 12h.01M9 12h.01M12 12h.01M15 12h.01M18 12h.01"],
  router: ["M4 14h16v5H4z", "M8 16.5h.01M12 16.5h.01", "M9 11l3-3 3 3M12 8v6"],
  firewall: ["M3 6h18v12H3z", "M3 10h18M3 14h18M9 6v4M15 10v4M9 14v4"],
  wlc: ["M3 13h18v6H3z", "M8 9a6 6 0 0 1 8 0M10 11a3 3 0 0 1 4 0"],
  ap: ["M12 18h.01", "M8.5 14.5a5 5 0 0 1 7 0M5.5 11.5a9 9 0 0 1 13 0"],
  server: ["M5 4h14v7H5zM5 13h14v7H5z", "M8 7.5h.01M8 16.5h.01"],
  printer: ["M7 9V4h10v5", "M5 9h14v7H5z", "M7 14h10v6H7z"],
  ups: ["M6 3h12v18H6z", "M13 7l-3 5h4l-3 5"],
  storage: ["M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3z", "M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6", "M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"],
  other: ["M4 5h16v11H4z", "M9 20h6M12 16v4"],
};
const TYPE_ALIAS: Record<string, string> = { l3switch: "switch", linux: "server", windows: "server", hypervisor: "server",
  load_balancer: "router", appliance: "router", iot: "other" };

export function typeImage(deviceType?: string): string {
  const t = deviceType || "other";
  return TYPE_PATHS[t] ? t : TYPE_ALIAS[t] || "other";
}

/** Tooltip text: what the image is and how the device was identified. */
export function brandTitle(brand?: Brand | null, deviceType?: string): string {
  if (brand?.key) return `${brand.name || brand.key} · identified by ${brand.source}${brand.confidence ? ` (${brand.confidence})` : ""}`;
  return `${brand?.name ? `${brand.name}: ` : ""}manufacturer not identified (${brand?.source || "no identification yet"}) · ${deviceType || "device"}`;
}

export function VendorMark({ brand, deviceType, size = 28, className = "" }: {
  brand?: Brand | null; deviceType?: string; size?: number; className?: string;
}) {
  const title = brandTitle(brand, deviceType);
  const mark = brand?.key ? VENDOR_MARKS[brand.key] : undefined;
  const box = { width: size, height: size };
  if (mark) {
    const fs = mark.text.length >= 3 ? 0.3 : 0.4;
    return <span role="img" aria-label={title} title={title} style={{ ...box, backgroundColor: mark.color, fontSize: Math.round(size * fs) }}
      className={`inline-flex shrink-0 select-none items-center justify-center rounded-[24%] font-bold leading-none tracking-tight text-white shadow-card ${className}`}>
      {mark.text}</span>;
  }
  // identified manufacturer without a curated colour: initials on a neutral tile
  if (brand?.key) {
    const initials = (brand.name || brand.key).replace(/\(.*?\)/g, "").split(/[\s/-]+/).filter(Boolean).slice(0, 2).map((w) => w[0]).join("").toUpperCase();
    return <span role="img" aria-label={title} title={title} style={{ ...box, fontSize: Math.round(size * 0.38) }}
      className={`inline-flex shrink-0 select-none items-center justify-center rounded-[24%] border border-line-strong bg-tile font-bold text-slate-200 ${className}`}>
      {initials || "?"}</span>;
  }
  return <span role="img" aria-label={title} title={title} style={box}
    className={`inline-flex shrink-0 items-center justify-center rounded-[24%] border border-line bg-tile text-muted ${className}`}>
    <svg viewBox="0 0 24 24" width={Math.round(size * 0.66)} height={Math.round(size * 0.66)} fill="none" stroke="currentColor"
      strokeWidth={1.7} strokeLinecap="round" strokeLinejoin="round" aria-hidden>
      {TYPE_PATHS[typeImage(deviceType)].map((d) => <path key={d} d={d} />)}</svg>
  </span>;
}
