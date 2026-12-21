import type { NavGroup } from "./types";

/** Sentinel Grid (SIEM): security monitoring, detection, investigation and response. */
export const GRID_NAV: NavGroup[] = [
  { title: "Overview", items: [{ to: "/grid", label: "Dashboard", icon: "dashboard", end: true }, { to: "/soc", label: "SOC Overview", icon: "workbooks" },
    { to: "/incidents", label: "Incidents", icon: "incidents", badge: "incidents" },
    { to: "/alerts?product=grid", label: "Alerts", icon: "alerts", badge: "grid_alerts" }] },
  { title: "Security Analytics", items: [{ to: "/sources", label: "Top Sources", icon: "sources" }, { to: "/destinations", label: "Top Destinations", icon: "destinations" },
    { to: "/ports", label: "Top Ports", icon: "ports" }, { to: "/web", label: "Web / URL", icon: "web" }, { to: "/dns", label: "DNS", icon: "dns" },
    { to: "/geo", label: "Geography", icon: "geo" }, { to: "/network-security", label: "Network Security (Zeek)", icon: "web" },
    { to: "/explorer", label: "Event Explorer", icon: "explorer" }] },
  { title: "Threat Detection", items: [{ to: "/security", label: "Security Events", icon: "security" }, { to: "/threat-intel", label: "Threat Intel", icon: "ti" },
    { to: "/detections", label: "Detections", icon: "detections" }, { to: "/attack", label: "ATT&CK Coverage", icon: "compliance" },
    { to: "/risk", label: "Entity Risk", icon: "identity" }, { to: "/watchlists", label: "Watchlists", icon: "watchlists" },
    { to: "/searches", label: "Saved Searches", icon: "searches" }] },
  { title: "Security Operations", items: [{ to: "/search", label: "Search", icon: "search" }, { to: "/hunting", label: "Hunting", icon: "hunting" },
    { to: "/graph", label: "Entity Graph", icon: "graph" }, { to: "/workbooks", label: "Workbooks", icon: "workbooks" },
    { to: "/automation", label: "Automation", icon: "automation" }, { to: "/response", label: "Response Actions", icon: "security" }] },
  { title: "Identity & Access Security", items: [{ to: "/vpn", label: "VPN & Users", icon: "vpn" }, { to: "/identity", label: "Users & Identity", icon: "identity" }] },
  { title: "Governance", items: [{ to: "/compliance", label: "Compliance", icon: "compliance" }, { to: "/reports", label: "Security Reports", icon: "reports" }] },
];
