import type { NavGroup } from "./types";

/** Sentinel SIM: infrastructure source of truth (DCIM, IPAM, connectivity, discovery, governance). */
export const SIM_NAV: NavGroup[] = [
  { title: "Overview", items: [{ to: "/sim", label: "Infrastructure Overview", icon: "dashboard", end: true }] },
  { title: "DCIM", items: [{ to: "/sim/devices", label: "Device Inventory", icon: "switch" },
    { to: "/sim/sites", label: "Sites & Locations", icon: "geo" },
    { to: "/sim/racks", label: "Racks & Power", icon: "workbooks" },
    { to: "/sim/catalog?tab=types", label: "Device Types", icon: "assets", primary: true },
    { to: "/sim/catalog?tab=manufacturers", label: "Manufacturers", icon: "firewalls" },
    { to: "/sim/catalog?tab=roles", label: "Device Roles", icon: "policies" }] },
  { title: "IPAM", items: [{ to: "/sim/ipam/prefixes", label: "Prefixes", icon: "ports" },
    { to: "/sim/ipam/addresses", label: "IP Addresses", icon: "explorer" },
    { to: "/sim/ipam/vlans", label: "VLAN Management", icon: "switch" },
    { to: "/sim/ipam/vrfs", label: "VRF Management", icon: "graph" }] },
  { title: "Connectivity", items: [{ to: "/sim/interfaces", label: "Interfaces & Cables", icon: "ports" },
    { to: "/sim/topology", label: "Network Topology", icon: "graph" },
    { to: "/sim/circuits", label: "Circuit Management", icon: "isp" }] },
  { title: "Automation", items: [{ to: "/sim/discovery", label: "Discovery", icon: "hunting" },
    { to: "/sim/reconciliation", label: "Reconciliation", icon: "drift" }] },
  { title: "Governance", items: [{ to: "/sim/settings?tab=history", label: "Change History", icon: "searches", permission: "sim.history.view" },
    { to: "/sim/reports", label: "Reports & Import", icon: "reports" },
    { to: "/sim/settings?tab=tags", label: "SIM Settings", icon: "settings", primary: true }] },
];;
