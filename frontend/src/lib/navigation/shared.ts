import type { Product } from "../products";
import type { NavGroup, NavItem } from "./types";

// Platform administration. Each product shows only the entries that concern it: log sources feed Grid and NMS
// (firewall syslog); notification channels deliver alerts, which Sentinel SIM does not raise.
const LOG_SOURCES: NavItem = { to: "/log-sources", label: "Log Sources", icon: "logsrc", description: "Syslog / log sources and their ingestion" };
const NOTIFICATIONS: NavItem = { to: "/notifications", label: "Notifications", icon: "notifications", admin: true,
  description: "Channels and routing for alert notifications" };
const SETTINGS: NavItem = { to: "/settings", label: "Settings", icon: "settings", description: "Preferences, detection rules, retention, users" };
const DEPLOYMENTS: NavItem = { to: "/admin/deployments", label: "Deployments", icon: "compliance", admin: true,
  description: "Releases of the platform services" };

const group = (items: NavItem[]): NavGroup => ({ title: "Administration", items });

export const ADMIN_NAV: Record<Product, NavGroup> = {
  grid: group([LOG_SOURCES, NOTIFICATIONS, SETTINGS, DEPLOYMENTS]),
  nms: group([LOG_SOURCES, NOTIFICATIONS, SETTINGS, DEPLOYMENTS]),
  sim: group([SETTINGS, DEPLOYMENTS]),
  // RUM's own administration pages lead its single Administration group
  rum: group([{ to: "/rum/ingestion", label: "Ingestion Health", icon: "compliance", description: "Accepted and refused browser events, SDK versions" },
    { to: "/rum/setup", label: "SDK Setup", icon: "iac", description: "Install snippet and collected-data checklist" }, NOTIFICATIONS, SETTINGS, DEPLOYMENTS]),
};
