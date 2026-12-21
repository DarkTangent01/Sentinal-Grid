import type { NavGroup } from "./types";

/** Sentinel RUM: real user monitoring of web applications. */
export const RUM_NAV: NavGroup[] = [
  { title: "Overview", items: [{ to: "/rum", label: "RUM Overview", icon: "dashboard", end: true }, { to: "/rum/live", label: "Live View", icon: "health" }] },
  { title: "Applications", items: [{ to: "/rum/applications", label: "Applications", icon: "web" }] },
  { title: "Performance", items: [{ to: "/rum/performance", label: "Core Web Vitals", icon: "health" }, { to: "/rum/pages", label: "Pages", icon: "explorer" },
    { to: "/rum/api", label: "API Monitoring", icon: "ports" }, { to: "/rum/resources", label: "Resources", icon: "assets" }] },
  { title: "Errors", items: [{ to: "/rum/errors", label: "JavaScript Errors", icon: "alerts" }] },
  { title: "Sessions", items: [{ to: "/rum/sessions", label: "Sessions", icon: "identity" }] },
  { title: "Analytics", items: [{ to: "/rum/analytics?tab=journeys", label: "User Journeys", icon: "graph", primary: true },
    { to: "/rum/analytics?tab=breakdown", label: "Breakdowns", icon: "workbooks" }, { to: "/rum/analytics?tab=compare", label: "Compare", icon: "drift" }] },
  { title: "Alerts", items: [{ to: "/rum/alerts", label: "RUM Alerts", icon: "alerts", badge: "rum_alerts" }] },
];;
