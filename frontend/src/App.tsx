import { ComponentType, lazy, ReactNode, Suspense, useEffect, useState } from "react";
import { Link, Navigate, Route, Routes, useLocation, useNavigate } from "react-router-dom";
import { useQueryClient } from "@tanstack/react-query";
import { api } from "./lib/api";
import { FilterProvider, Me, MeCtx, ProductCtx } from "./lib/context";
import { setTimezone } from "./lib/format";
import { Layout } from "./components/Layout";
import { Login } from "./pages/Login";
import { SplashScreen } from "./components/Brand";
const Dashboard = /*#__PURE__*/ page(() => import("./pages/Dashboard"), "Dashboard");
const Sources = /*#__PURE__*/ page(() => import("./pages/TopN"), "Sources");
const Destinations = /*#__PURE__*/ page(() => import("./pages/TopN"), "Destinations");
const Ports = /*#__PURE__*/ page(() => import("./pages/TopN"), "Ports");
const Web = /*#__PURE__*/ page(() => import("./pages/Web"), "Web");
const Dns = /*#__PURE__*/ page(() => import("./pages/Dns"), "Dns");
const Security = /*#__PURE__*/ page(() => import("./pages/Security"), "Security");
const Alerts = /*#__PURE__*/ page(() => import("./pages/Alerts"), "Alerts");
const Explorer = /*#__PURE__*/ page(() => import("./pages/Explorer"), "Explorer");
const Investigate = /*#__PURE__*/ page(() => import("./pages/Investigate"), "Investigate");
const Firewalls = /*#__PURE__*/ page(() => import("./pages/Firewalls"), "Firewalls");
const Settings = /*#__PURE__*/ page(() => import("./pages/Settings"), "Settings");
const Hardening = /*#__PURE__*/ page(() => import("./pages/Hardening"), "Hardening");
const Policies = /*#__PURE__*/ page(() => import("./pages/Policies"), "Policies");
const PolicyDetail = /*#__PURE__*/ page(() => import("./pages/PolicyDetail"), "PolicyDetail");
const Shadow = /*#__PURE__*/ page(() => import("./pages/Shadow"), "Shadow");
const IncidentDetail = /*#__PURE__*/ page(() => import("./pages/Incidents"), "IncidentDetail");
const Incidents = /*#__PURE__*/ page(() => import("./pages/Incidents"), "Incidents");
const ThreatIntel = /*#__PURE__*/ page(() => import("./pages/ThreatIntel"), "ThreatIntel");
const Assets = /*#__PURE__*/ page(() => import("./pages/Assets"), "Assets");
const Geo = /*#__PURE__*/ page(() => import("./pages/Geo"), "Geo");
const Vpn = /*#__PURE__*/ page(() => import("./pages/Vpn"), "Vpn");
const Compliance = /*#__PURE__*/ page(() => import("./pages/Compliance"), "Compliance");
const Drift = /*#__PURE__*/ page(() => import("./pages/Drift"), "Drift");
const Notifications = /*#__PURE__*/ page(() => import("./pages/Notifications"), "Notifications");
const Searches = /*#__PURE__*/ page(() => import("./pages/Searches"), "Searches");
const Reports = /*#__PURE__*/ page(() => import("./pages/Reports"), "Reports");
const Search = /*#__PURE__*/ page(() => import("./pages/Search"), "Search");
const Detections = /*#__PURE__*/ page(() => import("./pages/Detections"), "Detections");
const WorkbookView = /*#__PURE__*/ page(() => import("./pages/Workbooks"), "WorkbookView");
const Workbooks = /*#__PURE__*/ page(() => import("./pages/Workbooks"), "Workbooks");
const Watchlists = /*#__PURE__*/ page(() => import("./pages/Watchlists"), "Watchlists");
const Hunting = /*#__PURE__*/ page(() => import("./pages/Hunting"), "Hunting");
const Automation = /*#__PURE__*/ page(() => import("./pages/Automation"), "Automation");
const EntityGraph = /*#__PURE__*/ page(() => import("./pages/EntityGraph"), "EntityGraph");
const Isp = /*#__PURE__*/ page(() => import("./pages/Isp"), "Isp");
const FirewallHealth = /*#__PURE__*/ page(() => import("./pages/FirewallHealth"), "FirewallHealth");
const VpnTunnels = /*#__PURE__*/ page(() => import("./pages/VpnTunnels"), "VpnTunnels");
const Bgp = /*#__PURE__*/ page(() => import("./pages/Bgp"), "Bgp");
const Identity = /*#__PURE__*/ page(() => import("./pages/Identity"), "Identity");
const Iac = /*#__PURE__*/ page(() => import("./pages/iac/IacPage"), "Iac");
const LogSources = /*#__PURE__*/ page(() => import("./pages/LogSources"), "LogSources");
const Switches = /*#__PURE__*/ page(() => import("./pages/switches/SwitchesPage"), "Switches");
const SwitchDetail = /*#__PURE__*/ page(() => import("./pages/switches/SwitchDetail"), "SwitchDetail");
const Deployments = /*#__PURE__*/ page(() => import("./pages/Deployments"), "Deployments");
const InterfaceDetail = /*#__PURE__*/ page(() => import("./pages/devices/InterfaceDetail"), "InterfaceDetail");
const InterfacesPage = /*#__PURE__*/ page(() => import("./pages/devices/InterfacesPage"), "InterfacesPage");
const Tacacs = /*#__PURE__*/ page(() => import("./pages/tacacs/TacacsPage"), "Tacacs");
const NmsDashboard = /*#__PURE__*/ page(() => import("./pages/nms/NmsDashboard"), "NmsDashboard");
const NmsAnalytics = /*#__PURE__*/ page(() => import("./pages/nms/Analytics"), "NmsAnalytics");
const DependenciesPage = /*#__PURE__*/ page(() => import("./pages/nms/Operations"), "DependenciesPage");
const SocOverview = /*#__PURE__*/ page(() => import("./pages/Soc"), "SocOverview");
const AttackPage = /*#__PURE__*/ page(() => import("./pages/Soc"), "AttackPage");
const RiskPage = /*#__PURE__*/ page(() => import("./pages/Soc"), "RiskPage");
const ResponsePage = /*#__PURE__*/ page(() => import("./pages/Soc"), "ResponsePage");
const NetworkSecurity = /*#__PURE__*/ page(() => import("./pages/NetworkSecurity"), "NetworkSecurity");
const ConfigsPage = /*#__PURE__*/ page(() => import("./pages/nms/Configs"), "ConfigsPage");
const NetCompliancePage = /*#__PURE__*/ page(() => import("./pages/nms/NetCompliance"), "NetCompliancePage");
const TrafficPage = /*#__PURE__*/ page(() => import("./pages/nms/Traffic"), "TrafficPage");
const SelfMonPage = /*#__PURE__*/ page(() => import("./pages/nms/SelfMon"), "SelfMonPage");
const AccessPage = /*#__PURE__*/ page(() => import("./pages/nms/Access"), "AccessPage");
const MaintenancePage = /*#__PURE__*/ page(() => import("./pages/nms/Operations"), "MaintenancePage");
const ServicesPage = /*#__PURE__*/ page(() => import("./pages/nms/Operations"), "ServicesPage");
const SnmpPage = /*#__PURE__*/ page(() => import("./pages/snmp/SnmpPage"), "SnmpPage");
const Wireless = /*#__PURE__*/ page(() => import("./pages/wireless/WirelessPage"), "Wireless");
const SimOverview = /*#__PURE__*/ page(() => import("./pages/sim/Overview"), "SimOverview");
const SimDevices = /*#__PURE__*/ page(() => import("./pages/sim/Devices"), "SimDevices");
const SimDeviceDetail = /*#__PURE__*/ page(() => import("./pages/sim/DeviceDetail"), "SimDeviceDetail");
const SimSites = /*#__PURE__*/ page(() => import("./pages/sim/Sites"), "SimSites");
const SimSiteDetail = /*#__PURE__*/ page(() => import("./pages/sim/Sites"), "SimSiteDetail");
const SimCatalog = /*#__PURE__*/ page(() => import("./pages/sim/Catalog"), "SimCatalog");
const SimSettings = /*#__PURE__*/ page(() => import("./pages/sim/Settings"), "SimSettings");
const SimIpam = /*#__PURE__*/ page(() => import("./pages/sim/Ipam"), "SimIpam");
const SimInterfaces = /*#__PURE__*/ page(() => import("./pages/sim/Interfaces"), "SimInterfaces");
const SimTopology = /*#__PURE__*/ page(() => import("./pages/sim/Topology"), "SimTopology");
const SimRacks = /*#__PURE__*/ page(() => import("./pages/sim/Racks"), "SimRacks");
const SimCircuits = /*#__PURE__*/ page(() => import("./pages/sim/Circuits"), "SimCircuits");
const SimDiscovery = /*#__PURE__*/ page(() => import("./pages/sim/Discovery"), "SimDiscovery");
const SimReconciliation = /*#__PURE__*/ page(() => import("./pages/sim/Discovery"), "SimReconciliation");
const SimReports = /*#__PURE__*/ page(() => import("./pages/sim/Reports"), "SimReports");
const RumOverview = /*#__PURE__*/ page(() => import("./pages/rum/Overview"), "RumOverview");
const RumLive = /*#__PURE__*/ page(() => import("./pages/rum/Overview"), "RumLive");
const RumApplications = /*#__PURE__*/ page(() => import("./pages/rum/Applications"), "RumApplications");
const RumApplicationDetail = /*#__PURE__*/ page(() => import("./pages/rum/Applications"), "RumApplicationDetail");
const RumVitals = /*#__PURE__*/ page(() => import("./pages/rum/Performance"), "RumVitals");
const RumPages = /*#__PURE__*/ page(() => import("./pages/rum/Performance"), "RumPages");
const RumApi = /*#__PURE__*/ page(() => import("./pages/rum/Performance"), "RumApi");
const RumResources = /*#__PURE__*/ page(() => import("./pages/rum/Performance"), "RumResources");
const RumErrors = /*#__PURE__*/ page(() => import("./pages/rum/Errors"), "RumErrors");
const RumErrorDetail = /*#__PURE__*/ page(() => import("./pages/rum/Errors"), "RumErrorDetail");
const RumSessions = /*#__PURE__*/ page(() => import("./pages/rum/Sessions"), "RumSessions");
const RumSessionDetail = /*#__PURE__*/ page(() => import("./pages/rum/Sessions"), "RumSessionDetail");
const RumAnalytics = /*#__PURE__*/ page(() => import("./pages/rum/Analytics"), "RumAnalytics");
const RumAlerts = /*#__PURE__*/ page(() => import("./pages/rum/Admin"), "RumAlerts");
const RumIngestion = /*#__PURE__*/ page(() => import("./pages/rum/Admin"), "RumIngestion");
const RumSetup = /*#__PURE__*/ page(() => import("./pages/rum/Admin"), "RumSetup");
import { NoAccess, ProductSelect } from "./pages/ProductSelect";
import { PRODUCT, Product, buildProducts, entryTarget, forgetProducts, lastProduct, productOfLocation, rememberProduct } from "./lib/products";
import { deniedAt } from "./lib/navigation/resolve";
import { PageState } from "./components/ui";
import { RouteErrorBoundary } from "./components/ErrorBoundary";

// Build-time product (npm run build:grid | build:nms set VITE_PRODUCT): literal comparisons, so the bundler drops the other product's
// routes and, with them, its lazily loaded pages (the page() calls are marked pure). Ownership: lib/products.ts OWN.
const WITH_GRID = !import.meta.env.VITE_PRODUCT || import.meta.env.VITE_PRODUCT === "grid";
const WITH_NMS = !import.meta.env.VITE_PRODUCT || import.meta.env.VITE_PRODUCT === "nms";
const WITH_SIM = !import.meta.env.VITE_PRODUCT || import.meta.env.VITE_PRODUCT === "sim";
const WITH_RUM = !import.meta.env.VITE_PRODUCT || import.meta.env.VITE_PRODUCT === "rum";

/** Route-level code splitting: a page, and the chart/map libraries only it uses, load on its first visit. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function page(load: () => Promise<Record<string, any>>, name: string) {
  return lazy(() => load().then((m) => ({ default: m[name] as ComponentType<any> })));
}

export default function App() {
  const [me, setMe] = useState<Me | null | undefined>(undefined);
  const qc = useQueryClient();
  const navigate = useNavigate();
  // a single-product build (BUILD_PRODUCT) offers only its product: the gate, switcher and start setting follow from this
  const loadMe = () => api<Me>("/auth/me").then((m) => { setTimezone(m.timezone); setMe({ ...m, products: buildProducts(m.products) }); }).catch(() => setMe(null));
  useEffect(() => {
    loadMe();
    const h = () => setMe(null);
    window.addEventListener("siem:unauthorized", h);
    return () => window.removeEventListener("siem:unauthorized", h);
  }, []);
  if (me === undefined) return <SplashScreen />;
  if (me === null) return <Login onLogin={loadMe} />;
  const logout = async () => {
    await api("/auth/logout", { method: "POST" }).catch(() => null);
    qc.clear();
    forgetProducts();                                         // last product / page belong to this session only
    navigate("/", { replace: true });                          // the next sign-in starts at the product gate
    setMe(null);
  };
  return (
    <MeCtx.Provider value={me}>
      <Routes>
        <Route path="/" element={<Navigate to={entryTarget(me)} replace />} />
        <Route path="/select-product" element={!me.products.length ? <Navigate to="/no-access" replace /> : <ProductSelect me={me} onMeChange={loadMe} onLogout={logout} />} />
        <Route path="/no-access" element={me.products.length ? <Navigate to={entryTarget(me)} replace /> : <NoAccess me={me} onLogout={logout} />} />
        <Route path="*" element={!me.products.length ? <Navigate to="/no-access" replace /> : <Shell me={me} onLogout={logout} loadMe={loadMe} />} />
      </Routes>
    </MeCtx.Provider>
  );
}

/** Product shell: the URL decides the product (shared pages keep the last product of this session); a page of a
 *  product the account may not use is refused here and, independently, by the API (backend/app/products.py). */
function Shell({ me, onLogout, loadMe }: { me: Me; onLogout: () => void; loadMe: () => void }) {
  const loc = useLocation();
  const owner = productOfLocation(loc.pathname, loc.search);
  const product: Product = owner && me.products.includes(owner) ? owner : lastProduct(me.products)!;
  useEffect(() => { if (owner && me.products.includes(owner)) rememberProduct(owner, loc.pathname + loc.search); }, [owner, loc.pathname, loc.search, me.products]);
  // the product accent (sky for Sentinel NMS, violet for Sentinel Grid) follows the product on screen (index.css tokens)
  useEffect(() => {
    document.documentElement.dataset.product = product;
    return () => { delete document.documentElement.dataset.product; };
  }, [product]);
  return (
    <ProductCtx.Provider value={product}><FilterProvider>
      <Layout onLogout={onLogout} product={product}>
        {owner && !me.products.includes(owner) ? <ProductDenied want={owner} have={product} /> : <Guard me={me} product={product}><Pages loadMe={loadMe} /></Guard>}
      </Layout>
    </FilterProvider></ProductCtx.Provider>
  );
}

function ProductDenied({ want, have }: { want: Product; have: Product }) {
  return <PageState title={`No access to ${PRODUCT[want].name}`}>
    This page belongs to {PRODUCT[want].name}, which your account cannot use. Ask an administrator for access, or return to{" "}
    <Link className="link" to={PRODUCT[have].home}>{PRODUCT[have].name}</Link>.</PageState>;
}

/** A page (or tab) this account's role or permissions do not cover: say so instead of opening a page whose API calls
 *  would all be refused. The API refuses them regardless; this is only the clear message. */
function Guard({ me, product, children }: { me: Me; product: Product; children: ReactNode }) {
  const loc = useLocation();
  const denied = deniedAt(product, loc.pathname, loc.search, me);
  if (!denied) return <>{children}</>;
  return <PageState title={`No access to ${denied.label}`}>
    {denied.admin ? "This page is for administrators." : "Your account does not have the permission this page needs."}{" "}
    Ask an administrator for access, or return to <Link className="link" to={PRODUCT[product].home}>{PRODUCT[product].name}</Link>.</PageState>;
}

function Pages({ loadMe }: { loadMe: () => void }) {
  const { pathname } = useLocation();
  return (
      <RouteErrorBoundary key={pathname}>
        <Suspense fallback={<PageSkeleton />}>
          <Routes>
            {WITH_GRID && <Route path="/grid" element={<Dashboard />} />}
            {WITH_NMS && <Route path="/nms" element={<NmsDashboard />} />}
            {WITH_RUM && <Route path="/rum" element={<RumOverview />} />}
            {WITH_RUM && <Route path="/rum/live" element={<RumLive />} />}
            {WITH_RUM && <Route path="/rum/applications" element={<RumApplications />} />}
            {WITH_RUM && <Route path="/rum/applications/:id" element={<RumApplicationDetail />} />}
            {WITH_RUM && <Route path="/rum/performance" element={<RumVitals />} />}
            {WITH_RUM && <Route path="/rum/pages" element={<RumPages />} />}
            {WITH_RUM && <Route path="/rum/api" element={<RumApi />} />}
            {WITH_RUM && <Route path="/rum/resources" element={<RumResources />} />}
            {WITH_RUM && <Route path="/rum/errors" element={<RumErrors />} />}
            {WITH_RUM && <Route path="/rum/errors/:gid" element={<RumErrorDetail />} />}
            {WITH_RUM && <Route path="/rum/sessions" element={<RumSessions />} />}
            {WITH_RUM && <Route path="/rum/sessions/:sid" element={<RumSessionDetail />} />}
            {WITH_RUM && <Route path="/rum/analytics" element={<RumAnalytics />} />}
            {WITH_RUM && <Route path="/rum/alerts" element={<RumAlerts />} />}
            {WITH_RUM && <Route path="/rum/ingestion" element={<RumIngestion />} />}
            {WITH_RUM && <Route path="/rum/setup" element={<RumSetup />} />}
            {WITH_SIM && <Route path="/sim" element={<SimOverview />} />}
            {WITH_SIM && <Route path="/sim/devices" element={<SimDevices />} />}
            {WITH_SIM && <Route path="/sim/devices/:id" element={<SimDeviceDetail />} />}
            {WITH_SIM && <Route path="/sim/sites" element={<SimSites />} />}
            {WITH_SIM && <Route path="/sim/sites/:id" element={<SimSiteDetail />} />}
            {WITH_SIM && <Route path="/sim/catalog" element={<SimCatalog />} />}
            {WITH_SIM && <Route path="/sim/settings" element={<SimSettings />} />}
            {WITH_SIM && <Route path="/sim/ipam" element={<Navigate to="/sim/ipam/prefixes" replace />} />}
            {WITH_SIM && <Route path="/sim/ipam/:tab" element={<SimIpam />} />}
            {WITH_SIM && <Route path="/sim/interfaces" element={<SimInterfaces />} />}
            {WITH_SIM && <Route path="/sim/topology" element={<SimTopology />} />}
            {WITH_SIM && <Route path="/sim/racks" element={<SimRacks />} />}
            {WITH_SIM && <Route path="/sim/circuits" element={<SimCircuits />} />}
            {WITH_SIM && <Route path="/sim/discovery" element={<SimDiscovery />} />}
            {WITH_SIM && <Route path="/sim/reconciliation" element={<SimReconciliation />} />}
            {WITH_SIM && <Route path="/sim/reports" element={<SimReports />} />}
            {WITH_NMS && <Route path="/nms/analytics" element={<NmsAnalytics />} />}
            {WITH_NMS && <Route path="/nms/access" element={<AccessPage />} />}
            {WITH_NMS && <Route path="/nms/services" element={<ServicesPage />} />}
            {WITH_NMS && <Route path="/nms/maintenance" element={<MaintenancePage />} />}
            {WITH_NMS && <Route path="/nms/dependencies" element={<DependenciesPage />} />}
            {WITH_NMS && <Route path="/nms/configs" element={<ConfigsPage />} />}
            {WITH_NMS && <Route path="/network-compliance" element={<NetCompliancePage />} />}
            {WITH_GRID && <Route path="/soc" element={<SocOverview />} />}
            {WITH_GRID && <Route path="/attack" element={<AttackPage />} />}
            {WITH_GRID && <Route path="/risk" element={<RiskPage />} />}
            {WITH_GRID && <Route path="/response" element={<ResponsePage />} />}
            {WITH_GRID && <Route path="/network-security" element={<NetworkSecurity />} />}
            {WITH_NMS && <Route path="/nms/traffic" element={<TrafficPage />} />}
            {WITH_NMS && <Route path="/nms/flows" element={<Navigate to="/nms/traffic" replace />} />}
            {WITH_NMS && <Route path="/nms/monitoring" element={<SelfMonPage />} />}
            {WITH_NMS && <Route path="/snmp" element={<SnmpPage />} />}
            {WITH_GRID && <Route path="/sources" element={<Sources />} />}
            {WITH_GRID && <Route path="/destinations" element={<Destinations />} />}
            {WITH_GRID && <Route path="/ports" element={<Ports />} />}
            {WITH_GRID && <Route path="/web" element={<Web />} />}
            {WITH_GRID && <Route path="/dns" element={<Dns />} />}
            {WITH_GRID && <Route path="/security" element={<Security />} />}
            <Route path="/alerts" element={<Alerts />} />
            {WITH_GRID && <Route path="/explorer" element={<Explorer />} />}
            {WITH_GRID && <Route path="/investigate/:ip" element={<Investigate />} />}
            {WITH_NMS && <Route path="/firewalls" element={<Firewalls />} />}
            {WITH_NMS && <Route path="/hardening" element={<Hardening />} />}
            {WITH_NMS && <Route path="/policies" element={<Policies />} />}
            {WITH_NMS && <Route path="/policies/shadow" element={<Shadow />} />}
            {WITH_NMS && <Route path="/policies/:fw/:vdom/:pid" element={<PolicyDetail />} />}
            {WITH_GRID && <Route path="/incidents" element={<Incidents />} />}
            {WITH_GRID && <Route path="/incidents/:id" element={<IncidentDetail />} />}
            {WITH_GRID && <Route path="/threat-intel" element={<ThreatIntel />} />}
            {WITH_GRID && <Route path="/assets" element={<Assets />} />}
            {WITH_GRID && <Route path="/geo" element={<Geo />} />}
            {WITH_GRID && <Route path="/vpn" element={<Vpn />} />}
            {WITH_GRID && <Route path="/compliance" element={<Compliance />} />}
            {WITH_NMS && <Route path="/drift" element={<Drift />} />}
            <Route path="/notifications" element={<Notifications />} />
            {WITH_GRID && <Route path="/searches" element={<Searches />} />}
            <Route path="/reports" element={<Reports />} />
            {WITH_GRID && <Route path="/search" element={<Search />} />}
            {WITH_GRID && <Route path="/hunting" element={<Hunting />} />}
            {WITH_GRID && <Route path="/detections" element={<Detections />} />}
            {WITH_GRID && <Route path="/workbooks" element={<Workbooks />} />}
            {WITH_GRID && <Route path="/workbooks/:id" element={<WorkbookView />} />}
            {WITH_GRID && <Route path="/watchlists" element={<Watchlists />} />}
            {WITH_GRID && <Route path="/automation" element={<Automation />} />}
            {WITH_GRID && <Route path="/graph" element={<EntityGraph />} />}
            {WITH_NMS && <Route path="/isp" element={<Isp />} />}
            {WITH_NMS && <Route path="/wireless" element={<Wireless />} />}
            {WITH_NMS && <Route path="/fw-health" element={<FirewallHealth />} />}
            {WITH_NMS && <Route path="/vpn-tunnels" element={<VpnTunnels />} />}
            {WITH_NMS && <Route path="/bgp" element={<Bgp />} />}
            {WITH_GRID && <Route path="/identity" element={<Identity />} />}
            {WITH_NMS && <Route path="/iac" element={<Iac />} />}
            {WITH_NMS && <Route path="/switches" element={<Switches />} />}
            {WITH_NMS && <Route path="/switches/:id" element={<SwitchDetail />} />}
            {WITH_NMS && <Route path="/switches/:id/interfaces/:ifindex" element={<InterfaceDetail />} />}
            {WITH_NMS && <Route path="/nms/interfaces" element={<InterfacesPage />} />}
            {WITH_NMS && <Route path="/tacacs" element={<Tacacs />} />}
            {WITH_GRID && <Route path="/log-sources" element={<LogSources />} />}
            <Route path="/settings" element={<Settings onMeChange={loadMe} />} />
            <Route path="/admin/deployments" element={<Deployments />} />
            <Route path="*" element={<PageState title="Page not found">This address does not exist. Use the sidebar to continue.</PageState>} />
          </Routes>
        </Suspense>
      </RouteErrorBoundary>
  );
}

/** Shown while a page's code loads: the shape of a page (title, KPI row, a card), not a spinner. */
function PageSkeleton() {
  return <div role="status" aria-label="Loading page" className="space-y-4 animate-fade-in">
    <div className="skeleton h-6 w-56" /><div className="grid gap-2.5 grid-cols-2 lg:grid-cols-4">{[0, 1, 2, 3].map((i) => <div key={i} className="skeleton h-20" />)}</div>
    <div className="skeleton h-64" /></div>;
}
