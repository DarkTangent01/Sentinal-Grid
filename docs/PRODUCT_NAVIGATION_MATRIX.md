# Product navigation matrix

Generated from the navigation configuration (`frontend/src/lib/navigation/`, `navEntries()`), the routes in `App.tsx` and the
API calls in each page component. Every entry is implemented (no placeholders): **Status = implemented** for all rows, and
availability is always "product access" plus the requirement shown. The API enforces the same product boundary and
permissions independently (`backend/app/products.py`, `app/access/rbac.py`, `app/sim/rbac.py`).

Regenerate: `python3 backend/tools/nav_matrix.py` (from the repository root).

| Product | Entries | Groups |
|---|---|---|
| Sentinel Grid | 33 | Overview, Security Analytics, Threat Detection, Security Operations, Identity & Access Security, Governance, Administration |
| Sentinel NMS | 95 | Network Overview, Network Analytics, Application & Protocol Intelligence, Devices & Interfaces, SNMP Monitoring, Monitoring Operations, Device Access, ISP & WAN Monitoring, Wireless Analysis, RF & Frequency Monitoring, Network Infrastructure, Network Access & AAA, Configuration & Policy, Network Governance, Administration |
| Sentinel SIM | 21 | Overview, DCIM, IPAM, Connectivity, Automation, Governance, Administration |
| Sentinel RUM | 18 | Overview, Applications, Performance, Errors, Sessions, Analytics, Alerts, Administration |

Requirement: *product access* = any account with the product; *administrator* = `role=admin`; a permission = the account
needs it in `/auth/me` `permissions` (administrators hold all). Feature = server switch in `/auth/me` `features`; when off the entry is
hidden (the page still explains the state if opened directly).


## Sentinel Grid

| Group | Module | Route | Requirement | Feature | Component | API dependency | Id |
|---|---|---|---|---|---|---|---|
| Overview | Dashboard | `/grid` | product access | — | `Dashboard` | `/api/alerts`, `/api/analytics`, `/api/geo` | `grid.overview.dashboard` |
| Overview | SOC Overview | `/soc` | product access | — | `SocOverview` | `/api/mitre`, `/api/response`, `/api/risk`, `/api/soc` | `grid.overview.soc-overview` |
| Overview | Incidents | `/incidents` | product access | — | `Incidents` | `/api/ai`, `/api/incident-analysts`, `/api/incidents`, `/api/mitre` … | `grid.overview.incidents` |
| Overview | Alerts | `/alerts?product=grid` | product access | — | `Alerts` | `/api/ai`, `/api/alerts`, `/api/mitre`, `/api/response` … | `grid.overview.alerts` |
| Security Analytics | Top Sources | `/sources` | product access | — | `Sources` | `/api/analytics` | `grid.security-analytics.top-sources` |
| Security Analytics | Top Destinations | `/destinations` | product access | — | `Destinations` | `/api/analytics` | `grid.security-analytics.top-destinations` |
| Security Analytics | Top Ports | `/ports` | product access | — | `Ports` | `/api/analytics` | `grid.security-analytics.top-ports` |
| Security Analytics | Web / URL | `/web` | product access | — | `Web` | `/api/analytics` | `grid.security-analytics.web-url` |
| Security Analytics | DNS | `/dns` | product access | — | `Dns` | `/api/analytics` | `grid.security-analytics.dns` |
| Security Analytics | Geography | `/geo` | product access | — | `Geo` | `/api/geo` | `grid.security-analytics.geography` |
| Security Analytics | Network Security (Zeek) | `/network-security` | product access | — | `NetworkSecurity` | `/api/network-security` | `grid.security-analytics.network-security-zeek` |
| Security Analytics | Event Explorer | `/explorer` | product access | — | `Explorer` | `/api/events`, `/api/incidents`, `/api/ql`, `/api/searches` | `grid.security-analytics.event-explorer` |
| Threat Detection | Security Events | `/security` | product access | — | `Security` | `/api/analytics`, `/api/events`, `/api/incidents`, `/api/ql` … | `grid.threat-detection.security-events` |
| Threat Detection | Threat Intel | `/threat-intel` | product access | — | `ThreatIntel` | `/api/ti` | `grid.threat-detection.threat-intel` |
| Threat Detection | Detections | `/detections` | product access | — | `Detections` | `/api/alert-rules`, `/api/detections`, `/api/mitre`, `/api/sigma` … | `grid.threat-detection.detections` |
| Threat Detection | ATT&CK Coverage | `/attack` | product access | — | `AttackPage` | `/api/mitre`, `/api/response`, `/api/risk`, `/api/soc` | `grid.threat-detection.attandck-coverage` |
| Threat Detection | Entity Risk | `/risk` | product access | — | `RiskPage` | `/api/mitre`, `/api/response`, `/api/risk`, `/api/soc` | `grid.threat-detection.entity-risk` |
| Threat Detection | Watchlists | `/watchlists` | product access | — | `Watchlists` | `/api/watchlists` | `grid.threat-detection.watchlists` |
| Threat Detection | Saved Searches | `/searches` | product access | — | `Searches` | `/api/searches` | `grid.threat-detection.saved-searches` |
| Security Operations | Search | `/search` | product access | — | `Search` | `/api/ai`, `/api/bookmarks`, `/api/workbooks` | `grid.security-operations.search` |
| Security Operations | Hunting | `/hunting` | product access | — | `Hunting` | `/api/bookmarks`, `/api/hunting`, `/api/mitre` | `grid.security-operations.hunting` |
| Security Operations | Entity Graph | `/graph` | product access | — | `EntityGraph` | `/api/assets`, `/api/entity` | `grid.security-operations.entity-graph` |
| Security Operations | Workbooks | `/workbooks` | product access | — | `Workbooks` | `/api/search`, `/api/workbooks` | `grid.security-operations.workbooks` |
| Security Operations | Automation | `/automation` | product access | — | `Automation` | `/api/automation` | `grid.security-operations.automation` |
| Security Operations | Response Actions | `/response` | product access | — | `ResponsePage` | `/api/mitre`, `/api/response`, `/api/risk`, `/api/soc` | `grid.security-operations.response-actions` |
| Identity & Access Security | VPN & Users | `/vpn` | product access | — | `Vpn` | `/api/vpn` | `grid.identity-and-access-security.vpn-and-users` |
| Identity & Access Security | Users & Identity | `/identity` | product access | — | `Identity` | `/api/identity` | `grid.identity-and-access-security.users-and-identity` |
| Governance | Compliance | `/compliance` | product access | — | `Compliance` | `/api/compliance` | `grid.governance.compliance` |
| Governance | Security Reports | `/reports` | product access | — | `Reports` | `/api/notifications`, `/api/reports` | `grid.governance.security-reports` |
| Administration | Log Sources | `/log-sources` | product access | — | `LogSources` | `/api/log-sources` | `grid.administration.log-sources` |
| Administration | Notifications | `/notifications` | administrator | — | `Notifications` | `/api/notifications` | `grid.administration.notifications` |
| Administration | Settings | `/settings` | product access | — | `Settings` | `/api/admin`, `/api/alert-rules`, `/api/auth`, `/api/users` | `grid.administration.settings` |
| Administration | Deployments | `/admin/deployments` | administrator | — | `Deployments` | `/api/admin` | `grid.administration.deployments` |

## Sentinel NMS

| Group | Module | Route | Requirement | Feature | Component | API dependency | Id |
|---|---|---|---|---|---|---|---|
| Network Overview | Network Dashboard | `/nms` | product access | — | `NmsDashboard` | `/api/alerts` | `nms.network-overview.network-dashboard` |
| Network Overview | Network Incidents | `/isp?tab=incidents` | product access | — | `Isp` | `/api/isp`, `/api/wan/analytics`, `/api/wan/circuits`, `/api/wan/events` … | `nms.network-overview.network-incidents` |
| Network Overview | Network Alerts | `/alerts?product=nms` | product access | — | `Alerts` | `/api/ai`, `/api/alerts`, `/api/mitre`, `/api/response` … | `nms.network-overview.network-alerts` |
| Network Analytics | Device Health Scores | `/nms/analytics?tab=health` | product access | — | `NmsAnalytics` | `/api/nms/analytics` | `nms.network-analytics.device-health-scores` |
| Network Analytics | Availability & SLA | `/nms/analytics?tab=availability` | product access | — | `NmsAnalytics` | `/api/nms/analytics` | `nms.network-analytics.availability-and-sla` |
| Network Analytics | Capacity Planning | `/nms/analytics?tab=capacity` | product access | — | `NmsAnalytics` | `/api/nms/analytics` | `nms.network-analytics.capacity-planning` |
| Network Analytics | Top-N & 95th Percentile | `/nms/analytics?tab=top` | product access | — | `NmsAnalytics` | `/api/nms/analytics` | `nms.network-analytics.top-n-and-95th-percentile` |
| Network Analytics | Inventory & Lifecycle | `/nms/analytics?tab=inventory` | product access | — | `NmsAnalytics` | `/api/nms/analytics` | `nms.network-analytics.inventory-and-lifecycle` |
| Network Analytics | Alert Analytics | `/nms/analytics?tab=alerts` | product access | — | `NmsAnalytics` | `/api/nms/analytics` | `nms.network-analytics.alert-analytics` |
| Application & Protocol Intelligence | Traffic Overview | `/nms/traffic?tab=overview` | product access | — | `TrafficPage` | `/api/identities`, `/api/incidents`, `/api/nms/traffic` | `nms.application-and-protocol-intelligence.traffic-overview` |
| Application & Protocol Intelligence | Applications | `/nms/traffic?tab=applications` | product access | — | `TrafficPage` | `/api/identities`, `/api/incidents`, `/api/nms/traffic` | `nms.application-and-protocol-intelligence.applications` |
| Application & Protocol Intelligence | Protocols & QUIC | `/nms/traffic?tab=protocols` | product access | — | `TrafficPage` | `/api/identities`, `/api/incidents`, `/api/nms/traffic` | `nms.application-and-protocol-intelligence.protocols-and-quic` |
| Application & Protocol Intelligence | Top Talkers | `/nms/traffic?tab=sources` | product access | — | `TrafficPage` | `/api/identities`, `/api/incidents`, `/api/nms/traffic` | `nms.application-and-protocol-intelligence.top-talkers` |
| Application & Protocol Intelligence | Conversations | `/nms/traffic?tab=conversations` | product access | — | `TrafficPage` | `/api/identities`, `/api/incidents`, `/api/nms/traffic` | `nms.application-and-protocol-intelligence.conversations` |
| Application & Protocol Intelligence | Traffic Map | `/nms/traffic?tab=map` | product access | — | `TrafficPage` | `/api/identities`, `/api/incidents`, `/api/nms/traffic` | `nms.application-and-protocol-intelligence.traffic-map` |
| Application & Protocol Intelligence | Traffic Patterns | `/nms/traffic?tab=patterns` | product access | — | `TrafficPage` | `/api/identities`, `/api/incidents`, `/api/nms/traffic` | `nms.application-and-protocol-intelligence.traffic-patterns` |
| Application & Protocol Intelligence | Device Intelligence | `/nms/traffic?tab=devices` | product access | — | `TrafficPage` | `/api/identities`, `/api/incidents`, `/api/nms/traffic` | `nms.application-and-protocol-intelligence.device-intelligence` |
| Application & Protocol Intelligence | VLAN Intelligence | `/nms/traffic?tab=vlans` | product access | — | `TrafficPage` | `/api/identities`, `/api/incidents`, `/api/nms/traffic` | `nms.application-and-protocol-intelligence.vlan-intelligence` |
| Application & Protocol Intelligence | Interface Traffic | `/nms/traffic?tab=interfaces` | product access | — | `TrafficPage` | `/api/identities`, `/api/incidents`, `/api/nms/traffic` | `nms.application-and-protocol-intelligence.interface-traffic` |
| Application & Protocol Intelligence | DNS & Domains | `/nms/traffic?tab=domains` | product access | — | `TrafficPage` | `/api/identities`, `/api/incidents`, `/api/nms/traffic` | `nms.application-and-protocol-intelligence.dns-and-domains` |
| Application & Protocol Intelligence | Traffic Detections | `/nms/traffic?tab=detections` | product access | — | `TrafficPage` | `/api/identities`, `/api/incidents`, `/api/nms/traffic` | `nms.application-and-protocol-intelligence.traffic-detections` |
| Application & Protocol Intelligence | Traffic Rules | `/nms/traffic?tab=rules` | product access | — | `TrafficPage` | `/api/identities`, `/api/incidents`, `/api/nms/traffic` | `nms.application-and-protocol-intelligence.traffic-rules` |
| Application & Protocol Intelligence | Flow Collectors | `/nms/traffic?tab=collectors` | product access | — | `TrafficPage` | `/api/identities`, `/api/incidents`, `/api/nms/traffic` | `nms.application-and-protocol-intelligence.flow-collectors` |
| Devices & Interfaces | Devices | `/switches?tab=inventory` | product access | — | `Switches` | `/api/switches` | `nms.devices-and-interfaces.devices` |
| Devices & Interfaces | Interfaces | `/nms/interfaces` | product access | — | `InterfacesPage` | `/api/devices`, `/api/switches` | `nms.devices-and-interfaces.interfaces` |
| Devices & Interfaces | Device Overview | `/switches?tab=overview` | product access | — | `Switches` | `/api/switches` | `nms.devices-and-interfaces.device-overview` |
| Devices & Interfaces | Topology | `/switches?tab=topology` | product access | — | `Switches` | `/api/switches` | `nms.devices-and-interfaces.topology` |
| Devices & Interfaces | Monitoring Templates | `/switches?tab=templates` | administrator | — | `Switches` | `/api/switches` | `nms.devices-and-interfaces.monitoring-templates` |
| Devices & Interfaces | SNMP Profiles & Discovery | `/switches?tab=settings` | administrator | — | `Switches` | `/api/switches` | `nms.devices-and-interfaces.snmp-profiles-and-discovery` |
| SNMP Monitoring | Vendor & Device Overview | `/snmp?tab=vendors` | product access | — | `SnmpPage` | `/api/snmp` | `nms.snmp-monitoring.vendor-and-device-overview` |
| SNMP Monitoring | Polling Health | `/snmp?tab=health` | product access | — | `SnmpPage` | `/api/snmp` | `nms.snmp-monitoring.polling-health` |
| SNMP Monitoring | SNMP Traps | `/snmp?tab=traps` | product access | — | `SnmpPage` | `/api/snmp` | `nms.snmp-monitoring.snmp-traps` |
| SNMP Monitoring | MIB / OID Registry | `/snmp?tab=registry` | product access | — | `SnmpPage` | `/api/snmp` | `nms.snmp-monitoring.mib-oid-registry` |
| SNMP Monitoring | Custom OIDs | `/snmp?tab=custom` | product access | — | `SnmpPage` | `/api/snmp` | `nms.snmp-monitoring.custom-oids` |
| SNMP Monitoring | MIB Modules | `/snmp?tab=mibs` | product access | — | `SnmpPage` | `/api/snmp` | `nms.snmp-monitoring.mib-modules` |
| SNMP Monitoring | Support Matrix | `/snmp?tab=matrix` | product access | — | `SnmpPage` | `/api/snmp` | `nms.snmp-monitoring.support-matrix` |
| Monitoring Operations | Service Checks | `/nms/services` | product access | — | `ServicesPage` | `/api/nms/dependencies`, `/api/nms/maintenance`, `/api/nms/services` | `nms.monitoring-operations.service-checks` |
| Monitoring Operations | Maintenance Windows | `/nms/maintenance` | product access | — | `MaintenancePage` | `/api/nms/dependencies`, `/api/nms/maintenance`, `/api/nms/services` | `nms.monitoring-operations.maintenance-windows` |
| Monitoring Operations | Device Dependencies | `/nms/dependencies` | product access | — | `DependenciesPage` | `/api/nms/dependencies`, `/api/nms/maintenance`, `/api/nms/services` | `nms.monitoring-operations.device-dependencies` |
| Monitoring Operations | Config Changes | `/nms/configs` | product access | — | `ConfigsPage` | `/api/nms/config` | `nms.monitoring-operations.config-changes` |
| Monitoring Operations | NMS Self-Monitoring | `/nms/monitoring` | product access | — | `SelfMonPage` | `/api/nms/selfmon` | `nms.monitoring-operations.nms-self-monitoring` |
| Device Access | Device Access & SSH | `/nms/access?tab=devices` | `nms.device.access.view` | — | `AccessPage` | `/api/nms/access` | `nms.device-access.device-access-and-ssh` |
| Device Access | Bulk Diagnostics | `/nms/access?tab=bulk` | `nms.automation.execute` | — | `AccessPage` | `/api/nms/access` | `nms.device-access.bulk-diagnostics` |
| Device Access | Ansible Automation | `/nms/access?tab=automation` | `nms.device.access.view` | — | `AccessPage` | `/api/nms/access` | `nms.device-access.ansible-automation` |
| Device Access | Console Servers | `/nms/access?tab=consoles` | `nms.device.access.view` | — | `AccessPage` | `/api/nms/access` | `nms.device-access.console-servers` |
| Device Access | Change Requests | `/nms/access?tab=changes` | `nms.device.access.view` | nms_config_changes | `AccessPage` | `/api/nms/access` | `nms.device-access.change-requests` |
| Device Access | Access Sessions | `/nms/access?tab=sessions` | `nms.device.access.view` | — | `AccessPage` | `/api/nms/access` | `nms.device-access.access-sessions` |
| Device Access | Credential Vault | `/nms/access?tab=vault` | `nms.device.access.credential.manage` | — | `AccessPage` | `/api/nms/access` | `nms.device-access.credential-vault` |
| Device Access | Access Audit | `/nms/access?tab=audit` | `nms.device.access.audit.view` | — | `AccessPage` | `/api/nms/access` | `nms.device-access.access-audit` |
| Device Access | NMS Roles | `/nms/access?tab=roles` | administrator | — | `AccessPage` | `/api/nms/access` | `nms.device-access.nms-roles` |
| ISP & WAN Monitoring | ISP / WAN | `/isp?tab=overview` | product access | — | `Isp` | `/api/isp`, `/api/wan/analytics`, `/api/wan/circuits`, `/api/wan/events` … | `nms.isp-and-wan-monitoring.isp-wan` |
| ISP & WAN Monitoring | SD-WAN Health | `/isp?tab=sdwan` | product access | — | `Isp` | `/api/isp`, `/api/wan/analytics`, `/api/wan/circuits`, `/api/wan/events` … | `nms.isp-and-wan-monitoring.sd-wan-health` |
| ISP & WAN Monitoring | WAN Performance | `/isp?tab=live` | product access | — | `Isp` | `/api/isp`, `/api/wan/analytics`, `/api/wan/circuits`, `/api/wan/events` … | `nms.isp-and-wan-monitoring.wan-performance` |
| ISP & WAN Monitoring | Circuit Availability | `/isp?tab=circuits` | product access | — | `Isp` | `/api/isp`, `/api/wan/analytics`, `/api/wan/circuits`, `/api/wan/events` … | `nms.isp-and-wan-monitoring.circuit-availability` |
| ISP & WAN Monitoring | ISP Incident Analytics | `/isp?tab=analytics` | product access | — | `Isp` | `/api/isp`, `/api/wan/analytics`, `/api/wan/circuits`, `/api/wan/events` … | `nms.isp-and-wan-monitoring.isp-incident-analytics` |
| Wireless Analysis | Wireless Overview | `/wireless?tab=overview` | product access | — | `Wireless` | `/api/nms/access`, `/api/wireless` | `nms.wireless-analysis.wireless-overview` |
| Wireless Analysis | WLC Inventory | `/wireless?tab=controllers` | product access | — | `Wireless` | `/api/nms/access`, `/api/wireless` | `nms.wireless-analysis.wlc-inventory` |
| Wireless Analysis | Access Points | `/wireless?tab=aps` | product access | — | `Wireless` | `/api/nms/access`, `/api/wireless` | `nms.wireless-analysis.access-points` |
| Wireless Analysis | Wireless Clients | `/wireless?tab=clients` | product access | — | `Wireless` | `/api/nms/access`, `/api/wireless` | `nms.wireless-analysis.wireless-clients` |
| Wireless Analysis | WLAN / SSID Analytics | `/wireless?tab=wlans` | product access | — | `Wireless` | `/api/nms/access`, `/api/wireless` | `nms.wireless-analysis.wlan-ssid-analytics` |
| Wireless Analysis | Roaming Analysis | `/wireless?tab=roaming` | product access | — | `Wireless` | `/api/nms/access`, `/api/wireless` | `nms.wireless-analysis.roaming-analysis` |
| Wireless Analysis | Floor Experience | `/wireless?tab=floors` | product access | — | `Wireless` | `/api/nms/access`, `/api/wireless` | `nms.wireless-analysis.floor-experience` |
| Wireless Analysis | Rogue APs | `/wireless?tab=rogues` | product access | — | `Wireless` | `/api/nms/access`, `/api/wireless` | `nms.wireless-analysis.rogue-aps` |
| Wireless Analysis | Wireless Events | `/wireless?tab=events` | product access | — | `Wireless` | `/api/nms/access`, `/api/wireless` | `nms.wireless-analysis.wireless-events` |
| Wireless Analysis | Wireless Alerts | `/alerts?product=nms&rule_prefix=wireless_` | product access | — | `Alerts` | `/api/ai`, `/api/alerts`, `/api/mitre`, `/api/response` … | `nms.wireless-analysis.wireless-alerts` |
| Wireless Analysis | Wireless Troubleshooting | `/wireless?tab=troubleshoot` | product access | — | `Wireless` | `/api/nms/access`, `/api/wireless` | `nms.wireless-analysis.wireless-troubleshooting` |
| Wireless Analysis | Monitoring Health | `/wireless?tab=health` | product access | — | `Wireless` | `/api/nms/access`, `/api/wireless` | `nms.wireless-analysis.monitoring-health` |
| Wireless Analysis | Controller & Cloud Integrations | `/wireless?tab=integrations` | product access | — | `Wireless` | `/api/nms/access`, `/api/wireless` | `nms.wireless-analysis.controller-and-cloud-integrations` |
| RF & Frequency Monitoring | RF Overview | `/wireless?tab=rf-overview` | product access | — | `Wireless` | `/api/nms/access`, `/api/wireless` | `nms.rf-and-frequency-monitoring.rf-overview` |
| RF & Frequency Monitoring | Frequency Distribution | `/wireless?tab=rf-frequency` | product access | — | `Wireless` | `/api/nms/access`, `/api/wireless` | `nms.rf-and-frequency-monitoring.frequency-distribution` |
| RF & Frequency Monitoring | Utilisation Heatmap | `/wireless?tab=rf-heatmap` | product access | — | `Wireless` | `/api/nms/access`, `/api/wireless` | `nms.rf-and-frequency-monitoring.utilisation-heatmap` |
| RF & Frequency Monitoring | AP Radio Details | `/wireless?tab=rf-radios` | product access | — | `Wireless` | `/api/nms/access`, `/api/wireless` | `nms.rf-and-frequency-monitoring.ap-radio-details` |
| RF & Frequency Monitoring | RF Events | `/wireless?tab=rf-events` | product access | — | `Wireless` | `/api/nms/access`, `/api/wireless` | `nms.rf-and-frequency-monitoring.rf-events` |
| RF & Frequency Monitoring | RF Findings & Troubleshooting | `/wireless?tab=rf-findings` | product access | — | `Wireless` | `/api/nms/access`, `/api/wireless` | `nms.rf-and-frequency-monitoring.rf-findings-and-troubleshooting` |
| Network Infrastructure | Assets | `/assets` | product access | — | `Assets` | `/api/assets` | `nms.network-infrastructure.assets` |
| Network Infrastructure | Firewalls | `/firewalls` | product access | — | `Firewalls` | `/api/firewalls` | `nms.network-infrastructure.firewalls` |
| Network Infrastructure | Firewall Health | `/fw-health` | product access | — | `FirewallHealth` | `/api/fwhealth` | `nms.network-infrastructure.firewall-health` |
| Network Infrastructure | VPN Tunnels | `/vpn-tunnels` | product access | — | `VpnTunnels` | `/api/vpn-tunnels` | `nms.network-infrastructure.vpn-tunnels` |
| Network Infrastructure | BGP | `/bgp` | product access | — | `Bgp` | `/api/bgp` | `nms.network-infrastructure.bgp` |
| Network Infrastructure | Device Events | `/switches?tab=events` | product access | — | `Switches` | `/api/switches` | `nms.network-infrastructure.device-events` |
| Network Access & AAA | TACACS+ AAA | `/tacacs` | product access | — | `Tacacs` | `/api/alerts`, `/api/tacacs` | `nms.network-access-and-aaa.tacacs-aaa` |
| Network Access & AAA | Network User Access | `/tacacs?tab=identity` | product access | — | `Tacacs` | `/api/alerts`, `/api/tacacs` | `nms.network-access-and-aaa.network-user-access` |
| Network Access & AAA | Network Device Authentication | `/tacacs?tab=clients` | product access | — | `Tacacs` | `/api/alerts`, `/api/tacacs` | `nms.network-access-and-aaa.network-device-authentication` |
| Configuration & Policy | Policy Analytics | `/policies` | product access | — | `Policies` | `/api/v1` | `nms.configuration-and-policy.policy-analytics` |
| Configuration & Policy | Shadow Analysis | `/policies/shadow` | product access | — | `Shadow` | `/api/v1` | `nms.configuration-and-policy.shadow-analysis` |
| Configuration & Policy | Config Drift | `/drift` | product access | — | `Drift` | `/api/drift` | `nms.configuration-and-policy.config-drift` |
| Configuration & Policy | Infrastructure as Code | `/iac` | product access | — | `Iac` | `/api/iac` | `nms.configuration-and-policy.infrastructure-as-code` |
| Configuration & Policy | Hardening | `/hardening` | product access | — | `Hardening` | `/api/firewalls`, `/api/hardening` | `nms.configuration-and-policy.hardening` |
| Network Governance | Network Reports | `/reports` | product access | — | `Reports` | `/api/notifications`, `/api/reports` | `nms.network-governance.network-reports` |
| Network Governance | Configuration Audit | `/iac?tab=audit` | product access | — | `Iac` | `/api/iac` | `nms.network-governance.configuration-audit` |
| Network Governance | Network Compliance | `/network-compliance` | product access | — | `NetCompliancePage` | `/api/nms/compliance` | `nms.network-governance.network-compliance` |
| Administration | Log Sources | `/log-sources` | product access | — | `LogSources` | `/api/log-sources` | `nms.administration.log-sources` |
| Administration | Notifications | `/notifications` | administrator | — | `Notifications` | `/api/notifications` | `nms.administration.notifications` |
| Administration | Settings | `/settings` | product access | — | `Settings` | `/api/admin`, `/api/alert-rules`, `/api/auth`, `/api/users` | `nms.administration.settings` |
| Administration | Deployments | `/admin/deployments` | administrator | — | `Deployments` | `/api/admin` | `nms.administration.deployments` |

## Sentinel SIM

| Group | Module | Route | Requirement | Feature | Component | API dependency | Id |
|---|---|---|---|---|---|---|---|
| Overview | Infrastructure Overview | `/sim` | product access | — | `SimOverview` | `/api/sim/changes`, `/api/sim/dashboard`, `/api/sim/device-roles`, `/api/sim/device-types` … | `sim.overview.infrastructure-overview` |
| DCIM | Device Inventory | `/sim/devices` | product access | — | `SimDevices` | `/api/sim/changes`, `/api/sim/custom-fields`, `/api/sim/device-roles`, `/api/sim/device-types` … | `sim.dcim.device-inventory` |
| DCIM | Sites & Locations | `/sim/sites` | product access | — | `SimSites` | `/api/sim/changes`, `/api/sim/custom-fields`, `/api/sim/device-roles`, `/api/sim/device-types` … | `sim.dcim.sites-and-locations` |
| DCIM | Racks & Power | `/sim/racks` | product access | — | `SimRacks` | `/api/sim/changes`, `/api/sim/device-roles`, `/api/sim/device-types`, `/api/sim/manufacturers` … | `sim.dcim.racks-and-power` |
| DCIM | Device Types | `/sim/catalog?tab=types` | product access | — | `SimCatalog` | `/api/sim/changes`, `/api/sim/device-roles`, `/api/sim/device-types`, `/api/sim/manufacturers` … | `sim.dcim.device-types` |
| DCIM | Manufacturers | `/sim/catalog?tab=manufacturers` | product access | — | `SimCatalog` | `/api/sim/changes`, `/api/sim/device-roles`, `/api/sim/device-types`, `/api/sim/manufacturers` … | `sim.dcim.manufacturers` |
| DCIM | Device Roles | `/sim/catalog?tab=roles` | product access | — | `SimCatalog` | `/api/sim/changes`, `/api/sim/device-roles`, `/api/sim/device-types`, `/api/sim/manufacturers` … | `sim.dcim.device-roles` |
| IPAM | Prefixes | `/sim/ipam/prefixes` | product access | — | `SimIpam` | `/api/sim/changes`, `/api/sim/device-roles`, `/api/sim/device-types`, `/api/sim/ip-addresses` … | `sim.ipam.prefixes` |
| IPAM | IP Addresses | `/sim/ipam/addresses` | product access | — | `SimIpam` | `/api/sim/changes`, `/api/sim/device-roles`, `/api/sim/device-types`, `/api/sim/ip-addresses` … | `sim.ipam.ip-addresses` |
| IPAM | VLAN Management | `/sim/ipam/vlans` | product access | — | `SimIpam` | `/api/sim/changes`, `/api/sim/device-roles`, `/api/sim/device-types`, `/api/sim/ip-addresses` … | `sim.ipam.vlan-management` |
| IPAM | VRF Management | `/sim/ipam/vrfs` | product access | — | `SimIpam` | `/api/sim/changes`, `/api/sim/device-roles`, `/api/sim/device-types`, `/api/sim/ip-addresses` … | `sim.ipam.vrf-management` |
| Connectivity | Interfaces & Cables | `/sim/interfaces` | product access | — | `SimInterfaces` | `/api/sim/cables`, `/api/sim/changes`, `/api/sim/device-roles`, `/api/sim/device-types` … | `sim.connectivity.interfaces-and-cables` |
| Connectivity | Network Topology | `/sim/topology` | product access | — | `SimTopology` | `/api/sim/changes`, `/api/sim/device-roles`, `/api/sim/device-types`, `/api/sim/manufacturers` … | `sim.connectivity.network-topology` |
| Connectivity | Circuit Management | `/sim/circuits` | product access | — | `SimCircuits` | `/api/sim/changes`, `/api/sim/circuits`, `/api/sim/device-roles`, `/api/sim/device-types` … | `sim.connectivity.circuit-management` |
| Automation | Discovery | `/sim/discovery` | product access | — | `SimDiscovery` | `/api/sim/changes`, `/api/sim/device-roles`, `/api/sim/device-types`, `/api/sim/discovery` … | `sim.automation.discovery` |
| Automation | Reconciliation | `/sim/reconciliation` | product access | — | `SimReconciliation` | `/api/sim/changes`, `/api/sim/device-roles`, `/api/sim/device-types`, `/api/sim/discovery` … | `sim.automation.reconciliation` |
| Governance | Change History | `/sim/settings?tab=history` | `sim.history.view` | — | `SimSettings` | `/api/sim/changes`, `/api/sim/custom-fields`, `/api/sim/device-roles`, `/api/sim/device-types` … | `sim.governance.change-history` |
| Governance | Reports & Import | `/sim/reports` | product access | — | `SimReports` | `/api/sim/changes`, `/api/sim/device-roles`, `/api/sim/device-types`, `/api/sim/import` … | `sim.governance.reports-and-import` |
| Governance | SIM Settings | `/sim/settings?tab=tags` | product access | — | `SimSettings` | `/api/sim/changes`, `/api/sim/custom-fields`, `/api/sim/device-roles`, `/api/sim/device-types` … | `sim.governance.sim-settings` |
| Administration | Settings | `/settings` | product access | — | `Settings` | `/api/admin`, `/api/alert-rules`, `/api/auth`, `/api/users` | `sim.administration.settings` |
| Administration | Deployments | `/admin/deployments` | administrator | — | `Deployments` | `/api/admin` | `sim.administration.deployments` |

## Sentinel RUM

| Group | Module | Route | Requirement | Feature | Component | API dependency | Id |
|---|---|---|---|---|---|---|---|
| Overview | RUM Overview | `/rum` | product access | — | `RumOverview` | `/api/rum/applications`, `/api/rum/summary` | `rum.overview.rum-overview` |
| Overview | Live View | `/rum/live` | product access | — | `RumLive` | `/api/rum/applications`, `/api/rum/summary` | `rum.overview.live-view` |
| Applications | Applications | `/rum/applications` | product access | — | `RumApplications` | `/api/rum/applications`, `/api/rum/rules`, `/api/rum/summary`, `/api/users` | `rum.applications.applications` |
| Performance | Core Web Vitals | `/rum/performance` | product access | — | `RumVitals` | `/api/rum/applications` | `rum.performance.core-web-vitals` |
| Performance | Pages | `/rum/pages` | product access | — | `RumPages` | `/api/rum/applications` | `rum.performance.pages` |
| Performance | API Monitoring | `/rum/api` | product access | — | `RumApi` | `/api/rum/applications` | `rum.performance.api-monitoring` |
| Performance | Resources | `/rum/resources` | product access | — | `RumResources` | `/api/rum/applications` | `rum.performance.resources` |
| Errors | JavaScript Errors | `/rum/errors` | product access | — | `RumErrors` | `/api/rum/applications` | `rum.errors.javascript-errors` |
| Sessions | Sessions | `/rum/sessions` | product access | — | `RumSessions` | `/api/rum/applications` | `rum.sessions.sessions` |
| Analytics | User Journeys | `/rum/analytics?tab=journeys` | product access | — | `RumAnalytics` | `/api/rum/applications` | `rum.analytics.user-journeys` |
| Analytics | Breakdowns | `/rum/analytics?tab=breakdown` | product access | — | `RumAnalytics` | `/api/rum/applications` | `rum.analytics.breakdowns` |
| Analytics | Compare | `/rum/analytics?tab=compare` | product access | — | `RumAnalytics` | `/api/rum/applications` | `rum.analytics.compare` |
| Alerts | RUM Alerts | `/rum/alerts` | product access | — | `RumAlerts` | `/api/rum/alerts`, `/api/rum/applications`, `/api/rum/rules`, `/api/rum/summary` … | `rum.alerts.rum-alerts` |
| Administration | Ingestion Health | `/rum/ingestion` | product access | — | `RumIngestion` | `/api/rum/alerts`, `/api/rum/applications`, `/api/rum/rules`, `/api/rum/summary` … | `rum.administration.ingestion-health` |
| Administration | SDK Setup | `/rum/setup` | product access | — | `RumSetup` | `/api/rum/alerts`, `/api/rum/applications`, `/api/rum/rules`, `/api/rum/summary` … | `rum.administration.sdk-setup` |
| Administration | Notifications | `/notifications` | administrator | — | `Notifications` | `/api/notifications` | `rum.administration.notifications` |
| Administration | Settings | `/settings` | product access | — | `Settings` | `/api/admin`, `/api/alert-rules`, `/api/auth`, `/api/users` | `rum.administration.settings` |
| Administration | Deployments | `/admin/deployments` | administrator | — | `Deployments` | `/api/admin` | `rum.administration.deployments` |
