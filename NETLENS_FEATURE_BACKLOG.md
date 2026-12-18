NETLENS — COMPLETE FEATURE BACKLOG & PRODUCT EXPANSION PLAN

Project: NetLens
Package: com.netlens.scanner
Platform: Android (Kotlin + Jetpack Compose)
Document: Feature Discovery, Recommendations & Future Roadmap
Status: Proposed features — NOT approved for implementation
Purpose: Review, select and prioritize features before expanding the original MVP specification.

1. PRODUCT VISION

NetLens should become a comprehensive Android network discovery, monitoring, diagnostics and security auditing application.

The application should combine capabilities commonly found in:

Fing — network discovery and device inventory.
WiFiman — Wi-Fi diagnostics and network visibility.
Nmap — network and service discovery.
PingTools — connectivity diagnostics.
UniFi Network — device monitoring and topology.
Advanced network monitoring utilities — performance, history and reporting.

NetLens should remain a personal/private-group application with authorized network usage as its primary operating principle.

Core product objectives
Discover devices connected to a local network.
Identify devices and their advertised services.
Inspect network connectivity and performance.
Monitor changes in network infrastructure.
Identify potential security and configuration problems.
Troubleshoot Wi-Fi, DNS, routing and internet issues.
Maintain historical network information.
Generate useful technical reports.
Provide advanced utilities in one Android application.
Support Root, Shizuku and Stock Android modes with clear capability differences.
2. DESIGN SYSTEM — APPROVED BASELINE

The supplied NetLens Dashboard screenshot is the visual reference.

Do not redesign the application when adding features.

Visual identity
Flat matte Material 3.
Dark and light themes.
Sage green for connected/active states.
Warm ochre for latency, signal and device categories.
Thin hairline card borders.
Rounded 12dp cards.
Monospace typography for technical values.
Compact, information-dense layouts.
Consistent horizontal dividers.
No gradients, glowing elements or decorative radar animations.
No unnecessary large cards or excessive whitespace.
Existing navigation
Dashboard
Devices
Topology
Tools

Settings remains accessible from the Dashboard app bar.

Proposed additional navigation destinations

Do not add more bottom navigation tabs. Add these as internal screens or sections:

Security Center
Network Health
Network Profiles
Scan History
Device Activity
Reports
Integrations
3. EXISTING FEATURES — ORIGINAL BASELINE

These features already belong to the original NetLens specification. They should not be treated as newly approved additions.

Dashboard
Current network information.
Connected SSID.
Gateway and subnet.
Latency and Wi-Fi signal.
Local IP and DNS information.
Network telemetry expansion.
Normal Scan.
Full Scan.
Security Audit.
Script Scan.
Live scan progress.
Discovered Hosts list.
Device latency and port chips.
Privilege indicator.
Devices
Device discovery.
Online/offline status.
Search and filtering.
Device identity.
MAC and OUI vendor lookup.
Hostname discovery.
Device fingerprinting.
Open port inspection.
Service banners.
TLS information.
Custom device names.
Room labels.
Trust tags.
Notes.
Wake-on-LAN.
Device activity timestamps.
Scan comparison.
Topology
Gateway-centric topology.
Device nodes.
Pinch-to-zoom.
Drag-to-pan.
Tap-to-select.
Device categories.
Automatic clustering.
Online/offline/risk indicators.
Tools
Speed Test.
Nmap Command Runner.
Ping and Latency Monitor.
Traceroute.
DNS and WHOIS.
Wi-Fi Analyzer.
Wake-on-LAN.
HTTP and SSL Inspector.
Subnet Calculator.
Offline MAC Vendor Lookup.
Local Connection Monitor.
Settings and infrastructure
Root detection.
Shizuku detection.
Stock Android mode.
Scan concurrency.
Scan timeout.
Scan history.
Data export.
Scheduled scans.
Live monitoring.
Room database.
Hilt.
DataStore.
WorkManager.
Foreground monitoring service.
4. NEW NETWORK DIAGNOSTICS TOOLS

These are proposed additions to the Tools section.

4.1 Connectivity Diagnostics
ID    Feature    Description    Priority
D01    Internet Health Monitor    Continuously monitor gateway, DNS and internet availability.    P1
D02    Gateway Health Check    Track gateway latency, availability and packet loss.    P1
D03    MTU Tester    Diagnose path MTU and fragmentation-related problems.    P1
D04    HTTP Timing Analyzer    Measure DNS, TCP, TLS, TTFB and total response time.    P1
D05    TCP Connection Tester    Test connectivity to a user-specified host and port.    P1
D06    IPv4/IPv6 Connectivity Tester    Compare IPv4 and IPv6 internet reachability.    P1
D07    VPN Diagnostics    Inspect VPN interfaces, routes and DNS configuration.    P2
D08    Proxy Detector    Inspect configured proxy settings and connectivity.    P2
D09    WebSocket Tester    Test WebSocket connectivity and stability.    P2
D10    Network Route Comparison    Compare connectivity and paths to multiple destinations.    P2
D11    UDP Diagnostics    Perform bounded, protocol-aware UDP connectivity tests.    P2
D12    Network Interface Inspector    Display Android network interfaces and their properties.    P1
4.2 DNS and IP Intelligence
ID    Feature    Description    Priority
DNS01    DNS Leak Analyzer    Identify unexpected DNS resolver usage.    P1
DNS02    DNS Response Benchmark    Compare resolver response times.    P1
DNS03    DNS Propagation Checker    Compare DNS answers across public resolvers.    P2
DNS04    DNSSEC Validator    Check DNSSEC validation for supported queries.    P2
DNS05    DNS Cache Inspector    Display available local DNS cache information.    P3
DNS06    Public IP Inspector    Display public IPv4/IPv6, ISP and ASN information.    P1
DNS07    IP Geolocation    Show approximate public IP geographic information.    P2
DNS08    IP Reputation Lookup    Query optional external IP/domain reputation providers.    P2
DNS09    Reverse DNS Explorer    Resolve hostnames for discovered addresses.    P1
DNS10    WHOIS History    Save and compare WHOIS lookup results.    P3
4.3 Advanced Network Discovery
ID    Feature    Description    Priority
N01    IPv6 Discovery    Discover authorized local IPv6 hosts and services.    P1
N02    Advanced mDNS Browser    Browse available local advertised services.    P1
N03    UPnP Device Explorer    Display discovered UPnP devices and service descriptions.    P1
N04    DHCP Inspector    Display DHCP server and available lease information.    P2
N05    ARP Table Viewer    Display IP-to-MAC mappings where privileges permit.    P1
N06    Duplicate IP Detector    Identify conflicting IP observations.    P1
N07    Network Change Detector    Identify changes in network configuration.    P1
N08    Device Discovery History    Track device appearance and disappearance.    P1
N09    Network Interface Comparison    Compare network interface configuration across sessions.    P2
N10    VLAN Information    Show VLAN information through supported router integrations.    P3
N11    Service Discovery Browser    Organize advertised local services by device and protocol.    P1
N12    Subnet Comparison    Compare discovery results from different authorized subnets.    P2
5. WI-FI ANALYSIS EXPANSION

The existing Wi-Fi Analyzer can become a more advanced diagnostic module.

ID    Feature    Description    Priority
W01    Channel Congestion Analysis    Visualize nearby access points and channel overlap.    P1
W02    BSSID Explorer    Show access points and their associated BSSIDs.    P1
W03    Access Point Comparison    Compare RSSI, frequency, channel and security.    P1
W04    Wi-Fi Walk Test    Record signal strength while moving between locations.    P1
W05    Signal History    Maintain historical RSSI measurements.    P1
W06    Roaming History    Track observed transitions between access points.    P2
W07    Wi-Fi Security Inspector    Display advertised Open, WEP, WPA2 and WPA3 security information.    P1
W08    Wi-Fi Generation Inspector    Display supported Wi-Fi generation and link information where available.    P2
W09    Channel Width Inspector    Show advertised channel width and frequency information.    P2
W10    Signal Stability Test    Analyze signal fluctuations over time.    P1
W11    Wi-Fi Environment Report    Generate a report of nearby access points and channel conditions.    P2
W12    Location-based Signal Mapping    Record manually tagged signal measurements across locations.    P3
6. SECURITY CENTER

A dedicated Security Center is recommended as an internal application section.

It should organize findings without replacing the existing Security Audit engine.

6.1 Network Exposure Auditor
Identify potentially exposed management interfaces.
Detect unnecessary services on discovered devices.
Identify insecure HTTP management interfaces.
Flag potentially risky open ports.
Track newly exposed services.
Identify unexpected changes between scans.
Provide plain-English explanations.
Provide remediation recommendations.
6.2 TLS Security Analyzer
Certificate expiry monitoring.
Expired certificate detection.
Self-signed certificate identification.
Hostname mismatch detection.
Certificate chain inspection.
TLS protocol information.
Cipher-suite reporting where supported.
Certificate issuer information.
Subject Alternative Names.
Certificate change history.
6.3 IoT Security Inspector
Identify smart TVs.
Identify network printers.
Identify cameras.
Identify NAS devices.
Identify smart-home hubs.
Identify Raspberry Pi and similar devices.
Detect unexpected IoT devices.
Inspect advertised services.
Track device changes.
Generate IoT inventory reports.
6.4 Rogue Device Detection
Identify previously unseen devices.
Detect changes in IP/MAC observations.
Track unknown devices.
Maintain trusted-device allowlists.
Notify when unknown devices appear.
Identify possible MAC randomization.
Maintain a device observation history.
6.5 Router Configuration Auditor

Where supported by authorized router integrations:

Identify accessible management interfaces.
Inspect router service exposure.
Check management transport security.
Review UPnP configuration.
Review available firmware information.
Display DHCP configuration.
Display DNS configuration.
Provide configuration hygiene recommendations.

Important: Network observations must not automatically be treated as confirmed vulnerabilities. Findings should include their supporting evidence and confidence.

7. NETWORK INTELLIGENCE

This is one of the most important proposed differentiating features.

Rather than presenting only raw scan output, NetLens should interpret available evidence.

7.1 Network Health Score

Proposed 0–100 indicator based on:

Gateway availability.
DNS reliability.
Internet connectivity.
Packet loss.
Latency stability.
Wi-Fi signal quality.
Unexpected network changes.

Show each contributing metric.

Do not present this as a definitive security rating.

7.2 Troubleshooting Assistant

Provide explanations for common problems.

Example observations:

Gateway responds normally, but internet connectivity is unavailable.
DNS resolution is failing.
Wi-Fi signal is weak.
Packet loss has increased.
A device has disappeared from recent discovery.
A service has stopped responding.
The default gateway has changed.
IPv4 works but IPv6 connectivity is unavailable.

Every recommendation should show:

What happened.
What evidence supports the diagnosis.
How confident the diagnosis is.
What the user can check.
Whether the problem is resolved.
7.3 Network Change Intelligence
Detect new devices.
Detect disappeared devices.
Detect newly observed ports.
Detect closed ports.
Detect hostname changes.
Detect vendor-identification changes.
Detect gateway changes.
Detect DNS configuration changes.
Detect Wi-Fi configuration changes.
Maintain a chronological history.
7.4 Device Activity Timeline

Each device should have a timeline containing:

First discovered.
Last discovered.
Online/offline transitions.
IP address changes.
MAC address observations.
Hostname changes.
Service changes.
Security findings.
User notes.
8. NETWORK PROFILES

A highly recommended feature.

Users should be able to save multiple networks independently.

Example profiles:

Home Wi-Fi.
Office.
Laboratory.
Guest Network.
Mobile Hotspot.
Test Network.

Each profile should maintain:

Network identity.
Gateway and subnet.
Device inventory.
Trusted devices.
Scan history.
Security findings.
Topology.
Custom scan presets.
Monitoring settings.
Historical performance.

Network identity should use multiple observations rather than SSID alone because different networks can share the same SSID.

Provide a manual profile selector when automatic identification is uncertain.

9. PERFORMANCE AND INTERNET MONITORING
Internet Health Monitor

Proposed dashboard information:

Internet availability.
Gateway availability.
DNS availability.
Average latency.
Packet loss.
Jitter.
Uptime percentage.
Recent outages.
Last successful check.
Performance History
Daily performance history.
Weekly performance history.
Latency graphs.
Packet loss graphs.
Jitter graphs.
Speed-test history.
Wi-Fi signal history.
Per-device Traffic Monitor

Possible implementations:

Own-device traffic statistics.
Android VPN-based own-device connection monitoring.
Root-based packet capture.
Router API integration for network-wide traffic statistics.
Optional external device agents.

Clearly distinguish own-device traffic from network-wide traffic.

Do not claim reliable per-device bandwidth measurement from an ordinary Android device without an appropriate measurement source.

10. ROUTER AND EXTERNAL INTEGRATIONS

Optional integrations can provide information unavailable to ordinary Android LAN discovery.

ID    Integration    Possible capabilities    Priority
I01    UniFi Controller    Clients, access points and network information    P2
I02    MikroTik RouterOS    DHCP leases, interfaces and traffic statistics    P2
I03    OpenWrt    Router and DHCP information    P2
I04    Pi-hole    DNS query and filtering statistics    P2
I05    AdGuard Home    DNS filtering statistics    P2
I06    Home Assistant    Smart-home device inventory    P3
I07    Synology DSM    NAS information and status    P3
I08    Tailscale    Tailnet device inventory and status    P3

Integration requirements:

Optional modules.
Read-only by default.
Secure credential storage.
Android Keystore-backed encryption.
Explicit connection configuration.
Connection testing.
Clear integration status.
No hard dependency on an external service.
11. NOTIFICATIONS AND AUTOMATION

Proposed configurable alerts:

Event    Notification
New device discovered    New device joined the network
Trusted device disappeared    Previously trusted device is offline
Risky service discovered    New security finding
Certificate expiring    Certificate expiration warning
Gateway unreachable    Gateway connectivity problem
Internet unavailable    Internet connection lost
DNS changed    DNS configuration changed
Packet loss increased    Network quality degraded
Device returned    Previously offline device is back
Network configuration changed    Network profile changed

Automation settings:

Enable/disable individual alert types.
Select notification severity.
Quiet hours.
Per-network monitoring preferences.
Scan interval.
Monitoring pause/resume.
Battery-conscious operation.
12. REPORTING AND EXPORT EXPANSION

In addition to the original JSON, CSV and PDF exports:

Report    Contents
Network Inventory    All discovered devices
Device Detail    Identity, services and history
Security Audit    Findings and recommendations
Network Health    Availability and performance
Wi-Fi Environment    Access points and channel observations
Scan Comparison    Differences between snapshots
Network Change Log    Device and configuration changes
Internet Performance    Speed, latency, jitter and packet loss
IoT Inventory    Identified smart-home devices

Additional functionality:

Date-range selection.
Selective report sections.
Export individual device reports.
Share through Android FileProvider.
Configurable data retention.
Export redaction of sensitive information.
Optional report password protection.
13. DEVICE DETAIL EXPANSION

Additional proposed device-detail functionality:

Device activity timeline.
Device health history.
Historical IP addresses.
Historical hostname observations.
Historical service observations.
Last successful ping.
First and last discovery.
Device relationship information.
User-defined tags.
Device grouping.
Custom room assignment.
Device notes and maintenance records.
Compare device against previous observations.

Potential device groups:

Networking.
Computers.
Phones and tablets.
Servers.
NAS.
Smart TVs.
Cameras.
Printers.
Smart-home devices.
Unknown.
14. TOPOLOGY EXPANSION

Keep the original gateway-centric map.

Potential additions:

IPv6 device nodes.
Device grouping.
Room-based grouping.
Custom device positions.
Device search from topology.
Risk indicators.
Newly discovered device highlighting.
Offline device history.
Router integration data.
Multiple network profiles.
Export topology as an image.
Export topology as PDF.

Do not imply that the map represents actual physical network connections unless the underlying data supports that relationship.

15. ARCHITECTURE IMPROVEMENTS

Recommended additions to the original package architecture.

text
com.netlens.scanner
│
├── core/
│   ├── diagnostics/
│   ├── monitoring/
│   ├── networkprofile/
│   ├── notification/
│   ├── integration/
│   ├── intelligence/
│   ├── history/
│   └── retention/
│
├── data/
│   ├── profile/
│   ├── monitoring/
│   ├── integration/
│   └── diagnostics/
│
├── domain/
│   ├── health/
│   ├── profile/
│   ├── devicehistory/
│   ├── networkchange/
│   └── troubleshooting/
│
├── service/
│   ├── InternetHealthService
│   ├── NetworkMonitorWorker
│   └── NotificationService
│
└── ui/
    ├── health/
    ├── security/
    ├── profiles/
    ├── history/
    ├── reports/
    └── integrations/

Additional technical requirements
Unified scan event model.
Centralized scan scheduler.
Cancellation support.
Per-network data isolation.
Explicit capability detection.
Explainable device classification.
Explainable security findings.
Structured logging.
Database migrations.
Error reporting.
Data retention management.
Background task monitoring.
Unit and integration testing.
No hardcoded production scan results.
No fake success states.
16. ANDROID PLATFORM CONSIDERATIONS

These requirements should be considered before implementing advanced features.

Wi-Fi scanning is subject to Android permission and scan-throttling restrictions.
Android 13+ Nearby Wi-Fi permissions must be handled correctly.
Location permission requirements depend on the specific Wi-Fi information being accessed.
VPN-based connection monitoring is limited to traffic routed through the app's VPN interface.
VPN monitoring can conflict with an existing VPN application.
WorkManager periodic jobs have a minimum interval of 15 minutes and are not exact timers.
Continuous monitoring should be opt-in and battery-conscious.
Stock Android cannot guarantee access to MAC addresses or every ARP entry.
Shizuku capabilities depend on the Android build and granted shell permissions.
Root-only capabilities must be hidden or disabled when unavailable.
Public IP intelligence and reputation lookups require internet connectivity and may disclose queried addresses to third parties.
App-specific storage and Storage Access Framework should be preferred over unrestricted storage access.
Native binaries must be compiled for compatible Android ABIs and Bionic.
A .so filename does not automatically make an executable Android-compatible.
Every scan should have bounded concurrency, timeout and cancellation behavior.
17. PROPOSED DEVELOPMENT ROADMAP

The original eight stages remain the baseline.

The following are proposed additional stages, subject to approval.

Stage    Proposed scope
9    IPv6 Discovery and Advanced Network Discovery
10    Internet Health Monitor and Performance History
11    Network Profiles and Device Activity Intelligence
12    Network Health Score and Troubleshooting Assistant
13    Security Center and IoT Security Inspector
14    Advanced Wi-Fi Diagnostics
15    Router API Integrations
16    Advanced Notifications and Automation
17    Advanced Reports and Historical Analytics
18    Final Optimization, Privacy and Reliability

These are planning stages, not a requirement to implement every feature.

18. FEATURE PRIORITY DEFINITIONS

P0 — Essential

Features required for the original MVP or fundamental application reliability.

P1 — High priority

Features that significantly improve practical usefulness.

P2 — Medium priority

Advanced functionality that adds meaningful value after the core application is stable.

P3 — Optional

Specialized features, integrations or experimental capabilities.

19. FEATURE DECISION CHECKLIST

Use this section to select features for future implementation.

Network diagnostics
Internet Health Monitor
Gateway Health Check
MTU Tester
HTTP Timing Analyzer
TCP Connection Tester
IPv4/IPv6 Connectivity Tester
VPN Diagnostics
Proxy Detector
WebSocket Tester
Network Route Comparison
UDP Diagnostics
Network Interface Inspector
DNS and IP intelligence
DNS Leak Analyzer
DNS Response Benchmark
DNS Propagation Checker
DNSSEC Validator
DNS Cache Inspector
Public IP Inspector
IP Geolocation
IP Reputation Lookup
Reverse DNS Explorer
WHOIS History
Discovery
IPv6 Discovery
Advanced mDNS Browser
UPnP Device Explorer
DHCP Inspector
ARP Table Viewer
Duplicate IP Detector
Network Change Detector
Device Discovery History
Network Interface Comparison
VLAN Information
Service Discovery Browser
Subnet Comparison
Wi-Fi
Channel Congestion Analysis
BSSID Explorer
Access Point Comparison
Wi-Fi Walk Test
Signal History
Roaming History
Wi-Fi Security Inspector
Wi-Fi Generation Inspector
Channel Width Inspector
Signal Stability Test
Wi-Fi Environment Report
Location-based Signal Mapping
Security
Network Exposure Auditor
TLS Security Analyzer
IoT Security Inspector
Rogue Device Detection
Router Configuration Auditor
Security Findings History
Security Remediation Guide
Network intelligence
Network Health Score
Troubleshooting Assistant
Network Change Intelligence
Device Activity Timeline
Network Profiles
Per-Device Traffic Monitor
Performance History
Network Availability Reports
Integrations
UniFi Controller
MikroTik RouterOS
OpenWrt
Pi-hole
AdGuard Home
Home Assistant
Synology DSM
Tailscale
Notifications and reporting
New Device Alerts
Device Disappearance Alerts
Security Alerts
Certificate Expiration Alerts
Internet Outage Alerts
DNS Change Alerts
Packet Loss Alerts
Scheduled Reports
Network Inventory PDF
Security Report PDF
Wi-Fi Environment Report
Data Retention Settings
20. FINAL RECOMMENDATIONS

My recommended additions, in order:

Network Profiles.
IPv6 Discovery.
Internet Health Monitor.
Device Activity Timeline.
Network Change Intelligence.
Advanced Wi-Fi Analyzer.
Network Health Score.
Troubleshooting Assistant.
Security Center.
IoT Security Inspector.
Router Integrations.
Advanced Notifications.

These additions would give NetLens a much broader identity than a conventional LAN scanner.

Implementation rules
Preserve the approved screenshot design.
Do not change the original navigation without approval.
Do not start implementing proposed features automatically.
Keep the original eight-stage roadmap intact.
Implement approved additions in separate stages.
Avoid duplicate functionality.
Keep optional integrations modular.
Never invent scan data or device identities.
Display the source and confidence of technical observations.
Maintain safe, authorized, read-only network diagnostics.
Run ./gradlew assembleDebug and ./gradlew testDebugUnitTest after each implementation stage.

This document is a feature-selection backlog. It does not authorize the coding agent to implement every listed feature. Only explicitly selected and approved features should enter the implementation roadmap.

END OF NETLENS FEATURE BACKLOG
