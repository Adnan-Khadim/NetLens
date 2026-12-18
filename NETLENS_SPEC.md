# NetLens — Full Product Scope & Build Specification (MVP to Full App)

> **Purpose:** Master technical and product specification for **NetLens**, a personal/private-group Android network scanner, Nmap controller, and diagnostics suite. This document is structured so you can drop it into an Android Studio project root and instruct an AI coding agent (such as Gemini in Android Studio) to implement the app cleanly stage by stage.

## 1. Project Identity & Core Constraints

* **App Name:** NetLens

* **Package ID:** `com.netlens.scanner`

* **Language & UI:** Kotlin 2.x, Jetpack Compose, Material Design 3

* **SDK Targets:** `minSdk = 26` (Android 8.0), `targetSdk = 34` (Android 14), `compileSdk = 35` (Android 15)

* **Distribution Model:** Sideloaded APK for personal and private group use only (not published to Google Play).

  * APK size is unrestricted (bundled `arm64-v8a` native binaries such as `nmap` and `iperf3` are allowed via `jniLibs` with `android:extractNativeLibs="true"`).

  * Doze/battery optimization whitelisting (`ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS`), unrestricted Foreground Services, and direct `/sdcard/NetLens/` exports are permitted.

* **Responsible Usage Guardrails:**

  * Show a one-time first-launch notice stating that NetLens is for authorized networks only.

  * Enforce safe default concurrency (`50` sockets, configurable up to `100`) and cap custom CIDR sweeps to `/22` (1,022 hosts) unless overridden in Settings.

  * Read-only discovery, version detection, and hygiene auditing only—no credential brute-forcing or exploitation payloads.

### Execution Rules for the Coding Agent (Gemini in Android Studio)

1. Implement **one stage at a time** in the exact order defined in Section 7.

2. Never leave `TODO` stubs or fake hardcoded scan data in production repositories once a stage's engine is built.

3. Keep all networking off the main thread (`Dispatchers.IO`) and stream live scan updates via Kotlin `Flow` / `StateFlow`.

4. After each stage, run `./gradlew assembleDebug` and `./gradlew testDebugUnitTest` to verify zero compile or test errors before moving to the next stage.

5. Strictly follow the flat Material 3 color tokens and layout rules in Section 2 (no neon glows, no gradients, no sci-fi radar rings).

## 2. Visual Design System (Flat Matte Material 3)

NetLens uses a restrained, human-crafted utility aesthetic inspired by Linear, Tailscale, and UniFi WiFiman. Both **Dark Mode** and **Light Mode** share the exact same layout, hairline border hierarchy, and **Sage Green + Warm Ochre/Bronze** accent palette.

### Color Tokens

| Role | Dark Mode Hex | Light Mode Hex | Usage | 
| ----- | ----- | ----- | ----- | 
| `Background` | `#111215` | `#F5F5F4` | App canvas background | 
| `SurfaceCard` | `#181A1F` | `#FFFFFF` | Flat cards, list containers, Quick Scan buttons | 
| `BorderHairline` | `#272A30` | `#E5E7EB` | `1.dp` borders on all cards and row dividers | 
| `TextPrimary` | `#F4F4F5` | `#18181B` | App title, IP addresses, primary values, titles | 
| `TextSecondary` | `#9CA3AF` | `#71717A` | Field labels, vendor subtitles, inactive nav icons | 
| `SageAccent` | `#4D8B68` | `#2F6B4B` | Connected SSID title, Connected subtitle, active nav text | 
| `SageContainer` | `#243A2E` | `#D8EAE0` | `Shizuku` / privilege pill fill, active bottom nav pill | 
| `StatusOnlineDot` | `#22C55E` | `#22C55E` | Solid `8.dp` online/connected status dot (no blur/glow) | 
| `OchreAccent` | `#D4A373` | `#A86B32` | Latency (`2.4 ms`), Signal (`-48 dBm`), host category icons | 
| `PortChipBg` | `#23262D` | `#F1F2F4` | Standard open-port chip background (`22`, `80`, `443`) | 
| `PortChipText` | `#D1D5DB` | `#3F3F46` | Standard open-port chip monospace text | 
| `RiskChipBg` | `#4A3319` | `#FEF3C7` | Risky port warning chip (`5555 ADB`, `23`, `21`, `554`) | 
| `RiskChipText` | `#F59E0B` | `#B45309` | Risky port warning chip monospace text | 
| `ErrorCritical` | `#EF4444` | `#DC2626` | Offline/unreachable errors, critical security flags | 

### Typography & Layout Rules

* **Fonts:** System `SansSerif` (Roboto/Inter) for UI labels; `FontFamily.Monospace` with tabular numerals for all IP addresses, CIDR masks, MAC addresses, port chips, latency (`ms`), and signal (`dBm`).

* **Card Styling:** `RoundedCornerShape(12.dp)` for cards and Quick Scan buttons, `1.dp` `BorderStroke(1.dp, BorderHairline)`, `0.dp` elevation (strictly flat—no drop shadows, no gradients, no neon glow).

* **Bottom Navigation Bar:** Standard Material 3 `NavigationBar` with **4 tabs**:

  1. `Dashboard`

  2. `Devices`

  3. `Topology`

  4. `Tools`

* **Adaptive Support:** Use `NavigationBar` on phones and `NavigationRail` on tablets/foldables (`WindowWidthSizeClass.Medium` / `Expanded`).

## 3. Navigation & Complete Screen Specifications

### Tab 1: Dashboard (`DashboardScreen`)

1. **Top App Bar:**

   * Left: Bold `NetLens` title.

   * Right: Tappable privilege status pill (`Stock` / `Shizuku` / `Root` in `SageContainer` with green dot when elevated) + Settings gear icon.

2. **Current Network Card:**

   * Top row: Green dot + SSID (`Home_5G` in `SageAccent`) + `Connected` subtitle (or `Wi-Fi Disconnected` / `AP Isolation Detected` banner).

   * 2x2 metric grid:

     * `Gateway` (`192.168.1.1`) | `Subnet` (`/24`)

     * `Latency` (`2.4 ms` in `OchreAccent`) | `Signal` (`-48 dBm` in `OchreAccent`)

   * Tap card to expand extra telemetry (Local IPv4/IPv6, DNS servers, Link Speed Mbps, Frequency GHz, Public IP).

3. **Quick Scans Section (2x2 Grid of Prewritten Command Buttons):**

   * **Normal Scan** (`Fast sweep`): Hybrid LAN discovery + Top 25 TCP ports (`nmap -T4 -F` or Kotlin fallback).

   * **Full Scan** (`Top 1000 + -sV`): Top 1,000 TCP ports + service version detection (`nmap -sV -T4 --open`).

   * **Security Audit** (`Risky ports`): Probes risky services (`21, 22, 23, 80, 443, 445, 554, 1900, 3389, 5555, 5900, 8080`) + banner/TLS hygiene audit.

   * **Script Scan** (`NSE presets`): Deep discovery scripts (`http-title`, `ssl-cert`, `smb-os-discovery`, `upnp-info`, `dns-service-discovery`).

   * While a scan is running, display a slim inline progress bar below the 2x2 grid with live host count, active command preview, and a `Stop` button.

4. **Discovered Hosts Card:**

   * Header: `Discovered Hosts (N)` + `See all` link (navigates to `Devices` tab).

   * Single flat card with `1.dp` horizontal dividers between rows.

   * Each row displays:

     * Left: Warm ochre monochrome device-type icon (Router, Server, Phone, Laptop, NAS, Raspberry Pi/IoT, Printer, Camera, TV).

     * Middle: Monospace IP (`192.168.1.1`) + vendor/name subtitle (`TP-Link Router`).

     * Right: Top-aligned latency (`1.8 ms`), bottom-aligned flat monospace port chips (`22`, `80`, `443`, or amber `5555 ADB` for risky ports).

### Tab 2: Devices (`DevicesScreen` & `DeviceDetailScreen`)

* **Devices List:**

  * Search bar (filters by IP, hostname, MAC, vendor, custom label, or open port number).

  * Filter chips: `All`, `Online`, `Offline`, `New`, `Risks`, `Trusted`.

  * Top action button: **Compare Scans (Diff)** — opens a modal/screen to diff any two saved scan snapshots for the current network (shows Added Devices, Disappeared Devices, Newly Opened/Closed Ports).

* **Device Detail Screen (`DeviceDetailScreen`):**

  * Header: Device icon, editable custom name/room label, Trust Tag selector (`Trusted`, `Guest`, `Unknown`), Online/Offline badge.

  * Identity Card: IPv4, IPv6 (if discovered), MAC address (when available via Root/Shizuku/SNMP/UPnP), OUI Vendor, Hostname (mDNS/rDNS/NetBIOS), Estimated Device Type + **Explainable Evidence** (e.g., *"Matched mDNS `_ipp._tcp` + Port 9100 + HTTP banner"*).

  * Action Bar: `Port Scan`, `Nmap -sV`, `Ping`, `Wake-on-LAN`, `Open Web UI` (if port 80/443/8080 open).

  * Open Ports & Services List: Port number, protocol, state (`Open` / `Closed` / `Filtered`), service name, grabbed banner/HTTP `<title>`, and expandable TLS certificate summary (CN, Issuer, Expiry).

  * Security Findings Card: Plain-English warnings and remediation steps if risky ports or expired certs are detected.

  * Timeline & Notes: First Seen timestamp, Last Seen timestamp, Availability history, and user notes field.

### Tab 3: Topology (`TopologyScreen`)

* Full-screen interactive Jetpack Compose `Canvas` supporting pinch-to-zoom, drag-to-pan, and tap-to-select.

* Renders a clean, flat **gateway-centric hub-and-spoke map** (Internet -> Router/Gateway -> Discovered Devices).

* When >12 devices are present, automatically clusters devices by category (Phones, Computers, Servers/NAS, Smart Home/IoT, Cameras/Printers) with expandable cluster nodes to prevent overlap.

* Color-coded flat node rings: Sage Green (Online), Ochre (New), Muted Gray (Offline), Red/Amber (Risk Flagged).

* Tapping any node opens a compact bottom sheet with IP, vendor, open ports, and a `View Details` button.

### Tab 4: Tools (`ToolsScreen`)

A clean 2-column flat card grid of active network utilities:

 1. **Speed Test (`SpeedTestScreen`):**

    * **Internet (WAN) Mode:** Pure Kotlin HTTPS download/upload throughput + ping/jitter measurement against public endpoints (`speed.cloudflare.com/__down` & `__up`) with live Mbps gauge and history list.

    * **LAN (`iperf3`) Mode:** Runs bundled `libiperf3.so` in client mode against a user-entered LAN server IP/port to measure raw local Wi-Fi throughput.

 2. **Nmap Command Runner (`NmapRunnerScreen`):**

    * Target input (auto-filled with current subnet or selected IP).

    * Categorized prewritten presets: *Host Discovery*, *Quick Top 100*, *Full Port + Version (`-sV`)*, *OS Detection (`-O`, Root)*, *UDP Top 50 (`-sU`, Root)*, *SMB/Windows Info*, *HTTP/TLS Audit*, *IoT/Camera Sweep*.

    * Editable command-line field + `Save as Custom Preset` button.

    * Split toggle between **Parsed Results** (structured host/port cards) and **Raw Console Output** (monospace scrollable log with Copy/Export).

 3. **Ping & Latency Monitor (`PingScreen`):** Continuous `/system/bin/ping` (with TCP connect fallback), live Vico latency chart, min/avg/max/jitter, and packet loss %.

 4. **Visual Traceroute (`TracerouteScreen`):** TTL-incrementing ping (`-t 1..30`) showing hop number, IP, hostname, latency, and optional GeoIP/ISP lookup for public hops.

 5. **DNS & WHOIS Lookup (`DnsLookupScreen`):** Uses `dnsjava` to query `A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`, `PTR` records against System DNS, `1.1.1.1`, `8.8.8.8`, or custom resolver, plus raw WHOIS TCP port 43 query.

 6. **Wi-Fi Signal & Channel Analyzer (`WifiAnalyzerScreen`):** Uses `WifiManager.getScanResults()` to render 2.4 GHz / 5 GHz / 6 GHz channel congestion curves (Vico), live RSSI dBm walk-test meter, and AP security protocol badges (Open/WEP/WPA2/WPA3).

 7. **Wake-on-LAN (`WolScreen`):** Saved MAC targets list + manual MAC/broadcast input sending UDP Magic Packets to port 9.

 8. **HTTP & SSL Inspector (`HttpSslScreen`):** Fetches HTTP status, redirect chain, response headers (`Server`, `X-Powered-By`, security headers), and full TLS certificate details (Subject CN, SANs, Issuer, Valid From/To, Self-Signed/Expired status).

 9. **Subnet / CIDR Calculator (`SubnetCalcScreen`):** Instant offline IPv4 calculator (Network address, Broadcast, First/Last usable IP, Netmask, Wildcard mask, Host count).

10. **Offline MAC Vendor Lookup (`OuiLookupScreen`):** Searches bundled compressed IEEE OUI database offline.

11. **Local Connection Monitor (`PacketMonitorScreen`):**

    * Non-Root mode: Lightweight Android `VpnService` inspecting this device's active outbound TCP/UDP/DNS destinations.

    * Root mode: Runs bundled `libtcpdump.so` on `wlan0` with optional BPF filter and saves `.pcap` to `/sdcard/NetLens/captures/`.

### Settings & History (`SettingsScreen`)

* **Appearance:** Light / Dark / Follow System.

* **Privilege & Engines:** View detected privilege (`Root` / `Shizuku` / `Stock`), test Shizuku permission, verify bundled `nmap` / `iperf3` / `tcpdump` binary versions.

* **Scan Defaults:** Default timeout (ms), max socket concurrency (`20–100`), custom CIDR limit toggle.

* **Monitoring & Battery:** Request Doze battery whitelist, configure periodic WorkManager scan interval (`15m`, `30m`, `1h`, `Off`), toggle opt-in **Live Watch Foreground Service** for real-time join/leave notifications.

* **Data & Export:** Export latest or selected scan as **JSON**, **CSV**, or **PDF** (saved to `/sdcard/NetLens/exports/` and shareable via `FileProvider`), plus `Clear All Scan History`.

## 4. Core Engines & Technical Architecture

### Clean Layered Package Structure

```
com.netlens.scanner
├── NetLensApp.kt                    # @HiltAndroidApp, WorkManager config
├── MainActivity.kt                  # Single Activity, edge-to-edge, NavHost
├── core/
│   ├── model/                       # Pure Kotlin domain models
│   ├── privilege/                   # PrivilegeManager, RootExecutor, ShizukuExecutor
│   ├── network/
│   │   ├── NetworkInfoProvider.kt   # ConnectivityManager, LinkProperties, WifiManager
│   │   ├── DiscoveryEngine.kt       # Orchestrates all discovery modules
│   │   ├── SubnetSweepScanner.kt    # Bounded coroutine ICMP + TCP-RST sweep
│   │   ├── MdnsScanner.kt           # NsdManager + raw UDP 5353 TXT parser
│   │   ├── SsdpScanner.kt           # UDP 1900 M-SEARCH + XML + UPnP IGD parser
│   │   ├── NetBiosScanner.kt        # UDP 137 NetBIOS-NS
│   │   ├── WsDiscoveryScanner.kt    # UDP 3702 ONVIF / WSD camera & Windows discovery
│   │   ├── SnmpScanner.kt           # UDP 161 sysDescr + ipNetToMediaPhysAddress (ARP)
│   │   ├── PortScanner.kt           # Pure Kotlin bounded TCP connect scanner
│   │   ├── BannerGrabber.kt         # HTTP title/headers, SSH banner, TLS cert extractor
│   │   ├── NmapExecutor.kt          # Executes jniLibs/libnmap.so + parses -oX XML
│   │   ├── SpeedTestEngine.kt       # WAN HTTP speed test + iperf3 runner
│   │   └── DiagnosticsEngine.kt     # Ping, Traceroute, DNS, WHOIS, WoL, HTTP/SSL
│   ├── fingerprint/
│   │   ├── DeviceClassifier.kt      # Explainable multi-signal rule engine
│   │   ├── OuiRepository.kt         # Offline IEEE OUI lookup from compressed asset
│   │   └── SecurityAuditEngine.kt   # Risky ports, weak services, TLS checks
│   ├── database/                    # Room DB, Entities, DAOs
│   ├── datastore/                   # Preferences DataStore
│   └── export/                      # JsonExporter, CsvExporter, PdfReportExporter
├── data/                            # Repositories unifying Engines + Room
├── domain/                          # UseCases (RunScan, DiffScans, RunSecurityAudit)
├── service/                         # NetworkMonitorWorker, LiveWatchService, LocalVpnMonitor
└── ui/
    ├── theme/                       # Color.kt, Type.kt, Theme.kt
    ├── navigation/                  # Screen routes, BottomNavBar, AdaptiveScaffold
    ├── components/                  # FlatCard, PortChip, StatusBadge, HostRow
    ├── dashboard/
    ├── devices/
    ├── topology/
    ├── tools/                       # Grid + sub-screens for all 11 tools
    └── settings/

```

### Three-Tier Privilege Engine (`PrivilegeManager`)

| Mode | Detection Method | Capabilities Unlocked | 
| ----- | ----- | ----- | 
| `STOCK` | Default fallback | Pure-Kotlin hybrid discovery (mDNS, SSDP XML, NetBIOS, WS-Discovery, SNMP, ICMP/TCP-RST), Nmap `-sT -sV -sC`, WAN & `iperf3` speed test, `VpnService` own-device monitor | 
| `SHIZUKU` | Shizuku Binder API (`Shizuku.checkSelfPermission()`) | Everything in `STOCK` + `ip neigh` ARP reading (on supported Android builds) + `dumpsys wifi` / `dumpsys connectivity` via UID 2000 `shell` | 
| `ROOT` | `su -c id` returns `uid=0` | Everything in `SHIZUKU` + full Nmap raw-socket mode (`-sS` SYN, `-sU` UDP, `-O` OS detect, `-PR` ARP ping), guaranteed `ip neigh` MACs, `tcpdump` on `wlan0` | 

### Native Binary Packaging Strategy (`nmap`, `iperf3`, `tcpdump`)

* Place pre-compiled `arm64-v8a` (and optional `armeabi-v7a`) ELF binaries in `app/src/main/jniLibs/arm64-v8a/` named `libnmap.so`, `libiperf3.so`, and `libtcpdump.so`.

* Set `android:extractNativeLibs="true"` in `AndroidManifest.xml` and `packaging { jniLibs { useLegacyPackaging = true } }` in `app/build.gradle.kts` so Android extracts them into `context.applicationInfo.nativeLibraryDir` with execute permissions (`+x`).

* Place Nmap's supporting files (`nmap-services`, `nmap-service-probes`, `nmap-os-db`, `nmap-mac-prefixes`, `scripts/`, `nselib/`) in `app/src/main/assets/nmap/` and extract them once on first launch into `context.filesDir/nmap/`, passing `--datadir <filesDir>/nmap` to Nmap.

* **Graceful Fallback:** If `libnmap.so` is not present in `nativeLibraryDir` during early development, `NmapExecutor` reports `NmapBinaryStatus.MISSING` in Settings and all Quick Scans automatically fall back to the pure-Kotlin `DiscoveryEngine` + `PortScanner` so the app remains 100% functional immediately.

## 5. Room Database Schema & Permissions

### Core Room Entities

* `NetworkEntity`: `id`, `ssid`, `bssid`, `gatewayIp`, `cidr`, `lastScannedAt`

* `ScanSessionEntity`: `id`, `networkId`, `profileName`, `commandUsed`, `startedAt`, `completedAt`, `hostCount`, `riskCount`

* `DeviceEntity`: `id`, `networkId`, `ipAddress`, `macAddress`, `hostname`, `vendor`, `deviceType`, `fingerprintEvidenceJson`, `customName`, `trustLevel`, `notes`, `firstSeenAt`, `lastSeenAt`, `lastLatencyMs`, `isOnline`

* `DevicePortEntity`: `id`, `scanSessionId`, `deviceId`, `port`, `protocol`, `state`, `serviceName`, `versionBanner`, `tlsSummary`, `isRisky`, `riskReason`

* `CustomCommandEntity`: `id`, `name`, `subtitle`, `nmapArgs`, `requiresRoot`, `isPinnedToDashboard`

* `WolTargetEntity`: `id`, `name`, `macAddress`, `broadcastIp`, `port`

* `SpeedTestResultEntity`: `id`, `timestamp`, `mode` (`WAN`/`LAN`), `serverLabel`, `downloadMbps`, `uploadMbps`, `pingMs`, `jitterMs`

### Required Android Permissions (`AndroidManifest.xml`)

* `INTERNET`, `ACCESS_NETWORK_STATE`, `ACCESS_WIFI_STATE`, `CHANGE_WIFI_STATE`, `CHANGE_WIFI_MULTICAST_STATE`

* `ACCESS_FINE_LOCATION`, `ACCESS_COARSE_LOCATION` (runtime, optional—needed only for Wi-Fi SSID & Channel Analyzer)

* `NEARBY_WIFI_DEVICES` (Android 13+)

* `POST_NOTIFICATIONS` (Android 13+, for monitoring alerts)

* `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_DATA_SYNC`, `WAKE_LOCK`

* `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` (for Doze whitelisting)

* `MANAGE_EXTERNAL_STORAGE` (optional, for direct `/sdcard/NetLens/` export; fallback to `MediaStore` / `FileProvider`)

## 6. Gradle Dependencies (`libs.versions.toml`)

Keep dependencies lean and actively maintained:

* **Core & UI:** `androidx.core:core-ktx`, `androidx.lifecycle:lifecycle-runtime-compose`, `androidx.activity:activity-compose`, Compose BOM (Material 3, `material-icons-extended`, `ui-tooling`), `androidx.navigation:navigation-compose`, `androidx.compose.material3:material3-window-size-class`

* **DI & Persistence:** `com.google.dagger:hilt-android` + KSP compiler, `androidx.hilt:hilt-navigation-compose`, `androidx.hilt:hilt-work`, `androidx.room:room-runtime` + `room-ktx` + KSP compiler, `androidx.datastore:datastore-preferences`

* **Background & Serialization:** `androidx.work:work-runtime-ktx`, `org.jetbrains.kotlinx:kotlinx-coroutines-android`, `org.jetbrains.kotlinx:kotlinx-serialization-json`

* **Networking & Charts:**

  * `dnsjava:dnsjava` (full DNS record queries)

  * `com.patrykandpatrick.vico:compose-m3` (Compose-native charts for Ping latency, Speed Test, and Wi-Fi channels)

  * `dev.rikka.shizuku:api` + `dev.rikka.shizuku:provider` (Shizuku Wireless ADB privilege bridge)

  * `com.squareup.okhttp3:okhttp` (SSDP XML fetching, WAN speed test streaming, HTTP/SSL inspection)

## 7. Staged Build Roadmap (MVP to Full App)

### Stage 1: MVP Foundation, Theme & Navigation Shell

* **Goal:** Compilable app skeleton with exact Light/Dark design tokens, Room DB, Hilt, DataStore, and 4-tab navigation.

* **Deliverables:** Gradle setup (`libs.versions.toml`, `build.gradle.kts`, `AndroidManifest.xml`), `Color.kt`/`Theme.kt`/`Type.kt`, `NetLensDatabase` + all entities/DAOs, `SettingsDataStore`, `MainActivity` + 4-tab `NavigationBar` (`Dashboard`, `Devices`, `Topology`, `Tools`), first-launch responsible-use dialog.

* **Verify:** `./gradlew assembleDebug` passes; app launches on device/emulator in both Light and Dark modes with all 4 tabs and Settings reachable.

### Stage 2: Live Network Context & Privilege Detection

* **Goal:** Populate the Dashboard's Current Network card and Privilege badge with real live Android telemetry.

* **Deliverables:** `NetworkInfoProvider` (`ConnectivityManager.NetworkCallback`, `LinkProperties`, `WifiManager`), `PrivilegeManager` (`Root` / `Shizuku` / `Stock` detection), runtime permission handler (graceful degradation if Location is denied), live gateway ping latency ticker, `DashboardViewModel` + styled `DashboardScreen` matching the approved UI.

* **Verify:** Toggle Wi-Fi on/off and switch 2.4/5 GHz networks on a real phone; verify SSID, gateway, CIDR, RSSI, latency, and privilege pill update live.

### Stage 3: MVP Hybrid LAN Discovery & Pure-Kotlin Port Scanner

* **Goal:** Make all 4 Dashboard Quick Scan buttons (`Normal Scan`, `Full Scan`, `Security Audit`, `Script Scan`) and the `Devices` tab genuinely discover LAN devices and open ports in real time.

* **Deliverables:** `SubnetSweepScanner` (bounded `Semaphore(50)` ICMP + TCP-RST probe), `MdnsScanner`, `SsdpScanner`, `NetBiosScanner`, `PortScanner` (Open/Closed/Filtered), `BannerGrabber` (HTTP `<title>`, SSH, TLS certs), `DiscoveryEngine` streaming `Flow` into Room + UI, `DevicesScreen` with search/filters.

* **Verify:** Run `Normal Scan` on a home Wi-Fi `/24` subnet; verify scan completes in <12 seconds, populates `Discovered Hosts` with accurate latencies and port chips, and persists to Room.

### Stage 4: Bundled Nmap Engine & Nmap Command Runner

* **Goal:** Integrate real native `nmap` execution with live XML streaming and a full preset/custom command runner inside `Tools`.

* **Deliverables:** `NmapAssetExtractor` (extracts `assets/nmap/` once), `NmapExecutor` (routes through `Stock`, `Shizuku`, or `Root` `su`), `NmapXmlParser` (SAX/XmlPullParser mapping `-oX -` directly into `DeviceEntity` + `DevicePortEntity`), prewritten preset seed data, `NmapRunnerScreen` (parsed + raw console tabs, save custom preset).

* **Verify:** Test with bundled `libnmap.so` (and verify clean fallback when absent); confirm `-sV` version strings populate host cards.

### Stage 5: Deep Protocol Harvesters, Explainable Fingerprinting & Security Audit

* **Goal:** Turn raw IPs/ports into rich, human-readable device profiles with transparent classification and security findings.

* **Deliverables:** `WsDiscoveryScanner` (ONVIF cameras/WSD), `SnmpScanner` (router ARP table MAC extraction + `sysDescr`), `SsdpScanner` XML + UPnP IGD WAN/NAT parser, `OuiRepository` (bundled compressed IEEE OUI CSV), `DeviceClassifier` (category + explainable evidence list), `SecurityAuditEngine` (risky port/cert rules), complete `DeviceDetailScreen` (custom names, trust tags, notes, Wake-on-LAN trigger).

* **Verify:** Unit tests covering 25+ device signatures and security rules; verify `DeviceDetailScreen` displays banners, TLS info, and risk explanations.

### Stage 6: Tools Suite — Speed Test & Full Diagnostics

* **Goal:** Complete all utilities inside the `Tools` tab.

* **Deliverables:** `SpeedTestEngine` + `SpeedTestScreen` (WAN HTTPS throughput + LAN `iperf3` runner), `PingScreen` (Vico live chart), `TracerouteScreen`, `DnsLookupScreen` (`dnsjava` + WHOIS), `WifiAnalyzerScreen` (2.4/5/6 GHz Vico channel chart + RSSI meter), `WolScreen`, `HttpSslScreen`, `SubnetCalcScreen`, `OuiLookupScreen`.

* **Verify:** Run WAN speed test, ping `1.1.1.1`, traceroute, DNS MX lookup, and Wi-Fi scan on a physical Android device.

### Stage 7: Interactive Topology Map, Snapshot Diffing & Monitoring

* **Goal:** Complete the `Topology` tab, historical change tracking, and background monitoring.

* **Deliverables:** `TopologyScreen` (Compose `Canvas` zoom/pan hub-and-spoke map with automatic category clustering for >12 hosts + node detail sheet), `ScanDiffUseCase` + `ScanDiffScreen` (before/after device & port delta viewer), `NetworkMonitorWorker` (WorkManager periodic checks), `LiveWatchService` (opt-in Foreground Service with join/leave notifications), Doze whitelist flow in Settings.

* **Verify:** Connect/disconnect a test device between two scans and confirm diffing and alert notification fire accurately; test pan/zoom with 30+ mock devices.

### Stage 8: Exports, Connection Monitor & Final Hardening

* **Goal:** Add reporting, packet/connection inspection, tablet polish, and release build hardening.

* **Deliverables:** `JsonExporter`, `CsvExporter`, `PdfReportExporter` (`PdfDocument` + `FileProvider` share + `/sdcard/NetLens/`), `PacketMonitorScreen` (`VpnService` own-device connection monitor + Root `tcpdump` PCAP capture), tablet `NavigationRail` polish, ProGuard/R8 rules (`proguard-rules.pro`), final end-to-end QA across Android 10–15.

* **Verify:** `./gradlew assembleRelease` succeeds; exported PDF/CSV/JSON open cleanly; zero crashes on Wi-Fi drop, VPN active, or AP-isolated networks.

## 8. Starter Prompt for Gemini in Android Studio Terminal

Save this file as `NETLENS_SPEC.md` in your Android Studio project root, then paste this prompt into Gemini in Android Studio:

```
Read NETLENS_SPEC.md in the project root completely. We are building NetLens stage by stage.
Start with Stage 1 (MVP Foundation, Theme & Navigation Shell) only.
Create all required Gradle files, AndroidManifest.xml, Material 3 Light/Dark theme tokens matching Section 2 exactly, Room database entities and DAOs, Hilt setup, SettingsDataStore, and the 4-tab Compose navigation shell (Dashboard, Devices, Topology, Tools) plus the Settings screen and first-launch responsible-use notice.
After writing the files, run ./gradlew assembleDebug to confirm it compiles cleanly, then report what was built and wait for my approval before starting Stage 2.

```