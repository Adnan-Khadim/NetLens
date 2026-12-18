# NetLens — Android Network Scanner, Nmap Controller & Diagnostics Suite

[![Android CI](https://github.com/Adnan-Khadim/NetLens/actions/workflows/android-ci.yml/badge.svg)](https://github.com/Adnan-Khadim/NetLens/actions/workflows/android-ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Kotlin](https://img.shields.io/badge/Kotlin-2.4-7F52FF.svg)](https://kotlinlang.org/)
[![Min SDK](https://img.shields.io/badge/Min%20SDK-29%20(Android%2010%2B)-3DDC84.svg)](https://developer.android.com/about/versions/10)

**NetLens** is a Material Design 3 Android network scanner, topology mapper, Nmap controller, and diagnostics suite built with Kotlin and Jetpack Compose.

> **Responsible Use Notice:** NetLens is intended strictly for **authorized networks only**. It provides read-only discovery, service/version detection, and network hygiene auditing with safe default concurrency (`50` sockets, configurable up to `100`) and `/22` sweep bounds—no credential brute-forcing or exploitation payloads.

---

## Features

- **LAN Discovery & Inventory**: Hybrid subnet sweep, ARP/mDNS/SSDP harvesting, OUI vendor lookup, device classification, and persistent Room inventory.
- **Live Packet Capture & PCAP Analysis**: Non-root `VpnService` capture (with Smart Pause and optional Root `tcpdump` / Remote SSH), `Flows` / `Packets` / `By App` lenses, plain-English incoming/outgoing traffic & service labeling, TLS 1.3/ALPN/JA3 fingerprinting, DNS/TCP latency tracking, smart diagnostic filters & saved presets, live anomaly insights, packet bookmarking, filtered `.pcap` export, QA summaries, Auto-Stop safety rules, offline PCAP File Viewer, and Saved Analyses reports (`.md`/`.json`).
- **Port Scanning & Fingerprinting**: Concurrent TCP port scanning, banner grabbing, TLS certificate inspection, and risky-port highlighting.
- **Interactive Topology Map & Snapshot Diff**: Visual network topology canvas and historical snapshot comparison to track new or changed hosts.
- **Diagnostics & Tools**: Ping, Traceroute, DNS & WHOIS lookup, WAN Speed Test, Wi-Fi Analyzer, Wake-on-LAN, Subnet Calculator, and optional native Nmap / `iperf3` runner.
- **Network Health & Security Center**: Automated network health scoring, port/service hygiene findings, and network profile management.
- **Background Monitoring & Reporting**: WorkManager-backed background monitoring and CSV, JSON, and PDF report exports.

---

## Tech Stack

- **Language & UI**: Kotlin 2.x, Jetpack Compose, Flat Matte Material Design 3 (Light & Dark themes)
- **Architecture & DI**: Hilt, ViewModel, Navigation Compose, StateFlow / Coroutines
- **Persistence & Background**: Room, Jetpack DataStore (Preferences), WorkManager
- **Networking & Privileges**: OkHttp, dnsjava, Shizuku API / Root privilege integration

---

## Getting Started

1. Clone the repository:
   ```bash
   git clone https://github.com/Adnan-Khadim/NetLens.git
   ```
2. Open Android Studio -> **File -> Open** -> select the `NetLens` directory.
3. Let Gradle sync download dependencies automatically (**JDK 17+** required; **Gradle 9.6.0** configured in `gradle/wrapper/gradle-wrapper.properties`).
4. Connect a physical Android device (Android 10–15+) via USB or Wireless Debugging and press **Run**.

All core features—hybrid LAN discovery, live packet capture & PCAP analysis, TCP port scanning, banner/TLS grabbing, WAN Speed Test, Ping, Traceroute, DNS/WHOIS, Wi-Fi Analyzer, Wake-on-LAN, Subnet Calculator, OUI Lookup, Topology Map, Snapshot Diff, Saved Analyses, and CSV/JSON/PDF export—work **out of the box without any native binaries**.

---

## Optional: Adding Native `nmap` and `iperf3` Binaries

To enable native Nmap execution inside **Tools -> Nmap Runner** and LAN `iperf3` inside **Tools -> Speed Test**:

1. Create folder `app/src/main/jniLibs/arm64-v8a/`.
2. Drop your compiled `arm64-v8a` binaries renamed as:
   - `app/src/main/jniLibs/arm64-v8a/libnmap.so`
   - `app/src/main/jniLibs/arm64-v8a/libiperf3.so`
3. *(Optional)* Copy Nmap data files (`nmap-services`, `nmap-service-probes`, `scripts/`, `nselib/`) into `app/src/main/assets/nmap/`.
4. Rebuild the APK—NetLens auto-detects the binaries in Settings.

---

## Documentation & Governance

- [Product & Architecture Specification](NETLENS_SPEC.md)
- [Feature Backlog](NETLENS_FEATURE_BACKLOG.md)
- [Contributing Guidelines](CONTRIBUTING.md)
- [Security Policy](SECURITY.md)
- [License (MIT)](LICENSE)
