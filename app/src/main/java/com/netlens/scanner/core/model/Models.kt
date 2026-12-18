package com.netlens.scanner.core.model

import kotlinx.serialization.Serializable

enum class PrivilegeMode(val label: String) {
    STOCK("Stock"),
    SHIZUKU("Shizuku"),
    ROOT("Root")
}

enum class ThemeMode(val label: String) {
    SYSTEM("System"),
    DARK("Dark"),
    LIGHT("Light")
}

enum class DeviceCategory(val label: String) {
    ROUTER("Router / Gateway"),
    SERVER("Server / Linux"),
    NAS("NAS Storage"),
    COMPUTER("Computer / Laptop"),
    PHONE("Smartphone / Tablet"),
    CAMERA("IP Camera / NVR"),
    PRINTER("Printer"),
    TV("Smart TV / Media"),
    IOT("IoT / Smart Home"),
    UNKNOWN("Network Device")
}

enum class TrustLevel(val label: String) {
    TRUSTED("Trusted"),
    GUEST("Guest"),
    UNKNOWN("Unknown")
}

enum class PortState {
    OPEN, CLOSED, FILTERED
}

enum class QuickScanType(
    val title: String,
    val subtitle: String,
    val defaultNmapArgs: String
) {
    NORMAL("Normal Scan", "Fast sweep", "-T4 -F --open"),
    FULL("Full Scan", "Top 1000 + -sV", "-sV -T4 --open"),
    SECURITY_AUDIT("Security Audit", "Risky ports", "-sV -T4 -p 21,22,23,53,80,139,443,445,554,1900,3389,5000,5555,5900,8080,8443 --open"),
    SCRIPT_SCAN("Script Scan", "NSE presets", "-sV -T4 --script=http-title,ssl-cert,upnp-info,dns-service-discovery --open")
}

data class NetworkContext(
    val isConnected: Boolean = false,
    val isWifi: Boolean = false,
    val ssid: String = "Not Connected",
    val bssid: String? = null,
    val localIp: String = "0.0.0.0",
    val gatewayIp: String = "0.0.0.0",
    val prefixLength: Int = 24,
    val cidr: String = "0.0.0.0/24",
    val dnsServers: List<String> = emptyList(),
    val linkSpeedMbps: Int = 0,
    val frequencyMhz: Int = 0,
    val rssiDbm: Int = 0,
    val gatewayLatencyMs: Double? = null,
    val interfaceName: String = "wlan0",
    val locationPermissionMissing: Boolean = false
) {
    val frequencyBand: String
        get() = when {
            frequencyMhz in 2400..2500 -> "2.4 GHz"
            frequencyMhz in 5000..5900 -> "5 GHz"
            frequencyMhz >= 5925 -> "6 GHz"
            else -> "--"
        }
}

@Serializable
data class PortInfo(
    val port: Int,
    val protocol: String = "tcp",
    val state: PortState = PortState.OPEN,
    val serviceName: String = "",
    val versionBanner: String? = null,
    val tlsSummary: String? = null,
    val isRisky: Boolean = false,
    val riskReason: String? = null
) {
    val chipLabel: String
        get() = if (isRisky && serviceName.isNotBlank()) "$port ${serviceName.uppercase()}" else port.toString()
}

data class DiscoveredDevice(
    val id: Long = 0,
    val ipAddress: String,
    val macAddress: String? = null,
    val hostname: String? = null,
    val vendor: String? = null,
    val deviceType: DeviceCategory = DeviceCategory.UNKNOWN,
    val fingerprintEvidence: List<String> = emptyList(),
    val customName: String? = null,
    val trustLevel: TrustLevel = TrustLevel.UNKNOWN,
    val notes: String = "",
    val firstSeenAt: Long = System.currentTimeMillis(),
    val lastSeenAt: Long = System.currentTimeMillis(),
    val latencyMs: Double? = null,
    val isOnline: Boolean = true,
    val isNew: Boolean = false,
    val roomLabel: String = "",
    val ports: List<PortInfo> = emptyList()
) {
    val displayName: String
        get() = customName?.takeIf { it.isNotBlank() }
            ?: hostname?.takeIf { it.isNotBlank() }
            ?: vendor?.takeIf { it.isNotBlank() }
            ?: deviceType.label

    val hasRisks: Boolean
        get() = ports.any { it.isRisky }

    /**
     * Checks bit 1 (0x02) of the first MAC octet to detect locally administered / randomized MACs.
     */
    val isLocallyAdministeredMac: Boolean
        get() {
            val clean = macAddress?.replace(":", "")?.replace("-", "")?.trim() ?: return false
            if (clean.length < 2) return false
            val firstOctet = clean.substring(0, 2).toIntOrNull(16) ?: return false
            return (firstOctet and 0x02) != 0
        }
}

data class ScanProgress(
    val isScanning: Boolean = false,
    val scanTitle: String = "",
    val commandPreview: String = "",
    val progressFraction: Float = 0f,
    val hostsFound: Int = 0,
    val statusText: String = "",
    val apIsolationSuspected: Boolean = false
)

data class SecurityFinding(
    val deviceIp: String,
    val port: Int,
    val severity: String,
    val title: String,
    val remediation: String
)

data class SpeedTestState(
    val isRunning: Boolean = false,
    val phase: String = "Ready",
    val pingMs: Double = 0.0,
    val jitterMs: Double = 0.0,
    val downloadMbps: Double = 0.0,
    val uploadMbps: Double = 0.0,
    val error: String? = null,
    val rawOutput: String = ""
)

data class PingSample(
    val sequence: Int,
    val latencyMs: Double?,
    val timestamp: Long = System.currentTimeMillis()
)

data class TracerouteHop(
    val ttl: Int,
    val ip: String,
    val hostname: String? = null,
    val latencyMs: Double? = null
)

data class DnsRecordItem(
    val type: String,
    val name: String,
    val ttl: Long,
    val value: String
)

data class WifiNetworkItem(
    val ssid: String,
    val bssid: String,
    val rssiDbm: Int,
    val frequencyMhz: Int,
    val channel: Int,
    val capabilities: String,
    val securityType: String = "Unknown",
    val wifiStandardLabel: String = "",
    val channelWidthMhz: Int = 20
)

data class HttpSslResult(
    val url: String,
    val statusCode: Int,
    val responseTimeMs: Long,
    val headers: Map<String, String>,
    val pageTitle: String?,
    val tlsSubject: String?,
    val tlsIssuer: String?,
    val tlsNotAfter: String?,
    val tlsIsSelfSigned: Boolean = false,
    val error: String? = null,
    val dnsMs: Long = 0,
    val tcpMs: Long = 0,
    val tlsMs: Long = 0,
    val ttfbMs: Long = 0,
    val tlsProtocol: String? = null,
    val cipherSuite: String? = null,
    val sanList: List<String> = emptyList(),
    val daysUntilExpiry: Long? = null
)

data class SubnetCalculation(
    val cidr: String,
    val networkAddress: String,
    val broadcastAddress: String,
    val firstUsable: String,
    val lastUsable: String,
    val netmask: String,
    val wildcardMask: String,
    val usableHosts: Long
)

data class ScanDiffResult(
    val baselineLabel: String,
    val targetLabel: String,
    val addedIps: List<String>,
    val removedIps: List<String>,
    val unchangedCount: Int
)

data class HealthMetricBreakdown(
    val label: String,
    val score: Int,
    val maxScore: Int,
    val detail: String,
    val ok: Boolean
)

data class TroubleshootingItem(
    val title: String,
    val whatHappened: String,
    val evidence: String,
    val confidence: String,
    val checkSuggestion: String,
    val resolved: Boolean
)

data class NetworkHealthSnapshot(
    val score: Int,
    val gatewayOk: Boolean,
    val gatewayLatencyMs: Double?,
    val gatewayJitterMs: Double?,
    val packetLossPercent: Int,
    val dnsOk: Boolean,
    val dnsLatencyMs: Double?,
    val internetOk: Boolean,
    val internetLatencyMs: Double?,
    val ipv4Ok: Boolean,
    val ipv6Ok: Boolean,
    val rssiDbm: Int,
    val metrics: List<HealthMetricBreakdown>,
    val diagnostics: List<TroubleshootingItem>,
    val checkedAt: Long = System.currentTimeMillis()
)

data class SecurityAuditItem(
    val deviceId: Long,
    val deviceIp: String,
    val deviceName: String,
    val category: DeviceCategory,
    val port: Int?,
    val severity: String,
    val title: String,
    val explanation: String,
    val evidence: String,
    val confidence: String,
    val remediation: String
)

data class DnsBenchmarkResult(
    val providerName: String,
    val resolverIp: String,
    val latencyMs: Double?,
    val resolvedIp: String?,
    val success: Boolean
)

data class TcpTestResult(
    val host: String,
    val port: Int,
    val reachable: Boolean,
    val latencyMs: Double?,
    val banner: String?,
    val detail: String
)

data class PublicIpInfo(
    val ipv4: String?,
    val ipv6Reachable: Boolean,
    val isp: String?,
    val asn: String?,
    val city: String?,
    val country: String?,
    val error: String? = null
)

data class NetworkInterfaceItem(
    val name: String,
    val isUp: Boolean,
    val isLoopback: Boolean,
    val isVpn: Boolean,
    val mtu: Int,
    val ipv4Addresses: List<String>,
    val ipv6Addresses: List<String>,
    val macAddress: String?
)

data class DiscoveredServiceItem(
    val serviceName: String,
    val serviceType: String,
    val protocol: String,
    val hostIp: String,
    val port: Int,
    val details: String = ""
)
