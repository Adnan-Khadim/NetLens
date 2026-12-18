package com.netlens.scanner.core.intelligence

import com.netlens.scanner.core.model.HealthMetricBreakdown
import com.netlens.scanner.core.model.NetworkHealthSnapshot
import com.netlens.scanner.core.model.TroubleshootingItem
import com.netlens.scanner.core.network.NetworkInfoProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.Locale
import javax.inject.Inject
import javax.inject.Singleton
import kotlin.math.abs

@Singleton
class NetworkHealthEngine @Inject constructor(
    private val networkInfoProvider: NetworkInfoProvider,
    private val okHttpClient: OkHttpClient
) {
    suspend fun runHealthCheck(): NetworkHealthSnapshot = withContext(Dispatchers.IO) {
        val net = networkInfoProvider.getCurrentNetworkContext()

        // 1. Gateway ping sweep (4 probes)
        val gwSamples = mutableListOf<Double>()
        if (net.isConnected && net.gatewayIp != "0.0.0.0") {
            repeat(4) {
                networkInfoProvider.measureGatewayLatency(net.gatewayIp)?.let { gwSamples.add(it) }
            }
        }
        val gwOk = gwSamples.isNotEmpty()
        val gwLatency = if (gwOk) gwSamples.average() else null
        val gwJitter = if (gwSamples.size > 1) gwSamples.zipWithNext { a, b -> abs(b - a) }.average() else 0.0
        val packetLoss = if (!net.isConnected || net.gatewayIp == "0.0.0.0") 100 else ((4 - gwSamples.size) * 25)

        // 2. DNS resolution timing
        val dnsStart = System.nanoTime()
        val dnsOk = runCatching {
            InetAddress.getByName("cloudflare.com")
        }.isSuccess || runCatching {
            InetAddress.getByName("google.com")
        }.isSuccess
        val dnsMs = if (dnsOk) (System.nanoTime() - dnsStart) / 1_000_000.0 else null

        // 3. Internet IPv4 HTTP reachability
        val inetStart = System.nanoTime()
        val internetOk = runCatching {
            val req = Request.Builder()
                .url("https://connectivitycheck.gstatic.com/generate_204")
                .head()
                .build()
            okHttpClient.newCall(req).execute().use { it.isSuccessful || it.code in 200..399 }
        }.getOrDefault(false)
        val inetMs = if (internetOk) (System.nanoTime() - inetStart) / 1_000_000.0 else null

        // 4. IPv6 reachability
        val ipv6Ok = runCatching {
            Socket().use { socket ->
                socket.connect(InetSocketAddress("2606:4700:4700::1111", 443), 1200)
                true
            }
        }.getOrDefault(false)

        val metrics = computeMetricBreakdown(
            isConnected = net.isConnected,
            isWifi = net.isWifi,
            gatewayOk = gwOk,
            gatewayLatencyMs = gwLatency,
            packetLossPercent = packetLoss,
            dnsOk = dnsOk,
            dnsLatencyMs = dnsMs,
            internetOk = internetOk,
            internetLatencyMs = inetMs,
            rssiDbm = net.rssiDbm
        )
        val score = computeScore(metrics)
        val diagnostics = buildDiagnostics(
            isConnected = net.isConnected,
            isWifi = net.isWifi,
            gatewayIp = net.gatewayIp,
            gatewayOk = gwOk,
            gatewayLatencyMs = gwLatency,
            packetLossPercent = packetLoss,
            dnsOk = dnsOk,
            dnsLatencyMs = dnsMs,
            internetOk = internetOk,
            ipv6Ok = ipv6Ok,
            rssiDbm = net.rssiDbm
        )

        NetworkHealthSnapshot(
            score = score,
            gatewayOk = gwOk,
            gatewayLatencyMs = gwLatency,
            gatewayJitterMs = gwJitter,
            packetLossPercent = packetLoss,
            dnsOk = dnsOk,
            dnsLatencyMs = dnsMs,
            internetOk = internetOk,
            internetLatencyMs = inetMs,
            ipv4Ok = internetOk,
            ipv6Ok = ipv6Ok,
            rssiDbm = net.rssiDbm,
            metrics = metrics,
            diagnostics = diagnostics
        )
    }

    companion object {
        fun computeMetricBreakdown(
            isConnected: Boolean,
            isWifi: Boolean,
            gatewayOk: Boolean,
            gatewayLatencyMs: Double?,
            packetLossPercent: Int,
            dnsOk: Boolean,
            dnsLatencyMs: Double?,
            internetOk: Boolean,
            internetLatencyMs: Double?,
            rssiDbm: Int
        ): List<HealthMetricBreakdown> {
            val gwScore = when {
                !isConnected || !gatewayOk -> 0
                (gatewayLatencyMs ?: 999.0) <= 25.0 -> 25
                (gatewayLatencyMs ?: 999.0) <= 75.0 -> 20
                else -> 14
            }
            val dnsScore = when {
                !dnsOk -> 0
                (dnsLatencyMs ?: 999.0) <= 80.0 -> 20
                (dnsLatencyMs ?: 999.0) <= 200.0 -> 15
                else -> 10
            }
            val inetScore = when {
                !internetOk -> 0
                (internetLatencyMs ?: 999.0) <= 350.0 -> 25
                else -> 18
            }
            val stabilityScore = when {
                !gatewayOk -> 0
                packetLossPercent == 0 -> 15
                packetLossPercent <= 25 -> 9
                else -> 3
            }
            val wifiScore = when {
                !isConnected -> 0
                !isWifi || rssiDbm == 0 -> 15
                rssiDbm >= -60 -> 15
                rssiDbm >= -72 -> 11
                rssiDbm >= -82 -> 6
                else -> 2
            }

            return listOf(
                HealthMetricBreakdown(
                    label = "Gateway Availability",
                    score = gwScore,
                    maxScore = 25,
                    detail = if (gatewayOk) String.format(Locale.US, "Reachable (%.1f ms)", gatewayLatencyMs ?: 0.0) else "Unreachable",
                    ok = gatewayOk
                ),
                HealthMetricBreakdown(
                    label = "DNS Reliability",
                    score = dnsScore,
                    maxScore = 20,
                    detail = if (dnsOk) String.format(Locale.US, "Resolved in %.0f ms", dnsLatencyMs ?: 0.0) else "Resolution failed",
                    ok = dnsOk
                ),
                HealthMetricBreakdown(
                    label = "Internet Connectivity",
                    score = inetScore,
                    maxScore = 25,
                    detail = if (internetOk) String.format(Locale.US, "HTTPS 204 OK (%.0f ms)", internetLatencyMs ?: 0.0) else "No upstream response",
                    ok = internetOk
                ),
                HealthMetricBreakdown(
                    label = "Latency & Packet Loss",
                    score = stabilityScore,
                    maxScore = 15,
                    detail = "$packetLossPercent% loss across 4 probes",
                    ok = packetLossPercent == 0 && gatewayOk
                ),
                HealthMetricBreakdown(
                    label = "Wi-Fi Signal Quality",
                    score = wifiScore,
                    maxScore = 15,
                    detail = if (!isWifi) "Non-Wi-Fi transport" else if (rssiDbm != 0) "$rssiDbm dBm" else "Signal unavailable",
                    ok = !isWifi || rssiDbm == 0 || rssiDbm >= -72
                )
            )
        }

        fun computeScore(metrics: List<HealthMetricBreakdown>): Int =
            metrics.sumOf { it.score }.coerceIn(0, 100)

        fun buildDiagnostics(
            isConnected: Boolean,
            isWifi: Boolean,
            gatewayIp: String,
            gatewayOk: Boolean,
            gatewayLatencyMs: Double?,
            packetLossPercent: Int,
            dnsOk: Boolean,
            dnsLatencyMs: Double?,
            internetOk: Boolean,
            ipv6Ok: Boolean,
            rssiDbm: Int
        ): List<TroubleshootingItem> {
            val items = mutableListOf<TroubleshootingItem>()

            if (!isConnected) {
                items.add(
                    TroubleshootingItem(
                        title = "No Active Network",
                        whatHappened = "The device is not connected to a Wi-Fi or Ethernet LAN.",
                        evidence = "ConnectivityManager reports no active LAN transport.",
                        confidence = "High",
                        checkSuggestion = "Enable Wi-Fi and connect to an authorized local network.",
                        resolved = false
                    )
                )
                return items
            }

            if (!gatewayOk) {
                items.add(
                    TroubleshootingItem(
                        title = "Default Gateway Unreachable",
                        whatHappened = "ICMP probes to gateway $gatewayIp did not receive a reply.",
                        evidence = "100% packet loss across 4 ICMP probes to $gatewayIp.",
                        confidence = "High",
                        checkSuggestion = "Check router power/link status, or confirm AP/client isolation isn't blocking ICMP.",
                        resolved = false
                    )
                )
            } else if (!internetOk) {
                items.add(
                    TroubleshootingItem(
                        title = "Gateway Reachable, Internet Unavailable",
                        whatHappened = "Your local router ($gatewayIp) responds, but upstream HTTPS checks failed.",
                        evidence = String.format(Locale.US, "Gateway RTT %.1f ms; HTTPS probe failed.", gatewayLatencyMs ?: 0.0),
                        confidence = "High",
                        checkSuggestion = "Inspect modem WAN link, ISP outage status, or captive portal login.",
                        resolved = false
                    )
                )
            }

            if (!dnsOk) {
                items.add(
                    TroubleshootingItem(
                        title = "DNS Resolution Failing",
                        whatHappened = "Hostname lookups for cloudflare.com and google.com failed.",
                        evidence = "System resolver threw UnknownHostException.",
                        confidence = "High",
                        checkSuggestion = "Verify configured DNS servers or test public resolvers in Tools -> DNS Benchmark.",
                        resolved = false
                    )
                )
            } else if ((dnsLatencyMs ?: 0.0) > 180.0) {
                items.add(
                    TroubleshootingItem(
                        title = "Slow DNS Resolution",
                        whatHappened = "DNS queries completed, but response time is elevated.",
                        evidence = String.format(Locale.US, "Lookup latency measured at %.0f ms.", dnsLatencyMs),
                        confidence = "Medium",
                        checkSuggestion = "Run DNS Benchmark to compare faster resolvers (e.g. 1.1.1.1 or 8.8.8.8).",
                        resolved = false
                    )
                )
            }

            if (gatewayOk && packetLossPercent > 0) {
                items.add(
                    TroubleshootingItem(
                        title = "Gateway Packet Loss Detected",
                        whatHappened = "Some ICMP probes to $gatewayIp were dropped.",
                        evidence = "$packetLossPercent% packet loss over 4 probes.",
                        confidence = "Medium",
                        checkSuggestion = "Check Wi-Fi interference in Wi-Fi Analyzer or move closer to the access point.",
                        resolved = false
                    )
                )
            }

            if (isWifi && rssiDbm in -120..-75) {
                items.add(
                    TroubleshootingItem(
                        title = "Weak Wi-Fi Signal",
                        whatHappened = "Received Wi-Fi signal strength is low, which increases retransmissions.",
                        evidence = "Current RSSI is $rssiDbm dBm (threshold: -75 dBm).",
                        confidence = "High",
                        checkSuggestion = "Switch to 2.4 GHz for range or move closer to an access point.",
                        resolved = false
                    )
                )
            }

            if (internetOk && !ipv6Ok) {
                items.add(
                    TroubleshootingItem(
                        title = "IPv4 Works, IPv6 Unavailable",
                        whatHappened = "IPv4 internet connectivity succeeded, but IPv6 TCP reachability failed.",
                        evidence = "HTTPS IPv4 OK; connect to 2606:4700:4700::1111:443 failed.",
                        confidence = "Medium",
                        checkSuggestion = "Normal on IPv4-only ISPs or routers with IPv6 disabled.",
                        resolved = true
                    )
                )
            }

            if (items.none { !it.resolved }) {
                items.add(
                    TroubleshootingItem(
                        title = "All Core Connectivity Checks Passed",
                        whatHappened = "Gateway, DNS resolution, and upstream HTTPS reachability are healthy.",
                        evidence = String.format(
                            Locale.US,
                            "GW %.1f ms, DNS %.0f ms, %d%% loss.",
                            gatewayLatencyMs ?: 0.0,
                            dnsLatencyMs ?: 0.0,
                            packetLossPercent
                        ),
                        confidence = "High",
                        checkSuggestion = "No corrective action required.",
                        resolved = true
                    )
                )
            }

            return items
        }
    }
}
