package com.netlens.scanner.core.network

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.ScanResult
import android.net.wifi.WifiManager
import android.os.Build
import androidx.core.content.ContextCompat
import com.netlens.scanner.core.model.*
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.Call
import okhttp3.EventListener
import okhttp3.Handshake
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import org.xbill.DNS.Lookup
import org.xbill.DNS.SimpleResolver
import org.xbill.DNS.Type
import java.io.BufferedReader
import java.io.IOException
import java.io.InputStreamReader
import java.net.ConnectException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.Socket
import java.security.cert.X509Certificate
import java.time.Duration
import java.util.concurrent.TimeUnit
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class DiagnosticsEngine @Inject constructor(
    @ApplicationContext private val context: Context,
    private val okHttpClient: OkHttpClient
) {
    fun continuousPing(target: String, count: Int = 20): Flow<PingSample> = flow {
        for (seq in 1..count) {
            val ms = try {
                val p = ProcessBuilder("/system/bin/ping", "-c", "1", "-W", "1", target)
                    .redirectErrorStream(true).start()
                val text = p.inputStream.bufferedReader().readText()
                val code = p.waitFor()
                if (code == 0) Regex("time=([0-9.]+)\\s*ms").find(text)?.groupValues?.get(1)?.toDoubleOrNull() else null
            } catch (_: Exception) {
                null
            }
            emit(PingSample(seq, ms))
            delay(650)
        }
    }.flowOn(Dispatchers.IO)

    fun traceroute(target: String, maxHops: Int = 24): Flow<TracerouteHop> = flow {
        val targetIp = runCatching { InetAddress.getByName(target).hostAddress }.getOrNull() ?: target
        for (ttl in 1..maxHops) {
            val start = System.nanoTime()
            val hop = try {
                val p = ProcessBuilder("/system/bin/ping", "-c", "1", "-t", ttl.toString(), "-W", "2", target)
                    .redirectErrorStream(true).start()
                val out = p.inputStream.bufferedReader().readText()
                p.waitFor()
                val elapsed = (System.nanoTime() - start) / 1_000_000.0
                val fromIp = Regex("From\\s+([0-9.]+)", RegexOption.IGNORE_CASE).find(out)?.groupValues?.get(1)
                    ?: Regex("from\\s+([0-9.]+):", RegexOption.IGNORE_CASE).find(out)?.groupValues?.get(1)
                val timeMs = Regex("time=([0-9.]+)\\s*ms").find(out)?.groupValues?.get(1)?.toDoubleOrNull()
                if (fromIp != null) {
                    TracerouteHop(ttl, fromIp, null, timeMs ?: elapsed)
                } else {
                    TracerouteHop(ttl, "*", null, null)
                }
            } catch (_: Exception) {
                TracerouteHop(ttl, "*", null, null)
            }
            emit(hop)
            if (hop.ip == targetIp) break
        }
    }.flowOn(Dispatchers.IO)

    suspend fun dnsLookup(domain: String, recordType: String = "A", resolverIp: String = "1.1.1.1"): List<DnsRecordItem> =
        withContext(Dispatchers.IO) {
            try {
                val typeCode = when (recordType.uppercase()) {
                    "A" -> Type.A
                    "AAAA" -> Type.AAAA
                    "CNAME" -> Type.CNAME
                    "MX" -> Type.MX
                    "TXT" -> Type.TXT
                    "NS" -> Type.NS
                    "PTR" -> Type.PTR
                    else -> Type.A
                }
                val lookup = Lookup(domain, typeCode)
                if (resolverIp.isNotBlank()) {
                    lookup.setResolver(SimpleResolver(resolverIp))
                }
                val records = lookup.run() ?: return@withContext emptyList()
                records.map { r ->
                    DnsRecordItem(
                        type = Type.string(r.type),
                        name = r.name.toString(),
                        ttl = r.ttl,
                        value = r.rdataToString()
                    )
                }
            } catch (_: Exception) {
                emptyList()
            }
        }

    suspend fun whoisLookup(query: String): String = withContext(Dispatchers.IO) {
        try {
            Socket("whois.iana.org", 43).use { s ->
                s.soTimeout = 4000
                s.getOutputStream().write("$query\r\n".toByteArray())
                BufferedReader(InputStreamReader(s.getInputStream())).readText().take(2500)
            }
        } catch (e: Exception) {
            "WHOIS error: ${e.message}"
        }
    }

    suspend fun sendWakeOnLan(mac: String, broadcastIp: String = "255.255.255.255", port: Int = 9): Result<Unit> =
        withContext(Dispatchers.IO) {
            runCatching {
                val clean = mac.replace(":", "").replace("-", "").trim()
                require(clean.length == 12 && clean.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
                    "Invalid MAC address format"
                }
                require(port in 1..65535) { "Invalid UDP port" }
                val macBytes = ByteArray(6) { i -> clean.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
                val magic = ByteArray(6 + 16 * 6)
                for (i in 0 until 6) magic[i] = 0xFF.toByte()
                for (i in 6 until magic.size step 6) {
                    System.arraycopy(macBytes, 0, magic, i, 6)
                }
                DatagramSocket().use { socket ->
                    socket.broadcast = true
                    socket.send(DatagramPacket(magic, magic.size, InetAddress.getByName(broadcastIp), port))
                }
            }
        }

    suspend fun inspectHttpSsl(rawUrl: String): HttpSslResult = withContext(Dispatchers.IO) {
        val url = if (rawUrl.startsWith("http://") || rawUrl.startsWith("https://")) rawUrl else "https://$rawUrl"
        var callStartNs = 0L
        var dnsStartNs = 0L
        var dnsMs = 0L
        var tcpStartNs = 0L
        var tcpMs = 0L
        var tlsStartNs = 0L
        var tlsMs = 0L
        var reqEndNs = 0L
        var ttfbMs = 0L

        val listener = object : EventListener() {
            override fun callStart(call: Call) { callStartNs = System.nanoTime() }
            override fun dnsStart(call: Call, domainName: String) { dnsStartNs = System.nanoTime() }
            override fun dnsEnd(call: Call, domainName: String, inetAddressList: List<InetAddress>) {
                if (dnsStartNs > 0) dnsMs = (System.nanoTime() - dnsStartNs) / 1_000_000L
            }
            override fun connectStart(call: Call, inetSocketAddress: InetSocketAddress, proxy: java.net.Proxy) {
                tcpStartNs = System.nanoTime()
            }
            override fun secureConnectStart(call: Call) {
                if (tcpStartNs > 0) tcpMs = (System.nanoTime() - tcpStartNs) / 1_000_000L
                tlsStartNs = System.nanoTime()
            }
            override fun secureConnectEnd(call: Call, handshake: Handshake?) {
                if (tlsStartNs > 0) tlsMs = (System.nanoTime() - tlsStartNs) / 1_000_000L
            }
            override fun connectEnd(call: Call, inetSocketAddress: InetSocketAddress, proxy: java.net.Proxy, protocol: Protocol?) {
                if (tcpMs == 0L && tcpStartNs > 0) tcpMs = (System.nanoTime() - tcpStartNs) / 1_000_000L
            }
            override fun requestHeadersEnd(call: Call, request: Request) { reqEndNs = System.nanoTime() }
            override fun requestBodyEnd(call: Call, byteCount: Long) { reqEndNs = System.nanoTime() }
            override fun responseHeadersStart(call: Call) {
                if (reqEndNs > 0) ttfbMs = (System.nanoTime() - reqEndNs) / 1_000_000L
            }
            override fun connectFailed(call: Call, inetSocketAddress: InetSocketAddress, proxy: java.net.Proxy, protocol: Protocol?, ioe: IOException) {}
        }

        val timedClient = okHttpClient.newBuilder().eventListener(listener).build()
        val start = System.nanoTime()
        try {
            val req = Request.Builder().url(url).header("User-Agent", "NetLens/1.0").build()
            timedClient.newCall(req).execute().use { resp ->
                val ms = (System.nanoTime() - start) / 1_000_000L
                val body = resp.body?.string().orEmpty().take(12_000)
                val title = Regex("<title>(.*?)</title>", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL))
                    .find(body)?.groupValues?.get(1)?.trim()
                val handshake = resp.handshake
                val cert = handshake?.peerCertificates?.firstOrNull() as? X509Certificate
                val subject = cert?.subjectX500Principal?.name
                val issuer = cert?.issuerX500Principal?.name
                val sanList = runCatching {
                    cert?.subjectAlternativeNames?.mapNotNull { it.getOrNull(1)?.toString() }.orEmpty()
                }.getOrDefault(emptyList())
                val daysLeft = cert?.notAfter?.let { exp ->
                    (exp.time - System.currentTimeMillis()) / 86_400_000L
                }
                HttpSslResult(
                    url = resp.request.url.toString(),
                    statusCode = resp.code,
                    responseTimeMs = ms,
                    headers = resp.headers.toMap(),
                    pageTitle = title,
                    tlsSubject = subject,
                    tlsIssuer = issuer,
                    tlsNotAfter = cert?.notAfter?.toString(),
                    tlsIsSelfSigned = subject != null && subject == issuer,
                    dnsMs = dnsMs,
                    tcpMs = tcpMs,
                    tlsMs = tlsMs,
                    ttfbMs = ttfbMs,
                    tlsProtocol = handshake?.tlsVersion?.javaName,
                    cipherSuite = handshake?.cipherSuite?.javaName,
                    sanList = sanList,
                    daysUntilExpiry = daysLeft
                )
            }
        } catch (e: Exception) {
            HttpSslResult(url, 0, 0, emptyMap(), null, null, null, null, false, e.message)
        }
    }

    @Suppress("DEPRECATION")
    fun scanNearbyWifi(): List<WifiNetworkItem> {
        val hasPerm = ContextCompat.checkSelfPermission(
            context, Manifest.permission.ACCESS_FINE_LOCATION
        ) == PackageManager.PERMISSION_GRANTED
        if (!hasPerm) return emptyList()
        val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
        runCatching { wm.startScan() }
        return runCatching { wm.scanResults }.getOrDefault(emptyList())
            .map { res ->
                val caps = res.capabilities.orEmpty()
                val standard = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    when (res.wifiStandard) {
                        ScanResult.WIFI_STANDARD_11BE -> "Wi-Fi 7"
                        ScanResult.WIFI_STANDARD_11AX -> "Wi-Fi 6"
                        ScanResult.WIFI_STANDARD_11AC -> "Wi-Fi 5"
                        ScanResult.WIFI_STANDARD_11N -> "Wi-Fi 4"
                        ScanResult.WIFI_STANDARD_LEGACY -> "Legacy"
                        else -> ""
                    }
                } else ""
                val widthMhz = when (res.channelWidth) {
                    ScanResult.CHANNEL_WIDTH_40MHZ -> 40
                    ScanResult.CHANNEL_WIDTH_80MHZ -> 80
                    ScanResult.CHANNEL_WIDTH_160MHZ, ScanResult.CHANNEL_WIDTH_80MHZ_PLUS_MHZ -> 160
                    else -> if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                        res.channelWidth == ScanResult.CHANNEL_WIDTH_320MHZ
                    ) 320 else 20
                }
                WifiNetworkItem(
                    ssid = res.SSID?.takeIf { it.isNotBlank() } ?: "<Hidden>",
                    bssid = res.BSSID ?: "",
                    rssiDbm = res.level,
                    frequencyMhz = res.frequency,
                    channel = freqToChannel(res.frequency),
                    capabilities = caps,
                    securityType = parseSecurityType(caps),
                    wifiStandardLabel = standard,
                    channelWidthMhz = widthMhz
                )
            }
            .sortedByDescending { it.rssiDbm }
    }

    suspend fun testTcpConnection(host: String, port: Int, timeoutMs: Int = 2500): TcpTestResult =
        withContext(Dispatchers.IO) {
            if (port !in 1..65535) {
                return@withContext TcpTestResult(host, port, false, null, null, "Port must be between 1 and 65535")
            }
            val start = System.nanoTime()
            try {
                Socket().use { socket ->
                    socket.connect(InetSocketAddress(host.trim(), port), timeoutMs)
                    val ms = (System.nanoTime() - start) / 1_000_000.0
                    socket.soTimeout = 600
                    val banner = runCatching {
                        BufferedReader(InputStreamReader(socket.getInputStream())).readLine()?.trim()?.take(120)
                    }.getOrNull()
                    TcpTestResult(host, port, true, ms, banner, "TCP connection accepted")
                }
            } catch (e: ConnectException) {
                val ms = (System.nanoTime() - start) / 1_000_000.0
                val refused = SubnetSweepScanner.isConnectionRefused(e.message)
                TcpTestResult(
                    host = host,
                    port = port,
                    reachable = false,
                    latencyMs = if (refused) ms else null,
                    banner = null,
                    detail = if (refused) "Host alive, port closed (TCP RST)" else (e.message ?: "Host unreachable")
                )
            } catch (e: Exception) {
                TcpTestResult(host, port, false, null, null, e.message ?: "Connection timed out")
            }
        }

    suspend fun benchmarkDnsResolvers(domain: String = "cloudflare.com"): List<DnsBenchmarkResult> =
        withContext(Dispatchers.IO) {
            val resolvers = listOf(
                "Cloudflare" to "1.1.1.1",
                "Cloudflare Alt" to "1.0.0.1",
                "Google" to "8.8.8.8",
                "Quad9" to "9.9.9.9",
                "OpenDNS" to "208.67.222.222"
            )
            coroutineScope {
                resolvers.map { (name, ip) ->
                    async {
                        val start = System.nanoTime()
                        try {
                            val resolver = SimpleResolver(ip).apply { timeout = Duration.ofMillis(2000) }
                            val lookup = Lookup(domain.trim(), Type.A)
                            lookup.setResolver(resolver)
                            val recs = lookup.run()
                            val ms = (System.nanoTime() - start) / 1_000_000.0
                            val ans = recs?.firstOrNull()?.rdataToString()
                            DnsBenchmarkResult(name, ip, ms, ans, recs != null && recs.isNotEmpty())
                        } catch (_: Exception) {
                            DnsBenchmarkResult(name, ip, null, null, false)
                        }
                    }
                }.awaitAll().sortedWith(compareBy({ !it.success }, { it.latencyMs ?: Double.MAX_VALUE }))
            }
        }

    suspend fun inspectPublicIp(): PublicIpInfo = withContext(Dispatchers.IO) {
        val ipv6Reachable = runCatching {
            Socket().use { s ->
                s.connect(InetSocketAddress("2606:4700:4700::1111", 443), 1500)
                true
            }
        }.getOrDefault(false)

        try {
            val req = Request.Builder().url("https://ipwho.is/").header("User-Agent", "NetLens/1.0").build()
            okHttpClient.newCall(req).execute().use { resp ->
                val raw = resp.body?.string().orEmpty()
                val obj = Json.parseToJsonElement(raw).jsonObject
                val ip = obj["ip"]?.jsonPrimitive?.content
                val city = obj["city"]?.jsonPrimitive?.content
                val country = obj["country"]?.jsonPrimitive?.content
                val conn = obj["connection"]?.jsonObject
                val isp = conn?.get("isp")?.jsonPrimitive?.content
                val asn = conn?.get("asn")?.jsonPrimitive?.content?.let { "AS$it" }
                if (!ip.isNullOrBlank()) {
                    return@withContext PublicIpInfo(ip, ipv6Reachable, isp, asn, city, country)
                }
            }
        } catch (_: Exception) {
            // Fallback below
        }

        try {
            val req = Request.Builder().url("https://api.ipify.org?format=json").build()
            okHttpClient.newCall(req).execute().use { resp ->
                val raw = resp.body?.string().orEmpty()
                val ip = Json.parseToJsonElement(raw).jsonObject["ip"]?.jsonPrimitive?.content
                PublicIpInfo(ip, ipv6Reachable, null, null, null, null)
            }
        } catch (e: Exception) {
            PublicIpInfo(null, ipv6Reachable, null, null, null, null, e.message ?: "Public IP lookup failed")
        }
    }

    suspend fun listNetworkInterfaces(): List<NetworkInterfaceItem> = withContext(Dispatchers.IO) {
        runCatching {
            NetworkInterface.getNetworkInterfaces().toList().map { nif ->
                val addrs = nif.inetAddresses.toList()
                val ipv4 = addrs.filterIsInstance<Inet4Address>().mapNotNull { it.hostAddress }
                val ipv6 = addrs.filterIsInstance<Inet6Address>().mapNotNull { it.hostAddress?.substringBefore("%") }
                val mac = runCatching {
                    nif.hardwareAddress?.joinToString(":") { b -> String.format("%02X", b) }
                }.getOrNull()
                val lower = nif.name.lowercase()
                val isVpn = lower.startsWith("tun") || lower.startsWith("wg") || lower.startsWith("ppp") || lower.startsWith("ipsec")
                NetworkInterfaceItem(
                    name = nif.name,
                    isUp = runCatching { nif.isUp }.getOrDefault(false),
                    isLoopback = runCatching { nif.isLoopback }.getOrDefault(false),
                    isVpn = isVpn,
                    mtu = runCatching { nif.mtu }.getOrDefault(0),
                    ipv4Addresses = ipv4,
                    ipv6Addresses = ipv6,
                    macAddress = mac
                )
            }.sortedWith(compareByDescending<NetworkInterfaceItem> { it.isUp && !it.isLoopback }.thenBy { it.name })
        }.getOrDefault(emptyList())
    }

    fun getProxySummary(): String {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val defaultProxy = cm.defaultProxy
        if (defaultProxy != null && !defaultProxy.host.isNullOrBlank()) {
            return "${defaultProxy.host}:${defaultProxy.port}"
        }
        val sysHost = System.getProperty("http.proxyHost")
        val sysPort = System.getProperty("http.proxyPort")
        return if (!sysHost.isNullOrBlank()) "$sysHost:${sysPort ?: ""}" else "None (Direct)"
    }

    fun discoverMdnsServices(timeoutMs: Int = 3500): Flow<DiscoveredServiceItem> = callbackFlow {
        val nsd = context.getSystemService(Context.NSD_SERVICE) as NsdManager
        val serviceTypes = listOf(
            "_http._tcp.",
            "_ssh._tcp.",
            "_smb._tcp.",
            "_ipp._tcp.",
            "_googlecast._tcp.",
            "_airplay._tcp.",
            "_hap._tcp."
        )
        val listeners = mutableListOf<NsdManager.DiscoveryListener>()
        val seen = mutableSetOf<String>()

        serviceTypes.forEach { srvType ->
            val listener = object : NsdManager.DiscoveryListener {
                override fun onStartDiscoveryFailed(serviceType: String?, errorCode: Int) {}
                override fun onStopDiscoveryFailed(serviceType: String?, errorCode: Int) {}
                override fun onDiscoveryStarted(serviceType: String?) {}
                override fun onDiscoveryStopped(serviceType: String?) {}
                override fun onServiceLost(serviceInfo: NsdServiceInfo?) {}
                override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                    @Suppress("DEPRECATION")
                    runCatching {
                        nsd.resolveService(serviceInfo, object : NsdManager.ResolveListener {
                            override fun onResolveFailed(info: NsdServiceInfo?, errorCode: Int) {}
                            override fun onServiceResolved(resolved: NsdServiceInfo) {
                                @Suppress("DEPRECATION")
                                val hostIp = resolved.host?.hostAddress ?: return
                                val key = "${resolved.serviceName}|$hostIp|${resolved.port}"
                                if (seen.add(key)) {
                                    trySend(
                                        DiscoveredServiceItem(
                                            serviceName = resolved.serviceName,
                                            serviceType = srvType.removeSuffix("."),
                                            protocol = "mDNS",
                                            hostIp = hostIp,
                                            port = resolved.port
                                        )
                                    )
                                }
                            }
                        })
                    }
                }
            }
            listeners.add(listener)
            runCatching { nsd.discoverServices(srvType, NsdManager.PROTOCOL_DNS_SD, listener) }
        }

        delay(timeoutMs.toLong())
        listeners.forEach { runCatching { nsd.stopServiceDiscovery(it) } }
        close()
        awaitClose {
            listeners.forEach { runCatching { nsd.stopServiceDiscovery(it) } }
        }
    }.flowOn(Dispatchers.IO)

    private fun parseSecurityType(caps: String): String = when {
        caps.contains("SAE", ignoreCase = true) && caps.contains("PSK", ignoreCase = true) -> "WPA2/WPA3"
        caps.contains("SAE", ignoreCase = true) -> "WPA3"
        caps.contains("WPA2", ignoreCase = true) || caps.contains("RSN", ignoreCase = true) -> "WPA2"
        caps.contains("WPA", ignoreCase = true) -> "WPA"
        caps.contains("WEP", ignoreCase = true) -> "WEP"
        else -> "Open"
    }

    fun calculateSubnet(cidrInput: String): SubnetCalculation? {
        val parts = cidrInput.trim().split("/")
        if (parts.size != 2) return null
        val ipStr = parts[0].trim()
        if (!NetworkInfoProvider.isValidIpv4(ipStr)) return null
        val ipInt = NetworkInfoProvider.ipToInt(ipStr)
        val prefix = parts[1].toIntOrNull()?.takeIf { it in 0..32 } ?: return null
        val mask = if (prefix == 0) 0 else -1 shl (32 - prefix)
        val wildcard = mask.inv()
        val network = ipInt and mask
        val broadcast = network or wildcard
        val usable = when {
            prefix >= 31 -> 0L
            else -> ((1L shl (32 - prefix)) - 2L).coerceAtLeast(0L)
        }
        return SubnetCalculation(
            cidr = "${NetworkInfoProvider.intToIp(network)}/$prefix",
            networkAddress = NetworkInfoProvider.intToIp(network),
            broadcastAddress = NetworkInfoProvider.intToIp(broadcast),
            firstUsable = if (usable > 0) NetworkInfoProvider.intToIp(network + 1) else "--",
            lastUsable = if (usable > 0) NetworkInfoProvider.intToIp(broadcast - 1) else "--",
            netmask = NetworkInfoProvider.intToIp(mask),
            wildcardMask = NetworkInfoProvider.intToIp(wildcard),
            usableHosts = usable
        )
    }

    private fun freqToChannel(freq: Int): Int = when {
        freq == 2484 -> 14
        freq in 2412..2472 -> (freq - 2407) / 5
        freq in 5170..5825 -> (freq - 5000) / 5
        freq >= 5955 -> (freq - 5950) / 5
        else -> 0
    }
}
