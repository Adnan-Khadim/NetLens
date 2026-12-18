package com.netlens.scanner.core.network

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import androidx.core.content.ContextCompat
import com.netlens.scanner.core.model.NetworkContext
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.withContext
import java.net.Inet4Address
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class NetworkInfoProvider @Inject constructor(
    @ApplicationContext private val context: Context
) {
    private val connectivityManager =
        context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private val wifiManager =
        context.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager

    @Volatile
    private var latestCallbackWifiInfo: WifiInfo? = null

    fun observeNetworkContext(): Flow<NetworkContext> = callbackFlow {
        fun emitSnapshot(overrideCaps: NetworkCapabilities? = null) {
            trySend(getCurrentNetworkContext(overrideCaps))
        }

        val callback = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            object : ConnectivityManager.NetworkCallback(FLAG_INCLUDE_LOCATION_INFO) {
                override fun onAvailable(network: Network) = emitSnapshot()
                override fun onLost(network: Network) {
                    latestCallbackWifiInfo = null
                    emitSnapshot()
                }
                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                    val cbInfo = caps.transportInfo as? WifiInfo
                    if (cbInfo != null && (extractValidSsid(cbInfo) != null || latestCallbackWifiInfo == null)) {
                        latestCallbackWifiInfo = cbInfo
                    }
                    emitSnapshot(caps)
                }
                override fun onLinkPropertiesChanged(network: Network, linkProps: LinkProperties) = emitSnapshot()
            }
        } else {
            object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) = emitSnapshot()
                override fun onLost(network: Network) {
                    latestCallbackWifiInfo = null
                    emitSnapshot()
                }
                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = emitSnapshot(caps)
                override fun onLinkPropertiesChanged(network: Network, linkProps: LinkProperties) = emitSnapshot()
            }
        }

        val request = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .addTransportType(NetworkCapabilities.TRANSPORT_ETHERNET)
            .build()

        emitSnapshot()
        runCatching { connectivityManager.registerNetworkCallback(request, callback) }
        awaitClose {
            runCatching { connectivityManager.unregisterNetworkCallback(callback) }
        }
    }

    @Suppress("DEPRECATION")
    fun getCurrentNetworkContext(overrideCaps: NetworkCapabilities? = null): NetworkContext {
        val activeNetwork = connectivityManager.activeNetwork ?: return NetworkContext()
        val caps = overrideCaps ?: connectivityManager.getNetworkCapabilities(activeNetwork) ?: return NetworkContext()
        val linkProps = connectivityManager.getLinkProperties(activeNetwork) ?: return NetworkContext()

        val isWifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
        val isEth = caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
        if (!isWifi && !isEth) {
            return NetworkContext(isConnected = true, isWifi = false, ssid = "Cellular / Non-LAN")
        }

        val ipv4Link = linkProps.linkAddresses.firstOrNull { it.address is Inet4Address }
        val localIp = ipv4Link?.address?.hostAddress ?: "0.0.0.0"
        val prefix = ipv4Link?.prefixLength ?: 24

        val gatewayIp = linkProps.routes
            .firstOrNull { it.isDefaultRoute && it.gateway is Inet4Address }
            ?.gateway?.hostAddress
            ?: linkProps.routes.firstOrNull { it.gateway is Inet4Address }?.gateway?.hostAddress
            ?: guessGateway(localIp)

        val dnsServers = linkProps.dnsServers.mapNotNull { it.hostAddress }
        val hasLocationPerm = ContextCompat.checkSelfPermission(
            context, Manifest.permission.ACCESS_FINE_LOCATION
        ) == PackageManager.PERMISSION_GRANTED

        var ssid = if (isEth) "Ethernet" else "Wi-Fi Connected"
        var bssid: String? = null
        var rssi = 0
        var linkSpeed = 0
        var freq = 0

        if (isWifi) {
            val transportInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                caps.transportInfo as? WifiInfo
            } else null
            val legacyInfo = runCatching { wifiManager.connectionInfo }.getOrNull()
            val callbackInfo = latestCallbackWifiInfo

            val candidates = listOfNotNull(transportInfo, callbackInfo, legacyInfo)
            val bestWithSsid = candidates.firstOrNull { extractValidSsid(it) != null }
            val bestInfo = bestWithSsid ?: candidates.firstOrNull()

            bestInfo?.let { info ->
                extractValidSsid(info)?.let { ssid = it }
                bssid = info.bssid?.takeIf { it != "02:00:00:00:00:00" }
                rssi = info.rssi
                linkSpeed = info.linkSpeed
                freq = info.frequency
            }
        }

        val networkAddr = calculateNetworkAddress(localIp, prefix)
        return NetworkContext(
            isConnected = true,
            isWifi = isWifi,
            ssid = ssid,
            bssid = bssid,
            localIp = localIp,
            gatewayIp = gatewayIp,
            prefixLength = prefix,
            cidr = "$networkAddr/$prefix",
            dnsServers = dnsServers,
            linkSpeedMbps = linkSpeed,
            frequencyMhz = freq,
            rssiDbm = rssi,
            interfaceName = linkProps.interfaceName ?: "wlan0",
            locationPermissionMissing = isWifi && !hasLocationPerm
        )
    }

    @Suppress("DEPRECATION")
    private fun extractValidSsid(info: WifiInfo?): String? {
        val raw = info?.ssid?.removeSurrounding("\"")?.trim() ?: return null
        if (raw.isBlank() || raw.equals("<unknown ssid>", ignoreCase = true)) return null
        return raw
    }

    suspend fun measureGatewayLatency(gatewayIp: String): Double? = withContext(Dispatchers.IO) {
        if (gatewayIp == "0.0.0.0" || gatewayIp.isBlank()) return@withContext null
        try {
            val process = ProcessBuilder("/system/bin/ping", "-c", "1", "-W", "1", gatewayIp)
                .redirectErrorStream(true)
                .start()
            val output = process.inputStream.bufferedReader().readText()
            process.waitFor()
            val match = Regex("time=([0-9.]+)\\s*ms").find(output)
            match?.groupValues?.get(1)?.toDoubleOrNull()
        } catch (_: Exception) {
            null
        }
    }

    companion object {
        fun isValidIpv4(ip: String): Boolean {
            val parts = ip.split(".")
            return parts.size == 4 && parts.all { it.toIntOrNull() in 0..255 }
        }

        fun ipToInt(ip: String): Int {
            val parts = ip.split(".").mapNotNull { it.toIntOrNull() }
            if (parts.size != 4 || parts.any { it !in 0..255 }) return 0
            return (parts[0] shl 24) or (parts[1] shl 16) or (parts[2] shl 8) or parts[3]
        }

        fun intToIp(value: Int): String =
            "${(value ushr 24) and 0xFF}.${(value ushr 16) and 0xFF}.${(value ushr 8) and 0xFF}.${value and 0xFF}"

        fun calculateNetworkAddress(ip: String, prefix: Int): String {
            val mask = if (prefix <= 0) 0 else (-1 shl (32 - prefix.coerceIn(0, 32)))
            return intToIp(ipToInt(ip) and mask)
        }

        fun expandCidrHosts(cidr: String, maxHosts: Int = 1022): List<String> {
            val parts = cidr.split("/")
            val baseIp = parts.getOrNull(0)?.trim() ?: return emptyList()
            if (!isValidIpv4(baseIp)) return emptyList()
            val prefix = parts.getOrNull(1)?.toIntOrNull()?.coerceIn(22, 32) ?: 24
            if (prefix == 32) return listOf(baseIp)
            val mask = -1 shl (32 - prefix)
            val network = ipToInt(baseIp) and mask
            val broadcast = network or mask.inv()
            val count = ((broadcast - network) - 1).coerceIn(0, maxHosts)
            return (1..count).map { intToIp(network + it) }
        }

        private fun guessGateway(localIp: String): String {
            val parts = localIp.split(".")
            return if (parts.size == 4) "${parts[0]}.${parts[1]}.${parts[2]}.1" else "0.0.0.0"
        }
    }
}
