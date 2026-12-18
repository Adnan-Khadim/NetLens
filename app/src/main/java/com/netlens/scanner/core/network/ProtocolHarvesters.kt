package com.netlens.scanner.core.network

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException
import javax.inject.Inject
import javax.inject.Singleton

data class ProtocolHint(
    val ip: String,
    val hostname: String? = null,
    val vendor: String? = null,
    val modelName: String? = null,
    val macHint: String? = null,
    val evidence: String
)

@Singleton
class ProtocolHarvesters @Inject constructor(
    private val okHttpClient: OkHttpClient
) {
    /**
     * SSDP M-SEARCH multicast discovery + UPnP XML descriptor fetching.
     * Extracts manufacturer, modelName, friendlyName, and UDN-embedded MAC hints.
     */
    suspend fun discoverSsdp(timeoutMs: Int = 2200): List<ProtocolHint> = withContext(Dispatchers.IO) {
        val results = mutableMapOf<String, ProtocolHint>()
        val locations = mutableMapOf<String, String>()
        val payload = (
            "M-SEARCH * HTTP/1.1\r\n" +
            "HOST: 239.255.255.250:1900\r\n" +
            "MAN: \"ssdp:discover\"\r\n" +
            "MX: 2\r\n" +
            "ST: ssdp:all\r\n\r\n"
        ).toByteArray()

        try {
            DatagramSocket().use { socket ->
                socket.soTimeout = 400
                val group = InetAddress.getByName("239.255.255.250")
                socket.send(DatagramPacket(payload, payload.size, group, 1900))
                val deadline = System.currentTimeMillis() + timeoutMs
                val buffer = ByteArray(4096)

                while (System.currentTimeMillis() < deadline) {
                    try {
                        val packet = DatagramPacket(buffer, buffer.size)
                        socket.receive(packet)
                        val ip = packet.address.hostAddress ?: continue
                        val msg = String(packet.data, 0, packet.length)
                        val location = Regex("(?i)^LOCATION:\\s*(.+)$", RegexOption.MULTILINE)
                            .find(msg)?.groupValues?.get(1)?.trim()
                        val server = Regex("(?i)^SERVER:\\s*(.+)$", RegexOption.MULTILINE)
                            .find(msg)?.groupValues?.get(1)?.trim()
                        if (location != null) locations[ip] = location
                        results.putIfAbsent(
                            ip,
                            ProtocolHint(
                                ip = ip,
                                vendor = server?.take(48),
                                evidence = "SSDP: ${server ?: "UPnP device"}"
                            )
                        )
                    } catch (_: SocketTimeoutException) {
                        // Continue until deadline
                    }
                }
            }
        } catch (_: Exception) {
            // Multicast unavailable
        }

        // Fetch XML descriptors for rich manufacturer / modelName / UDN metadata
        locations.forEach { (ip, url) ->
            runCatching {
                val req = Request.Builder().url(url).build()
                okHttpClient.newCall(req).execute().use { resp ->
                    val xml = resp.body?.string().orEmpty()
                    val manufacturer = extractXmlTag(xml, "manufacturer")
                    val modelName = extractXmlTag(xml, "modelName")
                    val friendlyName = extractXmlTag(xml, "friendlyName")
                    val udn = extractXmlTag(xml, "UDN")
                    val macFromUdn = udn?.let { extractMacFromUdn(it) }
                    val label = listOfNotNull(manufacturer, modelName).joinToString(" ").ifBlank { friendlyName }
                    results[ip] = ProtocolHint(
                        ip = ip,
                        hostname = friendlyName,
                        vendor = manufacturer,
                        modelName = modelName,
                        macHint = macFromUdn,
                        evidence = "UPnP XML: ${label ?: url}"
                    )
                }
            }
        }
        results.values.toList()
    }

    /**
     * WS-Discovery (UDP 3702) for ONVIF IP cameras, NVRs, and Windows WSD devices.
     */
    suspend fun discoverWsDiscovery(timeoutMs: Int = 1800): List<ProtocolHint> = withContext(Dispatchers.IO) {
        val results = mutableMapOf<String, ProtocolHint>()
        val soapProbe = """
            <?xml version="1.0" encoding="UTF-8"?>
            <e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope"
                xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery">
                <e:Header>
                    <w:MessageID>uuid:netlens-wsd-probe</w:MessageID>
                    <w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>
                    <w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>
                </e:Header>
                <e:Body><d:Probe/></e:Body>
            </e:Envelope>
        """.trimIndent().toByteArray()

        try {
            DatagramSocket().use { socket ->
                socket.soTimeout = 400
                val group = InetAddress.getByName("239.255.255.250")
                socket.send(DatagramPacket(soapProbe, soapProbe.size, group, 3702))
                val deadline = System.currentTimeMillis() + timeoutMs
                val buffer = ByteArray(4096)
                while (System.currentTimeMillis() < deadline) {
                    try {
                        val packet = DatagramPacket(buffer, buffer.size)
                        socket.receive(packet)
                        val ip = packet.address.hostAddress ?: continue
                        val xml = String(packet.data, 0, packet.length)
                        val isOnvif = xml.contains("onvif", ignoreCase = true) ||
                            xml.contains("NetworkVideoTransmitter", ignoreCase = true)
                        results[ip] = ProtocolHint(
                            ip = ip,
                            modelName = if (isOnvif) "ONVIF IP Camera" else "WSD Device",
                            evidence = if (isOnvif) "WS-Discovery: ONVIF Camera" else "WS-Discovery: WSD Service"
                        )
                    } catch (_: SocketTimeoutException) {
                    }
                }
            }
        } catch (_: Exception) {
        }
        results.values.toList()
    }

    /**
     * NetBIOS Name Service query (UDP 137) to extract Windows/Samba hostnames.
     */
    suspend fun queryNetBiosName(ip: String): ProtocolHint? = withContext(Dispatchers.IO) {
        val query = byteArrayOf(
            0xA2.toByte(), 0x48, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x20, 0x43, 0x4B, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x00, 0x00, 0x21, 0x00, 0x01
        )
        try {
            DatagramSocket().use { socket ->
                socket.soTimeout = 350
                socket.send(DatagramPacket(query, query.size, InetAddress.getByName(ip), 137))
                val buf = ByteArray(512)
                val resp = DatagramPacket(buf, buf.size)
                socket.receive(resp)
                if (resp.length > 72) {
                    val name = String(buf, 57, 15, Charsets.US_ASCII).trim()
                    if (name.isNotBlank() && name.all { it.code in 32..126 }) {
                        return@withContext ProtocolHint(
                            ip = ip,
                            hostname = name,
                            evidence = "NetBIOS-NS: $name"
                        )
                    }
                }
            }
        } catch (_: Exception) {
        }
        null
    }

    private fun extractXmlTag(xml: String, tag: String): String? =
        Regex("<$tag>([^<]+)</$tag>", RegexOption.IGNORE_CASE)
            .find(xml)?.groupValues?.get(1)?.trim()

    private fun extractMacFromUdn(udn: String): String? {
        val hex = Regex("([0-9a-fA-F]{12})$").find(udn)?.groupValues?.get(1) ?: return null
        return hex.chunked(2).joinToString(":").uppercase()
    }
}
