package com.netlens.scanner.core.network

import com.netlens.scanner.core.model.PortInfo
import com.netlens.scanner.core.model.PortState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.ConnectException
import java.net.InetSocketAddress
import java.net.Socket
import java.security.cert.X509Certificate
import javax.inject.Inject
import javax.inject.Singleton
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

@Singleton
class PortScanner @Inject constructor() {

    companion object {
        val TOP_25_PORTS = listOf(
            21, 22, 23, 25, 53, 80, 110, 135, 139, 143,
            443, 445, 554, 631, 993, 1883, 1900, 3306, 3389,
            5000, 5555, 5900, 8080, 8443, 9100
        )

        val RISKY_PORTS = mapOf(
            21 to "Unencrypted FTP service exposed",
            23 to "Insecure Telnet remote shell exposed",
            445 to "SMB file sharing exposed on LAN",
            554 to "RTSP camera stream port open",
            3389 to "Remote Desktop (RDP) exposed",
            5555 to "Android Wireless ADB debugging port open",
            5900 to "VNC remote desktop exposed"
        )

        val SERVICE_MAP = mapOf(
            21 to "FTP", 22 to "SSH", 23 to "Telnet", 25 to "SMTP",
            53 to "DNS", 80 to "HTTP", 110 to "POP3", 135 to "MSRPC",
            139 to "NetBIOS", 143 to "IMAP", 443 to "HTTPS", 445 to "SMB",
            554 to "RTSP", 631 to "IPP", 993 to "IMAPS", 1883 to "MQTT",
            1900 to "UPnP", 2049 to "NFS", 3306 to "MySQL", 3389 to "RDP",
            5000 to "HTTP-Alt", 5353 to "mDNS", 5555 to "ADB", 5900 to "VNC",
            8080 to "HTTP-Alt", 8123 to "HomeAssistant", 8443 to "HTTPS-Alt",
            9090 to "Cockpit", 9100 to "JetDirect", 62078 to "iOS-Sync"
        )
    }

    suspend fun scanPorts(
        ip: String,
        ports: List<Int>,
        timeoutMs: Int = 400,
        concurrency: Int = 40,
        grabBanners: Boolean = true
    ): List<PortInfo> = coroutineScope {
        val semaphore = Semaphore(concurrency.coerceIn(10, 100))
        ports.distinct().map { port ->
            async(Dispatchers.IO) {
                semaphore.withPermit {
                    checkSinglePort(ip, port, timeoutMs, grabBanners)
                }
            }
        }.awaitAll().filterNotNull().sortedBy { it.port }
    }

    private suspend fun checkSinglePort(
        ip: String,
        port: Int,
        timeoutMs: Int,
        grabBanners: Boolean
    ): PortInfo? = withContext(Dispatchers.IO) {
        try {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(ip, port), timeoutMs)
                val service = SERVICE_MAP[port] ?: "TCP"
                val riskReason = RISKY_PORTS[port]
                var banner: String? = null
                var tlsSummary: String? = null

                if (grabBanners) {
                    when (port) {
                        443, 8443 -> tlsSummary = grabTlsSummary(ip, port, timeoutMs)
                        80, 8080, 5000, 8123 -> banner = grabHttpBanner(socket, ip)
                        22, 21, 23, 25 -> banner = readLineBanner(socket)
                    }
                }

                PortInfo(
                    port = port,
                    protocol = "tcp",
                    state = PortState.OPEN,
                    serviceName = service,
                    versionBanner = banner,
                    tlsSummary = tlsSummary,
                    isRisky = riskReason != null,
                    riskReason = riskReason
                )
            }
        } catch (_: ConnectException) {
            null // Port closed (TCP RST)
        } catch (_: Exception) {
            null // Timeout / filtered
        }
    }

    private fun grabHttpBanner(socket: Socket, host: String): String? {
        return try {
            socket.soTimeout = 500
            val out = socket.getOutputStream()
            out.write("HEAD / HTTP/1.0\r\nHost: $host\r\nUser-Agent: NetLens\r\n\r\n".toByteArray())
            out.flush()
            val reader = BufferedReader(InputStreamReader(socket.getInputStream()))
            var server: String? = null
            var status: String? = null
            repeat(12) {
                val line = reader.readLine() ?: return@repeat
                if (status == null && line.startsWith("HTTP/")) status = line.trim()
                if (line.startsWith("Server:", ignoreCase = true)) {
                    server = line.substringAfter(":").trim()
                }
            }
            server ?: status
        } catch (_: Exception) {
            null
        }
    }

    private fun readLineBanner(socket: Socket): String? {
        return try {
            socket.soTimeout = 500
            BufferedReader(InputStreamReader(socket.getInputStream())).readLine()?.trim()?.take(80)
        } catch (_: Exception) {
            null
        }
    }

    private fun grabTlsSummary(ip: String, port: Int, timeoutMs: Int): String? {
        return try {
            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            (factory.createSocket() as SSLSocket).use { ssl ->
                ssl.connect(InetSocketAddress(ip, port), timeoutMs)
                ssl.soTimeout = 800
                ssl.startHandshake()
                val cert = ssl.session.peerCertificates.firstOrNull() as? X509Certificate ?: return null
                val subject = cert.subjectX500Principal.name
                val issuer = cert.issuerX500Principal.name
                "CN=${subject.substringAfter("CN=").substringBefore(",")}, Issuer=${issuer.substringAfter("CN=").substringBefore(",")}"
            }
        } catch (_: Exception) {
            null
        }
    }
}
