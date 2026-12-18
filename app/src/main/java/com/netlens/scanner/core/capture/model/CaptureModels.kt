package com.netlens.scanner.core.capture.model

import androidx.compose.runtime.Immutable

enum class CaptureState(val label: String) {
    STOPPED("STOPPED"),
    STARTING("STARTING"),
    RUNNING("LIVE"),
    PAUSED("PAUSED"),
    ERROR("ERROR")
}

enum class CaptureMode(val label: String, val defaultInterface: String) {
    VPN_LOCAL("VPN", "tun0"),
    ROOT_TCPDUMP("ROOT", "wlan0"),
    REMOTE_SSH("SSH", "br-lan")
}

enum class PacketDirection {
    OUTBOUND,
    INBOUND,
    LOCAL
}

enum class Protocol(val label: String) {
    TCP("TCP"),
    UDP("UDP"),
    ICMP("ICMP"),
    ICMPV6("ICMPv6"),
    DNS("DNS"),
    HTTP("HTTP"),
    TLS("TLS"),
    QUIC("QUIC"),
    MDNS("mDNS"),
    SSDP("SSDP"),
    DHCP("DHCP"),
    ARP("ARP"),
    UNKNOWN("UNK")
}

@Immutable
data class TcpFlags(
    val fin: Boolean = false,
    val syn: Boolean = false,
    val rst: Boolean = false,
    val psh: Boolean = false,
    val ack: Boolean = false,
    val urg: Boolean = false
) {
    val isError: Boolean get() = rst

    fun shortLabel(): String {
        val parts = buildList {
            if (syn) add("SYN")
            if (ack) add("ACK")
            if (psh) add("PSH")
            if (fin) add("FIN")
            if (rst) add("RST")
            if (urg) add("URG")
        }
        return if (parts.isEmpty()) "" else "[${parts.joinToString(", ")}]"
    }
}

@Immutable
data class PacketSummary(
    val id: Long,
    val timestampMicros: Long,
    val direction: PacketDirection,
    val ipVersion: Int,
    val srcIp: String,
    val dstIp: String,
    val srcPort: Int,
    val dstPort: Int,
    val transportProtocol: Protocol,
    val appProtocol: Protocol,
    val lengthBytes: Int,
    val capturedLengthBytes: Int,
    val infoSummary: String,
    val tcpFlags: TcpFlags? = null,
    val uid: Int = -1,
    val appName: String? = null,
    val appPackage: String? = null,
    val resolvedDeviceName: String? = null,
    val pcapFileOffset: Long = -1L,
    val hasCleartextRisk: Boolean = false,
    val interfaceLabel: String = "tun0",
    val dstHostOrSni: String? = null,
    val srcMac: String? = null,
    val dstMac: String? = null,
    val flowKey: String = "",
    val dnsLatencyMs: Int? = null,
    val tcpRttMs: Int? = null,
    val isRetransmit: Boolean = false,
    val dnsRcode: Int? = null,
    val httpStatusCode: Int? = null,
    val tlsVersion: String? = null,
    val tlsAlpn: String? = null,
    val ja3Hash: String? = null,
    val isLegacyTls: Boolean = false,
    val isNewDomain: Boolean = false,
    val serviceLabel: String? = null,
    val providerLabel: String? = null,
    val deltaFromPrevFlowPacketMs: Long? = null,
    val dnsTxId: Int? = null,
    val dnsIsResponse: Boolean = false,
    val tcpSeq: Long? = null,
    val tcpPayloadLen: Int = 0
)

@Immutable
data class HeaderNode(
    val title: String,
    val value: String,
    val byteStart: Int,
    val byteLength: Int,
    val children: List<HeaderNode> = emptyList()
)

@Immutable
data class DissectedPacket(
    val summary: PacketSummary,
    val layers: List<HeaderNode>,
    val rawBytes: ByteArray
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is DissectedPacket) return false
        return summary == other.summary && layers == other.layers && rawBytes.contentEquals(other.rawBytes)
    }

    override fun hashCode(): Int {
        var result = summary.hashCode()
        result = 31 * result + layers.hashCode()
        result = 31 * result + rawBytes.contentHashCode()
        return result
    }
}

@Immutable
data class CapturedFlow(
    val flowKey: String,
    val uid: Int,
    val appName: String,
    val appPackage: String?,
    val srcIp: String,
    val srcPort: Int,
    val dstIp: String,
    val dstPort: Int,
    val dstHostOrSni: String?,
    val resolvedDeviceName: String?,
    val protocol: Protocol,
    val bytesSent: Long,
    val bytesReceived: Long,
    val packetCount: Int,
    val hasCleartextRisk: Boolean,
    val hasPlainDnsRisk: Boolean = false,
    val lastSeenMicros: Long,
    val dnsLatencyMs: Int? = null,
    val tcpRttMs: Int? = null,
    val tlsVersion: String? = null,
    val tlsAlpn: String? = null,
    val serviceLabel: String? = null,
    val providerLabel: String? = null,
    val hasError: Boolean = false,
    val retransmitCount: Int = 0,
    val isNewDomain: Boolean = false
) {
    val totalBytes: Long get() = bytesSent + bytesReceived
}

@Immutable
data class AppTrafficSummary(
    val uid: Int,
    val appName: String,
    val appPackage: String?,
    val bytesSent: Long,
    val bytesReceived: Long,
    val flowCount: Int,
    val packetCount: Int,
    val domains: List<String>,
    val hasCleartextRisk: Boolean,
    val hasPlainDnsRisk: Boolean
) {
    val totalBytes: Long get() = bytesSent + bytesReceived
}

@Immutable
data class TrafficStats(
    val totalPackets: Long = 0,
    val totalBytes: Long = 0,
    val bytesSent: Long = 0,
    val bytesReceived: Long = 0,
    val packetsPerSecond: Int = 0,
    val bytesPerSecond: Long = 0,
    val bytesSentPerSec: Long = 0,
    val bytesReceivedPerSec: Long = 0,
    val droppedPackets: Long = 0,
    val cleartextCount: Long = 0,
    val tcpResetCount: Long = 0,
    val dnsFailureCount: Long = 0,
    val legacyTlsCount: Long = 0,
    val retransmitCount: Long = 0,
    val protocolCounts: Map<Protocol, Long> = emptyMap()
)

@Immutable
data class SavedFilterPreset(
    val label: String,
    val expression: String
)

@Immutable
data class AutoStopConfig(
    val maxSizeMb: Int = 0,
    val maxDurationMin: Int = 0,
    val lowBatteryGuard: Boolean = true
)

@Immutable
data class StreamChunk(
    val packetId: Long,
    val timestampMicros: Long,
    val direction: PacketDirection,
    val bytes: ByteArray,
    val isLikelyEncrypted: Boolean
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is StreamChunk) return false
        return packetId == other.packetId &&
            timestampMicros == other.timestampMicros &&
            direction == other.direction &&
            isLikelyEncrypted == other.isLikelyEncrypted &&
            bytes.contentEquals(other.bytes)
    }

    override fun hashCode(): Int {
        var result = packetId.hashCode()
        result = 31 * result + timestampMicros.hashCode()
        result = 31 * result + direction.hashCode()
        result = 31 * result + bytes.contentHashCode()
        result = 31 * result + isLikelyEncrypted.hashCode()
        return result
    }
}

@Immutable
data class SshCaptureConfig(
    val host: String = "",
    val port: Int = 22,
    val username: String = "root",
    val iface: String = "br-lan"
)

data class PassiveHostObservation(
    val ip: String,
    val mac: String? = null,
    val hostname: String? = null,
    val source: String
)

@Immutable
data class CaptureSnapshot(
    val state: CaptureState = CaptureState.STOPPED,
    val mode: CaptureMode = CaptureMode.VPN_LOCAL,
    val interfaceLabel: String = "tun0",
    val pcapFilePath: String? = null,
    val errorMessage: String? = null,
    val stats: TrafficStats = TrafficStats(),
    val packets: List<PacketSummary> = emptyList(),
    val flows: List<CapturedFlow> = emptyList(),
    val apps: List<AppTrafficSummary> = emptyList()
)
