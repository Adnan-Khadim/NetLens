package com.netlens.scanner.core.capture

import com.netlens.scanner.core.capture.model.CapturedFlow
import com.netlens.scanner.core.capture.model.DissectedPacket
import com.netlens.scanner.core.capture.model.PacketSummary
import java.io.BufferedOutputStream
import java.io.File
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Exports a filtered subset of [PacketSummary] entries into a standard libpcap (.pcap) stream
 * and builds ready-to-paste Markdown QA bug-report snippets.
 */
@Singleton
class FilteredPcapExporter @Inject constructor(
    private val pcapReader: PcapFileReader
) {

    fun exportSubset(
        sourcePcap: File,
        filteredPackets: List<PacketSummary>,
        outputStream: OutputStream,
        linkType: Int = PcapFileWriter.LINKTYPE_RAW
    ): Int {
        if (!sourcePcap.exists()) return 0
        var written = 0
        BufferedOutputStream(outputStream, 32 * 1024).use { out ->
            val global = ByteBuffer.allocate(PcapFileWriter.GLOBAL_HEADER_SIZE).order(ByteOrder.LITTLE_ENDIAN)
            global.putInt(PcapFileWriter.MAGIC_LE)
            global.putShort(2.toShort())
            global.putShort(4.toShort())
            global.putInt(0)
            global.putInt(0)
            global.putInt(PcapFileWriter.DEFAULT_SNAPLEN)
            global.putInt(linkType)
            out.write(global.array())

            val recHeader = ByteBuffer.allocate(PcapFileWriter.RECORD_HEADER_SIZE).order(ByteOrder.LITTLE_ENDIAN)
            for (pkt in filteredPackets) {
                if (pkt.pcapFileOffset < PcapFileWriter.GLOBAL_HEADER_SIZE) continue
                val raw = pcapReader.readPacketAt(sourcePcap, pkt.pcapFileOffset) ?: continue
                val inclLen = raw.rawBytes.size.coerceAtMost(PcapFileWriter.DEFAULT_SNAPLEN)
                val tsSec = (raw.timestampMicros / 1_000_000L).toInt()
                val tsUsec = (raw.timestampMicros % 1_000_000L).toInt().coerceAtLeast(0)

                recHeader.clear()
                recHeader.putInt(tsSec)
                recHeader.putInt(tsUsec)
                recHeader.putInt(inclLen)
                recHeader.putInt(raw.origLen.coerceAtLeast(inclLen))
                out.write(recHeader.array())
                out.write(raw.rawBytes, 0, inclLen)
                written++
            }
            out.flush()
        }
        return written
    }

    fun buildPacketQaSummary(packet: DissectedPacket, flow: CapturedFlow?): String {
        val s = packet.summary
        val serverIp = if (s.dstIp.startsWith("10.215.173.") || s.dstIp == "0.0.0.0") s.srcIp else s.dstIp
        val serverPort = if (serverIp == s.dstIp) s.dstPort else s.srcPort
        val anomalies = buildList {
            if (s.tcpFlags?.isError == true) add("RST")
            if (s.hasCleartextRisk) add("Cleartext")
            if (s.dnsRcode != null && s.dnsRcode != 0) add("DNS RCODE=${s.dnsRcode}")
            if (s.httpStatusCode != null && s.httpStatusCode >= 400) add("HTTP ${s.httpStatusCode}")
            if (s.isRetransmit) add("Retransmit")
            if (s.isLegacyTls) add("Legacy TLS")
        }

        return buildString {
            appendLine("### NetLens Packet QA Summary (#${s.id})")
            appendLine("- **App:** ${s.appName ?: "System"}${s.appPackage?.let { " (`$it`)" }.orEmpty()}")
            appendLine("- **Destination:** ${s.dstHostOrSni ?: serverIp} (`$serverIp:$serverPort`)")
            s.serviceLabel?.let { appendLine("- **Service:** $it") }
            appendLine("- **Protocol:** ${s.appProtocol.label}${s.tlsVersion?.let { " ($it)" }.orEmpty()}${s.tlsAlpn?.let { " ALPN=$it" }.orEmpty()}")
            s.ja3Hash?.let { appendLine("- **JA3 Fingerprint:** `$it`") }
            val timingParts = listOfNotNull(
                (s.dnsLatencyMs ?: flow?.dnsLatencyMs)?.let { "DNS=${it}ms" },
                (s.tcpRttMs ?: flow?.tcpRttMs)?.let { "TCP RTT=${it}ms" }
            )
            if (timingParts.isNotEmpty()) appendLine("- **Timing:** ${timingParts.joinToString(" • ")}")
            if (flow != null) {
                appendLine("- **Flow Totals:** ${flow.packetCount} pkts (↑ ${flow.bytesSent} B / ↓ ${flow.bytesReceived} B)")
            } else {
                appendLine("- **Packet Length:** ${s.lengthBytes} B")
            }
            appendLine("- **Anomalies:** ${if (anomalies.isEmpty()) "None" else anomalies.joinToString(", ")}")
        }
    }

    fun buildFilteredQaSummary(
        filterQuery: String,
        packets: List<PacketSummary>,
        flows: List<CapturedFlow>
    ): String {
        val totalBytes = packets.sumOf { it.lengthBytes.toLong() }
        val apps = packets.mapNotNull { it.appName }.distinct()
        val domains = packets.mapNotNull { it.dstHostOrSni }.distinct().take(10)
        val errors = packets.count {
            it.tcpFlags?.isError == true || (it.dnsRcode != null && it.dnsRcode != 0) || (it.httpStatusCode != null && it.httpStatusCode >= 400)
        }
        val cleartext = packets.count { it.hasCleartextRisk }
        val retransmits = packets.count { it.isRetransmit }

        return buildString {
            appendLine("### NetLens Filtered Capture QA Summary")
            appendLine("- **Filter:** `${filterQuery.ifBlank { "All Traffic" }}`")
            appendLine("- **Matched:** ${packets.size} packets (${totalBytes} B) across ${flows.size} flows")
            if (apps.isNotEmpty()) appendLine("- **Apps:** ${apps.take(8).joinToString(", ")}")
            if (domains.isNotEmpty()) appendLine("- **Domains/SNI:** ${domains.joinToString(", ")}")
            appendLine("- **Anomalies:** Errors=$errors, Cleartext=$cleartext, Retransmits=$retransmits")
        }
    }
}
