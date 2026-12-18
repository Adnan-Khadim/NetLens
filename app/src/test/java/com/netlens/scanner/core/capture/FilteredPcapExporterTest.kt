package com.netlens.scanner.core.capture

import com.netlens.scanner.core.capture.model.PacketDirection
import com.netlens.scanner.core.capture.model.PacketSummary
import com.netlens.scanner.core.capture.model.Protocol
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder

class FilteredPcapExporterTest {

    @Test
    fun exportSubset_writesOnlyFilteredPacketsWithIntactBytesAndTimestamps() {
        val sourceFile = File.createTempFile("netlens_src_", ".pcap")
        val subsetFile = File.createTempFile("netlens_sub_", ".pcap")
        try {
            val writer = PcapFileWriter()
            val reader = PcapFileReader()
            val exporter = FilteredPcapExporter(reader)
            val summaries = ArrayList<PacketSummary>(20)

            writer.open(sourceFile, PcapFileWriter.LINKTYPE_RAW)
            for (i in 1..20) {
                val isDns = i <= 5
                val raw = if (isDns) {
                    buildUdp("10.215.173.1", "8.8.8.8", 50000 + i, 53, byteArrayOf(i.toByte(), 0x10, 0x20))
                } else {
                    buildUdp("10.215.173.1", "1.1.1.1", 50000 + i, 443, byteArrayOf(i.toByte(), 0x55, 0x66, 0x77))
                }
                val ts = 1_700_000_000_000_000L + i * 100_000L
                val offset = writer.writePacket(raw, ts)
                summaries.add(
                    PacketSummary(
                        id = i.toLong(),
                        timestampMicros = ts,
                        direction = PacketDirection.OUTBOUND,
                        ipVersion = 4,
                        srcIp = "10.215.173.1",
                        dstIp = if (isDns) "8.8.8.8" else "1.1.1.1",
                        srcPort = 50000 + i,
                        dstPort = if (isDns) 53 else 443,
                        transportProtocol = Protocol.UDP,
                        appProtocol = if (isDns) Protocol.DNS else Protocol.QUIC,
                        lengthBytes = raw.size,
                        capturedLengthBytes = raw.size,
                        infoSummary = "pkt $i",
                        pcapFileOffset = offset
                    )
                )
            }
            writer.close()

            val dnsOnly = summaries.filter { it.appProtocol == Protocol.DNS }
            assertEquals(5, dnsOnly.size)

            val exportedCount = subsetFile.outputStream().use { out ->
                exporter.exportSubset(sourceFile, dnsOnly, out, PcapFileWriter.LINKTYPE_RAW)
            }
            assertEquals(5, exportedCount)

            val readBack = subsetFile.inputStream().use { reader.readAllPackets(it) }
            assertEquals(5, readBack.size)
            readBack.forEachIndexed { idx, pkt ->
                val expectedRaw = buildUdp("10.215.173.1", "8.8.8.8", 50001 + idx, 53, byteArrayOf((idx + 1).toByte(), 0x10, 0x20))
                assertArrayEquals(expectedRaw, pkt.rawBytes)
                assertEquals(dnsOnly[idx].timestampMicros, pkt.timestampMicros)
            }
        } finally {
            sourceFile.delete()
            subsetFile.delete()
        }
    }

    private fun buildUdp(srcIp: String, dstIp: String, srcPort: Int, dstPort: Int, payload: ByteArray): ByteArray {
        val totalLen = 28 + payload.size
        val buf = ByteBuffer.allocate(totalLen).order(ByteOrder.BIG_ENDIAN)
        buf.put(0x45.toByte())
        buf.put(0.toByte())
        buf.putShort(totalLen.toShort())
        buf.putShort(1)
        buf.putShort(0x4000.toShort())
        buf.put(64.toByte())
        buf.put(17.toByte())
        buf.putShort(0)
        srcIp.split(".").forEach { buf.put(it.toInt().toByte()) }
        dstIp.split(".").forEach { buf.put(it.toInt().toByte()) }
        buf.putShort(srcPort.toShort())
        buf.putShort(dstPort.toShort())
        buf.putShort((8 + payload.size).toShort())
        buf.putShort(0)
        buf.put(payload)
        return buf.array()
    }
}
