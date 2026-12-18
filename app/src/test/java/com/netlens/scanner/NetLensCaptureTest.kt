package com.netlens.scanner

import com.netlens.scanner.core.capture.AnalysisReportBuilder
import com.netlens.scanner.core.capture.DisplayFilterEngine
import com.netlens.scanner.core.capture.PacketDissector
import com.netlens.scanner.core.capture.PacketRingBuffer
import com.netlens.scanner.core.capture.PcapFileReader
import com.netlens.scanner.core.capture.PcapFileWriter
import com.netlens.scanner.core.capture.model.CapturedFlow
import com.netlens.scanner.core.capture.model.PacketDirection
import com.netlens.scanner.core.capture.model.PacketSummary
import com.netlens.scanner.core.capture.model.Protocol
import com.netlens.scanner.core.capture.model.TcpFlags
import com.netlens.scanner.core.database.SavedAnalysisEntity
import com.netlens.scanner.core.intelligence.SecurityCenterEngine
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder

class NetLensCaptureTest {

    @Test
    fun pcapWriterAndReader_roundTripAndRandomAccess() {
        val tempFile = File.createTempFile("netlens_test_", ".pcap")
        try {
            val writer = PcapFileWriter()
            val reader = PcapFileReader()

            val pkt1 = buildIpv4UdpPacket("10.215.173.1", "8.8.8.8", 54321, 53, byteArrayOf(1, 2, 3, 4))
            val pkt2 = buildIpv4TcpPacket("10.215.173.1", "93.184.216.34", 51111, 80, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".toByteArray())

            writer.open(tempFile, PcapFileWriter.LINKTYPE_RAW)
            val off1 = writer.writePacket(pkt1, 1_700_000_000_123_456L)
            val off2 = writer.writePacket(pkt2, 1_700_000_001_654_321L)
            writer.close()

            assertEquals(24L, off1)
            assertEquals(24L + 16L + pkt1.size, off2)

            val all = tempFile.inputStream().use { reader.readAllPackets(it) }
            assertEquals(2, all.size)
            assertArrayEquals(pkt1, all[0].rawBytes)
            assertArrayEquals(pkt2, all[1].rawBytes)
            assertEquals(PcapFileWriter.LINKTYPE_RAW, all[0].linkType)

            val random2 = reader.readPacketAt(tempFile, off2)
            assertNotNull(random2)
            assertArrayEquals(pkt2, random2!!.rawBytes)
            assertEquals(1_700_000_001_654_321L, random2.timestampMicros)
        } finally {
            tempFile.delete()
        }
    }

    @Test
    fun dissector_extractsTlsClientHelloSni() {
        val dissector = PacketDissector()
        val sniHost = "api.example.com"
        val clientHello = buildTlsClientHello(sniHost)
        val raw = buildIpv4TcpPacket("10.215.173.1", "93.184.216.34", 55000, 443, clientHello)

        val dissected = dissector.dissect(raw, packetId = 7L, timestampMicros = 1_000_000L)
        assertEquals(Protocol.TCP, dissected.summary.transportProtocol)
        assertEquals(Protocol.TLS, dissected.summary.appProtocol)
        assertEquals(sniHost, dissected.summary.dstHostOrSni)
        assertFalse(dissected.summary.hasCleartextRisk)
        assertTrue(dissected.layers.any { it.title.contains("Transport Layer Security") })
        assertTrue(dissected.summary.infoSummary.contains("api.example.com"))
    }

    @Test
    fun dissector_parsesDnsResponseWithPointerAndPopulatesCache() {
        val dissector = PacketDissector()
        val dnsPayload = buildDnsResponseWithPointer("example.com", byteArrayOf(93.toByte(), 184.toByte(), 216.toByte(), 34.toByte()))
        val raw = buildIpv4UdpPacket("8.8.8.8", "10.215.173.1", 53, 49152, dnsPayload)

        val dissected = dissector.dissect(raw, packetId = 12L, timestampMicros = 2_000_000L, direction = PacketDirection.INBOUND)
        assertEquals(Protocol.UDP, dissected.summary.transportProtocol)
        assertEquals(Protocol.DNS, dissected.summary.appProtocol)
        assertEquals("example.com", dissected.summary.dstHostOrSni)
        assertTrue(dissected.summary.infoSummary.contains("93.184.216.34"))
        assertEquals("example.com", dissector.lookupCachedDomain("93.184.216.34"))
    }

    @Test
    fun dissector_detectsHttpCleartextRisk() {
        val dissector = PacketDissector()
        val httpBytes = "GET /login HTTP/1.1\r\nHost: router.local\r\nUser-Agent: NetLens\r\n\r\n".toByteArray()
        val raw = buildIpv4TcpPacket("10.215.173.1", "192.168.1.1", 40123, 80, httpBytes)

        val dissected = dissector.dissect(raw, packetId = 3L, timestampMicros = 3_000_000L)
        assertEquals(Protocol.HTTP, dissected.summary.appProtocol)
        assertTrue(dissected.summary.hasCleartextRisk)
        assertEquals("router.local", dissected.summary.dstHostOrSni)
        assertTrue(dissected.summary.infoSummary.contains("GET /login"))
    }

    @Test
    fun dissector_parsesEthernetArpAndHandlesTruncatedInput() {
        val dissector = PacketDissector()
        val ethArp = buildEthernetArpReply(
            senderMac = byteArrayOf(0xAA.toByte(), 0xBB.toByte(), 0xCC.toByte(), 0x11, 0x22, 0x33),
            senderIp = byteArrayOf(192.toByte(), 168.toByte(), 1, 1),
            targetMac = byteArrayOf(0x11, 0x22, 0x33, 0x44, 0x55, 0x66),
            targetIp = byteArrayOf(192.toByte(), 168.toByte(), 1, 50)
        )
        val arpDissected = dissector.dissect(
            rawBytes = ethArp,
            packetId = 1L,
            timestampMicros = 500_000L,
            linkType = PcapFileWriter.LINKTYPE_ETHERNET,
            interfaceLabel = "wlan0"
        )
        assertEquals(Protocol.ARP, arpDissected.summary.appProtocol)
        assertEquals("192.168.1.1", arpDissected.summary.srcIp)
        assertEquals("AA:BB:CC:11:22:33", arpDissected.summary.srcMac)

        // Truncated/garbage bytes must not throw
        val garbage = dissector.dissect(byteArrayOf(0x45, 0x00, 0x01), packetId = 2L, timestampMicros = 600_000L)
        assertEquals(3, garbage.summary.lengthBytes)
    }

    @Test
    fun displayFilterEngine_evaluatesBooleanAndPlainTextQueries() {
        val engine = DisplayFilterEngine()
        val tlsPkt = PacketSummary(
            id = 1L,
            timestampMicros = 1000L,
            direction = PacketDirection.OUTBOUND,
            ipVersion = 4,
            srcIp = "10.215.173.1",
            dstIp = "93.184.216.34",
            srcPort = 52000,
            dstPort = 443,
            transportProtocol = Protocol.TCP,
            appProtocol = Protocol.TLS,
            lengthBytes = 250,
            capturedLengthBytes = 250,
            infoSummary = "Client Hello SNI=api.example.com",
            appName = "Chrome",
            dstHostOrSni = "api.example.com"
        )
        val httpPkt = PacketSummary(
            id = 2L,
            timestampMicros = 2000L,
            direction = PacketDirection.OUTBOUND,
            ipVersion = 4,
            srcIp = "10.215.173.1",
            dstIp = "192.168.1.1",
            srcPort = 52001,
            dstPort = 80,
            transportProtocol = Protocol.TCP,
            appProtocol = Protocol.HTTP,
            lengthBytes = 140,
            capturedLengthBytes = 140,
            infoSummary = "GET /status",
            tcpFlags = TcpFlags(psh = true, ack = true),
            appName = "NetLens",
            hasCleartextRisk = true
        )

        val tlsOrDns = engine.compile("tls || dns")
        assertTrue(tlsOrDns.matches(tlsPkt))
        assertFalse(tlsOrDns.matches(httpPkt))

        val tcpNot443 = engine.compile("tcp && !port == 443")
        assertFalse(tcpNot443.matches(tlsPkt))
        assertTrue(tcpNot443.matches(httpPkt))

        val appFilter = engine.compile("ip == 192.168.1.1 && (http || cleartext)")
        assertTrue(appFilter.matches(httpPkt))
        assertFalse(appFilter.matches(tlsPkt))

        val plainSearch = engine.compile("api.example")
        assertTrue(plainSearch.matches(tlsPkt))
        assertFalse(plainSearch.matches(httpPkt))
    }

    @Test
    fun packetRingBuffer_enforcesBoundedCapacity() {
        val buffer = PacketRingBuffer(capacity = 16)
        for (i in 1L..30L) {
            buffer.add(
                PacketSummary(
                    id = i,
                    timestampMicros = i * 1000L,
                    direction = PacketDirection.OUTBOUND,
                    ipVersion = 4,
                    srcIp = "10.0.0.1",
                    dstIp = "1.1.1.1",
                    srcPort = 1000 + i.toInt(),
                    dstPort = 443,
                    transportProtocol = Protocol.TCP,
                    appProtocol = Protocol.TLS,
                    lengthBytes = 64,
                    capturedLengthBytes = 64,
                    infoSummary = "pkt $i"
                )
            )
        }
        val snap = buffer.snapshot()
        assertEquals(16, snap.size)
        assertEquals(15L, snap.first().id)
        assertEquals(30L, snap.last().id)
    }

    @Test
    fun securityCenter_auditsPassiveCleartextFlows() {
        val engine = SecurityCenterEngine()
        val httpFlow = CapturedFlow(
            flowKey = "TCP|10.0.0.2:5000|192.168.1.1:80",
            uid = 10123,
            appName = "LegacyApp",
            appPackage = "com.example.legacy",
            srcIp = "10.0.0.2",
            srcPort = 5000,
            dstIp = "192.168.1.1",
            dstPort = 80,
            dstHostOrSni = "router.local",
            resolvedDeviceName = "Router",
            protocol = Protocol.HTTP,
            bytesSent = 512,
            bytesReceived = 2048,
            packetCount = 12,
            hasCleartextRisk = true,
            hasPlainDnsRisk = false,
            lastSeenMicros = 1_000_000L
        )
        val findings = engine.auditPassiveFlows(listOf(httpFlow))
        assertEquals(1, findings.size)
        assertEquals("MEDIUM", findings.first().severity)
        assertTrue(findings.first().title.contains("Cleartext HTTP"))
    }

    @Test
    fun analysisReportBuilder_generatesMarkdownAndValidJson() {
        val builder = AnalysisReportBuilder()
        val analysis = SavedAnalysisEntity(
            id = 1L,
            title = "Home LAN Audit",
            sourceType = "LIVE_CAPTURE",
            networkSsid = "HomeWiFi",
            notes = "Evening capture check",
            createdAt = 1_700_000_000_000L,
            totalPackets = 420L,
            totalBytes = 128_000L,
            flowCount = 18,
            riskCount = 1,
            protocolBreakdownJson = builder.encodeProtocolCounts(mapOf("TLS" to 300L, "DNS" to 120L)),
            topDomainsCsv = "api.example.com, dns.google",
            topAppsCsv = "Chrome, NetLens",
            findingsSummaryJson = "[]",
            pcapFilePath = "/tmp/test.pcap",
            reportFilePath = "/tmp/analysis.md"
        )

        val md = builder.buildMarkdownReport(analysis)
        assertTrue(md.contains("# NetLens Analysis Report: Home LAN Audit"))
        assertTrue(md.contains("HomeWiFi"))
        assertTrue(md.contains("**TLS:** 300"))
        assertTrue(md.contains("api.example.com"))

        val jsonText = builder.buildJsonReport(analysis)
        val parsed = Json.parseToJsonElement(jsonText).jsonObject
        assertEquals("Home LAN Audit", parsed["title"]?.jsonPrimitive?.content)
        assertEquals("420", parsed["totalPackets"]?.jsonPrimitive?.content)
    }

    private fun buildIpv4TcpPacket(
        srcIp: String,
        dstIp: String,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray {
        val totalLen = 20 + 20 + payload.size
        val buf = ByteBuffer.allocate(totalLen).order(ByteOrder.BIG_ENDIAN)
        buf.put(0x45.toByte())
        buf.put(0x00.toByte())
        buf.putShort(totalLen.toShort())
        buf.putShort(1)
        buf.putShort(0x4000.toShort())
        buf.put(64.toByte())
        buf.put(6.toByte())
        buf.putShort(0)
        buf.put(ipToBytes(srcIp))
        buf.put(ipToBytes(dstIp))

        buf.putShort(srcPort.toShort())
        buf.putShort(dstPort.toShort())
        buf.putInt(1000)
        buf.putInt(2000)
        buf.put(0x50.toByte())
        buf.put(0x18.toByte()) // PSH + ACK
        buf.putShort(65535.toShort())
        buf.putShort(0)
        buf.putShort(0)
        buf.put(payload)
        return buf.array()
    }

    private fun buildIpv4UdpPacket(
        srcIp: String,
        dstIp: String,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray {
        val totalLen = 20 + 8 + payload.size
        val buf = ByteBuffer.allocate(totalLen).order(ByteOrder.BIG_ENDIAN)
        buf.put(0x45.toByte())
        buf.put(0x00.toByte())
        buf.putShort(totalLen.toShort())
        buf.putShort(2)
        buf.putShort(0x4000.toShort())
        buf.put(64.toByte())
        buf.put(17.toByte())
        buf.putShort(0)
        buf.put(ipToBytes(srcIp))
        buf.put(ipToBytes(dstIp))

        buf.putShort(srcPort.toShort())
        buf.putShort(dstPort.toShort())
        buf.putShort((8 + payload.size).toShort())
        buf.putShort(0)
        buf.put(payload)
        return buf.array()
    }

    private fun buildTlsClientHello(hostname: String): ByteArray {
        val nameBytes = hostname.toByteArray(Charsets.US_ASCII)
        val sniExtBody = ByteBuffer.allocate(5 + nameBytes.size).order(ByteOrder.BIG_ENDIAN)
            .putShort((3 + nameBytes.size).toShort())
            .put(0x00.toByte())
            .putShort(nameBytes.size.toShort())
            .put(nameBytes)
            .array()

        val extBlock = ByteBuffer.allocate(4 + sniExtBody.size).order(ByteOrder.BIG_ENDIAN)
            .putShort(0x0000)
            .putShort(sniExtBody.size.toShort())
            .put(sniExtBody)
            .array()

        val body = ByteArrayOutputStream()
        body.write(byteArrayOf(0x03, 0x03)) // TLS 1.2
        body.write(ByteArray(32))            // Random
        body.write(0)                        // Session ID len = 0
        body.write(byteArrayOf(0x00, 0x02, 0x13, 0x01)) // 1 cipher suite
        body.write(byteArrayOf(0x01, 0x00)) // 1 compression method
        body.write(byteArrayOf(((extBlock.size ushr 8) and 0xFF).toByte(), (extBlock.size and 0xFF).toByte()))
        body.write(extBlock)
        val bodyBytes = body.toByteArray()

        val handshakeLen = bodyBytes.size
        val recordLen = 4 + handshakeLen
        val rec = ByteArrayOutputStream()
        rec.write(0x16) // Handshake
        rec.write(byteArrayOf(0x03, 0x01))
        rec.write(byteArrayOf(((recordLen ushr 8) and 0xFF).toByte(), (recordLen and 0xFF).toByte()))
        rec.write(0x01) // ClientHello
        rec.write(byteArrayOf(((handshakeLen ushr 16) and 0xFF).toByte(), ((handshakeLen ushr 8) and 0xFF).toByte(), (handshakeLen and 0xFF).toByte()))
        rec.write(bodyBytes)
        return rec.toByteArray()
    }

    private fun buildDnsResponseWithPointer(domain: String, answerIp: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        // DNS Header (12 bytes)
        out.write(byteArrayOf(0x12, 0x34)) // txId
        out.write(byteArrayOf(0x81.toByte(), 0x80.toByte())) // response
        out.write(byteArrayOf(0x00, 0x01)) // QDCOUNT = 1
        out.write(byteArrayOf(0x00, 0x01)) // ANCOUNT = 1
        out.write(byteArrayOf(0x00, 0x00, 0x00, 0x00))
        // Question QNAME
        domain.split(".").forEach { label ->
            val b = label.toByteArray(Charsets.US_ASCII)
            out.write(b.size)
            out.write(b)
        }
        out.write(0) // root
        out.write(byteArrayOf(0x00, 0x01, 0x00, 0x01)) // QTYPE A, QCLASS IN
        // Answer with compression pointer 0xC00C -> offset 12
        out.write(byteArrayOf(0xC0.toByte(), 0x0C))
        out.write(byteArrayOf(0x00, 0x01, 0x00, 0x01)) // TYPE A, CLASS IN
        out.write(byteArrayOf(0x00, 0x00, 0x00, 0x3C)) // TTL 60
        out.write(byteArrayOf(0x00, 0x04)) // RDLENGTH 4
        out.write(answerIp)
        return out.toByteArray()
    }

    private fun buildEthernetArpReply(
        senderMac: ByteArray,
        senderIp: ByteArray,
        targetMac: ByteArray,
        targetIp: ByteArray
    ): ByteArray {
        val buf = ByteBuffer.allocate(14 + 28).order(ByteOrder.BIG_ENDIAN)
        buf.put(targetMac)
        buf.put(senderMac)
        buf.putShort(0x0806)
        buf.putShort(1)      // Ethernet
        buf.putShort(0x0800) // IPv4
        buf.put(6.toByte())
        buf.put(4.toByte())
        buf.putShort(2)      // Reply
        buf.put(senderMac)
        buf.put(senderIp)
        buf.put(targetMac)
        buf.put(targetIp)
        return buf.array()
    }

    private fun ipToBytes(ip: String): ByteArray =
        ip.split(".").map { it.toInt().toByte() }.toByteArray()
}
