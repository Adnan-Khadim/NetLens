package com.netlens.scanner.core.capture

import com.netlens.scanner.core.capture.model.PacketDirection
import com.netlens.scanner.core.capture.model.PacketSummary
import com.netlens.scanner.core.capture.model.Protocol
import com.netlens.scanner.core.capture.model.TcpFlags
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DiagnosticFilterTest {

    private val engine = DisplayFilterEngine()

    private val chromeSlowExt = PacketSummary(
        id = 1L,
        timestampMicros = 1000L,
        direction = PacketDirection.OUTBOUND,
        ipVersion = 4,
        srcIp = "10.215.173.1",
        dstIp = "142.250.190.14",
        srcPort = 51000,
        dstPort = 443,
        transportProtocol = Protocol.TCP,
        appProtocol = Protocol.TLS,
        lengthBytes = 320,
        capturedLengthBytes = 320,
        infoSummary = "Client Hello",
        tcpRttMs = 220,
        isNewDomain = true,
        appName = "Chrome",
        dstHostOrSni = "www.google.com"
    )

    private val chromeResetErr = PacketSummary(
        id = 2L,
        timestampMicros = 2000L,
        direction = PacketDirection.INBOUND,
        ipVersion = 4,
        srcIp = "142.250.190.14",
        dstIp = "10.215.173.1",
        srcPort = 443,
        dstPort = 51000,
        transportProtocol = Protocol.TCP,
        appProtocol = Protocol.TCP,
        lengthBytes = 40,
        capturedLengthBytes = 40,
        infoSummary = "RST",
        tcpFlags = TcpFlags(rst = true, ack = true),
        isRetransmit = true,
        appName = "Chrome"
    )

    private val lanCleartextHttp = PacketSummary(
        id = 3L,
        timestampMicros = 3000L,
        direction = PacketDirection.OUTBOUND,
        ipVersion = 4,
        srcIp = "10.215.173.1",
        dstIp = "192.168.1.1",
        srcPort = 51001,
        dstPort = 80,
        transportProtocol = Protocol.TCP,
        appProtocol = Protocol.HTTP,
        lengthBytes = 150,
        capturedLengthBytes = 150,
        infoSummary = "GET /admin 404",
        httpStatusCode = 404,
        hasCleartextRisk = true,
        appName = "NetLens"
    )

    private val dnsNxDomain = PacketSummary(
        id = 4L,
        timestampMicros = 4000L,
        direction = PacketDirection.INBOUND,
        ipVersion = 4,
        srcIp = "8.8.8.8",
        dstIp = "10.215.173.1",
        srcPort = 53,
        dstPort = 52000,
        transportProtocol = Protocol.UDP,
        appProtocol = Protocol.DNS,
        lengthBytes = 90,
        capturedLengthBytes = 90,
        infoSummary = "DNS Response NXDOMAIN",
        dnsRcode = 3,
        appName = "Chrome"
    )

    @Test
    fun diagnosticPredicates_matchCorrectPackets() {
        val errorsFilter = engine.compile("errors")
        assertFalse(errorsFilter.matches(chromeSlowExt))
        assertTrue(errorsFilter.matches(chromeResetErr))
        assertTrue(errorsFilter.matches(lanCleartextHttp))
        assertTrue(errorsFilter.matches(dnsNxDomain))

        assertTrue(engine.compile("tcp.rst").matches(chromeResetErr))
        assertTrue(engine.compile("tcp.retransmit").matches(chromeResetErr))
        assertTrue(engine.compile("dns.error").matches(dnsNxDomain))
        assertTrue(engine.compile("http.error").matches(lanCleartextHttp))
        assertTrue(engine.compile("cleartext").matches(lanCleartextHttp))

        assertTrue(engine.compile("lan").matches(lanCleartextHttp))
        assertFalse(engine.compile("lan").matches(chromeSlowExt))

        assertTrue(engine.compile("external").matches(chromeSlowExt))
        assertFalse(engine.compile("external").matches(lanCleartextHttp))

        assertTrue(engine.compile("rtt > 150").matches(chromeSlowExt))
        assertFalse(engine.compile("rtt > 150").matches(lanCleartextHttp))

        assertTrue(engine.compile("new_domain").matches(chromeSlowExt))
        assertFalse(engine.compile("new_domain").matches(chromeResetErr))

        val bookmarkedFilter = engine.compile("bookmarked", bookmarkedIds = setOf(2L))
        assertTrue(bookmarkedFilter.matches(chromeResetErr))
        assertFalse(bookmarkedFilter.matches(chromeSlowExt))
    }

    @Test
    fun compoundBooleanExpression_evaluatesCorrectly() {
        val compound = engine.compile("app == chrome && (errors || cleartext)")
        assertFalse(compound.matches(chromeSlowExt))
        assertTrue(compound.matches(chromeResetErr))
        assertTrue(compound.matches(dnsNxDomain))
        assertFalse(compound.matches(lanCleartextHttp))
    }
}
