package com.netlens.scanner.core.capture

import com.netlens.scanner.core.capture.model.PacketDirection
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class LatencyTrackerTest {

    @Test
    fun dnsQueryAndResponse_computesLatencyMs() {
        val tracker = LatencyTracker()
        tracker.recordDnsQuery(clientPort = 54321, txId = 0x1234, timestampMicros = 1_000_000L)
        val ms = tracker.matchDnsResponse(clientPort = 54321, txId = 0x1234, responseMicros = 1_024_500L)
        assertEquals(24, ms)

        // Second match on same consumed query returns null
        assertNull(tracker.matchDnsResponse(clientPort = 54321, txId = 0x1234, responseMicros = 1_030_000L))
    }

    @Test
    fun tcpSynAndSynAck_computesRttMs() {
        val tracker = LatencyTracker()
        tracker.recordTcpSyn("10.215.173.1", 55000, "93.184.216.34", 443, 5_000_000L)
        val rtt = tracker.matchTcpSynAck("93.184.216.34", 443, "10.215.173.1", 55000, 5_042_000L)
        assertEquals(42, rtt)
    }

    @Test
    fun tcpRetransmission_detectsDuplicateOrOutOfOrderSeq() {
        val tracker = LatencyTracker()
        val fk = "TCP|10.215.173.1:50000|1.1.1.1:443"

        // First segment: seq 1000..1100
        assertFalse(tracker.checkAndUpdateRetransmit(fk, PacketDirection.OUTBOUND, seq = 1000L, payloadLen = 100))
        // Next in-order segment: seq 1100..1200
        assertFalse(tracker.checkAndUpdateRetransmit(fk, PacketDirection.OUTBOUND, seq = 1100L, payloadLen = 100))
        // Retransmit of seq 1000..1100
        assertTrue(tracker.checkAndUpdateRetransmit(fk, PacketDirection.OUTBOUND, seq = 1000L, payloadLen = 100))
        // Pure ACK (payloadLen == 0) is never a retransmission
        assertFalse(tracker.checkAndUpdateRetransmit(fk, PacketDirection.OUTBOUND, seq = 1000L, payloadLen = 0))
    }
}
