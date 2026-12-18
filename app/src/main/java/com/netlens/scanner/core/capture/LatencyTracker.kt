package com.netlens.scanner.core.capture

import com.netlens.scanner.core.capture.model.PacketDirection
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Pure-Kotlin bounded LRU tracker for DNS lookup latency, TCP handshake RTT,
 * TCP retransmissions, and inter-packet flow deltas.
 */
@Singleton
class LatencyTracker @Inject constructor() {

    private val lock = Any()

    private val dnsQueries = boundedMap<String, Long>(MAX_DNS_ENTRIES)
    private val tcpSyns = boundedMap<String, Long>(MAX_FLOW_ENTRIES)
    private val tcpMaxEndSeq = boundedMap<String, Long>(MAX_FLOW_ENTRIES)
    private val flowLastTimestampMicros = boundedMap<String, Long>(MAX_FLOW_ENTRIES)

    fun recordDnsQuery(clientPort: Int, txId: Int, timestampMicros: Long) {
        if (clientPort <= 0) return
        val key = "$clientPort:$txId"
        synchronized(lock) {
            dnsQueries[key] = timestampMicros
        }
    }

    fun matchDnsResponse(clientPort: Int, txId: Int, responseMicros: Long): Int? {
        if (clientPort <= 0) return null
        val key = "$clientPort:$txId"
        val reqMicros = synchronized(lock) { dnsQueries.remove(key) } ?: return null
        val diffMicros = responseMicros - reqMicros
        if (diffMicros < 0L || diffMicros > DNS_EXPIRY_MICROS) return null
        return (diffMicros / 1000L).toInt().coerceAtLeast(0)
    }

    fun recordTcpSyn(
        srcIp: String,
        srcPort: Int,
        dstIp: String,
        dstPort: Int,
        timestampMicros: Long
    ) {
        val key = "$srcIp:$srcPort->$dstIp:$dstPort"
        synchronized(lock) {
            tcpSyns[key] = timestampMicros
        }
    }

    /**
     * Matches an inbound SYN-ACK (`srcIp:srcPort -> dstIp:dstPort`) against the earlier
     * outbound SYN (`dstIp:dstPort -> srcIp:srcPort`) to compute handshake RTT in milliseconds.
     */
    fun matchTcpSynAck(
        srcIp: String,
        srcPort: Int,
        dstIp: String,
        dstPort: Int,
        synAckMicros: Long
    ): Int? {
        val reverseKey = "$dstIp:$dstPort->$srcIp:$srcPort"
        val synMicros = synchronized(lock) { tcpSyns.remove(reverseKey) } ?: return null
        val diffMicros = synAckMicros - synMicros
        if (diffMicros < 0L || diffMicros > TCP_SYN_EXPIRY_MICROS) return null
        return (diffMicros / 1000L).toInt().coerceAtLeast(0)
    }

    /**
     * Tracks highest `seq + payloadLen` per `(flowKey, direction)` and returns `true` when
     * a non-empty TCP payload segment arrives with `seq` strictly behind the highest seen end sequence
     * (handling 32-bit sequence wrap-around).
     */
    fun checkAndUpdateRetransmit(
        flowKey: String,
        direction: PacketDirection,
        seq: Long,
        payloadLen: Int
    ): Boolean {
        if (payloadLen <= 0 || flowKey.isBlank()) return false
        val key = "$flowKey|${direction.name}"
        val endSeq = (seq + payloadLen.toLong()) and 0xFFFF_FFFFL

        synchronized(lock) {
            val prevMaxEnd = tcpMaxEndSeq[key]
            if (prevMaxEnd == null) {
                tcpMaxEndSeq[key] = endSeq
                return false
            }
            // Signed 32-bit comparison for wrap-safe sequence ordering
            val seqBehindMax = (seq.toInt() - prevMaxEnd.toInt()) < 0
            if ((endSeq.toInt() - prevMaxEnd.toInt()) > 0) {
                tcpMaxEndSeq[key] = endSeq
            }
            return seqBehindMax
        }
    }

    fun recordFlowTimestampAndGetDeltaMs(flowKey: String, timestampMicros: Long): Long? {
        if (flowKey.isBlank()) return null
        synchronized(lock) {
            val prev = flowLastTimestampMicros[flowKey]
            flowLastTimestampMicros[flowKey] = timestampMicros
            return if (prev != null && timestampMicros >= prev) {
                (timestampMicros - prev) / 1000L
            } else {
                null
            }
        }
    }

    fun clear() {
        synchronized(lock) {
            dnsQueries.clear()
            tcpSyns.clear()
            tcpMaxEndSeq.clear()
            flowLastTimestampMicros.clear()
        }
    }

    private fun <K, V> boundedMap(maxSize: Int): MutableMap<K, V> =
        object : LinkedHashMap<K, V>(maxSize.coerceAtMost(256), 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<K, V>?): Boolean =
                size > maxSize
        }

    companion object {
        const val MAX_DNS_ENTRIES = 1_000
        const val MAX_FLOW_ENTRIES = 2_000
        private const val DNS_EXPIRY_MICROS = 15_000_000L
        private const val TCP_SYN_EXPIRY_MICROS = 30_000_000L
    }
}
