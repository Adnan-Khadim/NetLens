package com.netlens.scanner.core.capture

import com.netlens.scanner.core.capture.model.PacketSummary

/**
 * Thread-safe bounded circular buffer holding up to [capacity] [PacketSummary] entries in RAM.
 */
class PacketRingBuffer(private val capacity: Int = DEFAULT_CAPACITY) {

    private val lock = Any()
    private val ring = ArrayDeque<PacketSummary>(capacity.coerceAtLeast(16))

    fun add(summary: PacketSummary) {
        synchronized(lock) {
            if (ring.size >= capacity) {
                ring.removeFirst()
            }
            ring.addLast(summary)
        }
    }

    fun snapshot(): List<PacketSummary> = synchronized(lock) {
        ring.toList()
    }

    fun forFlow(flowKey: String): List<PacketSummary> = synchronized(lock) {
        if (flowKey.isBlank()) return emptyList()
        ring.filter { it.flowKey == flowKey }
    }

    fun size(): Int = synchronized(lock) { ring.size }

    fun clear() {
        synchronized(lock) {
            ring.clear()
        }
    }

    companion object {
        const val DEFAULT_CAPACITY = 10_000
    }
}
