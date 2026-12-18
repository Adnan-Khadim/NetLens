package com.netlens.scanner.core.capture

import com.netlens.scanner.core.capture.model.DissectedPacket
import com.netlens.scanner.data.NetLensRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import java.util.concurrent.ConcurrentHashMap
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Feeds passively observed LAN hosts (mDNS, SSDP, DHCP, ARP, local IP traffic) into
 * [NetLensRepository] without overwriting user-set trust tags or custom labels.
 */
@Singleton
class PassiveHostBridge @Inject constructor(
    private val repository: NetLensRepository,
    private val dissector: PacketDissector
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lastSeenCache = ConcurrentHashMap<String, Long>()

    fun onPacketDissected(packet: DissectedPacket) {
        val obs = dissector.extractPassiveObservation(packet) ?: return
        if (obs.ip.startsWith("10.215.173.")) return // ignore virtual VPN TUN interface

        val now = System.currentTimeMillis()
        val prev = lastSeenCache[obs.ip] ?: 0L
        val hasNewIdentity = !obs.mac.isNullOrBlank() || !obs.hostname.isNullOrBlank()
        if (!hasNewIdentity && now - prev < THROTTLE_MS) return
        if (now - prev < 5_000L && prev != 0L) return

        if (lastSeenCache.size > 1024) lastSeenCache.clear()
        lastSeenCache[obs.ip] = now

        scope.launch {
            runCatching {
                repository.upsertPassiveHost(
                    ip = obs.ip,
                    mac = obs.mac,
                    hostname = obs.hostname,
                    source = obs.source
                )
            }
        }
    }

    companion object {
        private const val THROTTLE_MS = 30_000L
    }
}
