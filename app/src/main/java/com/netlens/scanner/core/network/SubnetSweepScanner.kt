package com.netlens.scanner.core.network

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.channelFlow
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.net.ConnectException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.atomic.AtomicInteger
import javax.inject.Inject
import javax.inject.Singleton

data class SweepHostResult(
    val ip: String,
    val latencyMs: Double?,
    val hostname: String?,
    val method: String,
    val scannedCount: Int,
    val totalCount: Int
)

@Singleton
class SubnetSweepScanner @Inject constructor() {

    private val probePorts = listOf(80, 443, 22, 445, 53, 8080, 62078, 5555)

    fun sweepSubnet(
        cidr: String,
        timeoutMs: Int = 450,
        maxConcurrency: Int = 50
    ): Flow<SweepHostResult> = channelFlow {
        val hosts = NetworkInfoProvider.expandCidrHosts(cidr)
        val total = hosts.size
        val completed = AtomicInteger(0)
        val semaphore = Semaphore(maxConcurrency.coerceIn(10, 100))

        coroutineScope {
            hosts.map { ip ->
                async(Dispatchers.IO) {
                    semaphore.withPermit {
                        val hit = probeHost(ip, timeoutMs)
                        val done = completed.incrementAndGet()
                        if (hit != null) {
                            val rdns = runCatching {
                                val addr = InetAddress.getByName(ip)
                                val name = addr.canonicalHostName
                                if (name != ip) name else null
                            }.getOrNull()
                            send(
                                SweepHostResult(
                                    ip = ip,
                                    latencyMs = hit.first,
                                    hostname = rdns,
                                    method = hit.second,
                                    scannedCount = done,
                                    totalCount = total
                                )
                            )
                        }
                    }
                }
            }.awaitAll()
        }
    }

    private suspend fun probeHost(ip: String, timeoutMs: Int): Pair<Double, String>? =
        withContext(Dispatchers.IO) {
            // 1. Fast ICMP ping via Android system binary
            pingHost(ip)?.let { return@withContext it to "ICMP" }

            // 2. TCP Connect / RST probe (only ECONNREFUSED proves host is alive; EHOSTUNREACH is also ConnectException on Android!)
            for (port in probePorts.take(4)) {
                currentCoroutineContext().ensureActive()
                val start = System.nanoTime()
                try {
                    Socket().use { socket ->
                        socket.connect(InetSocketAddress(ip, port), timeoutMs)
                    }
                    val ms = (System.nanoTime() - start) / 1_000_000.0
                    return@withContext ms to "TCP-OPEN:$port"
                } catch (e: ConnectException) {
                    if (isConnectionRefused(e.message)) {
                        val ms = (System.nanoTime() - start) / 1_000_000.0
                        return@withContext ms to "TCP-RST:$port"
                    }
                } catch (_: Exception) {
                    // Timeout or unreachable - try next probe port
                }
            }
            null
        }

    companion object {
        fun isConnectionRefused(message: String?): Boolean =
            message?.contains("ECONNREFUSED", ignoreCase = true) == true
    }

    private fun pingHost(ip: String): Double? {
        return try {
            val process = ProcessBuilder("/system/bin/ping", "-c", "1", "-W", "1", ip)
                .redirectErrorStream(true)
                .start()
            val output = process.inputStream.bufferedReader().readText()
            val exitCode = process.waitFor()
            if (exitCode == 0) {
                Regex("time=([0-9.]+)\\s*ms").find(output)?.groupValues?.get(1)?.toDoubleOrNull() ?: 1.0
            } else null
        } catch (_: Exception) {
            null
        }
    }
}
