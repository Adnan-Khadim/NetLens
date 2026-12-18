package com.netlens.scanner.core.network

import android.content.Context
import com.netlens.scanner.core.model.SpeedTestState
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.File
import kotlin.math.abs
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class SpeedTestEngine @Inject constructor(
    @ApplicationContext private val context: Context,
    private val okHttpClient: OkHttpClient
) {
    private val iperfBinary: File
        get() = File(context.applicationInfo.nativeLibraryDir, "libiperf3.so")

    fun isIperfInstalled(): Boolean = iperfBinary.exists() && iperfBinary.canExecute()

    fun runWanSpeedTest(): Flow<SpeedTestState> = flow {
        emit(SpeedTestState(isRunning = true, phase = "Measuring Ping & Jitter..."))

        // 1. Ping & Jitter (5 lightweight HTTPS HEAD probes)
        val latencies = mutableListOf<Double>()
        repeat(5) {
            val start = System.nanoTime()
            runCatching {
                val req = Request.Builder().url("https://speed.cloudflare.com/__down?bytes=0").build()
                okHttpClient.newCall(req).execute().use { }
                latencies.add((System.nanoTime() - start) / 1_000_000.0)
            }
        }
        if (latencies.isEmpty()) {
            emit(SpeedTestState(isRunning = false, phase = "Failed", error = "No internet connectivity"))
            return@flow
        }
        val avgPing = latencies.average()
        val jitter = if (latencies.size > 1) {
            latencies.zipWithNext { a, b -> abs(b - a) }.average()
        } else 0.0

        emit(
            SpeedTestState(
                isRunning = true,
                phase = "Testing Download...",
                pingMs = avgPing,
                jitterMs = jitter
            )
        )

        // 2. Download Test (10 MB payload from Cloudflare Speed endpoint)
        var downloadMbps = 0.0
        runCatching {
            val req = Request.Builder().url("https://speed.cloudflare.com/__down?bytes=10000000").build()
            val start = System.nanoTime()
            var totalBytes = 0L
            okHttpClient.newCall(req).execute().use { resp ->
                val stream = resp.body?.byteStream() ?: return@use
                val buf = ByteArray(32 * 1024)
                var read: Int
                while (stream.read(buf).also { read = it } != -1) {
                    totalBytes += read
                    val sec = (System.nanoTime() - start) / 1_000_000_000.0
                    if (sec > 0.25) {
                        downloadMbps = (totalBytes * 8.0) / (sec * 1_000_000.0)
                    }
                }
            }
            val totalSec = ((System.nanoTime() - start) / 1_000_000_000.0).coerceAtLeast(0.05)
            downloadMbps = (totalBytes * 8.0) / (totalSec * 1_000_000.0)
        }.onFailure {
            emit(SpeedTestState(isRunning = false, phase = "Failed", error = "Download failed: ${it.message}"))
            return@flow
        }

        emit(
            SpeedTestState(
                isRunning = true,
                phase = "Testing Upload...",
                pingMs = avgPing,
                jitterMs = jitter,
                downloadMbps = downloadMbps
            )
        )

        // 3. Upload Test (3 MB payload)
        var uploadMbps = 0.0
        runCatching {
            val payload = ByteArray(3 * 1024 * 1024) { 0x41 }
            val body = payload.toRequestBody("application/octet-stream".toMediaType())
            val req = Request.Builder().url("https://speed.cloudflare.com/__up").post(body).build()
            val start = System.nanoTime()
            okHttpClient.newCall(req).execute().use { }
            val sec = ((System.nanoTime() - start) / 1_000_000_000.0).coerceAtLeast(0.05)
            uploadMbps = (payload.size * 8.0) / (sec * 1_000_000.0)
        }.onFailure {
            uploadMbps = 0.0
        }

        emit(
            SpeedTestState(
                isRunning = false,
                phase = "Completed",
                pingMs = avgPing,
                jitterMs = jitter,
                downloadMbps = downloadMbps,
                uploadMbps = uploadMbps
            )
        )
    }.flowOn(Dispatchers.IO)

    fun runLanIperfTest(serverIp: String, port: Int = 5201): Flow<SpeedTestState> = flow {
        if (!isIperfInstalled()) {
            emit(
                SpeedTestState(
                    isRunning = false,
                    phase = "Unavailable",
                    error = "Bundled libiperf3.so not found in jniLibs/arm64-v8a/. Add arm64 iperf3 binary to run LAN speed tests."
                )
            )
            return@flow
        }
        emit(SpeedTestState(isRunning = true, phase = "Running iperf3 to $serverIp:$port..."))
        try {
            val process = ProcessBuilder(iperfBinary.absolutePath, "-c", serverIp, "-p", port.toString(), "-t", "5")
                .redirectErrorStream(true)
                .start()
            val out = process.inputStream.bufferedReader().readText()
            process.waitFor()
            val mbps = Regex("([0-9.]+)\\s+Mbits/sec").findAll(out).lastOrNull()?.groupValues?.get(1)?.toDoubleOrNull() ?: 0.0
            emit(
                SpeedTestState(
                    isRunning = false,
                    phase = "LAN Test Complete",
                    downloadMbps = mbps,
                    rawOutput = out
                )
            )
        } catch (e: Exception) {
            emit(SpeedTestState(isRunning = false, phase = "Failed", error = e.message))
        }
    }.flowOn(Dispatchers.IO)
}
