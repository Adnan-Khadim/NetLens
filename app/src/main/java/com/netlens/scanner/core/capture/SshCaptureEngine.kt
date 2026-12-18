package com.netlens.scanner.core.capture

import com.netlens.scanner.core.capture.model.CaptureMode
import com.netlens.scanner.core.capture.model.PacketDirection
import com.netlens.scanner.core.capture.model.SshCaptureConfig
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicBoolean
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Optional remote SSH tcpdump stream reader for full-LAN visibility via an external router or Linux host.
 */
@Singleton
class SshCaptureEngine @Inject constructor(
    private val pcapReader: PcapFileReader
) : CaptureEngine {

    override val mode: CaptureMode = CaptureMode.REMOTE_SSH
    override var interfaceLabel: String = "br-lan"
        private set

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var readerJob: Job? = null
    private var process: Process? = null
    private val paused = AtomicBoolean(false)

    fun start(config: SshCaptureConfig, captureManager: CaptureManager) {
        stop()
        if (config.host.isBlank()) {
            captureManager.reportError("SSH host cannot be blank.")
            return
        }
        interfaceLabel = "${config.host}:${config.iface}"
        paused.set(false)

        captureManager.startSession(
            mode = CaptureMode.REMOTE_SSH,
            interfaceLabel = interfaceLabel,
            linkType = PcapFileWriter.LINKTYPE_ETHERNET,
            engine = this
        )

        readerJob = scope.launch {
            try {
                val cmd = listOf(
                    "ssh",
                    "-o", "BatchMode=yes",
                    "-o", "ConnectTimeout=8",
                    "-o", "StrictHostKeyChecking=accept-new",
                    "-p", config.port.toString(),
                    "${config.username}@${config.host}",
                    "tcpdump", "-U", "-s", "0", "-w", "-", "-i", config.iface
                )
                val proc = ProcessBuilder(cmd)
                    .redirectErrorStream(false)
                    .start()
                process = proc

                pcapReader.readStream(proc.inputStream) { raw ->
                    if (!paused.get()) {
                        captureManager.enqueueRawPacket(
                            rawBytes = raw.rawBytes,
                            timestampMicros = raw.timestampMicros,
                            direction = PacketDirection.LOCAL,
                            linkType = raw.linkType,
                            interfaceLabel = interfaceLabel
                        )
                    }
                    readerJob?.isActive == true
                }

                val errText = proc.errorStream.bufferedReader().readText().trim()
                val exit = proc.waitFor()
                if (exit != 0) {
                    captureManager.reportError(
                        errText.ifBlank { "SSH capture failed (exit $exit). Ensure ssh binary & key auth are configured." }
                    )
                } else {
                    captureManager.stopSession()
                }
            } catch (t: Throwable) {
                captureManager.reportError(
                    t.message ?: "SSH binary unavailable on this device. Use VPN or Root mode."
                )
            }
        }
    }

    override fun pause() {
        paused.set(true)
    }

    override fun resume() {
        paused.set(false)
    }

    override fun stop() {
        readerJob?.cancel()
        readerJob = null
        runCatching { process?.destroyForcibly() }
        process = null
    }
}
