package com.netlens.scanner.core.capture

import android.content.Context
import com.netlens.scanner.core.capture.model.CaptureMode
import com.netlens.scanner.core.capture.model.PacketDirection
import com.netlens.scanner.core.privilege.PrivilegeManager
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Root-mode packet capture engine launching `tcpdump` (bundled `libtcpdump.so` or system `tcpdump`)
 * via `su` and streaming live libpcap stdout into [CaptureManager].
 */
@Singleton
class RootTcpdumpEngine @Inject constructor(
    @ApplicationContext private val context: Context,
    private val privilegeManager: PrivilegeManager,
    private val pcapReader: PcapFileReader
) : CaptureEngine {

    override val mode: CaptureMode = CaptureMode.ROOT_TCPDUMP
    override var interfaceLabel: String = "wlan0"
        private set

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var readerJob: Job? = null
    private var process: Process? = null
    private val paused = AtomicBoolean(false)

    fun resolveTcpdumpBinary(): String? {
        val bundled = File(context.applicationInfo.nativeLibraryDir, "libtcpdump.so")
        if (bundled.exists() && bundled.canExecute()) return bundled.absolutePath
        val systemCandidates = listOf("/system/xbin/tcpdump", "/system/bin/tcpdump", "/vendor/bin/tcpdump")
        return systemCandidates.firstOrNull { File(it).exists() } ?: "tcpdump"
    }

    fun start(captureManager: CaptureManager, iface: String = "any") {
        stop()
        interfaceLabel = iface
        paused.set(false)

        readerJob = scope.launch {
            val priv = privilegeManager.detectPrivilegeMode()
            if (priv != com.netlens.scanner.core.model.PrivilegeMode.ROOT) {
                captureManager.reportError("Root access is required for ROOT tcpdump capture.")
                return@launch
            }

            val bin = resolveTcpdumpBinary() ?: "tcpdump"
            captureManager.startSession(
                mode = CaptureMode.ROOT_TCPDUMP,
                interfaceLabel = iface,
                linkType = PcapFileWriter.LINKTYPE_ETHERNET,
                engine = this@RootTcpdumpEngine
            )

            try {
                val proc = ProcessBuilder("su", "-c", "$bin -i $iface -U -s 0 -w -")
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
                            interfaceLabel = iface
                        )
                    }
                    readerJob?.isActive == true
                }

                val errText = proc.errorStream.bufferedReader().readText().trim()
                val exit = proc.waitFor()
                if (exit != 0 && errText.isNotBlank()) {
                    captureManager.reportError("tcpdump exited ($exit): $errText")
                } else {
                    captureManager.stopSession()
                }
            } catch (t: Throwable) {
                captureManager.reportError(t.message ?: "Failed to launch root tcpdump")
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
