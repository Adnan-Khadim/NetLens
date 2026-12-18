package com.netlens.scanner.core.privilege

import android.content.pm.PackageManager
import com.netlens.scanner.core.model.PrivilegeMode
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import rikka.shizuku.Shizuku
import java.io.BufferedReader
import java.io.InputStreamReader
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class PrivilegeManager @Inject constructor() {

    suspend fun detectPrivilegeMode(): PrivilegeMode = withContext(Dispatchers.IO) {
        if (hasRootAccess()) return@withContext PrivilegeMode.ROOT
        if (hasShizukuPermission()) return@withContext PrivilegeMode.SHIZUKU
        PrivilegeMode.STOCK
    }

    fun isShizukuAvailable(): Boolean {
        return try {
            Shizuku.pingBinder()
        } catch (_: Throwable) {
            false
        }
    }

    fun hasShizukuPermission(): Boolean {
        return try {
            Shizuku.pingBinder() &&
                Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED
        } catch (_: Throwable) {
            false
        }
    }

    fun requestShizukuPermission(requestCode: Int = 1001) {
        try {
            if (Shizuku.pingBinder() && !Shizuku.isPreV11()) {
                Shizuku.requestPermission(requestCode)
            }
        } catch (_: Throwable) {
            // Shizuku not installed or binder unavailable
        }
    }

    private fun hasRootAccess(): Boolean {
        return try {
            val process = ProcessBuilder("su", "-c", "id")
                .redirectErrorStream(true)
                .start()
            val output = process.inputStream.bufferedReader().readText()
            process.waitFor() == 0 && output.contains("uid=0")
        } catch (_: Throwable) {
            false
        }
    }

    suspend fun runCommand(command: List<String>, preferRoot: Boolean = false): CommandResult =
        withContext(Dispatchers.IO) {
            try {
                val finalCmd = if (preferRoot && hasRootAccess()) {
                    listOf("su", "-c", command.joinToString(" "))
                } else {
                    command
                }
                val process = ProcessBuilder(finalCmd)
                    .redirectErrorStream(true)
                    .start()
                val reader = BufferedReader(InputStreamReader(process.inputStream))
                val out = buildString {
                    var line: String?
                    while (reader.readLine().also { line = it } != null) {
                        appendLine(line)
                    }
                }
                val code = process.waitFor()
                CommandResult(code, out.trim())
            } catch (e: Exception) {
                CommandResult(-1, e.message ?: "Command execution failed")
            }
        }

    /**
     * Reads ARP neighbor table when Root is available (or on older Android builds).
     * Returns map of IPv4 -> uppercase MAC address.
     */
    suspend fun readArpTable(): Map<String, String> = withContext(Dispatchers.IO) {
        val result = mutableMapOf<String, String>()
        val mode = detectPrivilegeMode()
        val cmdResult = runCommand(listOf("ip", "neigh", "show"), preferRoot = (mode == PrivilegeMode.ROOT))
        if (cmdResult.exitCode == 0 && cmdResult.output.isNotBlank()) {
            val regex = Regex("^(\\d+\\.\\d+\\.\\d+\\.\\d+).*lladdr\\s+([0-9a-fA-F:]{17})")
            cmdResult.output.lines().forEach { line ->
                regex.find(line)?.let { match ->
                    result[match.groupValues[1]] = match.groupValues[2].uppercase()
                }
            }
        }
        result
    }
}

data class CommandResult(
    val exitCode: Int,
    val output: String
)
