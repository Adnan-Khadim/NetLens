package com.netlens.scanner.core.network

import android.content.Context
import android.util.Xml
import com.netlens.scanner.core.model.DiscoveredDevice
import com.netlens.scanner.core.model.PortInfo
import com.netlens.scanner.core.model.PortState
import com.netlens.scanner.core.model.PrivilegeMode
import com.netlens.scanner.core.privilege.PrivilegeManager
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import org.xmlpull.v1.XmlPullParser
import java.io.File
import java.io.StringReader
import javax.inject.Inject
import javax.inject.Singleton

data class NmapRunUpdate(
    val rawLine: String? = null,
    val parsedDevices: List<DiscoveredDevice>? = null,
    val isFinished: Boolean = false,
    val error: String? = null
)

@Singleton
class NmapExecutor @Inject constructor(
    @ApplicationContext private val context: Context,
    private val privilegeManager: PrivilegeManager
) {
    private val nmapBinary: File
        get() = File(context.applicationInfo.nativeLibraryDir, "libnmap.so")

    private val nmapDataDir: File
        get() = File(context.filesDir, "nmap")

    fun isBinaryInstalled(): Boolean = nmapBinary.exists() && nmapBinary.canExecute()

    fun getBinaryPath(): String = nmapBinary.absolutePath

    fun runNmap(target: String, rawArgs: String): Flow<NmapRunUpdate> = flow {
        if (!isBinaryInstalled()) {
            emit(
                NmapRunUpdate(
                    isFinished = true,
                    error = "Bundled libnmap.so not found in jniLibs/arm64-v8a/. Drop compiled arm64 Nmap binary there to enable native Nmap execution."
                )
            )
            return@flow
        }

        val privilege = privilegeManager.detectPrivilegeMode()
        val sanitizedArgs = rawArgs.trim().split(Regex("\\s+")).filter { it.isNotBlank() }
        val baseCmd = buildList {
            add(nmapBinary.absolutePath)
            if (nmapDataDir.exists()) {
                add("--datadir")
                add(nmapDataDir.absolutePath)
            }
            addAll(sanitizedArgs)
            add("-oX")
            add("-")
            add(target)
        }

        val finalCmd = if (privilege == PrivilegeMode.ROOT) {
            listOf("su", "-c", baseCmd.joinToString(" "))
        } else {
            baseCmd
        }

        val xmlBuffer = StringBuilder()
        try {
            val process = ProcessBuilder(finalCmd)
                .redirectErrorStream(false)
                .start()

            process.inputStream.bufferedReader().useLines { lines ->
                lines.forEach { line ->
                    xmlBuffer.appendLine(line)
                    emit(NmapRunUpdate(rawLine = line))
                }
            }

            val errOutput = process.errorStream.bufferedReader().readText()
            val exitCode = process.waitFor()
            if (exitCode != 0 && xmlBuffer.isBlank()) {
                emit(NmapRunUpdate(isFinished = true, error = errOutput.ifBlank { "Nmap exited with code $exitCode" }))
                return@flow
            }

            val devices = parseNmapXml(xmlBuffer.toString())
            emit(NmapRunUpdate(parsedDevices = devices, isFinished = true))
        } catch (e: Exception) {
            emit(NmapRunUpdate(isFinished = true, error = e.message ?: "Nmap execution failed"))
        }
    }.flowOn(Dispatchers.IO)

    fun parseNmapXml(xml: String): List<DiscoveredDevice> {
        val devices = mutableListOf<DiscoveredDevice>()
        if (!xml.contains("<nmaprun")) return devices

        val parser = Xml.newPullParser()
        parser.setInput(StringReader(xml))

        var currentIp: String? = null
        var currentMac: String? = null
        var currentVendor: String? = null
        var currentHostname: String? = null
        var currentPorts = mutableListOf<PortInfo>()
        var currentPortNum = 0
        var currentProto = "tcp"
        var currentPortOpen = false

        var event = parser.eventType
        while (event != XmlPullParser.END_DOCUMENT) {
            when (event) {
                XmlPullParser.START_TAG -> when (parser.name) {
                    "host" -> {
                        currentIp = null; currentMac = null; currentVendor = null
                        currentHostname = null; currentPorts = mutableListOf()
                    }
                    "address" -> {
                        when (parser.getAttributeValue(null, "addrtype")) {
                            "ipv4" -> currentIp = parser.getAttributeValue(null, "addr")
                            "mac" -> {
                                currentMac = parser.getAttributeValue(null, "addr")?.uppercase()
                                currentVendor = parser.getAttributeValue(null, "vendor")
                            }
                        }
                    }
                    "hostname" -> {
                        if (currentHostname == null) {
                            currentHostname = parser.getAttributeValue(null, "name")
                        }
                    }
                    "port" -> {
                        currentPortNum = parser.getAttributeValue(null, "portid")?.toIntOrNull() ?: 0
                        currentProto = parser.getAttributeValue(null, "protocol") ?: "tcp"
                        currentPortOpen = false
                    }
                    "state" -> {
                        currentPortOpen = parser.getAttributeValue(null, "state") == "open"
                    }
                    "service" -> {
                        if (currentPortOpen && currentPortNum > 0) {
                            val name = parser.getAttributeValue(null, "name") ?: "tcp"
                            val product = parser.getAttributeValue(null, "product")
                            val version = parser.getAttributeValue(null, "version")
                            val banner = listOfNotNull(product, version).joinToString(" ").ifBlank { null }
                            val risk = PortScanner.RISKY_PORTS[currentPortNum]
                            currentPorts.add(
                                PortInfo(
                                    port = currentPortNum,
                                    protocol = currentProto,
                                    state = PortState.OPEN,
                                    serviceName = name.uppercase(),
                                    versionBanner = banner,
                                    isRisky = risk != null,
                                    riskReason = risk
                                )
                            )
                        }
                    }
                }
                XmlPullParser.END_TAG -> if (parser.name == "host" && currentIp != null) {
                    devices.add(
                        DiscoveredDevice(
                            ipAddress = currentIp,
                            macAddress = currentMac,
                            hostname = currentHostname,
                            vendor = currentVendor,
                            ports = currentPorts.toList(),
                            fingerprintEvidence = listOf("Nmap XML scan")
                        )
                    )
                }
            }
            event = parser.next()
        }
        return devices
    }
}
