package com.netlens.scanner.core.intelligence

import com.netlens.scanner.core.capture.model.CapturedFlow
import com.netlens.scanner.core.model.DeviceCategory
import com.netlens.scanner.core.model.DiscoveredDevice
import com.netlens.scanner.core.model.SecurityAuditItem
import com.netlens.scanner.core.model.TrustLevel
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class SecurityCenterEngine @Inject constructor() {

    fun auditNetwork(devices: List<DiscoveredDevice>): List<SecurityAuditItem> {
        val findings = mutableListOf<SecurityAuditItem>()
        devices.forEach { device ->
            val portNumbers = device.ports.map { it.port }.toSet()

            // 1. Risky exposed ports
            device.ports.filter { it.isRisky }.forEach { port ->
                val (severity, explanation, remediation) = when (port.port) {
                    23 -> Triple(
                        "HIGH",
                        "Telnet transmits commands and credentials in plaintext across the network.",
                        "Disable Telnet and switch to SSH with key authentication."
                    )
                    5555 -> Triple(
                        "HIGH",
                        "Android Wireless Debugging (ADB over TCP) allows remote shell access without physical USB.",
                        "Disable Wireless Debugging in Developer Options when not actively debugging."
                    )
                    21 -> Triple(
                        "MEDIUM",
                        "Plain FTP exposes usernames, passwords, and file transfers without encryption.",
                        "Replace FTP with SFTP or FTPS."
                    )
                    554 -> Triple(
                        "MEDIUM",
                        "RTSP video stream port is reachable on the local network.",
                        "Require strong authentication and isolate cameras on an IoT VLAN."
                    )
                    445 -> Triple(
                        "MEDIUM",
                        "SMB file sharing is exposed; legacy SMBv1 or weak guest shares increase lateral risk.",
                        "Disable SMBv1 and enforce password-protected shares."
                    )
                    3389, 5900 -> Triple(
                        "MEDIUM",
                        "Remote desktop service is open on the LAN.",
                        "Restrict access to trusted hosts or require VPN authentication."
                    )
                    else -> Triple(
                        "LOW",
                        port.riskReason ?: "Potentially sensitive port is accepting TCP connections.",
                        "Confirm this service is intentionally exposed."
                    )
                }
                findings.add(
                    SecurityAuditItem(
                        deviceId = device.id,
                        deviceIp = device.ipAddress,
                        deviceName = device.displayName,
                        category = device.deviceType,
                        port = port.port,
                        severity = severity,
                        title = "Port ${port.port} (${port.serviceName}) Open",
                        explanation = explanation,
                        evidence = port.versionBanner?.let { "TCP connect succeeded; banner: $it" }
                            ?: "TCP handshake succeeded on ${device.ipAddress}:${port.port}",
                        confidence = "High",
                        remediation = remediation
                    )
                )
            }

            // 2. Unencrypted HTTP management on infrastructure/IoT devices without HTTPS
            val isInfraOrIot = device.deviceType in setOf(
                DeviceCategory.ROUTER,
                DeviceCategory.CAMERA,
                DeviceCategory.NAS,
                DeviceCategory.PRINTER
            )
            if (isInfraOrIot && (80 in portNumbers || 8080 in portNumbers) && 443 !in portNumbers && 8443 !in portNumbers) {
                val httpPort = if (80 in portNumbers) 80 else 8080
                findings.add(
                    SecurityAuditItem(
                        deviceId = device.id,
                        deviceIp = device.ipAddress,
                        deviceName = device.displayName,
                        category = device.deviceType,
                        port = httpPort,
                        severity = "LOW",
                        title = "HTTP-Only Management Interface ($httpPort)",
                        explanation = "Device exposes an unencrypted HTTP web interface without HTTPS (443/8443).",
                        evidence = "Port $httpPort open; ports 443 and 8443 closed/filtered.",
                        confidence = "Medium",
                        remediation = "Enable HTTPS administration in device settings if supported."
                    )
                )
            }

            // 3. TLS self-signed / certificate observation
            device.ports.forEach { port ->
                val tls = port.tlsSummary ?: return@forEach
                val cn = tls.substringAfter("CN=", "").substringBefore(",").trim()
                val issuer = tls.substringAfter("Issuer=", "").substringBefore(",").trim()
                if (cn.isNotBlank() && cn == issuer) {
                    findings.add(
                        SecurityAuditItem(
                            deviceId = device.id,
                            deviceIp = device.ipAddress,
                            deviceName = device.displayName,
                            category = device.deviceType,
                            port = port.port,
                            severity = "INFO",
                            title = "Self-Signed TLS Certificate (Port ${port.port})",
                            explanation = "The TLS certificate is self-signed (Subject CN matches Issuer CN). Common on local routers and NAS devices.",
                            evidence = tls,
                            confidence = "High",
                            remediation = "Verify the certificate fingerprint if accessing this admin interface from untrusted networks."
                        )
                    )
                }
            }

            // 4. Unknown / Newly seen / Randomized MAC observations
            if (device.trustLevel == TrustLevel.UNKNOWN && device.isNew) {
                val macNote = if (device.isLocallyAdministeredMac) {
                    " Uses a locally-administered (possibly randomized) MAC (${device.macAddress})."
                } else ""
                findings.add(
                    SecurityAuditItem(
                        deviceId = device.id,
                        deviceIp = device.ipAddress,
                        deviceName = device.displayName,
                        category = device.deviceType,
                        port = null,
                        severity = "INFO",
                        title = "Newly Discovered Unknown Device",
                        explanation = "This host was newly observed and has not been marked Trusted or Guest.$macNote",
                        evidence = "IP ${device.ipAddress}, Trust=${device.trustLevel.label}, isNew=true",
                        confidence = "Medium",
                        remediation = "Verify ownership and tag the device as Trusted or Guest in Rogue Review or Device Details."
                    )
                )
            }
        }

        val order = mapOf("HIGH" to 0, "MEDIUM" to 1, "LOW" to 2, "INFO" to 3)
        return findings.sortedWith(compareBy({ order[it.severity] ?: 4 }, { it.deviceIp }))
    }

    fun filterIotDevices(devices: List<DiscoveredDevice>): List<DiscoveredDevice> =
        devices.filter {
            it.deviceType in setOf(
                DeviceCategory.CAMERA,
                DeviceCategory.TV,
                DeviceCategory.PRINTER,
                DeviceCategory.NAS,
                DeviceCategory.IOT
            )
        }

    fun filterRogueCandidates(devices: List<DiscoveredDevice>): List<DiscoveredDevice> =
        devices.filter { it.trustLevel == TrustLevel.UNKNOWN && it.isOnline }

    fun auditPassiveFlows(flows: List<CapturedFlow>): List<SecurityAuditItem> {
        val findings = mutableListOf<SecurityAuditItem>()
        val seenKeys = mutableSetOf<String>()

        flows.forEach { flow ->
            val targetHost = flow.dstHostOrSni?.takeIf { it.isNotBlank() } ?: flow.dstIp
            if (flow.hasCleartextRisk) {
                val key = "http:${flow.appName}:$targetHost"
                if (seenKeys.add(key)) {
                    findings.add(
                        SecurityAuditItem(
                            deviceId = 0L,
                            deviceIp = flow.dstIp,
                            deviceName = flow.appName,
                            category = DeviceCategory.UNKNOWN,
                            port = flow.dstPort,
                            severity = "MEDIUM",
                            title = "Cleartext HTTP Traffic (${flow.appName})",
                            explanation = "Unencrypted HTTP traffic was observed to $targetHost:${flow.dstPort} during passive packet capture.",
                            evidence = "Flow ${flow.srcIp}:${flow.srcPort} -> ${flow.dstIp}:${flow.dstPort} (${flow.packetCount} pkts)",
                            confidence = "High",
                            remediation = "Prefer HTTPS/TLS for all endpoints or restrict unencrypted LAN admin tools."
                        )
                    )
                }
            } else if (flow.hasPlainDnsRisk) {
                val key = "dns:${flow.appName}:${flow.dstIp}"
                if (seenKeys.add(key)) {
                    findings.add(
                        SecurityAuditItem(
                            deviceId = 0L,
                            deviceIp = flow.dstIp,
                            deviceName = flow.appName,
                            category = DeviceCategory.UNKNOWN,
                            port = 53,
                            severity = "INFO",
                            title = "Unencrypted DNS Queries (${flow.appName})",
                            explanation = "Plain UDP/53 DNS queries observed via ${flow.dstIp}${flow.dstHostOrSni?.let { " (e.g. $it)" }.orEmpty()}.",
                            evidence = "Passive capture observed ${flow.packetCount} DNS packets to ${flow.dstIp}:53",
                            confidence = "High",
                            remediation = "Enable Private DNS (DNS-over-TLS) in Android Network Settings where supported."
                        )
                    )
                }
            }
        }
        return findings
    }
}
