package com.netlens.scanner.core.fingerprint

import com.netlens.scanner.core.model.DeviceCategory
import com.netlens.scanner.core.model.PortInfo
import com.netlens.scanner.core.model.SecurityFinding
import javax.inject.Inject
import javax.inject.Singleton

data class ClassificationResult(
    val category: DeviceCategory,
    val evidence: List<String>
)

@Singleton
class DeviceClassifier @Inject constructor() {

    fun classify(
        ip: String,
        gatewayIp: String,
        hostname: String?,
        vendor: String?,
        ports: List<PortInfo>,
        extraEvidence: List<String>
    ): ClassificationResult {
        val evidence = extraEvidence.toMutableList()
        val portSet = ports.map { it.port }.toSet()
        val combined = listOfNotNull(hostname, vendor, ports.mapNotNull { it.versionBanner }.joinToString(" "))
            .joinToString(" ").lowercase()

        if (ip == gatewayIp) {
            evidence.add("Matches active subnet gateway IP")
            return ClassificationResult(DeviceCategory.ROUTER, evidence.distinct())
        }
        if (554 in portSet || combined.contains("hikvision") || combined.contains("onvif") || combined.contains("cam")) {
            if (554 in portSet) evidence.add("Port 554 (RTSP video stream) open")
            return ClassificationResult(DeviceCategory.CAMERA, evidence.distinct())
        }
        if (9100 in portSet || 631 in portSet || combined.contains("laserjet") || combined.contains("printer")) {
            evidence.add("Printing service port (631/9100) or printer signature")
            return ClassificationResult(DeviceCategory.PRINTER, evidence.distinct())
        }
        if (5000 in portSet && (combined.contains("synology") || combined.contains("qnap") || combined.contains("nas"))) {
            evidence.add("NAS vendor/port 5000 signature")
            return ClassificationResult(DeviceCategory.NAS, evidence.distinct())
        }
        if (5555 in portSet || 62078 in portSet || combined.contains("pixel") || combined.contains("iphone") || combined.contains("samsung")) {
            if (5555 in portSet) evidence.add("Port 5555 (Android ADB) open")
            if (62078 in portSet) evidence.add("Port 62078 (Apple lockdownd) open")
            return ClassificationResult(DeviceCategory.PHONE, evidence.distinct())
        }
        if (combined.contains("tv") || combined.contains("roku") || combined.contains("chromecast") || combined.contains("appletv")) {
            evidence.add("Media/TV vendor or hostname signature")
            return ClassificationResult(DeviceCategory.TV, evidence.distinct())
        }
        if (8123 in portSet || combined.contains("raspberry") || combined.contains("espressif") || combined.contains("hue") || combined.contains("nest")) {
            evidence.add("IoT / smart-home signature")
            return ClassificationResult(DeviceCategory.IOT, evidence.distinct())
        }
        if (22 in portSet && (80 in portSet || 443 in portSet || 8080 in portSet || 9090 in portSet)) {
            evidence.add("SSH + web server ports open")
            return ClassificationResult(DeviceCategory.SERVER, evidence.distinct())
        }
        if (445 in portSet || 3389 in portSet || combined.contains("macbook") || combined.contains("dell") || combined.contains("lenovo")) {
            evidence.add("Workstation/desktop port or vendor signature")
            return ClassificationResult(DeviceCategory.COMPUTER, evidence.distinct())
        }
        if (evidence.isEmpty()) evidence.add("Responded to active LAN probe")
        return ClassificationResult(DeviceCategory.UNKNOWN, evidence.distinct())
    }

    fun auditDevice(ip: String, ports: List<PortInfo>): List<SecurityFinding> {
        return ports.filter { it.isRisky }.map { p ->
            val (severity, remediation) = when (p.port) {
                23 -> "HIGH" to "Disable Telnet and switch to SSH with key authentication."
                5555 -> "HIGH" to "Turn off Wireless Debugging / ADB over TCP on this Android device when not actively debugging."
                21 -> "MEDIUM" to "Replace plain FTP with SFTP or FTPS to protect credentials."
                554 -> "MEDIUM" to "Ensure RTSP camera streams require authentication and isolate cameras on an IoT VLAN."
                445 -> "MEDIUM" to "Verify SMBv1 is disabled and shares require strong passwords."
                3389, 5900 -> "MEDIUM" to "Restrict remote desktop access to trusted LAN hosts or tunnel over VPN."
                else -> "LOW" to "Confirm this service is intentionally exposed on the local network."
            }
            SecurityFinding(
                deviceIp = ip,
                port = p.port,
                severity = severity,
                title = "Port ${p.port} (${p.serviceName}) Open",
                remediation = remediation
            )
        }
    }
}
