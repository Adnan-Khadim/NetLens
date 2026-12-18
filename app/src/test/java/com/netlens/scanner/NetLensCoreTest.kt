package com.netlens.scanner

import com.netlens.scanner.core.fingerprint.DeviceClassifier
import com.netlens.scanner.core.intelligence.NetworkHealthEngine
import com.netlens.scanner.core.intelligence.SecurityCenterEngine
import com.netlens.scanner.core.model.DeviceCategory
import com.netlens.scanner.core.model.DiscoveredDevice
import com.netlens.scanner.core.model.PortInfo
import com.netlens.scanner.core.model.TrustLevel
import com.netlens.scanner.core.network.NetworkInfoProvider
import com.netlens.scanner.core.network.SubnetSweepScanner
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NetLensCoreTest {

    @Test
    fun expandCidr_returns254HostsForSlash24() {
        val hosts = NetworkInfoProvider.expandCidrHosts("192.168.1.42/24")
        assertEquals(254, hosts.size)
        assertEquals("192.168.1.1", hosts.first())
        assertEquals("192.168.1.254", hosts.last())
    }

    @Test
    fun classifier_identifiesGatewayAndCamera() {
        val classifier = DeviceClassifier()
        val gw = classifier.classify("192.168.1.1", "192.168.1.1", null, null, emptyList(), emptyList())
        assertEquals(DeviceCategory.ROUTER, gw.category)

        val cam = classifier.classify(
            "192.168.1.42", "192.168.1.1", "IPCam", "Hikvision",
            listOf(PortInfo(554, serviceName = "RTSP", isRisky = true)),
            emptyList()
        )
        assertEquals(DeviceCategory.CAMERA, cam.category)
        assertTrue(classifier.auditDevice("192.168.1.42", listOf(PortInfo(5555, serviceName = "ADB", isRisky = true))).isNotEmpty())
    }

    @Test
    fun expandCidr_handlesSlash32AndInvalidInput() {
        assertEquals(listOf("10.0.0.5"), NetworkInfoProvider.expandCidrHosts("10.0.0.5/32"))
        assertTrue(NetworkInfoProvider.expandCidrHosts("not-an-ip/24").isEmpty())
        assertTrue(NetworkInfoProvider.expandCidrHosts("192.168.1.300/24").isEmpty())
    }

    @Test
    fun classifier_identifiesPrinterServerAndPhone() {
        val classifier = DeviceClassifier()
        val printer = classifier.classify(
            "192.168.1.10", "192.168.1.1", "OfficeJet", "HP",
            listOf(PortInfo(9100, serviceName = "JetDirect")),
            emptyList()
        )
        assertEquals(DeviceCategory.PRINTER, printer.category)

        val server = classifier.classify(
            "192.168.1.20", "192.168.1.1", "homelab", "Ubuntu",
            listOf(PortInfo(22, serviceName = "SSH"), PortInfo(443, serviceName = "HTTPS")),
            emptyList()
        )
        assertEquals(DeviceCategory.SERVER, server.category)

        val phone = classifier.classify(
            "192.168.1.30", "192.168.1.1", "Pixel-8", "Google",
            emptyList(),
            emptyList()
        )
        assertEquals(DeviceCategory.PHONE, phone.category)
    }

    @Test
    fun sweepScanner_distinguishesConnectionRefusedFromHostUnreachable() {
        assertTrue(SubnetSweepScanner.isConnectionRefused("failed to connect to /192.168.1.50 (port 80): connect failed: ECONNREFUSED (Connection refused)"))
        assertFalse(SubnetSweepScanner.isConnectionRefused("failed to connect to /192.168.1.50 (port 80): connect failed: EHOSTUNREACH (No route to host)"))
        assertFalse(SubnetSweepScanner.isConnectionRefused("connect timed out"))
        assertFalse(SubnetSweepScanner.isConnectionRefused(null))
    }

    @Test
    fun healthEngine_scoresHealthyVsDegradedNetworks() {
        val healthyMetrics = NetworkHealthEngine.computeMetricBreakdown(
            isConnected = true,
            isWifi = true,
            gatewayOk = true,
            gatewayLatencyMs = 8.0,
            packetLossPercent = 0,
            dnsOk = true,
            dnsLatencyMs = 24.0,
            internetOk = true,
            internetLatencyMs = 85.0,
            rssiDbm = -52
        )
        assertEquals(100, NetworkHealthEngine.computeScore(healthyMetrics))

        val degradedDiag = NetworkHealthEngine.buildDiagnostics(
            isConnected = true,
            isWifi = true,
            gatewayIp = "192.168.1.1",
            gatewayOk = true,
            gatewayLatencyMs = 12.0,
            packetLossPercent = 25,
            dnsOk = false,
            dnsLatencyMs = null,
            internetOk = false,
            ipv6Ok = false,
            rssiDbm = -82
        )
        assertTrue(degradedDiag.any { it.title.contains("Internet Unavailable") })
        assertTrue(degradedDiag.any { it.title.contains("DNS Resolution Failing") })
        assertTrue(degradedDiag.any { it.title.contains("Weak Wi-Fi Signal") })
    }

    @Test
    fun securityCenter_auditsRisksIotAndRandomizedMac() {
        val engine = SecurityCenterEngine()
        val cam = DiscoveredDevice(
            id = 1,
            ipAddress = "192.168.1.40",
            macAddress = "02:AA:BB:CC:DD:EE",
            deviceType = DeviceCategory.CAMERA,
            trustLevel = TrustLevel.UNKNOWN,
            isNew = true,
            ports = listOf(
                PortInfo(port = 554, serviceName = "RTSP", isRisky = true),
                PortInfo(port = 80, serviceName = "HTTP")
            )
        )
        assertTrue(cam.isLocallyAdministeredMac)
        assertEquals(1, engine.filterIotDevices(listOf(cam)).size)
        assertEquals(1, engine.filterRogueCandidates(listOf(cam)).size)

        val findings = engine.auditNetwork(listOf(cam))
        assertTrue(findings.any { it.port == 554 && it.severity == "MEDIUM" })
        assertTrue(findings.any { it.title.contains("HTTP-Only Management") })
        assertTrue(findings.any { it.title.contains("Newly Discovered Unknown Device") })
    }
}
