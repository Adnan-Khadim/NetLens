package com.netlens.scanner.data

import com.netlens.scanner.core.database.*
import com.netlens.scanner.core.datastore.SettingsDataStore
import com.netlens.scanner.core.fingerprint.DeviceClassifier
import com.netlens.scanner.core.fingerprint.OuiRepository
import com.netlens.scanner.core.model.*
import com.netlens.scanner.core.network.*
import com.netlens.scanner.core.privilege.PrivilegeManager
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.*
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class NetLensRepository @Inject constructor(
    private val networkInfoProvider: NetworkInfoProvider,
    private val privilegeManager: PrivilegeManager,
    private val sweepScanner: SubnetSweepScanner,
    private val protocolHarvesters: ProtocolHarvesters,
    private val portScanner: PortScanner,
    private val nmapExecutor: NmapExecutor,
    private val ouiRepository: OuiRepository,
    private val deviceClassifier: DeviceClassifier,
    private val networkDao: NetworkDao,
    private val scanSessionDao: ScanSessionDao,
    private val deviceDao: DeviceDao,
    private val devicePortDao: DevicePortDao,
    private val customCommandDao: CustomCommandDao,
    private val wolTargetDao: WolTargetDao,
    private val speedTestDao: SpeedTestDao,
    private val networkEventDao: NetworkEventDao,
    private val healthCheckDao: HealthCheckDao,
    private val captureDao: CaptureDao,
    private val settingsDataStore: SettingsDataStore
) {
    private val _scanProgress = MutableStateFlow(ScanProgress())
    val scanProgress: StateFlow<ScanProgress> = _scanProgress.asStateFlow()

    fun getCurrentNetwork(): NetworkContext = networkInfoProvider.getCurrentNetworkContext()

    fun observeNetworkContext(): Flow<NetworkContext> = networkInfoProvider.observeNetworkContext()

    fun observeDevices(): Flow<List<DiscoveredDevice>> =
        combine(deviceDao.observeAll(), devicePortDao.observeAll()) { devices, allPorts ->
            val portsByDevice = allPorts.groupBy { it.deviceId }
            devices.map { it.toDomain(portsByDevice[it.id].orEmpty()) }
        }

    fun observeDevice(deviceId: Long): Flow<DiscoveredDevice?> =
        combine(deviceDao.observeById(deviceId), devicePortDao.observeForDevice(deviceId)) { entity, ports ->
            entity?.toDomain(ports)
        }

    fun observeRecentSessions(): Flow<List<ScanSessionEntity>> = scanSessionDao.observeRecent()
    fun observeCustomCommands(): Flow<List<CustomCommandEntity>> = customCommandDao.observeAll()
    fun observeWolTargets(): Flow<List<WolTargetEntity>> = wolTargetDao.observeAll()
    fun observeSpeedTests(): Flow<List<SpeedTestResultEntity>> = speedTestDao.observeRecent()
    fun observeNetworks(): Flow<List<NetworkEntity>> = networkDao.observeAll()
    fun observeNetworkEvents(): Flow<List<NetworkEventEntity>> = networkEventDao.observeRecent()
    fun observeDeviceEvents(ip: String): Flow<List<NetworkEventEntity>> = networkEventDao.observeForDevice(ip)
    fun observeHealthHistory(): Flow<List<HealthCheckEntity>> = healthCheckDao.observeRecent()

    suspend fun saveCustomCommand(name: String, subtitle: String, args: String) {
        customCommandDao.insert(CustomCommandEntity(name = name, subtitle = subtitle, nmapArgs = args))
    }

    suspend fun deleteCustomCommand(cmd: CustomCommandEntity) = customCommandDao.delete(cmd)

    suspend fun saveWolTarget(name: String, mac: String, broadcast: String) {
        wolTargetDao.insert(WolTargetEntity(name = name, macAddress = mac, broadcastIp = broadcast))
    }

    suspend fun deleteWolTarget(target: WolTargetEntity) = wolTargetDao.delete(target)

    suspend fun saveSpeedTest(mode: String, server: String, dl: Double, ul: Double, ping: Double, jitter: Double) {
        speedTestDao.insert(
            SpeedTestResultEntity(
                mode = mode,
                serverLabel = server,
                downloadMbps = dl,
                uploadMbps = ul,
                pingMs = ping,
                jitterMs = jitter
            )
        )
    }

    suspend fun saveHealthCheck(net: NetworkContext, snapshot: NetworkHealthSnapshot) {
        healthCheckDao.insert(
            HealthCheckEntity(
                timestamp = snapshot.checkedAt,
                networkSsid = net.ssid,
                score = snapshot.score,
                gatewayOk = snapshot.gatewayOk,
                gatewayLatencyMs = snapshot.gatewayLatencyMs,
                packetLossPercent = snapshot.packetLossPercent,
                dnsOk = snapshot.dnsOk,
                dnsLatencyMs = snapshot.dnsLatencyMs,
                internetOk = snapshot.internetOk,
                ipv6Ok = snapshot.ipv6Ok,
                rssiDbm = snapshot.rssiDbm
            )
        )
    }

    suspend fun updateNetworkProfile(networkId: Long, profileName: String, notes: String) {
        val current = networkDao.getById(networkId) ?: return
        networkDao.update(current.copy(profileName = profileName.trim(), notes = notes.trim()))
    }

    suspend fun updateDeviceMetadata(
        deviceId: Long,
        customName: String?,
        trust: TrustLevel,
        notes: String,
        roomLabel: String = ""
    ) {
        val current = deviceDao.getById(deviceId) ?: return
        deviceDao.update(
            current.copy(
                customName = customName?.takeIf { it.isNotBlank() },
                trustLevel = trust.name,
                notes = notes,
                roomLabel = roomLabel.trim()
            )
        )
    }

    suspend fun setDeviceTrust(deviceId: Long, trust: TrustLevel) {
        val current = deviceDao.getById(deviceId) ?: return
        deviceDao.update(current.copy(trustLevel = trust.name))
    }

    suspend fun clearAllHistory() {
        devicePortDao.clearAll()
        deviceDao.clearAll()
        scanSessionDao.clearAll()
        speedTestDao.clearAll()
        networkEventDao.clearAll()
        healthCheckDao.clearAll()
        captureDao.clearAllFlows()
        captureDao.clearAllSessions()
    }

    suspend fun upsertPassiveHost(
        ip: String,
        mac: String?,
        hostname: String?,
        source: String
    ) {
        if (ip.isBlank() || ip == "0.0.0.0") return
        val net = networkInfoProvider.getCurrentNetworkContext()
        if (net.cidr.startsWith("0.0.0.0")) return
        val now = System.currentTimeMillis()
        val networkId = ensureNetwork(net, net.cidr, now)
        val existing = deviceDao.findByIp(networkId, ip)
        val resolvedVendor = ouiRepository.lookupVendor(mac)

        if (existing == null) {
            val category = if (ip == net.gatewayIp) DeviceCategory.ROUTER else DeviceCategory.UNKNOWN
            deviceDao.upsert(
                DeviceEntity(
                    networkId = networkId,
                    ipAddress = ip,
                    macAddress = mac,
                    hostname = hostname?.takeIf { it.isNotBlank() },
                    vendor = resolvedVendor,
                    deviceType = category.name,
                    fingerprintEvidenceJson = Json.encodeToString(listOf("Discovery: $source")),
                    firstSeenAt = now,
                    lastSeenAt = now,
                    isOnline = true,
                    isNew = true
                )
            )
        } else {
            // Never overwrite user-set customName, trustLevel, notes, or roomLabel
            deviceDao.upsert(
                existing.copy(
                    macAddress = existing.macAddress ?: mac,
                    hostname = existing.hostname ?: hostname?.takeIf { it.isNotBlank() },
                    vendor = existing.vendor ?: resolvedVendor,
                    lastSeenAt = now,
                    isOnline = true
                )
            )
        }
    }

    /**
     * Runs a complete Quick Scan (Normal, Full, Security Audit, or Script Scan).
     * Returns the count of newly discovered hosts.
     */
    suspend fun runQuickScan(type: QuickScanType, customCidr: String? = null): Int {
        val net = networkInfoProvider.getCurrentNetworkContext()
        val targetCidr = customCidr?.takeIf { it.isNotBlank() } ?: net.cidr
        if (targetCidr.startsWith("0.0.0.0")) return 0

        val settings = settingsDataStore.settingsFlow.first()
        val startedAt = System.currentTimeMillis()
        val networkId = ensureNetwork(net, targetCidr, startedAt)
        val previousOnlineIps = deviceDao.getAllForNetwork(networkId)
            .filter { it.isOnline }
            .map { it.ipAddress }
            .toSet()
        deviceDao.markAllOffline(networkId)

        val pendingEvents = mutableListOf<NetworkEventEntity>()
        val dnsCsv = net.dnsServers.joinToString(",")
        val existingNet = networkDao.getById(networkId)
        if (existingNet != null && existingNet.lastDnsCsv.isNotBlank() && existingNet.lastDnsCsv != dnsCsv) {
            pendingEvents.add(
                NetworkEventEntity(
                    networkId = networkId,
                    eventType = "DNS_CHANGED",
                    title = "DNS configuration changed",
                    details = "${existingNet.lastDnsCsv} -> $dnsCsv"
                )
            )
        }
        if (existingNet != null && existingNet.lastDnsCsv != dnsCsv) {
            networkDao.update(existingNet.copy(lastDnsCsv = dnsCsv))
        }

        _scanProgress.value = ScanProgress(
            isScanning = true,
            scanTitle = type.title,
            commandPreview = "nmap ${type.defaultNmapArgs} $targetCidr",
            progressFraction = 0.05f,
            statusText = "Discovering hosts on $targetCidr..."
        )

        var newHostsCount = 0
        val discoveredIps = mutableSetOf<String>()

        try {
            // Phase 1: Parallel multicast harvesters + active subnet sweep
            val hintsByIp = mutableMapOf<String, MutableList<ProtocolHint>>()
            coroutineScope {
                val ssdpDeferred = async { protocolHarvesters.discoverSsdp() }
                val wsdDeferred = async { protocolHarvesters.discoverWsDiscovery() }

                sweepScanner.sweepSubnet(
                    cidr = targetCidr,
                    timeoutMs = settings.scanTimeoutMs,
                    maxConcurrency = settings.maxConcurrency
                ).collect { hit ->
                    discoveredIps.add(hit.ip)
                    val vendor = ouiRepository.lookupVendor(null)
                    val isNew = upsertBasicHost(
                        networkId = networkId,
                        ip = hit.ip,
                        gatewayIp = net.gatewayIp,
                        mac = null,
                        hostname = hit.hostname,
                        vendor = vendor,
                        latencyMs = hit.latencyMs,
                        evidence = listOf("Discovery: ${hit.method}")
                    )
                    if (isNew) {
                        newHostsCount++
                        pendingEvents.add(
                            NetworkEventEntity(
                                networkId = networkId,
                                deviceIp = hit.ip,
                                eventType = "DEVICE_JOINED",
                                title = "New device discovered",
                                details = "${hit.ip}${hit.hostname?.let { " ($it)" }.orEmpty()} via ${hit.method}"
                            )
                        )
                    }
                    _scanProgress.value = _scanProgress.value.copy(
                        progressFraction = (0.05f + 0.55f * (hit.scannedCount.toFloat() / hit.totalCount.coerceAtLeast(1))),
                        hostsFound = discoveredIps.size,
                        statusText = "Sweeping subnet (${hit.scannedCount}/${hit.totalCount})..."
                    )
                }

                (ssdpDeferred.await() + wsdDeferred.await()).forEach { hint ->
                    hintsByIp.getOrPut(hint.ip) { mutableListOf() }.add(hint)
                    discoveredIps.add(hint.ip)
                }
            }

            // Read ARP table after Phase 1 sweep has populated neighbor entries
            val arpMap = privilegeManager.readArpTable()

            // Phase 2: Port Scanning & Protocol Enrichment per discovered host
            val portsToScan = when (type) {
                QuickScanType.NORMAL -> PortScanner.TOP_25_PORTS
                QuickScanType.SECURITY_AUDIT -> listOf(21, 22, 23, 53, 80, 139, 443, 445, 554, 1900, 3389, 5000, 5555, 5900, 8080, 8443)
                QuickScanType.FULL, QuickScanType.SCRIPT_SCAN -> (PortScanner.TOP_25_PORTS + listOf(2049, 8000, 8123, 8888, 9090, 62078)).distinct()
            }

            val initialSession = ScanSessionEntity(
                networkId = networkId,
                profileName = type.title,
                commandUsed = "nmap ${type.defaultNmapArgs} $targetCidr",
                startedAt = startedAt,
                completedAt = System.currentTimeMillis(),
                hostCount = discoveredIps.size,
                riskCount = 0,
                discoveredIpsCsv = discoveredIps.sorted().joinToString(",")
            )
            val sessionId = scanSessionDao.insert(initialSession)

            var totalRisks = 0
            val hostList = discoveredIps.toList()
            hostList.forEachIndexed { idx, ip ->
                currentCoroutineContext().ensureActive()
                _scanProgress.value = _scanProgress.value.copy(
                    progressFraction = 0.60f + 0.38f * ((idx + 1).toFloat() / hostList.size.coerceAtLeast(1)),
                    hostsFound = hostList.size,
                    statusText = "Inspecting ports & services on $ip..."
                )
                val ports = portScanner.scanPorts(
                    ip = ip,
                    ports = portsToScan,
                    timeoutMs = settings.scanTimeoutMs,
                    concurrency = settings.maxConcurrency,
                    grabBanners = true
                )
                totalRisks += ports.count { it.isRisky }

                val netbios = protocolHarvesters.queryNetBiosName(ip)
                val hints = hintsByIp[ip].orEmpty() + listOfNotNull(netbios)
                val existing = deviceDao.findByIp(networkId, ip)
                val mac = existing?.macAddress ?: arpMap[ip] ?: hints.firstNotNullOfOrNull { it.macHint }
                val newHostname = hints.firstNotNullOfOrNull { it.hostname }
                if (existing?.hostname != null && newHostname != null && existing.hostname != newHostname) {
                    pendingEvents.add(
                        NetworkEventEntity(
                            networkId = networkId,
                            deviceIp = ip,
                            eventType = "HOSTNAME_CHANGED",
                            title = "Hostname changed",
                            details = "$ip: ${existing.hostname} -> $newHostname"
                        )
                    )
                }
                val hostname = existing?.hostname ?: newHostname
                val vendor = existing?.vendor ?: hints.firstNotNullOfOrNull { it.vendor } ?: ouiRepository.lookupVendor(mac)
                val evidence = hints.map { it.evidence } + ports.mapNotNull { it.versionBanner?.let { b -> "Port ${it.port}: $b" } }

                val classification = deviceClassifier.classify(ip, net.gatewayIp, hostname, vendor, ports, evidence)
                val deviceId = existing?.id ?: deviceDao.upsert(
                    DeviceEntity(networkId = networkId, ipAddress = ip, firstSeenAt = startedAt)
                )
                deviceDao.upsert(
                    (existing ?: DeviceEntity(id = deviceId, networkId = networkId, ipAddress = ip, firstSeenAt = startedAt)).copy(
                        macAddress = mac,
                        hostname = hostname,
                        vendor = vendor,
                        deviceType = classification.category.name,
                        fingerprintEvidenceJson = Json.encodeToString(classification.evidence),
                        lastSeenAt = System.currentTimeMillis(),
                        isOnline = true
                    )
                )

                val prevPorts = devicePortDao.getForDevice(deviceId).map { it.port }.toSet()
                val currPorts = ports.map { it.port }.toSet()
                if (prevPorts.isNotEmpty() || currPorts.isNotEmpty()) {
                    (currPorts - prevPorts).forEach { opened ->
                        pendingEvents.add(
                            NetworkEventEntity(
                                networkId = networkId,
                                deviceIp = ip,
                                eventType = "PORT_OPENED",
                                title = "Port $opened opened on $ip",
                                details = "Newly observed TCP port $opened"
                            )
                        )
                    }
                    (prevPorts - currPorts).forEach { closed ->
                        pendingEvents.add(
                            NetworkEventEntity(
                                networkId = networkId,
                                deviceIp = ip,
                                eventType = "PORT_CLOSED",
                                title = "Port $closed closed on $ip",
                                details = "Previously open port $closed no longer responds"
                            )
                        )
                    }
                }

                devicePortDao.clearForDevice(deviceId)
                if (ports.isNotEmpty()) {
                    devicePortDao.upsertAll(
                        ports.map { p ->
                            DevicePortEntity(
                                scanSessionId = sessionId,
                                deviceId = deviceId,
                                port = p.port,
                                protocol = p.protocol,
                                state = p.state.name,
                                serviceName = p.serviceName,
                                versionBanner = p.versionBanner,
                                tlsSummary = p.tlsSummary,
                                isRisky = p.isRisky,
                                riskReason = p.riskReason
                            )
                        }
                    )
                }
            }

            // Record devices that went offline since the previous scan
            (previousOnlineIps - discoveredIps).take(25).forEach { leftIp ->
                pendingEvents.add(
                    NetworkEventEntity(
                        networkId = networkId,
                        deviceIp = leftIp,
                        eventType = "DEVICE_LEFT",
                        title = "Device went offline",
                        details = "$leftIp did not respond in ${type.title}"
                    )
                )
            }
            if (pendingEvents.isNotEmpty()) {
                networkEventDao.insertAll(pendingEvents.take(100))
            }

            scanSessionDao.update(
                initialSession.copy(
                    id = sessionId,
                    completedAt = System.currentTimeMillis(),
                    riskCount = totalRisks
                )
            )

            val apIsolated = discoveredIps.size <= 2 && discoveredIps.contains(net.gatewayIp)
            _scanProgress.value = ScanProgress(
                isScanning = false,
                scanTitle = type.title,
                progressFraction = 1f,
                hostsFound = discoveredIps.size,
                statusText = if (apIsolated) "AP/Client isolation may be active on this Wi-Fi" else "Scan complete",
                apIsolationSuspected = apIsolated
            )
            return newHostsCount
        } finally {
            if (_scanProgress.value.isScanning) {
                _scanProgress.value = _scanProgress.value.copy(
                    isScanning = false,
                    statusText = "Scan stopped"
                )
            }
        }
    }

    suspend fun scanSingleHostPorts(deviceId: Long, customPorts: List<Int> = PortScanner.TOP_25_PORTS) {
        val device = deviceDao.getById(deviceId) ?: return
        val settings = settingsDataStore.settingsFlow.first()
        val ports = portScanner.scanPorts(device.ipAddress, customPorts, settings.scanTimeoutMs, settings.maxConcurrency, true)
        devicePortDao.clearForDevice(deviceId)
        devicePortDao.upsertAll(
            ports.map { p ->
                DevicePortEntity(
                    scanSessionId = 0,
                    deviceId = deviceId,
                    port = p.port,
                    protocol = p.protocol,
                    state = p.state.name,
                    serviceName = p.serviceName,
                    versionBanner = p.versionBanner,
                    tlsSummary = p.tlsSummary,
                    isRisky = p.isRisky,
                    riskReason = p.riskReason
                )
            }
        )
    }

    fun diffSessions(older: ScanSessionEntity, newer: ScanSessionEntity): ScanDiffResult {
        val oldSet = older.discoveredIpsCsv.split(",").filter { it.isNotBlank() }.toSet()
        val newSet = newer.discoveredIpsCsv.split(",").filter { it.isNotBlank() }.toSet()
        return ScanDiffResult(
            baselineLabel = "${older.profileName} (#${older.id})",
            targetLabel = "${newer.profileName} (#${newer.id})",
            addedIps = (newSet - oldSet).sorted(),
            removedIps = (oldSet - newSet).sorted(),
            unchangedCount = (oldSet intersect newSet).size
        )
    }

    private suspend fun ensureNetwork(net: NetworkContext, cidr: String, now: Long): Long {
        val existing = networkDao.findByGatewayAndCidr(net.gatewayIp, cidr)
        return if (existing != null) {
            networkDao.upsert(existing.copy(ssid = net.ssid, lastScannedAt = now))
            existing.id
        } else {
            networkDao.upsert(
                NetworkEntity(
                    ssid = net.ssid,
                    bssid = net.bssid,
                    gatewayIp = net.gatewayIp,
                    cidr = cidr,
                    lastScannedAt = now
                )
            )
        }
    }

    private suspend fun upsertBasicHost(
        networkId: Long,
        ip: String,
        gatewayIp: String,
        mac: String?,
        hostname: String?,
        vendor: String?,
        latencyMs: Double?,
        evidence: List<String>
    ): Boolean {
        val existing = deviceDao.findByIp(networkId, ip)
        val now = System.currentTimeMillis()
        val category = if (ip == gatewayIp) DeviceCategory.ROUTER else DeviceCategory.UNKNOWN
        return if (existing == null) {
            deviceDao.upsert(
                DeviceEntity(
                    networkId = networkId,
                    ipAddress = ip,
                    macAddress = mac,
                    hostname = hostname,
                    vendor = vendor,
                    deviceType = category.name,
                    fingerprintEvidenceJson = Json.encodeToString(evidence),
                    firstSeenAt = now,
                    lastSeenAt = now,
                    lastLatencyMs = latencyMs,
                    isOnline = true,
                    isNew = true
                )
            )
            true
        } else {
            deviceDao.upsert(
                existing.copy(
                    macAddress = mac ?: existing.macAddress,
                    hostname = hostname ?: existing.hostname,
                    vendor = vendor ?: existing.vendor,
                    lastSeenAt = now,
                    lastLatencyMs = latencyMs ?: existing.lastLatencyMs,
                    isOnline = true,
                    isNew = false
                )
            )
            false
        }
    }

    private fun DeviceEntity.toDomain(ports: List<DevicePortEntity>): DiscoveredDevice {
        val evidenceList = runCatching { Json.decodeFromString<List<String>>(fingerprintEvidenceJson) }
            .getOrDefault(emptyList())
        return DiscoveredDevice(
            id = id,
            ipAddress = ipAddress,
            macAddress = macAddress,
            hostname = hostname,
            vendor = vendor,
            deviceType = runCatching { DeviceCategory.valueOf(deviceType) }.getOrDefault(DeviceCategory.UNKNOWN),
            fingerprintEvidence = evidenceList,
            customName = customName,
            trustLevel = runCatching { TrustLevel.valueOf(trustLevel) }.getOrDefault(TrustLevel.UNKNOWN),
            notes = notes,
            firstSeenAt = firstSeenAt,
            lastSeenAt = lastSeenAt,
            latencyMs = lastLatencyMs,
            isOnline = isOnline,
            isNew = isNew,
            roomLabel = roomLabel,
            ports = ports.map {
                PortInfo(
                    port = it.port,
                    protocol = it.protocol,
                    state = runCatching { PortState.valueOf(it.state) }.getOrDefault(PortState.OPEN),
                    serviceName = it.serviceName,
                    versionBanner = it.versionBanner,
                    tlsSummary = it.tlsSummary,
                    isRisky = it.isRisky,
                    riskReason = it.riskReason
                )
            }
        )
    }
}
