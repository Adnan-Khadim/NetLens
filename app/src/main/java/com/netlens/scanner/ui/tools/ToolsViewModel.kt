package com.netlens.scanner.ui.tools

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.netlens.scanner.core.database.CustomCommandEntity
import com.netlens.scanner.core.database.SpeedTestResultEntity
import com.netlens.scanner.core.database.WolTargetEntity
import com.netlens.scanner.core.fingerprint.OuiRepository
import com.netlens.scanner.core.model.*
import com.netlens.scanner.core.network.DiagnosticsEngine
import com.netlens.scanner.core.network.NmapExecutor
import com.netlens.scanner.core.network.ProtocolHarvesters
import com.netlens.scanner.core.network.SpeedTestEngine
import com.netlens.scanner.core.privilege.PrivilegeManager
import com.netlens.scanner.data.NetLensRepository
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.*
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import javax.inject.Inject

@HiltViewModel
class ToolsViewModel @Inject constructor(
    private val repository: NetLensRepository,
    private val speedTestEngine: SpeedTestEngine,
    private val diagnosticsEngine: DiagnosticsEngine,
    private val protocolHarvesters: ProtocolHarvesters,
    private val privilegeManager: PrivilegeManager,
    private val nmapExecutor: NmapExecutor,
    private val ouiRepository: OuiRepository
) : ViewModel() {

    val speedTestState = MutableStateFlow(SpeedTestState())
    val speedTestHistory: StateFlow<List<SpeedTestResultEntity>> =
        repository.observeSpeedTests().stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val nmapLogs = MutableStateFlow<List<String>>(emptyList())
    val nmapDevices = MutableStateFlow<List<DiscoveredDevice>>(emptyList())
    val nmapRunning = MutableStateFlow(false)
    val nmapError = MutableStateFlow<String?>(null)
    val isNmapInstalled: Boolean get() = nmapExecutor.isBinaryInstalled()
    val isIperfInstalled: Boolean get() = speedTestEngine.isIperfInstalled()

    val customCommands: StateFlow<List<CustomCommandEntity>> =
        repository.observeCustomCommands().stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val pingSamples = MutableStateFlow<List<PingSample>>(emptyList())
    val pingRunning = MutableStateFlow(false)

    val traceHops = MutableStateFlow<List<TracerouteHop>>(emptyList())
    val traceRunning = MutableStateFlow(false)

    val dnsResults = MutableStateFlow<List<DnsRecordItem>>(emptyList())
    val whoisResult = MutableStateFlow("")
    val wifiNetworks = MutableStateFlow<List<WifiNetworkItem>>(emptyList())
    val httpSslResult = MutableStateFlow<HttpSslResult?>(null)
    val wolTargets: StateFlow<List<WolTargetEntity>> =
        repository.observeWolTargets().stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())
    val wolStatus = MutableStateFlow<String?>(null)

    val tcpTestResult = MutableStateFlow<TcpTestResult?>(null)
    val tcpTesting = MutableStateFlow(false)

    val dnsBenchmarkResults = MutableStateFlow<List<DnsBenchmarkResult>>(emptyList())
    val dnsBenchmarkRunning = MutableStateFlow(false)

    val publicIpInfo = MutableStateFlow<PublicIpInfo?>(null)
    val publicIpLoading = MutableStateFlow(false)

    val networkInterfaces = MutableStateFlow<List<NetworkInterfaceItem>>(emptyList())
    val arpEntries = MutableStateFlow<Map<String, String>>(emptyMap())
    val proxySummary = MutableStateFlow("None (Direct)")

    val discoveredServices = MutableStateFlow<List<DiscoveredServiceItem>>(emptyList())
    val servicesScanning = MutableStateFlow(false)

    val wifiSignalHistory = MutableStateFlow<List<Double>>(emptyList())
    val walkTestRunning = MutableStateFlow(false)
    val pingTargetPrefill = MutableStateFlow("1.1.1.1")
    val tcpTargetPrefill = MutableStateFlow("1.1.1.1")
    val dnsWhoisTargetPrefill = MutableStateFlow("example.com")

    private var activeToolJob: Job? = null
    private var walkTestJob: Job? = null

    fun defaultSubnet(): String = repository.getCurrentNetwork().cidr

    fun startWanSpeedTest() {
        activeToolJob?.cancel()
        activeToolJob = viewModelScope.launch {
            speedTestEngine.runWanSpeedTest().collect { state ->
                speedTestState.value = state
                if (!state.isRunning && state.error == null && state.downloadMbps > 0) {
                    repository.saveSpeedTest("WAN", "Cloudflare Edge", state.downloadMbps, state.uploadMbps, state.pingMs, state.jitterMs)
                }
            }
        }
    }

    fun startLanSpeedTest(serverIp: String) {
        activeToolJob?.cancel()
        activeToolJob = viewModelScope.launch {
            speedTestEngine.runLanIperfTest(serverIp).collect { state ->
                speedTestState.value = state
                if (!state.isRunning && state.error == null && state.downloadMbps > 0) {
                    repository.saveSpeedTest("LAN", serverIp, state.downloadMbps, 0.0, 0.0, 0.0)
                }
            }
        }
    }

    fun runNmapCommand(target: String, args: String) {
        activeToolJob?.cancel()
        nmapLogs.value = emptyList()
        nmapDevices.value = emptyList()
        nmapError.value = null
        nmapRunning.value = true
        activeToolJob = viewModelScope.launch {
            nmapExecutor.runNmap(target, args).collect { update ->
                update.rawLine?.let { line -> nmapLogs.value = (nmapLogs.value + line).takeLast(300) }
                update.parsedDevices?.let { nmapDevices.value = it }
                update.error?.let { nmapError.value = it }
                if (update.isFinished) nmapRunning.value = false
            }
        }
    }

    fun saveNmapPreset(name: String, args: String) {
        viewModelScope.launch { repository.saveCustomCommand(name, "Custom preset", args) }
    }

    fun deleteNmapPreset(cmd: CustomCommandEntity) {
        viewModelScope.launch { repository.deleteCustomCommand(cmd) }
    }

    fun startPing(target: String) {
        pingTargetPrefill.value = target
        activeToolJob?.cancel()
        pingSamples.value = emptyList()
        pingRunning.value = true
        activeToolJob = viewModelScope.launch {
            diagnosticsEngine.continuousPing(target, 25).collect { sample ->
                pingSamples.value = pingSamples.value + sample
            }
            pingRunning.value = false
        }
    }

    fun stopActiveTool() {
        activeToolJob?.cancel()
        walkTestJob?.cancel()
        pingRunning.value = false
        traceRunning.value = false
        nmapRunning.value = false
        walkTestRunning.value = false
        servicesScanning.value = false
        speedTestState.value = speedTestState.value.copy(isRunning = false)
    }

    fun startTraceroute(target: String) {
        activeToolJob?.cancel()
        traceHops.value = emptyList()
        traceRunning.value = true
        activeToolJob = viewModelScope.launch {
            diagnosticsEngine.traceroute(target).collect { hop ->
                traceHops.value = traceHops.value + hop
            }
            traceRunning.value = false
        }
    }

    fun runDnsLookup(domain: String, type: String, resolver: String) {
        viewModelScope.launch {
            dnsResults.value = diagnosticsEngine.dnsLookup(domain, type, resolver)
        }
    }

    fun runWhois(query: String) {
        dnsWhoisTargetPrefill.value = query
        viewModelScope.launch {
            whoisResult.value = diagnosticsEngine.whoisLookup(query)
        }
    }

    fun prefillTcpTarget(ip: String) {
        tcpTargetPrefill.value = ip
    }

    fun prefillAndRunWhois(ip: String) {
        dnsWhoisTargetPrefill.value = ip
        runWhois(ip)
    }

    fun scanWifi() {
        wifiNetworks.value = diagnosticsEngine.scanNearbyWifi()
    }

    fun sendWol(mac: String, broadcast: String) {
        viewModelScope.launch {
            val res = diagnosticsEngine.sendWakeOnLan(mac, broadcast)
            wolStatus.value = if (res.isSuccess) "Magic packet sent to $mac" else "Error: ${res.exceptionOrNull()?.message}"
        }
    }

    fun saveWol(name: String, mac: String, broadcast: String) {
        viewModelScope.launch { repository.saveWolTarget(name, mac, broadcast) }
    }

    fun deleteWol(target: WolTargetEntity) {
        viewModelScope.launch { repository.deleteWolTarget(target) }
    }

    fun inspectHttpSsl(url: String) {
        viewModelScope.launch {
            httpSslResult.value = diagnosticsEngine.inspectHttpSsl(url)
        }
    }

    fun calculateSubnet(cidr: String): SubnetCalculation? = diagnosticsEngine.calculateSubnet(cidr)

    fun searchOui(query: String): List<Pair<String, String>> = ouiRepository.search(query)

    fun runTcpTest(host: String, port: Int) {
        viewModelScope.launch {
            tcpTesting.value = true
            tcpTestResult.value = diagnosticsEngine.testTcpConnection(host, port)
            tcpTesting.value = false
        }
    }

    fun runDnsBenchmark(domain: String) {
        viewModelScope.launch {
            dnsBenchmarkRunning.value = true
            dnsBenchmarkResults.value = diagnosticsEngine.benchmarkDnsResolvers(domain)
            dnsBenchmarkRunning.value = false
        }
    }

    fun refreshPublicIp() {
        viewModelScope.launch {
            publicIpLoading.value = true
            publicIpInfo.value = diagnosticsEngine.inspectPublicIp()
            publicIpLoading.value = false
        }
    }

    fun refreshInterfacesAndArp() {
        viewModelScope.launch {
            proxySummary.value = diagnosticsEngine.getProxySummary()
            networkInterfaces.value = diagnosticsEngine.listNetworkInterfaces()
            arpEntries.value = privilegeManager.readArpTable()
        }
    }

    fun scanLocalServices() {
        activeToolJob?.cancel()
        discoveredServices.value = emptyList()
        servicesScanning.value = true
        activeToolJob = viewModelScope.launch {
            val collected = mutableListOf<DiscoveredServiceItem>()
            // UPnP / SSDP services
            val ssdpHints = protocolHarvesters.discoverSsdp(1800)
            ssdpHints.forEach { hint ->
                collected.add(
                    DiscoveredServiceItem(
                        serviceName = hint.hostname ?: hint.modelName ?: hint.vendor ?: "UPnP Device",
                        serviceType = "UPnP / SSDP",
                        protocol = "UDP",
                        hostIp = hint.ip,
                        port = 1900,
                        details = hint.evidence
                    )
                )
            }
            discoveredServices.value = collected.toList()

            // mDNS services
            diagnosticsEngine.discoverMdnsServices(3000).collect { item ->
                if (collected.none { it.serviceName == item.serviceName && it.hostIp == item.hostIp && it.port == item.port }) {
                    collected.add(item)
                    discoveredServices.value = collected.toList()
                }
            }
            servicesScanning.value = false
        }
    }

    fun startWifiWalkTest() {
        walkTestJob?.cancel()
        wifiSignalHistory.value = emptyList()
        walkTestRunning.value = true
        walkTestJob = viewModelScope.launch {
            repeat(30) {
                if (!isActive) return@launch
                val rssi = repository.getCurrentNetwork().rssiDbm
                if (rssi != 0) {
                    wifiSignalHistory.value = (wifiSignalHistory.value + rssi.toDouble()).takeLast(30)
                }
                delay(1000)
            }
            walkTestRunning.value = false
        }
    }

    fun stopWifiWalkTest() {
        walkTestJob?.cancel()
        walkTestRunning.value = false
    }
}
