package com.netlens.scanner.ui.dashboard

import android.graphics.Bitmap
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.netlens.scanner.core.database.HealthCheckEntity
import com.netlens.scanner.core.database.NetworkEntity
import com.netlens.scanner.core.database.NetworkEventEntity
import com.netlens.scanner.core.database.ScanSessionEntity
import com.netlens.scanner.core.export.ReportExporter
import com.netlens.scanner.core.intelligence.SecurityCenterEngine
import com.netlens.scanner.core.model.*
import com.netlens.scanner.core.network.NetworkInfoProvider
import com.netlens.scanner.core.privilege.PrivilegeManager
import com.netlens.scanner.data.NetLensRepository
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.*
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import javax.inject.Inject

@HiltViewModel
class DashboardViewModel @Inject constructor(
    private val repository: NetLensRepository,
    private val networkInfoProvider: NetworkInfoProvider,
    private val privilegeManager: PrivilegeManager,
    private val securityCenterEngine: SecurityCenterEngine,
    private val reportExporter: ReportExporter
) : ViewModel() {

    private val _privilegeMode = MutableStateFlow(PrivilegeMode.STOCK)
    val privilegeMode: StateFlow<PrivilegeMode> = _privilegeMode.asStateFlow()

    private val _gatewayLatencyMs = MutableStateFlow<Double?>(null)

    val networkContext: StateFlow<NetworkContext> =
        combine(repository.observeNetworkContext(), _gatewayLatencyMs) { net, latency ->
            net.copy(gatewayLatencyMs = latency)
        }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), NetworkContext())

    val devices: StateFlow<List<DiscoveredDevice>> =
        repository.observeDevices().stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val sessions: StateFlow<List<ScanSessionEntity>> =
        repository.observeRecentSessions().stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val networks: StateFlow<List<NetworkEntity>> =
        repository.observeNetworks().stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val networkEvents: StateFlow<List<NetworkEventEntity>> =
        repository.observeNetworkEvents().stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val latestHealthCheck: StateFlow<HealthCheckEntity?> =
        repository.observeHealthHistory()
            .map { it.firstOrNull() }
            .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), null)

    val scanProgress: StateFlow<ScanProgress> = repository.scanProgress

    private var activeScanJob: Job? = null

    init {
        refreshPrivilege()
        startGatewayLatencyTicker()
    }

    fun refreshPrivilege() {
        viewModelScope.launch {
            _privilegeMode.value = privilegeManager.detectPrivilegeMode()
        }
    }

    fun requestShizuku() {
        privilegeManager.requestShizukuPermission()
        viewModelScope.launch {
            delay(1500)
            refreshPrivilege()
        }
    }

    private fun startGatewayLatencyTicker() {
        viewModelScope.launch {
            while (isActive) {
                val gw = networkContext.value.gatewayIp
                if (gw != "0.0.0.0") {
                    _gatewayLatencyMs.value = networkInfoProvider.measureGatewayLatency(gw)
                }
                delay(5000)
            }
        }
    }

    fun runQuickScan(type: QuickScanType, customCidr: String? = null) {
        if (activeScanJob?.isActive == true) return
        activeScanJob = viewModelScope.launch {
            repository.runQuickScan(type, customCidr)
        }
    }

    fun stopScan() {
        activeScanJob?.cancel()
        activeScanJob = null
    }

    fun observeDevice(deviceId: Long): Flow<DiscoveredDevice?> = repository.observeDevice(deviceId)

    fun observeDeviceEvents(ip: String): Flow<List<NetworkEventEntity>> = repository.observeDeviceEvents(ip)

    fun updateDevice(
        deviceId: Long,
        customName: String?,
        roomLabel: String,
        trust: TrustLevel,
        notes: String
    ) {
        viewModelScope.launch {
            repository.updateDeviceMetadata(deviceId, customName, trust, notes, roomLabel)
        }
    }

    fun setDeviceTrust(deviceId: Long, trust: TrustLevel) {
        viewModelScope.launch {
            repository.setDeviceTrust(deviceId, trust)
        }
    }

    fun updateNetworkProfile(networkId: Long, profileName: String, notes: String) {
        viewModelScope.launch {
            repository.updateNetworkProfile(networkId, profileName, notes)
        }
    }

    fun rescanDevicePorts(deviceId: Long) {
        viewModelScope.launch {
            repository.scanSingleHostPorts(deviceId)
        }
    }

    fun auditNetwork(devices: List<DiscoveredDevice>): List<SecurityAuditItem> =
        securityCenterEngine.auditNetwork(devices)

    fun auditPassiveFlows(flows: List<com.netlens.scanner.core.capture.model.CapturedFlow>): List<SecurityAuditItem> =
        securityCenterEngine.auditPassiveFlows(flows)

    fun filterIotDevices(devices: List<DiscoveredDevice>): List<DiscoveredDevice> =
        securityCenterEngine.filterIotDevices(devices)

    fun filterRogueCandidates(devices: List<DiscoveredDevice>): List<DiscoveredDevice> =
        securityCenterEngine.filterRogueCandidates(devices)

    fun shareTopologyBitmap(bitmap: Bitmap) {
        viewModelScope.launch(Dispatchers.IO) {
            val file = reportExporter.exportTopologyPng(bitmap)
            reportExporter.shareFile(file, "image/png")
        }
    }

    fun diffSessions(older: ScanSessionEntity, newer: ScanSessionEntity): ScanDiffResult =
        repository.diffSessions(older, newer)
}
