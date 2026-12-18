package com.netlens.scanner.ui.capture

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.OpenableColumns
import androidx.core.content.FileProvider
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.netlens.scanner.core.capture.AnalysisReportBuilder
import com.netlens.scanner.core.capture.CaptureManager
import com.netlens.scanner.core.capture.DisplayFilterEngine
import com.netlens.scanner.core.capture.FilteredPcapExporter
import com.netlens.scanner.core.capture.NetLensVpnService
import com.netlens.scanner.core.capture.PacketDissector
import com.netlens.scanner.core.capture.PcapFileReader
import com.netlens.scanner.core.capture.PcapFileWriter
import com.netlens.scanner.core.capture.RootTcpdumpEngine
import com.netlens.scanner.core.capture.SshCaptureEngine
import com.netlens.scanner.core.capture.TrafficClassifier
import com.netlens.scanner.core.capture.model.AppTrafficSummary
import com.netlens.scanner.core.capture.model.AutoStopConfig
import com.netlens.scanner.core.capture.model.CaptureMode
import com.netlens.scanner.core.capture.model.CaptureSnapshot
import com.netlens.scanner.core.capture.model.CaptureState
import com.netlens.scanner.core.capture.model.CapturedFlow
import com.netlens.scanner.core.capture.model.DissectedPacket
import com.netlens.scanner.core.capture.model.PacketDirection
import com.netlens.scanner.core.capture.model.PacketSummary
import com.netlens.scanner.core.capture.model.Protocol
import com.netlens.scanner.core.capture.model.SavedFilterPreset
import com.netlens.scanner.core.capture.model.SshCaptureConfig
import com.netlens.scanner.core.capture.model.StreamChunk
import com.netlens.scanner.core.database.CaptureDao
import com.netlens.scanner.core.database.CaptureSessionEntity
import com.netlens.scanner.core.database.SavedAnalysisEntity
import com.netlens.scanner.core.datastore.SettingsDataStore
import com.netlens.scanner.core.intelligence.SecurityCenterEngine
import com.netlens.scanner.core.model.PrivilegeMode
import com.netlens.scanner.core.model.SecurityAuditItem
import com.netlens.scanner.core.privilege.PrivilegeManager
import com.netlens.scanner.data.NetLensRepository
import dagger.hilt.android.lifecycle.HiltViewModel
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.FlowPreview
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.debounce
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import javax.inject.Inject

enum class CaptureLens(val label: String) {
    FLOWS("Flows"),
    PACKETS("Packets"),
    BY_APP("By App")
}

data class CaptureUiState(
    val snapshot: CaptureSnapshot = CaptureSnapshot(),
    val selectedLens: CaptureLens = CaptureLens.FLOWS,
    val selectedMode: CaptureMode = CaptureMode.VPN_LOCAL,
    val sshConfig: SshCaptureConfig = SshCaptureConfig(),
    val isRootAvailable: Boolean = false,
    val filterQuery: String = "",
    val filteredPackets: List<PacketSummary> = emptyList(),
    val filteredFlows: List<CapturedFlow> = emptyList(),
    val appSummaries: List<AppTrafficSummary> = emptyList(),
    val deviceNamesByIp: Map<String, String> = emptyMap(),
    val statusMessage: String? = null,
    val bookmarkedPacketIds: Set<Long> = emptySet(),
    val packetNotes: Map<Long, String> = emptyMap(),
    val savedFilterPresets: List<SavedFilterPreset> = emptyList(),
    val autoStopConfig: AutoStopConfig = AutoStopConfig(),
    val filteredBytes: Long = 0L,
    val filteredErrors: Int = 0,
    val filteredAppCount: Int = 0,
    val errorCountTotal: Int = 0,
    val cleartextCountTotal: Int = 0
)

data class OfflinePcapUiState(
    val fileName: String = "",
    val isLoading: Boolean = false,
    val error: String? = null,
    val filterQuery: String = "",
    val totalPackets: Int = 0,
    val filteredPackets: List<PacketSummary> = emptyList(),
    val filteredFlows: List<CapturedFlow> = emptyList()
)

@OptIn(FlowPreview::class)
@HiltViewModel
class CaptureViewModel @Inject constructor(
    @ApplicationContext private val context: Context,
    private val captureManager: CaptureManager,
    private val repository: NetLensRepository,
    private val pcapReader: PcapFileReader,
    private val dissector: PacketDissector,
    private val filterEngine: DisplayFilterEngine,
    private val captureDao: CaptureDao,
    private val privilegeManager: PrivilegeManager,
    private val rootTcpdumpEngine: RootTcpdumpEngine,
    private val sshCaptureEngine: SshCaptureEngine,
    private val reportBuilder: AnalysisReportBuilder,
    private val securityCenterEngine: SecurityCenterEngine,
    private val filteredPcapExporter: FilteredPcapExporter,
    private val settingsDataStore: SettingsDataStore,
    private val trafficClassifier: TrafficClassifier
) : ViewModel() {

    private val _selectedLens = MutableStateFlow(CaptureLens.FLOWS)
    private val _selectedMode = MutableStateFlow(CaptureMode.VPN_LOCAL)
    private val _sshConfig = MutableStateFlow(SshCaptureConfig())
    private val _isRootAvailable = MutableStateFlow(false)
    private val _filterQuery = MutableStateFlow("")
    private val _statusMessage = MutableStateFlow<String?>(null)
    private val _bookmarkedPacketIds = MutableStateFlow<Set<Long>>(emptySet())
    private val _packetNotes = MutableStateFlow<Map<Long, String>>(emptyMap())

    private val _inspectedPacket = MutableStateFlow<DissectedPacket?>(null)
    val inspectedPacket: StateFlow<DissectedPacket?> = _inspectedPacket.asStateFlow()

    private val _inspectedStream = MutableStateFlow<List<StreamChunk>>(emptyList())
    val inspectedStream: StateFlow<List<StreamChunk>> = _inspectedStream.asStateFlow()

    val activeTalkerBytes: StateFlow<Map<String, Long>> = captureManager.activeTalkerBytes
    val passiveFlows: StateFlow<List<CapturedFlow>> = captureManager.passiveFlows

    val recentSessions: StateFlow<List<CaptureSessionEntity>> =
        captureDao.observeRecentSessions()
            .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val savedAnalyses: StateFlow<List<SavedAnalysisEntity>> =
        captureDao.observeSavedAnalyses()
            .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    private val offlineRawPackets = ConcurrentHashMap<Long, Pair<Int, ByteArray>>()
    private val _offlineAllPackets = MutableStateFlow<List<PacketSummary>>(emptyList())
    private val _offlineAllFlows = MutableStateFlow<List<CapturedFlow>>(emptyList())
    private val _offlineMeta = MutableStateFlow(OfflinePcapUiState())
    private val _offlineFilter = MutableStateFlow("")

    val offlinePcapState: StateFlow<OfflinePcapUiState> = combine(
        _offlineMeta,
        _offlineAllPackets,
        _offlineAllFlows,
        _offlineFilter.debounce(100)
    ) { meta, pkts, flows, query ->
        val compiled = filterEngine.compile(query)
        meta.copy(
            filterQuery = query,
            totalPackets = pkts.size,
            filteredPackets = pkts.filter { compiled.matches(it) },
            filteredFlows = flows.filter { compiled.matchesFlow(it) }
        )
    }.flowOn(Dispatchers.Default)
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), OfflinePcapUiState())

    private val deviceNamesFlow = combine(
        repository.observeDevices(),
        _selectedMode
    ) { devices, _ ->
        devices.associate { it.ipAddress to it.displayName }
    }

    val uiState: StateFlow<CaptureUiState> = combine(
        captureManager.snapshot,
        deviceNamesFlow,
        _filterQuery.debounce(120),
        combine(_selectedLens, _selectedMode, _sshConfig, _isRootAvailable, _statusMessage) { lens, mode, ssh, root, msg ->
            CaptureUiPrefs(lens, mode, ssh, root, msg)
        },
        combine(_bookmarkedPacketIds, _packetNotes, settingsDataStore.settingsFlow) { bookmarks, notes, settings ->
            CaptureExtras(
                bookmarks = bookmarks,
                notes = notes,
                presets = settings.savedFilterPresets,
                autoStop = AutoStopConfig(
                    maxSizeMb = settings.autoStopMaxSizeMb,
                    maxDurationMin = settings.autoStopMaxDurationMin,
                    lowBatteryGuard = settings.autoStopLowBattery
                )
            )
        }
    ) { snap, deviceNames, query, prefs, extras ->
        val compiled = filterEngine.compile(query, extras.bookmarks)
        val enrichedPackets = snap.packets.map { pkt ->
            val devName = deviceNames[pkt.dstIp] ?: deviceNames[pkt.srcIp]
            if (devName != null) pkt.copy(resolvedDeviceName = devName) else pkt
        }
        val enrichedFlows = snap.flows.map { flow ->
            val devName = deviceNames[flow.dstIp] ?: deviceNames[flow.srcIp]
            if (devName != null) flow.copy(resolvedDeviceName = devName) else flow
        }
        val filteredPkts = enrichedPackets.filter { compiled.matches(it) }
        val filteredFlws = enrichedFlows.filter { compiled.matchesFlow(it) }
        val filteredBytes = filteredPkts.sumOf { it.lengthBytes.toLong() }
        val filteredErrs = filteredPkts.count { DisplayFilterEngine.isErrorPacket(it) }
        val filteredApps = filteredPkts.mapNotNull { it.appName }.distinct().size
        val errTotal = enrichedPackets.count { DisplayFilterEngine.isErrorPacket(it) }
        val clearTotal = enrichedPackets.count { DisplayFilterEngine.isCleartextPacket(it) }

        CaptureUiState(
            snapshot = snap,
            selectedLens = prefs.lens,
            selectedMode = prefs.mode,
            sshConfig = prefs.ssh,
            isRootAvailable = prefs.root,
            filterQuery = query,
            filteredPackets = filteredPkts,
            filteredFlows = filteredFlws,
            appSummaries = snap.apps,
            deviceNamesByIp = deviceNames,
            statusMessage = prefs.statusMessage,
            bookmarkedPacketIds = extras.bookmarks,
            packetNotes = extras.notes,
            savedFilterPresets = extras.presets,
            autoStopConfig = extras.autoStop,
            filteredBytes = filteredBytes,
            filteredErrors = filteredErrs,
            filteredAppCount = filteredApps,
            errorCountTotal = errTotal,
            cleartextCountTotal = clearTotal
        )
    }.flowOn(Dispatchers.Default)
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), CaptureUiState())

    private data class CaptureUiPrefs(
        val lens: CaptureLens,
        val mode: CaptureMode,
        val ssh: SshCaptureConfig,
        val root: Boolean,
        val statusMessage: String?
    )

    private data class CaptureExtras(
        val bookmarks: Set<Long>,
        val notes: Map<Long, String>,
        val presets: List<SavedFilterPreset>,
        val autoStop: AutoStopConfig
    )

    init {
        viewModelScope.launch {
            _isRootAvailable.value = privilegeManager.detectPrivilegeMode() == PrivilegeMode.ROOT
        }
    }

    fun selectLens(lens: CaptureLens) {
        _selectedLens.value = lens
    }

    fun selectMode(mode: CaptureMode) {
        _selectedMode.value = mode
    }

    fun updateSshConfig(config: SshCaptureConfig) {
        _sshConfig.value = config
    }

    fun setFilterQuery(query: String) {
        _filterQuery.value = query
    }

    fun applyHostFilter(ip: String) {
        _filterQuery.value = "ip == $ip"
        _selectedLens.value = CaptureLens.PACKETS
    }

    fun clearStatusMessage() {
        _statusMessage.value = null
    }

    fun startSelectedCapture(appContext: Context) {
        _bookmarkedPacketIds.value = emptySet()
        _packetNotes.value = emptyMap()
        when (_selectedMode.value) {
            CaptureMode.VPN_LOCAL -> NetLensVpnService.start(appContext)
            CaptureMode.ROOT_TCPDUMP -> rootTcpdumpEngine.start(captureManager, iface = "any")
            CaptureMode.REMOTE_SSH -> captureManager.startRemoteSshCapture(_sshConfig.value, sshCaptureEngine)
        }
    }

    fun toggleBookmark(packetId: Long) {
        val cur = _bookmarkedPacketIds.value
        _bookmarkedPacketIds.value = if (packetId in cur) cur - packetId else cur + packetId
    }

    fun setPacketNote(packetId: Long, note: String) {
        val cur = _packetNotes.value.toMutableMap()
        if (note.isBlank()) cur.remove(packetId) else cur[packetId] = note
        _packetNotes.value = cur
    }

    fun saveCurrentFilterPreset(label: String) {
        val expr = _filterQuery.value.trim()
        val cleanLabel = label.trim().ifBlank { expr.take(18) }
        if (expr.isBlank()) return
        viewModelScope.launch {
            val current = uiState.value.savedFilterPresets.filterNot { it.label.equals(cleanLabel, true) }
            settingsDataStore.setSavedFilterPresets(listOf(SavedFilterPreset(cleanLabel, expr)) + current)
            _statusMessage.value = "Saved filter preset: $cleanLabel"
        }
    }

    fun deleteFilterPreset(preset: SavedFilterPreset) {
        viewModelScope.launch {
            val updated = uiState.value.savedFilterPresets.filterNot { it == preset }
            settingsDataStore.setSavedFilterPresets(updated)
        }
    }

    fun updateAutoStopConfig(config: AutoStopConfig) {
        viewModelScope.launch {
            settingsDataStore.setAutoStopConfig(config)
            _statusMessage.value = "Auto-stop safety rules updated."
        }
    }

    fun describePacket(summary: PacketSummary): String = trafficClassifier.describePacketPlainEnglish(summary)

    fun exportFilteredPcapToUri(uri: Uri) {
        viewModelScope.launch(Dispatchers.IO) {
            val src = captureManager.activePcapFile()
            val subset = uiState.value.filteredPackets
            if (src == null || !src.exists() || subset.isEmpty()) {
                _statusMessage.value = "No filtered packets available to export."
                return@launch
            }
            val linkType = if (captureManager.snapshot.value.mode == CaptureMode.VPN_LOCAL) {
                PcapFileWriter.LINKTYPE_RAW
            } else {
                PcapFileWriter.LINKTYPE_ETHERNET
            }
            runCatching {
                context.contentResolver.openOutputStream(uri)?.use { out ->
                    filteredPcapExporter.exportSubset(src, subset, out, linkType)
                } ?: 0
            }.onSuccess { count ->
                _statusMessage.value = "Exported $count filtered packets to PCAP."
            }.onFailure { err ->
                _statusMessage.value = "Filtered export failed: ${err.message}"
            }
        }
    }

    fun buildInspectedQaSummary(): String {
        val pkt = _inspectedPacket.value ?: return ""
        val flow = captureManager.snapshot.value.flows.firstOrNull { it.flowKey == pkt.summary.flowKey }
        return filteredPcapExporter.buildPacketQaSummary(pkt, flow)
    }

    fun buildFilteredQaSummary(): String {
        val st = uiState.value
        return filteredPcapExporter.buildFilteredQaSummary(st.filterQuery, st.filteredPackets, st.filteredFlows)
    }

    fun togglePauseResume(appContext: Context) {
        val state = captureManager.snapshot.value.state
        if (_selectedMode.value == CaptureMode.VPN_LOCAL) {
            if (state == CaptureState.PAUSED) NetLensVpnService.resume(appContext)
            else NetLensVpnService.pause(appContext)
        } else {
            if (state == CaptureState.PAUSED) captureManager.resumeSession()
            else captureManager.pauseSession()
        }
    }

    fun stopCapture(appContext: Context) {
        if (captureManager.snapshot.value.mode == CaptureMode.VPN_LOCAL) {
            NetLensVpnService.stop(appContext)
        }
        captureManager.stopSession()
    }

    fun inspectLivePacket(summary: PacketSummary) {
        viewModelScope.launch(Dispatchers.IO) {
            val file = captureManager.activePcapFile()
            val linkType = if (captureManager.snapshot.value.mode == CaptureMode.VPN_LOCAL) {
                PcapFileWriter.LINKTYPE_RAW
            } else {
                PcapFileWriter.LINKTYPE_ETHERNET
            }
            val rawPkt = if (file != null && summary.pcapFileOffset >= 0L) {
                pcapReader.readPacketAt(file, summary.pcapFileOffset)
            } else null

            if (rawPkt != null) {
                val dissected = dissector.dissect(
                    rawBytes = rawPkt.rawBytes,
                    packetId = summary.id,
                    timestampMicros = summary.timestampMicros,
                    direction = summary.direction,
                    linkType = rawPkt.linkType,
                    pcapFileOffset = summary.pcapFileOffset,
                    interfaceLabel = summary.interfaceLabel,
                    uid = summary.uid,
                    appName = summary.appName,
                    appPackage = summary.appPackage,
                    resolvedDeviceName = summary.resolvedDeviceName
                )
                val mergedSummary = dissected.summary.copy(
                    dnsLatencyMs = summary.dnsLatencyMs ?: dissected.summary.dnsLatencyMs,
                    tcpRttMs = summary.tcpRttMs ?: dissected.summary.tcpRttMs,
                    isRetransmit = summary.isRetransmit,
                    deltaFromPrevFlowPacketMs = summary.deltaFromPrevFlowPacketMs,
                    isNewDomain = summary.isNewDomain
                )
                _inspectedPacket.value = dissected.copy(summary = mergedSummary)

                val flowPackets = captureManager.getPacketsForFlow(summary.flowKey).takeLast(120)
                val chunks = flowPackets.mapNotNull { fp ->
                    val raw = if (fp.pcapFileOffset >= 0L && file != null) {
                        pcapReader.readPacketAt(file, fp.pcapFileOffset)
                    } else null
                    val payload = raw?.let { dissector.extractTransportPayload(it.rawBytes, it.linkType) }
                    if (payload != null && payload.isNotEmpty()) {
                        StreamChunk(
                            packetId = fp.id,
                            timestampMicros = fp.timestampMicros,
                            direction = fp.direction,
                            bytes = payload,
                            isLikelyEncrypted = fp.appProtocol == Protocol.TLS || fp.appProtocol == Protocol.QUIC
                        )
                    } else null
                }
                _inspectedStream.value = chunks
            } else {
                _inspectedPacket.value = DissectedPacket(summary, emptyList(), ByteArray(0))
                _inspectedStream.value = emptyList()
            }
        }
    }

    fun inspectFlow(flow: CapturedFlow) {
        val match = captureManager.getPacketsForFlow(flow.flowKey).lastOrNull()
        if (match != null) {
            inspectLivePacket(match)
        } else {
            _filterQuery.value = "ip == ${flow.dstIp}"
            _selectedLens.value = CaptureLens.PACKETS
        }
    }

    fun inspectOfflinePacket(summary: PacketSummary) {
        viewModelScope.launch(Dispatchers.Default) {
            val pair = offlineRawPackets[summary.id] ?: return@launch
            val (linkType, rawBytes) = pair
            _inspectedPacket.value = dissector.dissect(
                rawBytes = rawBytes,
                packetId = summary.id,
                timestampMicros = summary.timestampMicros,
                direction = summary.direction,
                linkType = linkType,
                pcapFileOffset = summary.pcapFileOffset,
                interfaceLabel = summary.interfaceLabel
            )
            val matching = _offlineAllPackets.value.filter { it.flowKey == summary.flowKey }.take(120)
            _inspectedStream.value = matching.mapNotNull { fp ->
                val raw = offlineRawPackets[fp.id] ?: return@mapNotNull null
                val payload = dissector.extractTransportPayload(raw.second, raw.first)
                if (payload.isEmpty()) null else StreamChunk(
                    packetId = fp.id,
                    timestampMicros = fp.timestampMicros,
                    direction = fp.direction,
                    bytes = payload,
                    isLikelyEncrypted = fp.appProtocol == Protocol.TLS || fp.appProtocol == Protocol.QUIC
                )
            }
        }
    }

    fun dismissInspector() {
        _inspectedPacket.value = null
        _inspectedStream.value = emptyList()
    }

    fun exportPcapToUri(uri: Uri) {
        viewModelScope.launch(Dispatchers.IO) {
            val src = captureManager.activePcapFile()
            if (src == null || !src.exists()) {
                _statusMessage.value = "No PCAP capture file available to export."
                return@launch
            }
            runCatching {
                context.contentResolver.openOutputStream(uri)?.use { out ->
                    src.inputStream().use { inp -> inp.copyTo(out) }
                }
            }.onSuccess {
                _statusMessage.value = "PCAP exported (${src.length() / 1024} KB)."
            }.onFailure { err ->
                _statusMessage.value = "Export failed: ${err.message}"
            }
        }
    }

    fun shareCurrentPcap() {
        val file = captureManager.activePcapFile()
        if (file == null || !file.exists()) {
            _statusMessage.value = "Start a capture first to create a PCAP file."
            return
        }
        runCatching {
            val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", file)
            val intent = Intent(Intent.ACTION_SEND).apply {
                type = "application/vnd.tcpdump.pcap"
                putExtra(Intent.EXTRA_STREAM, uri)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.startActivity(
                Intent.createChooser(intent, "Share NetLens PCAP").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            )
        }.onFailure { err ->
            _statusMessage.value = "Share failed: ${err.message}"
        }
    }

    fun setOfflineFilter(query: String) {
        _offlineFilter.value = query
    }

    fun loadOfflinePcapUri(uri: Uri) {
        viewModelScope.launch(Dispatchers.IO) {
            val displayName = resolveDisplayName(uri) ?: "capture.pcap"
            _offlineMeta.value = OfflinePcapUiState(fileName = displayName, isLoading = true)
            offlineRawPackets.clear()

            runCatching {
                context.contentResolver.openInputStream(uri)?.use { stream ->
                    pcapReader.readAllPackets(stream, maxPackets = 20_000)
                } ?: emptyList()
            }.onSuccess { rawList ->
                if (rawList.isEmpty()) {
                    _offlineMeta.value = OfflinePcapUiState(
                        fileName = displayName,
                        isLoading = false,
                        error = "File contains no valid libpcap packets."
                    )
                    _offlineAllPackets.value = emptyList()
                    _offlineAllFlows.value = emptyList()
                    return@onSuccess
                }

                val summaries = ArrayList<PacketSummary>(rawList.size)
                val flows = LinkedHashMap<String, CapturedFlow>()
                rawList.forEachIndexed { idx, raw ->
                    val id = (idx + 1).toLong()
                    offlineRawPackets[id] = raw.linkType to raw.rawBytes
                    val dissected = dissector.dissect(
                        rawBytes = raw.rawBytes,
                        packetId = id,
                        timestampMicros = raw.timestampMicros,
                        direction = PacketDirection.LOCAL,
                        linkType = raw.linkType,
                        pcapFileOffset = raw.fileOffset,
                        interfaceLabel = "pcap"
                    )
                    val s = dissected.summary
                    summaries.add(s)

                    val fk = s.flowKey
                    val prev = flows[fk]
                    flows[fk] = if (prev == null) {
                        CapturedFlow(
                            flowKey = fk,
                            uid = -1,
                            appName = "Offline PCAP",
                            appPackage = null,
                            srcIp = s.srcIp,
                            srcPort = s.srcPort,
                            dstIp = s.dstIp,
                            dstPort = s.dstPort,
                            dstHostOrSni = s.dstHostOrSni,
                            resolvedDeviceName = null,
                            protocol = s.appProtocol,
                            bytesSent = s.lengthBytes.toLong(),
                            bytesReceived = 0L,
                            packetCount = 1,
                            hasCleartextRisk = s.hasCleartextRisk,
                            hasPlainDnsRisk = s.appProtocol == Protocol.DNS && s.dstPort == 53,
                            lastSeenMicros = s.timestampMicros
                        )
                    } else {
                        prev.copy(
                            dstHostOrSni = s.dstHostOrSni ?: prev.dstHostOrSni,
                            bytesSent = prev.bytesSent + s.lengthBytes.toLong(),
                            packetCount = prev.packetCount + 1,
                            hasCleartextRisk = prev.hasCleartextRisk || s.hasCleartextRisk,
                            lastSeenMicros = s.timestampMicros
                        )
                    }
                }
                _offlineAllPackets.value = summaries
                _offlineAllFlows.value = flows.values.sortedByDescending { it.totalBytes }
                _offlineMeta.value = OfflinePcapUiState(fileName = displayName, isLoading = false)
            }.onFailure { err ->
                _offlineMeta.value = OfflinePcapUiState(
                    fileName = displayName,
                    isLoading = false,
                    error = err.message ?: "Failed to read PCAP file"
                )
            }
        }
    }

    fun openSavedSessionPcap(session: CaptureSessionEntity) {
        val file = File(session.pcapFilePath)
        if (!file.exists()) {
            _statusMessage.value = "PCAP file no longer exists on disk."
            return
        }
        loadOfflinePcapUri(Uri.fromFile(file))
    }

    fun saveLiveCaptureAnalysis(title: String, notes: String) {
        viewModelScope.launch(Dispatchers.IO) {
            val snap = captureManager.snapshot.value
            val net = repository.getCurrentNetwork()
            val now = System.currentTimeMillis()
            val flows = snap.flows
            val findings = securityCenterEngine.auditPassiveFlows(flows)
            val protoMap = snap.stats.protocolCounts.mapKeys { it.key.label }
            val topDomains = flows.mapNotNull { it.dstHostOrSni?.takeIf { d -> d.isNotBlank() } }
                .distinct()
                .take(20)
                .joinToString(", ")
            val topApps = snap.apps.take(15).joinToString(", ") { it.appName }

            persistAnalysis(
                title = title.trim().ifBlank { "Live Capture Analysis" },
                sourceType = "LIVE_CAPTURE",
                networkSsid = net.ssid,
                notes = notes.trim(),
                createdAt = now,
                totalPackets = snap.stats.totalPackets,
                totalBytes = snap.stats.totalBytes,
                flowCount = flows.size,
                riskCount = findings.size + flows.count { it.hasCleartextRisk },
                protocolCounts = protoMap,
                topDomainsCsv = topDomains,
                topAppsCsv = topApps,
                findings = findings,
                flows = flows,
                pcapFilePath = snap.pcapFilePath
            )
            _statusMessage.value = "Saved capture analysis: ${title.trim().ifBlank { "Live Capture Analysis" }}"
        }
    }

    fun saveOfflinePcapAnalysis(title: String, notes: String) {
        viewModelScope.launch(Dispatchers.IO) {
            val pkts = _offlineAllPackets.value
            val flows = _offlineAllFlows.value
            val meta = _offlineMeta.value
            val now = System.currentTimeMillis()
            val findings = securityCenterEngine.auditPassiveFlows(flows)
            val protoMap = pkts.groupingBy { it.appProtocol.label }.eachCount().mapValues { it.value.toLong() }
            val topDomains = flows.mapNotNull { it.dstHostOrSni?.takeIf { d -> d.isNotBlank() } }
                .distinct()
                .take(20)
                .joinToString(", ")
            val totalBytes = pkts.sumOf { it.lengthBytes.toLong() }

            persistAnalysis(
                title = title.trim().ifBlank { meta.fileName.ifBlank { "PCAP Analysis" } },
                sourceType = "OFFLINE_PCAP",
                networkSsid = meta.fileName.ifBlank { "Offline PCAP" },
                notes = notes.trim(),
                createdAt = now,
                totalPackets = pkts.size.toLong(),
                totalBytes = totalBytes,
                flowCount = flows.size,
                riskCount = findings.size + flows.count { it.hasCleartextRisk },
                protocolCounts = protoMap,
                topDomainsCsv = topDomains,
                topAppsCsv = "Offline PCAP",
                findings = findings,
                flows = flows,
                pcapFilePath = null
            )
            _statusMessage.value = "Saved PCAP analysis."
        }
    }

    fun saveSecurityAuditAnalysis(
        title: String,
        notes: String,
        networkSsid: String,
        findings: List<SecurityAuditItem>
    ) {
        viewModelScope.launch(Dispatchers.IO) {
            val snap = captureManager.snapshot.value
            val now = System.currentTimeMillis()
            val protoMap = snap.stats.protocolCounts.mapKeys { it.key.label }
            val topDomains = snap.flows.mapNotNull { it.dstHostOrSni?.takeIf { d -> d.isNotBlank() } }
                .distinct()
                .take(15)
                .joinToString(", ")
            val topApps = snap.apps.take(10).joinToString(", ") { it.appName }

            persistAnalysis(
                title = title.trim().ifBlank { "Security Audit Report" },
                sourceType = "SECURITY_AUDIT",
                networkSsid = networkSsid,
                notes = notes.trim(),
                createdAt = now,
                totalPackets = snap.stats.totalPackets,
                totalBytes = snap.stats.totalBytes,
                flowCount = snap.flows.size,
                riskCount = findings.size,
                protocolCounts = protoMap,
                topDomainsCsv = topDomains,
                topAppsCsv = topApps,
                findings = findings,
                flows = snap.flows,
                pcapFilePath = snap.pcapFilePath
            )
            _statusMessage.value = "Saved security audit analysis."
        }
    }

    fun exportAnalysisToUri(analysis: SavedAnalysisEntity, uri: Uri) {
        viewModelScope.launch(Dispatchers.IO) {
            runCatching {
                val src = File(analysis.reportFilePath)
                val content = if (src.exists()) src.readText() else reportBuilder.buildMarkdownReport(analysis)
                context.contentResolver.openOutputStream(uri)?.use { out ->
                    out.write(content.toByteArray(Charsets.UTF_8))
                }
            }.onSuccess {
                _statusMessage.value = "Analysis report exported."
            }.onFailure { err ->
                _statusMessage.value = "Export failed: ${err.message}"
            }
        }
    }

    fun shareAnalysis(analysis: SavedAnalysisEntity) {
        viewModelScope.launch(Dispatchers.IO) {
            runCatching {
                val dir = File(context.filesDir, "analyses").apply { mkdirs() }
                val file = File(analysis.reportFilePath).let { f ->
                    if (f.exists()) f else File(dir, "analysis_${analysis.id}.md").apply {
                        writeText(reportBuilder.buildMarkdownReport(analysis))
                    }
                }
                val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", file)
                val intent = Intent(Intent.ACTION_SEND).apply {
                    type = "text/markdown"
                    putExtra(Intent.EXTRA_STREAM, uri)
                    putExtra(Intent.EXTRA_SUBJECT, "NetLens Analysis: ${analysis.title}")
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                context.startActivity(
                    Intent.createChooser(intent, "Share NetLens Analysis").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                )
            }.onFailure { err ->
                _statusMessage.value = "Share failed: ${err.message}"
            }
        }
    }

    fun deleteSavedAnalysis(analysis: SavedAnalysisEntity) {
        viewModelScope.launch(Dispatchers.IO) {
            captureDao.deleteAnalysis(analysis)
            runCatching {
                val mdFile = File(analysis.reportFilePath)
                if (mdFile.exists()) mdFile.delete()
                val jsonFile = File(analysis.reportFilePath.removeSuffix(".md") + ".json")
                if (jsonFile.exists()) jsonFile.delete()
            }
            _statusMessage.value = "Deleted saved analysis."
        }
    }

    fun openSavedAnalysisPcap(analysis: SavedAnalysisEntity): Boolean {
        val path = analysis.pcapFilePath ?: return false
        val file = File(path)
        if (!file.exists()) {
            _statusMessage.value = "Linked PCAP file is no longer on disk."
            return false
        }
        loadOfflinePcapUri(Uri.fromFile(file))
        return true
    }

    private suspend fun persistAnalysis(
        title: String,
        sourceType: String,
        networkSsid: String,
        notes: String,
        createdAt: Long,
        totalPackets: Long,
        totalBytes: Long,
        flowCount: Int,
        riskCount: Int,
        protocolCounts: Map<String, Long>,
        topDomainsCsv: String,
        topAppsCsv: String,
        findings: List<SecurityAuditItem>,
        flows: List<CapturedFlow>,
        pcapFilePath: String?
    ) {
        val dir = File(context.filesDir, "analyses").apply { mkdirs() }
        val stamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date(createdAt))
        val mdFile = File(dir, "analysis_$stamp.md")
        val jsonFile = File(dir, "analysis_$stamp.json")

        val draft = SavedAnalysisEntity(
            title = title,
            sourceType = sourceType,
            networkSsid = networkSsid,
            notes = notes,
            createdAt = createdAt,
            totalPackets = totalPackets,
            totalBytes = totalBytes,
            flowCount = flowCount,
            riskCount = riskCount,
            protocolBreakdownJson = reportBuilder.encodeProtocolCounts(protocolCounts),
            topDomainsCsv = topDomainsCsv,
            topAppsCsv = topAppsCsv,
            findingsSummaryJson = reportBuilder.encodeFindings(findings),
            pcapFilePath = pcapFilePath,
            reportFilePath = mdFile.absolutePath
        )

        mdFile.writeText(reportBuilder.buildMarkdownReport(draft, flows, findings))
        jsonFile.writeText(reportBuilder.buildJsonReport(draft, flows, findings))
        captureDao.insertAnalysis(draft)
    }

    private fun resolveDisplayName(uri: Uri): String? {
        if (uri.scheme == "file") return uri.lastPathSegment
        return runCatching {
            context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                if (c.moveToFirst()) c.getString(0) else null
            }
        }.getOrNull()
    }
}
