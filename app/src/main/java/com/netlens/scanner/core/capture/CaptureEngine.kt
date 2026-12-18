package com.netlens.scanner.core.capture

import android.content.Context
import android.os.BatteryManager
import com.netlens.scanner.core.capture.model.AppTrafficSummary
import com.netlens.scanner.core.capture.model.AutoStopConfig
import com.netlens.scanner.core.capture.model.CaptureMode
import com.netlens.scanner.core.capture.model.CaptureSnapshot
import com.netlens.scanner.core.capture.model.CaptureState
import com.netlens.scanner.core.capture.model.CapturedFlow
import com.netlens.scanner.core.capture.model.PacketDirection
import com.netlens.scanner.core.capture.model.PacketSummary
import com.netlens.scanner.core.capture.model.Protocol
import com.netlens.scanner.core.capture.model.SshCaptureConfig
import com.netlens.scanner.core.capture.model.TrafficStats
import com.netlens.scanner.core.database.CaptureDao
import com.netlens.scanner.core.database.CaptureSessionEntity
import com.netlens.scanner.core.database.CapturedFlowEntity
import com.netlens.scanner.core.datastore.SettingsDataStore
import com.netlens.scanner.core.network.NetworkInfoProvider
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Common interface for all packet capture backends (Local VPN, Root tcpdump, Remote SSH).
 */
interface CaptureEngine {
    val mode: CaptureMode
    val interfaceLabel: String
    fun pause()
    fun resume()
    fun stop()
    fun onAutoStopped(reason: String) {}
}

private data class QueuedPacket(
    val rawBytes: ByteArray,
    val timestampMicros: Long,
    val direction: PacketDirection,
    val linkType: Int,
    val interfaceLabel: String
)

/**
 * Central orchestrator for live packet capture:
 * - Tier 1: Streaming .pcap writer on single-threaded I/O dispatcher
 * - Tier 2: Bounded 10,000-entry RAM ring buffer
 * - Tier 3: Room session & aggregated flow metadata persistence
 * - Throttled 150ms StateFlow snapshots to guarantee smooth 60/120fps Compose UI
 */
@OptIn(ExperimentalCoroutinesApi::class)
@Singleton
class CaptureManager @Inject constructor(
    @ApplicationContext private val context: Context,
    private val pcapWriter: PcapFileWriter,
    private val dissector: PacketDissector,
    private val reverseCache: DnsReverseCache,
    private val latencyTracker: LatencyTracker,
    private val uidAppResolver: UidAppResolver,
    private val passiveHostBridge: PassiveHostBridge,
    private val captureDao: CaptureDao,
    private val networkInfoProvider: NetworkInfoProvider,
    private val settingsDataStore: SettingsDataStore
) {
    private val writerDispatcher = Dispatchers.IO.limitedParallelism(1)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private val ringBuffer = PacketRingBuffer(PacketRingBuffer.DEFAULT_CAPACITY)
    private val flowsMap = ConcurrentHashMap<String, CapturedFlow>()
    private val protoCounts = ConcurrentHashMap<Protocol, Long>()
    private val appDomainsMap = ConcurrentHashMap<Int, LinkedHashSet<String>>()
    private val talkerBytesMap = ConcurrentHashMap<String, Long>()

    private val packetCounter = AtomicLong(0L)
    private val totalBytesCounter = AtomicLong(0L)
    private val bytesSentCounter = AtomicLong(0L)
    private val bytesReceivedCounter = AtomicLong(0L)
    private val droppedCounter = AtomicLong(0L)
    private val cleartextCounter = AtomicLong(0L)
    private val tcpResetCounter = AtomicLong(0L)
    private val dnsFailureCounter = AtomicLong(0L)
    private val legacyTlsCounter = AtomicLong(0L)
    private val retransmitCounter = AtomicLong(0L)
    private val pausedFlag = AtomicBoolean(false)

    @Volatile
    private var autoStopConfig = AutoStopConfig()
    private var lastBatteryCheckMs = 0L

    private val _snapshot = MutableStateFlow(CaptureSnapshot())
    val snapshot: StateFlow<CaptureSnapshot> = _snapshot.asStateFlow()

    private val _activeTalkerBytes = MutableStateFlow<Map<String, Long>>(emptyMap())
    val activeTalkerBytes: StateFlow<Map<String, Long>> = _activeTalkerBytes.asStateFlow()

    private val _passiveFlows = MutableStateFlow<List<CapturedFlow>>(emptyList())
    val passiveFlows: StateFlow<List<CapturedFlow>> = _passiveFlows.asStateFlow()

    private var packetChannel: Channel<QueuedPacket>? = null
    private var consumerJob: Job? = null
    private var batchEmitterJob: Job? = null
    private var activeEngine: CaptureEngine? = null

    private var sessionIdInDb: Long = -1L
    private var sessionStartedAtMs: Long = 0L
    private var activeMode: CaptureMode = CaptureMode.VPN_LOCAL
    private var activeInterface: String = "tun0"
    private var activePcapFile: File? = null

    private var prevWindowPackets = 0L
    private var prevWindowBytes = 0L
    private var prevWindowSentBytes = 0L
    private var prevWindowRecvBytes = 0L
    private var lastThroughputTickMs = 0L

    init {
        scope.launch {
            settingsDataStore.settingsFlow.collect { s ->
                autoStopConfig = AutoStopConfig(
                    maxSizeMb = s.autoStopMaxSizeMb,
                    maxDurationMin = s.autoStopMaxDurationMin,
                    lowBatteryGuard = s.autoStopLowBattery
                )
            }
        }
    }

    fun isRecordingPaused(): Boolean = pausedFlag.get()

    fun activePcapFile(): File? = activePcapFile

    fun getPacketsForFlow(flowKey: String): List<PacketSummary> = ringBuffer.forFlow(flowKey)

    fun startSession(
        mode: CaptureMode,
        interfaceLabel: String = mode.defaultInterface,
        linkType: Int = PcapFileWriter.LINKTYPE_RAW,
        engine: CaptureEngine? = null
    ) {
        stopInternal(persist = false)

        activeEngine = engine
        activeMode = mode
        activeInterface = interfaceLabel
        pausedFlag.set(false)
        ringBuffer.clear()
        flowsMap.clear()
        protoCounts.clear()
        appDomainsMap.clear()
        talkerBytesMap.clear()
        reverseCache.resetSessionDomains()
        latencyTracker.clear()
        packetCounter.set(0L)
        totalBytesCounter.set(0L)
        bytesSentCounter.set(0L)
        bytesReceivedCounter.set(0L)
        droppedCounter.set(0L)
        cleartextCounter.set(0L)
        tcpResetCounter.set(0L)
        dnsFailureCounter.set(0L)
        legacyTlsCounter.set(0L)
        retransmitCounter.set(0L)
        prevWindowPackets = 0L
        prevWindowBytes = 0L
        prevWindowSentBytes = 0L
        prevWindowRecvBytes = 0L
        sessionStartedAtMs = System.currentTimeMillis()
        lastThroughputTickMs = sessionStartedAtMs
        lastBatteryCheckMs = sessionStartedAtMs

        val stamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date(sessionStartedAtMs))
        val capturesDir = File(context.filesDir, "captures").apply { mkdirs() }
        val pcapFile = File(capturesDir, "capture_$stamp.pcap")
        activePcapFile = pcapFile
        pcapWriter.open(pcapFile, linkType)

        val channel = Channel<QueuedPacket>(
            capacity = 2048,
            onBufferOverflow = BufferOverflow.DROP_OLDEST
        ) {
            droppedCounter.incrementAndGet()
        }
        packetChannel = channel

        _snapshot.value = CaptureSnapshot(
            state = CaptureState.RUNNING,
            mode = mode,
            interfaceLabel = interfaceLabel,
            pcapFilePath = pcapFile.absolutePath,
            errorMessage = null
        )

        scope.launch {
            val net = networkInfoProvider.getCurrentNetworkContext()
            sessionIdInDb = captureDao.insertSession(
                CaptureSessionEntity(
                    networkId = 0L,
                    mode = mode.name,
                    pcapFilePath = pcapFile.absolutePath,
                    startedAt = sessionStartedAtMs,
                    endedAt = sessionStartedAtMs,
                    packetCount = 0L,
                    totalBytes = 0L,
                    filterUsed = net.ssid
                )
            )
        }

        consumerJob = scope.launch(writerDispatcher) {
            for (item in channel) {
                processQueuedPacket(item)
            }
        }

        batchEmitterJob = scope.launch(Dispatchers.Default) {
            while (isActive) {
                delay(UI_BATCH_INTERVAL_MS)
                val stopReason = checkAutoStopTriggers()
                if (stopReason != null) {
                    autoStop(stopReason)
                    break
                }
                emitSnapshot()
            }
        }
    }

    fun attachEngine(engine: CaptureEngine) {
        activeEngine = engine
    }

    fun enqueueRawPacket(
        rawBytes: ByteArray,
        timestampMicros: Long = System.currentTimeMillis() * 1000L,
        direction: PacketDirection = PacketDirection.OUTBOUND,
        linkType: Int = PcapFileWriter.LINKTYPE_RAW,
        interfaceLabel: String = activeInterface
    ) {
        if (pausedFlag.get()) return
        val ch = packetChannel ?: return
        ch.trySend(
            QueuedPacket(
                rawBytes = rawBytes,
                timestampMicros = timestampMicros,
                direction = direction,
                linkType = linkType,
                interfaceLabel = interfaceLabel
            )
        )
    }

    fun pauseSession() {
        pausedFlag.set(true)
        activeEngine?.pause()
        pcapWriter.flush()
        emitSnapshot(stateOverride = CaptureState.PAUSED)
    }

    fun resumeSession() {
        pausedFlag.set(false)
        activeEngine?.resume()
        emitSnapshot(stateOverride = CaptureState.RUNNING)
    }

    fun reportError(message: String) {
        stopInternal(persist = true, errorMessage = message)
    }

    private fun checkAutoStopTriggers(): String? {
        val cfg = autoStopConfig
        if (cfg.maxSizeMb > 0) {
            val limitBytes = cfg.maxSizeMb.toLong() * 1024L * 1024L
            if (pcapWriter.bytesWritten() >= limitBytes) {
                return "Capture auto-stopped: ${cfg.maxSizeMb} MB limit reached"
            }
        }
        val now = System.currentTimeMillis()
        if (cfg.maxDurationMin > 0 && sessionStartedAtMs > 0L) {
            val limitMs = cfg.maxDurationMin.toLong() * 60_000L
            if (now - sessionStartedAtMs >= limitMs) {
                return "Capture auto-stopped: ${cfg.maxDurationMin} min duration reached"
            }
        }
        if (cfg.lowBatteryGuard && now - lastBatteryCheckMs >= 30_000L) {
            lastBatteryCheckMs = now
            val bm = context.getSystemService(BatteryManager::class.java)
            val level = bm?.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY) ?: 100
            if (level in 1..14) {
                return "Capture auto-stopped: Low battery ($level%)"
            }
        }
        return null
    }

    private fun autoStop(reason: String) {
        val engine = activeEngine
        engine?.onAutoStopped(reason)
        stopInternal(persist = true, errorMessage = reason)
    }

    fun stopSession() {
        stopInternal(persist = true, errorMessage = null)
    }

    private fun stopInternal(persist: Boolean, errorMessage: String? = null) {
        activeEngine?.stop()
        activeEngine = null
        pausedFlag.set(false)

        batchEmitterJob?.cancel()
        batchEmitterJob = null

        packetChannel?.close()
        packetChannel = null

        val oldConsumer = consumerJob
        consumerJob = null

        scope.launch(writerDispatcher) {
            oldConsumer?.join()
            pcapWriter.close()

            if (persist && sessionIdInDb > 0L) {
                val endedAt = System.currentTimeMillis()
                val totalPkts = packetCounter.get()
                val totalBytes = totalBytesCounter.get()
                captureDao.updateSession(
                    CaptureSessionEntity(
                        id = sessionIdInDb,
                        networkId = 0L,
                        mode = activeMode.name,
                        pcapFilePath = activePcapFile?.absolutePath.orEmpty(),
                        startedAt = sessionStartedAtMs,
                        endedAt = endedAt,
                        packetCount = totalPkts,
                        totalBytes = totalBytes
                    )
                )
                val flowEntities = flowsMap.values
                    .sortedByDescending { it.totalBytes }
                    .take(250)
                    .map { f ->
                        CapturedFlowEntity(
                            sessionId = sessionIdInDb,
                            appPackage = f.appPackage,
                            srcIp = f.srcIp,
                            srcPort = f.srcPort,
                            dstIp = f.dstIp,
                            dstPort = f.dstPort,
                            protocol = f.protocol.name,
                            l7Protocol = f.protocol.label,
                            sniOrHost = f.dstHostOrSni,
                            bytesSent = f.bytesSent,
                            bytesReceived = f.bytesReceived,
                            packetCount = f.packetCount,
                            hasCleartextRisk = f.hasCleartextRisk || f.hasPlainDnsRisk,
                            lastSeenAt = f.lastSeenMicros / 1000L
                        )
                    }
                if (flowEntities.isNotEmpty()) {
                    captureDao.insertFlows(flowEntities)
                }
            }
        }

        val finalState = if (errorMessage != null) CaptureState.ERROR else CaptureState.STOPPED
        emitSnapshot(stateOverride = finalState, errorMessage = errorMessage)
    }

    private fun processQueuedPacket(item: QueuedPacket) {
        val id = packetCounter.incrementAndGet()
        val offset = pcapWriter.writePacket(item.rawBytes, item.timestampMicros)
        totalBytesCounter.addAndGet(item.rawBytes.size.toLong())

        // Quick dissect first to get IP/Port/L7
        val initial = dissector.dissect(
            rawBytes = item.rawBytes,
            packetId = id,
            timestampMicros = item.timestampMicros,
            direction = item.direction,
            linkType = item.linkType,
            pcapFileOffset = offset,
            interfaceLabel = item.interfaceLabel
        )

        var s = initial.summary
        if (item.linkType == PcapFileWriter.LINKTYPE_RAW && (s.transportProtocol == Protocol.TCP || s.transportProtocol == Protocol.UDP)) {
            val localIp = if (item.direction == PacketDirection.OUTBOUND) s.srcIp else s.dstIp
            val localPort = if (item.direction == PacketDirection.OUTBOUND) s.srcPort else s.dstPort
            val remoteIp = if (item.direction == PacketDirection.OUTBOUND) s.dstIp else s.srcIp
            val remotePort = if (item.direction == PacketDirection.OUTBOUND) s.dstPort else s.srcPort
            val appInfo = uidAppResolver.resolveApp(s.transportProtocol, localIp, localPort, remoteIp, remotePort)
            if (appInfo != null) {
                s = s.copy(
                    uid = appInfo.uid,
                    appName = appInfo.appName,
                    appPackage = appInfo.packageName
                )
            }
        }

        // Compute latencies, retransmission, delta, and new-domain status
        val flowKey = s.flowKey.ifBlank {
            PacketDissector.canonicalFlowKey(s.transportProtocol, s.srcIp, s.srcPort, s.dstIp, s.dstPort)
        }
        var dnsLatencyMs: Int? = null
        if (s.appProtocol == Protocol.DNS && s.dnsTxId != null) {
            if (!s.dnsIsResponse) {
                latencyTracker.recordDnsQuery(s.srcPort, s.dnsTxId, s.timestampMicros)
            } else {
                dnsLatencyMs = latencyTracker.matchDnsResponse(s.dstPort, s.dnsTxId, s.timestampMicros)
            }
        }
        var tcpRttMs: Int? = null
        if (s.tcpFlags != null) {
            if (s.tcpFlags.syn && !s.tcpFlags.ack) {
                latencyTracker.recordTcpSyn(s.srcIp, s.srcPort, s.dstIp, s.dstPort, s.timestampMicros)
            } else if (s.tcpFlags.syn && s.tcpFlags.ack) {
                tcpRttMs = latencyTracker.matchTcpSynAck(s.srcIp, s.srcPort, s.dstIp, s.dstPort, s.timestampMicros)
            }
        }
        val isRetransmit = if (s.tcpSeq != null && s.tcpPayloadLen > 0) {
            latencyTracker.checkAndUpdateRetransmit(flowKey, item.direction, s.tcpSeq, s.tcpPayloadLen)
        } else false
        val deltaMs = latencyTracker.recordFlowTimestampAndGetDeltaMs(flowKey, s.timestampMicros)
        val isNewDomain = reverseCache.markDomainSeen(s.dstHostOrSni)

        s = s.copy(
            dnsLatencyMs = dnsLatencyMs,
            tcpRttMs = tcpRttMs,
            isRetransmit = isRetransmit,
            deltaFromPrevFlowPacketMs = deltaMs,
            isNewDomain = isNewDomain
        )

        ringBuffer.add(s)
        protoCounts.merge(s.appProtocol, 1L) { a, b -> a + b }

        if (item.direction == PacketDirection.OUTBOUND) {
            bytesSentCounter.addAndGet(s.lengthBytes.toLong())
        } else if (item.direction == PacketDirection.INBOUND) {
            bytesReceivedCounter.addAndGet(s.lengthBytes.toLong())
        }

        if (DisplayFilterEngine.isCleartextPacket(s)) cleartextCounter.incrementAndGet()
        if (s.tcpFlags?.isError == true) tcpResetCounter.incrementAndGet()
        if (s.dnsRcode != null && s.dnsRcode != 0) dnsFailureCounter.incrementAndGet()
        if (s.isLegacyTls) legacyTlsCounter.incrementAndGet()
        if (isRetransmit) retransmitCounter.incrementAndGet()

        // Track active LAN talkers by IP
        if (PacketDissector.isPrivateLanIpv4(s.srcIp) && !s.srcIp.startsWith("10.215.173.")) {
            talkerBytesMap.merge(s.srcIp, s.lengthBytes.toLong()) { a, b -> a + b }
        }
        if (PacketDissector.isPrivateLanIpv4(s.dstIp) && !s.dstIp.startsWith("10.215.173.")) {
            talkerBytesMap.merge(s.dstIp, s.lengthBytes.toLong()) { a, b -> a + b }
        }

        // Update aggregated 5-tuple flow
        val sentDelta = if (item.direction == PacketDirection.OUTBOUND) s.lengthBytes.toLong() else 0L
        val recvDelta = if (item.direction == PacketDirection.INBOUND) s.lengthBytes.toLong() else 0L
        val plainDns = s.appProtocol == Protocol.DNS && s.dstPort == 53
        val pktHasErr = DisplayFilterEngine.isErrorPacket(s)

        flowsMap.compute(flowKey) { _, existing ->
            if (existing == null) {
                CapturedFlow(
                    flowKey = flowKey,
                    uid = s.uid,
                    appName = s.appName ?: "System / Network",
                    appPackage = s.appPackage,
                    srcIp = s.srcIp,
                    srcPort = s.srcPort,
                    dstIp = s.dstIp,
                    dstPort = s.dstPort,
                    dstHostOrSni = s.dstHostOrSni,
                    resolvedDeviceName = s.resolvedDeviceName,
                    protocol = s.appProtocol,
                    bytesSent = sentDelta,
                    bytesReceived = recvDelta,
                    packetCount = 1,
                    hasCleartextRisk = s.hasCleartextRisk,
                    hasPlainDnsRisk = plainDns,
                    lastSeenMicros = s.timestampMicros,
                    dnsLatencyMs = dnsLatencyMs,
                    tcpRttMs = tcpRttMs,
                    tlsVersion = s.tlsVersion,
                    tlsAlpn = s.tlsAlpn,
                    serviceLabel = s.serviceLabel,
                    providerLabel = s.providerLabel,
                    hasError = pktHasErr,
                    retransmitCount = if (isRetransmit) 1 else 0,
                    isNewDomain = isNewDomain
                )
            } else {
                existing.copy(
                    uid = if (existing.uid <= 0 && s.uid > 0) s.uid else existing.uid,
                    appName = if (existing.appName == "System / Network" && !s.appName.isNullOrBlank()) s.appName else existing.appName,
                    appPackage = existing.appPackage ?: s.appPackage,
                    dstHostOrSni = s.dstHostOrSni ?: existing.dstHostOrSni,
                    protocol = if (s.appProtocol != Protocol.TCP && s.appProtocol != Protocol.UDP && s.appProtocol != Protocol.UNKNOWN) {
                        s.appProtocol
                    } else {
                        existing.protocol
                    },
                    bytesSent = existing.bytesSent + sentDelta,
                    bytesReceived = existing.bytesReceived + recvDelta,
                    packetCount = existing.packetCount + 1,
                    hasCleartextRisk = existing.hasCleartextRisk || s.hasCleartextRisk,
                    hasPlainDnsRisk = existing.hasPlainDnsRisk || plainDns,
                    lastSeenMicros = s.timestampMicros,
                    dnsLatencyMs = dnsLatencyMs ?: existing.dnsLatencyMs,
                    tcpRttMs = tcpRttMs ?: existing.tcpRttMs,
                    tlsVersion = s.tlsVersion ?: existing.tlsVersion,
                    tlsAlpn = s.tlsAlpn ?: existing.tlsAlpn,
                    serviceLabel = s.serviceLabel ?: existing.serviceLabel,
                    providerLabel = s.providerLabel ?: existing.providerLabel,
                    hasError = existing.hasError || pktHasErr,
                    retransmitCount = existing.retransmitCount + (if (isRetransmit) 1 else 0),
                    isNewDomain = existing.isNewDomain || isNewDomain
                )
            }
        }

        val domain = s.dstHostOrSni
        if (!domain.isNullOrBlank()) {
            appDomainsMap.computeIfAbsent(s.uid) { LinkedHashSet() }.add(domain)
        }

        passiveHostBridge.onPacketDissected(initial)
    }

    private fun emitSnapshot(
        stateOverride: CaptureState? = null,
        errorMessage: String? = null
    ) {
        val now = System.currentTimeMillis()
        val curPackets = packetCounter.get()
        val curBytes = totalBytesCounter.get()
        val curSent = bytesSentCounter.get()
        val curRecv = bytesReceivedCounter.get()
        val dtMs = (now - lastThroughputTickMs).coerceAtLeast(1L)
        val pps = (((curPackets - prevWindowPackets) * 1000L) / dtMs).toInt().coerceAtLeast(0)
        val bps = (((curBytes - prevWindowBytes) * 1000L) / dtMs).coerceAtLeast(0L)
        val sentBps = (((curSent - prevWindowSentBytes) * 1000L) / dtMs).coerceAtLeast(0L)
        val recvBps = (((curRecv - prevWindowRecvBytes) * 1000L) / dtMs).coerceAtLeast(0L)
        prevWindowPackets = curPackets
        prevWindowBytes = curBytes
        prevWindowSentBytes = curSent
        prevWindowRecvBytes = curRecv
        lastThroughputTickMs = now

        val flowsList = flowsMap.values.sortedByDescending { it.lastSeenMicros }
        val appsList = flowsList
            .groupBy { it.uid to it.appName }
            .map { (key, group) ->
                val uid = key.first
                val domains = appDomainsMap[uid]?.toList()?.take(12).orEmpty()
                AppTrafficSummary(
                    uid = uid,
                    appName = key.second,
                    appPackage = group.firstNotNullOfOrNull { it.appPackage },
                    bytesSent = group.sumOf { it.bytesSent },
                    bytesReceived = group.sumOf { it.bytesReceived },
                    flowCount = group.size,
                    packetCount = group.sumOf { it.packetCount },
                    domains = domains,
                    hasCleartextRisk = group.any { it.hasCleartextRisk },
                    hasPlainDnsRisk = group.any { it.hasPlainDnsRisk }
                )
            }
            .sortedByDescending { it.totalBytes }

        val currentState = stateOverride ?: _snapshot.value.state
        _snapshot.value = CaptureSnapshot(
            state = currentState,
            mode = activeMode,
            interfaceLabel = activeInterface,
            pcapFilePath = activePcapFile?.absolutePath,
            errorMessage = errorMessage ?: if (currentState == CaptureState.ERROR) _snapshot.value.errorMessage else null,
            stats = TrafficStats(
                totalPackets = curPackets,
                totalBytes = curBytes,
                bytesSent = curSent,
                bytesReceived = curRecv,
                packetsPerSecond = if (currentState == CaptureState.RUNNING) pps else 0,
                bytesPerSecond = if (currentState == CaptureState.RUNNING) bps else 0L,
                bytesSentPerSec = if (currentState == CaptureState.RUNNING) sentBps else 0L,
                bytesReceivedPerSec = if (currentState == CaptureState.RUNNING) recvBps else 0L,
                droppedPackets = droppedCounter.get(),
                cleartextCount = cleartextCounter.get(),
                tcpResetCount = tcpResetCounter.get(),
                dnsFailureCount = dnsFailureCounter.get(),
                legacyTlsCount = legacyTlsCounter.get(),
                retransmitCount = retransmitCounter.get(),
                protocolCounts = protoCounts.toMap()
            ),
            packets = ringBuffer.snapshot(),
            flows = flowsList,
            apps = appsList
        )
        _activeTalkerBytes.value = talkerBytesMap.toMap()
        _passiveFlows.value = flowsList
    }

    fun startRemoteSshCapture(config: SshCaptureConfig, engine: SshCaptureEngine) {
        engine.start(config, this)
    }

    companion object {
        const val UI_BATCH_INTERVAL_MS = 150L
    }
}
