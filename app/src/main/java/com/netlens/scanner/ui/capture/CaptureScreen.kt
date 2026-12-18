package com.netlens.scanner.ui.capture

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.net.VpnService
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.AddCircleOutline
import androidx.compose.material.icons.outlined.Apps
import androidx.compose.material.icons.outlined.BookmarkAdd
import androidx.compose.material.icons.outlined.Bookmarks
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.ExpandLess
import androidx.compose.material.icons.outlined.ExpandMore
import androidx.compose.material.icons.outlined.FilterList
import androidx.compose.material.icons.outlined.Pause
import androidx.compose.material.icons.outlined.PlayArrow
import androidx.compose.material.icons.outlined.SaveAlt
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.Star
import androidx.compose.material.icons.outlined.Stop
import androidx.compose.material.icons.outlined.VerticalAlignBottom
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.netlens.scanner.core.capture.model.AppTrafficSummary
import com.netlens.scanner.core.capture.model.AutoStopConfig
import com.netlens.scanner.core.capture.model.CaptureMode
import com.netlens.scanner.core.capture.model.CaptureState
import com.netlens.scanner.core.capture.model.CapturedFlow
import com.netlens.scanner.core.capture.model.PacketDirection
import com.netlens.scanner.core.capture.model.PacketSummary
import com.netlens.scanner.core.capture.model.SshCaptureConfig
import com.netlens.scanner.ui.components.FlatCard
import com.netlens.scanner.ui.theme.LocalNetLensPalette
import com.netlens.scanner.ui.theme.protocolPillColors
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun CaptureScreen(
    viewModel: CaptureViewModel,
    onPortScan: (String) -> Unit,
    onPing: (String) -> Unit,
    onWhois: (String) -> Unit,
    onOpenSavedAnalyses: () -> Unit = {}
) {
    val palette = LocalNetLensPalette.current
    val isDark = palette.background.red < 0.2f
    val context = LocalContext.current
    val ui by viewModel.uiState.collectAsStateWithLifecycle()
    val inspectedPacket by viewModel.inspectedPacket.collectAsStateWithLifecycle()
    val inspectedStream by viewModel.inspectedStream.collectAsStateWithLifecycle()

    var showModeDialog by remember { mutableStateOf(false) }
    var showPresetsMenu by remember { mutableStateOf(false) }
    var showExportMenu by remember { mutableStateOf(false) }
    var showFilteredExportMenu by remember { mutableStateOf(false) }
    var showSaveAnalysisDialog by remember { mutableStateOf(false) }
    var showSaveFilterDialog by remember { mutableStateOf(false) }
    var showAutoStopDialog by remember { mutableStateOf(false) }
    var insightsExpanded by remember { mutableStateOf(true) }

    val vpnPrepareLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { res ->
        if (res.resultCode == Activity.RESULT_OK) {
            viewModel.startSelectedCapture(context.applicationContext)
        }
    }

    val savePcapLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/vnd.tcpdump.pcap")
    ) { uri ->
        if (uri != null) viewModel.exportPcapToUri(uri)
    }

    val saveFilteredPcapLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/vnd.tcpdump.pcap")
    ) { uri ->
        if (uri != null) viewModel.exportFilteredPcapToUri(uri)
    }

    fun launchCapture() {
        if (ui.selectedMode == CaptureMode.VPN_LOCAL) {
            val prepIntent = VpnService.prepare(context)
            if (prepIntent != null) {
                vpnPrepareLauncher.launch(prepIntent)
            } else {
                viewModel.startSelectedCapture(context.applicationContext)
            }
        } else {
            viewModel.startSelectedCapture(context.applicationContext)
        }
    }

    fun copyQaToClipboard(text: String) {
        val cm = context.getSystemService(ClipboardManager::class.java)
        cm?.setPrimaryClip(ClipData.newPlainText("NetLens QA Summary", text))
    }

    val snap = ui.snapshot
    val isActive = snap.state == CaptureState.RUNNING || snap.state == CaptureState.PAUSED
    val activeCountLabel = when (ui.selectedLens) {
        CaptureLens.FLOWS -> "${ui.filteredFlows.size} flows"
        CaptureLens.PACKETS -> "${ui.filteredPackets.size} pkts"
        CaptureLens.BY_APP -> "${ui.appSummaries.size} apps"
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(palette.background)
            .padding(horizontal = 16.dp, vertical = 10.dp)
    ) {
        // Top Bar
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = "Capture",
                        fontSize = 20.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = palette.textPrimary
                    )
                    StatusModePill(
                        state = snap.state,
                        mode = if (isActive) snap.mode else ui.selectedMode,
                        interfaceLabel = if (isActive) snap.interfaceLabel else ui.selectedMode.defaultInterface,
                        onClick = { if (!isActive) showModeDialog = true }
                    )
                }
                Text(
                    text = buildString {
                        append(formatBytesPerSec(snap.stats.bytesPerSecond))
                        append(" • ")
                        append("${snap.stats.packetsPerSecond} pkt/s")
                        append(" • ")
                        append("${snap.stats.totalPackets} total")
                        if (snap.stats.droppedPackets > 0) {
                            append(" (${snap.stats.droppedPackets} dropped)")
                        }
                    },
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.sp,
                    color = if (isActive) palette.ochreAccent else palette.textSecondary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }

            IconButton(
                onClick = {
                    if (!isActive) launchCapture() else viewModel.togglePauseResume(context.applicationContext)
                }
            ) {
                Icon(
                    imageVector = if (snap.state == CaptureState.RUNNING) Icons.Outlined.Pause else Icons.Outlined.PlayArrow,
                    contentDescription = if (snap.state == CaptureState.RUNNING) "Pause Capture" else "Start or Resume Capture",
                    tint = palette.sageAccent
                )
            }

            if (isActive) {
                IconButton(onClick = { viewModel.stopCapture(context.applicationContext) }) {
                    Icon(Icons.Outlined.Stop, contentDescription = "Stop Capture", tint = palette.errorCritical)
                }
            }

            IconButton(
                onClick = { showSaveAnalysisDialog = true },
                enabled = snap.stats.totalPackets > 0L
            ) {
                Icon(
                    Icons.Outlined.BookmarkAdd,
                    contentDescription = "Save Analysis",
                    tint = if (snap.stats.totalPackets > 0L) palette.ochreAccent else palette.textSecondary
                )
            }

            Box {
                IconButton(onClick = { showExportMenu = true }) {
                    Icon(Icons.Outlined.SaveAlt, contentDescription = "Export & Rules", tint = palette.textPrimary)
                }
                DropdownMenu(
                    expanded = showExportMenu,
                    onDismissRequest = { showExportMenu = false }
                ) {
                    DropdownMenuItem(
                        text = { Text("Saved Analyses") },
                        leadingIcon = { Icon(Icons.Outlined.Bookmarks, contentDescription = null) },
                        onClick = {
                            showExportMenu = false
                            onOpenSavedAnalyses()
                        }
                    )
                    DropdownMenuItem(
                        text = { Text("Auto-Stop Safety Rules") },
                        leadingIcon = { Icon(Icons.Outlined.Shield, contentDescription = null) },
                        onClick = {
                            showExportMenu = false
                            showAutoStopDialog = true
                        }
                    )
                    HorizontalDivider()
                    DropdownMenuItem(
                        text = { Text("Export Full .pcap...") },
                        leadingIcon = { Icon(Icons.Outlined.SaveAlt, contentDescription = null) },
                        onClick = {
                            showExportMenu = false
                            val stamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
                            savePcapLauncher.launch("netlens_full_$stamp.pcap")
                        }
                    )
                    DropdownMenuItem(
                        text = { Text("Export Filtered .pcap...") },
                        leadingIcon = { Icon(Icons.Outlined.FilterList, contentDescription = null) },
                        onClick = {
                            showExportMenu = false
                            val stamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
                            saveFilteredPcapLauncher.launch("netlens_filtered_$stamp.pcap")
                        }
                    )
                    DropdownMenuItem(
                        text = { Text("Copy QA Summary") },
                        leadingIcon = { Icon(Icons.Outlined.ContentCopy, contentDescription = null) },
                        onClick = {
                            showExportMenu = false
                            copyQaToClipboard(viewModel.buildFilteredQaSummary())
                        }
                    )
                    DropdownMenuItem(
                        text = { Text("Share .pcap") },
                        leadingIcon = { Icon(Icons.Outlined.Share, contentDescription = null) },
                        onClick = {
                            showExportMenu = false
                            viewModel.shareCurrentPcap()
                        }
                    )
                }
            }
        }

        // Live Incoming vs Outgoing Direction Bar
        if (isActive || snap.stats.totalBytes > 0L) {
            Spacer(Modifier.height(6.dp))
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(8.dp),
                color = palette.surfaceCard,
                border = BorderStroke(1.dp, palette.borderHairline)
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = "↑ Outgoing: ${formatByteCount(snap.stats.bytesSent)} (${formatBytesPerSec(snap.stats.bytesSentPerSec)})",
                        fontFamily = FontFamily.Monospace,
                        fontSize = 10.sp,
                        color = palette.sageAccent
                    )
                    Text(
                        text = "↓ Incoming: ${formatByteCount(snap.stats.bytesReceived)} (${formatBytesPerSec(snap.stats.bytesReceivedPerSec)})",
                        fontFamily = FontFamily.Monospace,
                        fontSize = 10.sp,
                        color = palette.ochreAccent
                    )
                }
            }
        }

        // Live Anomalies / Insights Banner (auto-hidden when all 5 counters are 0)
        val totalAnomalies = snap.stats.cleartextCount + snap.stats.tcpResetCount +
            snap.stats.dnsFailureCount + snap.stats.legacyTlsCount + snap.stats.retransmitCount
        if (totalAnomalies > 0L) {
            Spacer(Modifier.height(6.dp))
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(8.dp),
                color = palette.riskChipBg.copy(alpha = 0.45f),
                border = BorderStroke(1.dp, palette.ochreAccent.copy(alpha = 0.5f))
            ) {
                Column(modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { insightsExpanded = !insightsExpanded },
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(Icons.Outlined.WarningAmber, contentDescription = null, tint = palette.ochreAccent, modifier = Modifier.size(14.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(
                            text = "Live Insights ($totalAnomalies)",
                            fontSize = 11.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = palette.textPrimary,
                            modifier = Modifier.weight(1f)
                        )
                        Icon(
                            imageVector = if (insightsExpanded) Icons.Outlined.ExpandLess else Icons.Outlined.ExpandMore,
                            contentDescription = null,
                            tint = palette.textSecondary,
                            modifier = Modifier.size(16.dp)
                        )
                    }
                    if (insightsExpanded) {
                        Spacer(Modifier.height(6.dp))
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            if (snap.stats.cleartextCount > 0L) {
                                InsightPill("${snap.stats.cleartextCount} Cleartext") {
                                    viewModel.setFilterQuery("cleartext")
                                    viewModel.selectLens(CaptureLens.PACKETS)
                                }
                            }
                            if (snap.stats.tcpResetCount > 0L) {
                                InsightPill("${snap.stats.tcpResetCount} RST") {
                                    viewModel.setFilterQuery("tcp.rst")
                                    viewModel.selectLens(CaptureLens.PACKETS)
                                }
                            }
                            if (snap.stats.dnsFailureCount > 0L) {
                                InsightPill("${snap.stats.dnsFailureCount} DNS Fail") {
                                    viewModel.setFilterQuery("dns.error")
                                    viewModel.selectLens(CaptureLens.PACKETS)
                                }
                            }
                            if (snap.stats.legacyTlsCount > 0L) {
                                InsightPill("${snap.stats.legacyTlsCount} Legacy TLS") {
                                    viewModel.setFilterQuery("legacy_tls")
                                    viewModel.selectLens(CaptureLens.PACKETS)
                                }
                            }
                            if (snap.stats.retransmitCount > 0L) {
                                InsightPill("${snap.stats.retransmitCount} Retransmit") {
                                    viewModel.setFilterQuery("tcp.retransmit")
                                    viewModel.selectLens(CaptureLens.PACKETS)
                                }
                            }
                        }
                    }
                }
            }
        }

        // Error / Status Banner
        val bannerMsg = snap.errorMessage ?: ui.statusMessage
        if (!bannerMsg.isNullOrBlank()) {
            Spacer(Modifier.height(6.dp))
            FlatCard(modifier = Modifier.fillMaxWidth()) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(
                        Icons.Outlined.WarningAmber,
                        contentDescription = null,
                        tint = if (snap.errorMessage != null) palette.errorCritical else palette.sageAccent,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = bannerMsg,
                        fontSize = 11.sp,
                        color = palette.textPrimary,
                        modifier = Modifier.weight(1f)
                    )
                    IconButton(onClick = { viewModel.clearStatusMessage() }, modifier = Modifier.size(24.dp)) {
                        Icon(Icons.Outlined.Close, contentDescription = "Dismiss", modifier = Modifier.size(14.dp))
                    }
                }
            }
        }

        // Display Filter Bar
        Spacer(Modifier.height(8.dp))
        OutlinedTextField(
            value = ui.filterQuery,
            onValueChange = { viewModel.setFilterQuery(it) },
            placeholder = {
                Text(
                    "Filter: errors, cleartext, rtt > 150, tls || dns...",
                    fontFamily = FontFamily.Monospace,
                    fontSize = 12.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            },
            leadingIcon = { Icon(Icons.Outlined.Search, contentDescription = null, modifier = Modifier.size(18.dp)) },
            trailingIcon = {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Surface(shape = RoundedCornerShape(6.dp), color = palette.portChipBg) {
                        Text(
                            text = activeCountLabel,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 10.sp,
                            color = palette.portChipText,
                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                        )
                    }
                    if (ui.filterQuery.isNotBlank()) {
                        IconButton(onClick = { showSaveFilterDialog = true }, modifier = Modifier.size(28.dp)) {
                            Icon(Icons.Outlined.AddCircleOutline, contentDescription = "Save Filter Preset", tint = palette.sageAccent, modifier = Modifier.size(16.dp))
                        }
                        IconButton(onClick = { viewModel.setFilterQuery("") }, modifier = Modifier.size(28.dp)) {
                            Icon(Icons.Outlined.Close, contentDescription = "Clear filter", modifier = Modifier.size(16.dp))
                        }
                    }
                    Box {
                        IconButton(onClick = { showPresetsMenu = true }, modifier = Modifier.size(28.dp)) {
                            Icon(Icons.Outlined.FilterList, contentDescription = "Filter presets", modifier = Modifier.size(17.dp))
                        }
                        DropdownMenu(
                            expanded = showPresetsMenu,
                            onDismissRequest = { showPresetsMenu = false }
                        ) {
                            listOf(
                                "All Traffic" to "",
                                "All Errors (RST / DNS / HTTP)" to "errors",
                                "Cleartext (HTTP / Plain DNS)" to "cleartext",
                                "Slow Latency (RTT > 150ms)" to "rtt > 150",
                                "Local LAN Traffic" to "lan",
                                "External Public Traffic" to "external",
                                "TLS Handshakes & Encrypted" to "tls",
                                "DNS Queries" to "dns",
                                "QUIC (UDP 443)" to "quic"
                            ).forEach { (label, expr) ->
                                DropdownMenuItem(
                                    text = { Text(label, fontSize = 13.sp) },
                                    onClick = {
                                        viewModel.setFilterQuery(expr)
                                        showPresetsMenu = false
                                    }
                                )
                            }
                        }
                    }
                }
            },
            singleLine = true,
            textStyle = androidx.compose.ui.text.TextStyle(
                fontFamily = FontFamily.Monospace,
                fontSize = 12.sp,
                color = palette.textPrimary
            ),
            modifier = Modifier.fillMaxWidth()
        )

        // One-Tap Diagnostic Chips + Saved Filter Presets Row
        Spacer(Modifier.height(6.dp))
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            ui.savedFilterPresets.forEach { preset ->
                val selected = ui.filterQuery.equals(preset.expression, ignoreCase = true)
                FilterChip(
                    selected = selected,
                    onClick = { viewModel.setFilterQuery(if (selected) "" else preset.expression) },
                    label = { Text(preset.label, fontSize = 11.sp) },
                    trailingIcon = {
                        Icon(
                            Icons.Outlined.Close,
                            contentDescription = "Delete preset",
                            modifier = Modifier
                                .size(13.dp)
                                .clickable { viewModel.deleteFilterPreset(preset) }
                        )
                    }
                )
            }
            val builtInChips = listOf(
                Triple("All", "", 0),
                Triple("Errors", "errors", ui.errorCountTotal),
                Triple("Cleartext", "cleartext", ui.cleartextCountTotal),
                Triple("Slow RTT", "rtt > 150", 0),
                Triple("LAN", "lan", 0),
                Triple("External", "external", 0),
                Triple("New Domains", "new_domain", 0),
                Triple("Bookmarked", "bookmarked", ui.bookmarkedPacketIds.size)
            )
            builtInChips.forEach { (label, expr, badge) ->
                val selected = if (expr.isEmpty()) ui.filterQuery.isBlank() else ui.filterQuery.equals(expr, ignoreCase = true)
                FilterChip(
                    selected = selected,
                    onClick = { viewModel.setFilterQuery(expr) },
                    label = {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Text(label, fontSize = 11.sp)
                            if (badge > 0) {
                                Text(
                                    text = "$badge",
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 10.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = palette.ochreAccent
                                )
                            }
                        }
                    }
                )
            }
        }

        // Live Filter Summary Strip (shown whenever filter is active)
        if (ui.filterQuery.isNotBlank()) {
            Spacer(Modifier.height(6.dp))
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(8.dp),
                color = palette.surfaceCard,
                border = BorderStroke(1.dp, palette.borderHairline)
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "Showing ${ui.filteredPackets.size} pkts • ${formatByteCount(ui.filteredBytes)} • ${ui.filteredErrors} errors • ${ui.filteredAppCount} apps",
                        fontFamily = FontFamily.Monospace,
                        fontSize = 10.sp,
                        color = palette.textPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f)
                    )
                    Box {
                        Text(
                            text = "Export Filtered",
                            fontSize = 11.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = palette.sageAccent,
                            modifier = Modifier
                                .clickable { showFilteredExportMenu = true }
                                .padding(horizontal = 6.dp, vertical = 2.dp)
                        )
                        DropdownMenu(
                            expanded = showFilteredExportMenu,
                            onDismissRequest = { showFilteredExportMenu = false }
                        ) {
                            DropdownMenuItem(
                                text = { Text("Export Filtered .pcap...") },
                                leadingIcon = { Icon(Icons.Outlined.SaveAlt, contentDescription = null) },
                                onClick = {
                                    showFilteredExportMenu = false
                                    val stamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
                                    saveFilteredPcapLauncher.launch("netlens_filtered_$stamp.pcap")
                                }
                            )
                            DropdownMenuItem(
                                text = { Text("Copy QA Summary") },
                                leadingIcon = { Icon(Icons.Outlined.ContentCopy, contentDescription = null) },
                                onClick = {
                                    showFilteredExportMenu = false
                                    copyQaToClipboard(viewModel.buildFilteredQaSummary())
                                }
                            )
                        }
                    }
                }
            }
        }

        // 3-Lens Segmented Control
        Spacer(Modifier.height(8.dp))
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(10.dp),
            color = palette.surfaceCard,
            border = BorderStroke(1.dp, palette.borderHairline)
        ) {
            Row(
                modifier = Modifier.padding(3.dp),
                horizontalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                CaptureLens.entries.forEach { lens ->
                    val selected = ui.selectedLens == lens
                    Surface(
                        modifier = Modifier
                            .weight(1f)
                            .clickable { viewModel.selectLens(lens) },
                        shape = RoundedCornerShape(8.dp),
                        color = if (selected) palette.sageContainer else palette.surfaceCard
                    ) {
                        Box(
                            modifier = Modifier.padding(vertical = 8.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = lens.label,
                                fontSize = 12.sp,
                                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                                color = if (selected) palette.textPrimary else palette.textSecondary
                            )
                        }
                    }
                }
            }
        }

        Spacer(Modifier.height(10.dp))

        // Main Content Area
        Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
            when (ui.selectedLens) {
                CaptureLens.FLOWS -> FlowsLensList(
                    flows = ui.filteredFlows,
                    isDark = isDark,
                    isIdle = !isActive && ui.filteredFlows.isEmpty(),
                    onStartCapture = { launchCapture() },
                    onFlowClick = { viewModel.inspectFlow(it) }
                )

                CaptureLens.PACKETS -> PacketsLensTable(
                    packets = ui.filteredPackets,
                    isDark = isDark,
                    isLive = snap.state == CaptureState.RUNNING,
                    bookmarkedIds = ui.bookmarkedPacketIds,
                    onToggleBookmark = { viewModel.toggleBookmark(it) },
                    onStartCapture = { launchCapture() },
                    onPacketClick = { viewModel.inspectLivePacket(it) }
                )

                CaptureLens.BY_APP -> ByAppLensList(
                    apps = ui.appSummaries,
                    onAppClick = { app ->
                        viewModel.setFilterQuery("app == \"${app.appName}\"")
                        viewModel.selectLens(CaptureLens.FLOWS)
                    }
                )
            }
        }
    }

    if (showModeDialog) {
        CaptureModeDialog(
            selectedMode = ui.selectedMode,
            isRootAvailable = ui.isRootAvailable,
            sshConfig = ui.sshConfig,
            onSelectMode = { viewModel.selectMode(it) },
            onUpdateSsh = { viewModel.updateSshConfig(it) },
            onDismiss = { showModeDialog = false }
        )
    }

    if (showSaveAnalysisDialog) {
        val defaultTitle = remember(snap.mode) {
            val fmt = SimpleDateFormat("MMM d HH:mm", Locale.US).format(Date())
            "${snap.mode.label} Capture • $fmt"
        }
        SaveAnalysisDialog(
            defaultTitle = defaultTitle,
            onDismiss = { showSaveAnalysisDialog = false },
            onConfirm = { title, notes -> viewModel.saveLiveCaptureAnalysis(title, notes) }
        )
    }

    if (showSaveFilterDialog) {
        SaveFilterPresetDialog(
            expression = ui.filterQuery,
            onDismiss = { showSaveFilterDialog = false },
            onSave = { label -> viewModel.saveCurrentFilterPreset(label) }
        )
    }

    if (showAutoStopDialog) {
        AutoStopRulesDialog(
            current = ui.autoStopConfig,
            onDismiss = { showAutoStopDialog = false },
            onSave = { cfg -> viewModel.updateAutoStopConfig(cfg) }
        )
    }

    inspectedPacket?.let { dissected ->
        PacketInspectorSheet(
            packet = dissected,
            streamChunks = inspectedStream,
            isBookmarked = dissected.summary.id in ui.bookmarkedPacketIds,
            note = ui.packetNotes[dissected.summary.id].orEmpty(),
            plainEnglishSummary = viewModel.describePacket(dissected.summary),
            onToggleBookmark = { viewModel.toggleBookmark(dissected.summary.id) },
            onSaveNote = { text -> viewModel.setPacketNote(dissected.summary.id, text) },
            onCopyQaSummary = { viewModel.buildInspectedQaSummary() },
            onDismiss = { viewModel.dismissInspector() },
            onPortScan = onPortScan,
            onPing = onPing,
            onWhois = onWhois,
            onFilterIp = { ip -> viewModel.applyHostFilter(ip) }
        )
    }
}

@Composable
private fun InsightPill(text: String, onClick: () -> Unit) {
    val palette = LocalNetLensPalette.current
    Surface(
        modifier = Modifier.clickable(onClick = onClick),
        shape = RoundedCornerShape(6.dp),
        color = palette.surfaceCard,
        border = BorderStroke(1.dp, palette.ochreAccent.copy(alpha = 0.55f))
    ) {
        Text(
            text = text,
            fontFamily = FontFamily.Monospace,
            fontSize = 10.sp,
            fontWeight = FontWeight.SemiBold,
            color = palette.ochreAccent,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
        )
    }
}

@Composable
private fun StatusModePill(
    state: CaptureState,
    mode: CaptureMode,
    interfaceLabel: String,
    onClick: () -> Unit
) {
    val palette = LocalNetLensPalette.current
    val isLive = state == CaptureState.RUNNING
    val isPaused = state == CaptureState.PAUSED
    val bgColor = when {
        isLive -> palette.sageContainer
        isPaused -> palette.riskChipBg
        else -> palette.surfaceCard
    }
    val dotColor = when {
        isLive -> palette.statusOnlineDot
        isPaused -> palette.riskChipText
        state == CaptureState.ERROR -> palette.errorCritical
        else -> palette.textSecondary
    }
    Surface(
        modifier = Modifier.clickable(onClick = onClick),
        shape = RoundedCornerShape(50),
        color = bgColor,
        border = BorderStroke(1.dp, palette.borderHairline)
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(5.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(7.dp)
                    .clip(CircleShape)
                    .background(dotColor)
            )
            Text(
                text = when {
                    isLive -> "${mode.label} • LIVE"
                    isPaused -> "${mode.label} • PAUSED"
                    else -> "${mode.label} ($interfaceLabel)"
                },
                fontFamily = FontFamily.Monospace,
                fontSize = 10.sp,
                fontWeight = FontWeight.SemiBold,
                color = palette.textPrimary
            )
        }
    }
}

@Composable
fun FlowsLensList(
    flows: List<CapturedFlow>,
    isDark: Boolean,
    isIdle: Boolean,
    onStartCapture: () -> Unit,
    onFlowClick: (CapturedFlow) -> Unit
) {
    val palette = LocalNetLensPalette.current
    if (flows.isEmpty()) {
        CaptureEmptyState(
            title = if (isIdle) "Ready to Capture Live Traffic" else "No Matching Flows",
            subtitle = if (isIdle) {
                "Tap Start to inspect outgoing & incoming traffic, server IPs, DNS queries, and TLS SNI hostnames."
            } else {
                "Try clearing or adjusting your display filter."
            },
            showStartButton = isIdle,
            onStart = onStartCapture
        )
        return
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        items(flows, key = { it.flowKey }) { flow ->
            val (pillBg, pillFg) = protocolPillColors(flow.protocol, isDark, isError = flow.hasError)
            val serverEndpoint = "${flow.dstIp}:${flow.dstPort}"
            val destLabel = buildString {
                if (!flow.dstHostOrSni.isNullOrBlank()) {
                    append(flow.dstHostOrSni)
                    append(" • ")
                }
                append(serverEndpoint)
                if (!flow.resolvedDeviceName.isNullOrBlank()) {
                    append(" (${flow.resolvedDeviceName})")
                }
            }
            val latencyLabel = listOfNotNull(
                flow.dnsLatencyMs?.let { "DNS ${it}ms" },
                flow.tcpRttMs?.let { "TCP ${it}ms" }
            ).joinToString(" • ")

            FlatCard(
                modifier = Modifier.fillMaxWidth(),
                onClick = { onFlowClick(flow) }
            ) {
                Row(
                    modifier = Modifier.padding(12.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Surface(
                        shape = RoundedCornerShape(8.dp),
                        color = palette.background,
                        border = BorderStroke(1.dp, palette.borderHairline),
                        modifier = Modifier.size(36.dp)
                    ) {
                        Box(contentAlignment = Alignment.Center) {
                            Icon(
                                Icons.Outlined.Apps,
                                contentDescription = null,
                                tint = palette.ochreAccent,
                                modifier = Modifier.size(18.dp)
                            )
                        }
                    }
                    Spacer(Modifier.width(10.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(5.dp)
                        ) {
                            Text(
                                text = flow.appName,
                                fontSize = 14.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = palette.textPrimary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f, fill = false)
                            )
                            Surface(shape = RoundedCornerShape(5.dp), color = pillBg) {
                                Text(
                                    text = flow.tlsVersion ?: flow.protocol.label,
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 10.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    color = pillFg,
                                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 1.dp)
                                )
                            }
                            if (flow.isNewDomain) {
                                Surface(shape = RoundedCornerShape(5.dp), color = palette.sageContainer) {
                                    Text(
                                        text = "NEW",
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 9.sp,
                                        fontWeight = FontWeight.Bold,
                                        color = palette.sageAccent,
                                        modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.dp)
                                    )
                                }
                            }
                            if (flow.hasCleartextRisk) {
                                Surface(shape = RoundedCornerShape(5.dp), color = palette.riskChipBg) {
                                    Text(
                                        text = "CLEARTEXT",
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 9.sp,
                                        fontWeight = FontWeight.Bold,
                                        color = palette.riskChipText,
                                        modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.dp)
                                    )
                                }
                            }
                        }

                        if (!flow.serviceLabel.isNullOrBlank()) {
                            Text(
                                text = flow.serviceLabel,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.Medium,
                                color = palette.textPrimary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        Text(
                            text = destLabel,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp,
                            color = palette.textSecondary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Text(
                                text = "↑ ${formatByteCount(flow.bytesSent)} • ↓ ${formatByteCount(flow.bytesReceived)}",
                                fontFamily = FontFamily.Monospace,
                                fontSize = 10.sp,
                                color = palette.sageAccent
                            )
                            if (latencyLabel.isNotBlank()) {
                                Text(
                                    text = latencyLabel,
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 10.sp,
                                    color = palette.ochreAccent
                                )
                            }
                        }
                    }
                    Spacer(Modifier.width(8.dp))
                    Column(horizontalAlignment = Alignment.End) {
                        Text(
                            text = formatByteCount(flow.totalBytes),
                            fontFamily = FontFamily.Monospace,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = palette.ochreAccent
                        )
                        Text(
                            text = "${flow.packetCount} pkts",
                            fontFamily = FontFamily.Monospace,
                            fontSize = 10.sp,
                            color = palette.textSecondary
                        )
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
fun PacketsLensTable(
    packets: List<PacketSummary>,
    isDark: Boolean,
    isLive: Boolean,
    bookmarkedIds: Set<Long> = emptySet(),
    onToggleBookmark: (Long) -> Unit = {},
    onStartCapture: () -> Unit,
    onPacketClick: (PacketSummary) -> Unit
) {
    val palette = LocalNetLensPalette.current
    val listState = rememberLazyListState()
    val coroutineScope = rememberCoroutineScope()
    var autoScroll by remember { mutableStateOf(true) }

    val isAtBottom by remember {
        derivedStateOf {
            val layout = listState.layoutInfo
            val lastVisible = layout.visibleItemsInfo.lastOrNull()?.index ?: 0
            layout.totalItemsCount == 0 || lastVisible >= layout.totalItemsCount - 2
        }
    }

    LaunchedEffect(listState.isScrollInProgress) {
        if (listState.isScrollInProgress && !isAtBottom) {
            autoScroll = false
        } else if (isAtBottom) {
            autoScroll = true
        }
    }

    LaunchedEffect(packets.size, autoScroll, isLive) {
        if (isLive && autoScroll && packets.isNotEmpty()) {
            listState.scrollToItem(packets.lastIndex)
        }
    }

    if (packets.isEmpty()) {
        CaptureEmptyState(
            title = if (isLive) "Waiting for Packets..." else "No Packets Recorded",
            subtitle = "Captured packets will stream here with direction, server IP, and protocol dissection.",
            showStartButton = !isLive,
            onStart = onStartCapture
        )
        return
    }

    val timeFormatter = remember { SimpleDateFormat("HH:mm:ss", Locale.US) }

    Box(modifier = Modifier.fillMaxSize()) {
        FlatCard(modifier = Modifier.fillMaxSize()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(palette.background)
                    .padding(horizontal = 10.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text("#", fontFamily = FontFamily.Monospace, fontSize = 10.sp, color = palette.textSecondary, modifier = Modifier.width(44.dp))
                Text("Time", fontFamily = FontFamily.Monospace, fontSize = 10.sp, color = palette.textSecondary, modifier = Modifier.width(54.dp))
                Text("Direction / Host • Server IP", fontFamily = FontFamily.Monospace, fontSize = 10.sp, color = palette.textSecondary, modifier = Modifier.weight(1f))
                Text("Proto", fontFamily = FontFamily.Monospace, fontSize = 10.sp, color = palette.textSecondary, modifier = Modifier.width(48.dp))
                Text("Len", fontFamily = FontFamily.Monospace, fontSize = 10.sp, color = palette.textSecondary, modifier = Modifier.width(36.dp))
            }
            HorizontalDivider(color = palette.borderHairline)

            LazyColumn(
                state = listState,
                modifier = Modifier.fillMaxSize()
            ) {
                items(packets, key = { it.id }) { pkt ->
                    val isErr = pkt.tcpFlags?.isError == true ||
                        (pkt.dnsRcode != null && pkt.dnsRcode != 0) ||
                        (pkt.httpStatusCode != null && pkt.httpStatusCode >= 400)
                    val isBookmarked = pkt.id in bookmarkedIds
                    val (pillBg, pillFg) = protocolPillColors(pkt.appProtocol, isDark, isError = isErr)

                    val dirArrow = when (pkt.direction) {
                        PacketDirection.OUTBOUND -> "↑"
                        PacketDirection.INBOUND -> "↓"
                        PacketDirection.LOCAL -> "↔"
                    }
                    val dirColor = when (pkt.direction) {
                        PacketDirection.OUTBOUND -> palette.sageAccent
                        PacketDirection.INBOUND -> palette.ochreAccent
                        PacketDirection.LOCAL -> palette.textSecondary
                    }
                    val serverIp = if (pkt.direction == PacketDirection.INBOUND) pkt.srcIp else pkt.dstIp
                    val serverPort = if (pkt.direction == PacketDirection.INBOUND) pkt.srcPort else pkt.dstPort
                    val hostLabel = pkt.resolvedDeviceName ?: pkt.dstHostOrSni
                    val endpointSummary = buildString {
                        if (!hostLabel.isNullOrBlank()) append("$hostLabel • ")
                        append(serverIp)
                        if (serverPort > 0) append(":$serverPort")
                    }

                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .combinedClickable(
                                onClick = { onPacketClick(pkt) },
                                onLongClick = { onToggleBookmark(pkt.id) }
                            )
                            .padding(horizontal = 10.dp, vertical = 7.dp)
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Row(
                                modifier = Modifier.width(44.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(2.dp)
                            ) {
                                Text(dirArrow, fontFamily = FontFamily.Monospace, fontSize = 11.sp, fontWeight = FontWeight.Bold, color = dirColor)
                                Text("${pkt.id}", fontFamily = FontFamily.Monospace, fontSize = 10.sp, color = palette.textSecondary)
                                if (isBookmarked) {
                                    Icon(Icons.Outlined.Star, contentDescription = "Bookmarked", tint = palette.ochreAccent, modifier = Modifier.size(10.dp))
                                }
                            }
                            Text(
                                text = timeFormatter.format(Date(pkt.timestampMicros / 1000L)),
                                fontFamily = FontFamily.Monospace,
                                fontSize = 10.sp,
                                color = palette.textSecondary,
                                modifier = Modifier.width(54.dp)
                            )
                            Text(
                                text = endpointSummary,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 11.sp,
                                color = palette.textPrimary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f).padding(end = 6.dp)
                            )
                            Box(modifier = Modifier.width(48.dp)) {
                                Surface(shape = RoundedCornerShape(4.dp), color = pillBg) {
                                    Text(
                                        text = if (pkt.tcpFlags?.isError == true) "RST" else pkt.appProtocol.label,
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 9.sp,
                                        fontWeight = FontWeight.SemiBold,
                                        color = pillFg,
                                        modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.dp)
                                    )
                                }
                            }
                            Text(
                                text = "${pkt.lengthBytes}",
                                fontFamily = FontFamily.Monospace,
                                fontSize = 10.sp,
                                color = palette.ochreAccent,
                                modifier = Modifier.width(36.dp)
                            )
                        }
                        Text(
                            text = buildString {
                                if (!pkt.appName.isNullOrBlank()) append("[${pkt.appName}] ")
                                if (!pkt.serviceLabel.isNullOrBlank()) append("${pkt.serviceLabel} • ")
                                if (pkt.isRetransmit) append("[RETRANSMIT] ")
                                append(pkt.infoSummary)
                            },
                            fontFamily = FontFamily.Monospace,
                            fontSize = 10.sp,
                            color = if (pkt.hasCleartextRisk || isErr || pkt.isRetransmit) palette.riskChipText else palette.textSecondary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.padding(start = 98.dp, top = 2.dp)
                        )
                    }
                    HorizontalDivider(color = palette.borderHairline.copy(alpha = 0.6f))
                }
            }
        }

        if (!autoScroll && packets.isNotEmpty()) {
            Surface(
                modifier = Modifier
                    .align(Alignment.BottomCenter)
                    .padding(bottom = 14.dp)
                    .clickable {
                        autoScroll = true
                        coroutineScope.launch { listState.animateScrollToItem(packets.lastIndex) }
                    },
                shape = RoundedCornerShape(50),
                color = palette.sageContainer,
                border = BorderStroke(1.dp, palette.sageAccent)
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Icon(Icons.Outlined.VerticalAlignBottom, contentDescription = null, tint = palette.textPrimary, modifier = Modifier.size(16.dp))
                    Text("Jump to Live", fontSize = 12.sp, fontWeight = FontWeight.Medium, color = palette.textPrimary)
                }
            }
        }
    }
}

@Composable
private fun ByAppLensList(
    apps: List<AppTrafficSummary>,
    onAppClick: (AppTrafficSummary) -> Unit
) {
    val palette = LocalNetLensPalette.current
    if (apps.isEmpty()) {
        CaptureEmptyState(
            title = "No App Attribution Yet",
            subtitle = "Per-app traffic breakdown appears here during live VPN capture.",
            showStartButton = false,
            onStart = {}
        )
        return
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        items(apps, key = { "${it.uid}_${it.appName}" }) { app ->
            FlatCard(
                modifier = Modifier.fillMaxWidth(),
                onClick = { onAppClick(app) }
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = app.appName,
                                fontSize = 15.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = palette.textPrimary
                            )
                            app.appPackage?.let {
                                Text(it, fontFamily = FontFamily.Monospace, fontSize = 10.sp, color = palette.textSecondary)
                            }
                        }
                        Column(horizontalAlignment = Alignment.End) {
                            Text(
                                text = formatByteCount(app.totalBytes),
                                fontFamily = FontFamily.Monospace,
                                fontSize = 13.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = palette.ochreAccent
                            )
                            Text(
                                text = "${app.flowCount} flows • ${app.packetCount} pkts",
                                fontFamily = FontFamily.Monospace,
                                fontSize = 10.sp,
                                color = palette.textSecondary
                            )
                        }
                    }

                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(
                            text = "↑ ${formatByteCount(app.bytesSent)}  ↓ ${formatByteCount(app.bytesReceived)}",
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp,
                            color = palette.sageAccent
                        )
                        if (app.hasCleartextRisk) {
                            Surface(shape = RoundedCornerShape(4.dp), color = palette.riskChipBg) {
                                Text(
                                    text = "HTTP Cleartext",
                                    fontSize = 10.sp,
                                    color = palette.riskChipText,
                                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 1.dp)
                                )
                            }
                        }
                        if (app.hasPlainDnsRisk) {
                            Surface(shape = RoundedCornerShape(4.dp), color = palette.portChipBg) {
                                Text(
                                    text = "Plain DNS",
                                    fontSize = 10.sp,
                                    color = palette.portChipText,
                                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 1.dp)
                                )
                            }
                        }
                    }

                    if (app.domains.isNotEmpty()) {
                        Text(
                            text = "Destinations: ${app.domains.joinToString(", ")}",
                            fontFamily = FontFamily.Monospace,
                            fontSize = 10.sp,
                            color = palette.textSecondary,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun CaptureEmptyState(
    title: String,
    subtitle: String,
    showStartButton: Boolean,
    onStart: () -> Unit
) {
    val palette = LocalNetLensPalette.current
    Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
        FlatCard(modifier = Modifier.padding(16.dp)) {
            Column(
                modifier = Modifier.padding(24.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(title, fontSize = 15.sp, fontWeight = FontWeight.SemiBold, color = palette.textPrimary)
                Text(subtitle, fontSize = 12.sp, color = palette.textSecondary)
                if (showStartButton) {
                    OutlinedButton(onClick = onStart) {
                        Icon(Icons.Outlined.PlayArrow, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Start Live Capture")
                    }
                }
            }
        }
    }
}

@Composable
private fun SaveFilterPresetDialog(
    expression: String,
    onDismiss: () -> Unit,
    onSave: (String) -> Unit
) {
    var label by remember(expression) { mutableStateOf(expression.take(18)) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Save Filter Preset") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Expression: $expression", fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                OutlinedTextField(
                    value = label,
                    onValueChange = { label = it },
                    label = { Text("Chip Label") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
            }
        },
        confirmButton = {
            TextButton(onClick = { onSave(label); onDismiss() }) { Text("Save") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        }
    )
}

@Composable
private fun AutoStopRulesDialog(
    current: AutoStopConfig,
    onDismiss: () -> Unit,
    onSave: (AutoStopConfig) -> Unit
) {
    var maxSizeMb by remember(current) { mutableIntStateOf(current.maxSizeMb) }
    var maxDurationMin by remember(current) { mutableIntStateOf(current.maxDurationMin) }
    var lowBatteryGuard by remember(current) { mutableStateOf(current.lowBatteryGuard) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Auto-Stop Safety Rules") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text("Max Capture Size", fontSize = 13.sp, fontWeight = FontWeight.Medium)
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf(0 to "Off", 25 to "25 MB", 50 to "50 MB", 100 to "100 MB").forEach { (mb, label) ->
                        FilterChip(
                            selected = maxSizeMb == mb,
                            onClick = { maxSizeMb = mb },
                            label = { Text(label, fontSize = 11.sp) }
                        )
                    }
                }
                Text("Max Duration", fontSize = 13.sp, fontWeight = FontWeight.Medium)
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf(0 to "Off", 5 to "5m", 15 to "15m", 30 to "30m").forEach { (min, label) ->
                        FilterChip(
                            selected = maxDurationMin == min,
                            onClick = { maxDurationMin = min },
                            label = { Text(label, fontSize = 11.sp) }
                        )
                    }
                }
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.weight(1f)) {
                        Text("Low Battery Guard (< 15%)", fontSize = 13.sp, fontWeight = FontWeight.Medium)
                        Text("Auto-stop and save PCAP if battery drops below 15%", fontSize = 11.sp)
                    }
                    Switch(checked = lowBatteryGuard, onCheckedChange = { lowBatteryGuard = it })
                }
            }
        },
        confirmButton = {
            TextButton(
                onClick = {
                    onSave(AutoStopConfig(maxSizeMb, maxDurationMin, lowBatteryGuard))
                    onDismiss()
                }
            ) {
                Text("Apply")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        }
    )
}

@Composable
private fun CaptureModeDialog(
    selectedMode: CaptureMode,
    isRootAvailable: Boolean,
    sshConfig: SshCaptureConfig,
    onSelectMode: (CaptureMode) -> Unit,
    onUpdateSsh: (SshCaptureConfig) -> Unit,
    onDismiss: () -> Unit
) {
    val palette = LocalNetLensPalette.current
    var host by remember(sshConfig) { mutableStateOf(sshConfig.host) }
    var user by remember(sshConfig) { mutableStateOf(sshConfig.username) }
    var iface by remember(sshConfig) { mutableStateOf(sshConfig.iface) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Capture Interface Mode") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                ModeOptionRow(
                    selected = selectedMode == CaptureMode.VPN_LOCAL,
                    title = "Local VPN (tun0 • Non-Root)",
                    subtitle = "Captures all device app traffic with per-UID attribution.",
                    onClick = { onSelectMode(CaptureMode.VPN_LOCAL) }
                )
                ModeOptionRow(
                    selected = selectedMode == CaptureMode.ROOT_TCPDUMP,
                    title = "Root tcpdump (wlan0 / any)",
                    subtitle = if (isRootAvailable) "Root detected. Captures raw L2/ARP/LAN frames." else "Requires rooted device (su).",
                    enabled = isRootAvailable,
                    onClick = { onSelectMode(CaptureMode.ROOT_TCPDUMP) }
                )
                ModeOptionRow(
                    selected = selectedMode == CaptureMode.REMOTE_SSH,
                    title = "Remote SSH tcpdump",
                    subtitle = "Stream PCAP from a router or Linux host over SSH.",
                    onClick = { onSelectMode(CaptureMode.REMOTE_SSH) }
                )

                if (selectedMode == CaptureMode.REMOTE_SSH) {
                    OutlinedTextField(
                        value = host,
                        onValueChange = { host = it },
                        label = { Text("SSH Host / IP") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = user,
                            onValueChange = { user = it },
                            label = { Text("User") },
                            singleLine = true,
                            modifier = Modifier.weight(1f)
                        )
                        OutlinedTextField(
                            value = iface,
                            onValueChange = { iface = it },
                            label = { Text("Interface") },
                            singleLine = true,
                            modifier = Modifier.weight(1f)
                        )
                    }
                    Text(
                        text = "Requires key-based SSH auth & ssh binary in PATH.",
                        fontSize = 11.sp,
                        color = palette.textSecondary
                    )
                }
            }
        },
        confirmButton = {
            TextButton(
                onClick = {
                    if (selectedMode == CaptureMode.REMOTE_SSH) {
                        onUpdateSsh(sshConfig.copy(host = host.trim(), username = user.trim().ifBlank { "root" }, iface = iface.trim().ifBlank { "br-lan" }))
                    }
                    onDismiss()
                }
            ) {
                Text("Done")
            }
        }
    )
}

@Composable
private fun ModeOptionRow(
    selected: Boolean,
    title: String,
    subtitle: String,
    enabled: Boolean = true,
    onClick: () -> Unit
) {
    val palette = LocalNetLensPalette.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(enabled = enabled, onClick = onClick)
            .padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        RadioButton(selected = selected, onClick = if (enabled) onClick else null, enabled = enabled)
        Column(modifier = Modifier.padding(start = 4.dp)) {
            Text(title, fontSize = 13.sp, fontWeight = FontWeight.Medium, color = if (enabled) palette.textPrimary else palette.textSecondary)
            Text(subtitle, fontSize = 11.sp, color = palette.textSecondary)
        }
    }
}

fun formatByteCount(bytes: Long): String = when {
    bytes >= 1_000_000_000L -> String.format(Locale.US, "%.2f GB", bytes / 1_000_000_000.0)
    bytes >= 1_000_000L -> String.format(Locale.US, "%.2f MB", bytes / 1_000_000.0)
    bytes >= 1_000L -> String.format(Locale.US, "%.1f KB", bytes / 1_000.0)
    else -> "$bytes B"
}

fun formatBytesPerSec(bps: Long): String = "${formatByteCount(bps)}/s"
