package com.netlens.scanner.ui.capture

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.BookmarkAdd
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.FolderOpen
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.netlens.scanner.ui.components.FlatCard
import com.netlens.scanner.ui.theme.LocalNetLensPalette
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun PcapViewerScreen(
    viewModel: CaptureViewModel,
    onPortScan: (String) -> Unit,
    onPing: (String) -> Unit,
    onWhois: (String) -> Unit,
    onBack: () -> Unit
) {
    val palette = LocalNetLensPalette.current
    val isDark = palette.background.red < 0.2f
    val offline by viewModel.offlinePcapState.collectAsStateWithLifecycle()
    val recentSessions by viewModel.recentSessions.collectAsStateWithLifecycle()
    val inspectedPacket by viewModel.inspectedPacket.collectAsStateWithLifecycle()
    val inspectedStream by viewModel.inspectedStream.collectAsStateWithLifecycle()

    var selectedTab by remember { mutableIntStateOf(0) } // 0 = Packets, 1 = Flows
    var showSaveDialog by remember { mutableStateOf(false) }

    val openDocLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) viewModel.loadOfflinePcapUri(uri)
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(palette.background)
            .padding(horizontal = 16.dp, vertical = 10.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
            IconButton(onClick = onBack) {
                Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = "Back", tint = palette.textPrimary)
            }
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "PCAP File Viewer",
                    fontSize = 18.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = palette.textPrimary
                )
                if (offline.fileName.isNotBlank()) {
                    Text(
                        text = "${offline.fileName} • ${offline.totalPackets} packets",
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        color = palette.sageAccent,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
            if (offline.totalPackets > 0) {
                IconButton(onClick = { showSaveDialog = true }) {
                    Icon(Icons.Outlined.BookmarkAdd, contentDescription = "Save Analysis", tint = palette.ochreAccent)
                }
            }
            OutlinedButton(onClick = { openDocLauncher.launch(arrayOf("*/*")) }) {
                Icon(Icons.Outlined.FolderOpen, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text("Open .pcap", fontSize = 12.sp)
            }
        }

        Spacer(Modifier.height(10.dp))

        if (offline.isLoading) {
            Box(modifier = Modifier.weight(1f).fillMaxWidth(), contentAlignment = Alignment.Center) {
                CircularProgressIndicator(color = palette.sageAccent)
            }
        } else if (offline.totalPackets == 0) {
            if (offline.error != null) {
                FlatCard(modifier = Modifier.fillMaxWidth()) {
                    Text(
                        text = offline.error!!,
                        color = palette.errorCritical,
                        fontSize = 12.sp,
                        modifier = Modifier.padding(14.dp)
                    )
                }
                Spacer(Modifier.height(10.dp))
            }

            FlatCard(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Offline PCAP Analysis", fontSize = 15.sp, fontWeight = FontWeight.SemiBold, color = palette.textPrimary)
                    Text(
                        text = "Open any standard libpcap (.pcap) file captured by NetLens, tcpdump, or Wireshark to dissect headers, inspect Hex+ASCII bytes, and follow streams offline.",
                        fontSize = 12.sp,
                        color = palette.textSecondary
                    )
                }
            }

            if (recentSessions.isNotEmpty()) {
                Spacer(Modifier.height(14.dp))
                Text(
                    text = "Recent NetLens Captures",
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Medium,
                    color = palette.textSecondary,
                    modifier = Modifier.padding(bottom = 6.dp)
                )
                val fmt = remember { SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US) }
                LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    items(recentSessions, key = { it.id }) { session ->
                        FlatCard(
                            modifier = Modifier.fillMaxWidth(),
                            onClick = { viewModel.openSavedSessionPcap(session) }
                        ) {
                            Row(
                                modifier = Modifier.padding(12.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = "${session.mode} • ${fmt.format(Date(session.startedAt))}",
                                        fontSize = 13.sp,
                                        fontWeight = FontWeight.Medium,
                                        color = palette.textPrimary
                                    )
                                    Text(
                                        text = "${session.packetCount} pkts • ${formatByteCount(session.totalBytes)}",
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 11.sp,
                                        color = palette.ochreAccent
                                    )
                                }
                                Text("Open", fontSize = 12.sp, color = palette.sageAccent)
                            }
                        }
                    }
                }
            }
        } else {
            OutlinedTextField(
                value = offline.filterQuery,
                onValueChange = { viewModel.setOfflineFilter(it) },
                placeholder = { Text("Filter packets: tls || dns || ip == ...", fontFamily = FontFamily.Monospace, fontSize = 12.sp) },
                leadingIcon = { Icon(Icons.Outlined.Search, contentDescription = null, modifier = Modifier.size(18.dp)) },
                trailingIcon = {
                    if (offline.filterQuery.isNotBlank()) {
                        IconButton(onClick = { viewModel.setOfflineFilter("") }) {
                            Icon(Icons.Outlined.Close, contentDescription = "Clear", modifier = Modifier.size(16.dp))
                        }
                    }
                },
                singleLine = true,
                textStyle = androidx.compose.ui.text.TextStyle(fontFamily = FontFamily.Monospace, fontSize = 12.sp),
                modifier = Modifier.fillMaxWidth()
            )

            Spacer(Modifier.height(8.dp))
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(10.dp),
                color = palette.surfaceCard,
                border = BorderStroke(1.dp, palette.borderHairline)
            ) {
                Row(modifier = Modifier.padding(3.dp), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    listOf("Packets (${offline.filteredPackets.size})", "Flows (${offline.filteredFlows.size})").forEachIndexed { idx, label ->
                        val selected = selectedTab == idx
                        Surface(
                            modifier = Modifier
                                .weight(1f)
                                .clickable { selectedTab = idx },
                            shape = RoundedCornerShape(8.dp),
                            color = if (selected) palette.sageContainer else palette.surfaceCard
                        ) {
                            Box(modifier = Modifier.padding(vertical = 8.dp), contentAlignment = Alignment.Center) {
                                Text(
                                    text = label,
                                    fontSize = 12.sp,
                                    fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                                    color = if (selected) palette.textPrimary else palette.textSecondary
                                )
                            }
                        }
                    }
                }
            }

            Spacer(Modifier.height(8.dp))
            Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
                if (selectedTab == 0) {
                    PacketsLensTable(
                        packets = offline.filteredPackets,
                        isDark = isDark,
                        isLive = false,
                        onStartCapture = { openDocLauncher.launch(arrayOf("*/*")) },
                        onPacketClick = { viewModel.inspectOfflinePacket(it) }
                    )
                } else {
                    FlowsLensList(
                        flows = offline.filteredFlows,
                        isDark = isDark,
                        isIdle = false,
                        onStartCapture = { openDocLauncher.launch(arrayOf("*/*")) },
                        onFlowClick = { flow ->
                            val match = offline.filteredPackets.firstOrNull { it.flowKey == flow.flowKey }
                            if (match != null) viewModel.inspectOfflinePacket(match)
                        }
                    )
                }
            }
        }
    }

    if (showSaveDialog) {
        SaveAnalysisDialog(
            defaultTitle = offline.fileName.ifBlank { "Offline PCAP Analysis" },
            onDismiss = { showSaveDialog = false },
            onConfirm = { title, notes -> viewModel.saveOfflinePcapAnalysis(title, notes) }
        )
    }

    inspectedPacket?.let { dissected ->
        PacketInspectorSheet(
            packet = dissected,
            streamChunks = inspectedStream,
            onDismiss = { viewModel.dismissInspector() },
            onPortScan = onPortScan,
            onPing = onPing,
            onWhois = onWhois,
            onFilterIp = { ip ->
                viewModel.setOfflineFilter("ip == $ip")
            }
        )
    }
}
