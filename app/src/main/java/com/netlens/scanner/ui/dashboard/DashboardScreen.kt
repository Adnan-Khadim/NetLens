package com.netlens.scanner.ui.dashboard

import android.app.Activity
import android.net.VpnService
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.netlens.scanner.core.capture.model.CaptureSnapshot
import com.netlens.scanner.core.capture.model.CaptureState
import com.netlens.scanner.core.model.QuickScanType
import com.netlens.scanner.ui.capture.formatBytesPerSec
import com.netlens.scanner.ui.components.FlatCard
import com.netlens.scanner.ui.components.HostListRow
import com.netlens.scanner.ui.components.PrivilegePill
import com.netlens.scanner.ui.theme.LocalNetLensPalette
import java.util.Locale

@Composable
fun DashboardScreen(
    viewModel: DashboardViewModel,
    captureSnapshot: CaptureSnapshot = CaptureSnapshot(),
    onStartOrToggleCapture: () -> Unit = {},
    onOpenCaptureTab: () -> Unit = {},
    onOpenSettings: () -> Unit,
    onOpenDevice: (Long) -> Unit,
    onSeeAllDevices: () -> Unit,
    onOpenHealth: () -> Unit,
    onOpenSecurity: () -> Unit,
    onOpenProfiles: () -> Unit
) {
    val palette = LocalNetLensPalette.current
    val context = androidx.compose.ui.platform.LocalContext.current
    val net by viewModel.networkContext.collectAsStateWithLifecycle()
    val privilege by viewModel.privilegeMode.collectAsStateWithLifecycle()
    val devices by viewModel.devices.collectAsStateWithLifecycle()
    val progress by viewModel.scanProgress.collectAsStateWithLifecycle()
    val latestHealth by viewModel.latestHealthCheck.collectAsStateWithLifecycle()
    val networks by viewModel.networks.collectAsStateWithLifecycle()
    var telemetryExpanded by remember { mutableStateOf(false) }

    val vpnPrepareLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { res ->
        if (res.resultCode == Activity.RESULT_OK) {
            onStartOrToggleCapture()
        }
    }

    val riskCount = remember(devices) { devices.sumOf { d -> d.ports.count { it.isRisky } } }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .background(palette.background),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        // Top Header
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "NetLens",
                        fontSize = 22.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = palette.textPrimary
                    )
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .size(6.dp)
                                .clip(CircleShape)
                                .background(if (net.isConnected) palette.statusOnlineDot else palette.errorCritical)
                        )
                        Text(
                            text = net.ssid,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Medium,
                            color = if (net.isConnected) palette.sageAccent else palette.textSecondary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
                PrivilegePill(mode = privilege, onClick = { viewModel.requestShizuku() })
                Spacer(Modifier.width(8.dp))
                IconButton(onClick = onOpenSettings) {
                    Icon(
                        imageVector = Icons.Outlined.Settings,
                        contentDescription = "Settings",
                        tint = palette.textPrimary
                    )
                }
            }
        }

        // Current Network Card (tap to expand telemetry)
        item {
            FlatCard(
                modifier = Modifier.fillMaxWidth(),
                onClick = { telemetryExpanded = !telemetryExpanded }
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            modifier = Modifier
                                .size(8.dp)
                                .clip(CircleShape)
                                .background(if (net.isConnected) palette.statusOnlineDot else palette.errorCritical)
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = net.ssid,
                            fontSize = 17.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = if (net.isConnected) palette.sageAccent else palette.textPrimary,
                            modifier = Modifier.weight(1f)
                        )
                        Icon(
                            imageVector = if (telemetryExpanded) Icons.Outlined.ExpandLess else Icons.Outlined.ExpandMore,
                            contentDescription = "Expand network telemetry",
                            tint = palette.textSecondary,
                            modifier = Modifier.size(18.dp)
                        )
                    }
                    Text(
                        text = if (net.isConnected) "Connected" else "Disconnected",
                        fontSize = 12.sp,
                        color = if (net.isConnected) palette.sageAccent else palette.textSecondary,
                        modifier = Modifier.padding(start = 16.dp, top = 2.dp)
                    )

                    Spacer(Modifier.height(14.dp))
                    Row(modifier = Modifier.fillMaxWidth()) {
                        NetworkMetricCell(
                            label = "Gateway",
                            value = net.gatewayIp,
                            valueColor = palette.textPrimary,
                            modifier = Modifier.weight(1f)
                        )
                        NetworkMetricCell(
                            label = "Subnet",
                            value = "/${net.prefixLength}",
                            valueColor = palette.textPrimary,
                            modifier = Modifier.weight(1f)
                        )
                    }
                    Spacer(Modifier.height(12.dp))
                    Row(modifier = Modifier.fillMaxWidth()) {
                        NetworkMetricCell(
                            label = "Latency",
                            value = net.gatewayLatencyMs?.let { String.format(Locale.US, "%.1f ms", it) } ?: "-- ms",
                            valueColor = palette.ochreAccent,
                            modifier = Modifier.weight(1f)
                        )
                        NetworkMetricCell(
                            label = "Signal",
                            value = if (net.rssiDbm != 0) "${net.rssiDbm} dBm" else "-- dBm",
                            valueColor = palette.ochreAccent,
                            modifier = Modifier.weight(1f)
                        )
                    }

                    if (telemetryExpanded) {
                        Spacer(Modifier.height(12.dp))
                        HorizontalDivider(thickness = 1.dp, color = palette.borderHairline)
                        Spacer(Modifier.height(12.dp))
                        Row(modifier = Modifier.fillMaxWidth()) {
                            NetworkMetricCell(
                                label = "Local IP",
                                value = net.localIp,
                                valueColor = palette.textPrimary,
                                modifier = Modifier.weight(1f)
                            )
                            NetworkMetricCell(
                                label = "Band / Link",
                                value = if (net.linkSpeedMbps > 0) "${net.frequencyBand} • ${net.linkSpeedMbps}M" else net.frequencyBand,
                                valueColor = palette.textPrimary,
                                modifier = Modifier.weight(1f)
                            )
                        }
                        Spacer(Modifier.height(8.dp))
                        Row(modifier = Modifier.fillMaxWidth()) {
                            NetworkMetricCell(
                                label = "DNS",
                                value = net.dnsServers.firstOrNull() ?: "--",
                                valueColor = palette.textSecondary,
                                modifier = Modifier.weight(1f)
                            )
                            NetworkMetricCell(
                                label = "Interface",
                                value = net.interfaceName,
                                valueColor = palette.textSecondary,
                                modifier = Modifier.weight(1f)
                            )
                        }
                    }
                }
            }
        }

        // Compact 3-chip Intelligence Strip
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                IntelligenceStripChip(
                    title = "Health",
                    subtitle = latestHealth?.let { "${it.score}/100" } ?: "Check",
                    icon = Icons.Outlined.HealthAndSafety,
                    accent = palette.sageAccent,
                    modifier = Modifier.weight(1f),
                    onClick = onOpenHealth
                )
                IntelligenceStripChip(
                    title = "Security",
                    subtitle = if (riskCount > 0) "$riskCount risks" else "Audit",
                    icon = Icons.Outlined.Security,
                    accent = if (riskCount > 0) palette.riskChipText else palette.ochreAccent,
                    modifier = Modifier.weight(1f),
                    onClick = onOpenSecurity
                )
                IntelligenceStripChip(
                    title = "Profiles",
                    subtitle = "${networks.size} saved",
                    icon = Icons.Outlined.Bookmarks,
                    accent = palette.ochreAccent,
                    modifier = Modifier.weight(1f),
                    onClick = onOpenProfiles
                )
            }
        }

        // Quick Scans (2x2 Prewritten Command Buttons)
        item {
            Text(
                text = "Quick Scans",
                fontSize = 14.sp,
                fontWeight = FontWeight.Medium,
                color = palette.textSecondary,
                modifier = Modifier.padding(bottom = 8.dp)
            )
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    QuickScanTile(
                        type = QuickScanType.NORMAL,
                        icon = Icons.Outlined.Radar,
                        modifier = Modifier.weight(1f),
                        onClick = { viewModel.runQuickScan(QuickScanType.NORMAL) }
                    )
                    QuickScanTile(
                        type = QuickScanType.FULL,
                        icon = Icons.Outlined.Storage,
                        modifier = Modifier.weight(1f),
                        onClick = { viewModel.runQuickScan(QuickScanType.FULL) }
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    QuickScanTile(
                        type = QuickScanType.SECURITY_AUDIT,
                        icon = Icons.Outlined.Shield,
                        modifier = Modifier.weight(1f),
                        onClick = { viewModel.runQuickScan(QuickScanType.SECURITY_AUDIT) }
                    )
                    QuickScanTile(
                        type = QuickScanType.SCRIPT_SCAN,
                        icon = Icons.Outlined.Terminal,
                        modifier = Modifier.weight(1f),
                        onClick = { viewModel.runQuickScan(QuickScanType.SCRIPT_SCAN) }
                    )
                }
            }
        }

        // Live Scan Progress Strip
        if (progress.isScanning || progress.apIsolationSuspected) {
            item {
                FlatCard(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(14.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(
                                text = if (progress.isScanning) "${progress.scanTitle} (${progress.hostsFound} hosts)" else "Notice",
                                fontSize = 13.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = palette.textPrimary,
                                modifier = Modifier.weight(1f)
                            )
                            if (progress.isScanning) {
                                TextButton(onClick = { viewModel.stopScan() }) {
                                    Text("Stop", color = palette.errorCritical, fontSize = 12.sp)
                                }
                            }
                        }
                        if (progress.isScanning) {
                            LinearProgressIndicator(
                                progress = { progress.progressFraction },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(vertical = 6.dp),
                                color = palette.sageAccent,
                                trackColor = palette.borderHairline
                            )
                        }
                        Text(
                            text = progress.statusText,
                            fontSize = 12.sp,
                            fontFamily = FontFamily.Monospace,
                            color = palette.textSecondary
                        )
                    }
                }
            }
        }

        // Compact Live Capture Status Bar
        item {
            val capLive = captureSnapshot.state == CaptureState.RUNNING
            val capPaused = captureSnapshot.state == CaptureState.PAUSED
            val capActive = capLive || capPaused
            FlatCard(
                modifier = Modifier.fillMaxWidth(),
                onClick = onOpenCaptureTab
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Box(
                        modifier = Modifier
                            .size(8.dp)
                            .clip(CircleShape)
                            .background(
                                when {
                                    capLive -> palette.statusOnlineDot
                                    capPaused -> palette.riskChipText
                                    else -> palette.textSecondary
                                }
                            )
                    )
                    Spacer(Modifier.width(8.dp))
                    Surface(
                        shape = RoundedCornerShape(6.dp),
                        color = if (capLive) palette.sageContainer else palette.background,
                        border = BorderStroke(1.dp, palette.borderHairline)
                    ) {
                        Text(
                            text = when {
                                capLive -> "${captureSnapshot.mode.label} • LIVE"
                                capPaused -> "PAUSED"
                                else -> "CAPTURE"
                            },
                            fontFamily = FontFamily.Monospace,
                            fontSize = 10.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = palette.textPrimary,
                            modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp)
                        )
                    }
                    Spacer(Modifier.width(10.dp))
                    Text(
                        text = if (capActive) {
                            "${captureSnapshot.stats.packetsPerSecond} pkt/s • ${formatBytesPerSec(captureSnapshot.stats.bytesPerSecond)}"
                        } else {
                            "Inspect live packets & PCAP"
                        },
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        color = if (capActive) palette.ochreAccent else palette.textSecondary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f)
                    )
                    TextButton(
                        onClick = {
                            if (!capActive) {
                                val prep = VpnService.prepare(context)
                                if (prep != null) vpnPrepareLauncher.launch(prep) else onStartOrToggleCapture()
                            } else {
                                onStartOrToggleCapture()
                            }
                        },
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp)
                    ) {
                        Text(
                            text = when {
                                capLive -> "Pause"
                                capPaused -> "Resume"
                                else -> "Start"
                            },
                            fontSize = 12.sp,
                            color = palette.sageAccent
                        )
                    }
                }
            }
        }

        // Discovered Hosts Card
        item {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(bottom = 8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "Discovered Hosts (${devices.size})",
                    fontSize = 14.sp,
                    fontWeight = FontWeight.Medium,
                    color = palette.textSecondary,
                    modifier = Modifier.weight(1f)
                )
                if (devices.isNotEmpty()) {
                    TextButton(onClick = onSeeAllDevices) {
                        Text("See all", color = palette.sageAccent, fontSize = 13.sp)
                    }
                }
            }

            FlatCard(modifier = Modifier.fillMaxWidth()) {
                if (devices.isEmpty()) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(24.dp),
                        horizontalAlignment = Alignment.CenterHorizontally
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.WifiFind,
                            contentDescription = null,
                            tint = palette.textSecondary,
                            modifier = Modifier.size(32.dp)
                        )
                        Spacer(Modifier.height(8.dp))
                        Text(
                            text = "No hosts scanned yet",
                            fontSize = 14.sp,
                            fontWeight = FontWeight.Medium,
                            color = palette.textPrimary
                        )
                        Text(
                            text = "Tap Normal Scan above to discover devices on your Wi-Fi.",
                            fontSize = 12.sp,
                            color = palette.textSecondary
                        )
                    }
                } else {
                    devices.take(8).forEachIndexed { index, device ->
                        HostListRow(device = device, onClick = { onOpenDevice(device.id) })
                        if (index < devices.take(8).lastIndex) {
                            HorizontalDivider(thickness = 1.dp, color = palette.borderHairline)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun NetworkMetricCell(
    label: String,
    value: String,
    valueColor: androidx.compose.ui.graphics.Color,
    modifier: Modifier = Modifier
) {
    val palette = LocalNetLensPalette.current
    Column(modifier = modifier) {
        Text(text = label, fontSize = 12.sp, color = palette.textSecondary)
        Spacer(Modifier.height(2.dp))
        Text(
            text = value,
            fontFamily = FontFamily.Monospace,
            fontSize = 15.sp,
            fontWeight = FontWeight.Medium,
            color = valueColor
        )
    }
}

@Composable
private fun QuickScanTile(
    type: QuickScanType,
    icon: ImageVector,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    val palette = LocalNetLensPalette.current
        FlatCard(modifier = modifier, onClick = onClick) {
        Row(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 14.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(
                imageVector = icon,
                contentDescription = type.title,
                tint = palette.textPrimary,
                modifier = Modifier.size(22.dp)
            )
            Spacer(Modifier.width(10.dp))
            Column {
                Text(
                    text = type.title,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.Medium,
                    color = palette.textPrimary
                )
                Text(
                    text = type.subtitle,
                    fontSize = 11.sp,
                    color = palette.textSecondary
                )
            }
        }
    }
}

@Composable
private fun IntelligenceStripChip(
    title: String,
    subtitle: String,
    icon: ImageVector,
    accent: androidx.compose.ui.graphics.Color,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    val palette = LocalNetLensPalette.current
    FlatCard(modifier = modifier, onClick = onClick) {
        Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Icon(imageVector = icon, contentDescription = title, tint = accent, modifier = Modifier.size(18.dp))
            Column {
                Text(text = title, fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = palette.textPrimary)
                Text(text = subtitle, fontFamily = FontFamily.Monospace, fontSize = 10.sp, color = accent)
            }
        }
    }
}
