package com.netlens.scanner.ui.security

import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.BookmarkAdd
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.netlens.scanner.core.capture.model.CapturedFlow
import com.netlens.scanner.core.model.SecurityAuditItem
import com.netlens.scanner.core.model.TrustLevel
import com.netlens.scanner.ui.capture.SaveAnalysisDialog
import com.netlens.scanner.ui.components.FlatCard
import com.netlens.scanner.ui.components.HostListRow
import com.netlens.scanner.ui.dashboard.DashboardViewModel
import com.netlens.scanner.ui.theme.LocalNetLensPalette

@Composable
fun SecurityCenterScreen(
    viewModel: DashboardViewModel,
    passiveFlows: List<CapturedFlow> = emptyList(),
    onSaveAnalysis: (title: String, notes: String, ssid: String, findings: List<SecurityAuditItem>) -> Unit = { _, _, _, _ -> },
    onOpenDevice: (Long) -> Unit,
    onBack: () -> Unit
) {
    val palette = LocalNetLensPalette.current
    val net by viewModel.networkContext.collectAsStateWithLifecycle()
    val devices by viewModel.devices.collectAsStateWithLifecycle()
    val passiveFindings = remember(passiveFlows) { viewModel.auditPassiveFlows(passiveFlows) }
    val findings = remember(devices, passiveFindings) { viewModel.auditNetwork(devices) + passiveFindings }
    val iotDevices = remember(devices) { viewModel.filterIotDevices(devices) }
    val rogueDevices = remember(devices) { viewModel.filterRogueCandidates(devices) }

    var activeTab by remember { mutableStateOf("Exposure") }
    var showSaveDialog by remember { mutableStateOf(false) }
    var savedBanner by remember { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(palette.background)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 8.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            IconButton(onClick = onBack) {
                Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = "Back", tint = palette.textPrimary)
            }
            Text("Security Center", fontSize = 18.sp, fontWeight = FontWeight.SemiBold, color = palette.textPrimary, modifier = Modifier.weight(1f))
            TextButton(onClick = { showSaveDialog = true }) {
                Icon(Icons.Outlined.BookmarkAdd, contentDescription = null, modifier = Modifier.size(16.dp), tint = palette.sageAccent)
                Spacer(Modifier.width(4.dp))
                Text("Save", fontSize = 12.sp, color = palette.sageAccent)
            }
        }

        if (savedBanner) {
            Text(
                text = "Security audit saved to Tools -> Saved Analyses.",
                fontSize = 11.sp,
                color = palette.sageAccent,
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp)
            )
        }

        // Summary Strip
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            SummaryStatCard("Findings", "${findings.count { it.severity in setOf("HIGH", "MEDIUM", "LOW") }}", palette.riskChipText, Modifier.weight(1f))
            SummaryStatCard("IoT Devices", "${iotDevices.size}", palette.ochreAccent, Modifier.weight(1f))
            SummaryStatCard("Untrusted", "${rogueDevices.size}", palette.sageAccent, Modifier.weight(1f))
        }

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 10.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            listOf("Exposure", "TLS", "IoT", "Rogue").forEach { tab ->
                FilterChip(
                    selected = activeTab == tab,
                    onClick = { activeTab = tab },
                    label = { Text(tab, fontSize = 12.sp) }
                )
            }
        }

        LazyColumn(
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 6.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            when (activeTab) {
                "Exposure" -> {
                    val exposureItems = findings.filter { !it.title.contains("TLS", ignoreCase = true) }
                    if (exposureItems.isEmpty()) {
                        item { EmptySecurityCard("No risky open ports or exposure observations detected in the latest scan.") }
                    } else {
                        items(exposureItems) { item ->
                            FindingCard(item = item, onInspect = { if (item.deviceId > 0L) onOpenDevice(item.deviceId) })
                        }
                    }
                }
                "TLS" -> {
                    val tlsItems = findings.filter { it.title.contains("TLS", ignoreCase = true) }
                    if (tlsItems.isEmpty()) {
                        item { EmptySecurityCard("No TLS certificate findings recorded yet. Scan HTTPS hosts or use Tools -> HTTP & SSL.") }
                    } else {
                        items(tlsItems) { item ->
                            FindingCard(item = item, onInspect = { onOpenDevice(item.deviceId) })
                        }
                    }
                }
                "IoT" -> {
                    if (iotDevices.isEmpty()) {
                        item { EmptySecurityCard("No cameras, printers, NAS, smart TVs, or IoT hubs classified yet.") }
                    } else {
                        items(iotDevices, key = { it.id }) { dev ->
                            FlatCard(modifier = Modifier.fillMaxWidth()) {
                                HostListRow(device = dev, onClick = { onOpenDevice(dev.id) })
                            }
                        }
                    }
                }
                "Rogue" -> {
                    if (rogueDevices.isEmpty()) {
                        item { EmptySecurityCard("All active discovered devices have been reviewed and tagged.") }
                    } else {
                        items(rogueDevices, key = { it.id }) { dev ->
                            FlatCard(modifier = Modifier.fillMaxWidth(), onClick = { onOpenDevice(dev.id) }) {
                                Row(
                                    modifier = Modifier.padding(14.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Column(Modifier.weight(1f)) {
                                        Text(dev.ipAddress, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.SemiBold, color = palette.textPrimary)
                                        Text(
                                            text = buildString {
                                                append(dev.displayName)
                                                if (dev.isLocallyAdministeredMac) append(" • Randomized MAC")
                                            },
                                            fontSize = 12.sp,
                                            color = palette.textSecondary
                                        )
                                    }
                                    OutlinedButton(onClick = { viewModel.setDeviceTrust(dev.id, TrustLevel.TRUSTED) }) {
                                        Text("Trust", fontSize = 12.sp, color = palette.sageAccent)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if (showSaveDialog) {
        SaveAnalysisDialog(
            defaultTitle = "Security Audit • ${net.ssid}",
            onDismiss = { showSaveDialog = false },
            onConfirm = { title, notes ->
                onSaveAnalysis(title, notes, net.ssid, findings)
                savedBanner = true
            }
        )
    }
}

@Composable
private fun SummaryStatCard(
    label: String,
    value: String,
    accent: androidx.compose.ui.graphics.Color,
    modifier: Modifier = Modifier
) {
    val palette = LocalNetLensPalette.current
    FlatCard(modifier = modifier) {
        Column(Modifier.padding(12.dp)) {
            Text(label, fontSize = 11.sp, color = palette.textSecondary)
            Text(value, fontFamily = FontFamily.Monospace, fontSize = 18.sp, fontWeight = FontWeight.Bold, color = accent)
        }
    }
}

@Composable
private fun FindingCard(
    item: com.netlens.scanner.core.model.SecurityAuditItem,
    onInspect: () -> Unit
) {
    val palette = LocalNetLensPalette.current
    val sevColor = when (item.severity) {
        "HIGH" -> palette.errorCritical
        "MEDIUM" -> palette.riskChipText
        "LOW" -> palette.ochreAccent
        else -> palette.sageAccent
    }
    FlatCard(modifier = Modifier.fillMaxWidth(), onClick = onInspect) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Surface(shape = RoundedCornerShape(6.dp), color = palette.portChipBg) {
                    Text(
                        text = item.severity,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 10.sp,
                        fontWeight = FontWeight.Bold,
                        color = sevColor,
                        modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp)
                    )
                }
                Spacer(Modifier.width(8.dp))
                Text(item.title, fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = palette.textPrimary, modifier = Modifier.weight(1f))
                Text("${item.confidence} conf.", fontSize = 10.sp, color = palette.textSecondary)
            }
            Text("${item.deviceIp} • ${item.deviceName}", fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = palette.ochreAccent)
            Text(item.explanation, fontSize = 12.sp, color = palette.textPrimary)
            Text("Evidence: ${item.evidence}", fontFamily = FontFamily.Monospace, fontSize = 11.sp, color = palette.textSecondary)
            Text("Remediation: ${item.remediation}", fontSize = 11.sp, color = palette.sageAccent)
        }
    }
}

@Composable
private fun EmptySecurityCard(message: String) {
    val palette = LocalNetLensPalette.current
    FlatCard(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Icon(Icons.Outlined.Shield, contentDescription = null, tint = palette.sageAccent, modifier = Modifier.size(28.dp))
            Text(message, fontSize = 12.sp, color = palette.textSecondary)
        }
    }
}
