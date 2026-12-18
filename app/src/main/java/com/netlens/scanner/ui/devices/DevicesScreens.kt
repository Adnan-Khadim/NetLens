package com.netlens.scanner.ui.devices

import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.automirrored.outlined.CompareArrows
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.netlens.scanner.core.model.TrustLevel
import com.netlens.scanner.ui.components.FlatCard
import com.netlens.scanner.ui.components.HostListRow
import com.netlens.scanner.ui.components.PortChip
import com.netlens.scanner.ui.dashboard.DashboardViewModel
import com.netlens.scanner.ui.theme.LocalNetLensPalette
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun DevicesScreen(
    viewModel: DashboardViewModel,
    onOpenDevice: (Long) -> Unit,
    onOpenDiff: () -> Unit
) {
    val palette = LocalNetLensPalette.current
    val devices by viewModel.devices.collectAsStateWithLifecycle()
    val net by viewModel.networkContext.collectAsStateWithLifecycle()
    var query by remember { mutableStateOf("") }
    var filter by remember { mutableStateOf("All") }

    val filtered = remember(devices, query, filter) {
        devices.filter { d ->
            val matchesQuery = query.isBlank() ||
                d.ipAddress.contains(query, true) ||
                d.displayName.contains(query, true) ||
                (d.macAddress?.contains(query, true) == true) ||
                d.ports.any { it.port.toString() == query.trim() }
            val matchesFilter = when (filter) {
                "Online" -> d.isOnline
                "Offline" -> !d.isOnline
                "New" -> d.isNew
                "Risks" -> d.hasRisks
                "Trusted" -> d.trustLevel == TrustLevel.TRUSTED
                else -> true
            }
            matchesQuery && matchesFilter
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(palette.background)
            .padding(horizontal = 16.dp, vertical = 12.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "Devices (${filtered.size})",
                    fontSize = 20.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = palette.textPrimary
                )
                Text(
                    text = "${net.ssid} • ${net.cidr}",
                    fontSize = 12.sp,
                    color = palette.sageAccent
                )
            }
            TextButton(onClick = onOpenDiff) {
                Icon(Icons.AutoMirrored.Outlined.CompareArrows, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(4.dp))
                Text("Diff Scans")
            }
        }

        OutlinedTextField(
            value = query,
            onValueChange = { query = it },
            placeholder = { Text("Search IP, hostname, MAC, or port...") },
            leadingIcon = { Icon(Icons.Outlined.Search, contentDescription = null) },
            singleLine = true,
            modifier = Modifier
                .fillMaxWidth()
                .padding(vertical = 8.dp)
        )

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(bottom = 10.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            listOf("All", "Online", "Offline", "New", "Risks", "Trusted").forEach { chip ->
                FilterChip(
                    selected = filter == chip,
                    onClick = { filter = chip },
                    label = { Text(chip, fontSize = 12.sp) }
                )
            }
        }

        LazyColumn(modifier = Modifier.fillMaxSize()) {
            item {
                FlatCard(modifier = Modifier.fillMaxWidth()) {
                    if (filtered.isEmpty()) {
                        Text(
                            text = "No matching devices found.",
                            color = palette.textSecondary,
                            modifier = Modifier.padding(20.dp)
                        )
                    } else {
                        filtered.forEachIndexed { idx, device ->
                            HostListRow(device = device, onClick = { onOpenDevice(device.id) })
                            if (idx < filtered.lastIndex) {
                                HorizontalDivider(thickness = 1.dp, color = palette.borderHairline)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun DeviceDetailScreen(
    deviceId: Long,
    viewModel: DashboardViewModel,
    onPingHost: (String) -> Unit,
    onSendWol: (String) -> Unit,
    onCaptureHost: (String) -> Unit = {},
    onBack: () -> Unit
) {
    val palette = LocalNetLensPalette.current
    val device by viewModel.observeDevice(deviceId).collectAsStateWithLifecycle(initialValue = null)
    val d = device
    val deviceEvents by remember(d?.ipAddress) {
        if (d != null) viewModel.observeDeviceEvents(d.ipAddress) else kotlinx.coroutines.flow.flowOf(emptyList())
    }.collectAsStateWithLifecycle(initialValue = emptyList())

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
            Text(
                text = d?.ipAddress ?: "Device",
                fontFamily = FontFamily.Monospace,
                fontSize = 18.sp,
                fontWeight = FontWeight.SemiBold,
                color = palette.textPrimary,
                modifier = Modifier.weight(1f)
            )
            if (d != null) {
                TextButton(onClick = { viewModel.rescanDevicePorts(d.id) }) {
                    Text("Rescan Ports", color = palette.sageAccent)
                }
            }
        }

        if (d == null) {
            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                CircularProgressIndicator(color = palette.sageAccent)
            }
            return
        }

        var customName by remember(d.id) { mutableStateOf(d.customName.orEmpty()) }
        var roomLabel by remember(d.id) { mutableStateOf(d.roomLabel) }
        var notes by remember(d.id) { mutableStateOf(d.notes) }
        var trust by remember(d.id) { mutableStateOf(d.trustLevel) }
        val fmt = remember { SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US) }

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            item {
                FlatCard(modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(d.displayName, fontSize = 18.sp, fontWeight = FontWeight.SemiBold, color = palette.textPrimary)
                        DetailRow("IP Address", d.ipAddress, mono = true)
                        DetailRow("MAC Address", d.macAddress ?: "Unavailable (non-root Android)", mono = true)
                        DetailRow("Vendor", d.vendor ?: "Unknown")
                        DetailRow("Hostname", d.hostname ?: "--")
                        DetailRow("Category", d.deviceType.label)
                        if (d.roomLabel.isNotBlank()) DetailRow("Room", d.roomLabel)
                        DetailRow("First Seen", fmt.format(Date(d.firstSeenAt)))
                        DetailRow("Last Seen", fmt.format(Date(d.lastSeenAt)))
                    }
                }
            }

            // Quick Actions
            item {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    OutlinedButton(onClick = { onPingHost(d.ipAddress) }, modifier = Modifier.weight(1f)) {
                        Text("Ping", fontSize = 12.sp)
                    }
                    OutlinedButton(onClick = { onCaptureHost(d.ipAddress) }, modifier = Modifier.weight(1f)) {
                        Text("Capture Host", fontSize = 12.sp, color = palette.sageAccent)
                    }
                    if (!d.macAddress.isNullOrBlank()) {
                        OutlinedButton(onClick = { onSendWol(d.macAddress) }, modifier = Modifier.weight(1f)) {
                            Text("Wake-on-LAN", fontSize = 12.sp)
                        }
                    }
                }
            }

            if (d.fingerprintEvidence.isNotEmpty()) {
                item {
                    FlatCard(modifier = Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text("Fingerprint Evidence", fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = palette.textPrimary)
                            d.fingerprintEvidence.forEach { ev ->
                                Text("• $ev", fontSize = 12.sp, color = palette.textSecondary)
                            }
                        }
                    }
                }
            }

            item {
                FlatCard(modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Open Ports (${d.ports.size})", fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = palette.textPrimary)
                        if (d.ports.isEmpty()) {
                            Text("No open ports detected in the last scan.", fontSize = 12.sp, color = palette.textSecondary)
                        } else {
                            d.ports.forEach { p ->
                                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                                    PortChip(p)
                                    Spacer(Modifier.width(10.dp))
                                    Column(Modifier.weight(1f)) {
                                        Text("${p.serviceName} (${p.protocol.uppercase()})", fontSize = 13.sp, color = palette.textPrimary)
                                        p.versionBanner?.let { Text(it, fontSize = 11.sp, fontFamily = FontFamily.Monospace, color = palette.textSecondary) }
                                        p.tlsSummary?.let { Text("TLS: $it", fontSize = 11.sp, color = palette.ochreAccent) }
                                        p.riskReason?.let { Text("Warning: $it", fontSize = 11.sp, color = palette.riskChipText) }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            item {
                FlatCard(modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text("Inventory & Notes", fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = palette.textPrimary)
                        OutlinedTextField(
                            value = customName,
                            onValueChange = { customName = it },
                            label = { Text("Custom Label (e.g. Living Room TV)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        OutlinedTextField(
                            value = roomLabel,
                            onValueChange = { roomLabel = it },
                            label = { Text("Room / Location (e.g. Office, Living Room)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            TrustLevel.entries.forEach { level ->
                                FilterChip(
                                    selected = trust == level,
                                    onClick = { trust = level },
                                    label = { Text(level.label, fontSize = 12.sp) }
                                )
                            }
                        }
                        OutlinedTextField(
                            value = notes,
                            onValueChange = { notes = it },
                            label = { Text("Notes") },
                            modifier = Modifier.fillMaxWidth()
                        )
                        Button(
                            onClick = { viewModel.updateDevice(d.id, customName, roomLabel, trust, notes) },
                            colors = ButtonDefaults.buttonColors(containerColor = palette.sageAccent),
                            modifier = Modifier.align(Alignment.End)
                        ) {
                            Text("Save")
                        }
                    }
                }
            }

            // Activity Timeline
            item {
                FlatCard(modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("Activity Timeline (${deviceEvents.size})", fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = palette.textPrimary)
                        if (deviceEvents.isEmpty()) {
                            Text("No change events recorded for this host yet.", fontSize = 12.sp, color = palette.textSecondary)
                        } else {
                            deviceEvents.take(15).forEach { ev ->
                                Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                                    Text(
                                        text = fmt.format(Date(ev.timestamp)),
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 10.sp,
                                        color = palette.textSecondary,
                                        modifier = Modifier.width(108.dp)
                                    )
                                    Column(Modifier.weight(1f)) {
                                        Text(ev.title, fontSize = 12.sp, fontWeight = FontWeight.Medium, color = palette.textPrimary)
                                        Text(ev.details, fontFamily = FontFamily.Monospace, fontSize = 10.sp, color = palette.textSecondary)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun DetailRow(label: String, value: String, mono: Boolean = false) {
    val palette = LocalNetLensPalette.current
    Row(modifier = Modifier.fillMaxWidth()) {
        Text(label, fontSize = 12.sp, color = palette.textSecondary, modifier = Modifier.width(105.dp))
        Text(
            text = value,
            fontSize = 13.sp,
            fontFamily = if (mono) FontFamily.Monospace else FontFamily.Default,
            color = palette.textPrimary
        )
    }
}

@Composable
fun ScanDiffScreen(
    viewModel: DashboardViewModel,
    onBack: () -> Unit
) {
    val palette = LocalNetLensPalette.current
    val sessions by viewModel.sessions.collectAsStateWithLifecycle()

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(palette.background)
            .padding(16.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onBack) {
                Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = "Back", tint = palette.textPrimary)
            }
            Text("Scan Snapshot Diff", fontSize = 18.sp, fontWeight = FontWeight.SemiBold, color = palette.textPrimary)
        }
        Spacer(Modifier.height(12.dp))
        if (sessions.size < 2) {
            FlatCard(modifier = Modifier.fillMaxWidth()) {
                Text(
                    "Run at least two scans on your network to compare added and disappeared devices.",
                    color = palette.textSecondary,
                    modifier = Modifier.padding(16.dp)
                )
            }
        } else {
            val diff = viewModel.diffSessions(sessions[1], sessions[0])
            FlatCard(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("${diff.baselineLabel}  ->  ${diff.targetLabel}", fontWeight = FontWeight.SemiBold, color = palette.textPrimary)
                    Text("Unchanged hosts: ${diff.unchangedCount}", fontSize = 13.sp, color = palette.textSecondary)
                    Text("Newly Added (${diff.addedIps.size}): ${diff.addedIps.joinToString(", ").ifBlank { "None" }}", fontSize = 13.sp, fontFamily = FontFamily.Monospace, color = palette.sageAccent)
                    Text("Disappeared (${diff.removedIps.size}): ${diff.removedIps.joinToString(", ").ifBlank { "None" }}", fontSize = 13.sp, fontFamily = FontFamily.Monospace, color = palette.ochreAccent)
                }
            }
        }
    }
}
