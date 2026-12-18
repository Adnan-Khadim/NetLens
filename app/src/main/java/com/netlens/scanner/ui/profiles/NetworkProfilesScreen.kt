package com.netlens.scanner.ui.profiles

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.Edit
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.netlens.scanner.core.database.NetworkEntity
import com.netlens.scanner.ui.components.FlatCard
import com.netlens.scanner.ui.dashboard.DashboardViewModel
import com.netlens.scanner.ui.theme.LocalNetLensPalette
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun NetworkProfilesScreen(
    viewModel: DashboardViewModel,
    onBack: () -> Unit
) {
    val palette = LocalNetLensPalette.current
    val networks by viewModel.networks.collectAsStateWithLifecycle()
    val events by viewModel.networkEvents.collectAsStateWithLifecycle()
    val fmt = remember { SimpleDateFormat("MM-dd HH:mm", Locale.US) }

    var editingNetwork by remember { mutableStateOf<NetworkEntity?>(null) }

    editingNetwork?.let { net ->
        var profileName by remember(net.id) { mutableStateOf(net.profileName.ifBlank { net.ssid }) }
        var notes by remember(net.id) { mutableStateOf(net.notes) }
        AlertDialog(
            onDismissRequest = { editingNetwork = null },
            title = { Text("Edit Network Profile") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = profileName,
                        onValueChange = { profileName = it },
                        label = { Text("Profile Name (e.g. Home Wi-Fi, Office)") },
                        singleLine = true
                    )
                    OutlinedTextField(
                        value = notes,
                        onValueChange = { notes = it },
                        label = { Text("Notes") }
                    )
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        viewModel.updateNetworkProfile(net.id, profileName, notes)
                        editingNetwork = null
                    }
                ) { Text("Save") }
            },
            dismissButton = {
                TextButton(onClick = { editingNetwork = null }) { Text("Cancel") }
            }
        )
    }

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
            Text("Network Profiles & Change Log", fontSize = 18.sp, fontWeight = FontWeight.SemiBold, color = palette.textPrimary)
        }

        LazyColumn(
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            item {
                Text("Saved Networks (${networks.size})", fontSize = 14.sp, fontWeight = FontWeight.Medium, color = palette.textSecondary)
            }
            if (networks.isEmpty()) {
                item {
                    FlatCard(modifier = Modifier.fillMaxWidth()) {
                        Text("Run a scan on Dashboard to create a network profile.", color = palette.textSecondary, modifier = Modifier.padding(16.dp), fontSize = 12.sp)
                    }
                }
            } else {
                items(networks, key = { it.id }) { net ->
                    FlatCard(modifier = Modifier.fillMaxWidth()) {
                        Row(Modifier.padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
                            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(
                                    text = net.profileName.ifBlank { net.ssid },
                                    fontSize = 15.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    color = palette.textPrimary
                                )
                                Text(
                                    text = "GW ${net.gatewayIp} • ${net.cidr}",
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 12.sp,
                                    color = palette.ochreAccent
                                )
                                if (net.lastDnsCsv.isNotBlank()) {
                                    Text("DNS: ${net.lastDnsCsv}", fontFamily = FontFamily.Monospace, fontSize = 11.sp, color = palette.textSecondary)
                                }
                                Text(
                                    text = "Last scanned: ${fmt.format(Date(net.lastScannedAt))}",
                                    fontSize = 11.sp,
                                    color = palette.textSecondary
                                )
                                if (net.notes.isNotBlank()) {
                                    Text(net.notes, fontSize = 11.sp, color = palette.sageAccent)
                                }
                            }
                            IconButton(onClick = { editingNetwork = net }) {
                                Icon(Icons.Outlined.Edit, contentDescription = "Rename Profile", tint = palette.textSecondary)
                            }
                        }
                    }
                }
            }

            item {
                Spacer(Modifier.height(6.dp))
                Text("Network Change Intelligence (${events.size})", fontSize = 14.sp, fontWeight = FontWeight.Medium, color = palette.textSecondary)
            }
            if (events.isEmpty()) {
                item {
                    FlatCard(modifier = Modifier.fillMaxWidth()) {
                        Text(
                            "No change events recorded yet. Subsequent scans will track new/offline devices, port openings, and DNS changes.",
                            color = palette.textSecondary,
                            fontSize = 12.sp,
                            modifier = Modifier.padding(16.dp)
                        )
                    }
                }
            } else {
                items(events, key = { it.id }) { ev ->
                    val tagColor = when (ev.eventType) {
                        "DEVICE_JOINED" -> palette.sageAccent
                        "DEVICE_LEFT" -> palette.ochreAccent
                        "PORT_OPENED" -> palette.riskChipText
                        "DNS_CHANGED" -> palette.errorCritical
                        else -> palette.textSecondary
                    }
                    FlatCard(modifier = Modifier.fillMaxWidth()) {
                        Row(Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                            Surface(shape = RoundedCornerShape(6.dp), color = palette.portChipBg) {
                                Text(
                                    text = ev.eventType.replace("_", " "),
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 9.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = tagColor,
                                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 3.dp)
                                )
                            }
                            Spacer(Modifier.width(10.dp))
                            Column(Modifier.weight(1f)) {
                                Text(ev.title, fontSize = 13.sp, fontWeight = FontWeight.Medium, color = palette.textPrimary)
                                Text(ev.details, fontFamily = FontFamily.Monospace, fontSize = 11.sp, color = palette.textSecondary)
                            }
                            Text(fmt.format(Date(ev.timestamp)), fontFamily = FontFamily.Monospace, fontSize = 10.sp, color = palette.textSecondary)
                        }
                    }
                }
            }
        }
    }
}
