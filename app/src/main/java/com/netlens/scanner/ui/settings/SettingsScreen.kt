package com.netlens.scanner.ui.settings

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.netlens.scanner.core.model.ThemeMode
import com.netlens.scanner.ui.components.FlatCard
import com.netlens.scanner.ui.theme.LocalNetLensPalette

@Composable
fun SettingsScreen(
    viewModel: SettingsViewModel,
    onBack: () -> Unit
) {
    val palette = LocalNetLensPalette.current
    val settings by viewModel.settings.collectAsStateWithLifecycle()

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
            Text("Settings", fontSize = 18.sp, fontWeight = FontWeight.SemiBold, color = palette.textPrimary)
        }

        LazyColumn(
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            item {
                FlatCard(modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Theme", fontWeight = FontWeight.SemiBold, color = palette.textPrimary)
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            ThemeMode.entries.forEach { mode ->
                                FilterChip(
                                    selected = settings.themeMode == mode,
                                    onClick = { viewModel.setThemeMode(mode) },
                                    label = { Text(mode.label) }
                                )
                            }
                        }
                    }
                }
            }

            item {
                FlatCard(modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("Native Engines & Privileges", fontWeight = FontWeight.SemiBold, color = palette.textPrimary)
                        Text("Bundled Nmap (libnmap.so): ${if (viewModel.isNmapReady) "Installed" else "Not bundled (Kotlin fallback active)"}", fontSize = 12.sp, color = palette.textSecondary)
                        Text("Bundled iperf3 (libiperf3.so): ${if (viewModel.isIperfReady) "Installed" else "Not bundled"}", fontSize = 12.sp, color = palette.textSecondary)
                        OutlinedButton(onClick = { viewModel.requestShizuku() }) {
                            Text("Request Shizuku Permission")
                        }
                    }
                }
            }

            item {
                FlatCard(modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Monitoring & Battery", fontWeight = FontWeight.SemiBold, color = palette.textPrimary)
                        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                            Column(Modifier.weight(1f)) {
                                Text("Live Watch Service", fontSize = 14.sp, color = palette.textPrimary)
                                Text("Foreground monitor for new LAN devices", fontSize = 11.sp, color = palette.textSecondary)
                            }
                            Switch(checked = settings.liveWatchEnabled, onCheckedChange = { viewModel.toggleLiveWatch(it) })
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            listOf(0 to "Off", 15 to "15m", 30 to "30m", 60 to "1h").forEach { (min, label) ->
                                FilterChip(
                                    selected = settings.monitorIntervalMinutes == min,
                                    onClick = { viewModel.setMonitorInterval(min) },
                                    label = { Text(label, fontSize = 12.sp) }
                                )
                            }
                        }
                        OutlinedButton(onClick = { viewModel.requestBatteryWhitelist() }) {
                            Text("Ignore Battery Optimizations (Doze)")
                        }
                    }
                }
            }

            item {
                FlatCard(modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Export Latest Scan", fontWeight = FontWeight.SemiBold, color = palette.textPrimary)
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton(onClick = { viewModel.exportReport("CSV") }) { Text("CSV") }
                            OutlinedButton(onClick = { viewModel.exportReport("JSON") }) { Text("JSON") }
                            OutlinedButton(onClick = { viewModel.exportReport("PDF") }) { Text("PDF") }
                        }
                        TextButton(onClick = { viewModel.clearHistory() }) {
                            Text("Clear All Local Scan History", color = palette.errorCritical)
                        }
                    }
                }
            }
        }
    }
}
