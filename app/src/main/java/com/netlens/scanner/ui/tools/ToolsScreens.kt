package com.netlens.scanner.ui.tools

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.netlens.scanner.ui.components.FlatCard
import com.netlens.scanner.ui.components.SimpleLineChart
import com.netlens.scanner.ui.theme.LocalNetLensPalette
import java.util.Locale

data class ToolMenuItem(val route: String, val title: String, val subtitle: String, val icon: ImageVector)

val AllToolItems = listOf(
    ToolMenuItem("health", "Internet Health", "Score & diagnostics", Icons.Outlined.HealthAndSafety),
    ToolMenuItem("security", "Security Center", "Audit, IoT & rogue", Icons.Outlined.Security),
    ToolMenuItem("tool_pcap_viewer", "PCAP File Viewer", "Dissect offline .pcap", Icons.Outlined.FolderOpen),
    ToolMenuItem("tool_saved_analyses", "Saved Analyses", "Capture & audit reports", Icons.Outlined.Bookmarks),
    ToolMenuItem("tool_speedtest", "Speed Test", "WAN & LAN iperf3", Icons.Outlined.Speed),
    ToolMenuItem("tool_nmap", "Nmap Runner", "Presets & raw CLI", Icons.Outlined.Terminal),
    ToolMenuItem("tool_ping", "Ping Monitor", "Latency & jitter", Icons.Outlined.NetworkPing),
    ToolMenuItem("tool_traceroute", "Traceroute", "Hop-by-hop path", Icons.Outlined.Route),
    ToolMenuItem("tool_tcp", "TCP Port Tester", "Host & port check", Icons.Outlined.Cable),
    ToolMenuItem("tool_dns", "DNS & WHOIS", "Records & lookup", Icons.Outlined.Dns),
    ToolMenuItem("tool_dns_bench", "DNS Benchmark", "Compare resolvers", Icons.Outlined.Speed),
    ToolMenuItem("tool_public_ip", "Public IP & IPv6", "ISP, ASN & dual-stack", Icons.Outlined.Public),
    ToolMenuItem("tool_wifi", "Wi-Fi Analyzer", "Channels & walk test", Icons.Outlined.Wifi),
    ToolMenuItem("tool_interfaces", "Interfaces & ARP", "NICs, VPN & ARP", Icons.Outlined.SettingsEthernet),
    ToolMenuItem("tool_services", "Service Browser", "mDNS & UPnP services", Icons.Outlined.TravelExplore),
    ToolMenuItem("tool_wol", "Wake-on-LAN", "Magic packet", Icons.Outlined.PowerSettingsNew),
    ToolMenuItem("tool_http", "HTTP & SSL", "Timings & TLS cert", Icons.Outlined.Https),
    ToolMenuItem("tool_subnet", "Subnet Calc", "CIDR ranges", Icons.Outlined.Calculate),
    ToolMenuItem("tool_oui", "MAC Vendor", "Offline OUI DB", Icons.Outlined.Memory)
)

@Composable
fun ToolsGridScreen(networkName: String, onOpenTool: (String) -> Unit) {
    val palette = LocalNetLensPalette.current
    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .background(palette.background),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            Column(modifier = Modifier.padding(bottom = 6.dp)) {
                Text(
                    text = "Network Tools",
                    fontSize = 20.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = palette.textPrimary
                )
                Text(
                    text = networkName,
                    fontSize = 12.sp,
                    color = palette.sageAccent
                )
            }
        }
        items(AllToolItems.chunked(2)) { pair ->
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                pair.forEach { item ->
                    FlatCard(
                        modifier = Modifier.weight(1f),
                        onClick = { onOpenTool(item.route) }
                    ) {
                        Column(Modifier.padding(14.dp)) {
                            Icon(item.icon, contentDescription = item.title, tint = palette.ochreAccent, modifier = Modifier.size(22.dp))
                            Spacer(Modifier.height(10.dp))
                            Text(item.title, fontSize = 14.sp, fontWeight = FontWeight.Medium, color = palette.textPrimary)
                            Text(item.subtitle, fontSize = 11.sp, color = palette.textSecondary)
                        }
                    }
                }
                if (pair.size == 1) Spacer(Modifier.weight(1f))
            }
        }
    }
}

@Composable
private fun ToolScaffold(title: String, onBack: () -> Unit, content: @Composable ColumnScope.() -> Unit) {
    val palette = LocalNetLensPalette.current
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(palette.background)
            .padding(horizontal = 16.dp, vertical = 10.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onBack) {
                Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = "Back", tint = palette.textPrimary)
            }
            Text(title, fontSize = 18.sp, fontWeight = FontWeight.SemiBold, color = palette.textPrimary)
        }
        Spacer(Modifier.height(8.dp))
        content()
    }
}

@Composable
fun SpeedTestScreen(viewModel: ToolsViewModel, onBack: () -> Unit) {
    val palette = LocalNetLensPalette.current
    val state by viewModel.speedTestState.collectAsStateWithLifecycle()
    val history by viewModel.speedTestHistory.collectAsStateWithLifecycle()
    var lanIp by remember { mutableStateOf("") }

    ToolScaffold("Speed Test", onBack) {
        FlatCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(state.phase, fontSize = 13.sp, color = palette.sageAccent, fontWeight = FontWeight.Medium)
                Row(modifier = Modifier.fillMaxWidth()) {
                    MetricBox("Download", String.format(Locale.US, "%.1f Mbps", state.downloadMbps), Modifier.weight(1f))
                    MetricBox("Upload", String.format(Locale.US, "%.1f Mbps", state.uploadMbps), Modifier.weight(1f))
                }
                Row(modifier = Modifier.fillMaxWidth()) {
                    MetricBox("Ping", String.format(Locale.US, "%.1f ms", state.pingMs), Modifier.weight(1f))
                    MetricBox("Jitter", String.format(Locale.US, "%.1f ms", state.jitterMs), Modifier.weight(1f))
                }
                state.error?.let { Text(it, fontSize = 12.sp, color = palette.errorCritical) }
                Button(
                    onClick = { if (state.isRunning) viewModel.stopActiveTool() else viewModel.startWanSpeedTest() },
                    colors = ButtonDefaults.buttonColors(containerColor = palette.sageAccent),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(if (state.isRunning) "Stop Test" else "Start Internet Speed Test")
                }
            }
        }
        Spacer(Modifier.height(12.dp))
        FlatCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("LAN Speed Test (iperf3)", fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = palette.textPrimary)
                OutlinedTextField(
                    value = lanIp,
                    onValueChange = { lanIp = it },
                    label = { Text("iperf3 Server IP (e.g. 192.168.1.18)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedButton(
                    onClick = { if (lanIp.isNotBlank()) viewModel.startLanSpeedTest(lanIp.trim()) },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(if (viewModel.isIperfInstalled) "Run LAN iperf3 Test" else "Run LAN Test (needs libiperf3.so)")
                }
            }
        }
        Spacer(Modifier.height(12.dp))
        LazyColumn(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            items(history) { item ->
                FlatCard(modifier = Modifier.fillMaxWidth()) {
                    Row(Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text("${item.mode} • ${item.serverLabel}", fontSize = 12.sp, color = palette.textSecondary, modifier = Modifier.weight(1f))
                        Text(
                            String.format(Locale.US, "↓ %.1f  ↑ %.1f Mbps", item.downloadMbps, item.uploadMbps),
                            fontFamily = FontFamily.Monospace,
                            fontSize = 12.sp,
                            color = palette.textPrimary
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun MetricBox(label: String, value: String, modifier: Modifier = Modifier) {
    val palette = LocalNetLensPalette.current
    Column(modifier) {
        Text(label, fontSize = 11.sp, color = palette.textSecondary)
        Text(value, fontFamily = FontFamily.Monospace, fontSize = 17.sp, fontWeight = FontWeight.SemiBold, color = palette.ochreAccent)
    }
}

@Composable
fun NmapRunnerScreen(viewModel: ToolsViewModel, onBack: () -> Unit) {
    val palette = LocalNetLensPalette.current
    var target by remember { mutableStateOf(viewModel.defaultSubnet()) }
    var args by remember { mutableStateOf("-sV -T4 -F --open") }
    val logs by viewModel.nmapLogs.collectAsStateWithLifecycle()
    val running by viewModel.nmapRunning.collectAsStateWithLifecycle()
    val error by viewModel.nmapError.collectAsStateWithLifecycle()

    val presets = listOf(
        "Host Discovery" to "-sn",
        "Fast Top 100" to "-T4 -F --open",
        "Service Versions" to "-sV -T4 --open",
        "OS Detect (Root)" to "-O -T4",
        "Security Scripts" to "-sV --script=http-title,ssl-cert,upnp-info"
    )

    ToolScaffold("Nmap Command Runner", onBack) {
        OutlinedTextField(value = target, onValueChange = { target = it }, label = { Text("Target IP or CIDR") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        Spacer(Modifier.height(8.dp))
        OutlinedTextField(value = args, onValueChange = { args = it }, label = { Text("Nmap Arguments") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        Spacer(Modifier.height(8.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.fillMaxWidth()) {
            presets.take(3).forEach { (label, flags) ->
                FilterChip(selected = args == flags, onClick = { args = flags }, label = { Text(label, fontSize = 11.sp) })
            }
        }
        Spacer(Modifier.height(8.dp))
        Button(
            onClick = { if (running) viewModel.stopActiveTool() else viewModel.runNmapCommand(target, args) },
            colors = ButtonDefaults.buttonColors(containerColor = palette.sageAccent),
            modifier = Modifier.fillMaxWidth()
        ) {
            Text(if (running) "Stop Nmap" else "Execute Nmap")
        }
        error?.let { Text(it, color = palette.errorCritical, fontSize = 12.sp, modifier = Modifier.padding(top = 6.dp)) }
        Spacer(Modifier.height(8.dp))
        FlatCard(modifier = Modifier.fillMaxWidth().weight(1f)) {
            LazyColumn(contentPadding = PaddingValues(12.dp)) {
                items(logs) { line ->
                    Text(line, fontFamily = FontFamily.Monospace, fontSize = 11.sp, color = palette.textPrimary)
                }
            }
        }
    }
}

@Composable
fun PingToolScreen(viewModel: ToolsViewModel, onBack: () -> Unit) {
    val palette = LocalNetLensPalette.current
    val prefill by viewModel.pingTargetPrefill.collectAsStateWithLifecycle()
    var target by remember(prefill) { mutableStateOf(prefill) }
    val samples by viewModel.pingSamples.collectAsStateWithLifecycle()
    val running by viewModel.pingRunning.collectAsStateWithLifecycle()
    val valid = samples.mapNotNull { it.latencyMs }

    ToolScaffold("Ping & Latency Monitor", onBack) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(value = target, onValueChange = { target = it }, label = { Text("Host / IP") }, singleLine = true, modifier = Modifier.weight(1f))
            Button(
                onClick = { if (running) viewModel.stopActiveTool() else viewModel.startPing(target.trim()) },
                colors = ButtonDefaults.buttonColors(containerColor = palette.sageAccent)
            ) { Text(if (running) "Stop" else "Ping") }
        }
        Spacer(Modifier.height(12.dp))
        FlatCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(14.dp)) {
                SimpleLineChart(values = valid, lineColor = palette.ochreAccent, modifier = Modifier.fillMaxWidth().height(120.dp))
                Spacer(Modifier.height(8.dp))
                val avg = if (valid.isNotEmpty()) valid.average() else 0.0
                val loss = if (samples.isNotEmpty()) ((samples.size - valid.size) * 100 / samples.size) else 0
                Text("Sent: ${samples.size}  |  Avg: ${String.format(Locale.US, "%.1f", avg)} ms  |  Loss: $loss%", fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = palette.textPrimary)
            }
        }
        Spacer(Modifier.height(10.dp))
        LazyColumn(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            items(samples.reversed()) { s ->
                Text(
                    "seq=${s.sequence}  ${s.latencyMs?.let { String.format(Locale.US, "%.1f ms", it) } ?: "Request timed out"}",
                    fontFamily = FontFamily.Monospace,
                    fontSize = 12.sp,
                    color = if (s.latencyMs != null) palette.textPrimary else palette.errorCritical
                )
            }
        }
    }
}

@Composable
fun TracerouteToolScreen(viewModel: ToolsViewModel, onBack: () -> Unit) {
    val palette = LocalNetLensPalette.current
    var target by remember { mutableStateOf("1.1.1.1") }
    val hops by viewModel.traceHops.collectAsStateWithLifecycle()
    val running by viewModel.traceRunning.collectAsStateWithLifecycle()

    ToolScaffold("Visual Traceroute", onBack) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(value = target, onValueChange = { target = it }, label = { Text("Host / IP") }, singleLine = true, modifier = Modifier.weight(1f))
            Button(
                onClick = { if (running) viewModel.stopActiveTool() else viewModel.startTraceroute(target.trim()) },
                colors = ButtonDefaults.buttonColors(containerColor = palette.sageAccent)
            ) { Text(if (running) "Stop" else "Trace") }
        }
        Spacer(Modifier.height(10.dp))
        LazyColumn(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            items(hops) { hop ->
                FlatCard(modifier = Modifier.fillMaxWidth()) {
                    Row(Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text("${hop.ttl}", fontFamily = FontFamily.Monospace, color = palette.ochreAccent, modifier = Modifier.width(28.dp))
                        Text(hop.ip, fontFamily = FontFamily.Monospace, color = palette.textPrimary, modifier = Modifier.weight(1f))
                        Text(hop.latencyMs?.let { String.format(Locale.US, "%.1f ms", it) } ?: "*", fontFamily = FontFamily.Monospace, color = palette.textSecondary)
                    }
                }
            }
        }
    }
}

@Composable
fun DnsWhoisToolScreen(viewModel: ToolsViewModel, onBack: () -> Unit) {
    val palette = LocalNetLensPalette.current
    val prefill by viewModel.dnsWhoisTargetPrefill.collectAsStateWithLifecycle()
    var domain by remember(prefill) { mutableStateOf(prefill) }
    var recordType by remember { mutableStateOf("A") }
    val records by viewModel.dnsResults.collectAsStateWithLifecycle()
    val whois by viewModel.whoisResult.collectAsStateWithLifecycle()

    ToolScaffold("DNS & WHOIS Lookup", onBack) {
        OutlinedTextField(value = domain, onValueChange = { domain = it }, label = { Text("Domain") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        Spacer(Modifier.height(8.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            listOf("A", "AAAA", "MX", "TXT", "NS", "CNAME").forEach { t ->
                FilterChip(selected = recordType == t, onClick = { recordType = t }, label = { Text(t, fontSize = 11.sp) })
            }
        }
        Spacer(Modifier.height(8.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { viewModel.runDnsLookup(domain.trim(), recordType, "1.1.1.1") }, colors = ButtonDefaults.buttonColors(containerColor = palette.sageAccent)) {
                Text("DNS Query")
            }
            OutlinedButton(onClick = { viewModel.runWhois(domain.trim()) }) { Text("WHOIS") }
        }
        Spacer(Modifier.height(10.dp))
        LazyColumn(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            items(records) { r ->
                FlatCard(modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(12.dp)) {
                        Text("${r.type}  •  TTL ${r.ttl}s", fontSize = 11.sp, color = palette.ochreAccent)
                        Text(r.value, fontFamily = FontFamily.Monospace, fontSize = 13.sp, color = palette.textPrimary)
                    }
                }
            }
            if (whois.isNotBlank()) {
                item {
                    FlatCard(modifier = Modifier.fillMaxWidth()) {
                        Text(whois, fontFamily = FontFamily.Monospace, fontSize = 11.sp, color = palette.textSecondary, modifier = Modifier.padding(12.dp))
                    }
                }
            }
        }
    }
}

@Composable
fun WifiAnalyzerToolScreen(viewModel: ToolsViewModel, onBack: () -> Unit) {
    val palette = LocalNetLensPalette.current
    val networks by viewModel.wifiNetworks.collectAsStateWithLifecycle()
    val walkHistory by viewModel.wifiSignalHistory.collectAsStateWithLifecycle()
    val walkRunning by viewModel.walkTestRunning.collectAsStateWithLifecycle()
    LaunchedEffect(Unit) { viewModel.scanWifi() }

    val channelCounts = remember(networks) {
        networks.filter { it.channel in 1..14 }.groupingBy { it.channel }.eachCount()
    }
    val best24Ch = remember(channelCounts) {
        listOf(1, 6, 11).minByOrNull { ch -> channelCounts[ch] ?: 0 } ?: 1
    }

    ToolScaffold("Wi-Fi Analyzer & Walk Test", onBack) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
            Button(
                onClick = { viewModel.scanWifi() },
                colors = ButtonDefaults.buttonColors(containerColor = palette.sageAccent),
                modifier = Modifier.weight(1f)
            ) {
                Text("Refresh Scan")
            }
            OutlinedButton(
                onClick = { if (walkRunning) viewModel.stopWifiWalkTest() else viewModel.startWifiWalkTest() },
                modifier = Modifier.weight(1f)
            ) {
                Text(if (walkRunning) "Stop Walk Test" else "Start Walk Test")
            }
        }
        Spacer(Modifier.height(10.dp))

        LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            if (walkHistory.isNotEmpty() || walkRunning) {
                item {
                    val qualityValues = walkHistory.map { (it + 100.0).coerceIn(0.0, 70.0) }
                    FlatCard(modifier = Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text(
                                text = "Signal Stability Walk Test (${walkHistory.size}/30s)",
                                fontSize = 13.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = palette.textPrimary
                            )
                            SimpleLineChart(
                                values = qualityValues,
                                lineColor = palette.sageAccent,
                                modifier = Modifier.fillMaxWidth().height(90.dp)
                            )
                            if (walkHistory.isNotEmpty()) {
                                val minRssi = walkHistory.minOrNull()?.toInt() ?: 0
                                val maxRssi = walkHistory.maxOrNull()?.toInt() ?: 0
                                val avgRssi = walkHistory.average()
                                Text(
                                    text = String.format(Locale.US, "Min: %d dBm  •  Avg: %.1f dBm  •  Max: %d dBm", minRssi, avgRssi, maxRssi),
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 11.sp,
                                    color = palette.ochreAccent
                                )
                            }
                        }
                    }
                }
            }

            // 2.4 GHz Channel Congestion Overview
            item {
                FlatCard(modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                            Text("2.4 GHz Channel Congestion", fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = palette.textPrimary, modifier = Modifier.weight(1f))
                            Text("Best: CH $best24Ch", fontFamily = FontFamily.Monospace, fontSize = 11.sp, color = palette.sageAccent, fontWeight = FontWeight.SemiBold)
                        }
                        val maxCount = (channelCounts.values.maxOrNull() ?: 1).coerceAtLeast(1)
                        Canvas(modifier = Modifier.fillMaxWidth().height(64.dp)) {
                            val barSlot = size.width / 13f
                            for (ch in 1..13) {
                                val count = channelCounts[ch] ?: 0
                                val barH = if (count == 0) 4f else (count.toFloat() / maxCount) * (size.height - 10f)
                                val x = (ch - 1) * barSlot + barSlot * 0.2f
                                drawRect(
                                    color = if (ch in listOf(1, 6, 11)) palette.sageAccent else palette.ochreAccent,
                                    topLeft = Offset(x, size.height - barH),
                                    size = Size(barSlot * 0.6f, barH)
                                )
                            }
                        }
                        Text(
                            text = "Channels 1–13 • ${networks.count { it.frequencyMhz < 3000 }} APs on 2.4 GHz, ${networks.count { it.frequencyMhz >= 5000 }} APs on 5/6 GHz",
                            fontSize = 11.sp,
                            color = palette.textSecondary
                        )
                    }
                }
            }

            items(networks) { ap ->
                FlatCard(modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Column(Modifier.weight(1f)) {
                                Text(ap.ssid, fontWeight = FontWeight.Medium, color = palette.textPrimary)
                                Text("CH ${ap.channel} (${ap.frequencyMhz} MHz • ${ap.channelWidthMhz}MHz) • ${ap.bssid}", fontFamily = FontFamily.Monospace, fontSize = 11.sp, color = palette.textSecondary)
                            }
                            Text("${ap.rssiDbm} dBm", fontFamily = FontFamily.Monospace, color = palette.ochreAccent, fontWeight = FontWeight.SemiBold)
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            WifiMetaBadge(ap.securityType, isWarning = ap.securityType in setOf("Open", "WEP"))
                            if (ap.wifiStandardLabel.isNotBlank()) {
                                WifiMetaBadge(ap.wifiStandardLabel, isWarning = false)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun WifiMetaBadge(text: String, isWarning: Boolean) {
    val palette = LocalNetLensPalette.current
    Surface(
        shape = RoundedCornerShape(6.dp),
        color = if (isWarning) palette.riskChipBg else palette.portChipBg
    ) {
        Text(
            text = text,
            fontFamily = FontFamily.Monospace,
            fontSize = 10.sp,
            color = if (isWarning) palette.riskChipText else palette.portChipText,
            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
        )
    }
}

@Composable
fun WolToolScreen(viewModel: ToolsViewModel, onBack: () -> Unit) {
    val palette = LocalNetLensPalette.current
    var name by remember { mutableStateOf("") }
    var mac by remember { mutableStateOf("") }
    var broadcast by remember { mutableStateOf("255.255.255.255") }
    val status by viewModel.wolStatus.collectAsStateWithLifecycle()
    val targets by viewModel.wolTargets.collectAsStateWithLifecycle()

    ToolScaffold("Wake-on-LAN", onBack) {
        OutlinedTextField(value = name, onValueChange = { name = it }, label = { Text("Device Name") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        Spacer(Modifier.height(6.dp))
        OutlinedTextField(value = mac, onValueChange = { mac = it }, label = { Text("MAC (AA:BB:CC:DD:EE:FF)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        Spacer(Modifier.height(6.dp))
        OutlinedTextField(value = broadcast, onValueChange = { broadcast = it }, label = { Text("Broadcast IP") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        Spacer(Modifier.height(8.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { viewModel.sendWol(mac, broadcast) }, colors = ButtonDefaults.buttonColors(containerColor = palette.sageAccent)) { Text("Send Magic Packet") }
            OutlinedButton(onClick = { if (mac.isNotBlank()) viewModel.saveWol(name.ifBlank { mac }, mac, broadcast) }) { Text("Save") }
        }
        status?.let { Text(it, fontSize = 12.sp, color = palette.sageAccent, modifier = Modifier.padding(top = 6.dp)) }
        Spacer(Modifier.height(10.dp))
        LazyColumn(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            items(targets) { t ->
                FlatCard(modifier = Modifier.fillMaxWidth(), onClick = { viewModel.sendWol(t.macAddress, t.broadcastIp) }) {
                    Row(Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(t.name, color = palette.textPrimary, fontWeight = FontWeight.Medium)
                            Text(t.macAddress, fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = palette.textSecondary)
                        }
                        Text("Wake", color = palette.sageAccent, fontSize = 12.sp)
                    }
                }
            }
        }
    }
}

@Composable
fun HttpSslToolScreen(viewModel: ToolsViewModel, onBack: () -> Unit) {
    val palette = LocalNetLensPalette.current
    var url by remember { mutableStateOf("https://1.1.1.1") }
    val result by viewModel.httpSslResult.collectAsStateWithLifecycle()

    ToolScaffold("HTTP & SSL Inspector", onBack) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(value = url, onValueChange = { url = it }, label = { Text("URL or IP") }, singleLine = true, modifier = Modifier.weight(1f))
            Button(onClick = { viewModel.inspectHttpSsl(url.trim()) }, colors = ButtonDefaults.buttonColors(containerColor = palette.sageAccent)) { Text("Inspect") }
        }
        Spacer(Modifier.height(10.dp))
        result?.let { r ->
            LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                item {
                    FlatCard(modifier = Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            if (r.error != null) {
                                Text(r.error, color = palette.errorCritical)
                            } else {
                                Text("HTTP ${r.statusCode}  •  Total ${r.responseTimeMs} ms", fontFamily = FontFamily.Monospace, color = palette.sageAccent, fontWeight = FontWeight.SemiBold)
                                Text(
                                    text = "DNS ${r.dnsMs}ms  •  TCP ${r.tcpMs}ms  •  TLS ${r.tlsMs}ms  •  TTFB ${r.ttfbMs}ms",
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 11.sp,
                                    color = palette.ochreAccent
                                )
                                r.pageTitle?.let { Text("Title: $it", color = palette.textPrimary, fontSize = 13.sp) }
                                r.tlsProtocol?.let { Text("Protocol: $it (${r.cipherSuite.orEmpty()})", fontFamily = FontFamily.Monospace, fontSize = 11.sp, color = palette.textSecondary) }
                                r.tlsSubject?.let { Text("TLS Subject: $it", fontSize = 12.sp, color = palette.textPrimary) }
                                r.tlsIssuer?.let { Text("TLS Issuer: $it", fontSize = 12.sp, color = palette.textSecondary) }
                                r.tlsNotAfter?.let {
                                    val expText = r.daysUntilExpiry?.let { days -> "$it ($days days remaining)" } ?: it
                                    Text("Expires: $expText", fontSize = 12.sp, color = if ((r.daysUntilExpiry ?: 999) < 14) palette.riskChipText else palette.textSecondary)
                                }
                                if (r.tlsIsSelfSigned) {
                                    Text("Self-signed certificate detected", fontSize = 11.sp, color = palette.riskChipText)
                                }
                                if (r.sanList.isNotEmpty()) {
                                    Text("SANs: ${r.sanList.take(6).joinToString(", ")}", fontFamily = FontFamily.Monospace, fontSize = 11.sp, color = palette.textSecondary)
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
fun SubnetCalcToolScreen(viewModel: ToolsViewModel, onBack: () -> Unit) {
    val palette = LocalNetLensPalette.current
    var cidr by remember { mutableStateOf("192.168.1.0/24") }
    val calc = remember(cidr) { viewModel.calculateSubnet(cidr) }

    ToolScaffold("Subnet / CIDR Calculator", onBack) {
        OutlinedTextField(value = cidr, onValueChange = { cidr = it }, label = { Text("CIDR (e.g. 192.168.1.0/24)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        Spacer(Modifier.height(12.dp))
        calc?.let { c ->
            FlatCard(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Network: ${c.networkAddress}", fontFamily = FontFamily.Monospace, color = palette.textPrimary)
                    Text("Broadcast: ${c.broadcastAddress}", fontFamily = FontFamily.Monospace, color = palette.textPrimary)
                    Text("Usable Range: ${c.firstUsable} - ${c.lastUsable}", fontFamily = FontFamily.Monospace, color = palette.ochreAccent)
                    Text("Netmask: ${c.netmask}", fontFamily = FontFamily.Monospace, color = palette.textSecondary)
                    Text("Wildcard: ${c.wildcardMask}", fontFamily = FontFamily.Monospace, color = palette.textSecondary)
                    Text("Usable Hosts: ${c.usableHosts}", fontFamily = FontFamily.Monospace, color = palette.sageAccent)
                }
            }
        }
    }
}

@Composable
fun OuiLookupToolScreen(viewModel: ToolsViewModel, onBack: () -> Unit) {
    val palette = LocalNetLensPalette.current
    var query by remember { mutableStateOf("") }
    val matches = remember(query) { viewModel.searchOui(query) }

    ToolScaffold("Offline MAC Vendor (OUI)", onBack) {
        OutlinedTextField(value = query, onValueChange = { query = it }, label = { Text("MAC prefix or vendor name") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        Spacer(Modifier.height(10.dp))
        LazyColumn(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            items(matches) { (prefix, vendor) ->
                FlatCard(modifier = Modifier.fillMaxWidth()) {
                    Row(Modifier.padding(12.dp)) {
                        Text(prefix, fontFamily = FontFamily.Monospace, color = palette.ochreAccent, modifier = Modifier.width(96.dp))
                        Text(vendor, color = palette.textPrimary)
                    }
                }
            }
        }
    }
}

@Composable
fun TcpTesterToolScreen(viewModel: ToolsViewModel, onBack: () -> Unit) {
    val palette = LocalNetLensPalette.current
    val prefill by viewModel.tcpTargetPrefill.collectAsStateWithLifecycle()
    var host by remember(prefill) { mutableStateOf(prefill) }
    var portStr by remember { mutableStateOf("443") }
    val result by viewModel.tcpTestResult.collectAsStateWithLifecycle()
    val testing by viewModel.tcpTesting.collectAsStateWithLifecycle()

    ToolScaffold("TCP Connection Tester", onBack) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
            OutlinedTextField(value = host, onValueChange = { host = it }, label = { Text("Host / IP") }, singleLine = true, modifier = Modifier.weight(2f))
            OutlinedTextField(value = portStr, onValueChange = { portStr = it }, label = { Text("Port") }, singleLine = true, modifier = Modifier.weight(1f))
        }
        Spacer(Modifier.height(8.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.horizontalScroll(rememberScrollState())) {
            listOf(22, 53, 80, 443, 445, 554, 3389, 8080).forEach { p ->
                FilterChip(selected = portStr == p.toString(), onClick = { portStr = p.toString() }, label = { Text("$p", fontSize = 11.sp) })
            }
        }
        Spacer(Modifier.height(8.dp))
        Button(
            onClick = { viewModel.runTcpTest(host.trim(), portStr.trim().toIntOrNull() ?: 0) },
            enabled = !testing,
            colors = ButtonDefaults.buttonColors(containerColor = palette.sageAccent),
            modifier = Modifier.fillMaxWidth()
        ) {
            Text(if (testing) "Testing..." else "Test TCP Handshake")
        }
        Spacer(Modifier.height(10.dp))
        result?.let { r ->
            FlatCard(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        text = if (r.reachable) "OPEN (${r.host}:${r.port})" else "CLOSED / UNREACHABLE (${r.host}:${r.port})",
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.SemiBold,
                        color = if (r.reachable) palette.sageAccent else palette.riskChipText
                    )
                    Text(r.detail, fontSize = 12.sp, color = palette.textPrimary)
                    r.latencyMs?.let {
                        Text(String.format(Locale.US, "RTT: %.1f ms", it), fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = palette.ochreAccent)
                    }
                    r.banner?.let {
                        Text("Banner: $it", fontFamily = FontFamily.Monospace, fontSize = 11.sp, color = palette.textSecondary)
                    }
                }
            }
        }
    }
}

@Composable
fun DnsBenchmarkToolScreen(viewModel: ToolsViewModel, onBack: () -> Unit) {
    val palette = LocalNetLensPalette.current
    var domain by remember { mutableStateOf("cloudflare.com") }
    val results by viewModel.dnsBenchmarkResults.collectAsStateWithLifecycle()
    val running by viewModel.dnsBenchmarkRunning.collectAsStateWithLifecycle()

    ToolScaffold("DNS Resolver Benchmark", onBack) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(value = domain, onValueChange = { domain = it }, label = { Text("Test Domain") }, singleLine = true, modifier = Modifier.weight(1f))
            Button(
                onClick = { viewModel.runDnsBenchmark(domain.trim()) },
                enabled = !running,
                colors = ButtonDefaults.buttonColors(containerColor = palette.sageAccent)
            ) { Text(if (running) "Running" else "Benchmark") }
        }
        Spacer(Modifier.height(10.dp))
        LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            items(results) { item ->
                FlatCard(modifier = Modifier.fillMaxWidth()) {
                    Row(Modifier.padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(item.providerName, fontWeight = FontWeight.SemiBold, color = palette.textPrimary)
                            Text("${item.resolverIp}${item.resolvedIp?.let { " -> $it" }.orEmpty()}", fontFamily = FontFamily.Monospace, fontSize = 11.sp, color = palette.textSecondary)
                        }
                        Text(
                            text = item.latencyMs?.let { String.format(Locale.US, "%.1f ms", it) } ?: "Timeout",
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.SemiBold,
                            color = if (item.success) palette.sageAccent else palette.errorCritical
                        )
                    }
                }
            }
        }
    }
}

@Composable
fun PublicIpToolScreen(viewModel: ToolsViewModel, onBack: () -> Unit) {
    val palette = LocalNetLensPalette.current
    val info by viewModel.publicIpInfo.collectAsStateWithLifecycle()
    val loading by viewModel.publicIpLoading.collectAsStateWithLifecycle()
    LaunchedEffect(Unit) { if (info == null) viewModel.refreshPublicIp() }

    ToolScaffold("Public IP & IPv6 Reachability", onBack) {
        Button(
            onClick = { viewModel.refreshPublicIp() },
            enabled = !loading,
            colors = ButtonDefaults.buttonColors(containerColor = palette.sageAccent),
            modifier = Modifier.fillMaxWidth()
        ) {
            Text(if (loading) "Querying..." else "Refresh Public IP Info")
        }
        Spacer(Modifier.height(10.dp))
        info?.let { p ->
            FlatCard(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (p.error != null) {
                        Text(p.error, color = palette.errorCritical, fontSize = 12.sp)
                    }
                    Text("Public IPv4: ${p.ipv4 ?: "Unavailable"}", fontFamily = FontFamily.Monospace, fontWeight = FontWeight.SemiBold, color = palette.sageAccent)
                    Text("IPv6 Reachable: ${if (p.ipv6Reachable) "Yes" else "No / IPv4-only"}", fontFamily = FontFamily.Monospace, color = if (p.ipv6Reachable) palette.sageAccent else palette.ochreAccent)
                    p.isp?.let { Text("ISP: $it", color = palette.textPrimary, fontSize = 13.sp) }
                    p.asn?.let { Text("ASN: $it", fontFamily = FontFamily.Monospace, color = palette.textSecondary, fontSize = 12.sp) }
                    if (p.city != null || p.country != null) {
                        Text("Approx. Region: ${listOfNotNull(p.city, p.country).joinToString(", ")}", color = palette.textSecondary, fontSize = 12.sp)
                    }
                }
            }
        }
    }
}

@Composable
fun InterfacesArpToolScreen(viewModel: ToolsViewModel, onBack: () -> Unit) {
    val palette = LocalNetLensPalette.current
    val interfaces by viewModel.networkInterfaces.collectAsStateWithLifecycle()
    val arpEntries by viewModel.arpEntries.collectAsStateWithLifecycle()
    val proxy by viewModel.proxySummary.collectAsStateWithLifecycle()
    LaunchedEffect(Unit) { viewModel.refreshInterfacesAndArp() }

    ToolScaffold("Interfaces, VPN, Proxy & ARP", onBack) {
        Button(
            onClick = { viewModel.refreshInterfacesAndArp() },
            colors = ButtonDefaults.buttonColors(containerColor = palette.sageAccent),
            modifier = Modifier.fillMaxWidth()
        ) { Text("Refresh Interfaces & ARP") }
        Spacer(Modifier.height(10.dp))
        LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            item {
                FlatCard(modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("HTTP Proxy", fontSize = 12.sp, color = palette.textSecondary)
                        Text(proxy, fontFamily = FontFamily.Monospace, fontSize = 13.sp, color = palette.ochreAccent)
                    }
                }
            }
            item {
                Text("Network Interfaces (${interfaces.size})", fontSize = 13.sp, fontWeight = FontWeight.Medium, color = palette.textSecondary)
            }
            items(interfaces) { nif ->
                FlatCard(modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(nif.name, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.SemiBold, color = palette.textPrimary, modifier = Modifier.weight(1f))
                            Text(
                                text = buildString {
                                    append(if (nif.isUp) "UP" else "DOWN")
                                    if (nif.isVpn) append(" • VPN")
                                    append(" • MTU ${nif.mtu}")
                                },
                                fontFamily = FontFamily.Monospace,
                                fontSize = 11.sp,
                                color = if (nif.isVpn) palette.ochreAccent else if (nif.isUp) palette.sageAccent else palette.textSecondary
                            )
                        }
                        if (nif.ipv4Addresses.isNotEmpty()) {
                            Text("IPv4: ${nif.ipv4Addresses.joinToString(", ")}", fontFamily = FontFamily.Monospace, fontSize = 11.sp, color = palette.textPrimary)
                        }
                        if (nif.ipv6Addresses.isNotEmpty()) {
                            Text("IPv6: ${nif.ipv6Addresses.take(2).joinToString(", ")}", fontFamily = FontFamily.Monospace, fontSize = 10.sp, color = palette.textSecondary)
                        }
                    }
                }
            }
            item {
                Text("ARP Neighbor Table (${arpEntries.size})", fontSize = 13.sp, fontWeight = FontWeight.Medium, color = palette.textSecondary)
            }
            if (arpEntries.isEmpty()) {
                item {
                    FlatCard(modifier = Modifier.fillMaxWidth()) {
                        Text("ARP table unavailable in Stock Android mode (requires Root or older Android builds).", fontSize = 12.sp, color = palette.textSecondary, modifier = Modifier.padding(14.dp))
                    }
                }
            } else {
                items(arpEntries.entries.toList()) { (ip, mac) ->
                    FlatCard(modifier = Modifier.fillMaxWidth()) {
                        Row(Modifier.padding(12.dp)) {
                            Text(ip, fontFamily = FontFamily.Monospace, color = palette.textPrimary, modifier = Modifier.weight(1f))
                            Text(mac, fontFamily = FontFamily.Monospace, color = palette.ochreAccent)
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun ServiceBrowserToolScreen(viewModel: ToolsViewModel, onBack: () -> Unit) {
    val palette = LocalNetLensPalette.current
    val services by viewModel.discoveredServices.collectAsStateWithLifecycle()
    val scanning by viewModel.servicesScanning.collectAsStateWithLifecycle()

    LaunchedEffect(Unit) {
        if (services.isEmpty() && !scanning) viewModel.scanLocalServices()
    }

    ToolScaffold("Local Service Browser (mDNS / UPnP)", onBack) {
        Button(
            onClick = { if (scanning) viewModel.stopActiveTool() else viewModel.scanLocalServices() },
            colors = ButtonDefaults.buttonColors(containerColor = palette.sageAccent),
            modifier = Modifier.fillMaxWidth()
        ) {
            Text(if (scanning) "Stop Discovery" else "Discover Local Services")
        }
        Spacer(Modifier.height(10.dp))
        LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            if (services.isEmpty() && !scanning) {
                item {
                    FlatCard(modifier = Modifier.fillMaxWidth()) {
                        Text("No mDNS or UPnP services discovered yet on this LAN.", fontSize = 12.sp, color = palette.textSecondary, modifier = Modifier.padding(16.dp))
                    }
                }
            }
            items(services) { srv ->
                FlatCard(modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(srv.serviceName, fontWeight = FontWeight.SemiBold, color = palette.textPrimary, modifier = Modifier.weight(1f))
                            Surface(shape = RoundedCornerShape(6.dp), color = palette.portChipBg) {
                                Text(srv.protocol, fontFamily = FontFamily.Monospace, fontSize = 10.sp, color = palette.sageAccent, modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp))
                            }
                        }
                        Text("${srv.hostIp}:${srv.port}  •  ${srv.serviceType}", fontFamily = FontFamily.Monospace, fontSize = 11.sp, color = palette.ochreAccent)
                        if (srv.details.isNotBlank()) {
                            Text(srv.details, fontSize = 11.sp, color = palette.textSecondary)
                        }
                    }
                }
            }
        }
    }
}
