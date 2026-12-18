package com.netlens.scanner.ui.capture

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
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
import androidx.compose.material.icons.outlined.Bookmarks
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.FolderOpen
import androidx.compose.material.icons.outlined.SaveAlt
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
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
import com.netlens.scanner.core.database.SavedAnalysisEntity
import com.netlens.scanner.ui.components.FlatCard
import com.netlens.scanner.ui.theme.LocalNetLensPalette
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun SaveAnalysisDialog(
    defaultTitle: String,
    onDismiss: () -> Unit,
    onConfirm: (title: String, notes: String) -> Unit
) {
    var title by remember(defaultTitle) { mutableStateOf(defaultTitle) }
    var notes by remember { mutableStateOf("") }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Save Analysis") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedTextField(
                    value = title,
                    onValueChange = { title = it },
                    label = { Text("Analysis Title") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = notes,
                    onValueChange = { notes = it },
                    label = { Text("Notes (optional)") },
                    minLines = 2,
                    maxLines = 4,
                    modifier = Modifier.fillMaxWidth()
                )
            }
        },
        confirmButton = {
            TextButton(
                onClick = {
                    onConfirm(title, notes)
                    onDismiss()
                }
            ) {
                Text("Save")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel")
            }
        }
    )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SavedAnalysesScreen(
    viewModel: CaptureViewModel,
    onOpenPcapViewer: () -> Unit,
    onBack: () -> Unit
) {
    val palette = LocalNetLensPalette.current
    val analyses by viewModel.savedAnalyses.collectAsStateWithLifecycle()
    val ui by viewModel.uiState.collectAsStateWithLifecycle()
    var selectedAnalysis by remember { mutableStateOf<SavedAnalysisEntity?>(null) }
    var pendingExport by remember { mutableStateOf<SavedAnalysisEntity?>(null) }

    val exportReportLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("text/markdown")
    ) { uri ->
        val target = pendingExport
        pendingExport = null
        if (uri != null && target != null) {
            viewModel.exportAnalysisToUri(target, uri)
        }
    }

    val fmt = remember { SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US) }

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
                    text = "Saved Analyses (${analyses.size})",
                    fontSize = 18.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = palette.textPrimary
                )
                Text(
                    text = "Capture, PCAP & security audit snapshots",
                    fontSize = 11.sp,
                    color = palette.textSecondary
                )
            }
        }

        if (!ui.statusMessage.isNullOrBlank()) {
            Spacer(Modifier.height(6.dp))
            FlatCard(modifier = Modifier.fillMaxWidth()) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(ui.statusMessage!!, fontSize = 12.sp, color = palette.sageAccent, modifier = Modifier.weight(1f))
                    IconButton(onClick = { viewModel.clearStatusMessage() }, modifier = Modifier.size(24.dp)) {
                        Icon(Icons.Outlined.Close, contentDescription = "Dismiss", modifier = Modifier.size(14.dp))
                    }
                }
            }
        }

        Spacer(Modifier.height(10.dp))

        if (analyses.isEmpty()) {
            Box(modifier = Modifier.weight(1f).fillMaxWidth(), contentAlignment = Alignment.Center) {
                FlatCard(modifier = Modifier.padding(16.dp)) {
                    Column(
                        modifier = Modifier.padding(24.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Icon(Icons.Outlined.Bookmarks, contentDescription = null, tint = palette.sageAccent, modifier = Modifier.size(30.dp))
                        Text("No Saved Analyses Yet", fontSize = 15.sp, fontWeight = FontWeight.SemiBold, color = palette.textPrimary)
                        Text(
                            text = "Tap the Save Analysis button inside Live Capture, PCAP File Viewer, or Security Center to store a full report locally.",
                            fontSize = 12.sp,
                            color = palette.textSecondary
                        )
                    }
                }
            }
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                items(analyses, key = { it.id }) { item ->
                    val badgeLabel = when (item.sourceType) {
                        "LIVE_CAPTURE" -> "LIVE CAPTURE"
                        "OFFLINE_PCAP" -> "OFFLINE PCAP"
                        "SECURITY_AUDIT" -> "SECURITY AUDIT"
                        else -> item.sourceType
                    }
                    FlatCard(
                        modifier = Modifier.fillMaxWidth(),
                        onClick = { selectedAnalysis = item }
                    ) {
                        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(
                                    text = item.title,
                                    fontSize = 15.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    color = palette.textPrimary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f)
                                )
                                Spacer(Modifier.width(8.dp))
                                Surface(
                                    shape = RoundedCornerShape(6.dp),
                                    color = palette.sageContainer,
                                    border = BorderStroke(1.dp, palette.sageAccent.copy(alpha = 0.3f))
                                ) {
                                    Text(
                                        text = badgeLabel,
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 9.sp,
                                        fontWeight = FontWeight.SemiBold,
                                        color = palette.sageAccent,
                                        modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                                    )
                                }
                            }
                            Text(
                                text = "${item.networkSsid} • ${fmt.format(Date(item.createdAt))}",
                                fontSize = 11.sp,
                                color = palette.textSecondary
                            )
                            Text(
                                text = "${item.totalPackets} pkts • ${formatByteCount(item.totalBytes)} • ${item.flowCount} flows • ${item.riskCount} risks",
                                fontFamily = FontFamily.Monospace,
                                fontSize = 11.sp,
                                color = if (item.riskCount > 0) palette.riskChipText else palette.ochreAccent
                            )
                            if (item.notes.isNotBlank()) {
                                Text(
                                    text = item.notes,
                                    fontSize = 12.sp,
                                    color = palette.textPrimary,
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    selectedAnalysis?.let { analysis ->
        val protocols = remember(analysis.id) { parseProtoMap(analysis.protocolBreakdownJson) }
        val findings = remember(analysis.id) { parseFindingRows(analysis.findingsSummaryJson) }
        val hasLinkedPcap = remember(analysis.id) {
            !analysis.pcapFilePath.isNullOrBlank() && File(analysis.pcapFilePath).exists()
        }

        ModalBottomSheet(
            onDismissRequest = { selectedAnalysis = null },
            containerColor = palette.surfaceCard,
            contentColor = palette.textPrimary
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .fillMaxHeight(0.84f)
                    .padding(horizontal = 16.dp)
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(analysis.title, fontSize = 17.sp, fontWeight = FontWeight.SemiBold, color = palette.textPrimary)
                        Text(
                            text = "${analysis.sourceType} • ${analysis.networkSsid} • ${fmt.format(Date(analysis.createdAt))}",
                            fontSize = 11.sp,
                            color = palette.textSecondary
                        )
                    }
                    IconButton(onClick = { selectedAnalysis = null }) {
                        Icon(Icons.Outlined.Close, contentDescription = "Close", tint = palette.textSecondary)
                    }
                }

                Spacer(Modifier.height(10.dp))

                // Action buttons
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    Button(
                        onClick = {
                            pendingExport = analysis
                            val safeName = analysis.title.replace(Regex("[^A-Za-z0-9._-]"), "_").take(32)
                            exportReportLauncher.launch("${safeName.ifBlank { "netlens_analysis" }}.md")
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = palette.sageAccent),
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(Icons.Outlined.SaveAlt, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Save .md", fontSize = 12.sp)
                    }
                    OutlinedButton(
                        onClick = { viewModel.shareAnalysis(analysis) },
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(Icons.Outlined.Share, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Share", fontSize = 12.sp)
                    }
                    IconButton(
                        onClick = {
                            viewModel.deleteSavedAnalysis(analysis)
                            selectedAnalysis = null
                        }
                    ) {
                        Icon(Icons.Outlined.DeleteOutline, contentDescription = "Delete", tint = palette.errorCritical)
                    }
                }

                if (hasLinkedPcap) {
                    Spacer(Modifier.height(6.dp))
                    OutlinedButton(
                        onClick = {
                            if (viewModel.openSavedAnalysisPcap(analysis)) {
                                selectedAnalysis = null
                                onOpenPcapViewer()
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Outlined.FolderOpen, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Open Linked PCAP in Viewer", fontSize = 12.sp)
                    }
                }

                Spacer(Modifier.height(10.dp))
                HorizontalDivider(color = palette.borderHairline)

                LazyColumn(
                    contentPadding = PaddingValues(vertical = 12.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    item {
                        FlatCard(modifier = Modifier.fillMaxWidth()) {
                            Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text("Metrics", fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = palette.textPrimary)
                                Text(
                                    text = "Packets: ${analysis.totalPackets}  •  Bytes: ${formatByteCount(analysis.totalBytes)}  •  Flows: ${analysis.flowCount}  •  Risks: ${analysis.riskCount}",
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 11.sp,
                                    color = palette.ochreAccent
                                )
                                if (analysis.notes.isNotBlank()) {
                                    Spacer(Modifier.height(4.dp))
                                    Text("Notes: ${analysis.notes}", fontSize = 12.sp, color = palette.textSecondary)
                                }
                            }
                        }
                    }

                    if (protocols.isNotEmpty()) {
                        item {
                            FlatCard(modifier = Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    Text("Protocol Breakdown", fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = palette.textPrimary)
                                    protocols.forEach { (proto, count) ->
                                        Row(Modifier.fillMaxWidth()) {
                                            Text(proto, fontFamily = FontFamily.Monospace, fontSize = 11.sp, color = palette.textSecondary, modifier = Modifier.weight(1f))
                                            Text(count, fontFamily = FontFamily.Monospace, fontSize = 11.sp, color = palette.textPrimary)
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if (analysis.topAppsCsv.isNotBlank() || analysis.topDomainsCsv.isNotBlank()) {
                        item {
                            FlatCard(modifier = Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    if (analysis.topAppsCsv.isNotBlank()) {
                                        Text("Top Apps", fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = palette.textPrimary)
                                        Text(analysis.topAppsCsv, fontFamily = FontFamily.Monospace, fontSize = 11.sp, color = palette.textSecondary)
                                    }
                                    if (analysis.topDomainsCsv.isNotBlank()) {
                                        Text("Top Domains / SNI", fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = palette.textPrimary)
                                        Text(analysis.topDomainsCsv, fontFamily = FontFamily.Monospace, fontSize = 11.sp, color = palette.sageAccent)
                                    }
                                }
                            }
                        }
                    }

                    if (findings.isNotEmpty()) {
                        item {
                            Text("Findings (${findings.size})", fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = palette.textPrimary)
                        }
                        items(findings) { (sev, title, detail) ->
                            FlatCard(modifier = Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    Text("[$sev] $title", fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = palette.ochreAccent)
                                    if (detail.isNotBlank()) {
                                        Text(detail, fontSize = 11.sp, color = palette.textSecondary)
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

private fun parseProtoMap(json: String): List<Pair<String, String>> =
    runCatching {
        val obj = Json.decodeFromString<JsonObject>(json)
        obj.entries
            .map { it.key to it.value.jsonPrimitive.content }
            .sortedByDescending { it.second.toLongOrNull() ?: 0L }
    }.getOrDefault(emptyList())

private fun parseFindingRows(json: String): List<Triple<String, String, String>> =
    runCatching {
        val arr = Json.decodeFromString<JsonArray>(json)
        arr.mapNotNull { el ->
            val obj = el as? JsonObject ?: return@mapNotNull null
            Triple(
                obj["severity"]?.jsonPrimitive?.content ?: "INFO",
                obj["title"]?.jsonPrimitive?.content.orEmpty(),
                obj["explanation"]?.jsonPrimitive?.content.orEmpty()
            )
        }
    }.getOrDefault(emptyList())
