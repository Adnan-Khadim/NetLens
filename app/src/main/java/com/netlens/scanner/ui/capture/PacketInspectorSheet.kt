package com.netlens.scanner.ui.capture

import android.content.ClipData
import android.content.ClipboardManager
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.ExpandLess
import androidx.compose.material.icons.outlined.ExpandMore
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Star
import androidx.compose.material.icons.outlined.StarOutline
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.TabRowDefaults
import androidx.compose.material3.TabRowDefaults.tabIndicatorOffset
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.netlens.scanner.core.capture.model.DissectedPacket
import com.netlens.scanner.core.capture.model.HeaderNode
import com.netlens.scanner.core.capture.model.PacketDirection
import com.netlens.scanner.core.capture.model.StreamChunk
import com.netlens.scanner.ui.components.FlatCard
import com.netlens.scanner.ui.theme.LocalNetLensPalette
import com.netlens.scanner.ui.theme.protocolPillColors
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PacketInspectorSheet(
    packet: DissectedPacket,
    streamChunks: List<StreamChunk>,
    isBookmarked: Boolean = false,
    note: String = "",
    plainEnglishSummary: String = "",
    onToggleBookmark: () -> Unit = {},
    onSaveNote: (String) -> Unit = {},
    onCopyQaSummary: (() -> String)? = null,
    onDismiss: () -> Unit,
    onPortScan: (String) -> Unit,
    onPing: (String) -> Unit,
    onWhois: (String) -> Unit,
    onFilterIp: (String) -> Unit
) {
    val palette = LocalNetLensPalette.current
    val context = LocalContext.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val isDark = palette.background.red < 0.2f

    var selectedTab by remember(packet.summary.id) { mutableIntStateOf(0) }
    var highlightRange by remember(packet.summary.id) { mutableStateOf<IntRange?>(null) }
    var copiedQa by remember(packet.summary.id) { mutableStateOf(false) }

    val targetIp = remember(packet.summary.id) {
        if (packet.summary.dstIp.startsWith("10.215.173.") || packet.summary.dstIp == "0.0.0.0") {
            packet.summary.srcIp
        } else {
            packet.summary.dstIp
        }
    }
    val timeText = remember(packet.summary.timestampMicros) {
        SimpleDateFormat("HH:mm:ss.SSS", Locale.US).format(Date(packet.summary.timestampMicros / 1000L))
    }
    val (pillBg, pillFg) = protocolPillColors(
        protocol = packet.summary.appProtocol,
        isDark = isDark,
        isError = packet.summary.tcpFlags?.isError == true
    )

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = palette.surfaceCard,
        contentColor = palette.textPrimary
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .fillMaxHeight(0.90f)
        ) {
            // Header
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            text = "Packet #${packet.summary.id}",
                            fontFamily = FontFamily.Monospace,
                            fontSize = 15.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = palette.textPrimary
                        )
                        Surface(shape = RoundedCornerShape(6.dp), color = pillBg) {
                            Text(
                                text = packet.summary.appProtocol.label,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = pillFg,
                                modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp)
                            )
                        }
                        if (packet.summary.tlsVersion != null) {
                            Surface(shape = RoundedCornerShape(6.dp), color = palette.portChipBg) {
                                Text(
                                    text = packet.summary.tlsVersion,
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 10.sp,
                                    color = palette.portChipText,
                                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                                )
                            }
                        }
                    }
                    Text(
                        text = "${packet.summary.lengthBytes} B • ${packet.summary.interfaceLabel} • $timeText",
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        color = palette.textSecondary
                    )
                    Text(
                        text = packet.summary.infoSummary,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 12.sp,
                        color = palette.ochreAccent,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                IconButton(onClick = onToggleBookmark) {
                    Icon(
                        imageVector = if (isBookmarked) Icons.Outlined.Star else Icons.Outlined.StarOutline,
                        contentDescription = if (isBookmarked) "Remove Bookmark" else "Bookmark Packet",
                        tint = if (isBookmarked) palette.ochreAccent else palette.textSecondary
                    )
                }
                IconButton(onClick = onDismiss) {
                    Icon(Icons.Outlined.Close, contentDescription = "Close", tint = palette.textSecondary)
                }
            }

            // Pivot Actions Row
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState())
                    .padding(horizontal = 16.dp, vertical = 8.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                if (onCopyQaSummary != null) {
                    Surface(
                        modifier = Modifier.clickable {
                            val qa = onCopyQaSummary()
                            val cm = context.getSystemService(ClipboardManager::class.java)
                            cm?.setPrimaryClip(ClipData.newPlainText("NetLens QA Summary", qa))
                            copiedQa = true
                        },
                        shape = RoundedCornerShape(8.dp),
                        color = palette.sageContainer,
                        border = BorderStroke(1.dp, palette.sageAccent.copy(alpha = 0.45f))
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(5.dp)
                        ) {
                            Icon(Icons.Outlined.ContentCopy, contentDescription = null, tint = palette.sageAccent, modifier = Modifier.size(13.dp))
                            Text(
                                text = if (copiedQa) "Copied QA!" else "Copy QA Summary",
                                fontSize = 11.sp,
                                fontWeight = FontWeight.Medium,
                                color = palette.textPrimary
                            )
                        }
                    }
                }
                PivotActionChip("Port Scan $targetIp") {
                    onDismiss()
                    onPortScan(targetIp)
                }
                PivotActionChip("Ping") {
                    onDismiss()
                    onPing(targetIp)
                }
                PivotActionChip("WHOIS") {
                    onDismiss()
                    onWhois(targetIp)
                }
                PivotActionChip("Filter This IP") {
                    onFilterIp(targetIp)
                    onDismiss()
                }
            }

            // Inner 3 Tabs
            val tabs = listOf("Headers", "Hex", "Stream")
            TabRow(
                selectedTabIndex = selectedTab,
                containerColor = palette.surfaceCard,
                contentColor = palette.sageAccent,
                indicator = { tabPositions ->
                    TabRowDefaults.SecondaryIndicator(
                        modifier = Modifier.tabIndicatorOffset(tabPositions[selectedTab]),
                        color = palette.sageAccent
                    )
                },
                divider = { HorizontalDivider(color = palette.borderHairline) }
            ) {
                tabs.forEachIndexed { idx, label ->
                    Tab(
                        selected = selectedTab == idx,
                        onClick = { selectedTab = idx },
                        text = {
                            Text(
                                text = label,
                                fontSize = 13.sp,
                                fontWeight = if (selectedTab == idx) FontWeight.SemiBold else FontWeight.Normal,
                                color = if (selectedTab == idx) palette.textPrimary else palette.textSecondary
                            )
                        }
                    )
                }
            }

            when (selectedTab) {
                0 -> HeadersTreeTab(
                    packet = packet,
                    plainEnglishSummary = plainEnglishSummary,
                    isBookmarked = isBookmarked,
                    note = note,
                    onSaveNote = onSaveNote,
                    selectedRange = highlightRange,
                    onSelectRange = { range -> highlightRange = range },
                    onJumpToHex = { range ->
                        highlightRange = range
                        selectedTab = 1
                    }
                )
                1 -> HexDumpTab(
                    rawBytes = packet.rawBytes,
                    highlightRange = highlightRange
                )
                2 -> StreamViewTab(
                    chunks = streamChunks,
                    fallbackBytes = packet.rawBytes,
                    fallbackDirection = packet.summary.direction
                )
            }
        }
    }
}

@Composable
private fun PivotActionChip(label: String, onClick: () -> Unit) {
    val palette = LocalNetLensPalette.current
    Surface(
        modifier = Modifier.clickable(onClick = onClick),
        shape = RoundedCornerShape(8.dp),
        color = palette.background,
        border = BorderStroke(1.dp, palette.borderHairline)
    ) {
        Text(
            text = label,
            fontSize = 11.sp,
            fontWeight = FontWeight.Medium,
            color = palette.sageAccent,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)
        )
    }
}

@Composable
private fun HeadersTreeTab(
    packet: DissectedPacket,
    plainEnglishSummary: String,
    isBookmarked: Boolean,
    note: String,
    onSaveNote: (String) -> Unit,
    selectedRange: IntRange?,
    onSelectRange: (IntRange) -> Unit,
    onJumpToHex: (IntRange) -> Unit
) {
    val palette = LocalNetLensPalette.current
    val layers = packet.layers
    val s = packet.summary
    val expanded = remember(layers) {
        mutableStateMapOf<Int, Boolean>().apply {
            layers.indices.forEach { put(it, it > 0) }
        }
    }

    val dirLabel = when (s.direction) {
        PacketDirection.OUTBOUND -> "↑ Outgoing (Device -> Server)"
        PacketDirection.INBOUND -> "↓ Incoming (Server -> Device)"
        PacketDirection.LOCAL -> "↔ Local Frame"
    }
    val serverIp = if (s.direction == PacketDirection.INBOUND) s.srcIp else s.dstIp
    val serverPort = if (s.direction == PacketDirection.INBOUND) s.srcPort else s.dstPort
    val clientIp = if (s.direction == PacketDirection.INBOUND) s.dstIp else s.srcIp
    val clientPort = if (s.direction == PacketDirection.INBOUND) s.dstPort else s.srcPort
    val timingParts = listOfNotNull(
        s.dnsLatencyMs?.let { "DNS ${it}ms" },
        s.tcpRttMs?.let { "TCP RTT ${it}ms" },
        s.deltaFromPrevFlowPacketMs?.let { "Flow Δ ${it}ms" }
    )

    LazyColumn(
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        // Plain-English Traffic & Timing Card
        item(key = "overview_card") {
            FlatCard(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(
                            text = dirLabel,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = if (s.direction == PacketDirection.OUTBOUND) palette.sageAccent else palette.ochreAccent
                        )
                        s.serviceLabel?.let { svc ->
                            Text("• $svc", fontSize = 11.sp, color = palette.textPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                    }
                    if (plainEnglishSummary.isNotBlank()) {
                        Text(plainEnglishSummary, fontSize = 12.sp, color = palette.textPrimary)
                    }
                    Text(
                        text = buildString {
                            append("Server IP: $serverIp")
                            if (serverPort > 0) append(":$serverPort")
                            if (!s.dstHostOrSni.isNullOrBlank()) append(" (${s.dstHostOrSni})")
                            append("  •  Client: $clientIp")
                            if (clientPort > 0) append(":$clientPort")
                        },
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        color = palette.textSecondary
                    )
                    if (timingParts.isNotEmpty() || s.ja3Hash != null || s.tlsAlpn != null) {
                        Text(
                            text = buildList {
                                addAll(timingParts)
                                s.tlsAlpn?.let { add("ALPN: $it") }
                                s.ja3Hash?.let { add("JA3: ${it.take(12)}…") }
                            }.joinToString(" • "),
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp,
                            color = palette.ochreAccent
                        )
                    }
                    if (isBookmarked) {
                        var draftNote by remember(s.id, note) { mutableStateOf(note) }
                        OutlinedTextField(
                            value = draftNote,
                            onValueChange = {
                                draftNote = it
                                onSaveNote(it)
                            },
                            label = { Text("Bookmark Note") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                }
            }
        }

        if (layers.isEmpty()) {
            item {
                Box(modifier = Modifier.fillMaxWidth().padding(24.dp), contentAlignment = Alignment.Center) {
                    Text("No dissected protocol layers available.", color = palette.textSecondary, fontSize = 13.sp)
                }
            }
        } else {
            layers.forEachIndexed { idx, layer ->
                item(key = "layer_$idx") {
                    val isOpen = expanded[idx] ?: false
                    FlatCard(modifier = Modifier.fillMaxWidth()) {
                        Column(modifier = Modifier.padding(12.dp)) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable { expanded[idx] = !isOpen },
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Icon(
                                    imageVector = if (isOpen) Icons.Outlined.ExpandLess else Icons.Outlined.ExpandMore,
                                    contentDescription = null,
                                    tint = palette.textSecondary,
                                    modifier = Modifier.size(18.dp)
                                )
                                Spacer(Modifier.width(6.dp))
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = layer.title,
                                        fontSize = 13.sp,
                                        fontWeight = FontWeight.SemiBold,
                                        color = palette.textPrimary
                                    )
                                    Text(
                                        text = layer.value,
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 11.sp,
                                        color = palette.ochreAccent,
                                        maxLines = 2,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                                if (layer.byteLength > 0) {
                                    Text(
                                        text = "Hex",
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 10.sp,
                                        color = palette.sageAccent,
                                        modifier = Modifier
                                            .clickable {
                                                onJumpToHex(layer.byteStart until (layer.byteStart + layer.byteLength))
                                            }
                                            .padding(horizontal = 6.dp, vertical = 4.dp)
                                    )
                                }
                            }

                            if (isOpen && layer.children.isNotEmpty()) {
                                Spacer(Modifier.height(8.dp))
                                HorizontalDivider(color = palette.borderHairline)
                                Spacer(Modifier.height(6.dp))
                                layer.children.forEach { child ->
                                    val childRange = if (child.byteLength > 0) {
                                        child.byteStart until (child.byteStart + child.byteLength)
                                    } else null
                                    val isHighlighted = childRange != null && childRange == selectedRange
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .background(
                                                if (isHighlighted) palette.sageContainer else Color.Transparent,
                                                RoundedCornerShape(4.dp)
                                            )
                                            .clickable(enabled = childRange != null) {
                                                if (childRange != null) onSelectRange(childRange)
                                            }
                                            .padding(horizontal = 6.dp, vertical = 4.dp),
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Text(
                                            text = child.title,
                                            fontSize = 11.sp,
                                            color = palette.textSecondary,
                                            modifier = Modifier.weight(0.44f)
                                        )
                                        Text(
                                            text = child.value,
                                            fontFamily = FontFamily.Monospace,
                                            fontSize = 11.sp,
                                            color = palette.textPrimary,
                                            modifier = Modifier.weight(0.56f)
                                        )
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
private fun HexDumpTab(
    rawBytes: ByteArray,
    highlightRange: IntRange?
) {
    val palette = LocalNetLensPalette.current
    if (rawBytes.isEmpty()) {
        Box(modifier = Modifier.fillMaxWidth().padding(24.dp), contentAlignment = Alignment.Center) {
            Text("Raw packet bytes unavailable on disk.", color = palette.textSecondary, fontSize = 13.sp)
        }
        return
    }

    val rowCount = (rawBytes.size + 7) / 8
    LazyColumn(
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        if (highlightRange != null) {
            item {
                Text(
                    text = "Highlighted span: bytes ${highlightRange.first}..${highlightRange.last} (${highlightRange.last - highlightRange.first + 1} B)",
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.sp,
                    color = palette.sageAccent,
                    modifier = Modifier.padding(bottom = 6.dp)
                )
            }
        }
        items(rowCount) { rowIdx ->
            val base = rowIdx * 8
            val rowEnd = (base + 8).coerceAtMost(rawBytes.size)
            val annotated = buildAnnotatedString {
                withStyle(SpanStyle(color = palette.textSecondary)) {
                    append(base.toString(16).padStart(4, '0'))
                    append("  ")
                }
                for (i in base until base + 8) {
                    if (i < rowEnd) {
                        val b = rawBytes[i].toInt() and 0xFF
                        val inRange = highlightRange != null && i in highlightRange
                        withStyle(
                            SpanStyle(
                                color = palette.textPrimary,
                                background = if (inRange) palette.sageContainer else Color.Transparent,
                                fontWeight = if (inRange) FontWeight.Bold else FontWeight.Normal
                            )
                        ) {
                            append(b.toString(16).padStart(2, '0'))
                        }
                        append(" ")
                    } else {
                        append("   ")
                    }
                }
                append(" ")
                for (i in base until rowEnd) {
                    val c = rawBytes[i].toInt() and 0xFF
                    val ch = if (c in 32..126) c.toChar() else '.'
                    val inRange = highlightRange != null && i in highlightRange
                    withStyle(
                        SpanStyle(
                            color = if (inRange) palette.ochreAccent else palette.textSecondary,
                            background = if (inRange) palette.sageContainer else Color.Transparent
                        )
                    ) {
                        append(ch)
                    }
                }
            }
            Text(
                text = annotated,
                fontFamily = FontFamily.Monospace,
                fontSize = 12.sp,
                lineHeight = 18.sp
            )
        }
    }
}

@Composable
private fun StreamViewTab(
    chunks: List<StreamChunk>,
    fallbackBytes: ByteArray,
    fallbackDirection: PacketDirection
) {
    val palette = LocalNetLensPalette.current
    val effectiveChunks = remember(chunks, fallbackBytes) {
        if (chunks.isNotEmpty()) chunks
        else if (fallbackBytes.isNotEmpty()) {
            listOf(
                StreamChunk(
                    packetId = 0L,
                    timestampMicros = 0L,
                    direction = fallbackDirection,
                    bytes = fallbackBytes,
                    isLikelyEncrypted = isMostlyBinary(fallbackBytes)
                )
            )
        } else emptyList()
    }

    if (effectiveChunks.isEmpty()) {
        Box(modifier = Modifier.fillMaxWidth().padding(24.dp), contentAlignment = Alignment.Center) {
            Text("No application stream payload recorded for this flow.", color = palette.textSecondary, fontSize = 13.sp)
        }
        return
    }

    LazyColumn(
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        items(effectiveChunks, key = { "${it.packetId}_${it.bytes.size}" }) { chunk ->
            val isOutbound = chunk.direction == PacketDirection.OUTBOUND
            val accent = if (isOutbound) palette.sageAccent else palette.ochreAccent
            val binary = chunk.isLikelyEncrypted || isMostlyBinary(chunk.bytes)
            FlatCard(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            text = if (isOutbound) "OUTBOUND" else "INBOUND",
                            fontFamily = FontFamily.Monospace,
                            fontSize = 10.sp,
                            fontWeight = FontWeight.Bold,
                            color = accent
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = "${chunk.bytes.size} bytes",
                            fontFamily = FontFamily.Monospace,
                            fontSize = 10.sp,
                            color = palette.textSecondary
                        )
                        if (binary) {
                            Spacer(Modifier.weight(1f))
                            Icon(Icons.Outlined.Lock, contentDescription = null, tint = palette.textSecondary, modifier = Modifier.size(13.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("Encrypted / Binary", fontSize = 10.sp, color = palette.textSecondary)
                        }
                    }
                    val previewText = if (binary) {
                        "Encrypted TLS / binary payload (${chunk.bytes.size} B) — open Hex tab to inspect raw bytes."
                    } else {
                        chunk.bytes.take(2048).toByteArray().toString(Charsets.UTF_8)
                    }
                    Text(
                        text = previewText,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        color = if (binary) palette.textSecondary else palette.textPrimary
                    )
                }
            }
        }
    }
}

private fun isMostlyBinary(bytes: ByteArray): Boolean {
    if (bytes.isEmpty()) return false
    var nonPrintable = 0
    val sampleSize = bytes.size.coerceAtMost(128)
    for (i in 0 until sampleSize) {
        val c = bytes[i].toInt() and 0xFF
        if (c !in 32..126 && c != 10 && c != 13 && c != 9) {
            nonPrintable++
        }
    }
    return nonPrintable > sampleSize / 4
}
