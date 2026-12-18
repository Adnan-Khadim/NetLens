package com.netlens.scanner.ui.topology

import android.graphics.Bitmap
import android.graphics.Canvas as AndroidCanvas
import android.graphics.Paint as AndroidPaint
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.KeyboardArrowRight
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.netlens.scanner.core.model.DeviceCategory
import com.netlens.scanner.core.model.DiscoveredDevice
import com.netlens.scanner.core.model.NetworkContext
import com.netlens.scanner.ui.capture.formatByteCount
import com.netlens.scanner.ui.components.FlatCard
import com.netlens.scanner.ui.components.HostListRow
import com.netlens.scanner.ui.components.PortChip
import com.netlens.scanner.ui.components.categoryIcon
import com.netlens.scanner.ui.dashboard.DashboardViewModel
import com.netlens.scanner.ui.theme.LocalNetLensPalette
import com.netlens.scanner.ui.theme.NetLensPalette
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin

private enum class TopologyViewMode(val label: String) {
    MAP("Map"),
    TREE("Tree")
}

private data class ClusterHitBox(
    val category: DeviceCategory,
    val rect: Rect
)

private data class DeviceHitBox(
    val device: DiscoveredDevice,
    val rect: Rect
)

@Composable
fun TopologyScreen(
    viewModel: DashboardViewModel,
    activeTalkerBytes: Map<String, Long> = emptyMap(),
    onOpenDevice: (Long) -> Unit
) {
    val palette = LocalNetLensPalette.current
    val devices by viewModel.devices.collectAsStateWithLifecycle()
    val net by viewModel.networkContext.collectAsStateWithLifecycle()

    var viewMode by remember { mutableStateOf(TopologyViewMode.MAP) }
    var searchQuery by remember { mutableStateOf("") }
    var activeFilter by remember { mutableStateOf("All") }
    var clusteredToggle by remember { mutableStateOf(true) }
    var focusedCluster by remember { mutableStateOf<DeviceCategory?>(null) }
    var selectedDevice by remember { mutableStateOf<DiscoveredDevice?>(null) }

    var scale by remember { mutableFloatStateOf(1f) }
    var panOffset by remember { mutableStateOf(Offset.Zero) }

    val filteredDevices = remember(devices, searchQuery, activeFilter) {
        devices.filter { d ->
            val matchesQuery = searchQuery.isBlank() ||
                d.ipAddress.contains(searchQuery, ignoreCase = true) ||
                d.displayName.contains(searchQuery, ignoreCase = true) ||
                d.deviceType.label.contains(searchQuery, ignoreCase = true)
            val matchesFilter = when (activeFilter) {
                "Online" -> d.isOnline
                "Risks" -> d.hasRisks
                "New" -> d.isNew
                else -> true
            }
            matchesQuery && matchesFilter
        }
    }

    val onlineCount = remember(devices) { devices.count { it.isOnline } }
    val riskCount = remember(devices) { devices.count { it.hasRisks } }

    // Use clustering automatically when >10 spoke devices exist and user hasn't disabled it
    val useClusteredMap = viewMode == TopologyViewMode.MAP &&
        focusedCluster == null &&
        clusteredToggle &&
        filteredDevices.size > 10

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(palette.background)
    ) {
        // Header
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(Modifier.weight(1f)) {
                Text(
                    text = "Network Topology",
                    fontSize = 20.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = palette.textPrimary
                )
                Text(
                    text = "${net.ssid} • $onlineCount online • $riskCount risks",
                    fontSize = 12.sp,
                    color = palette.textSecondary
                )
            }

            // Map / Tree mode toggle
            Row(
                modifier = Modifier
                    .clip(RoundedCornerShape(8.dp))
                    .background(palette.surfaceCard)
                    .padding(2.dp),
                horizontalArrangement = Arrangement.spacedBy(2.dp)
            ) {
                TopologyViewMode.entries.forEach { mode ->
                    val active = viewMode == mode
                    Surface(
                        modifier = Modifier.clickable { viewMode = mode },
                        shape = RoundedCornerShape(6.dp),
                        color = if (active) palette.sageContainer else Color.Transparent
                    ) {
                        Text(
                            text = mode.label,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Medium,
                            color = if (active) palette.textPrimary else palette.textSecondary,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp)
                        )
                    }
                }
            }

            Spacer(Modifier.width(4.dp))
            IconButton(
                onClick = {
                    val bmp = renderTopologyBitmap(net, filteredDevices, palette)
                    viewModel.shareTopologyBitmap(bmp)
                }
            ) {
                Icon(
                    imageVector = Icons.Outlined.Share,
                    contentDescription = "Export Topology PNG",
                    tint = palette.textPrimary
                )
            }
        }

        // Compact Search + Filter Row
        OutlinedTextField(
            value = searchQuery,
            onValueChange = { searchQuery = it },
            placeholder = { Text("Search IP, name, or category...", fontSize = 13.sp) },
            leadingIcon = { Icon(Icons.Outlined.Search, contentDescription = null, modifier = Modifier.size(18.dp)) },
            trailingIcon = {
                if (searchQuery.isNotBlank()) {
                    IconButton(onClick = { searchQuery = "" }) {
                        Icon(Icons.Outlined.Close, contentDescription = "Clear", modifier = Modifier.size(16.dp))
                    }
                }
            },
            singleLine = true,
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp)
        )

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 6.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            listOf("All", "Online", "Risks", "New").forEach { chip ->
                FilterChip(
                    selected = activeFilter == chip,
                    onClick = {
                        activeFilter = chip
                        focusedCluster = null
                    },
                    label = { Text(chip, fontSize = 12.sp) }
                )
            }
            if (viewMode == TopologyViewMode.MAP && filteredDevices.size > 10) {
                FilterChip(
                    selected = clusteredToggle,
                    onClick = {
                        clusteredToggle = !clusteredToggle
                        focusedCluster = null
                        scale = 1f
                        panOffset = Offset.Zero
                    },
                    label = { Text("Clustered", fontSize = 12.sp) }
                )
            }
        }

        // Breadcrumb when zoomed into a category cluster
        if (viewMode == TopologyViewMode.MAP && focusedCluster != null) {
            val cat = focusedCluster!!
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 2.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Surface(
                    modifier = Modifier.clickable {
                        focusedCluster = null
                        scale = 1f
                        panOffset = Offset.Zero
                    },
                    shape = RoundedCornerShape(8.dp),
                    color = palette.sageContainer,
                    border = BorderStroke(1.dp, palette.sageAccent.copy(alpha = 0.4f))
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.ArrowBackIosNew,
                            contentDescription = "All Clusters",
                            tint = palette.textPrimary,
                            modifier = Modifier.size(12.dp)
                        )
                        Text("All Clusters", fontSize = 12.sp, color = palette.textPrimary, fontWeight = FontWeight.Medium)
                    }
                }
                Icon(
                    imageVector = Icons.AutoMirrored.Outlined.KeyboardArrowRight,
                    contentDescription = null,
                    tint = palette.textSecondary,
                    modifier = Modifier.size(16.dp)
                )
                Text(
                    text = "${cat.label} (${filteredDevices.count { it.deviceType == cat && it.ipAddress != net.gatewayIp }})",
                    fontSize = 12.sp,
                    color = palette.ochreAccent,
                    fontWeight = FontWeight.SemiBold
                )
            }
        }

        if (filteredDevices.isEmpty()) {
            Box(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth(),
                contentAlignment = Alignment.Center
            ) {
                FlatCard(modifier = Modifier.padding(24.dp)) {
                    Column(
                        modifier = Modifier.padding(24.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Icon(Icons.Outlined.Hub, contentDescription = null, tint = palette.textSecondary, modifier = Modifier.size(32.dp))
                        Text(
                            text = if (devices.isEmpty()) "No topology data yet" else "No matching devices",
                            fontSize = 15.sp,
                            fontWeight = FontWeight.Medium,
                            color = palette.textPrimary
                        )
                        Text(
                            text = if (devices.isEmpty()) "Run a Normal Scan on Dashboard to map your network." else "Try clearing your search or changing filters.",
                            fontSize = 12.sp,
                            color = palette.textSecondary
                        )
                    }
                }
            }
        } else if (viewMode == TopologyViewMode.MAP) {
            TopologyMapCanvas(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth(),
                net = net,
                devices = filteredDevices,
                activeTalkerBytes = activeTalkerBytes,
                useClusteredMap = useClusteredMap,
                focusedCluster = focusedCluster,
                selectedDevice = selectedDevice,
                scale = scale,
                panOffset = panOffset,
                palette = palette,
                onScaleChange = { scale = it },
                onPanChange = { panOffset = it },
                onClusterTap = { cat ->
                    focusedCluster = cat
                    selectedDevice = null
                    scale = 1f
                    panOffset = Offset.Zero
                },
                onDeviceTap = { dev -> selectedDevice = dev },
                onResetView = {
                    scale = 1f
                    panOffset = Offset.Zero
                }
            )
        } else {
            TopologyTreeView(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth(),
                net = net,
                devices = filteredDevices,
                activeTalkerBytes = activeTalkerBytes,
                palette = palette,
                onOpenDevice = onOpenDevice
            )
        }

        // Bottom Legend Bar in Map Mode
        if (viewMode == TopologyViewMode.MAP && filteredDevices.isNotEmpty()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(palette.surfaceCard)
                    .padding(horizontal = 16.dp, vertical = 7.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                LegendItem(color = palette.sageAccent, label = "Gateway")
                LegendItem(color = palette.statusOnlineDot, label = "Online")
                LegendItem(color = palette.riskChipText, label = "Risk")
                LegendItem(color = palette.ochreAccent, label = "Device")
                LegendItem(color = palette.textSecondary, label = "Offline")
            }
        }

        // Selected Device Inspection Card
        selectedDevice?.let { dev ->
            FlatCard(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 10.dp)
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = categoryIcon(dev.deviceType),
                            contentDescription = dev.deviceType.label,
                            tint = if (dev.hasRisks) palette.riskChipText else palette.ochreAccent,
                            modifier = Modifier.size(22.dp)
                        )
                        Spacer(Modifier.width(10.dp))
                        Column(Modifier.weight(1f)) {
                            Text(
                                text = dev.ipAddress,
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.SemiBold,
                                fontSize = 14.sp,
                                color = palette.textPrimary
                            )
                            val subtitle = buildString {
                                append(dev.displayName)
                                append(" • ")
                                append(dev.deviceType.label)
                                if (dev.roomLabel.isNotBlank()) append(" (${dev.roomLabel})")
                            }
                            Text(
                                text = subtitle,
                                fontSize = 12.sp,
                                color = palette.textSecondary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        Button(
                            onClick = { onOpenDevice(dev.id) },
                            colors = ButtonDefaults.buttonColors(containerColor = palette.sageAccent),
                            contentPadding = PaddingValues(horizontal = 14.dp, vertical = 6.dp)
                        ) {
                            Text("Inspect", fontSize = 12.sp)
                        }
                        IconButton(onClick = { selectedDevice = null }, modifier = Modifier.size(28.dp)) {
                            Icon(Icons.Outlined.Close, contentDescription = "Dismiss", tint = palette.textSecondary, modifier = Modifier.size(16.dp))
                        }
                    }
                    if (dev.ports.isNotEmpty()) {
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            modifier = Modifier.horizontalScroll(rememberScrollState())
                        ) {
                            dev.ports.sortedByDescending { it.isRisky }.take(5).forEach { PortChip(it) }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun TopologyMapCanvas(
    modifier: Modifier,
    net: NetworkContext,
    devices: List<DiscoveredDevice>,
    activeTalkerBytes: Map<String, Long>,
    useClusteredMap: Boolean,
    focusedCluster: DeviceCategory?,
    selectedDevice: DiscoveredDevice?,
    scale: Float,
    panOffset: Offset,
    palette: NetLensPalette,
    onScaleChange: (Float) -> Unit,
    onPanChange: (Offset) -> Unit,
    onClusterTap: (DeviceCategory) -> Unit,
    onDeviceTap: (DiscoveredDevice) -> Unit,
    onResetView: () -> Unit
) {
    val textMeasurer = rememberTextMeasurer()
    val clusterHits = remember { mutableListOf<ClusterHitBox>() }
    val deviceHits = remember { mutableListOf<DeviceHitBox>() }

    val gateway = remember(devices, net.gatewayIp) {
        devices.firstOrNull { it.ipAddress == net.gatewayIp }
    }
    val spokeDevices = remember(devices, gateway, focusedCluster) {
        devices.filter {
            it.id != gateway?.id && (focusedCluster == null || it.deviceType == focusedCluster)
        }
    }
    val clusteredGroups = remember(spokeDevices) {
        spokeDevices.groupBy { it.deviceType }
            .entries
            .sortedByDescending { it.value.size }
    }

    Box(
        modifier = modifier
            .pointerInput(Unit) {
                detectTransformGestures { _, pan, zoom, _ ->
                    onScaleChange((scale * zoom).coerceIn(0.6f, 2.5f))
                    onPanChange(panOffset + pan)
                }
            }
            .pointerInput(devices, useClusteredMap, focusedCluster) {
                detectTapGestures { tap ->
                    val hitCluster = clusterHits.firstOrNull { it.rect.contains(tap) }
                    if (hitCluster != null) {
                        onClusterTap(hitCluster.category)
                        return@detectTapGestures
                    }
                    val hitDevice = deviceHits.firstOrNull { it.rect.contains(tap) }
                    if (hitDevice != null) {
                        onDeviceTap(hitDevice.device)
                    }
                }
            }
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            clusterHits.clear()
            deviceHits.clear()

            // Subtle matte dot-grid background
            val step = 44f
            val dotColor = palette.borderHairline.copy(alpha = 0.55f)
            var gx = step / 2f
            while (gx < size.width) {
                var gy = step / 2f
                while (gy < size.height) {
                    drawCircle(color = dotColor, radius = 1.4f, center = Offset(gx, gy))
                    gy += step
                }
                gx += step
            }

            val center = Offset(size.width / 2f, size.height / 2f) + panOffset
            val dashEffect = PathEffect.dashPathEffect(floatArrayOf(10f, 8f), 0f)

            if (useClusteredMap && clusteredGroups.isNotEmpty()) {
                val radiusX = (size.width * 0.34f) * scale
                val radiusY = (size.height * 0.32f) * scale

                clusteredGroups.forEachIndexed { idx, (category, groupDevices) ->
                    val angle = (2.0 * PI * idx / clusteredGroups.size) - PI / 2.0
                    val pos = Offset(
                        x = center.x + (radiusX * cos(angle)).toFloat(),
                        y = center.y + (radiusY * sin(angle)).toFloat()
                    )
                    val hasRisk = groupDevices.any { it.hasRisks }
                    val onlineInGroup = groupDevices.count { it.isOnline }

                    drawLine(
                        color = if (hasRisk) palette.riskChipText.copy(alpha = 0.55f) else palette.borderHairline,
                        start = center,
                        end = pos,
                        strokeWidth = 2.5f,
                        pathEffect = dashEffect
                    )

                    val titleText = category.label.substringBefore(" /")
                    val titleMeasure = textMeasurer.measure(
                        text = titleText,
                        style = TextStyle(
                            color = palette.textPrimary,
                            fontSize = (12f * scale.coerceIn(0.85f, 1.3f)).sp,
                            fontWeight = FontWeight.SemiBold
                        )
                    )
                    val countMeasure = textMeasurer.measure(
                        text = "$onlineInGroup/${groupDevices.size} online",
                        style = TextStyle(
                            color = if (hasRisk) palette.riskChipText else palette.ochreAccent,
                            fontFamily = FontFamily.Monospace,
                            fontSize = (10f * scale.coerceIn(0.85f, 1.2f)).sp
                        )
                    )

                    val pillW = maxOf(220f * scale, maxOf(titleMeasure.size.width, countMeasure.size.width) + 44f)
                    val pillH = maxOf(88f * scale, titleMeasure.size.height + countMeasure.size.height + 34f)
                    val topLeft = Offset(pos.x - pillW / 2f, pos.y - pillH / 2f)
                    val rect = Rect(topLeft, Size(pillW, pillH))
                    clusterHits.add(ClusterHitBox(category, rect))

                    drawRoundRect(
                        color = palette.surfaceCard,
                        topLeft = topLeft,
                        size = Size(pillW, pillH),
                        cornerRadius = CornerRadius(14f, 14f)
                    )
                    drawRoundRect(
                        color = if (hasRisk) palette.riskChipText else palette.sageAccent.copy(alpha = 0.65f),
                        topLeft = topLeft,
                        size = Size(pillW, pillH),
                        cornerRadius = CornerRadius(14f, 14f),
                        style = Stroke(width = 2.5f)
                    )

                    val textBlockH = titleMeasure.size.height + 6f + countMeasure.size.height
                    val textStartY = pos.y - textBlockH / 2f
                    drawText(
                        textLayoutResult = titleMeasure,
                        topLeft = Offset(pos.x - titleMeasure.size.width / 2f, textStartY)
                    )
                    drawText(
                        textLayoutResult = countMeasure,
                        topLeft = Offset(pos.x - countMeasure.size.width / 2f, textStartY + titleMeasure.size.height + 6f)
                    )
                }
            } else {
                // Individual device nodes (with multi-ring stagger when >12 nodes)
                val visibleSpokes = spokeDevices.take(28)
                val useTwoRings = visibleSpokes.size > 12
                visibleSpokes.forEachIndexed { idx, device ->
                    val ringFactor = if (useTwoRings && idx % 2 == 1) 0.39f else 0.27f
                    val radiusX = (size.width * ringFactor) * scale
                    val radiusY = (size.height * ringFactor) * scale
                    val angle = (2.0 * PI * idx / visibleSpokes.size.coerceAtLeast(1)) - PI / 2.0
                    val pos = Offset(
                        x = center.x + (radiusX * cos(angle)).toFloat(),
                        y = center.y + (radiusY * sin(angle)).toFloat()
                    )

                    val isSelected = selectedDevice?.id == device.id
                    val talkerBytes = activeTalkerBytes[device.ipAddress] ?: 0L
                    val isActiveTalker = talkerBytes > 0L
                    val borderColor = when {
                        isSelected -> palette.sageAccent
                        device.hasRisks -> palette.riskChipText
                        isActiveTalker -> palette.sageAccent
                        device.isOnline -> palette.ochreAccent.copy(alpha = 0.8f)
                        else -> palette.borderHairline
                    }

                    drawLine(
                        color = when {
                            device.hasRisks -> palette.riskChipText.copy(alpha = 0.5f)
                            isActiveTalker -> palette.sageAccent.copy(alpha = 0.65f)
                            else -> palette.borderHairline
                        },
                        start = center,
                        end = pos,
                        strokeWidth = if (isSelected || isActiveTalker) 3.2f else 2f,
                        pathEffect = dashEffect
                    )

                    val ipLabel = "." + device.ipAddress.substringAfterLast(".")
                    val ipLayout = textMeasurer.measure(
                        text = ipLabel,
                        style = TextStyle(
                            color = palette.textPrimary,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.SemiBold,
                            fontSize = (11f * scale.coerceIn(0.85f, 1.25f)).sp
                        )
                    )
                    val nameLabel = if (isActiveTalker) {
                        "${device.displayName.take(8)} • ${formatByteCount(talkerBytes)}"
                    } else {
                        device.displayName.take(12)
                    }
                    val nameLayout = textMeasurer.measure(
                        text = nameLabel,
                        style = TextStyle(
                            color = palette.textSecondary,
                            fontSize = (10f * scale.coerceIn(0.8f, 1.15f)).sp
                        )
                    )

                    val boxW = maxOf(160f * scale, maxOf(ipLayout.size.width + 44f, nameLayout.size.width + 28f))
                    val boxH = maxOf(74f * scale, ipLayout.size.height + nameLayout.size.height + 28f)
                    val topLeft = Offset(pos.x - boxW / 2f, pos.y - boxH / 2f)
                    deviceHits.add(DeviceHitBox(device, Rect(topLeft, Size(boxW, boxH))))

                    drawRoundRect(
                        color = if (isSelected) palette.sageContainer else palette.surfaceCard,
                        topLeft = topLeft,
                        size = Size(boxW, boxH),
                        cornerRadius = CornerRadius(12f, 12f)
                    )
                    drawRoundRect(
                        color = borderColor,
                        topLeft = topLeft,
                        size = Size(boxW, boxH),
                        cornerRadius = CornerRadius(12f, 12f),
                        style = Stroke(width = if (isSelected) 3.5f else 2f)
                    )

                    val dotColor = when {
                        device.hasRisks -> palette.riskChipText
                        device.isOnline -> palette.statusOnlineDot
                        else -> palette.textSecondary
                    }
                    val rowY = topLeft.y + 10f
                    drawCircle(color = dotColor, radius = 6f, center = Offset(topLeft.x + 18f, rowY + ipLayout.size.height / 2f))
                    drawText(
                        textLayoutResult = ipLayout,
                        topLeft = Offset(topLeft.x + 30f, rowY)
                    )
                    drawText(
                        textLayoutResult = nameLayout,
                        topLeft = Offset(pos.x - nameLayout.size.width / 2f, topLeft.y + boxH - nameLayout.size.height - 10f)
                    )
                }
            }

            // Central Gateway Card Node (dynamically sized to measured text)
            val gwTag = textMeasurer.measure(
                text = "GATEWAY",
                style = TextStyle(
                    color = palette.sageAccent,
                    fontSize = (9f * scale.coerceIn(0.85f, 1.2f)).sp,
                    fontWeight = FontWeight.Bold
                )
            )
            val gwIpText = textMeasurer.measure(
                text = net.gatewayIp,
                style = TextStyle(
                    color = palette.textPrimary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = (13f * scale.coerceIn(0.85f, 1.25f)).sp,
                    fontWeight = FontWeight.SemiBold
                )
            )
            val gwSsidText = textMeasurer.measure(
                text = net.ssid.take(18),
                style = TextStyle(
                    color = palette.textSecondary,
                    fontSize = (10f * scale.coerceIn(0.85f, 1.15f)).sp
                )
            )

            val gwW = maxOf(240f * scale, maxOf(gwTag.size.width, gwIpText.size.width, gwSsidText.size.width) + 48f)
            val gwH = maxOf(116f * scale, gwTag.size.height + gwIpText.size.height + gwSsidText.size.height + 38f)
            val gwTopLeft = Offset(center.x - gwW / 2f, center.y - gwH / 2f)
            gateway?.let { deviceHits.add(DeviceHitBox(it, Rect(gwTopLeft, Size(gwW, gwH)))) }

            drawRoundRect(
                color = palette.sageContainer,
                topLeft = gwTopLeft,
                size = Size(gwW, gwH),
                cornerRadius = CornerRadius(14f, 14f)
            )
            drawRoundRect(
                color = palette.sageAccent,
                topLeft = gwTopLeft,
                size = Size(gwW, gwH),
                cornerRadius = CornerRadius(14f, 14f),
                style = Stroke(width = 3.5f)
            )

            val gwTextTotalH = gwTag.size.height + 4f + gwIpText.size.height + 4f + gwSsidText.size.height
            val y1 = center.y - gwTextTotalH / 2f
            val y2 = y1 + gwTag.size.height + 4f
            val y3 = y2 + gwIpText.size.height + 4f
            drawText(gwTag, topLeft = Offset(center.x - gwTag.size.width / 2f, y1))
            drawText(gwIpText, topLeft = Offset(center.x - gwIpText.size.width / 2f, y2))
            drawText(gwSsidText, topLeft = Offset(center.x - gwSsidText.size.width / 2f, y3))
        }

        // Non-misleading topology caption
        Text(
            text = if (useClusteredMap) "Logical LAN Map • Tap cluster to expand" else "Logical LAN Map • Tap node to inspect",
            fontSize = 11.sp,
            color = palette.textSecondary,
            modifier = Modifier
                .align(Alignment.TopStart)
                .padding(horizontal = 16.dp, vertical = 6.dp)
        )

        // Floating matte Zoom Controls
        Column(
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            ZoomPill(text = "+", palette = palette) { onScaleChange((scale + 0.25f).coerceAtMost(2.5f)) }
            ZoomPill(text = "−", palette = palette) { onScaleChange((scale - 0.25f).coerceAtLeast(0.6f)) }
            ZoomPill(text = "1x", palette = palette, onClick = onResetView)
        }
    }
}

@Composable
private fun ZoomPill(
    text: String,
    palette: NetLensPalette,
    onClick: () -> Unit
) {
    Surface(
        modifier = Modifier
            .size(36.dp)
            .clickable(onClick = onClick),
        shape = RoundedCornerShape(10.dp),
        color = palette.surfaceCard,
        border = BorderStroke(1.dp, palette.borderHairline)
    ) {
        Box(contentAlignment = Alignment.Center) {
            Text(
                text = text,
                fontFamily = FontFamily.Monospace,
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold,
                color = palette.textPrimary
            )
        }
    }
}

@Composable
private fun TopologyTreeView(
    modifier: Modifier,
    net: NetworkContext,
    devices: List<DiscoveredDevice>,
    activeTalkerBytes: Map<String, Long>,
    palette: NetLensPalette,
    onOpenDevice: (Long) -> Unit
) {
    val grouped = remember(devices, net.gatewayIp) {
        devices.filter { it.ipAddress != net.gatewayIp }
            .groupBy { it.deviceType }
            .entries
            .sortedByDescending { it.value.size }
    }
    val gateway = remember(devices, net.gatewayIp) {
        devices.firstOrNull { it.ipAddress == net.gatewayIp }
    }
    val expandedMap = remember { mutableStateMapOf<DeviceCategory, Boolean>() }

    LazyColumn(
        modifier = modifier,
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // Gateway Root Card
        item {
            FlatCard(
                modifier = Modifier.fillMaxWidth(),
                onClick = gateway?.let { gw -> { onOpenDevice(gw.id) } }
            ) {
                Row(
                    modifier = Modifier.padding(14.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Box(
                        modifier = Modifier
                            .size(36.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .background(palette.sageContainer),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(Icons.Outlined.Router, contentDescription = "Gateway", tint = palette.sageAccent)
                    }
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(
                            text = "${net.gatewayIp}  •  Gateway Hub",
                            fontFamily = FontFamily.Monospace,
                            fontSize = 14.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = palette.textPrimary
                        )
                        Text(
                            text = "${net.ssid} (${net.cidr})",
                            fontSize = 12.sp,
                            color = palette.textSecondary
                        )
                    }
                    if (gateway != null && gateway.ports.isNotEmpty()) {
                        PortChip(gateway.ports.first())
                    }
                }
            }
        }

        items(grouped, key = { it.key.name }) { (category, groupDevices) ->
            val isExpanded = expandedMap[category] ?: (grouped.size <= 3)
            val riskInGroup = groupDevices.count { it.hasRisks }

            FlatCard(modifier = Modifier.fillMaxWidth()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { expandedMap[category] = !isExpanded }
                        .padding(14.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(
                        imageVector = categoryIcon(category),
                        contentDescription = category.label,
                        tint = palette.ochreAccent,
                        modifier = Modifier.size(20.dp)
                    )
                    Spacer(Modifier.width(10.dp))
                    Text(
                        text = category.label,
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = palette.textPrimary,
                        modifier = Modifier.weight(1f)
                    )
                    if (riskInGroup > 0) {
                        Surface(
                            shape = RoundedCornerShape(6.dp),
                            color = palette.riskChipBg,
                            modifier = Modifier.padding(end = 8.dp)
                        ) {
                            Text(
                                text = "$riskInGroup risk",
                                fontSize = 11.sp,
                                color = palette.riskChipText,
                                modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                            )
                        }
                    }
                    Text(
                        text = "${groupDevices.size}",
                        fontFamily = FontFamily.Monospace,
                        fontSize = 13.sp,
                        color = palette.sageAccent,
                        fontWeight = FontWeight.SemiBold
                    )
                    Spacer(Modifier.width(6.dp))
                    Icon(
                        imageVector = if (isExpanded) Icons.Outlined.ExpandLess else Icons.Outlined.ExpandMore,
                        contentDescription = null,
                        tint = palette.textSecondary
                    )
                }

                if (isExpanded) {
                    HorizontalDivider(thickness = 1.dp, color = palette.borderHairline)
                    groupDevices.forEachIndexed { idx, device ->
                        Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                            Box(
                                modifier = Modifier
                                    .padding(start = 22.dp, top = 8.dp, bottom = 8.dp)
                                    .width(2.dp)
                                    .height(40.dp)
                                    .background(palette.borderHairline)
                            )
                            Box(modifier = Modifier.weight(1f)) {
                                HostListRow(device = device, onClick = { onOpenDevice(device.id) })
                            }
                            val talkerBytes = activeTalkerBytes[device.ipAddress] ?: 0L
                            if (talkerBytes > 0L) {
                                Surface(
                                    shape = RoundedCornerShape(6.dp),
                                    color = palette.sageContainer,
                                    modifier = Modifier.padding(end = 12.dp)
                                ) {
                                    Text(
                                        text = formatByteCount(talkerBytes),
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 10.sp,
                                        color = palette.sageAccent,
                                        modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                                    )
                                }
                            }
                        }
                        if (idx < groupDevices.lastIndex) {
                            HorizontalDivider(
                                thickness = 1.dp,
                                color = palette.borderHairline,
                                modifier = Modifier.padding(start = 24.dp)
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun LegendItem(color: Color, label: String) {
    val palette = LocalNetLensPalette.current
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(5.dp)) {
        Box(
            modifier = Modifier
                .size(8.dp)
                .clip(CircleShape)
                .background(color)
        )
        Text(text = label, fontSize = 11.sp, color = palette.textSecondary)
    }
}

private fun renderTopologyBitmap(
    net: NetworkContext,
    devices: List<DiscoveredDevice>,
    palette: NetLensPalette
): Bitmap {
    val width = 1080
    val height = 1080
    val bmp = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
    val canvas = AndroidCanvas(bmp)
    canvas.drawColor(palette.background.toArgb())

    val titlePaint = AndroidPaint(AndroidPaint.ANTI_ALIAS_FLAG).apply {
        color = palette.textPrimary.toArgb()
        textSize = 40f
        isFakeBoldText = true
    }
    val subPaint = AndroidPaint(AndroidPaint.ANTI_ALIAS_FLAG).apply {
        color = palette.textSecondary.toArgb()
        textSize = 26f
    }
    val linePaint = AndroidPaint(AndroidPaint.ANTI_ALIAS_FLAG).apply {
        color = palette.borderHairline.toArgb()
        strokeWidth = 3f
    }
    val hubFill = AndroidPaint(AndroidPaint.ANTI_ALIAS_FLAG).apply {
        color = palette.sageContainer.toArgb()
    }
    val hubStroke = AndroidPaint(AndroidPaint.ANTI_ALIAS_FLAG).apply {
        color = palette.sageAccent.toArgb()
        style = AndroidPaint.Style.STROKE
        strokeWidth = 4f
    }
    val nodeFill = AndroidPaint(AndroidPaint.ANTI_ALIAS_FLAG).apply {
        color = palette.surfaceCard.toArgb()
    }
    val nodeText = AndroidPaint(AndroidPaint.ANTI_ALIAS_FLAG).apply {
        color = palette.textPrimary.toArgb()
        textSize = 22f
        textAlign = AndroidPaint.Align.CENTER
    }

    canvas.drawText("NetLens Topology — ${net.ssid}", 40f, 64f, titlePaint)
    canvas.drawText("Gateway ${net.gatewayIp} • ${devices.size} hosts", 40f, 102f, subPaint)

    val cx = width / 2f
    val cy = height / 2f + 30f
    val spokes = devices.filter { it.ipAddress != net.gatewayIp }.take(20)
    val radius = 340f

    spokes.forEachIndexed { idx, dev ->
        val angle = (2.0 * PI * idx / spokes.size.coerceAtLeast(1)) - PI / 2.0
        val nx = cx + (radius * cos(angle)).toFloat()
        val ny = cy + (radius * sin(angle)).toFloat()
        canvas.drawLine(cx, cy, nx, ny, linePaint)
        canvas.drawRoundRect(nx - 66f, ny - 26f, nx + 66f, ny + 26f, 12f, 12f, nodeFill)
        val stroke = AndroidPaint(AndroidPaint.ANTI_ALIAS_FLAG).apply {
            color = if (dev.hasRisks) palette.riskChipText.toArgb() else palette.ochreAccent.toArgb()
            style = AndroidPaint.Style.STROKE
            strokeWidth = 3f
        }
        canvas.drawRoundRect(nx - 66f, ny - 26f, nx + 66f, ny + 26f, 12f, 12f, stroke)
        canvas.drawText("." + dev.ipAddress.substringAfterLast("."), nx, ny + 8f, nodeText)
    }

    canvas.drawRoundRect(cx - 105f, cy - 40f, cx + 105f, cy + 40f, 14f, 14f, hubFill)
    canvas.drawRoundRect(cx - 105f, cy - 40f, cx + 105f, cy + 40f, 14f, 14f, hubStroke)
    canvas.drawText(net.gatewayIp, cx, cy + 8f, nodeText)
    return bmp
}
