package com.netlens.scanner.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.netlens.scanner.core.model.DeviceCategory
import com.netlens.scanner.core.model.DiscoveredDevice
import com.netlens.scanner.core.model.PortInfo
import com.netlens.scanner.core.model.PrivilegeMode
import com.netlens.scanner.ui.theme.LocalNetLensPalette
import java.util.Locale

@Composable
fun FlatCard(
    modifier: Modifier = Modifier,
    onClick: (() -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit
) {
    val palette = LocalNetLensPalette.current
    val clickableMod = if (onClick != null) modifier.clickable(onClick = onClick) else modifier
    Surface(
        modifier = clickableMod,
        shape = RoundedCornerShape(12.dp),
        color = palette.surfaceCard,
        border = BorderStroke(1.dp, palette.borderHairline),
        tonalElevation = 0.dp,
        shadowElevation = 0.dp
    ) {
        Column(content = content)
    }
}

@Composable
fun PrivilegePill(
    mode: PrivilegeMode,
    onClick: () -> Unit
) {
    val palette = LocalNetLensPalette.current
    val elevated = mode != PrivilegeMode.STOCK
    Surface(
        modifier = Modifier.clickable(onClick = onClick),
        shape = RoundedCornerShape(50),
        color = if (elevated) palette.sageContainer else palette.surfaceCard,
        border = BorderStroke(1.dp, if (elevated) palette.sageAccent.copy(alpha = 0.45f) else palette.borderHairline)
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(7.dp)
                    .clip(CircleShape)
                    .background(if (elevated) palette.statusOnlineDot else palette.textSecondary)
            )
            Text(
                text = mode.label,
                color = if (elevated) palette.textPrimary else palette.textSecondary,
                fontSize = 12.sp,
                fontWeight = FontWeight.Medium
            )
        }
    }
}

@Composable
fun PortChip(portInfo: PortInfo) {
    val palette = LocalNetLensPalette.current
    Surface(
        shape = RoundedCornerShape(6.dp),
        color = if (portInfo.isRisky) palette.riskChipBg else palette.portChipBg
    ) {
        Text(
            text = portInfo.chipLabel,
            modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp),
            color = if (portInfo.isRisky) palette.riskChipText else palette.portChipText,
            fontFamily = FontFamily.Monospace,
            fontSize = 11.sp,
            fontWeight = FontWeight.Medium
        )
    }
}

fun categoryIcon(category: DeviceCategory): ImageVector = when (category) {
    DeviceCategory.ROUTER -> Icons.Outlined.Router
    DeviceCategory.SERVER -> Icons.Outlined.Dns
    DeviceCategory.NAS -> Icons.Outlined.Storage
    DeviceCategory.COMPUTER -> Icons.Outlined.Laptop
    DeviceCategory.PHONE -> Icons.Outlined.Smartphone
    DeviceCategory.CAMERA -> Icons.Outlined.Videocam
    DeviceCategory.PRINTER -> Icons.Outlined.Print
    DeviceCategory.TV -> Icons.Outlined.Tv
    DeviceCategory.IOT -> Icons.Outlined.Memory
    DeviceCategory.UNKNOWN -> Icons.Outlined.DevicesOther
}

@Composable
fun HostListRow(
    device: DiscoveredDevice,
    onClick: () -> Unit
) {
    val palette = LocalNetLensPalette.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Icon(
            imageVector = categoryIcon(device.deviceType),
            contentDescription = device.deviceType.label,
            tint = if (device.isOnline) palette.ochreAccent else palette.textSecondary.copy(alpha = 0.5f),
            modifier = Modifier.size(22.dp)
        )
        Spacer(Modifier.width(12.dp))
        Column(modifier = Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    text = device.ipAddress,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.Medium,
                    color = palette.textPrimary
                )
                if (device.isNew) {
                    Spacer(Modifier.width(6.dp))
                    Text(
                        text = "NEW",
                        fontSize = 10.sp,
                        fontWeight = FontWeight.Bold,
                        color = palette.sageAccent
                    )
                }
            }
            Text(
                text = device.displayName,
                fontSize = 12.sp,
                color = palette.textSecondary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        Spacer(Modifier.width(8.dp))
        Column(horizontalAlignment = Alignment.End) {
            Text(
                text = device.latencyMs?.let { String.format(Locale.US, "%.1f ms", it) } ?: if (device.isOnline) "-- ms" else "Offline",
                fontFamily = FontFamily.Monospace,
                fontSize = 13.sp,
                color = if (device.isOnline) palette.textPrimary else palette.textSecondary
            )
            if (device.ports.isNotEmpty()) {
                Spacer(Modifier.height(4.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    device.ports.sortedByDescending { it.isRisky }.take(3).forEach { PortChip(it) }
                }
            }
        }
    }
}

@Composable
fun SimpleLineChart(
    values: List<Double>,
    lineColor: Color,
    modifier: Modifier = Modifier
) {
    val palette = LocalNetLensPalette.current
    Canvas(modifier = modifier) {
        val gridColor = palette.borderHairline
        for (i in 0..3) {
            val y = size.height * (i / 3f)
            drawLine(gridColor, Offset(0f, y), Offset(size.width, y), strokeWidth = 1f)
        }
        if (values.size < 2) return@Canvas
        val maxVal = (values.maxOrNull() ?: 1.0).coerceAtLeast(1.0)
        val path = Path()
        values.forEachIndexed { idx, v ->
            val x = (idx.toFloat() / (values.size - 1)) * size.width
            val y = size.height - ((v / maxVal).toFloat() * size.height * 0.9f)
            if (idx == 0) path.moveTo(x, y) else path.lineTo(x, y)
        }
        drawPath(path, color = lineColor, style = Stroke(width = 4f, cap = StrokeCap.Round))
    }
}
