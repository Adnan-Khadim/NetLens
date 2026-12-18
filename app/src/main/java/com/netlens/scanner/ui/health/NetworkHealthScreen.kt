package com.netlens.scanner.ui.health

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.ErrorOutline
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.netlens.scanner.core.model.HealthMetricBreakdown
import com.netlens.scanner.core.model.TroubleshootingItem
import com.netlens.scanner.ui.components.FlatCard
import com.netlens.scanner.ui.components.SimpleLineChart
import com.netlens.scanner.ui.theme.LocalNetLensPalette
import java.util.Locale

@Composable
fun NetworkHealthScreen(
    viewModel: NetworkHealthViewModel,
    onBack: () -> Unit
) {
    val palette = LocalNetLensPalette.current
    val snapshot by viewModel.snapshot.collectAsStateWithLifecycle()
    val checking by viewModel.isChecking.collectAsStateWithLifecycle()
    val history by viewModel.history.collectAsStateWithLifecycle()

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
                text = "Network Health & Diagnostics",
                fontSize = 18.sp,
                fontWeight = FontWeight.SemiBold,
                color = palette.textPrimary,
                modifier = Modifier.weight(1f)
            )
            IconButton(onClick = { viewModel.runCheck() }, enabled = !checking) {
                Icon(Icons.Outlined.Refresh, contentDescription = "Run Health Check", tint = palette.sageAccent)
            }
        }

        LazyColumn(
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            // Health Score Gauge Card
            item {
                val snap = snapshot
                FlatCard(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Box(modifier = Modifier.size(84.dp), contentAlignment = Alignment.Center) {
                                val score = snap?.score ?: 0
                                val arcColor = when {
                                    score >= 80 -> palette.sageAccent
                                    score >= 50 -> palette.ochreAccent
                                    else -> palette.errorCritical
                                }
                                Canvas(modifier = Modifier.fillMaxSize()) {
                                    drawArc(
                                        color = palette.borderHairline,
                                        startAngle = 135f,
                                        sweepAngle = 270f,
                                        useCenter = false,
                                        style = Stroke(width = 10.dp.toPx(), cap = StrokeCap.Round)
                                    )
                                    drawArc(
                                        color = arcColor,
                                        startAngle = 135f,
                                        sweepAngle = 270f * (score / 100f),
                                        useCenter = false,
                                        style = Stroke(width = 10.dp.toPx(), cap = StrokeCap.Round)
                                    )
                                }
                                Text(
                                    text = if (snap == null) "--" else "$score",
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 22.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = palette.textPrimary
                                )
                            }
                            Spacer(Modifier.width(16.dp))
                            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text(
                                    text = when {
                                        checking -> "Running live probes..."
                                        snap == null -> "Pending"
                                        snap.score >= 85 -> "Healthy Connectivity"
                                        snap.score >= 55 -> "Degraded Connectivity"
                                        else -> "Connectivity Issues"
                                    },
                                    fontSize = 16.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    color = palette.textPrimary
                                )
                                Text(
                                    text = "Connectivity health score based on live probes — not a security rating.",
                                    fontSize = 11.sp,
                                    color = palette.textSecondary
                                )
                                if (snap != null) {
                                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        StatusBadge("IPv4", snap.ipv4Ok)
                                        StatusBadge("IPv6", snap.ipv6Ok)
                                        StatusBadge("DNS", snap.dnsOk)
                                    }
                                }
                            }
                        }
                        Button(
                            onClick = { viewModel.runCheck() },
                            enabled = !checking,
                            colors = ButtonDefaults.buttonColors(containerColor = palette.sageAccent),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(if (checking) "Checking..." else "Run Health Check")
                        }
                    }
                }
            }

            // Contributing Metric Breakdown
            snapshot?.let { snap ->
                item {
                    FlatCard(modifier = Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            Text("Contributing Metrics", fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = palette.textPrimary)
                            snap.metrics.forEach { metric ->
                                MetricBreakdownRow(metric)
                            }
                        }
                    }
                }

                // Troubleshooting Assistant
                item {
                    Text(
                        text = "Troubleshooting Assistant",
                        fontSize = 14.sp,
                        fontWeight = FontWeight.Medium,
                        color = palette.textSecondary
                    )
                }
                items(snap.diagnostics) { diag ->
                    TroubleshootingCard(diag)
                }
            }

            // Historical Health Trend
            if (history.size >= 2) {
                item {
                    val scores = history.reversed().map { it.score.toDouble() }
                    val avgLatency = history.mapNotNull { it.gatewayLatencyMs }.let {
                        if (it.isEmpty()) 0.0 else it.average()
                    }
                    FlatCard(modifier = Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text("Health Score History (${history.size} checks)", fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = palette.textPrimary)
                            SimpleLineChart(
                                values = scores,
                                lineColor = palette.sageAccent,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(100.dp)
                            )
                            Text(
                                text = String.format(Locale.US, "Avg Gateway RTT: %.1f ms  •  Latest: %d/100", avgLatency, history.first().score),
                                fontFamily = FontFamily.Monospace,
                                fontSize = 11.sp,
                                color = palette.textSecondary
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun StatusBadge(label: String, ok: Boolean) {
    val palette = LocalNetLensPalette.current
    Surface(
        shape = RoundedCornerShape(6.dp),
        color = if (ok) palette.sageContainer else palette.riskChipBg
    ) {
        Text(
            text = if (ok) "$label OK" else "$label Down",
            fontFamily = FontFamily.Monospace,
            fontSize = 10.sp,
            fontWeight = FontWeight.SemiBold,
            color = if (ok) palette.sageAccent else palette.riskChipText,
            modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp)
        )
    }
}

@Composable
private fun MetricBreakdownRow(metric: HealthMetricBreakdown) {
    val palette = LocalNetLensPalette.current
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
            Text(metric.label, fontSize = 13.sp, color = palette.textPrimary, modifier = Modifier.weight(1f))
            Text(
                text = "${metric.score}/${metric.maxScore}",
                fontFamily = FontFamily.Monospace,
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold,
                color = if (metric.ok) palette.sageAccent else palette.ochreAccent
            )
        }
        LinearProgressIndicator(
            progress = { (metric.score.toFloat() / metric.maxScore.coerceAtLeast(1)) },
            modifier = Modifier.fillMaxWidth().height(5.dp),
            color = if (metric.ok) palette.sageAccent else palette.riskChipText,
            trackColor = palette.borderHairline
        )
        Text(metric.detail, fontFamily = FontFamily.Monospace, fontSize = 11.sp, color = palette.textSecondary)
    }
}

@Composable
private fun TroubleshootingCard(item: TroubleshootingItem) {
    val palette = LocalNetLensPalette.current
    FlatCard(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    imageVector = if (item.resolved) Icons.Outlined.CheckCircle else Icons.Outlined.ErrorOutline,
                    contentDescription = null,
                    tint = if (item.resolved) palette.sageAccent else palette.riskChipText,
                    modifier = Modifier.size(18.dp)
                )
                Spacer(Modifier.width(8.dp))
                Text(item.title, fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = palette.textPrimary, modifier = Modifier.weight(1f))
                Surface(shape = RoundedCornerShape(6.dp), color = palette.portChipBg) {
                    Text(
                        text = "${item.confidence} conf.",
                        fontSize = 10.sp,
                        color = palette.textSecondary,
                        modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                    )
                }
            }
            Text(item.whatHappened, fontSize = 12.sp, color = palette.textPrimary)
            Text("Evidence: ${item.evidence}", fontFamily = FontFamily.Monospace, fontSize = 11.sp, color = palette.textSecondary)
            Text("Check: ${item.checkSuggestion}", fontSize = 11.sp, color = palette.ochreAccent)
        }
    }
}
