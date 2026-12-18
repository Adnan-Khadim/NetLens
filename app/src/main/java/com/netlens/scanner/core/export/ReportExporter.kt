package com.netlens.scanner.core.export

import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Paint
import android.graphics.pdf.PdfDocument
import androidx.core.content.FileProvider
import com.netlens.scanner.core.model.DiscoveredDevice
import com.netlens.scanner.core.model.NetworkContext
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.io.File
import java.io.FileOutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class ReportExporter @Inject constructor(
    @ApplicationContext private val context: Context
) {
    private val exportDir: File
        get() = File(context.cacheDir, "exports").apply { mkdirs() }

    private fun timestamp(): String =
        SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())

    fun exportCsv(network: NetworkContext, devices: List<DiscoveredDevice>): File {
        val file = File(exportDir, "netlens_scan_${timestamp()}.csv")
        file.writeText(buildString {
            appendLine("IP,Hostname,Vendor,MAC,Category,Online,LatencyMs,OpenPorts,Risks")
            devices.forEach { d ->
                val ports = d.ports.joinToString(";") { "${it.port}/${it.serviceName}" }
                val risks = d.ports.filter { it.isRisky }.joinToString(";") { "${it.port}:${it.riskReason}" }
                appendLine(
                    listOf(
                        d.ipAddress,
                        d.hostname.orEmpty(),
                        d.vendor.orEmpty(),
                        d.macAddress.orEmpty(),
                        d.deviceType.label,
                        d.isOnline.toString(),
                        d.latencyMs?.let { String.format(Locale.US, "%.1f", it) }.orEmpty(),
                        ports,
                        risks
                    ).joinToString(",") { "\"${it.replace("\"", "'")}\"" }
                )
            }
        })
        return file
    }

    fun exportJson(network: NetworkContext, devices: List<DiscoveredDevice>): File {
        val file = File(exportDir, "netlens_scan_${timestamp()}.json")
        val root = buildJsonObject {
            put("network", network.ssid)
            put("gateway", network.gatewayIp)
            put("cidr", network.cidr)
            put("exportedAt", System.currentTimeMillis())
            put("devices", buildJsonArray {
                devices.forEach { d ->
                    addJsonObject {
                        put("ip", d.ipAddress)
                        put("name", d.displayName)
                        put("mac", d.macAddress.orEmpty())
                        put("vendor", d.vendor.orEmpty())
                        put("online", d.isOnline)
                        put("ports", buildJsonArray {
                            d.ports.forEach { p ->
                                addJsonObject {
                                    put("port", p.port)
                                    put("service", p.serviceName)
                                    put("risky", p.isRisky)
                                }
                            }
                        })
                    }
                }
            })
        }
        val prettyJson = Json { prettyPrint = true }
        file.writeText(prettyJson.encodeToString(root))
        return file
    }

    fun exportPdf(network: NetworkContext, devices: List<DiscoveredDevice>): File {
        val file = File(exportDir, "netlens_report_${timestamp()}.pdf")
        val doc = PdfDocument()
        val titlePaint = Paint().apply { textSize = 18f; isFakeBoldText = true }
        val bodyPaint = Paint().apply { textSize = 11f }

        var pageNum = 1
        var page = doc.startPage(PdfDocument.PageInfo.Builder(595, 842, pageNum).create())
        var canvas = page.canvas
        var y = 48f
        canvas.drawText("NetLens Network Audit Report", 36f, y, titlePaint)
        y += 24f
        canvas.drawText("Network: ${network.ssid}  |  Gateway: ${network.gatewayIp}  |  CIDR: ${network.cidr}", 36f, y, bodyPaint)
        y += 26f

        devices.forEach { d ->
            if (y > 800f) {
                doc.finishPage(page)
                pageNum++
                page = doc.startPage(PdfDocument.PageInfo.Builder(595, 842, pageNum).create())
                canvas = page.canvas
                y = 48f
            }
            val ports = d.ports.joinToString(", ") { it.port.toString() }.ifBlank { "none" }
            canvas.drawText("${d.ipAddress}  -  ${d.displayName}  [${d.deviceType.label}]  Ports: $ports", 36f, y, bodyPaint)
            y += 18f
        }
        doc.finishPage(page)
        FileOutputStream(file).use { doc.writeTo(it) }
        doc.close()
        return file
    }

    fun exportTopologyPng(bitmap: Bitmap): File {
        val file = File(exportDir, "netlens_topology_${timestamp()}.png")
        FileOutputStream(file).use { out ->
            bitmap.compress(Bitmap.CompressFormat.PNG, 100, out)
        }
        return file
    }

    fun shareFile(file: File, mimeType: String) {
        val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", file)
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = mimeType
            putExtra(Intent.EXTRA_STREAM, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(Intent.createChooser(intent, "Share NetLens Report").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
    }
}
