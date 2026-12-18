package com.netlens.scanner.core.capture

import com.netlens.scanner.core.capture.model.CapturedFlow
import com.netlens.scanner.core.database.SavedAnalysisEntity
import com.netlens.scanner.core.model.SecurityAuditItem
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Generates human-readable Markdown and structured JSON analysis reports from saved
 * capture sessions, offline PCAP dissections, and Security Center audits.
 */
@Singleton
class AnalysisReportBuilder @Inject constructor() {

    private val prettyJson = Json { prettyPrint = true }

    fun buildMarkdownReport(
        analysis: SavedAnalysisEntity,
        flows: List<CapturedFlow> = emptyList(),
        findings: List<SecurityAuditItem> = emptyList()
    ): String {
        val dateStr = SimpleDateFormat("yyyy-MM-dd HH:mm:ss z", Locale.US).format(Date(analysis.createdAt))
        val protocols = parseStringMap(analysis.protocolBreakdownJson)
        val parsedFindings = findings.ifEmpty { parseFindingsSummary(analysis.findingsSummaryJson) }

        return buildString {
            appendLine("# NetLens Analysis Report: ${analysis.title}")
            appendLine()
            appendLine("- **Source:** ${analysis.sourceType}")
            appendLine("- **Network:** ${analysis.networkSsid}")
            appendLine("- **Created:** $dateStr")
            appendLine("- **Total Packets:** ${analysis.totalPackets}")
            appendLine("- **Total Bytes:** ${analysis.totalBytes}")
            appendLine("- **Flows:** ${analysis.flowCount}")
            appendLine("- **Risk Findings:** ${analysis.riskCount}")
            if (!analysis.pcapFilePath.isNullOrBlank()) {
                appendLine("- **Linked PCAP:** `${analysis.pcapFilePath}`")
            }
            if (analysis.notes.isNotBlank()) {
                appendLine()
                appendLine("## Notes")
                appendLine(analysis.notes)
            }

            if (protocols.isNotEmpty()) {
                appendLine()
                appendLine("## Protocol Breakdown")
                protocols.entries.sortedByDescending { it.value.toLongOrNull() ?: 0L }.forEach { (proto, count) ->
                    appendLine("- **$proto:** $count")
                }
            }

            if (analysis.topAppsCsv.isNotBlank()) {
                appendLine()
                appendLine("## Top Applications")
                analysis.topAppsCsv.split(",").map { it.trim() }.filter { it.isNotBlank() }.forEach { app ->
                    appendLine("- $app")
                }
            }

            if (analysis.topDomainsCsv.isNotBlank()) {
                appendLine()
                appendLine("## Top Domains / SNI")
                analysis.topDomainsCsv.split(",").map { it.trim() }.filter { it.isNotBlank() }.forEach { dom ->
                    appendLine("- `$dom`")
                }
            }

            if (flows.isNotEmpty()) {
                appendLine()
                appendLine("## Top Flows")
                flows.take(25).forEach { f ->
                    val dest = f.dstHostOrSni?.let { "$it (${f.dstIp}:${f.dstPort})" } ?: "${f.dstIp}:${f.dstPort}"
                    appendLine("- **${f.appName}** [${f.protocol.label}] `${f.srcIp}:${f.srcPort}` -> `$dest` (${f.packetCount} pkts, ${f.totalBytes} B)")
                }
            }

            if (parsedFindings.isNotEmpty()) {
                appendLine()
                appendLine("## Security & Hygiene Findings")
                parsedFindings.forEach { item ->
                    appendLine("- **[${item.severity}] ${item.title}** (${item.deviceIp} • ${item.deviceName}): ${item.explanation}")
                }
            }
        }
    }

    fun buildJsonReport(
        analysis: SavedAnalysisEntity,
        flows: List<CapturedFlow> = emptyList(),
        findings: List<SecurityAuditItem> = emptyList()
    ): String {
        val protocols = parseStringMap(analysis.protocolBreakdownJson)
        val root = buildJsonObject {
            put("title", analysis.title)
            put("sourceType", analysis.sourceType)
            put("networkSsid", analysis.networkSsid)
            put("notes", analysis.notes)
            put("createdAt", analysis.createdAt)
            put("totalPackets", analysis.totalPackets)
            put("totalBytes", analysis.totalBytes)
            put("flowCount", analysis.flowCount)
            put("riskCount", analysis.riskCount)
            put("pcapFilePath", analysis.pcapFilePath.orEmpty())
            put("protocols", buildJsonObject {
                protocols.forEach { (k, v) -> put(k, v.toLongOrNull() ?: 0L) }
            })
            put("topDomains", buildJsonArray {
                analysis.topDomainsCsv.split(",").map { it.trim() }.filter { it.isNotBlank() }.forEach { d ->
                    addJsonObject { put("domain", d) }
                }
            })
            put("topApps", buildJsonArray {
                analysis.topAppsCsv.split(",").map { it.trim() }.filter { it.isNotBlank() }.forEach { a ->
                    addJsonObject { put("app", a) }
                }
            })
            put("flows", buildJsonArray {
                flows.take(100).forEach { f ->
                    addJsonObject {
                        put("appName", f.appName)
                        put("protocol", f.protocol.label)
                        put("srcIp", f.srcIp)
                        put("srcPort", f.srcPort)
                        put("dstIp", f.dstIp)
                        put("dstPort", f.dstPort)
                        put("sniOrHost", f.dstHostOrSni.orEmpty())
                        put("bytesSent", f.bytesSent)
                        put("bytesReceived", f.bytesReceived)
                        put("packetCount", f.packetCount)
                        put("hasCleartextRisk", f.hasCleartextRisk)
                    }
                }
            })
            put("findings", buildJsonArray {
                findings.forEach { item ->
                    addJsonObject {
                        put("severity", item.severity)
                        put("title", item.title)
                        put("deviceIp", item.deviceIp)
                        put("deviceName", item.deviceName)
                        put("explanation", item.explanation)
                        put("remediation", item.remediation)
                    }
                }
            })
        }
        return prettyJson.encodeToString(root)
    }

    fun encodeProtocolCounts(counts: Map<String, Long>): String {
        val obj = buildJsonObject {
            counts.forEach { (k, v) -> put(k, v) }
        }
        return Json.encodeToString(obj)
    }

    fun encodeFindings(findings: List<SecurityAuditItem>): String {
        val arr = buildJsonArray {
            findings.take(100).forEach { item ->
                addJsonObject {
                    put("severity", item.severity)
                    put("title", item.title)
                    put("deviceIp", item.deviceIp)
                    put("deviceName", item.deviceName)
                    put("explanation", item.explanation)
                    put("remediation", item.remediation)
                }
            }
        }
        return Json.encodeToString(arr)
    }

    private fun parseStringMap(json: String): Map<String, String> =
        runCatching {
            val obj = Json.decodeFromString<JsonObject>(json)
            obj.mapValues { it.value.jsonPrimitive.content }
        }.getOrDefault(emptyMap())

    private fun parseFindingsSummary(json: String): List<SecurityAuditItem> =
        runCatching {
            val arr = Json.decodeFromString<kotlinx.serialization.json.JsonArray>(json)
            arr.mapNotNull { el ->
                val obj = el as? JsonObject ?: return@mapNotNull null
                SecurityAuditItem(
                    deviceId = 0L,
                    deviceIp = obj["deviceIp"]?.jsonPrimitive?.content.orEmpty(),
                    deviceName = obj["deviceName"]?.jsonPrimitive?.content.orEmpty(),
                    category = com.netlens.scanner.core.model.DeviceCategory.UNKNOWN,
                    port = null,
                    severity = obj["severity"]?.jsonPrimitive?.content ?: "INFO",
                    title = obj["title"]?.jsonPrimitive?.content.orEmpty(),
                    explanation = obj["explanation"]?.jsonPrimitive?.content.orEmpty(),
                    evidence = "",
                    confidence = "High",
                    remediation = obj["remediation"]?.jsonPrimitive?.content.orEmpty()
                )
            }
        }.getOrDefault(emptyList())
}
