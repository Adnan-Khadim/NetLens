package com.netlens.scanner.core.database

import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

@Entity(tableName = "capture_sessions")
data class CaptureSessionEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val networkId: Long,
    val mode: String,
    val pcapFilePath: String,
    val startedAt: Long,
    val endedAt: Long,
    val packetCount: Long,
    val totalBytes: Long,
    val filterUsed: String = ""
)

@Entity(
    tableName = "captured_flows",
    indices = [Index("sessionId")]
)
data class CapturedFlowEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val sessionId: Long,
    val appPackage: String? = null,
    val srcIp: String,
    val srcPort: Int,
    val dstIp: String,
    val dstPort: Int,
    val protocol: String,
    val l7Protocol: String,
    val sniOrHost: String? = null,
    val bytesSent: Long,
    val bytesReceived: Long,
    val packetCount: Int,
    val hasCleartextRisk: Boolean = false,
    val lastSeenAt: Long
)

@Entity(tableName = "saved_analyses")
data class SavedAnalysisEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val title: String,
    val sourceType: String,
    val networkSsid: String,
    val notes: String = "",
    val createdAt: Long,
    val totalPackets: Long,
    val totalBytes: Long,
    val flowCount: Int,
    val riskCount: Int,
    val protocolBreakdownJson: String,
    val topDomainsCsv: String,
    val topAppsCsv: String,
    val findingsSummaryJson: String,
    val pcapFilePath: String? = null,
    val reportFilePath: String
)
