package com.netlens.scanner.core.database

import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

@Entity(tableName = "networks")
data class NetworkEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val ssid: String,
    val bssid: String?,
    val gatewayIp: String,
    val cidr: String,
    val lastScannedAt: Long,
    val profileName: String = "",
    val lastDnsCsv: String = "",
    val notes: String = ""
)

@Entity(tableName = "scan_sessions")
data class ScanSessionEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val networkId: Long,
    val profileName: String,
    val commandUsed: String,
    val startedAt: Long,
    val completedAt: Long,
    val hostCount: Int,
    val riskCount: Int,
    val discoveredIpsCsv: String = ""
)

@Entity(
    tableName = "devices",
    indices = [Index(value = ["networkId", "ipAddress"], unique = true)]
)
data class DeviceEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val networkId: Long,
    val ipAddress: String,
    val macAddress: String? = null,
    val hostname: String? = null,
    val vendor: String? = null,
    val deviceType: String = "UNKNOWN",
    val fingerprintEvidenceJson: String = "[]",
    val customName: String? = null,
    val trustLevel: String = "UNKNOWN",
    val notes: String = "",
    val firstSeenAt: Long = System.currentTimeMillis(),
    val lastSeenAt: Long = System.currentTimeMillis(),
    val lastLatencyMs: Double? = null,
    val isOnline: Boolean = true,
    val isNew: Boolean = false,
    val roomLabel: String = ""
)

@Entity(
    tableName = "device_ports",
    indices = [Index(value = ["deviceId", "port", "protocol"], unique = true)]
)
data class DevicePortEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val scanSessionId: Long,
    val deviceId: Long,
    val port: Int,
    val protocol: String = "tcp",
    val state: String = "OPEN",
    val serviceName: String = "",
    val versionBanner: String? = null,
    val tlsSummary: String? = null,
    val isRisky: Boolean = false,
    val riskReason: String? = null
)

@Entity(tableName = "custom_commands")
data class CustomCommandEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val name: String,
    val subtitle: String,
    val nmapArgs: String,
    val requiresRoot: Boolean = false,
    val isPinnedToDashboard: Boolean = false
)

@Entity(tableName = "wol_targets")
data class WolTargetEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val name: String,
    val macAddress: String,
    val broadcastIp: String = "255.255.255.255",
    val port: Int = 9
)

@Entity(tableName = "speed_test_results")
data class SpeedTestResultEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val timestamp: Long = System.currentTimeMillis(),
    val mode: String,
    val serverLabel: String,
    val downloadMbps: Double,
    val uploadMbps: Double,
    val pingMs: Double,
    val jitterMs: Double
)

@Entity(
    tableName = "network_events",
    indices = [Index("networkId"), Index("deviceIp")]
)
data class NetworkEventEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val networkId: Long,
    val deviceIp: String? = null,
    val eventType: String,
    val title: String,
    val details: String,
    val timestamp: Long = System.currentTimeMillis()
)

@Entity(tableName = "health_checks")
data class HealthCheckEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val timestamp: Long = System.currentTimeMillis(),
    val networkSsid: String,
    val score: Int,
    val gatewayOk: Boolean,
    val gatewayLatencyMs: Double?,
    val packetLossPercent: Int,
    val dnsOk: Boolean,
    val dnsLatencyMs: Double?,
    val internetOk: Boolean,
    val ipv6Ok: Boolean,
    val rssiDbm: Int
)
