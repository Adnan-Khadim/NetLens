package com.netlens.scanner.core.di

import android.content.Context
import androidx.room.Room
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase
import com.netlens.scanner.core.database.*
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.android.qualifiers.ApplicationContext
import dagger.hilt.components.SingletonComponent
import okhttp3.OkHttpClient
import java.util.concurrent.TimeUnit
import javax.inject.Singleton

@Module
@InstallIn(SingletonComponent::class)
object AppModule {

    private val MIGRATION_1_2 = object : Migration(1, 2) {
        override fun migrate(db: SupportSQLiteDatabase) {
            db.execSQL("ALTER TABLE networks ADD COLUMN profileName TEXT NOT NULL DEFAULT ''")
            db.execSQL("ALTER TABLE networks ADD COLUMN lastDnsCsv TEXT NOT NULL DEFAULT ''")
            db.execSQL("ALTER TABLE networks ADD COLUMN notes TEXT NOT NULL DEFAULT ''")
            db.execSQL("ALTER TABLE devices ADD COLUMN roomLabel TEXT NOT NULL DEFAULT ''")
            db.execSQL(
                """
                CREATE TABLE IF NOT EXISTS `network_events` (
                    `id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                    `networkId` INTEGER NOT NULL,
                    `deviceIp` TEXT,
                    `eventType` TEXT NOT NULL,
                    `title` TEXT NOT NULL,
                    `details` TEXT NOT NULL,
                    `timestamp` INTEGER NOT NULL
                )
                """.trimIndent()
            )
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_network_events_networkId` ON `network_events` (`networkId`)")
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_network_events_deviceIp` ON `network_events` (`deviceIp`)")
            db.execSQL(
                """
                CREATE TABLE IF NOT EXISTS `health_checks` (
                    `id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                    `timestamp` INTEGER NOT NULL,
                    `networkSsid` TEXT NOT NULL,
                    `score` INTEGER NOT NULL,
                    `gatewayOk` INTEGER NOT NULL,
                    `gatewayLatencyMs` REAL,
                    `packetLossPercent` INTEGER NOT NULL,
                    `dnsOk` INTEGER NOT NULL,
                    `dnsLatencyMs` REAL,
                    `internetOk` INTEGER NOT NULL,
                    `ipv6Ok` INTEGER NOT NULL,
                    `rssiDbm` INTEGER NOT NULL
                )
                """.trimIndent()
            )
        }
    }

    private val MIGRATION_2_3 = object : Migration(2, 3) {
        override fun migrate(db: SupportSQLiteDatabase) {
            db.execSQL(
                """
                CREATE TABLE IF NOT EXISTS `capture_sessions` (
                    `id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                    `networkId` INTEGER NOT NULL,
                    `mode` TEXT NOT NULL,
                    `pcapFilePath` TEXT NOT NULL,
                    `startedAt` INTEGER NOT NULL,
                    `endedAt` INTEGER NOT NULL,
                    `packetCount` INTEGER NOT NULL,
                    `totalBytes` INTEGER NOT NULL,
                    `filterUsed` TEXT NOT NULL
                )
                """.trimIndent()
            )
            db.execSQL(
                """
                CREATE TABLE IF NOT EXISTS `captured_flows` (
                    `id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                    `sessionId` INTEGER NOT NULL,
                    `appPackage` TEXT,
                    `srcIp` TEXT NOT NULL,
                    `srcPort` INTEGER NOT NULL,
                    `dstIp` TEXT NOT NULL,
                    `dstPort` INTEGER NOT NULL,
                    `protocol` TEXT NOT NULL,
                    `l7Protocol` TEXT NOT NULL,
                    `sniOrHost` TEXT,
                    `bytesSent` INTEGER NOT NULL,
                    `bytesReceived` INTEGER NOT NULL,
                    `packetCount` INTEGER NOT NULL,
                    `hasCleartextRisk` INTEGER NOT NULL,
                    `lastSeenAt` INTEGER NOT NULL
                )
                """.trimIndent()
            )
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_captured_flows_sessionId` ON `captured_flows` (`sessionId`)")
        }
    }

    private val MIGRATION_3_4 = object : Migration(3, 4) {
        override fun migrate(db: SupportSQLiteDatabase) {
            db.execSQL(
                """
                CREATE TABLE IF NOT EXISTS `saved_analyses` (
                    `id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                    `title` TEXT NOT NULL,
                    `sourceType` TEXT NOT NULL,
                    `networkSsid` TEXT NOT NULL,
                    `notes` TEXT NOT NULL,
                    `createdAt` INTEGER NOT NULL,
                    `totalPackets` INTEGER NOT NULL,
                    `totalBytes` INTEGER NOT NULL,
                    `flowCount` INTEGER NOT NULL,
                    `riskCount` INTEGER NOT NULL,
                    `protocolBreakdownJson` TEXT NOT NULL,
                    `topDomainsCsv` TEXT NOT NULL,
                    `topAppsCsv` TEXT NOT NULL,
                    `findingsSummaryJson` TEXT NOT NULL,
                    `pcapFilePath` TEXT,
                    `reportFilePath` TEXT NOT NULL
                )
                """.trimIndent()
            )
        }
    }

    @Provides
    @Singleton
    fun provideDatabase(@ApplicationContext context: Context): NetLensDatabase =
        Room.databaseBuilder(context, NetLensDatabase::class.java, "netlens.db")
            .addMigrations(MIGRATION_1_2, MIGRATION_2_3, MIGRATION_3_4)
            .fallbackToDestructiveMigration(dropAllTables = true)
            .build()

    @Provides fun provideNetworkDao(db: NetLensDatabase): NetworkDao = db.networkDao()
    @Provides fun provideScanSessionDao(db: NetLensDatabase): ScanSessionDao = db.scanSessionDao()
    @Provides fun provideDeviceDao(db: NetLensDatabase): DeviceDao = db.deviceDao()
    @Provides fun provideDevicePortDao(db: NetLensDatabase): DevicePortDao = db.devicePortDao()
    @Provides fun provideCustomCommandDao(db: NetLensDatabase): CustomCommandDao = db.customCommandDao()
    @Provides fun provideWolTargetDao(db: NetLensDatabase): WolTargetDao = db.wolTargetDao()
    @Provides fun provideSpeedTestDao(db: NetLensDatabase): SpeedTestDao = db.speedTestDao()
    @Provides fun provideNetworkEventDao(db: NetLensDatabase): NetworkEventDao = db.networkEventDao()
    @Provides fun provideHealthCheckDao(db: NetLensDatabase): HealthCheckDao = db.healthCheckDao()
    @Provides fun provideCaptureDao(db: NetLensDatabase): CaptureDao = db.captureDao()

    @Provides
    @Singleton
    fun provideOkHttpClient(): OkHttpClient =
        OkHttpClient.Builder()
            .connectTimeout(5, TimeUnit.SECONDS)
            .readTimeout(15, TimeUnit.SECONDS)
            .writeTimeout(15, TimeUnit.SECONDS)
            .followRedirects(true)
            .build()
}
