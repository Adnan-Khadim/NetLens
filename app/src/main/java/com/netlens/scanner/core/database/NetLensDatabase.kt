package com.netlens.scanner.core.database

import androidx.room.Database
import androidx.room.RoomDatabase

@Database(
    entities = [
        NetworkEntity::class,
        ScanSessionEntity::class,
        DeviceEntity::class,
        DevicePortEntity::class,
        CustomCommandEntity::class,
        WolTargetEntity::class,
        SpeedTestResultEntity::class,
        NetworkEventEntity::class,
        HealthCheckEntity::class,
        CaptureSessionEntity::class,
        CapturedFlowEntity::class,
        SavedAnalysisEntity::class
    ],
    version = 4,
    exportSchema = false
)
abstract class NetLensDatabase : RoomDatabase() {
    abstract fun networkDao(): NetworkDao
    abstract fun scanSessionDao(): ScanSessionDao
    abstract fun deviceDao(): DeviceDao
    abstract fun devicePortDao(): DevicePortDao
    abstract fun customCommandDao(): CustomCommandDao
    abstract fun wolTargetDao(): WolTargetDao
    abstract fun speedTestDao(): SpeedTestDao
    abstract fun networkEventDao(): NetworkEventDao
    abstract fun healthCheckDao(): HealthCheckDao
    abstract fun captureDao(): CaptureDao
}
