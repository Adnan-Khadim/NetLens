package com.netlens.scanner.core.database

import androidx.room.Dao
import androidx.room.Delete
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Update
import kotlinx.coroutines.flow.Flow

@Dao
interface NetworkDao {
    @Query("SELECT * FROM networks WHERE gatewayIp = :gatewayIp AND cidr = :cidr LIMIT 1")
    suspend fun findByGatewayAndCidr(gatewayIp: String, cidr: String): NetworkEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(network: NetworkEntity): Long

    @Query("SELECT * FROM networks ORDER BY lastScannedAt DESC")
    fun observeAll(): Flow<List<NetworkEntity>>

    @Query("SELECT * FROM networks WHERE id = :id LIMIT 1")
    suspend fun getById(id: Long): NetworkEntity?

    @Update
    suspend fun update(network: NetworkEntity)
}

@Dao
interface ScanSessionDao {
    @Insert
    suspend fun insert(session: ScanSessionEntity): Long

    @Update
    suspend fun update(session: ScanSessionEntity)

    @Query("SELECT * FROM scan_sessions WHERE networkId = :networkId ORDER BY startedAt DESC")
    fun observeForNetwork(networkId: Long): Flow<List<ScanSessionEntity>>

    @Query("SELECT * FROM scan_sessions ORDER BY startedAt DESC LIMIT 50")
    fun observeRecent(): Flow<List<ScanSessionEntity>>

    @Query("DELETE FROM scan_sessions")
    suspend fun clearAll()
}

@Dao
interface DeviceDao {
    @Query("SELECT * FROM devices WHERE networkId = :networkId ORDER BY isOnline DESC, ipAddress ASC")
    fun observeForNetwork(networkId: Long): Flow<List<DeviceEntity>>

    @Query("SELECT * FROM devices ORDER BY isOnline DESC, lastSeenAt DESC")
    fun observeAll(): Flow<List<DeviceEntity>>

    @Query("SELECT * FROM devices WHERE id = :deviceId LIMIT 1")
    fun observeById(deviceId: Long): Flow<DeviceEntity?>

    @Query("SELECT * FROM devices WHERE id = :deviceId LIMIT 1")
    suspend fun getById(deviceId: Long): DeviceEntity?

    @Query("SELECT * FROM devices WHERE networkId = :networkId AND ipAddress = :ip LIMIT 1")
    suspend fun findByIp(networkId: Long, ip: String): DeviceEntity?

    @Query("SELECT * FROM devices WHERE networkId = :networkId")
    suspend fun getAllForNetwork(networkId: Long): List<DeviceEntity>

    @Query("DELETE FROM devices WHERE networkId = :networkId AND isOnline = 0")
    suspend fun deleteOfflineForNetwork(networkId: Long)

    @Query("UPDATE devices SET isOnline = 0, isNew = 0 WHERE networkId = :networkId")
    suspend fun markAllOffline(networkId: Long)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(device: DeviceEntity): Long

    @Update
    suspend fun update(device: DeviceEntity)

    @Query("DELETE FROM devices")
    suspend fun clearAll()
}

@Dao
interface DevicePortDao {
    @Query("SELECT * FROM device_ports WHERE deviceId = :deviceId ORDER BY port ASC")
    fun observeForDevice(deviceId: Long): Flow<List<DevicePortEntity>>

    @Query("SELECT * FROM device_ports")
    fun observeAll(): Flow<List<DevicePortEntity>>

    @Query("SELECT * FROM device_ports WHERE deviceId = :deviceId ORDER BY port ASC")
    suspend fun getForDevice(deviceId: Long): List<DevicePortEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertAll(ports: List<DevicePortEntity>)

    @Query("DELETE FROM device_ports WHERE deviceId = :deviceId")
    suspend fun clearForDevice(deviceId: Long)

    @Query("DELETE FROM device_ports")
    suspend fun clearAll()
}

@Dao
interface CustomCommandDao {
    @Query("SELECT * FROM custom_commands ORDER BY id ASC")
    fun observeAll(): Flow<List<CustomCommandEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(command: CustomCommandEntity): Long

    @Delete
    suspend fun delete(command: CustomCommandEntity)
}

@Dao
interface WolTargetDao {
    @Query("SELECT * FROM wol_targets ORDER BY name ASC")
    fun observeAll(): Flow<List<WolTargetEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(target: WolTargetEntity): Long

    @Delete
    suspend fun delete(target: WolTargetEntity)
}

@Dao
interface SpeedTestDao {
    @Query("SELECT * FROM speed_test_results ORDER BY timestamp DESC LIMIT 30")
    fun observeRecent(): Flow<List<SpeedTestResultEntity>>

    @Insert
    suspend fun insert(result: SpeedTestResultEntity): Long

    @Query("DELETE FROM speed_test_results")
    suspend fun clearAll()
}

@Dao
interface NetworkEventDao {
    @Insert
    suspend fun insert(event: NetworkEventEntity): Long

    @Insert
    suspend fun insertAll(events: List<NetworkEventEntity>)

    @Query("SELECT * FROM network_events ORDER BY timestamp DESC LIMIT 100")
    fun observeRecent(): Flow<List<NetworkEventEntity>>

    @Query("SELECT * FROM network_events WHERE deviceIp = :ip ORDER BY timestamp DESC LIMIT 50")
    fun observeForDevice(ip: String): Flow<List<NetworkEventEntity>>

    @Query("SELECT * FROM network_events WHERE networkId = :networkId ORDER BY timestamp DESC LIMIT 100")
    fun observeForNetwork(networkId: Long): Flow<List<NetworkEventEntity>>

    @Query("DELETE FROM network_events")
    suspend fun clearAll()
}

@Dao
interface HealthCheckDao {
    @Insert
    suspend fun insert(check: HealthCheckEntity): Long

    @Query("SELECT * FROM health_checks ORDER BY timestamp DESC LIMIT 40")
    fun observeRecent(): Flow<List<HealthCheckEntity>>

    @Query("DELETE FROM health_checks")
    suspend fun clearAll()
}
