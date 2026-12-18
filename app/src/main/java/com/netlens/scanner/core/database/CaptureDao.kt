package com.netlens.scanner.core.database

import androidx.room.Dao
import androidx.room.Delete
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Update
import kotlinx.coroutines.flow.Flow

@Dao
interface CaptureDao {
    @Insert
    suspend fun insertSession(session: CaptureSessionEntity): Long

    @Update
    suspend fun updateSession(session: CaptureSessionEntity)

    @Query("SELECT * FROM capture_sessions ORDER BY startedAt DESC LIMIT 30")
    fun observeRecentSessions(): Flow<List<CaptureSessionEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertFlows(flows: List<CapturedFlowEntity>)

    @Query("SELECT * FROM captured_flows WHERE sessionId = :sessionId ORDER BY (bytesSent + bytesReceived) DESC")
    fun observeFlowsForSession(sessionId: Long): Flow<List<CapturedFlowEntity>>

    @Query("SELECT * FROM captured_flows WHERE hasCleartextRisk = 1 ORDER BY lastSeenAt DESC LIMIT 100")
    fun observeCleartextFlows(): Flow<List<CapturedFlowEntity>>

    @Query("DELETE FROM capture_sessions")
    suspend fun clearAllSessions()

    @Query("DELETE FROM captured_flows")
    suspend fun clearAllFlows()

    @Insert
    suspend fun insertAnalysis(analysis: SavedAnalysisEntity): Long

    @Query("SELECT * FROM saved_analyses ORDER BY createdAt DESC LIMIT 100")
    fun observeSavedAnalyses(): Flow<List<SavedAnalysisEntity>>

    @Delete
    suspend fun deleteAnalysis(analysis: SavedAnalysisEntity)

    @Query("DELETE FROM saved_analyses")
    suspend fun clearAllAnalyses()
}
