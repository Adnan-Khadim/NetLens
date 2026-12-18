package com.netlens.scanner.core.datastore

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.netlens.scanner.core.capture.model.AutoStopConfig
import com.netlens.scanner.core.capture.model.SavedFilterPreset
import com.netlens.scanner.core.model.ThemeMode
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import javax.inject.Inject
import javax.inject.Singleton

private val Context.dataStore: DataStore<Preferences> by preferencesDataStore(name = "netlens_settings")

data class UserSettings(
    val themeMode: ThemeMode = ThemeMode.DARK,
    val acceptedResponsibleUse: Boolean = false,
    val scanTimeoutMs: Int = 500,
    val maxConcurrency: Int = 50,
    val monitorIntervalMinutes: Int = 0,
    val liveWatchEnabled: Boolean = false,
    val autoStopMaxSizeMb: Int = 0,
    val autoStopMaxDurationMin: Int = 0,
    val autoStopLowBattery: Boolean = true,
    val savedFilterPresets: List<SavedFilterPreset> = emptyList()
)

@Singleton
class SettingsDataStore @Inject constructor(
    @ApplicationContext private val context: Context
) {
    private object Keys {
        val THEME_MODE = stringPreferencesKey("theme_mode")
        val ACCEPTED_NOTICE = booleanPreferencesKey("accepted_notice")
        val SCAN_TIMEOUT = intPreferencesKey("scan_timeout_ms")
        val MAX_CONCURRENCY = intPreferencesKey("max_concurrency")
        val MONITOR_INTERVAL = intPreferencesKey("monitor_interval_min")
        val LIVE_WATCH = booleanPreferencesKey("live_watch_enabled")
        val AUTO_STOP_MAX_SIZE_MB = intPreferencesKey("auto_stop_max_size_mb")
        val AUTO_STOP_MAX_DURATION_MIN = intPreferencesKey("auto_stop_max_duration_min")
        val AUTO_STOP_LOW_BATTERY = booleanPreferencesKey("auto_stop_low_battery")
        val SAVED_FILTER_PRESETS_JSON = stringPreferencesKey("saved_filter_presets_json")
    }

    val settingsFlow: Flow<UserSettings> = context.dataStore.data.map { prefs ->
        UserSettings(
            themeMode = prefs[Keys.THEME_MODE]?.let { runCatching { ThemeMode.valueOf(it) }.getOrNull() }
                ?: ThemeMode.DARK,
            acceptedResponsibleUse = prefs[Keys.ACCEPTED_NOTICE] ?: false,
            scanTimeoutMs = prefs[Keys.SCAN_TIMEOUT] ?: 500,
            maxConcurrency = prefs[Keys.MAX_CONCURRENCY] ?: 50,
            monitorIntervalMinutes = prefs[Keys.MONITOR_INTERVAL] ?: 0,
            liveWatchEnabled = prefs[Keys.LIVE_WATCH] ?: false,
            autoStopMaxSizeMb = prefs[Keys.AUTO_STOP_MAX_SIZE_MB] ?: 0,
            autoStopMaxDurationMin = prefs[Keys.AUTO_STOP_MAX_DURATION_MIN] ?: 0,
            autoStopLowBattery = prefs[Keys.AUTO_STOP_LOW_BATTERY] ?: true,
            savedFilterPresets = decodePresets(prefs[Keys.SAVED_FILTER_PRESETS_JSON])
        )
    }

    suspend fun setThemeMode(mode: ThemeMode) {
        context.dataStore.edit { it[Keys.THEME_MODE] = mode.name }
    }

    suspend fun setAcceptedResponsibleUse(accepted: Boolean) {
        context.dataStore.edit { it[Keys.ACCEPTED_NOTICE] = accepted }
    }

    suspend fun setScanTimeoutMs(timeoutMs: Int) {
        context.dataStore.edit { it[Keys.SCAN_TIMEOUT] = timeoutMs.coerceIn(150, 3000) }
    }

    suspend fun setMaxConcurrency(concurrency: Int) {
        context.dataStore.edit { it[Keys.MAX_CONCURRENCY] = concurrency.coerceIn(10, 100) }
    }

    suspend fun setMonitorIntervalMinutes(minutes: Int) {
        context.dataStore.edit { it[Keys.MONITOR_INTERVAL] = minutes }
    }

    suspend fun setLiveWatchEnabled(enabled: Boolean) {
        context.dataStore.edit { it[Keys.LIVE_WATCH] = enabled }
    }

    suspend fun setAutoStopConfig(config: AutoStopConfig) {
        context.dataStore.edit { prefs ->
            prefs[Keys.AUTO_STOP_MAX_SIZE_MB] = config.maxSizeMb.coerceAtLeast(0)
            prefs[Keys.AUTO_STOP_MAX_DURATION_MIN] = config.maxDurationMin.coerceAtLeast(0)
            prefs[Keys.AUTO_STOP_LOW_BATTERY] = config.lowBatteryGuard
        }
    }

    suspend fun setSavedFilterPresets(presets: List<SavedFilterPreset>) {
        val arr = buildJsonArray {
            presets.take(20).forEach { p ->
                addJsonObject {
                    put("label", p.label)
                    put("expression", p.expression)
                }
            }
        }
        context.dataStore.edit { it[Keys.SAVED_FILTER_PRESETS_JSON] = Json.encodeToString(arr) }
    }

    private fun decodePresets(raw: String?): List<SavedFilterPreset> {
        if (raw.isNullOrBlank()) return emptyList()
        return runCatching {
            val arr = Json.decodeFromString<JsonArray>(raw)
            arr.mapNotNull { el ->
                val obj = el as? JsonObject ?: return@mapNotNull null
                val label = obj["label"]?.jsonPrimitive?.content ?: return@mapNotNull null
                val expr = obj["expression"]?.jsonPrimitive?.content ?: return@mapNotNull null
                SavedFilterPreset(label, expr)
            }
        }.getOrDefault(emptyList())
    }
}
