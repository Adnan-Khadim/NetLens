package com.netlens.scanner.core.datastore

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.netlens.scanner.core.model.ThemeMode
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import javax.inject.Inject
import javax.inject.Singleton

private val Context.dataStore: DataStore<Preferences> by preferencesDataStore(name = "netlens_settings")

data class UserSettings(
    val themeMode: ThemeMode = ThemeMode.DARK,
    val acceptedResponsibleUse: Boolean = false,
    val scanTimeoutMs: Int = 500,
    val maxConcurrency: Int = 50,
    val monitorIntervalMinutes: Int = 0,
    val liveWatchEnabled: Boolean = false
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
    }

    val settingsFlow: Flow<UserSettings> = context.dataStore.data.map { prefs ->
        UserSettings(
            themeMode = prefs[Keys.THEME_MODE]?.let { runCatching { ThemeMode.valueOf(it) }.getOrNull() }
                ?: ThemeMode.DARK,
            acceptedResponsibleUse = prefs[Keys.ACCEPTED_NOTICE] ?: false,
            scanTimeoutMs = prefs[Keys.SCAN_TIMEOUT] ?: 500,
            maxConcurrency = prefs[Keys.MAX_CONCURRENCY] ?: 50,
            monitorIntervalMinutes = prefs[Keys.MONITOR_INTERVAL] ?: 0,
            liveWatchEnabled = prefs[Keys.LIVE_WATCH] ?: false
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
}
