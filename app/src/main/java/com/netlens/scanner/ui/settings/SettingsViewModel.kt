package com.netlens.scanner.ui.settings

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import androidx.work.*
import com.netlens.scanner.core.datastore.SettingsDataStore
import com.netlens.scanner.core.datastore.UserSettings
import com.netlens.scanner.core.export.ReportExporter
import com.netlens.scanner.core.model.ThemeMode
import com.netlens.scanner.core.network.NmapExecutor
import com.netlens.scanner.core.network.SpeedTestEngine
import com.netlens.scanner.core.privilege.PrivilegeManager
import com.netlens.scanner.data.NetLensRepository
import com.netlens.scanner.service.LiveWatchService
import com.netlens.scanner.service.NetworkMonitorWorker
import dagger.hilt.android.lifecycle.HiltViewModel
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.flow.*
import kotlinx.coroutines.launch
import java.util.concurrent.TimeUnit
import javax.inject.Inject

@HiltViewModel
class SettingsViewModel @Inject constructor(
    @ApplicationContext private val context: Context,
    private val settingsDataStore: SettingsDataStore,
    private val repository: NetLensRepository,
    private val reportExporter: ReportExporter,
    private val privilegeManager: PrivilegeManager,
    private val nmapExecutor: NmapExecutor,
    private val speedTestEngine: SpeedTestEngine
) : ViewModel() {

    val settings: StateFlow<UserSettings> =
        settingsDataStore.settingsFlow.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), UserSettings())

    val isNmapReady: Boolean get() = nmapExecutor.isBinaryInstalled()
    val isIperfReady: Boolean get() = speedTestEngine.isIperfInstalled()

    fun setThemeMode(mode: ThemeMode) = viewModelScope.launch { settingsDataStore.setThemeMode(mode) }
    fun acceptResponsibleUse() = viewModelScope.launch { settingsDataStore.setAcceptedResponsibleUse(true) }
    fun setTimeout(ms: Int) = viewModelScope.launch { settingsDataStore.setScanTimeoutMs(ms) }
    fun setConcurrency(n: Int) = viewModelScope.launch { settingsDataStore.setMaxConcurrency(n) }

    fun setMonitorInterval(minutes: Int) {
        viewModelScope.launch {
            settingsDataStore.setMonitorIntervalMinutes(minutes)
            val wm = WorkManager.getInstance(context)
            if (minutes <= 0) {
                wm.cancelUniqueWork("netlens_periodic_monitor")
            } else {
                val req = PeriodicWorkRequestBuilder<NetworkMonitorWorker>(minutes.toLong(), TimeUnit.MINUTES)
                    .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.UNMETERED).build())
                    .build()
                wm.enqueueUniquePeriodicWork("netlens_periodic_monitor", ExistingPeriodicWorkPolicy.UPDATE, req)
            }
        }
    }

    fun toggleLiveWatch(enabled: Boolean) {
        viewModelScope.launch {
            settingsDataStore.setLiveWatchEnabled(enabled)
            val intent = Intent(context, LiveWatchService::class.java)
            if (enabled) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) context.startForegroundService(intent)
                else context.startService(intent)
            } else {
                context.stopService(intent)
            }
        }
    }

    fun requestBatteryWhitelist() {
        val pm = context.getSystemService(Context.POWER_SERVICE) as PowerManager
        if (!pm.isIgnoringBatteryOptimizations(context.packageName)) {
            val intent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
                data = Uri.parse("package:${context.packageName}")
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            runCatching { context.startActivity(intent) }
        }
    }

    fun exportReport(format: String) {
        viewModelScope.launch {
            val net = repository.getCurrentNetwork()
            val devices = repository.observeDevices().first()
            when (format) {
                "CSV" -> reportExporter.shareFile(reportExporter.exportCsv(net, devices), "text/csv")
                "JSON" -> reportExporter.shareFile(reportExporter.exportJson(net, devices), "application/json")
                "PDF" -> reportExporter.shareFile(reportExporter.exportPdf(net, devices), "application/pdf")
            }
        }
    }

    fun clearHistory() = viewModelScope.launch { repository.clearAllHistory() }
    fun requestShizuku() = privilegeManager.requestShizukuPermission()
}
