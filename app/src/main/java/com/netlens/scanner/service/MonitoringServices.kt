package com.netlens.scanner.service

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import androidx.hilt.work.HiltWorker
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import com.netlens.scanner.core.model.QuickScanType
import com.netlens.scanner.data.NetLensRepository
import dagger.assisted.Assisted
import dagger.assisted.AssistedInject
import dagger.hilt.android.AndroidEntryPoint
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import javax.inject.Inject

object NetLensNotifications {
    const val CHANNEL_ALERTS = "netlens_alerts"
    const val CHANNEL_WATCH = "netlens_live_watch"

    fun ensureChannels(context: Context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL_ALERTS, "Network Change Alerts", NotificationManager.IMPORTANCE_DEFAULT)
            )
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL_WATCH, "Live Network Watch", NotificationManager.IMPORTANCE_LOW)
            )
        }
    }

    fun notifyNewDevices(context: Context, count: Int, ssid: String) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        ensureChannels(context)
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val notif = NotificationCompat.Builder(context, CHANNEL_ALERTS)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle("New device detected on $ssid")
            .setContentText("$count newly discovered host(s) appeared on your local network.")
            .setAutoCancel(true)
            .build()
        nm.notify(2001, notif)
    }
}

@HiltWorker
class NetworkMonitorWorker @AssistedInject constructor(
    @Assisted appContext: Context,
    @Assisted params: WorkerParameters,
    private val repository: NetLensRepository
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val newCount = repository.runQuickScan(QuickScanType.NORMAL)
        if (newCount > 0) {
            val ssid = repository.getCurrentNetwork().ssid
            NetLensNotifications.notifyNewDevices(applicationContext, newCount, ssid)
        }
        return Result.success()
    }
}

@AndroidEntryPoint
class LiveWatchService : Service() {

    @Inject lateinit var repository: NetLensRepository
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var watchJob: Job? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        NetLensNotifications.ensureChannels(this)
        val notification = NotificationCompat.Builder(this, NetLensNotifications.CHANNEL_WATCH)
            .setSmallIcon(android.R.drawable.ic_menu_compass)
            .setContentTitle("NetLens Live Watch Active")
            .setContentText("Monitoring local Wi-Fi for newly connected hosts")
            .setOngoing(true)
            .build()
        val serviceType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
        } else 0
        ServiceCompat.startForeground(this, 1002, notification, serviceType)

        watchJob?.cancel()
        watchJob = scope.launch {
            while (isActive) {
                val newHosts = repository.runQuickScan(QuickScanType.NORMAL)
                if (newHosts > 0) {
                    NetLensNotifications.notifyNewDevices(this@LiveWatchService, newHosts, repository.getCurrentNetwork().ssid)
                }
                delay(180_000L) // Scan every 3 minutes while Live Watch is active
            }
        }
        return START_STICKY
    }

    override fun onDestroy() {
        watchJob?.cancel()
        scope.cancel()
        super.onDestroy()
    }
}
