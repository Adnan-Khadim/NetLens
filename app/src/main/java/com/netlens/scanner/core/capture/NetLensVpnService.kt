package com.netlens.scanner.core.capture

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.netlens.scanner.MainActivity
import com.netlens.scanner.core.capture.model.CaptureMode
import com.netlens.scanner.core.capture.model.CaptureState
import dagger.hilt.android.AndroidEntryPoint
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramSocket
import java.net.Socket
import javax.inject.Inject

@AndroidEntryPoint
class NetLensVpnService : VpnService(), CaptureEngine {

    @Inject lateinit var captureManager: CaptureManager

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var vpnInterface: ParcelFileDescriptor? = null
    private var forwarder: PacketForwarder? = null
    private var notificationJob: Job? = null

    override val mode: CaptureMode = CaptureMode.VPN_LOCAL
    override val interfaceLabel: String = "tun0"

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_START -> startVpnCapture()
            ACTION_PAUSE -> captureManager.pauseSession()
            ACTION_RESUME -> captureManager.resumeSession()
            ACTION_STOP -> {
                captureManager.stopSession()
                stopVpnResources()
                stopSelf()
            }
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        captureManager.stopSession()
        stopVpnResources()
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpnResources()
        serviceScope.cancel()
        super.onDestroy()
    }

    override fun pause() {
        updateNotification()
    }

    override fun resume() {
        updateNotification()
    }

    override fun stop() {
        stopVpnResources()
        stopSelf()
    }

    override fun onAutoStopped(reason: String) {
        ensureNotificationChannel()
        val nm = getSystemService(NotificationManager::class.java)
        val openAppIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val note = NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("NetLens Capture Stopped")
            .setContentText(reason)
            .setSmallIcon(android.R.drawable.ic_menu_compass)
            .setContentIntent(openAppIntent)
            .setAutoCancel(true)
            .build()
        nm?.notify(AUTO_STOP_NOTIFICATION_ID, note)
        stopVpnResources()
        stopSelf()
    }

    private fun startVpnCapture() {
        ensureNotificationChannel()
        val notification = buildNotification(CaptureState.STARTING, 0L, 0)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }

        if (vpnInterface != null) return

        val builder = Builder()
            .setSession("NetLens Packet Capture")
            .addAddress("10.215.173.1", 30)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("1.1.1.1")
            .addDnsServer("8.8.8.8")
            .setMtu(1500)
        runCatching { builder.addDisallowedApplication(packageName) }

        val tunFd = builder.establish()
        if (tunFd == null) {
            captureManager.reportError("VPN permission revoked or unavailable.")
            stopSelf()
            return
        }
        vpnInterface = tunFd

        captureManager.startSession(
            mode = CaptureMode.VPN_LOCAL,
            interfaceLabel = "tun0",
            linkType = PcapFileWriter.LINKTYPE_RAW,
            engine = this
        )

        val tunInput = FileInputStream(tunFd.fileDescriptor)
        val tunOutput = FileOutputStream(tunFd.fileDescriptor)
        val pktForwarder = ProtectedSocketPacketForwarder()
        forwarder = pktForwarder

        val protector = object : PacketForwarder.SocketProtector {
            override fun protect(socket: DatagramSocket): Boolean = this@NetLensVpnService.protect(socket)
            override fun protect(socket: Socket): Boolean = this@NetLensVpnService.protect(socket)
        }

        pktForwarder.start(
            tunInput = tunInput,
            tunOutput = tunOutput,
            protector = protector,
            isRecordingPaused = { captureManager.isRecordingPaused() },
            onPacketCaptured = { rawIp, direction ->
                captureManager.enqueueRawPacket(
                    rawBytes = rawIp,
                    direction = direction,
                    linkType = PcapFileWriter.LINKTYPE_RAW,
                    interfaceLabel = "tun0"
                )
            },
            onError = { err ->
                captureManager.reportError(err.message ?: "VPN TUN loop stopped")
            }
        )

        notificationJob?.cancel()
        notificationJob = serviceScope.launch {
            while (isActive) {
                delay(1500L)
                updateNotification()
            }
        }
    }

    private fun stopVpnResources() {
        notificationJob?.cancel()
        notificationJob = null
        forwarder?.stop()
        forwarder = null
        runCatching { vpnInterface?.close() }
        vpnInterface = null
        runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
    }

    private fun updateNotification() {
        val snap = captureManager.snapshot.value
        val nm = getSystemService(NotificationManager::class.java) ?: return
        nm.notify(
            NOTIFICATION_ID,
            buildNotification(snap.state, snap.stats.totalPackets, snap.stats.packetsPerSecond)
        )
    }

    private fun ensureNotificationChannel() {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        if (nm.getNotificationChannel(CHANNEL_ID) == null) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "NetLens Packet Capture",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Live VPN packet capture & PCAP recording status"
            }
            nm.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(state: CaptureState, totalPackets: Long, pps: Int): Notification {
        val openAppIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val isPaused = state == CaptureState.PAUSED
        val toggleAction = if (isPaused) ACTION_RESUME else ACTION_PAUSE
        val toggleLabel = if (isPaused) "Resume" else "Pause"
        val togglePending = PendingIntent.getService(
            this,
            1,
            Intent(this, NetLensVpnService::class.java).apply { action = toggleAction },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopPending = PendingIntent.getService(
            this,
            2,
            Intent(this, NetLensVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val statusText = if (isPaused) {
            "Paused (internet forwarding active) • $totalPackets pkts"
        } else {
            "VPN • LIVE • $totalPackets pkts ($pps pkt/s)"
        }

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("NetLens Capture")
            .setContentText(statusText)
            .setSmallIcon(android.R.drawable.ic_menu_compass)
            .setContentIntent(openAppIntent)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .addAction(0, toggleLabel, togglePending)
            .addAction(0, "Stop", stopPending)
            .build()
    }

    companion object {
        const val CHANNEL_ID = "netlens_capture"
        const val NOTIFICATION_ID = 4102
        const val AUTO_STOP_NOTIFICATION_ID = 4103

        const val ACTION_START = "com.netlens.scanner.capture.START"
        const val ACTION_PAUSE = "com.netlens.scanner.capture.PAUSE"
        const val ACTION_RESUME = "com.netlens.scanner.capture.RESUME"
        const val ACTION_STOP = "com.netlens.scanner.capture.STOP"

        fun start(context: Context) {
            val intent = Intent(context, NetLensVpnService::class.java).apply { action = ACTION_START }
            context.startForegroundService(intent)
        }

        fun pause(context: Context) {
            val intent = Intent(context, NetLensVpnService::class.java).apply { action = ACTION_PAUSE }
            context.startService(intent)
        }

        fun resume(context: Context) {
            val intent = Intent(context, NetLensVpnService::class.java).apply { action = ACTION_RESUME }
            context.startService(intent)
        }

        fun stop(context: Context) {
            val intent = Intent(context, NetLensVpnService::class.java).apply { action = ACTION_STOP }
            context.startService(intent)
        }
    }
}
