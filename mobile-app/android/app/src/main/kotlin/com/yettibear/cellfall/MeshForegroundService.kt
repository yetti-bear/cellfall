package com.yettibear.cellfall

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder

/**
 * Persistent Android Foreground Service (`foregroundServiceType="connectedDevice"`) keeping
 * Dual-Role BLE GATT advertising/scanning and Wi-Fi Direct / UDP `19150` sockets alive when
 * the screen turns off or `MainActivity` is recreated/swiped during a regional grid blackout (`F-06`, `M-09`, `P2-24`).
 */
class MeshForegroundService : Service() {

    companion object {
        const val CHANNEL_ID = "cellfall_mesh_radio"
        const val NOTIFICATION_ID = 0xCF11
        const val ACTION_START = "com.yettibear.cellfall.action.START_MESH_FGS"
        const val ACTION_STOP = "com.yettibear.cellfall.action.STOP_MESH_FGS"
        const val EXTRA_SUMMARY = "node_summary"
    }

    override fun onBind(intent: Intent?): IBinder? = null

    /**
     * M-09 / P2-24: Android 14+ (`UPSIDE_DOWN_CAKE`, API 34+) throws `SecurityException` inside
     * `startForeground(..., FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE)` if all `connectedDevice`
     * runtime permissions were revoked while backgrounded or across a `START_STICKY` (`intent == null`) restart.
     */
    private fun hasConnectedDeviceRuntimePermission(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return true
        val btGranted = checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT) ==
            PackageManager.PERMISSION_GRANTED ||
            checkSelfPermission(Manifest.permission.BLUETOOTH_ADVERTISE) ==
            PackageManager.PERMISSION_GRANTED ||
            checkSelfPermission(Manifest.permission.BLUETOOTH_SCAN) ==
            PackageManager.PERMISSION_GRANTED
        val wifiGranted = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            checkSelfPermission(Manifest.permission.NEARBY_WIFI_DEVICES) ==
            PackageManager.PERMISSION_GRANTED
        return btGranted || wifiGranted
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP || !hasConnectedDeviceRuntimePermission()) {
            CellFallTransportPlugin.peekInstance()?.shutdownFromService()
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                    stopForeground(STOP_FOREGROUND_REMOVE)
                } else {
                    @Suppress("DEPRECATION")
                    stopForeground(true)
                }
            } catch (_: Exception) {
            }
            stopSelf()
            return START_NOT_STICKY
        }

        val summary = intent?.getStringExtra(EXTRA_SUMMARY)
            ?: "Off-grid BLE & Wi-Fi Direct emergency radio active"
        ensureChannel()
        val notification = buildNotification(summary)

        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                startForeground(
                    NOTIFICATION_ID,
                    notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE,
                )
            } else {
                startForeground(NOTIFICATION_ID, notification)
            }
        } catch (_: SecurityException) {
            CellFallTransportPlugin.peekInstance()?.shutdownFromService()
            stopSelf()
            return START_NOT_STICKY
        } catch (_: Exception) {
            CellFallTransportPlugin.peekInstance()?.shutdownFromService()
            stopSelf()
            return START_NOT_STICKY
        }
        return START_STICKY
    }

    override fun onDestroy() {
        super.onDestroy()
    }

    private fun ensureChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val mgr = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
                ?: return
            val channel = NotificationChannel(
                CHANNEL_ID,
                "CellFall™ Off-Grid Mesh Radio",
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = "Keeps off-grid BLE GATT and Wi-Fi Direct emergency messaging active while screen is off."
                setShowBadge(false)
            }
            mgr.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(summary: String): Notification {
        val launchIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val piFlags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        } else {
            PendingIntent.FLAG_UPDATE_CURRENT
        }
        val pendingIntent = PendingIntent.getActivity(this, 0, launchIntent, piFlags)

        val stopIntent = Intent(this, MeshForegroundService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPendingIntent = PendingIntent.getService(this, 1, stopIntent, piFlags)

        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }

        val stopAction = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            Notification.Action.Builder(
                null,
                "Stop Radio",
                stopPendingIntent,
            ).build()
        } else {
            @Suppress("DEPRECATION")
            Notification.Action(0, "Stop Radio", stopPendingIntent)
        }

        return builder
            .setContentTitle("CellFall™ Emergency Radio Active")
            .setContentText(summary)
            .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
            .setContentIntent(pendingIntent)
            .addAction(stopAction)
            .setOngoing(true)
            .build()
    }
}
