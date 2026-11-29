package com.nfcguard.app.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.nfcguard.app.MainActivity
import com.nfcguard.app.R
import com.nfcguard.app.data.AppPreferences
import com.nfcguard.app.data.AuditDecision
import com.nfcguard.sdk.model.RiskLevel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

data class BackgroundServiceStatus(
    val isRunning: Boolean = false,
    val isPaused: Boolean = false,
    val allowedCount: Int = 0,
    val blockedCount: Int = 0
)

/**
 * Persistent foreground service keeping NFC Guard active in the background, maintaining
 * live scan protection metrics, quick pause/resume controls, and threat-alert notifications.
 */
class NfcGuardBackgroundService : Service() {

    private lateinit var prefs: AppPreferences
    private lateinit var notificationManager: NotificationManager

    override fun onCreate() {
        super.onCreate()
        prefs = AppPreferences(applicationContext)
        notificationManager = getSystemService(NotificationManager::class.java)
        ensureChannels()

        val history = prefs.loadHistory()
        val settings = prefs.loadSettings()
        _status.value = BackgroundServiceStatus(
            isRunning = true,
            isPaused = settings.servicePaused,
            allowedCount = history.count { it.decision == AuditDecision.ALLOWED },
            blockedCount = history.count { it.decision == AuditDecision.DENIED }
        )
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                val updated = prefs.loadSettings().copy(backgroundServiceEnabled = false)
                prefs.saveSettings(updated)
                _status.value = _status.value.copy(isRunning = false)
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return START_NOT_STICKY
            }

            ACTION_PAUSE -> {
                val updated = prefs.loadSettings().copy(servicePaused = true)
                prefs.saveSettings(updated)
                _status.value = _status.value.copy(isPaused = true)
            }

            ACTION_RESUME -> {
                val updated = prefs.loadSettings().copy(servicePaused = false)
                prefs.saveSettings(updated)
                _status.value = _status.value.copy(isPaused = false)
            }

            ACTION_REPORT_DECISION -> {
                val decisionName = intent.getStringExtra(EXTRA_DECISION)
                val riskName = intent.getStringExtra(EXTRA_RISK)
                val summary = intent.getStringExtra(EXTRA_SUMMARY).orEmpty()

                val decision = runCatching { AuditDecision.valueOf(decisionName ?: "") }.getOrNull()
                val risk = runCatching { RiskLevel.valueOf(riskName ?: "") }.getOrNull()

                val current = _status.value
                _status.value = current.copy(
                    allowedCount = if (decision == AuditDecision.ALLOWED) current.allowedCount + 1 else current.allowedCount,
                    blockedCount = if (decision == AuditDecision.DENIED) current.blockedCount + 1 else current.blockedCount
                )

                val settings = prefs.loadSettings()
                if (settings.showThreatNotifications && (risk == RiskLevel.HIGH || risk == RiskLevel.CRITICAL)) {
                    postThreatAlertNotification(risk, decision, summary)
                }
            }
        }

        promoteToForeground(buildStatusNotification())
        return START_STICKY
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        val settings = prefs.loadSettings()
        if (settings.backgroundServiceEnabled) {
            promoteToForeground(buildStatusNotification())
        }
        super.onTaskRemoved(rootIntent)
    }

    override fun onDestroy() {
        _status.value = _status.value.copy(isRunning = false)
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun promoteToForeground(notification: Notification) {
        val type = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE
        } else {
            0
        }
        ServiceCompat.startForeground(this, STATUS_NOTIFICATION_ID, notification, type)
    }

    private fun ensureChannels() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val statusChannel = NotificationChannel(
                CHANNEL_STATUS,
                "NFC Guard Background Protection",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Persistent status indicator while NFC Guard runs in the background."
                setShowBadge(false)
            }

            val alertChannel = NotificationChannel(
                CHANNEL_ALERTS,
                "NFC Threat Alerts",
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "Alerts when a high-risk or critical NFC tag is intercepted."
            }

            notificationManager.createNotificationChannel(statusChannel)
            notificationManager.createNotificationChannel(alertChannel)
        }
    }

    private fun buildStatusNotification(): Notification {
        val state = _status.value
        val openAppIntent = PendingIntent.getActivity(
            this,
            10,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val toggleActionIntent = PendingIntent.getService(
            this,
            11,
            Intent(this, NfcGuardBackgroundService::class.java).apply {
                action = if (state.isPaused) ACTION_RESUME else ACTION_PAUSE
            },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val stopActionIntent = PendingIntent.getService(
            this,
            12,
            Intent(this, NfcGuardBackgroundService::class.java).apply {
                action = ACTION_STOP
            },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val title = if (state.isPaused) {
            "NFC Guard Paused"
        } else {
            "NFC Guard Background Protection Active"
        }
        val text = if (state.isPaused) {
            "Tap Resume to re-enable security prompts on NFC reads."
        } else {
            "Scanning NFC tags before opening • Blocked: ${state.blockedCount} | Allowed: ${state.allowedCount}"
        }

        return NotificationCompat.Builder(this, CHANNEL_STATUS)
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setContentTitle(title)
            .setContentText(text)
            .setContentIntent(openAppIntent)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .addAction(0, if (state.isPaused) "Resume" else "Pause", toggleActionIntent)
            .addAction(0, "Stop", stopActionIntent)
            .build()
    }

    private fun postThreatAlertNotification(
        risk: RiskLevel,
        decision: AuditDecision?,
        summary: String
    ) {
        val openHistoryIntent = PendingIntent.getActivity(
            this,
            20,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val actionLabel = when (decision) {
            AuditDecision.DENIED -> "Blocked"
            AuditDecision.ALLOWED -> "Allowed by user"
            null -> "Detected"
        }

        val alert = NotificationCompat.Builder(this, CHANNEL_ALERTS)
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setContentTitle("${risk.label} NFC Tag $actionLabel")
            .setContentText(summary)
            .setStyle(NotificationCompat.BigTextStyle().bigText("$actionLabel: $summary"))
            .setContentIntent(openHistoryIntent)
            .setAutoCancel(true)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .build()

        runCatching {
            notificationManager.notify((System.currentTimeMillis() % Int.MAX_VALUE).toInt(), alert)
        }
    }

    companion object {
        private const val CHANNEL_STATUS = "nfc_guard_status"
        private const val CHANNEL_ALERTS = "nfc_guard_alerts"
        private const val STATUS_NOTIFICATION_ID = 1001

        const val ACTION_START = "com.nfcguard.app.action.START"
        const val ACTION_STOP = "com.nfcguard.app.action.STOP"
        const val ACTION_PAUSE = "com.nfcguard.app.action.PAUSE"
        const val ACTION_RESUME = "com.nfcguard.app.action.RESUME"
        const val ACTION_REPORT_DECISION = "com.nfcguard.app.action.REPORT_DECISION"

        private const val EXTRA_DECISION = "extra_decision"
        private const val EXTRA_RISK = "extra_risk"
        private const val EXTRA_SUMMARY = "extra_summary"

        private val _status = MutableStateFlow(BackgroundServiceStatus())
        val status: StateFlow<BackgroundServiceStatus> = _status.asStateFlow()

        fun start(context: Context) {
            val intent = Intent(context, NfcGuardBackgroundService::class.java).apply {
                action = ACTION_START
            }
            ContextCompat.startForegroundService(context, intent)
        }

        fun stop(context: Context) {
            val intent = Intent(context, NfcGuardBackgroundService::class.java).apply {
                action = ACTION_STOP
            }
            context.startService(intent)
        }

        fun setPaused(context: Context, paused: Boolean) {
            val intent = Intent(context, NfcGuardBackgroundService::class.java).apply {
                action = if (paused) ACTION_PAUSE else ACTION_RESUME
            }
            ContextCompat.startForegroundService(context, intent)
        }

        fun reportDecision(
            context: Context,
            risk: RiskLevel,
            decision: AuditDecision,
            summary: String
        ) {
            if (!_status.value.isRunning) return
            val intent = Intent(context, NfcGuardBackgroundService::class.java).apply {
                action = ACTION_REPORT_DECISION
                putExtra(EXTRA_DECISION, decision.name)
                putExtra(EXTRA_RISK, risk.name)
                putExtra(EXTRA_SUMMARY, summary)
            }
            ContextCompat.startForegroundService(context, intent)
        }
    }
}
