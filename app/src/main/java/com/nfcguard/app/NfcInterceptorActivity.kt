package com.nfcguard.app

import android.content.Intent
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.material3.MaterialTheme
import androidx.core.util.Consumer
import com.nfcguard.app.data.AppPreferences
import com.nfcguard.app.data.AuditDecision
import com.nfcguard.app.service.NfcGuardBackgroundService
import com.nfcguard.sdk.NfcActionExecutor
import com.nfcguard.sdk.NfcExecutionResult
import com.nfcguard.sdk.isNfcIntent
import com.nfcguard.sdk.model.NfcPayloadType
import com.nfcguard.sdk.model.NfcTagDetails
import com.nfcguard.sdk.model.ParsedNdefRecord
import com.nfcguard.sdk.model.RecommendedAction
import com.nfcguard.sdk.model.RiskLevel
import com.nfcguard.sdk.model.SecurityScanReport
import com.nfcguard.sdk.nfcGuard
import com.nfcguard.sdk.parseNfcTagDetails
import com.nfcguard.sdk.ui.NfcGuardPermissionHost

/**
 * Headless/translucent gatekeeper Activity invoked by Android whenever an NFC tag (or web link
 * dispatched by Android's NfcDispatcher via ACTION_VIEW) is triggered while the main app UI is
 * closed or in the background. It presents ONLY the security-scan permission prompt over the
 * user's current screen and closes immediately after Allow or Deny.
 */
open class NfcInterceptorActivity : ComponentActivity() {

    private lateinit var prefs: AppPreferences

    private val nfcGuard by nfcGuard(
        onAllowed = { report ->
            val settings = prefs.loadSettings()
            val result = NfcActionExecutor.executeDefault(
                context = this,
                report = report,
                useChooser = true,
                preferredBrowserPackage = settings.preferredBrowserPackage
            )
            val note = when (result) {
                is NfcExecutionResult.LaunchedUri -> "Opened ${result.uri}"
                is NfcExecutionResult.LaunchedApp -> "Launched ${result.packageName}"
                is NfcExecutionResult.NoExecutableAction -> result.reason
                is NfcExecutionResult.Failed -> "Execution failed: ${result.error.message}"
            }
            saveAuditAndNotify(
                decision = AuditDecision.ALLOWED,
                report = report,
                note = note
            )
            Toast.makeText(this, note, Toast.LENGTH_SHORT).show()
            finishAndRemoveTask()
        },
        onDenied = { report ->
            saveAuditAndNotify(
                decision = AuditDecision.DENIED,
                report = report,
                note = "Blocked in background overlay"
            )
            Toast.makeText(this, "NFC tag blocked by NFC Guard", Toast.LENGTH_SHORT).show()
            finishAndRemoveTask()
        },
        onPaymentBypassed = { details ->
            val settings = prefs.loadSettings()
            if (details.allUris().isNotEmpty() || details.allAarPackages().isNotEmpty()) {
                val passThroughReport = SecurityScanReport(
                    overallRisk = RiskLevel.SAFE,
                    recommendedAction = RecommendedAction.ALLOW,
                    findings = emptyList(),
                    onlineResults = emptyList(),
                    tagDetails = details,
                    sourceAction = "PAYMENT_BYPASS"
                )
                NfcActionExecutor.executeDefault(
                    context = this,
                    report = passThroughReport,
                    useChooser = false,
                    preferredBrowserPackage = settings.preferredBrowserPackage
                )
            }
            finishAndRemoveTask()
        },
        onCancelled = {
            finishAndRemoveTask()
        }
    )

    private val viewNewIntentListener = Consumer<Intent> { newIntent ->
        if (!newIntent.isNfcIntent() && isWebViewIntent(newIntent)) {
            handleWebViewIntent(newIntent)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        prefs = AppPreferences(applicationContext)
        val settings = prefs.loadSettings()

        if (settings.backgroundServiceEnabled && !NfcGuardBackgroundService.status.value.isRunning) {
            runCatching { NfcGuardBackgroundService.start(applicationContext) }
        }

        val isNfc = intent.isNfcIntent()
        val isWebView = !isNfc && isWebViewIntent(intent)

        if (settings.servicePaused && (isNfc || isWebView)) {
            super.onCreate(savedInstanceState)
            val details = if (isNfc) intent.parseNfcTagDetails() else buildWebViewTagDetails(intent)
            val syntheticReport = SecurityScanReport(
                overallRisk = RiskLevel.LOW,
                recommendedAction = RecommendedAction.ALLOW,
                findings = emptyList(),
                onlineResults = emptyList(),
                tagDetails = details,
                sourceAction = intent.action ?: "PAUSED_PASSTHROUGH"
            )
            NfcActionExecutor.executeDefault(
                context = this,
                report = syntheticReport,
                useChooser = false,
                preferredBrowserPackage = settings.preferredBrowserPackage
            )
            Toast.makeText(this, "NFC Guard paused — opened directly", Toast.LENGTH_SHORT).show()
            finishAndRemoveTask()
            return
        }

        nfcGuard.updateConfig(prefs.toNfcGuardConfig(settings))
        addOnNewIntentListener(viewNewIntentListener)
        super.onCreate(savedInstanceState)

        if (!isNfc && !isWebView) {
            if (intent?.action == Intent.ACTION_MAIN) {
                startActivity(
                    Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                )
            }
            finishAndRemoveTask()
            return
        }

        setContent {
            MaterialTheme {
                NfcGuardPermissionHost(guard = nfcGuard)
            }
        }

        if (isWebView) {
            handleWebViewIntent(intent)
        }
    }

    override fun onDestroy() {
        removeOnNewIntentListener(viewNewIntentListener)
        super.onDestroy()
    }

    private fun isWebViewIntent(targetIntent: Intent?): Boolean {
        if (targetIntent?.action != Intent.ACTION_VIEW) return false
        val uri = targetIntent.dataString ?: return false
        return uri.startsWith("http://", ignoreCase = true) ||
            uri.startsWith("https://", ignoreCase = true)
    }

    private fun handleWebViewIntent(targetIntent: Intent) {
        val details = buildWebViewTagDetails(targetIntent)
        nfcGuard.inspectTagDetails(details, sourceAction = "ACTION_VIEW_INTERCEPT")
    }

    private fun buildWebViewTagDetails(targetIntent: Intent): NfcTagDetails {
        val uri = targetIntent.dataString.orEmpty()
        return NfcTagDetails(
            tagIdHex = "Web Link / NFC URL",
            techList = listOf("ACTION_VIEW"),
            ndefMessageSizeBytes = uri.length,
            isNdefFormatted = true,
            records = listOf(
                ParsedNdefRecord(
                    index = 0,
                    tnf = 1,
                    tnfLabel = "ACTION_VIEW",
                    typeName = "Web URI",
                    payloadType = NfcPayloadType.URI,
                    summary = uri,
                    uri = uri,
                    payloadSizeBytes = uri.length
                )
            )
        )
    }

    private fun saveAuditAndNotify(
        decision: AuditDecision,
        report: SecurityScanReport,
        note: String
    ) {
        val entry = AppPreferences.fromReport(
            report = report,
            decision = decision,
            executionNote = note
        )
        val updated = listOf(entry) + prefs.loadHistory()
        prefs.saveHistory(updated)

        NfcGuardBackgroundService.reportDecision(
            context = applicationContext,
            risk = report.overallRisk,
            decision = decision,
            summary = report.tagDetails.primaryActionSummary()
        )
    }
}
