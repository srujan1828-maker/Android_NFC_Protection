package com.nfcguard.sdk

import android.app.PendingIntent
import android.content.Intent
import android.nfc.NfcAdapter
import android.nfc.Tag
import android.os.Build
import androidx.activity.ComponentActivity
import androidx.appcompat.app.AlertDialog
import androidx.core.util.Consumer
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.lifecycleScope
import com.nfcguard.sdk.config.NfcGuardConfig
import com.nfcguard.sdk.model.NfcTagDetails
import com.nfcguard.sdk.model.SecurityScanReport
import com.nfcguard.sdk.parser.NdefPayloadParser
import com.nfcguard.sdk.scanner.NfcSecurityScanner
import com.nfcguard.sdk.scanner.PaymentExclusionDetector
import com.nfcguard.sdk.ui.NfcPermissionXmlDialog
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * UI state emitted by [NfcGuard] for Compose or custom permission UI hosts.
 */
sealed interface NfcGuardUiState {
    data object Idle : NfcGuardUiState
    data class Scanning(val tagPreview: String) : NfcGuardUiState
    data class AwaitingPermission(val report: SecurityScanReport) : NfcGuardUiState
}

/**
 * Lifecycle-aware NFC security gatekeeper that intercepts NFC tag reads inside an Android Activity,
 * runs local & optional online security scans, and asks explicit user permission before executing
 * or handing off the tag's action.
 */
class NfcGuard(
    private val activity: ComponentActivity,
    initialConfig: NfcGuardConfig = NfcGuardConfig(),
    private val onAllowed: (SecurityScanReport) -> Unit,
    private val onDenied: (SecurityScanReport) -> Unit = {},
    private val onPaymentBypassed: (NfcTagDetails) -> Unit = {},
    private val onCancelled: () -> Unit = {}
) : DefaultLifecycleObserver {

    var config: NfcGuardConfig = initialConfig
        private set

    private val _uiState = MutableStateFlow<NfcGuardUiState>(NfcGuardUiState.Idle)
    val uiState: StateFlow<NfcGuardUiState> = _uiState.asStateFlow()

    private val nfcAdapter: NfcAdapter? by lazy {
        NfcAdapter.getDefaultAdapter(activity)
    }

    private var activeScanJob: Job? = null
    private var activeXmlDialog: AlertDialog? = null
    private var composeHostCount: Int = 0
    private var isResumed: Boolean = false
    private var launchIntentConsumed: Boolean = false
    private var lastHandledKey: String? = null
    private var lastHandledAtMs: Long = 0L

    private val newIntentListener = Consumer<Intent> { intent ->
        if (NdefPayloadParser.isNfcIntent(intent)) {
            handleNfcIntent(intent)
        }
    }

    init {
        activity.lifecycle.addObserver(this)
        activity.addOnNewIntentListener(newIntentListener)
        if (activity.lifecycle.currentState.isAtLeast(Lifecycle.State.CREATED)) {
            maybeHandleLaunchIntent()
        }
    }

    /**
     * Returns true if this device has NFC hardware support.
     */
    fun isNfcSupported(): Boolean = nfcAdapter != null

    /**
     * Returns true if NFC is currently enabled in device settings.
     */
    fun isNfcEnabled(): Boolean = nfcAdapter?.isEnabled == true

    /**
     * Updates configuration at runtime and refreshes foreground dispatch / reader mode if resumed.
     */
    fun updateConfig(newConfig: NfcGuardConfig) {
        val dispatchModeChanged = config.useReaderMode != newConfig.useReaderMode
        val refreshInterception = isResumed && dispatchModeChanged
        if (refreshInterception) disableNfcInterception()
        config = newConfig
        if (refreshInterception) enableNfcInterception()
    }

    /**
     * Manually inspects an Android NFC [Intent] and triggers the security scan + permission flow.
     * Returns true if [intent] was an NFC intent and handled.
     */
    fun handleNfcIntent(intent: Intent?): Boolean {
        if (intent == null || !NdefPayloadParser.isNfcIntent(intent)) return false
        val action = intent.action ?: "NFC_INTENT"
        val key = "$action|${intent.dataString.orEmpty()}"
        val now = System.currentTimeMillis()
        if (_uiState.value !is NfcGuardUiState.Idle && key == lastHandledKey && (now - lastHandledAtMs) < 1_500L) {
            return true
        }
        lastHandledKey = key
        lastHandledAtMs = now

        cancelPendingScan()
        activeScanJob = activity.lifecycleScope.launch {
            _uiState.value = NfcGuardUiState.Scanning("Reading NFC payload…")
            maybeShowXmlScanningDialog("Reading NFC payload…")

            val tagDetails = withContext(Dispatchers.IO) {
                NdefPayloadParser.parseFromIntent(intent)
            }
            runSecurityScanAndPrompt(tagDetails, sourceAction = action)
        }
        return true
    }

    /**
     * Runs the full security scan and permission prompt on a parsed or simulated [NfcTagDetails].
     */
    fun inspectTagDetails(
        tagDetails: NfcTagDetails,
        sourceAction: String = "NFC_READ"
    ) {
        cancelPendingScan()
        activeScanJob = activity.lifecycleScope.launch {
            runSecurityScanAndPrompt(tagDetails, sourceAction)
        }
    }

    /**
     * Approves the currently displayed [SecurityScanReport] and invokes [onAllowed].
     */
    fun approvePending() {
        val state = _uiState.value as? NfcGuardUiState.AwaitingPermission ?: return
        dismissXmlDialog()
        _uiState.value = NfcGuardUiState.Idle
        onAllowed(state.report)
    }

    /**
     * Denies the currently displayed [SecurityScanReport] and invokes [onDenied].
     */
    fun denyPending() {
        val state = _uiState.value as? NfcGuardUiState.AwaitingPermission ?: return
        dismissXmlDialog()
        _uiState.value = NfcGuardUiState.Idle
        onDenied(state.report)
    }

    /**
     * Cancels an in-flight scan or dismisses any active prompt without executing the tag.
     */
    fun cancelPendingScan(notifyUserCancel: Boolean = false) {
        activeScanJob?.cancel()
        activeScanJob = null
        dismissXmlDialog()
        _uiState.value = NfcGuardUiState.Idle
        if (notifyUserCancel) {
            onCancelled()
        }
    }

    internal fun registerComposeHost() {
        composeHostCount++
        dismissXmlDialog()
    }

    internal fun unregisterComposeHost() {
        composeHostCount = (composeHostCount - 1).coerceAtLeast(0)
    }

    override fun onCreate(owner: LifecycleOwner) {
        maybeHandleLaunchIntent()
    }

    override fun onResume(owner: LifecycleOwner) {
        isResumed = true
        enableNfcInterception()
    }

    override fun onPause(owner: LifecycleOwner) {
        isResumed = false
        disableNfcInterception()
    }

    override fun onDestroy(owner: LifecycleOwner) {
        cancelPendingScan()
        activity.removeOnNewIntentListener(newIntentListener)
        activity.lifecycle.removeObserver(this)
    }

    private fun maybeHandleLaunchIntent() {
        if (launchIntentConsumed || !config.interceptLaunchIntent) return
        val launchIntent = activity.intent
        if (NdefPayloadParser.isNfcIntent(launchIntent)) {
            launchIntentConsumed = true
            handleNfcIntent(launchIntent)
        }
    }

    private fun enableNfcInterception() {
        val adapter = nfcAdapter ?: return
        if (!adapter.isEnabled) return

        if (config.useReaderMode) {
            val flags = NfcAdapter.FLAG_READER_NFC_A or
                NfcAdapter.FLAG_READER_NFC_B or
                NfcAdapter.FLAG_READER_NFC_F or
                NfcAdapter.FLAG_READER_NFC_V or
                NfcAdapter.FLAG_READER_NFC_BARCODE
            runCatching {
                adapter.enableReaderMode(
                    activity,
                    { tag -> onTagDiscoveredInReaderMode(tag) },
                    flags,
                    null
                )
            }
        } else {
            val intent = Intent(activity, activity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP)
            }
            val mutabilityFlag = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                PendingIntent.FLAG_MUTABLE
            } else {
                0
            }
            val pendingIntent = PendingIntent.getActivity(
                activity,
                0,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or mutabilityFlag
            )
            runCatching {
                adapter.enableForegroundDispatch(activity, pendingIntent, null, null)
            }
        }
    }

    private fun disableNfcInterception() {
        val adapter = nfcAdapter ?: return
        runCatching {
            if (config.useReaderMode) {
                adapter.disableReaderMode(activity)
            } else {
                adapter.disableForegroundDispatch(activity)
            }
        }
    }

    private fun onTagDiscoveredInReaderMode(tag: Tag) {
        activity.runOnUiThread {
            cancelPendingScan()
            activeScanJob = activity.lifecycleScope.launch {
                _uiState.value = NfcGuardUiState.Scanning("Reading NFC tag…")
                maybeShowXmlScanningDialog("Reading NFC tag…")
                val tagDetails = withContext(Dispatchers.IO) {
                    NdefPayloadParser.parseFromTag(tag)
                }
                runSecurityScanAndPrompt(tagDetails, sourceAction = "READER_MODE")
            }
        }
    }

    private suspend fun runSecurityScanAndPrompt(
        tagDetails: NfcTagDetails,
        sourceAction: String
    ) {
        if (PaymentExclusionDetector.isPaymentRelated(tagDetails, config)) {
            dismissXmlDialog()
            _uiState.value = NfcGuardUiState.Idle
            onPaymentBypassed(tagDetails)
            return
        }

        val preview = tagDetails.primaryActionSummary()
        _uiState.value = NfcGuardUiState.Scanning(preview)
        maybeShowXmlScanningDialog(preview)

        val scanner = NfcSecurityScanner(
            config = config,
            hostPackageName = activity.packageName
        )
        val report = scanner.scan(tagDetails = tagDetails, sourceAction = sourceAction)

        dismissXmlDialog()
        _uiState.value = NfcGuardUiState.AwaitingPermission(report)

        if (composeHostCount == 0 && config.showBuiltInDialog && !activity.isFinishing && !activity.isDestroyed) {
            activeXmlDialog = NfcPermissionXmlDialog.showPermissionDialog(
                activity = activity,
                report = report,
                config = config,
                onAllow = { approvePending() },
                onDeny = { denyPending() }
            )
        }
    }

    private fun maybeShowXmlScanningDialog(preview: String) {
        if (composeHostCount == 0 && config.showBuiltInDialog && !activity.isFinishing && !activity.isDestroyed) {
            dismissXmlDialog()
            activeXmlDialog = NfcPermissionXmlDialog.showScanningDialog(
                activity = activity,
                tagPreview = preview,
                onCancel = { cancelPendingScan(notifyUserCancel = true) }
            )
        }
    }

    private fun dismissXmlDialog() {
        activeXmlDialog?.let { dlg ->
            if (dlg.isShowing) {
                runCatching { dlg.dismiss() }
            }
        }
        activeXmlDialog = null
    }
}
