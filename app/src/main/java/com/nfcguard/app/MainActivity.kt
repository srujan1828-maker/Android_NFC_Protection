package com.nfcguard.app

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.core.content.ContextCompat
import com.nfcguard.app.data.AppLinkStatus
import com.nfcguard.app.data.AppPreferences
import com.nfcguard.app.data.AuditDecision
import com.nfcguard.app.data.BrowserForwardingHelper
import com.nfcguard.app.data.BrowserOption
import com.nfcguard.app.data.GuardAppSettings
import com.nfcguard.app.data.ScanHistoryEntry
import com.nfcguard.app.data.TagBackgroundDiagnosis
import com.nfcguard.app.service.BackgroundServiceStatus
import com.nfcguard.app.service.NfcGuardBackgroundService
import com.nfcguard.app.ui.GuardTab
import com.nfcguard.app.ui.HistoryTab
import com.nfcguard.app.ui.SettingsTab
import com.nfcguard.sdk.NfcActionExecutor
import com.nfcguard.sdk.NfcExecutionResult
import com.nfcguard.sdk.NfcGuardUiState
import com.nfcguard.sdk.model.NfcTagDetails
import com.nfcguard.sdk.nfcGuard
import com.nfcguard.sdk.ui.NfcGuardPermissionHost

private enum class AppDestination(val label: String, val icon: ImageVector) {
    GUARD("Guard", Icons.Rounded.Security),
    HISTORY("History", Icons.Rounded.History),
    SETTINGS("Settings", Icons.Rounded.Tune)
}

class MainActivity : ComponentActivity() {

    private lateinit var appPrefs: AppPreferences
    private var appSettingsState by mutableStateOf(GuardAppSettings())
    private var isDefaultBrowserState by mutableStateOf(false)
    private var availableBrowsersState by mutableStateOf<List<BrowserOption>>(emptyList())
    private var appLinkStatusesState by mutableStateOf<List<AppLinkStatus>>(emptyList())
    private var customDomainStatusState by mutableStateOf<AppLinkStatus?>(null)
    private var customDomainNotFoundState by mutableStateOf(false)
    private var lastScannedDetailsState by mutableStateOf<NfcTagDetails?>(null)
    private var lastTagDiagnosisState by mutableStateOf<TagBackgroundDiagnosis?>(null)
    private val scanHistory = mutableStateListOf<ScanHistoryEntry>()

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        if (!granted) {
            Toast.makeText(
                this,
                "Notification permission denied; background service status won't appear in shade.",
                Toast.LENGTH_LONG
            ).show()
        }
        NfcGuardBackgroundService.start(applicationContext)
    }

    private val browserRoleLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) {
        isDefaultBrowserState = BrowserForwardingHelper.isDefaultBrowser(this)
        appLinkStatusesState = BrowserForwardingHelper.inspectInstalledAppLinks(this)
    }

    private val nfcGuard by nfcGuard(
        onAllowed = { report ->
            val result = NfcActionExecutor.executeDefault(
                context = this,
                report = report,
                useChooser = true,
                preferredBrowserPackage = appSettingsState.preferredBrowserPackage
            )
            val note = when (result) {
                is NfcExecutionResult.LaunchedUri -> "Opened ${result.uri}"
                is NfcExecutionResult.LaunchedApp -> "Launched ${result.packageName}"
                is NfcExecutionResult.NoExecutableAction -> result.reason
                is NfcExecutionResult.Failed -> "Execution failed: ${result.error.message}"
            }
            recordAuditEntry(
                AppPreferences.fromReport(
                    report = report,
                    decision = AuditDecision.ALLOWED,
                    executionNote = note
                )
            )
            NfcGuardBackgroundService.reportDecision(
                context = applicationContext,
                risk = report.overallRisk,
                decision = AuditDecision.ALLOWED,
                summary = report.tagDetails.primaryActionSummary()
            )
            Toast.makeText(this, note, Toast.LENGTH_SHORT).show()
        },
        onDenied = { report ->
            val note = "Blocked by user before execution"
            recordAuditEntry(
                AppPreferences.fromReport(
                    report = report,
                    decision = AuditDecision.DENIED,
                    executionNote = note
                )
            )
            NfcGuardBackgroundService.reportDecision(
                context = applicationContext,
                risk = report.overallRisk,
                decision = AuditDecision.DENIED,
                summary = report.tagDetails.primaryActionSummary()
            )
            Toast.makeText(this, "NFC action denied", Toast.LENGTH_SHORT).show()
        },
        onPaymentBypassed = {
            Toast.makeText(this, "Payment tag detected — bypassed cleanly", Toast.LENGTH_SHORT).show()
        }
    )

    override fun onCreate(savedInstanceState: Bundle?) {
        appPrefs = AppPreferences(applicationContext)
        appSettingsState = appPrefs.loadSettings()
        scanHistory.addAll(appPrefs.loadHistory())

        BrowserForwardingHelper.setWebLinkAliasEnabled(this, appSettingsState.webLinkGuardEnabled)
        refreshSystemLinkState()

        if (appSettingsState.preferredBrowserPackage == null && availableBrowsersState.isNotEmpty()) {
            appSettingsState = appSettingsState.copy(
                preferredBrowserPackage = availableBrowsersState.first().packageName
            )
            appPrefs.saveSettings(appSettingsState)
        }

        nfcGuard.updateConfig(appPrefs.toNfcGuardConfig(appSettingsState))

        super.onCreate(savedInstanceState)

        if (appSettingsState.backgroundServiceEnabled) {
            startBackgroundServiceWithPermission()
        }

        setContent {
            MaterialTheme {
                val serviceStatus by NfcGuardBackgroundService.status.collectAsState()
                val guardUiState by nfcGuard.uiState.collectAsState()

                LaunchedEffect(guardUiState) {
                    val awaiting = guardUiState as? NfcGuardUiState.AwaitingPermission
                    if (awaiting != null) {
                        lastScannedDetailsState = awaiting.report.tagDetails
                        lastTagDiagnosisState = BrowserForwardingHelper.diagnoseTagBackgroundInterception(
                            this@MainActivity,
                            awaiting.report.tagDetails
                        )
                    }
                }

                NfcGuardPermissionHost(guard = nfcGuard)

                NfcGuardAppShell(
                    nfcSupported = nfcGuard.isNfcSupported(),
                    nfcEnabled = nfcGuard.isNfcEnabled(),
                    settings = appSettingsState,
                    serviceStatus = serviceStatus,
                    isDefaultBrowser = isDefaultBrowserState,
                    availableBrowsers = availableBrowsersState,
                    appLinkStatuses = appLinkStatusesState,
                    customDomainStatus = customDomainStatusState,
                    customDomainNotFound = customDomainNotFoundState,
                    lastTagDiagnosis = lastTagDiagnosisState,
                    history = scanHistory,
                    onToggleBackgroundService = { enable ->
                        val updated = appSettingsState.copy(backgroundServiceEnabled = enable)
                        appSettingsState = updated
                        appPrefs.saveSettings(updated)
                        if (enable) {
                            startBackgroundServiceWithPermission()
                        } else {
                            NfcGuardBackgroundService.stop(applicationContext)
                        }
                    },
                    onTogglePauseService = { pause ->
                        val updated = appSettingsState.copy(servicePaused = pause)
                        appSettingsState = updated
                        appPrefs.saveSettings(updated)
                        NfcGuardBackgroundService.setPaused(applicationContext, pause)
                    },
                    onRequestBrowserRole = {
                        if (!appSettingsState.webLinkGuardEnabled) {
                            val updated = appSettingsState.copy(webLinkGuardEnabled = true)
                            appSettingsState = updated
                            appPrefs.saveSettings(updated)
                            BrowserForwardingHelper.setWebLinkAliasEnabled(this, true)
                        }
                        runCatching {
                            browserRoleLauncher.launch(
                                BrowserForwardingHelper.createBrowserRoleOrSettingsIntent(this)
                            )
                        }.onFailure {
                            openAppDefaultSettings()
                        }
                    },
                    onToggleWebLinkGuard = { enabled ->
                        val updated = appSettingsState.copy(webLinkGuardEnabled = enabled)
                        appSettingsState = updated
                        appPrefs.saveSettings(updated)
                        BrowserForwardingHelper.setWebLinkAliasEnabled(this, enabled)
                        refreshSystemLinkState()
                    },
                    onCheckCustomDomain = { domain ->
                        val result = BrowserForwardingHelper.inspectDomainAppLink(this, domain)
                        customDomainStatusState = result
                        customDomainNotFoundState = (result == null)
                    },
                    onOpenAppLinkSettings = { pkg ->
                        val opened = runCatching {
                            startActivity(BrowserForwardingHelper.createOpenByDefaultSettingsIntent(pkg))
                        }.isSuccess
                        if (!opened) {
                            runCatching {
                                startActivity(BrowserForwardingHelper.createPackageDetailsSettingsIntent(pkg))
                            }.onFailure {
                                openAppDefaultSettings()
                            }
                        }
                    },
                    onOpenDefaultAppSettings = { openAppDefaultSettings() },
                    onOpenNfcSettings = { openSystemNfcSettings() },
                    onManualScan = { details ->
                        nfcGuard.inspectTagDetails(details, sourceAction = "MANUAL_SCAN")
                    },
                    onUpdateSettings = { updated ->
                        appSettingsState = updated
                        appPrefs.saveSettings(updated)
                        nfcGuard.updateConfig(appPrefs.toNfcGuardConfig(updated))
                    },
                    onClearHistory = {
                        scanHistory.clear()
                        appPrefs.saveHistory(emptyList())
                    }
                )
            }
        }
    }

    override fun onResume() {
        super.onResume()
        if (::appPrefs.isInitialized) {
            appSettingsState = appPrefs.loadSettings()
            scanHistory.clear()
            scanHistory.addAll(appPrefs.loadHistory())
            refreshSystemLinkState()
            customDomainStatusState?.domain?.let { prevDomain ->
                customDomainStatusState = BrowserForwardingHelper.inspectDomainAppLink(this, prevDomain)
            }
        }
    }

    private fun refreshSystemLinkState() {
        isDefaultBrowserState = BrowserForwardingHelper.isDefaultBrowser(this)
        availableBrowsersState = BrowserForwardingHelper.listExternalBrowsers(this)
        appLinkStatusesState = BrowserForwardingHelper.inspectInstalledAppLinks(this)
        lastScannedDetailsState?.let { details ->
            lastTagDiagnosisState = BrowserForwardingHelper.diagnoseTagBackgroundInterception(this, details)
        }
    }

    private fun startBackgroundServiceWithPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                return
            }
        }
        NfcGuardBackgroundService.start(applicationContext)
    }

    private fun recordAuditEntry(entry: ScanHistoryEntry) {
        scanHistory.add(0, entry)
        appPrefs.saveHistory(scanHistory.toList())
    }

    private fun openSystemNfcSettings() {
        runCatching {
            startActivity(Intent(Settings.ACTION_NFC_SETTINGS))
        }.onFailure {
            startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS))
        }
    }

    private fun openAppDefaultSettings() {
        val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
            data = Uri.fromParts("package", packageName, null)
        }
        startActivity(intent)
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun NfcGuardAppShell(
    nfcSupported: Boolean,
    nfcEnabled: Boolean,
    settings: GuardAppSettings,
    serviceStatus: BackgroundServiceStatus,
    isDefaultBrowser: Boolean,
    availableBrowsers: List<BrowserOption>,
    appLinkStatuses: List<AppLinkStatus>,
    customDomainStatus: AppLinkStatus?,
    customDomainNotFound: Boolean,
    lastTagDiagnosis: TagBackgroundDiagnosis?,
    history: List<ScanHistoryEntry>,
    onToggleBackgroundService: (Boolean) -> Unit,
    onTogglePauseService: (Boolean) -> Unit,
    onRequestBrowserRole: () -> Unit,
    onToggleWebLinkGuard: (Boolean) -> Unit,
    onCheckCustomDomain: (String) -> Unit,
    onOpenAppLinkSettings: (String) -> Unit,
    onOpenDefaultAppSettings: () -> Unit,
    onOpenNfcSettings: () -> Unit,
    onManualScan: (com.nfcguard.sdk.model.NfcTagDetails) -> Unit,
    onUpdateSettings: (GuardAppSettings) -> Unit,
    onClearHistory: () -> Unit
) {
    var currentTab by remember { mutableStateOf(AppDestination.GUARD) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("NFC Guard") }
            )
        },
        bottomBar = {
            NavigationBar {
                AppDestination.entries.forEach { destination ->
                    NavigationBarItem(
                        selected = currentTab == destination,
                        onClick = { currentTab = destination },
                        icon = { Icon(destination.icon, contentDescription = destination.label) },
                        label = { Text(destination.label) }
                    )
                }
            }
        }
    ) { innerPadding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
        ) {
            when (currentTab) {
                AppDestination.GUARD -> GuardTab(
                    nfcSupported = nfcSupported,
                    nfcEnabled = nfcEnabled,
                    settings = settings,
                    serviceStatus = serviceStatus,
                    isDefaultBrowser = isDefaultBrowser,
                    appLinkStatuses = appLinkStatuses,
                    customDomainStatus = customDomainStatus,
                    customDomainNotFound = customDomainNotFound,
                    lastTagDiagnosis = lastTagDiagnosis,
                    latestEntry = history.firstOrNull(),
                    onToggleBackgroundService = onToggleBackgroundService,
                    onTogglePauseService = onTogglePauseService,
                    onRequestBrowserRole = onRequestBrowserRole,
                    onCheckCustomDomain = onCheckCustomDomain,
                    onOpenAppLinkSettings = onOpenAppLinkSettings,
                    onOpenDefaultAppSettings = onOpenDefaultAppSettings,
                    onOpenNfcSettings = onOpenNfcSettings,
                    onEnableReaderMode = { onUpdateSettings(settings.copy(useReaderMode = true)) },
                    onManualScan = onManualScan
                )
                AppDestination.HISTORY -> HistoryTab(
                    entries = history,
                    onClearHistory = onClearHistory
                )
                AppDestination.SETTINGS -> SettingsTab(
                    settings = settings,
                    availableBrowsers = availableBrowsers,
                    onToggleWebLinkGuard = onToggleWebLinkGuard,
                    onUpdateSettings = onUpdateSettings
                )
            }
        }
    }
}
