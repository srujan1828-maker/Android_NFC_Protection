package com.nfcguard.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Nfc
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.nfcguard.app.data.AppLinkInterceptState
import com.nfcguard.app.data.AppLinkStatus
import com.nfcguard.app.data.AuditDecision
import com.nfcguard.app.data.GuardAppSettings
import com.nfcguard.app.data.ScanHistoryEntry
import com.nfcguard.app.data.TagBackgroundDiagnosis
import com.nfcguard.app.data.TagBypassSeverity
import com.nfcguard.app.service.BackgroundServiceStatus
import com.nfcguard.sdk.model.NfcPayloadType
import com.nfcguard.sdk.model.NfcTagDetails
import com.nfcguard.sdk.model.ParsedNdefRecord

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun GuardTab(
    nfcSupported: Boolean,
    nfcEnabled: Boolean,
    settings: GuardAppSettings,
    serviceStatus: BackgroundServiceStatus,
    isDefaultBrowser: Boolean,
    appLinkStatuses: List<AppLinkStatus>,
    customDomainStatus: AppLinkStatus?,
    customDomainNotFound: Boolean,
    lastTagDiagnosis: TagBackgroundDiagnosis?,
    latestEntry: ScanHistoryEntry?,
    onToggleBackgroundService: (Boolean) -> Unit,
    onTogglePauseService: (Boolean) -> Unit,
    onRequestBrowserRole: () -> Unit,
    onCheckCustomDomain: (String) -> Unit,
    onOpenAppLinkSettings: (String) -> Unit,
    onOpenDefaultAppSettings: () -> Unit,
    onOpenNfcSettings: () -> Unit,
    onEnableReaderMode: () -> Unit,
    onManualScan: (NfcTagDetails) -> Unit
) {
    var manualUri by remember { mutableStateOf("") }
    var customDomainQuery by remember { mutableStateOf("") }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // Active NFC Status Card
        val statusColor = when {
            !nfcSupported -> MaterialTheme.colorScheme.surfaceVariant
            nfcEnabled -> Color(0xFF1B5E20).copy(alpha = 0.12f)
            else -> Color(0xFFEF6C00).copy(alpha = 0.14f)
        }
        Card(
            colors = CardDefaults.cardColors(containerColor = statusColor),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Icon(
                        imageVector = when {
                            !nfcSupported -> Icons.Rounded.Nfc
                            nfcEnabled -> Icons.Rounded.Security
                            else -> Icons.Rounded.Warning
                        },
                        contentDescription = null,
                        tint = when {
                            !nfcSupported -> MaterialTheme.colorScheme.onSurfaceVariant
                            nfcEnabled -> Color(0xFF2E7D32)
                            else -> Color(0xFFEF6C00)
                        },
                        modifier = Modifier.size(28.dp)
                    )
                    Column {
                        Text(
                            text = when {
                                !nfcSupported -> "NFC Hardware Unavailable"
                                nfcEnabled && serviceStatus.isRunning && !serviceStatus.isPaused ->
                                    "NFC Guard Active"
                                nfcEnabled && serviceStatus.isPaused ->
                                    "NFC Guard Paused"
                                nfcEnabled -> "NFC Ready (Foreground Only)"
                                else -> "NFC Is Turned Off"
                            },
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = when {
                                !nfcSupported -> "This device does not report NFC hardware."
                                nfcEnabled && settings.useReaderMode -> "Keep this screen open and tap the Instagram tag. Review the link and choose Allow or Deny."
                                nfcEnabled -> "Enable Reader Mode here to review the tag before Android opens its link."
                                else -> "Turn on NFC in Android Settings to scan physical tags."
                            },
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                }

                if (nfcSupported && !nfcEnabled) {
                    OutlinedButton(onClick = onOpenNfcSettings) {
                        Icon(Icons.Rounded.Settings, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.size(6.dp))
                        Text("Open NFC Settings")
                    }
                }

                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    AssistChip(
                        onClick = onEnableReaderMode,
                        enabled = !settings.useReaderMode && nfcEnabled,
                        label = {
                            Text(if (settings.useReaderMode) "Reader Mode on" else "Enable Reader Mode")
                        }
                    )
                    AssistChip(
                        onClick = {},
                        label = { Text(settings.onlineProvider.label.substringBefore(" (")) }
                    )
                    if (settings.bypassPaymentTags) {
                        AssistChip(onClick = {}, label = { Text("Payment-Safe") })
                    }
                    if (settings.blockExecutionWhenCritical) {
                        AssistChip(onClick = {}, label = { Text("Critical Blocked") })
                    }
                }
            }
        }

        // Background Interception Readiness Card
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(
                modifier = Modifier.padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
                        Text(
                            text = "Background Gatekeeper Service",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = when {
                                !serviceStatus.isRunning -> "Stopped • Background alerts inactive"
                                serviceStatus.isPaused -> "Paused • Tags pass through directly"
                                else -> "Active • Blocked: ${serviceStatus.blockedCount} | Allowed: ${serviceStatus.allowedCount}"
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(
                        checked = serviceStatus.isRunning,
                        onCheckedChange = onToggleBackgroundService
                    )
                }

                if (serviceStatus.isRunning) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text("Pause interception temporarily", style = MaterialTheme.typography.bodySmall)
                        Switch(
                            checked = serviceStatus.isPaused,
                            onCheckedChange = onTogglePauseService
                        )
                    }
                }

                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Icon(
                        imageVector = if (isDefaultBrowser) Icons.Rounded.CheckCircle else Icons.Rounded.Warning,
                        contentDescription = null,
                        tint = if (isDefaultBrowser) Color(0xFF2E7D32) else Color(0xFFEF6C00),
                        modifier = Modifier.size(18.dp)
                    )
                    Text(
                        text = if (isDefaultBrowser) {
                            "NFC Guard is the default browser. Instagram can still open supported links directly. Check its link settings below."
                        } else {
                            "For background web links on Android 16 or later, set NFC Guard as the default browser and turn off Open supported links in Instagram."
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = if (isDefaultBrowser) Color(0xFF2E7D32) else Color(0xFFEF6C00)
                    )
                }

                if (!isDefaultBrowser) {
                    Button(
                        onClick = onRequestBrowserRole,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Set NFC Guard as Background Link Guard")
                    }
                }

                OutlinedButton(
                    onClick = onOpenDefaultAppSettings,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("App Info & Default App Settings")
                }
            }
        }

        // Physical Tag Bypass Diagnostic Card
        TagDiagnosticCard(
            diagnosis = lastTagDiagnosis,
            onRequestBrowserRole = onRequestBrowserRole,
            onOpenAppLinkSettings = onOpenAppLinkSettings
        )

        // App Links Direct-Open Guard (Instagram, YouTube, etc. + Custom Domain Checker)
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(
                modifier = Modifier.padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    text = "Installed App Links (Bypass Protection)",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = "Apps with \"Open supported links\" ON open directly before NFC Guard. Tap Configure and turn OFF \"Open supported links\"—NFC Guard still opens that app after scanning.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                appLinkStatuses.forEach { item ->
                    AppLinkRow(item = item, onConfigure = onOpenAppLinkSettings)
                }

                HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedTextField(
                        value = customDomainQuery,
                        onValueChange = { customDomainQuery = it },
                        label = { Text("Check another domain (e.g. threads.net)") },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                    IconButton(
                        onClick = { onCheckCustomDomain(customDomainQuery) },
                        enabled = customDomainQuery.isNotBlank()
                    ) {
                        Icon(Icons.Rounded.Search, contentDescription = "Check domain")
                    }
                }
                if (customDomainStatus != null) {
                    AppLinkRow(item = customDomainStatus, onConfigure = onOpenAppLinkSettings)
                } else if (customDomainNotFound) {
                    Text(
                        text = "No dedicated native app claims that domain directly; Link Guard handles it.",
                        style = MaterialTheme.typography.labelSmall,
                        color = Color(0xFF2E7D32)
                    )
                }
            }
        }

        // Latest Decision Banner
        if (latestEntry != null) {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(
                        text = "Last Scan: ${latestEntry.decision.name} • ${latestEntry.overallRisk.label}",
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = FontWeight.Bold,
                        color = if (latestEntry.decision == AuditDecision.ALLOWED) {
                            Color(0xFF2E7D32)
                        } else {
                            Color(0xFFC62828)
                        }
                    )
                    Text(latestEntry.primaryAction, style = MaterialTheme.typography.bodySmall)
                    Text(
                        text = latestEntry.executionNote,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }

        // Manual URL / URI Security Check Utility
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(
                modifier = Modifier.padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = "Manual Link / Payload Scanner",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold
                )
                OutlinedTextField(
                    value = manualUri,
                    onValueChange = { manualUri = it },
                    placeholder = { Text("https://example.com or intent:...") },
                    label = { Text("Paste URI or payload to scan") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Button(
                    onClick = {
                        val trimmed = manualUri.trim()
                        if (trimmed.isNotEmpty()) {
                            onManualScan(manualUriTag(trimmed))
                        }
                    },
                    enabled = manualUri.isNotBlank(),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Rounded.Security, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.size(6.dp))
                    Text("Scan Payload")
                }
            }
        }

        Spacer(Modifier.height(8.dp))
    }
}

@Composable
private fun AppLinkRow(
    item: AppLinkStatus,
    onConfigure: (String) -> Unit
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
            Text(
                text = "${item.appLabel} (${item.domain})",
                style = MaterialTheme.typography.bodySmall,
                fontWeight = FontWeight.Medium
            )
            val (statusText, statusColor) = when (item.interceptState) {
                AppLinkInterceptState.PROTECTED_BY_GUARD ->
                    "Scanned by NFC Guard first" to Color(0xFF2E7D32)
                AppLinkInterceptState.NEEDS_BROWSER_ROLE ->
                    "App link off, but set NFC Guard as Link Guard above" to Color(0xFF1565C0)
                AppLinkInterceptState.BYPASSED_BY_APP ->
                    "Opens directly (tap Configure → turn OFF Open supported links)" to Color(0xFFEF6C00)
            }
            Text(
                text = statusText,
                style = MaterialTheme.typography.labelSmall,
                color = statusColor
            )
        }
        if (item.interceptState != AppLinkInterceptState.PROTECTED_BY_GUARD) {
            OutlinedButton(onClick = { onConfigure(item.handlerPackage) }) {
                Text("Configure")
            }
        } else {
            Icon(
                imageVector = Icons.Rounded.CheckCircle,
                contentDescription = "Protected",
                tint = Color(0xFF2E7D32),
                modifier = Modifier.size(20.dp)
            )
        }
    }
}

@Composable
private fun TagDiagnosticCard(
    diagnosis: TagBackgroundDiagnosis?,
    onRequestBrowserRole: () -> Unit,
    onOpenAppLinkSettings: (String) -> Unit
) {
    val containerColor = when (diagnosis?.severity) {
        TagBypassSeverity.PROTECTED -> Color(0xFF1B5E20).copy(alpha = 0.08f)
        TagBypassSeverity.AAR_LOCKED -> Color(0xFFC62828).copy(alpha = 0.10f)
        TagBypassSeverity.APP_LINK_BYPASS,
        TagBypassSeverity.NEEDS_BROWSER_ROLE,
        TagBypassSeverity.CUSTOM_SCHEME -> Color(0xFFEF6C00).copy(alpha = 0.10f)
        null -> MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f)
    }

    Card(
        colors = CardDefaults.cardColors(containerColor = containerColor),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Text(
                text = "Tap Tag Here to Diagnose Background Bypass",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Bold
            )
            if (diagnosis == null) {
                Text(
                    text = "If a tag still opens Instagram (or another app) directly while NFC Guard is closed, keep this screen open and tap that physical NFC tag once now. NFC Guard will inspect whether the tag has an AAR App-Lock, custom URI scheme, or OS App-Link bypass.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            } else {
                val headlineColor = when (diagnosis.severity) {
                    TagBypassSeverity.PROTECTED -> Color(0xFF2E7D32)
                    TagBypassSeverity.AAR_LOCKED -> Color(0xFFC62828)
                    else -> Color(0xFFEF6C00)
                }
                Text(
                    text = diagnosis.headline,
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.Bold,
                    color = headlineColor
                )
                Text(
                    text = "Tag Payload: ${diagnosis.scannedTarget}",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Text(
                    text = diagnosis.explanation,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                if (diagnosis.severity == TagBypassSeverity.APP_LINK_BYPASS && diagnosis.actionPackage != null) {
                    Button(
                        onClick = { onOpenAppLinkSettings(diagnosis.actionPackage) },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Fix: Turn OFF \"Open supported links\" in App Settings")
                    }
                }
                if (diagnosis.needsBrowserRole || diagnosis.severity == TagBypassSeverity.NEEDS_BROWSER_ROLE) {
                    OutlinedButton(
                        onClick = onRequestBrowserRole,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Set NFC Guard as Browser / Link Guard")
                    }
                }
            }
        }
    }
}

private fun manualUriTag(uri: String) = NfcTagDetails(
    tagIdHex = "Manual Check",
    techList = listOf("URI"),
    ndefMessageSizeBytes = uri.length,
    isNdefFormatted = true,
    records = listOf(
        ParsedNdefRecord(
            index = 0,
            tnf = 1,
            tnfLabel = "TNF_WELL_KNOWN",
            typeName = "RTD_URI (U)",
            payloadType = NfcPayloadType.URI,
            summary = uri,
            uri = uri,
            payloadSizeBytes = uri.length
        )
    )
)
