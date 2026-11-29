package com.nfcguard.sdk.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Dangerous
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Nfc
import androidx.compose.material.icons.rounded.Public
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import com.nfcguard.sdk.NfcGuard
import com.nfcguard.sdk.NfcGuardUiState
import com.nfcguard.sdk.config.NfcGuardConfig
import com.nfcguard.sdk.model.ParsedNdefRecord
import com.nfcguard.sdk.model.ReputationVerdict
import com.nfcguard.sdk.model.RiskLevel
import com.nfcguard.sdk.model.ScanFinding
import com.nfcguard.sdk.model.SecurityScanReport

/**
 * Drop-in Jetpack Compose host that observes [guard] and automatically presents the NFC security
 * scan and permission confirmation dialog whenever a tag is read.
 */
@Composable
fun NfcGuardPermissionHost(guard: NfcGuard) {
    DisposableEffect(guard) {
        guard.registerComposeHost()
        onDispose {
            guard.unregisterComposeHost()
        }
    }
    val uiState by guard.uiState.collectAsState()

    when (val state = uiState) {
        is NfcGuardUiState.Idle -> Unit
        is NfcGuardUiState.Scanning -> {
            NfcScanningDialog(
                tagPreview = state.tagPreview,
                onCancel = { guard.cancelPendingScan(notifyUserCancel = true) }
            )
        }
        is NfcGuardUiState.AwaitingPermission -> {
            NfcPermissionDialog(
                report = state.report,
                config = guard.config,
                onAllow = { guard.approvePending() },
                onDeny = { guard.denyPending() }
            )
        }
    }
}

@Composable
fun NfcScanningDialog(
    tagPreview: String,
    onCancel: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onCancel,
        properties = DialogProperties(dismissOnClickOutside = false),
        icon = {
            Icon(
                imageVector = Icons.Rounded.Security,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary
            )
        },
        title = { Text("Scanning NFC Tag…") },
        text = {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(16.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                CircularProgressIndicator(modifier = Modifier.size(28.dp), strokeWidth = 3.dp)
                Column {
                    Text(
                        text = "Inspecting payload and checking link reputation before opening.",
                        style = MaterialTheme.typography.bodyMedium
                    )
                    if (tagPreview.isNotBlank()) {
                        Spacer(Modifier.height(6.dp))
                        Text(
                            text = tagPreview,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        },
        confirmButton = {},
        dismissButton = {
            OutlinedButton(onClick = onCancel) {
                Text("Cancel")
            }
        }
    )
}

/**
 * Material 3 security-scan permission dialog displaying risk level, heuristic findings, online
 * reputation checks, and an expandable NDEF record breakdown.
 */
@Composable
fun NfcPermissionDialog(
    report: SecurityScanReport,
    config: NfcGuardConfig,
    onAllow: () -> Unit,
    onDeny: () -> Unit
) {
    val riskStyle = remember(report.overallRisk) { riskVisualStyle(report.overallRisk) }
    val requiresAck = config.requireExplicitConfirmOnHighRisk &&
        (report.overallRisk == RiskLevel.HIGH || report.overallRisk == RiskLevel.CRITICAL)
    val isBlocked = config.blockExecutionWhenCritical && report.overallRisk == RiskLevel.CRITICAL

    var ackChecked by remember(report) { mutableStateOf(false) }
    var detailsExpanded by remember(report) { mutableStateOf(false) }

    AlertDialog(
        onDismissRequest = onDeny,
        properties = DialogProperties(dismissOnClickOutside = false),
        title = {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Icon(
                    imageVector = riskStyle.icon,
                    contentDescription = null,
                    tint = riskStyle.accentColor,
                    modifier = Modifier.size(28.dp)
                )
                Column {
                    Text(
                        text = "NFC Permission Request",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                    Surface(
                        color = riskStyle.containerColor,
                        shape = RoundedCornerShape(6.dp)
                    ) {
                        Text(
                            text = report.overallRisk.label.uppercase(),
                            color = riskStyle.accentColor,
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp)
                        )
                    }
                }
            }
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 430.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                // Action summary card
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f))
                        .padding(12.dp)
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Nfc,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp),
                            tint = MaterialTheme.colorScheme.primary
                        )
                        Text(
                            text = "Requested Action",
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = report.tagDetails.primaryActionSummary(),
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.Medium
                    )
                }

                // Security findings
                Text(
                    text = "Security Scan Results",
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.SemiBold
                )

                if (report.findings.isEmpty()) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .background(Color(0xFF1B5E20).copy(alpha = 0.1f))
                            .padding(10.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.CheckCircle,
                            contentDescription = null,
                            tint = Color(0xFF2E7D32),
                            modifier = Modifier.size(18.dp)
                        )
                        Text(
                            text = "No suspicious URL patterns, scripts, or deceptive records detected.",
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                } else {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        report.findings.forEach { finding ->
                            FindingItem(finding)
                        }
                    }
                }

                // Online reputation results
                if (report.onlineResults.isNotEmpty()) {
                    Text(
                        text = "Online Reputation Check",
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = FontWeight.SemiBold
                    )
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        report.onlineResults.forEach { result ->
                            val verdictColor = when (result.verdict) {
                                ReputationVerdict.CLEAN -> Color(0xFF2E7D32)
                                ReputationVerdict.SUSPICIOUS -> Color(0xFFEF6C00)
                                ReputationVerdict.MALICIOUS -> Color(0xFFC62828)
                                ReputationVerdict.UNKNOWN, ReputationVerdict.ERROR ->
                                    MaterialTheme.colorScheme.onSurfaceVariant
                            }
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(8.dp))
                                    .border(
                                        1.dp,
                                        MaterialTheme.colorScheme.outlineVariant,
                                        RoundedCornerShape(8.dp)
                                    )
                                    .padding(8.dp)
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Public,
                                    contentDescription = null,
                                    tint = verdictColor,
                                    modifier = Modifier.size(16.dp)
                                )
                                Column {
                                    Text(
                                        text = "${result.providerName}: ${result.verdict.name}",
                                        style = MaterialTheme.typography.labelMedium,
                                        color = verdictColor,
                                        fontWeight = FontWeight.Bold
                                    )
                                    if (!result.details.isNullOrBlank()) {
                                        Text(
                                            text = result.details,
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                }
                            }
                        }
                    }
                }

                // Expandable Tag & NDEF Breakdown
                HorizontalDivider()
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(6.dp))
                        .clickable { detailsExpanded = !detailsExpanded }
                        .padding(vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = "Tag & NDEF Record Details (${report.tagDetails.records.size})",
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.primary
                    )
                    Icon(
                        imageVector = if (detailsExpanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary
                    )
                }

                AnimatedVisibility(visible = detailsExpanded) {
                    Column(
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = buildString {
                                append("Tag ID: ${report.tagDetails.tagIdHex}\n")
                                append("Tech: ${report.tagDetails.techList.joinToString().ifBlank { "Simulated / Unknown" }}\n")
                                append("Payload Size: ${report.tagDetails.ndefMessageSizeBytes} bytes")
                                report.tagDetails.isWritable?.let { append(" | Writable: $it") }
                            },
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        report.tagDetails.records.forEach { rec ->
                            RecordDetailCard(rec)
                        }
                    }
                }

                // High-risk explicit confirmation checkbox
                if (requiresAck && !isBlocked) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .background(riskStyle.containerColor)
                            .clickable { ackChecked = !ackChecked }
                            .padding(end = 8.dp)
                    ) {
                        Checkbox(
                            checked = ackChecked,
                            onCheckedChange = { ackChecked = it }
                        )
                        Text(
                            text = "I understand the security warnings and still want to open this tag.",
                            style = MaterialTheme.typography.bodySmall,
                            fontWeight = FontWeight.Medium
                        )
                    }
                }
            }
        },
        confirmButton = {
            if (!isBlocked) {
                Button(
                    onClick = onAllow,
                    enabled = !requiresAck || ackChecked,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (report.overallRisk >= RiskLevel.HIGH) {
                            Color(0xFFC62828)
                        } else {
                            MaterialTheme.colorScheme.primary
                        }
                    )
                ) {
                    Text(if (report.overallRisk >= RiskLevel.HIGH) "Allow Anyway" else "Allow & Open")
                }
            }
        },
        dismissButton = {
            OutlinedButton(onClick = onDeny) {
                Text(if (isBlocked) "Block & Close" else "Deny")
            }
        }
    )
}

@Composable
private fun FindingItem(finding: ScanFinding) {
    val style = riskVisualStyle(finding.severity)
    Row(
        verticalAlignment = Alignment.Top,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(8.dp))
            .background(style.containerColor)
            .padding(10.dp)
    ) {
        Icon(
            imageVector = style.icon,
            contentDescription = null,
            tint = style.accentColor,
            modifier = Modifier
                .padding(top = 2.dp)
                .size(16.dp)
        )
        Column {
            Text(
                text = "[${finding.severity.label}] ${finding.title}",
                style = MaterialTheme.typography.labelMedium,
                color = style.accentColor,
                fontWeight = FontWeight.Bold
            )
            Spacer(Modifier.height(2.dp))
            Text(
                text = finding.description,
                style = MaterialTheme.typography.bodySmall
            )
        }
    }
}

@Composable
private fun RecordDetailCard(record: ParsedNdefRecord, indent: Int = 0) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = (indent * 12).dp)
            .clip(RoundedCornerShape(8.dp))
            .border(1.dp, MaterialTheme.colorScheme.outlineVariant, RoundedCornerShape(8.dp))
            .padding(8.dp),
        verticalArrangement = Arrangement.spacedBy(3.dp)
    ) {
        Text(
            text = "#${record.index + 1} • ${record.tnfLabel} • ${record.typeName}",
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.Bold
        )
        Text(
            text = record.summary,
            style = MaterialTheme.typography.bodySmall
        )
        if (record.rawPayloadHex.isNotBlank()) {
            Text(
                text = "HEX (${record.payloadSizeBytes}B): ${record.rawPayloadHex}",
                style = MaterialTheme.typography.labelSmall,
                fontFamily = FontFamily.Monospace,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        record.nestedRecords.forEach { nested ->
            RecordDetailCard(nested, indent + 1)
        }
    }
}

private data class RiskVisualStyle(
    val accentColor: Color,
    val containerColor: Color,
    val icon: ImageVector
)

private fun riskVisualStyle(risk: RiskLevel): RiskVisualStyle = when (risk) {
    RiskLevel.SAFE -> RiskVisualStyle(
        accentColor = Color(0xFF2E7D32),
        containerColor = Color(0xFF2E7D32).copy(alpha = 0.12f),
        icon = Icons.Rounded.Shield
    )
    RiskLevel.LOW -> RiskVisualStyle(
        accentColor = Color(0xFF1565C0),
        containerColor = Color(0xFF1565C0).copy(alpha = 0.12f),
        icon = Icons.Rounded.Info
    )
    RiskLevel.MEDIUM -> RiskVisualStyle(
        accentColor = Color(0xFFEF6C00),
        containerColor = Color(0xFFEF6C00).copy(alpha = 0.14f),
        icon = Icons.Rounded.Warning
    )
    RiskLevel.HIGH -> RiskVisualStyle(
        accentColor = Color(0xFFD84315),
        containerColor = Color(0xFFD84315).copy(alpha = 0.14f),
        icon = Icons.Rounded.Warning
    )
    RiskLevel.CRITICAL -> RiskVisualStyle(
        accentColor = Color(0xFFC62828),
        containerColor = Color(0xFFC62828).copy(alpha = 0.16f),
        icon = Icons.Rounded.Dangerous
    )
}
