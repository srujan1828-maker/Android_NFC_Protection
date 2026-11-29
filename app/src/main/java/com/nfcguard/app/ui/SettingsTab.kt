package com.nfcguard.app.ui

import androidx.compose.foundation.clickable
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
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.InputChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.nfcguard.app.data.BrowserOption
import com.nfcguard.app.data.GuardAppSettings
import com.nfcguard.app.data.OnlineProviderOption

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SettingsTab(
    settings: GuardAppSettings,
    availableBrowsers: List<BrowserOption>,
    onToggleWebLinkGuard: (Boolean) -> Unit,
    onUpdateSettings: (GuardAppSettings) -> Unit
) {
    var sbKey by remember(settings.safeBrowsingApiKey) { mutableStateOf(settings.safeBrowsingApiKey) }
    var vtKey by remember(settings.virusTotalApiKey) { mutableStateOf(settings.virusTotalApiKey) }
    var newTrustedDomain by remember { mutableStateOf("") }
    var newBlockedDomain by remember { mutableStateOf("") }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // Interception & Risk Enforcement Policy
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "Interception & Permission Policy",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold
                )
                SettingSwitchRow(
                    title = "Payment-Safe Mode (Recommended)",
                    subtitle = "Never interfere with contactless payments, EMV cards, Google Wallet, or UPI tags",
                    checked = settings.bypassPaymentTags,
                    onCheckedChange = { onUpdateSettings(settings.copy(bypassPaymentTags = it)) }
                )
                SettingSwitchRow(
                    title = "Use NFC Reader Mode",
                    subtitle = "Direct low-level tag reading while app is open instead of Foreground Dispatch",
                    checked = settings.useReaderMode,
                    onCheckedChange = { onUpdateSettings(settings.copy(useReaderMode = it)) }
                )
                SettingSwitchRow(
                    title = "Require Risk Acknowledgment",
                    subtitle = "User must tick checkbox before allowing High/Critical tags",
                    checked = settings.requireExplicitConfirmOnHighRisk,
                    onCheckedChange = { onUpdateSettings(settings.copy(requireExplicitConfirmOnHighRisk = it)) }
                )
                SettingSwitchRow(
                    title = "Hard-Block Critical Threats",
                    subtitle = "Disable Allow button completely when risk is Critical",
                    checked = settings.blockExecutionWhenCritical,
                    onCheckedChange = { onUpdateSettings(settings.copy(blockExecutionWhenCritical = it)) }
                )
                SettingSwitchRow(
                    title = "Auto-Start Service on Boot",
                    subtitle = "Resume background NFC Guard automatically after device reboot",
                    checked = settings.startOnBoot,
                    onCheckedChange = { onUpdateSettings(settings.copy(startOnBoot = it)) }
                )
                SettingSwitchRow(
                    title = "High-Risk Threat Notifications",
                    subtitle = "Post an alert notification whenever a High or Critical tag is intercepted",
                    checked = settings.showThreatNotifications,
                    onCheckedChange = { onUpdateSettings(settings.copy(showThreatNotifications = it)) }
                )
                SettingSwitchRow(
                    title = "Web-Link Guard (Android 12+ Browser Role)",
                    subtitle = "Allow NFC Guard to intercept ACTION_VIEW https:// NFC tags before forwarding to your browser",
                    checked = settings.webLinkGuardEnabled,
                    onCheckedChange = onToggleWebLinkGuard
                )
            }
        }

        if (availableBrowsers.isNotEmpty()) {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        text = "Forward Approved Web Links To",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = "After you allow an NFC web link (when no native app handles it), NFC Guard opens it in:",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { onUpdateSettings(settings.copy(preferredBrowserPackage = null)) }
                            .padding(vertical = 2.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        RadioButton(
                            selected = settings.preferredBrowserPackage == null,
                            onClick = { onUpdateSettings(settings.copy(preferredBrowserPackage = null)) }
                        )
                        Text("Auto-pick / Ask every time", style = MaterialTheme.typography.bodySmall)
                    }
                    availableBrowsers.forEach { browser ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable {
                                    onUpdateSettings(settings.copy(preferredBrowserPackage = browser.packageName))
                                }
                                .padding(vertical = 2.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            RadioButton(
                                selected = settings.preferredBrowserPackage == browser.packageName,
                                onClick = {
                                    onUpdateSettings(settings.copy(preferredBrowserPackage = browser.packageName))
                                }
                            )
                            Text("${browser.appLabel} (${browser.packageName})", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
        }

        // Online Reputation Scanner Provider
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "Online URL Inspection & Reputation",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold
                )
                OnlineProviderOption.entries.forEach { option ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { onUpdateSettings(settings.copy(onlineProvider = option)) }
                            .padding(vertical = 2.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        RadioButton(
                            selected = settings.onlineProvider == option,
                            onClick = { onUpdateSettings(settings.copy(onlineProvider = option)) }
                        )
                        Text(option.label, style = MaterialTheme.typography.bodySmall)
                    }
                }

                if (settings.onlineProvider == OnlineProviderOption.GOOGLE_SAFE_BROWSING ||
                    settings.onlineProvider == OnlineProviderOption.ALL_LIVE
                ) {
                    OutlinedTextField(
                        value = sbKey,
                        onValueChange = { sbKey = it },
                        label = { Text("Google Safe Browsing API Key") },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                }

                if (settings.onlineProvider == OnlineProviderOption.VIRUSTOTAL ||
                    settings.onlineProvider == OnlineProviderOption.ALL_LIVE
                ) {
                    OutlinedTextField(
                        value = vtKey,
                        onValueChange = { vtKey = it },
                        label = { Text("VirusTotal API Key") },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                }

                if (settings.onlineProvider == OnlineProviderOption.GOOGLE_SAFE_BROWSING ||
                    settings.onlineProvider == OnlineProviderOption.VIRUSTOTAL ||
                    settings.onlineProvider == OnlineProviderOption.ALL_LIVE
                ) {
                    Button(
                        onClick = {
                            onUpdateSettings(
                                settings.copy(
                                    safeBrowsingApiKey = sbKey.trim(),
                                    virusTotalApiKey = vtKey.trim()
                                )
                            )
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Save API Keys")
                    }
                }
            }
        }

        // Trusted Domains Allowlist
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "Trusted Domains (Allowlist)",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold
                )
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedTextField(
                        value = newTrustedDomain,
                        onValueChange = { newTrustedDomain = it },
                        label = { Text("e.g. yourcompany.com") },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                    IconButton(onClick = {
                        val cleaned = newTrustedDomain.trim().lowercase()
                        if (cleaned.isNotEmpty()) {
                            onUpdateSettings(settings.copy(trustedDomains = settings.trustedDomains + cleaned))
                            newTrustedDomain = ""
                        }
                    }) {
                        Icon(Icons.Rounded.Add, contentDescription = "Add trusted domain")
                    }
                }
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    settings.trustedDomains.sorted().forEach { domain ->
                        InputChip(
                            selected = true,
                            onClick = {
                                onUpdateSettings(settings.copy(trustedDomains = settings.trustedDomains - domain))
                            },
                            label = { Text(domain) },
                            trailingIcon = {
                                Icon(Icons.Rounded.Close, contentDescription = "Remove", modifier = Modifier.size(16.dp))
                            }
                        )
                    }
                }
            }
        }

        // Blocked Domains Blocklist
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "Blocked Domains (Always Critical)",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold
                )
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedTextField(
                        value = newBlockedDomain,
                        onValueChange = { newBlockedDomain = it },
                        label = { Text("e.g. bad-domain.xyz") },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                    IconButton(onClick = {
                        val cleaned = newBlockedDomain.trim().lowercase()
                        if (cleaned.isNotEmpty()) {
                            onUpdateSettings(settings.copy(blockedDomains = settings.blockedDomains + cleaned))
                            newBlockedDomain = ""
                        }
                    }) {
                        Icon(Icons.Rounded.Add, contentDescription = "Add blocked domain")
                    }
                }
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    settings.blockedDomains.sorted().forEach { domain ->
                        InputChip(
                            selected = true,
                            onClick = {
                                onUpdateSettings(settings.copy(blockedDomains = settings.blockedDomains - domain))
                            },
                            label = { Text(domain) },
                            trailingIcon = {
                                Icon(Icons.Rounded.Close, contentDescription = "Remove", modifier = Modifier.size(16.dp))
                            }
                        )
                    }
                }
            }
        }

        Spacer(Modifier.height(12.dp))
    }
}

@Composable
private fun SettingSwitchRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable { onCheckedChange(!checked) }
            .padding(vertical = 4.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
            Text(title, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
            Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Switch(checked = checked, onCheckedChange = onCheckedChange)
    }
}
