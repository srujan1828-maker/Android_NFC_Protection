package com.nfcguard.app.data

import android.content.Context
import com.nfcguard.sdk.config.NfcGuardConfig
import com.nfcguard.sdk.model.RiskLevel
import com.nfcguard.sdk.model.SecurityScanReport
import com.nfcguard.sdk.scanner.CompositeOnlineScanner
import com.nfcguard.sdk.scanner.GoogleSafeBrowsingScanner
import com.nfcguard.sdk.scanner.LiveUrlInspectorScanner
import com.nfcguard.sdk.scanner.OnlineReputationScanner
import com.nfcguard.sdk.scanner.VirusTotalUrlScanner
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

enum class OnlineProviderOption(val label: String) {
    LIVE_URL_INSPECTOR("Live Redirect & TLS Inspector (No API key needed)"),
    OFFLINE_ONLY("Offline Heuristics Only"),
    GOOGLE_SAFE_BROWSING("Live Inspector + Google Safe Browsing v4"),
    VIRUSTOTAL("Live Inspector + VirusTotal v3"),
    ALL_LIVE("Live Inspector + Safe Browsing + VirusTotal")
}

data class GuardAppSettings(
    val onlineProvider: OnlineProviderOption = OnlineProviderOption.LIVE_URL_INSPECTOR,
    val safeBrowsingApiKey: String = "",
    val virusTotalApiKey: String = "",
    val useReaderMode: Boolean = false,
    val requireExplicitConfirmOnHighRisk: Boolean = true,
    val blockExecutionWhenCritical: Boolean = false,
    val trustedDomains: Set<String> = emptySet(),
    val blockedDomains: Set<String> = emptySet(),
    val backgroundServiceEnabled: Boolean = true,
    val startOnBoot: Boolean = true,
    val servicePaused: Boolean = false,
    val showThreatNotifications: Boolean = true,
    val bypassPaymentTags: Boolean = true,
    val webLinkGuardEnabled: Boolean = true,
    val preferredBrowserPackage: String? = null
)

enum class AuditDecision {
    ALLOWED,
    DENIED
}

data class ScanHistoryEntry(
    val id: String = UUID.randomUUID().toString(),
    val timestampMs: Long,
    val tagIdHex: String,
    val sourceAction: String,
    val primaryAction: String,
    val overallRisk: RiskLevel,
    val decision: AuditDecision,
    val executionNote: String,
    val findingsSummary: List<String>,
    val onlineSummary: List<String>,
    val recordsCount: Int
)

class AppPreferences(context: Context) {

    private val prefs = context.getSharedPreferences("nfc_guard_app_prefs", Context.MODE_PRIVATE)

    fun loadSettings(): GuardAppSettings {
        val providerName = prefs.getString(KEY_PROVIDER, OnlineProviderOption.LIVE_URL_INSPECTOR.name)
        val provider = runCatching {
            OnlineProviderOption.valueOf(providerName ?: OnlineProviderOption.LIVE_URL_INSPECTOR.name)
        }.getOrDefault(OnlineProviderOption.LIVE_URL_INSPECTOR)

        val trusted = prefs.getStringSet(KEY_TRUSTED_DOMAINS, emptySet())?.toSet() ?: emptySet()
        val blocked = prefs.getStringSet(KEY_BLOCKED_DOMAINS, emptySet())?.toSet() ?: emptySet()

        return GuardAppSettings(
            onlineProvider = provider,
            safeBrowsingApiKey = prefs.getString(KEY_SB_API_KEY, "") ?: "",
            virusTotalApiKey = prefs.getString(KEY_VT_API_KEY, "") ?: "",
            useReaderMode = prefs.getBoolean(KEY_READER_MODE, false),
            requireExplicitConfirmOnHighRisk = prefs.getBoolean(KEY_REQUIRE_ACK, true),
            blockExecutionWhenCritical = prefs.getBoolean(KEY_BLOCK_CRITICAL, false),
            trustedDomains = trusted,
            blockedDomains = blocked,
            backgroundServiceEnabled = prefs.getBoolean(KEY_BG_SERVICE, true),
            startOnBoot = prefs.getBoolean(KEY_START_ON_BOOT, true),
            servicePaused = prefs.getBoolean(KEY_SERVICE_PAUSED, false),
            showThreatNotifications = prefs.getBoolean(KEY_THREAT_NOTIFS, true),
            bypassPaymentTags = prefs.getBoolean(KEY_BYPASS_PAYMENTS, true),
            webLinkGuardEnabled = prefs.getBoolean(KEY_WEB_LINK_GUARD, true),
            preferredBrowserPackage = prefs.getString(KEY_PREFERRED_BROWSER, null)
        )
    }

    fun saveSettings(settings: GuardAppSettings) {
        prefs.edit()
            .putString(KEY_PROVIDER, settings.onlineProvider.name)
            .putString(KEY_SB_API_KEY, settings.safeBrowsingApiKey.trim())
            .putString(KEY_VT_API_KEY, settings.virusTotalApiKey.trim())
            .putBoolean(KEY_READER_MODE, settings.useReaderMode)
            .putBoolean(KEY_REQUIRE_ACK, settings.requireExplicitConfirmOnHighRisk)
            .putBoolean(KEY_BLOCK_CRITICAL, settings.blockExecutionWhenCritical)
            .putStringSet(KEY_TRUSTED_DOMAINS, settings.trustedDomains)
            .putStringSet(KEY_BLOCKED_DOMAINS, settings.blockedDomains)
            .putBoolean(KEY_BG_SERVICE, settings.backgroundServiceEnabled)
            .putBoolean(KEY_START_ON_BOOT, settings.startOnBoot)
            .putBoolean(KEY_SERVICE_PAUSED, settings.servicePaused)
            .putBoolean(KEY_THREAT_NOTIFS, settings.showThreatNotifications)
            .putBoolean(KEY_BYPASS_PAYMENTS, settings.bypassPaymentTags)
            .putBoolean(KEY_WEB_LINK_GUARD, settings.webLinkGuardEnabled)
            .putString(KEY_PREFERRED_BROWSER, settings.preferredBrowserPackage)
            .apply()
    }

    fun loadHistory(): List<ScanHistoryEntry> {
        val raw = prefs.getString(KEY_HISTORY_JSON, null) ?: return emptyList()
        return decodeHistoryJson(raw)
    }

    fun saveHistory(entries: List<ScanHistoryEntry>) {
        val trimmed = entries.take(MAX_HISTORY_ITEMS)
        prefs.edit().putString(KEY_HISTORY_JSON, encodeHistoryJson(trimmed)).apply()
    }

    fun toNfcGuardConfig(settings: GuardAppSettings): NfcGuardConfig {
        val baseConfig = NfcGuardConfig(
            useReaderMode = settings.useReaderMode,
            trustedDomains = settings.trustedDomains,
            blockedDomains = settings.blockedDomains,
            requireExplicitConfirmOnHighRisk = settings.requireExplicitConfirmOnHighRisk,
            blockExecutionWhenCritical = settings.blockExecutionWhenCritical,
            bypassPaymentTags = settings.bypassPaymentTags
        )

        val liveInspector = LiveUrlInspectorScanner(configProvider = { baseConfig })
        val scanner: OnlineReputationScanner? = when (settings.onlineProvider) {
            OnlineProviderOption.OFFLINE_ONLY -> null
            OnlineProviderOption.LIVE_URL_INSPECTOR -> liveInspector
            OnlineProviderOption.GOOGLE_SAFE_BROWSING -> CompositeOnlineScanner(
                buildList {
                    add(liveInspector)
                    if (settings.safeBrowsingApiKey.isNotBlank()) {
                        add(GoogleSafeBrowsingScanner(apiKey = settings.safeBrowsingApiKey))
                    }
                }
            )
            OnlineProviderOption.VIRUSTOTAL -> CompositeOnlineScanner(
                buildList {
                    add(liveInspector)
                    if (settings.virusTotalApiKey.isNotBlank()) {
                        add(VirusTotalUrlScanner(apiKey = settings.virusTotalApiKey))
                    }
                }
            )
            OnlineProviderOption.ALL_LIVE -> CompositeOnlineScanner(
                buildList {
                    add(liveInspector)
                    if (settings.safeBrowsingApiKey.isNotBlank()) {
                        add(GoogleSafeBrowsingScanner(apiKey = settings.safeBrowsingApiKey))
                    }
                    if (settings.virusTotalApiKey.isNotBlank()) {
                        add(VirusTotalUrlScanner(apiKey = settings.virusTotalApiKey))
                    }
                }
            )
        }

        return baseConfig.copy(
            enableOnlineScan = scanner != null,
            onlineScanner = scanner
        )
    }

    companion object {
        private const val MAX_HISTORY_ITEMS = 100
        private const val KEY_PROVIDER = "online_provider"
        private const val KEY_SB_API_KEY = "sb_api_key"
        private const val KEY_VT_API_KEY = "vt_api_key"
        private const val KEY_READER_MODE = "use_reader_mode"
        private const val KEY_REQUIRE_ACK = "require_ack"
        private const val KEY_BLOCK_CRITICAL = "block_critical"
        private const val KEY_TRUSTED_DOMAINS = "trusted_domains"
        private const val KEY_BLOCKED_DOMAINS = "blocked_domains"
        private const val KEY_BG_SERVICE = "bg_service_enabled"
        private const val KEY_START_ON_BOOT = "start_on_boot"
        private const val KEY_SERVICE_PAUSED = "service_paused"
        private const val KEY_THREAT_NOTIFS = "show_threat_notifs"
        private const val KEY_BYPASS_PAYMENTS = "bypass_payments"
        private const val KEY_WEB_LINK_GUARD = "web_link_guard"
        private const val KEY_PREFERRED_BROWSER = "preferred_browser"
        private const val KEY_HISTORY_JSON = "scan_history_json"

        fun fromReport(
            report: SecurityScanReport,
            decision: AuditDecision,
            executionNote: String
        ): ScanHistoryEntry = ScanHistoryEntry(
            timestampMs = report.scannedAtEpochMs,
            tagIdHex = report.tagDetails.tagIdHex,
            sourceAction = report.sourceAction,
            primaryAction = report.tagDetails.primaryActionSummary(),
            overallRisk = report.overallRisk,
            decision = decision,
            executionNote = executionNote,
            findingsSummary = report.findings.map { "[${it.severity.label}] ${it.title}: ${it.description}" },
            onlineSummary = report.onlineResults.map {
                "${it.providerName}: ${it.verdict.name}${it.details?.let { d -> " ($d)" }.orEmpty()}"
            },
            recordsCount = report.tagDetails.records.size
        )

        internal fun encodeHistoryJson(entries: List<ScanHistoryEntry>): String {
            val array = JSONArray()
            for (entry in entries) {
                array.put(JSONObject().apply {
                    put("id", entry.id)
                    put("timestampMs", entry.timestampMs)
                    put("tagIdHex", entry.tagIdHex)
                    put("sourceAction", entry.sourceAction)
                    put("primaryAction", entry.primaryAction)
                    put("overallRisk", entry.overallRisk.name)
                    put("decision", entry.decision.name)
                    put("executionNote", entry.executionNote)
                    put("findingsSummary", JSONArray(entry.findingsSummary))
                    put("onlineSummary", JSONArray(entry.onlineSummary))
                    put("recordsCount", entry.recordsCount)
                })
            }
            return array.toString()
        }

        internal fun decodeHistoryJson(raw: String): List<ScanHistoryEntry> {
            return runCatching {
                val array = JSONArray(raw)
                buildList {
                    for (i in 0 until array.length()) {
                        val obj = array.optJSONObject(i) ?: continue
                        val risk = runCatching {
                            RiskLevel.valueOf(obj.optString("overallRisk", RiskLevel.SAFE.name))
                        }.getOrDefault(RiskLevel.SAFE)
                        val decision = runCatching {
                            AuditDecision.valueOf(obj.optString("decision", AuditDecision.DENIED.name))
                        }.getOrDefault(AuditDecision.DENIED)

                        add(
                            ScanHistoryEntry(
                                id = obj.optString("id", UUID.randomUUID().toString()),
                                timestampMs = obj.optLong("timestampMs", 0L),
                                tagIdHex = obj.optString("tagIdHex", "Unknown"),
                                sourceAction = obj.optString("sourceAction", "NFC_READ"),
                                primaryAction = obj.optString("primaryAction", ""),
                                overallRisk = risk,
                                decision = decision,
                                executionNote = obj.optString("executionNote", ""),
                                findingsSummary = obj.optJSONArray("findingsSummary").toStringList(),
                                onlineSummary = obj.optJSONArray("onlineSummary").toStringList(),
                                recordsCount = obj.optInt("recordsCount", 0)
                            )
                        )
                    }
                }
            }.getOrDefault(emptyList())
        }

        private fun JSONArray?.toStringList(): List<String> {
            if (this == null) return emptyList()
            return buildList {
                for (i in 0 until length()) {
                    optString(i)?.takeIf { it.isNotBlank() }?.let(::add)
                }
            }
        }
    }
}
