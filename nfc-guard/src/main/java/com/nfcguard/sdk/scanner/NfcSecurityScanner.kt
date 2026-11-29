package com.nfcguard.sdk.scanner

import com.nfcguard.sdk.config.NfcGuardConfig
import com.nfcguard.sdk.model.NfcTagDetails
import com.nfcguard.sdk.model.OnlineScanResult
import com.nfcguard.sdk.model.RecommendedAction
import com.nfcguard.sdk.model.ReputationVerdict
import com.nfcguard.sdk.model.RiskLevel
import com.nfcguard.sdk.model.ScanFinding
import com.nfcguard.sdk.model.SecurityScanReport
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Coordinates local heuristic scanning and optional online URL reputation lookups to produce
 * a unified [SecurityScanReport].
 */
class NfcSecurityScanner(
    private val config: NfcGuardConfig = NfcGuardConfig(),
    private val hostPackageName: String? = null
) {

    /**
     * Runs local heuristics and (when configured) online reputation checks for any HTTP(S) URIs
     * present in [tagDetails].
     */
    suspend fun scan(
        tagDetails: NfcTagDetails,
        sourceAction: String = "NFC_READ"
    ): SecurityScanReport = coroutineScope {
        val localFindings = LocalHeuristicScanner.scan(
            tagDetails = tagDetails,
            config = config,
            hostPackageName = hostPackageName
        ).toMutableList()

        val onlineResults = mutableListOf<OnlineScanResult>()
        val onlineScanner = config.onlineScanner
        val webUris = tagDetails.allUris().filter { uri ->
            val lower = uri.trim().lowercase()
            lower.startsWith("http://") || lower.startsWith("https://")
        }

        if (config.enableOnlineScan && onlineScanner != null && webUris.isNotEmpty()) {
            val fetched = withTimeoutOrNull(config.onlineScanTimeoutMs) {
                webUris.map { target ->
                    async {
                        if (onlineScanner is CompositeOnlineScanner) {
                            onlineScanner.scanUriAll(target)
                        } else {
                            listOf(onlineScanner.scanUri(target))
                        }
                    }
                }.awaitAll().flatten()
            }

            if (fetched == null) {
                onlineResults += OnlineScanResult(
                    providerName = "Online Scanner",
                    checkedTarget = webUris.first(),
                    verdict = ReputationVerdict.ERROR,
                    details = "Timed out after ${config.onlineScanTimeoutMs} ms"
                )
            } else {
                onlineResults += fetched
            }
        }

        for (result in onlineResults) {
            when (result.verdict) {
                ReputationVerdict.MALICIOUS -> localFindings += ScanFinding(
                    code = "ONLINE_REPUTATION_MALICIOUS",
                    title = "Flagged Malicious by ${result.providerName}",
                    description = "${result.checkedTarget}: ${result.details ?: "Reported as malicious."}",
                    severity = RiskLevel.CRITICAL
                )

                ReputationVerdict.SUSPICIOUS -> localFindings += ScanFinding(
                    code = "ONLINE_REPUTATION_SUSPICIOUS",
                    title = "Flagged Suspicious by ${result.providerName}",
                    description = "${result.checkedTarget}: ${result.details ?: "Reported as suspicious."}",
                    severity = RiskLevel.HIGH
                )

                else -> Unit
            }
        }

        val sortedFindings = localFindings.sortedByDescending { it.severity.level }
        val overallRisk = sortedFindings.maxOfOrNull { it.severity } ?: RiskLevel.SAFE
        val recommendedAction = when (overallRisk) {
            RiskLevel.SAFE, RiskLevel.LOW -> RecommendedAction.ALLOW
            RiskLevel.MEDIUM -> RecommendedAction.PROMPT_WITH_CAUTION
            RiskLevel.HIGH, RiskLevel.CRITICAL -> RecommendedAction.BLOCK_RECOMMENDED
        }

        SecurityScanReport(
            overallRisk = overallRisk,
            recommendedAction = recommendedAction,
            findings = sortedFindings,
            onlineResults = onlineResults,
            tagDetails = tagDetails,
            sourceAction = sourceAction
        )
    }
}
