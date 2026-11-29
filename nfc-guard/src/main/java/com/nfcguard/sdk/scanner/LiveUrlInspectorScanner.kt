package com.nfcguard.sdk.scanner

import com.nfcguard.sdk.config.NfcGuardConfig
import com.nfcguard.sdk.model.NfcPayloadType
import com.nfcguard.sdk.model.NfcTagDetails
import com.nfcguard.sdk.model.OnlineScanResult
import com.nfcguard.sdk.model.ParsedNdefRecord
import com.nfcguard.sdk.model.ReputationVerdict
import com.nfcguard.sdk.model.RiskLevel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.util.Locale
import javax.net.ssl.HttpsURLConnection

/**
 * Live URL & redirect inspector requiring no third-party API key.
 *
 * Follows HTTP redirects without downloading payload bodies to reveal the true final destination
 * (e.g., behind shortened links or tracking redirects), checks TLS connectivity, and evaluates the
 * resolved destination with [LocalHeuristicScanner].
 */
class LiveUrlInspectorScanner(
    private val configProvider: () -> NfcGuardConfig = { NfcGuardConfig() },
    private val maxHops: Int = 5,
    private val connectTimeoutMs: Int = 3_000,
    private val readTimeoutMs: Int = 3_000
) : OnlineReputationScanner {

    override suspend fun scanUri(uri: String): OnlineScanResult = withContext(Dispatchers.IO) {
        val trimmed = uri.trim()
        val initialHost = runCatching { URI(trimmed).host?.lowercase(Locale.US) }.getOrNull()

        var currentUrl = trimmed
        val visited = mutableSetOf<String>()
        var hops = 0
        var finalHttpCode = -1
        var tlsVerified = false

        val resolutionError = runCatching {
            while (hops < maxHops) {
                if (!visited.add(currentUrl)) {
                    throw IllegalStateException("Redirect loop detected at $currentUrl")
                }

                val urlObj = URL(currentUrl)
                val conn = (urlObj.openConnection() as HttpURLConnection).apply {
                    instanceFollowRedirects = false
                    requestMethod = "HEAD"
                    connectTimeout = connectTimeoutMs
                    readTimeout = readTimeoutMs
                    setRequestProperty("User-Agent", "NFC-Guard-Inspector/1.0")
                }

                try {
                    var code = conn.responseCode
                    // Some servers reject HEAD with 405/403; retry headers-only GET without reading body
                    if (code == 405 || code == 501) {
                        conn.disconnect()
                        val getConn = (urlObj.openConnection() as HttpURLConnection).apply {
                            instanceFollowRedirects = false
                            requestMethod = "GET"
                            connectTimeout = connectTimeoutMs
                            readTimeout = readTimeoutMs
                            setRequestProperty("User-Agent", "NFC-Guard-Inspector/1.0")
                        }
                        try {
                            code = getConn.responseCode
                            if (getConn is HttpsURLConnection && code in 200..399) {
                                tlsVerified = true
                            }
                            val location = getConn.getHeaderField("Location")
                            if (code in 300..399 && !location.isNullOrBlank()) {
                                currentUrl = URL(urlObj, location).toString()
                                hops++
                                continue
                            }
                            finalHttpCode = code
                            break
                        } finally {
                            getConn.disconnect()
                        }
                    }

                    if (conn is HttpsURLConnection && code in 200..399) {
                        tlsVerified = true
                    }

                    val location = conn.getHeaderField("Location")
                    if (code in 300..399 && !location.isNullOrBlank()) {
                        currentUrl = URL(urlObj, location).toString()
                        hops++
                        continue
                    }

                    finalHttpCode = code
                    break
                } finally {
                    conn.disconnect()
                }
            }
        }.exceptionOrNull()

        if (resolutionError != null) {
            return@withContext OnlineScanResult(
                providerName = PROVIDER_NAME,
                checkedTarget = trimmed,
                verdict = ReputationVerdict.ERROR,
                details = "Live check failed: ${resolutionError.message ?: "Unreachable"}"
            )
        }

        // Re-scan the final resolved URL with LocalHeuristicScanner
        val resolvedTag = NfcTagDetails(
            tagIdHex = "LIVE_REDIRECT",
            techList = listOf("HTTP"),
            ndefMessageSizeBytes = currentUrl.length,
            isNdefFormatted = true,
            records = listOf(
                ParsedNdefRecord(
                    index = 0,
                    tnf = 1,
                    tnfLabel = "TNF_WELL_KNOWN",
                    typeName = "RTD_URI (U)",
                    payloadType = NfcPayloadType.URI,
                    summary = currentUrl,
                    uri = currentUrl
                )
            )
        )
        val finalFindings = LocalHeuristicScanner.scan(resolvedTag, configProvider())
        val worstFinalRisk = finalFindings.maxOfOrNull { it.severity } ?: RiskLevel.SAFE
        val finalHost = runCatching { URI(currentUrl).host?.lowercase(Locale.US) }.getOrNull()
        val crossDomainRedirect = hops > 0 && initialHost != null && finalHost != null && initialHost != finalHost

        val verdict = when {
            worstFinalRisk == RiskLevel.CRITICAL -> ReputationVerdict.MALICIOUS
            worstFinalRisk == RiskLevel.HIGH || crossDomainRedirect -> ReputationVerdict.SUSPICIOUS
            hops >= maxHops -> ReputationVerdict.SUSPICIOUS
            else -> ReputationVerdict.CLEAN
        }

        val details = buildString {
            if (hops > 0) {
                append("Redirected ($hops hop${if (hops == 1) "" else "s"}) -> $currentUrl")
            } else {
                append("Direct destination (HTTP $finalHttpCode")
                if (tlsVerified) append(", TLS OK")
                append(")")
            }
            if (finalFindings.isNotEmpty()) {
                append(" • ${finalFindings.first().title}")
            }
        }

        OnlineScanResult(
            providerName = PROVIDER_NAME,
            checkedTarget = currentUrl,
            verdict = verdict,
            details = details
        )
    }

    companion object {
        const val PROVIDER_NAME = "Live URL & Redirect Inspector"
    }
}
