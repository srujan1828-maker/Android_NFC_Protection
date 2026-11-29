package com.nfcguard.sdk.scanner

import android.util.Base64
import com.nfcguard.sdk.model.OnlineScanResult
import com.nfcguard.sdk.model.ReputationVerdict
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL
import java.nio.charset.StandardCharsets

/**
 * Pluggable online URL reputation provider checked before granting permission to open a link.
 */
fun interface OnlineReputationScanner {
    suspend fun scanUri(uri: String): OnlineScanResult
}

/**
 * Combines multiple [OnlineReputationScanner] providers in parallel.
 */
class CompositeOnlineScanner(
    private val scanners: List<OnlineReputationScanner>
) : OnlineReputationScanner {
    override suspend fun scanUri(uri: String): OnlineScanResult = coroutineScope {
        val results = scanners.map { scanner ->
            async { scanner.scanUri(uri) }
        }.awaitAll()

        val worst = results.maxByOrNull { verdictWeight(it.verdict) }
        return@coroutineScope worst ?: OnlineScanResult(
            providerName = "Composite",
            checkedTarget = uri,
            verdict = ReputationVerdict.UNKNOWN,
            details = "No online scanners configured"
        )
    }

    suspend fun scanUriAll(uri: String): List<OnlineScanResult> = coroutineScope {
        scanners.map { scanner ->
            async { scanner.scanUri(uri) }
        }.awaitAll()
    }

    private fun verdictWeight(verdict: ReputationVerdict): Int = when (verdict) {
        ReputationVerdict.MALICIOUS -> 4
        ReputationVerdict.SUSPICIOUS -> 3
        ReputationVerdict.ERROR -> 2
        ReputationVerdict.UNKNOWN -> 1
        ReputationVerdict.CLEAN -> 0
    }
}

/**
 * Google Safe Browsing Lookup API v4 (`threatMatches:find`) implementation.
 *
 * Requires an API key enabled for Safe Browsing API and `android.permission.INTERNET`.
 */
class GoogleSafeBrowsingScanner(
    private val apiKey: String,
    private val clientId: String = "nfc-guard-android",
    private val clientVersion: String = "1.0.0",
    private val connectTimeoutMs: Int = 3_500,
    private val readTimeoutMs: Int = 3_500
) : OnlineReputationScanner {

    override suspend fun scanUri(uri: String): OnlineScanResult = withContext(Dispatchers.IO) {
        if (apiKey.isBlank()) {
            return@withContext OnlineScanResult(
                providerName = PROVIDER_NAME,
                checkedTarget = uri,
                verdict = ReputationVerdict.ERROR,
                details = "Missing Google Safe Browsing API key"
            )
        }

        runCatching {
            val endpoint = URL("https://safebrowsing.googleapis.com/v4/threatMatches:find?key=$apiKey")
            val payload = JSONObject().apply {
                put("client", JSONObject().apply {
                    put("clientId", clientId)
                    put("clientVersion", clientVersion)
                })
                put("threatInfo", JSONObject().apply {
                    put("threatTypes", JSONArray(listOf(
                        "MALWARE",
                        "SOCIAL_ENGINEERING",
                        "UNWANTED_SOFTWARE",
                        "POTENTIALLY_HARMFUL_APPLICATION"
                    )))
                    put("platformTypes", JSONArray(listOf("ANDROID", "ANY_PLATFORM")))
                    put("threatEntryTypes", JSONArray(listOf("URL")))
                    put("threatEntries", JSONArray().apply {
                        put(JSONObject().apply { put("url", uri) })
                    })
                })
            }

            val conn = (endpoint.openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = connectTimeoutMs
                readTimeout = readTimeoutMs
                doOutput = true
                setRequestProperty("Content-Type", "application/json; charset=UTF-8")
            }

            try {
                OutputStreamWriter(conn.outputStream, StandardCharsets.UTF_8).use { writer ->
                    writer.write(payload.toString())
                }

                val code = conn.responseCode
                val stream = if (code in 200..299) conn.inputStream else conn.errorStream
                val responseBody = stream?.bufferedReader()?.use(BufferedReader::readText).orEmpty()

                if (code !in 200..299) {
                    return@runCatching OnlineScanResult(
                        providerName = PROVIDER_NAME,
                        checkedTarget = uri,
                        verdict = ReputationVerdict.ERROR,
                        details = "HTTP $code from Safe Browsing"
                    )
                }

                val json = JSONObject(responseBody.ifBlank { "{}" })
                val matches = json.optJSONArray("matches")
                if (matches != null && matches.length() > 0) {
                    val types = (0 until matches.length())
                        .mapNotNull { matches.optJSONObject(it)?.optString("threatType") }
                        .distinct()
                        .joinToString()
                    OnlineScanResult(
                        providerName = PROVIDER_NAME,
                        checkedTarget = uri,
                        verdict = ReputationVerdict.MALICIOUS,
                        details = "Threat match: $types"
                    )
                } else {
                    OnlineScanResult(
                        providerName = PROVIDER_NAME,
                        checkedTarget = uri,
                        verdict = ReputationVerdict.CLEAN,
                        details = "No Safe Browsing threats found"
                    )
                }
            } finally {
                conn.disconnect()
            }
        }.getOrElse { ex ->
            OnlineScanResult(
                providerName = PROVIDER_NAME,
                checkedTarget = uri,
                verdict = ReputationVerdict.ERROR,
                details = ex.message ?: "Network error"
            )
        }
    }

    companion object {
        const val PROVIDER_NAME = "Google Safe Browsing"
    }
}

/**
 * VirusTotal API v3 URL reputation lookup (`GET /api/v3/urls/{id}`).
 */
class VirusTotalUrlScanner(
    private val apiKey: String,
    private val connectTimeoutMs: Int = 3_500,
    private val readTimeoutMs: Int = 3_500
) : OnlineReputationScanner {

    override suspend fun scanUri(uri: String): OnlineScanResult = withContext(Dispatchers.IO) {
        if (apiKey.isBlank()) {
            return@withContext OnlineScanResult(
                providerName = PROVIDER_NAME,
                checkedTarget = uri,
                verdict = ReputationVerdict.ERROR,
                details = "Missing VirusTotal API key"
            )
        }

        runCatching {
            val urlId = Base64.encodeToString(
                uri.toByteArray(StandardCharsets.UTF_8),
                Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP
            )
            val endpoint = URL("https://www.virustotal.com/api/v3/urls/$urlId")
            val conn = (endpoint.openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = connectTimeoutMs
                readTimeout = readTimeoutMs
                setRequestProperty("x-apikey", apiKey)
                setRequestProperty("Accept", "application/json")
            }

            try {
                val code = conn.responseCode
                if (code == 404) {
                    return@runCatching OnlineScanResult(
                        providerName = PROVIDER_NAME,
                        checkedTarget = uri,
                        verdict = ReputationVerdict.UNKNOWN,
                        details = "URL has no existing VirusTotal report"
                    )
                }

                val stream = if (code in 200..299) conn.inputStream else conn.errorStream
                val body = stream?.bufferedReader()?.use(BufferedReader::readText).orEmpty()

                if (code !in 200..299) {
                    return@runCatching OnlineScanResult(
                        providerName = PROVIDER_NAME,
                        checkedTarget = uri,
                        verdict = ReputationVerdict.ERROR,
                        details = "HTTP $code from VirusTotal"
                    )
                }

                val stats = JSONObject(body)
                    .optJSONObject("data")
                    ?.optJSONObject("attributes")
                    ?.optJSONObject("last_analysis_stats")

                val malicious = stats?.optInt("malicious", 0) ?: 0
                val suspicious = stats?.optInt("suspicious", 0) ?: 0
                val harmless = stats?.optInt("harmless", 0) ?: 0

                val verdict = when {
                    malicious > 0 -> ReputationVerdict.MALICIOUS
                    suspicious > 0 -> ReputationVerdict.SUSPICIOUS
                    harmless > 0 -> ReputationVerdict.CLEAN
                    else -> ReputationVerdict.UNKNOWN
                }

                OnlineScanResult(
                    providerName = PROVIDER_NAME,
                    checkedTarget = uri,
                    verdict = verdict,
                    details = "Engines: $malicious malicious, $suspicious suspicious, $harmless harmless"
                )
            } finally {
                conn.disconnect()
            }
        }.getOrElse { ex ->
            OnlineScanResult(
                providerName = PROVIDER_NAME,
                checkedTarget = uri,
                verdict = ReputationVerdict.ERROR,
                details = ex.message ?: "Network error"
            )
        }
    }

    companion object {
        const val PROVIDER_NAME = "VirusTotal"
    }
}
