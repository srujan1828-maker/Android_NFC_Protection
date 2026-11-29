package com.nfcguard.sdk.scanner

import com.nfcguard.sdk.config.NfcGuardConfig
import com.nfcguard.sdk.model.NfcPayloadType
import com.nfcguard.sdk.model.NfcTagDetails
import com.nfcguard.sdk.model.ParsedNdefRecord
import com.nfcguard.sdk.model.RiskLevel
import com.nfcguard.sdk.model.ScanFinding
import java.net.URI
import java.util.Locale

/**
 * Offline, zero-latency heuristic security analyzer for NFC tag payloads.
 */
object LocalHeuristicScanner {

    private val KNOWN_SHORTENERS = setOf(
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "ow.ly",
        "is.gd", "cutt.ly", "shorturl.at", "tiny.cc", "lnkd.in", "buff.ly",
        "rebrand.ly", "bl.ink", "v.gd", "s.id"
    )

    private val SUSPICIOUS_TLDS = setOf(
        "zip", "mov", "tk", "ml", "ga", "cf", "gq", "top", "click", "xyz", "work", "cam"
    )

    private val EXECUTABLE_EXTENSIONS = setOf(
        ".apk", ".aab", ".dex", ".exe", ".bat", ".cmd", ".sh", ".msi", ".jar", ".scr", ".ps1"
    )

    private val DANGEROUS_MIME_TYPES = mapOf(
        "application/vnd.android.package-archive" to RiskLevel.CRITICAL,
        "application/javascript" to RiskLevel.HIGH,
        "text/javascript" to RiskLevel.HIGH,
        "application/x-sh" to RiskLevel.HIGH,
        "text/html" to RiskLevel.MEDIUM
    )

    private val SENSITIVE_BRAND_KEYWORDS = listOf(
        "paypal", "google", "apple", "microsoft", "amazon", "netflix",
        "facebook", "instagram", "whatsapp", "bank", "chase", "wellsfargo",
        "coinbase", "binance", "metamask", "login", "signin", "verify", "secure"
    )

    private val REDIRECT_PARAM_NAMES = setOf(
        "redirect", "redirect_uri", "redirect_url", "url", "next", "return", "returnurl", "goto", "dest", "target"
    )

    /**
     * Scans [tagDetails] locally and returns all detected [ScanFinding]s sorted by severity descending.
     */
    fun scan(
        tagDetails: NfcTagDetails,
        config: NfcGuardConfig,
        hostPackageName: String? = null
    ): List<ScanFinding> {
        val findings = mutableListOf<ScanFinding>()

        if (!tagDetails.isNdefFormatted) {
            findings += ScanFinding(
                code = "RAW_NON_NDEF_TAG",
                title = "Unformatted or Raw NFC Tag",
                description = "This tag does not contain standard NDEF records (${tagDetails.techList.joinToString().ifBlank { "unknown tech" }}).",
                severity = RiskLevel.LOW
            )
        } else if (tagDetails.records.isEmpty()) {
            findings += ScanFinding(
                code = "EMPTY_NDEF_TAG",
                title = "Empty NFC Tag",
                description = "The tag is NDEF-formatted but contains no records.",
                severity = RiskLevel.LOW
            )
        }

        if (tagDetails.ndefMessageSizeBytes > config.maxSafePayloadBytes) {
            findings += ScanFinding(
                code = "OVERSIZED_PAYLOAD",
                title = "Unusually Large NDEF Payload",
                description = "Payload size (${tagDetails.ndefMessageSizeBytes} bytes) exceeds ${config.maxSafePayloadBytes} bytes.",
                severity = RiskLevel.MEDIUM
            )
        }

        if (tagDetails.records.size > 1) {
            val uriCount = tagDetails.allUris().size
            val aarCount = tagDetails.allAarPackages().size
            if (uriCount > 1 || (uriCount >= 1 && aarCount >= 1)) {
                findings += ScanFinding(
                    code = "MULTI_RECORD_CHAIN",
                    title = "Multi-Record Tag Payload",
                    description = "Tag contains ${tagDetails.records.size} records ($uriCount URI(s), $aarCount app launch record(s)). Inspect every record before proceeding.",
                    severity = RiskLevel.MEDIUM
                )
            }
        }

        inspectRecords(
            records = tagDetails.records,
            config = config,
            hostPackageName = hostPackageName,
            findings = findings
        )

        return findings.sortedByDescending { it.severity.level }
    }

    private fun inspectRecords(
        records: List<ParsedNdefRecord>,
        config: NfcGuardConfig,
        hostPackageName: String?,
        findings: MutableList<ScanFinding>
    ) {
        for (record in records) {
            if (record.payloadType == NfcPayloadType.SMART_POSTER) {
                inspectRecords(record.nestedRecords, config, hostPackageName, findings)
                continue
            }

            record.uri?.let { uri ->
                inspectUri(uri, record.index, config, findings)
            }

            record.aarPackageName?.let { pkg ->
                inspectAar(pkg, record.index, config, hostPackageName, findings)
            }

            record.mimeType?.let { mime ->
                DANGEROUS_MIME_TYPES[mime.lowercase(Locale.US)]?.let { severity ->
                    findings += ScanFinding(
                        code = "SENSITIVE_MIME_TYPE",
                        title = "Potentially Unsafe MIME Payload ($mime)",
                        description = "Tag carries a '$mime' payload which could trigger executable or active content handling.",
                        severity = severity,
                        recordIndex = record.index
                    )
                }
            }

            if (record.payloadType == NfcPayloadType.TEXT && !record.text.isNullOrBlank()) {
                inspectTextPayload(record.text, record.index, findings)
            }
        }
    }

    private fun inspectAar(
        pkg: String,
        recordIndex: Int,
        config: NfcGuardConfig,
        hostPackageName: String?,
        findings: MutableList<ScanFinding>
    ) {
        val isOwnApp = hostPackageName != null && pkg == hostPackageName
        val isTrusted = isOwnApp || pkg in config.trustedPackages
        if (!isTrusted) {
            findings += ScanFinding(
                code = "EXTERNAL_AAR_LAUNCH",
                title = "Requests External App Launch (AAR)",
                description = "Android Application Record targets external package '$pkg'. Note: on unrooted Android, tags containing an AAR skip background link guards and launch '$pkg' directly unless the AAR is removed.",
                severity = RiskLevel.MEDIUM,
                recordIndex = recordIndex
            )
        }
    }

    private fun inspectTextPayload(
        text: String,
        recordIndex: Int,
        findings: MutableList<ScanFinding>
    ) {
        val lower = text.lowercase(Locale.US)
        if (lower.contains("http://") || lower.contains("https://")) {
            findings += ScanFinding(
                code = "EMBEDDED_URL_IN_TEXT",
                title = "URL Embedded in Text Record",
                description = "Text record contains a web link. Verify it is not a phishing lure.",
                severity = RiskLevel.LOW,
                recordIndex = recordIndex
            )
        }
        if (lower.contains("<script") || lower.contains("javascript:")) {
            findings += ScanFinding(
                code = "SCRIPT_IN_TEXT",
                title = "Script Content in Text Record",
                description = "Text payload contains script markup.",
                severity = RiskLevel.MEDIUM,
                recordIndex = recordIndex
            )
        }
    }

    private fun inspectUri(
        rawUri: String,
        recordIndex: Int,
        config: NfcGuardConfig,
        findings: MutableList<ScanFinding>
    ) {
        val trimmed = rawUri.trim()

        if (rawUri.any { it == '\u0000' || it == '\n' || it == '\r' || it == '\t' }) {
            findings += ScanFinding(
                code = "CONTROL_CHARS_IN_URI",
                title = "Control Characters in URI",
                description = "URI contains hidden whitespace or null characters, a common parser-confusion technique.",
                severity = RiskLevel.HIGH,
                recordIndex = recordIndex
            )
        }

        val scheme = extractScheme(trimmed)

        when (scheme) {
            "javascript", "vbscript", "data" -> {
                findings += ScanFinding(
                    code = "DANGEROUS_SCRIPT_SCHEME",
                    title = "Executable URI Scheme ($scheme:)",
                    description = "This tag attempts to run inline script or data URI code, which is a strong indicator of an injection attack.",
                    severity = RiskLevel.CRITICAL,
                    recordIndex = recordIndex
                )
                return
            }

            "intent" -> {
                val targetsComponent = trimmed.contains("component=", ignoreCase = true) ||
                    trimmed.contains("S.", ignoreCase = false)
                findings += ScanFinding(
                    code = "ANDROID_INTENT_URI",
                    title = "Android Intent Redirection URI",
                    description = "Tag uses an 'intent:' URI that can launch arbitrary app components or pass crafted extras.",
                    severity = if (targetsComponent) RiskLevel.CRITICAL else RiskLevel.HIGH,
                    recordIndex = recordIndex
                )
                return
            }

            "file", "content" -> {
                findings += ScanFinding(
                    code = "LOCAL_RESOURCE_URI",
                    title = "Local File/Content URI ($scheme://)",
                    description = "Tag attempts to access local device files or content providers.",
                    severity = RiskLevel.HIGH,
                    recordIndex = recordIndex
                )
                return
            }

            "tel" -> {
                val body = trimmed.substringAfter(':', "")
                val isUssd = body.contains('*') || body.contains('#')
                findings += ScanFinding(
                    code = if (isUssd) "USSD_DIAL_URI" else "TELEPHONE_DIAL_URI",
                    title = if (isUssd) "USSD / MMI Code Dialer Trigger" else "Phone Dialer Trigger",
                    description = if (isUssd) {
                        "URI dials a USSD/MMI service code ($body), which can modify carrier/device settings."
                    } else {
                        "URI triggers the phone dialer for '$body'."
                    },
                    severity = if (isUssd) RiskLevel.HIGH else RiskLevel.MEDIUM,
                    recordIndex = recordIndex
                )
                return
            }

            "sms", "smsto", "mms", "mmsto", "mailto" -> {
                findings += ScanFinding(
                    code = "MESSAGING_URI",
                    title = "Messaging Action ($scheme:)",
                    description = "Tag opens a pre-filled message or email composer.",
                    severity = RiskLevel.MEDIUM,
                    recordIndex = recordIndex
                )
                return
            }

            "market", "itms-apps" -> {
                findings += ScanFinding(
                    code = "APP_STORE_REDIRECT",
                    title = "App Store Installation Link",
                    description = "Tag attempts to open an app marketplace listing.",
                    severity = RiskLevel.MEDIUM,
                    recordIndex = recordIndex
                )
            }
        }

        val parsed = runCatching { URI(trimmed) }.getOrNull()
        val host = parsed?.host?.lowercase(Locale.US)
        val userInfo = parsed?.userInfo
        val path = parsed?.path?.lowercase(Locale.US).orEmpty()
        val query = parsed?.rawQuery?.lowercase(Locale.US).orEmpty()

        if (host != null && matchesDomainSet(host, config.blockedDomains)) {
            findings += ScanFinding(
                code = "BLOCKLISTED_DOMAIN",
                title = "Blocked Domain",
                description = "Domain '$host' is on your application's security blocklist.",
                severity = RiskLevel.CRITICAL,
                recordIndex = recordIndex
            )
            return
        }

        if (!userInfo.isNullOrEmpty()) {
            findings += ScanFinding(
                code = "EMBEDDED_URI_CREDENTIALS",
                title = "Credentials Embedded in URL",
                description = "URL contains '@'-style userinfo ('$userInfo'), often used to disguise the real destination host.",
                severity = RiskLevel.HIGH,
                recordIndex = recordIndex
            )
        }

        if (scheme == "http") {
            findings += ScanFinding(
                code = "CLEARTEXT_HTTP",
                title = "Unencrypted HTTP Link",
                description = "Link uses cleartext HTTP instead of HTTPS; traffic can be intercepted or tampered with.",
                severity = RiskLevel.MEDIUM,
                recordIndex = recordIndex
            )
        }

        val isTrustedDomain = host != null && matchesDomainSet(host, config.trustedDomains)

        if (host != null && !isTrustedDomain) {
            if (isIpAddressLiteral(host)) {
                findings += ScanFinding(
                    code = "RAW_IP_HOST",
                    title = "Direct IP Address Destination",
                    description = "URL points directly to an IP address ($host) instead of a verified domain name.",
                    severity = RiskLevel.HIGH,
                    recordIndex = recordIndex
                )
            }

            if (host.startsWith("xn--") || host.contains(".xn--") || host.any { it.code > 127 }) {
                findings += ScanFinding(
                    code = "HOMOGRAPH_OR_IDN",
                    title = "Internationalized / Punycode Domain",
                    description = "Domain '$host' uses Punycode or non-ASCII characters, which can spoof legitimate brands.",
                    severity = RiskLevel.HIGH,
                    recordIndex = recordIndex
                )
            }

            if (host in KNOWN_SHORTENERS) {
                findings += ScanFinding(
                    code = "URL_SHORTENER",
                    title = "Shortened URL Hides Destination",
                    description = "Link uses shortener '$host', masking the final destination until opened.",
                    severity = RiskLevel.MEDIUM,
                    recordIndex = recordIndex
                )
            }

            val tld = host.substringAfterLast('.', "")
            if (tld in SUSPICIOUS_TLDS) {
                findings += ScanFinding(
                    code = "HIGH_RISK_TLD",
                    title = "High-Abuse Top-Level Domain (.$tld)",
                    description = "Domain '$host' uses '.$tld', which is frequently associated with phishing or misleading links.",
                    severity = RiskLevel.MEDIUM,
                    recordIndex = recordIndex
                )
            }

            checkBrandSpoofingSubdomain(host, recordIndex, findings)
        } else if (host == null && (scheme == "http" || scheme == "https")) {
            findings += ScanFinding(
                code = "MALFORMED_HTTP_URI",
                title = "Malformed Web URL",
                description = "Web URL could not be parsed cleanly to verify its destination host.",
                severity = RiskLevel.HIGH,
                recordIndex = recordIndex
            )
        }

        val port = parsed?.port ?: -1
        if (port != -1 && port !in setOf(80, 443)) {
            findings += ScanFinding(
                code = "NON_STANDARD_PORT",
                title = "Non-Standard Network Port (:$port)",
                description = "URL connects to non-standard port $port.",
                severity = RiskLevel.MEDIUM,
                recordIndex = recordIndex
            )
        }

        val matchedExt = EXECUTABLE_EXTENSIONS.firstOrNull { path.endsWith(it) }
        if (matchedExt != null) {
            findings += ScanFinding(
                code = "EXECUTABLE_DOWNLOAD",
                title = "Direct Executable / Package Download ($matchedExt)",
                description = "URL points directly to an installable or executable file ($matchedExt).",
                severity = if (matchedExt == ".apk" || matchedExt == ".aab") RiskLevel.CRITICAL else RiskLevel.HIGH,
                recordIndex = recordIndex
            )
        }

        if (hasOpenRedirectParam(query)) {
            findings += ScanFinding(
                code = "OPEN_REDIRECT_PARAM",
                title = "Redirect Parameter Detected",
                description = "URL query string contains a redirect parameter pointing to another URL.",
                severity = RiskLevel.MEDIUM,
                recordIndex = recordIndex
            )
        }
    }

    private fun checkBrandSpoofingSubdomain(
        host: String,
        recordIndex: Int,
        findings: MutableList<ScanFinding>
    ) {
        val labels = host.split('.').filter { it.isNotEmpty() }
        if (labels.size < 3) return
        val registrableDomain = labels.takeLast(2).joinToString(".")
        val subdomainPart = labels.dropLast(2).joinToString(".")

        val spoofedKeyword = SENSITIVE_BRAND_KEYWORDS.firstOrNull { keyword ->
            subdomainPart.contains(keyword) && !registrableDomain.startsWith(keyword)
        }
        if (spoofedKeyword != null) {
            findings += ScanFinding(
                code = "BRAND_SUBDOMAIN_SPOOF",
                title = "Possible Brand Spoofing in Subdomain",
                description = "Subdomain '$subdomainPart' references '$spoofedKeyword', but the actual domain is '$registrableDomain'.",
                severity = RiskLevel.HIGH,
                recordIndex = recordIndex
            )
        }
    }

    private fun hasOpenRedirectParam(rawQuery: String): Boolean {
        if (rawQuery.isBlank()) return false
        return rawQuery.split('&').any { pair ->
            val key = pair.substringBefore('=').lowercase(Locale.US)
            val value = pair.substringAfter('=', "")
            key in REDIRECT_PARAM_NAMES && (value.contains("http%3a", ignoreCase = true) ||
                value.contains("http://", ignoreCase = true) ||
                value.contains("https://", ignoreCase = true))
        }
    }

    private fun extractScheme(uri: String): String? {
        val colonIdx = uri.indexOf(':')
        if (colonIdx <= 0) return null
        val candidate = uri.substring(0, colonIdx)
        return if (candidate.all { it.isLetterOrDigit() || it == '+' || it == '-' || it == '.' }) {
            candidate.lowercase(Locale.US)
        } else {
            null
        }
    }

    private fun matchesDomainSet(host: String, domains: Set<String>): Boolean {
        if (domains.isEmpty()) return false
        return domains.any { raw ->
            val d = raw.lowercase(Locale.US).trim().trimStart('.')
            d.isNotEmpty() && (host == d || host.endsWith(".$d"))
        }
    }

    private fun isIpAddressLiteral(host: String): Boolean {
        val cleaned = host.removePrefix("[").removeSuffix("]")
        // IPv4 dotted quad
        val ipv4Parts = cleaned.split('.')
        if (ipv4Parts.size == 4 && ipv4Parts.all { part ->
                part.toIntOrNull()?.let { it in 0..255 } == true
            }
        ) {
            return true
        }
        // IPv6 literal or single integer / hex IP obfuscation (e.g., 0x7f000001 or 2130706433)
        if (cleaned.contains(':')) return true
        if (cleaned.startsWith("0x") || cleaned.all { it.isDigit() }) return true
        return false
    }
}
