package com.nfcguard.sdk.model

/**
 * Semantic classification of an NDEF record payload.
 */
enum class NfcPayloadType {
    URI,
    TEXT,
    SMART_POSTER,
    MIME_MEDIA,
    ANDROID_APPLICATION_RECORD,
    EXTERNAL_TYPE,
    EMPTY,
    UNKNOWN
}

/**
 * Parsed representation of a single NDEF record (including nested Smart Poster records).
 */
data class ParsedNdefRecord(
    val index: Int,
    val tnf: Short,
    val tnfLabel: String,
    val typeName: String,
    val payloadType: NfcPayloadType,
    val summary: String,
    val uri: String? = null,
    val text: String? = null,
    val languageCode: String? = null,
    val mimeType: String? = null,
    val aarPackageName: String? = null,
    val rawPayloadHex: String = "",
    val payloadSizeBytes: Int = 0,
    val nestedRecords: List<ParsedNdefRecord> = emptyList()
)

/**
 * Full technical and payload breakdown of a scanned NFC tag.
 */
data class NfcTagDetails(
    val tagIdHex: String,
    val techList: List<String>,
    val ndefMessageSizeBytes: Int,
    val isWritable: Boolean? = null,
    val maxSizeBytes: Int? = null,
    val isNdefFormatted: Boolean = true,
    val records: List<ParsedNdefRecord> = emptyList()
) {
    /**
     * Returns all URIs discovered across top-level and nested Smart Poster records.
     */
    fun allUris(): List<String> = buildList {
        fun collect(list: List<ParsedNdefRecord>) {
            for (record in list) {
                record.uri?.takeIf { it.isNotBlank() }?.let(::add)
                if (record.nestedRecords.isNotEmpty()) {
                    collect(record.nestedRecords)
                }
            }
        }
        collect(records)
    }.distinct()

    /**
     * Returns all Android Application Record (AAR) package names in the tag.
     */
    fun allAarPackages(): List<String> = buildList {
        fun collect(list: List<ParsedNdefRecord>) {
            for (record in list) {
                record.aarPackageName?.takeIf { it.isNotBlank() }?.let(::add)
                if (record.nestedRecords.isNotEmpty()) {
                    collect(record.nestedRecords)
                }
            }
        }
        collect(records)
    }.distinct()

    /**
     * Returns a concise human-readable description of what the tag intends to do.
     */
    fun primaryActionSummary(): String {
        val firstUri = allUris().firstOrNull()
        val firstAar = allAarPackages().firstOrNull()
        return when {
            firstUri != null && firstAar != null -> "Open $firstUri in app $firstAar"
            firstUri != null -> "Open link: $firstUri"
            firstAar != null -> "Launch application: $firstAar"
            records.isNotEmpty() -> records.first().summary
            !isNdefFormatted -> "Raw non-NDEF NFC tag (${techList.joinToString().ifBlank { "Unknown tech" }})"
            else -> "Empty NFC tag"
        }
    }
}

/**
 * Risk severity calculated from local heuristics and online reputation checks.
 */
enum class RiskLevel(val level: Int, val label: String) {
    SAFE(0, "Safe"),
    LOW(1, "Low Risk"),
    MEDIUM(2, "Medium Risk"),
    HIGH(3, "High Risk"),
    CRITICAL(4, "Critical Risk")
}

/**
 * Recommended gatekeeper action derived from [RiskLevel].
 */
enum class RecommendedAction {
    ALLOW,
    PROMPT_WITH_CAUTION,
    BLOCK_RECOMMENDED
}

/**
 * Individual security observation produced during tag inspection.
 */
data class ScanFinding(
    val code: String,
    val title: String,
    val description: String,
    val severity: RiskLevel,
    val recordIndex: Int? = null
)

/**
 * Outcome from an online URL reputation provider.
 */
enum class ReputationVerdict {
    CLEAN,
    SUSPICIOUS,
    MALICIOUS,
    UNKNOWN,
    ERROR
}

/**
 * Result returned by an [com.nfcguard.sdk.scanner.OnlineReputationScanner].
 */
data class OnlineScanResult(
    val providerName: String,
    val checkedTarget: String,
    val verdict: ReputationVerdict,
    val details: String? = null
)

/**
 * Complete security assessment presented to the user before executing an NFC action.
 */
data class SecurityScanReport(
    val overallRisk: RiskLevel,
    val recommendedAction: RecommendedAction,
    val findings: List<ScanFinding>,
    val onlineResults: List<OnlineScanResult>,
    val tagDetails: NfcTagDetails,
    val scannedAtEpochMs: Long = System.currentTimeMillis(),
    val sourceAction: String = "NFC_READ"
)
