package com.nfcguard.sdk

import com.nfcguard.sdk.config.NfcGuardConfig
import com.nfcguard.sdk.model.NfcPayloadType
import com.nfcguard.sdk.model.NfcTagDetails
import com.nfcguard.sdk.model.ParsedNdefRecord
import com.nfcguard.sdk.model.RiskLevel
import com.nfcguard.sdk.scanner.LocalHeuristicScanner
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class LocalHeuristicScannerTest {

    @Test
    fun `safe https domain yields zero findings`() {
        val tag = singleUriTag("https://developer.android.com/nfc")
        val findings = LocalHeuristicScanner.scan(
            tagDetails = tag,
            config = NfcGuardConfig(trustedDomains = setOf("developer.android.com"))
        )
        assertTrue(findings.isEmpty())
    }

    @Test
    fun `javascript scheme is flagged as critical`() {
        val tag = singleUriTag("javascript:alert(1)")
        val findings = LocalHeuristicScanner.scan(tag, NfcGuardConfig())
        assertEquals(RiskLevel.CRITICAL, findings.first().severity)
        assertEquals("DANGEROUS_SCRIPT_SCHEME", findings.first().code)
    }

    @Test
    fun `intent uri with component is flagged as critical`() {
        val tag = singleUriTag("intent:#Intent;component=com.victim/.SecretActivity;end")
        val findings = LocalHeuristicScanner.scan(tag, NfcGuardConfig())
        assertEquals(RiskLevel.CRITICAL, findings.first().severity)
        assertEquals("ANDROID_INTENT_URI", findings.first().code)
    }

    @Test
    fun `cleartext http and raw IP are flagged`() {
        val tag = singleUriTag("http://192.168.1.50:8080/login")
        val findings = LocalHeuristicScanner.scan(tag, NfcGuardConfig())
        val codes = findings.map { it.code }.toSet()
        assertTrue("CLEARTEXT_HTTP" in codes)
        assertTrue("RAW_IP_HOST" in codes)
        assertTrue("NON_STANDARD_PORT" in codes)
        assertEquals(RiskLevel.HIGH, findings.maxOf { it.severity })
    }

    @Test
    fun `punycode brand spoofing and redirect are flagged`() {
        val tag = singleUriTag("https://paypal.login.xn--verify-99a.top/auth?redirect=https://evil.com")
        val findings = LocalHeuristicScanner.scan(tag, NfcGuardConfig())
        val codes = findings.map { it.code }.toSet()
        assertTrue("HOMOGRAPH_OR_IDN" in codes)
        assertTrue("BRAND_SUBDOMAIN_SPOOF" in codes)
        assertTrue("HIGH_RISK_TLD" in codes)
        assertTrue("OPEN_REDIRECT_PARAM" in codes)
    }

    @Test
    fun `url shortener is flagged`() {
        val tag = singleUriTag("https://bit.ly/abc123")
        val findings = LocalHeuristicScanner.scan(tag, NfcGuardConfig())
        assertTrue(findings.any { it.code == "URL_SHORTENER" && it.severity == RiskLevel.MEDIUM })
    }

    @Test
    fun `apk download is flagged critical`() {
        val tag = singleUriTag("https://example.org/files/update.apk")
        val findings = LocalHeuristicScanner.scan(tag, NfcGuardConfig())
        assertTrue(findings.any { it.code == "EXECUTABLE_DOWNLOAD" && it.severity == RiskLevel.CRITICAL })
    }

    @Test
    fun `own package AAR is trusted while external AAR is flagged`() {
        val ownAar = NfcTagDetails(
            tagIdHex = "01:02",
            techList = listOf("Ndef"),
            ndefMessageSizeBytes = 20,
            records = listOf(
                ParsedNdefRecord(
                    index = 0,
                    tnf = 4,
                    tnfLabel = "TNF_EXTERNAL_TYPE",
                    typeName = "android.com:pkg (AAR)",
                    payloadType = NfcPayloadType.ANDROID_APPLICATION_RECORD,
                    summary = "Launch app: com.my.app",
                    aarPackageName = "com.my.app"
                )
            )
        )
        assertTrue(
            LocalHeuristicScanner.scan(ownAar, NfcGuardConfig(), hostPackageName = "com.my.app").isEmpty()
        )
        val externalFindings = LocalHeuristicScanner.scan(ownAar, NfcGuardConfig(), hostPackageName = "com.other.app")
        assertTrue(externalFindings.any { it.code == "EXTERNAL_AAR_LAUNCH" })
    }

    private fun singleUriTag(uri: String) = NfcTagDetails(
        tagIdHex = "04:AA:BB:CC",
        techList = listOf("NfcA", "Ndef"),
        ndefMessageSizeBytes = uri.length + 5,
        records = listOf(
            ParsedNdefRecord(
                index = 0,
                tnf = 1,
                tnfLabel = "TNF_WELL_KNOWN",
                typeName = "RTD_URI (U)",
                payloadType = NfcPayloadType.URI,
                summary = uri,
                uri = uri
            )
        )
    )
}
