package com.nfcguard.sdk

import com.nfcguard.sdk.config.NfcGuardConfig
import com.nfcguard.sdk.model.NfcPayloadType
import com.nfcguard.sdk.model.NfcTagDetails
import com.nfcguard.sdk.model.OnlineScanResult
import com.nfcguard.sdk.model.ParsedNdefRecord
import com.nfcguard.sdk.model.RecommendedAction
import com.nfcguard.sdk.model.ReputationVerdict
import com.nfcguard.sdk.model.RiskLevel
import com.nfcguard.sdk.scanner.NfcSecurityScanner
import com.nfcguard.sdk.scanner.OnlineReputationScanner
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class NfcSecurityScannerTest {

    @Test
    fun `malicious online verdict escalates overall risk to critical`() = runTest {
        val scanner = NfcSecurityScanner(
            config = NfcGuardConfig(
                enableOnlineScan = true,
                onlineScanner = OnlineReputationScanner { uri ->
                    OnlineScanResult(
                        providerName = "MockSafeBrowsing",
                        checkedTarget = uri,
                        verdict = ReputationVerdict.MALICIOUS,
                        details = "SOCIAL_ENGINEERING"
                    )
                }
            )
        )

        val report = scanner.scan(uriTag("https://clean-looking-domain.com/offer"))
        assertEquals(RiskLevel.CRITICAL, report.overallRisk)
        assertEquals(RecommendedAction.BLOCK_RECOMMENDED, report.recommendedAction)
        assertTrue(report.findings.any { it.code == "ONLINE_REPUTATION_MALICIOUS" })
    }

    @Test
    fun `online timeout falls back gracefully without failing scan`() = runTest {
        val scanner = NfcSecurityScanner(
            config = NfcGuardConfig(
                enableOnlineScan = true,
                onlineScanTimeoutMs = 50L,
                onlineScanner = OnlineReputationScanner { uri ->
                    delay(500L)
                    OnlineScanResult("SlowProvider", uri, ReputationVerdict.CLEAN)
                }
            )
        )

        val report = scanner.scan(uriTag("http://example.com"))
        // Local CLEARTEXT_HTTP finding should still be present
        assertEquals(RiskLevel.MEDIUM, report.overallRisk)
        assertTrue(report.onlineResults.any { it.verdict == ReputationVerdict.ERROR })
    }

    @Test
    fun `non-http uris skip online reputation scanner`() = runTest {
        var called = false
        val scanner = NfcSecurityScanner(
            config = NfcGuardConfig(
                enableOnlineScan = true,
                onlineScanner = OnlineReputationScanner { uri ->
                    called = true
                    OnlineScanResult("Mock", uri, ReputationVerdict.CLEAN)
                }
            )
        )

        val report = scanner.scan(uriTag("tel:+15551234567"))
        assertEquals(false, called)
        assertEquals(RiskLevel.MEDIUM, report.overallRisk)
    }

    private fun uriTag(uri: String) = NfcTagDetails(
        tagIdHex = "04:10:20:30",
        techList = listOf("Ndef"),
        ndefMessageSizeBytes = 32,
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
