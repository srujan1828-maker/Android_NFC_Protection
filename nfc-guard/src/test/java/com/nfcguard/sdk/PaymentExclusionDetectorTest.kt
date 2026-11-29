package com.nfcguard.sdk

import com.nfcguard.sdk.config.NfcGuardConfig
import com.nfcguard.sdk.model.NfcPayloadType
import com.nfcguard.sdk.model.NfcTagDetails
import com.nfcguard.sdk.model.ParsedNdefRecord
import com.nfcguard.sdk.scanner.PaymentExclusionDetector
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PaymentExclusionDetectorTest {

    @Test
    fun `raw non-NDEF IsoDep tag is bypassed as payment smartcard`() {
        val emvCard = NfcTagDetails(
            tagIdHex = "04:11:22:33",
            techList = listOf("IsoDep", "NfcA"),
            ndefMessageSizeBytes = 0,
            isNdefFormatted = false,
            records = emptyList()
        )
        assertTrue(PaymentExclusionDetector.isPaymentRelated(emvCard, NfcGuardConfig()))
        assertFalse(
            PaymentExclusionDetector.isPaymentRelated(
                emvCard,
                NfcGuardConfig(bypassPaymentTags = false)
            )
        )
    }

    @Test
    fun `upi payment URI is bypassed`() {
        val upiTag = NfcTagDetails(
            tagIdHex = "04:AA:BB:CC",
            techList = listOf("NfcA", "Ndef"),
            ndefMessageSizeBytes = 30,
            isNdefFormatted = true,
            records = listOf(
                ParsedNdefRecord(
                    index = 0,
                    tnf = 3,
                    tnfLabel = "TNF_ABSOLUTE_URI",
                    typeName = "ABSOLUTE_URI",
                    payloadType = NfcPayloadType.URI,
                    summary = "upi://pay?pa=merchant@bank",
                    uri = "upi://pay?pa=merchant@bank"
                )
            )
        )
        assertTrue(PaymentExclusionDetector.isPaymentRelated(upiTag, NfcGuardConfig()))
    }

    @Test
    fun `wallet AAR is bypassed`() {
        val walletTag = NfcTagDetails(
            tagIdHex = "04:AA:BB:CC",
            techList = listOf("NfcA", "Ndef"),
            ndefMessageSizeBytes = 35,
            isNdefFormatted = true,
            records = listOf(
                ParsedNdefRecord(
                    index = 0,
                    tnf = 4,
                    tnfLabel = "TNF_EXTERNAL_TYPE",
                    typeName = "android.com:pkg (AAR)",
                    payloadType = NfcPayloadType.ANDROID_APPLICATION_RECORD,
                    summary = "Launch app: com.google.android.apps.walletnfcrel",
                    aarPackageName = "com.google.android.apps.walletnfcrel"
                )
            )
        )
        assertTrue(PaymentExclusionDetector.isPaymentRelated(walletTag, NfcGuardConfig()))
    }

    @Test
    fun `regular web NDEF URI is not bypassed`() {
        val webTag = NfcTagDetails(
            tagIdHex = "04:AA:BB:CC",
            techList = listOf("NfcA", "Ndef"),
            ndefMessageSizeBytes = 25,
            isNdefFormatted = true,
            records = listOf(
                ParsedNdefRecord(
                    index = 0,
                    tnf = 1,
                    tnfLabel = "TNF_WELL_KNOWN",
                    typeName = "RTD_URI (U)",
                    payloadType = NfcPayloadType.URI,
                    summary = "https://example.com",
                    uri = "https://example.com"
                )
            )
        )
        assertFalse(PaymentExclusionDetector.isPaymentRelated(webTag, NfcGuardConfig()))
    }
}
