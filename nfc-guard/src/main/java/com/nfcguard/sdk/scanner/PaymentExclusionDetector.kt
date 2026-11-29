package com.nfcguard.sdk.scanner

import com.nfcguard.sdk.config.NfcGuardConfig
import com.nfcguard.sdk.model.NfcTagDetails
import java.util.Locale

/**
 * Detects contactless payment cards, EMV/POS terminals, and payment app/URI flows so NFC Guard
 * never interferes with user payments.
 */
object PaymentExclusionDetector {

    /**
     * Returns true when [tagDetails] represents a payment card/terminal or payment rail that should
     * bypass security prompting when [NfcGuardConfig.bypassPaymentTags] is enabled.
     */
    fun isPaymentRelated(
        tagDetails: NfcTagDetails,
        config: NfcGuardConfig
    ): Boolean {
        if (!config.bypassPaymentTags) return false

        // 1. Raw non-NDEF ISO-DEP smartcards (EMV contactless credit/debit cards, HCE/POS terminals)
        val hasIsoDep = tagDetails.techList.any { it.equals("IsoDep", ignoreCase = true) }
        if (!tagDetails.isNdefFormatted && hasIsoDep) {
            return true
        }

        // 2. Payment URI schemes (e.g., upi://pay, gpay://, phonepe://)
        val hasPaymentUri = tagDetails.allUris().any { uri ->
            val scheme = uri.trim().substringBefore(':', "").lowercase(Locale.US)
            scheme.isNotEmpty() && scheme in config.paymentUriSchemes
        }
        if (hasPaymentUri) {
            return true
        }

        // 3. Payment / Wallet Android Application Records
        val hasPaymentAar = tagDetails.allAarPackages().any { pkg ->
            pkg.trim() in config.paymentPackages
        }
        if (hasPaymentAar) {
            return true
        }

        return false
    }
}
