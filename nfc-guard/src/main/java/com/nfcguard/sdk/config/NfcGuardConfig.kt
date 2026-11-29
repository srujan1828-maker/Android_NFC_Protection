package com.nfcguard.sdk.config

import com.nfcguard.sdk.scanner.OnlineReputationScanner

/**
 * Configuration options for [com.nfcguard.sdk.NfcGuard].
 */
data class NfcGuardConfig(
    /**
     * When true, uses `NfcAdapter.enableReaderMode` instead of `enableForegroundDispatch`.
     * Reader mode gives direct low-level tag access and suppresses the system NFC sound if desired.
     */
    val useReaderMode: Boolean = false,

    /**
     * Automatically inspects the Activity's launch intent on `onCreate` if the app was cold-started
     * from an NFC tap.
     */
    val interceptLaunchIntent: Boolean = true,

    /**
     * Enables querying [onlineScanner] for any URIs discovered in the NFC tag.
     * Note: Requires `android.permission.INTERNET` at runtime.
     */
    val enableOnlineScan: Boolean = true,

    /**
     * Optional online reputation scanner (e.g., `GoogleSafeBrowsingScanner`, `VirusTotalUrlScanner`,
     * or a custom backend implementation). If null, only local heuristic scanning runs.
     */
    val onlineScanner: OnlineReputationScanner? = null,

    /**
     * Timeout in milliseconds for online reputation checks before falling back to local results.
     */
    val onlineScanTimeoutMs: Long = 5_000L,

    /**
     * Package names explicitly trusted for Android Application Records (AAR).
     * Your own app's package name is automatically considered trusted when bound to an Activity.
     */
    val trustedPackages: Set<String> = emptySet(),

    /**
     * Hostnames/domains explicitly trusted by your app (exact host or suffix match, e.g. "example.com").
     */
    val trustedDomains: Set<String> = emptySet(),

    /**
     * Hostnames/domains explicitly blocked by your app.
     */
    val blockedDomains: Set<String> = emptySet(),

    /**
     * Requires the user to tick an acknowledgment checkbox in the permission prompt before
     * allowing execution when risk is [com.nfcguard.sdk.model.RiskLevel.HIGH] or
     * [com.nfcguard.sdk.model.RiskLevel.CRITICAL].
     */
    val requireExplicitConfirmOnHighRisk: Boolean = true,

    /**
     * When true, disables the "Allow" action completely if risk is
     * [com.nfcguard.sdk.model.RiskLevel.CRITICAL] (user can only Deny/Dismiss).
     */
    val blockExecutionWhenCritical: Boolean = false,

    /**
     * When true, the built-in Material permission dialog is shown automatically on View-based
     * Activities (when not using the Jetpack Compose `NfcGuardPermissionHost`).
     */
    val showBuiltInDialog: Boolean = true,

    /**
     * Maximum NDEF message size in bytes before flagging an oversized-payload warning.
     */
    val maxSafePayloadBytes: Int = 8_192,

    /**
     * When true, payment-related NFC interactions (non-NDEF EMV `IsoDep` smartcards/terminals,
     * payment URI schemes such as `upi://`, and known wallet/payment AAR packages) are bypassed
     * automatically without showing a permission prompt.
     */
    val bypassPaymentTags: Boolean = true,

    /**
     * URI schemes treated as payment rails when [bypassPaymentTags] is enabled.
     */
    val paymentUriSchemes: Set<String> = DEFAULT_PAYMENT_URI_SCHEMES,

    /**
     * Wallet and payment app package names treated as payment targets when [bypassPaymentTags] is enabled.
     */
    val paymentPackages: Set<String> = DEFAULT_PAYMENT_PACKAGES
) {
    companion object {
        val DEFAULT_PAYMENT_URI_SCHEMES = setOf(
            "upi",
            "gpay",
            "tez",
            "paytmmp",
            "phonepe",
            "bhim",
            "samsungpay",
            "credpay"
        )

        val DEFAULT_PAYMENT_PACKAGES = setOf(
            "com.google.android.apps.walletnfcrel",
            "com.google.android.apps.nbu.paisa.user",
            "com.samsung.android.spay",
            "com.samsung.android.samsungpay.gear",
            "com.phonepe.app",
            "net.one97.paytm",
            "in.org.npci.upiapp",
            "com.paypal.android.p2pmobile",
            "com.venmo",
            "com.squareup.cash"
        )
    }
}
