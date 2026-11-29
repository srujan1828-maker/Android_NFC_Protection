package com.nfcguard.sdk

import android.content.Intent
import androidx.activity.ComponentActivity
import androidx.compose.runtime.Composable
import com.nfcguard.sdk.config.NfcGuardConfig
import com.nfcguard.sdk.model.NfcTagDetails
import com.nfcguard.sdk.model.SecurityScanReport
import com.nfcguard.sdk.parser.NdefPayloadParser
import com.nfcguard.sdk.scanner.NfcSecurityScanner
import com.nfcguard.sdk.ui.NfcGuardPermissionHost

/**
 * Property delegate extension to attach [NfcGuard] to any [ComponentActivity] (Compose or Views).
 *
 * Example:
 * ```kotlin
 * class MainActivity : ComponentActivity() {
 *     private val nfcGuard by nfcGuard(
 *         onAllowed = { report -> NfcActionExecutor.executeDefault(this, report) }
 *     )
 * }
 * ```
 */
fun ComponentActivity.nfcGuard(
    config: NfcGuardConfig = NfcGuardConfig(),
    onAllowed: (SecurityScanReport) -> Unit,
    onDenied: (SecurityScanReport) -> Unit = {},
    onPaymentBypassed: (NfcTagDetails) -> Unit = {},
    onCancelled: () -> Unit = {}
): Lazy<NfcGuard> = lazy(LazyThreadSafetyMode.NONE) {
    NfcGuard(
        activity = this,
        initialConfig = config,
        onAllowed = onAllowed,
        onDenied = onDenied,
        onPaymentBypassed = onPaymentBypassed,
        onCancelled = onCancelled
    )
}

/**
 * Attaches the Jetpack Compose permission prompt host to an [NfcGuard] instance, preventing
 * duplicate fallback XML dialogs while active.
 */
@Composable
fun rememberNfcGuardComposeHost(guard: NfcGuard) {
    NfcGuardPermissionHost(guard = guard)
}

/**
 * Returns true if this [Intent] carries an NFC discovery action (`NDEF_DISCOVERED`,
 * `TECH_DISCOVERED`, or `TAG_DISCOVERED`).
 */
fun Intent?.isNfcIntent(): Boolean = NdefPayloadParser.isNfcIntent(this)

/**
 * Extracts structured [NfcTagDetails] from an NFC discovery [Intent].
 */
fun Intent.parseNfcTagDetails(): NfcTagDetails = NdefPayloadParser.parseFromIntent(this)

/**
 * Parses and security-scans an NFC [Intent] in a suspend context without showing UI.
 */
suspend fun Intent.scanNfcSecurity(
    config: NfcGuardConfig = NfcGuardConfig(),
    hostPackageName: String? = null
): SecurityScanReport {
    val details = NdefPayloadParser.parseFromIntent(this)
    val scanner = NfcSecurityScanner(config = config, hostPackageName = hostPackageName)
    return scanner.scan(details, sourceAction = action ?: "NFC_INTENT")
}
