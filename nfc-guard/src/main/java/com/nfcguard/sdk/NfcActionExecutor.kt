package com.nfcguard.sdk

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import com.nfcguard.sdk.model.SecurityScanReport

/**
 * Result of attempting to execute an approved NFC tag action.
 */
sealed interface NfcExecutionResult {
    data class LaunchedUri(val uri: String) : NfcExecutionResult
    data class LaunchedApp(val packageName: String) : NfcExecutionResult
    data class NoExecutableAction(val reason: String) : NfcExecutionResult
    data class Failed(val error: Throwable) : NfcExecutionResult
}

/**
 * Helper for safely executing an NFC tag's intended action **after** the user has reviewed the
 * [SecurityScanReport] and explicitly granted permission.
 */
object NfcActionExecutor {

    /**
     * Executes the primary action of [report] (opens the first URI with `ACTION_VIEW`, or launches
     * the AAR package if no URI is present).
     *
     * For web (`http`/`https`) URIs, dedicated native app handlers (e.g., Instagram, YouTube) are
     * preserved instead of forcing a browser. If the URI would otherwise resolve back to this app
     * itself, [preferredBrowserPackage] (or another external browser) is used to avoid loops.
     */
    fun executeDefault(
        context: Context,
        report: SecurityScanReport,
        useChooser: Boolean = true,
        preferredBrowserPackage: String? = null
    ): NfcExecutionResult {
        val firstUri = report.tagDetails.allUris().firstOrNull()
        val firstAar = report.tagDetails.allAarPackages().firstOrNull()

        if (firstUri != null) {
            return runCatching {
                val parsedUri = Uri.parse(firstUri)
                val isWeb = parsedUri.scheme.equals("http", ignoreCase = true) ||
                    parsedUri.scheme.equals("https", ignoreCase = true)

                val viewIntent = Intent(Intent.ACTION_VIEW, parsedUri).apply {
                    if (isWeb) {
                        addCategory(Intent.CATEGORY_BROWSABLE)
                    }
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }

                if (!firstAar.isNullOrBlank() && isWeb) {
                    viewIntent.setPackage(firstAar)
                } else if (isWeb) {
                    val dedicatedApp = findDedicatedAppPackage(context, parsedUri)
                    if (dedicatedApp != null) {
                        viewIntent.setPackage(dedicatedApp)
                    } else if (!preferredBrowserPackage.isNullOrBlank() &&
                        preferredBrowserPackage != context.packageName
                    ) {
                        viewIntent.setPackage(preferredBrowserPackage)
                    } else if (isSelfDefaultForUri(context, viewIntent)) {
                        findExternalBrowserPackage(context, parsedUri)?.let {
                            viewIntent.setPackage(it)
                        }
                    }
                }

                try {
                    val targetIntent = if (useChooser && viewIntent.`package` == null) {
                        Intent.createChooser(viewIntent, "Open NFC link with").apply {
                            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        }
                    } else {
                        viewIntent
                    }
                    context.startActivity(targetIntent)
                    NfcExecutionResult.LaunchedUri(firstUri)
                } catch (_: ActivityNotFoundException) {
                    val fallback = Intent(Intent.ACTION_VIEW, parsedUri).apply {
                        if (isWeb) {
                            addCategory(Intent.CATEGORY_BROWSABLE)
                        }
                        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    }
                    if (isWeb) {
                        findExternalBrowserPackage(context, parsedUri)?.let { fallback.setPackage(it) }
                    }
                    context.startActivity(fallback)
                    NfcExecutionResult.LaunchedUri(firstUri)
                }
            }.getOrElse { NfcExecutionResult.Failed(it) }
        }

        if (firstAar != null) {
            return runCatching {
                val launchIntent = context.packageManager.getLaunchIntentForPackage(firstAar)
                if (launchIntent != null) {
                    launchIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    context.startActivity(launchIntent)
                    NfcExecutionResult.LaunchedApp(firstAar)
                } else {
                    NfcExecutionResult.NoExecutableAction("App '$firstAar' is not installed on this device.")
                }
            }.getOrElse { NfcExecutionResult.Failed(it) }
        }

        return NfcExecutionResult.NoExecutableAction("Tag contains informational/raw data with no launchable URI or app.")
    }

    /**
     * Finds a non-browser app specifically registered for [uri]'s host/path (e.g., Instagram,
     * YouTube, Spotify) by excluding generic browsers that match arbitrary domains.
     */
    @Suppress("DEPRECATION")
    private fun findDedicatedAppPackage(context: Context, uri: Uri): String? {
        val uriHandlers = queryViewPackages(context, uri)
        if (uriHandlers.isEmpty()) return null
        val genericBrowserHandlers = queryViewPackages(
            context,
            Uri.parse("https://generic-browser-probe.invalid/")
        ).toSet()
        return uriHandlers.firstOrNull { pkg ->
            pkg != context.packageName && pkg !in genericBrowserHandlers
        }
    }

    private fun findExternalBrowserPackage(context: Context, uri: Uri): String? {
        return queryViewPackages(context, uri).firstOrNull { it != context.packageName }
    }

    @Suppress("DEPRECATION")
    private fun queryViewPackages(context: Context, uri: Uri): List<String> {
        val probe = Intent(Intent.ACTION_VIEW, uri).apply {
            addCategory(Intent.CATEGORY_BROWSABLE)
        }
        val matches = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            context.packageManager.queryIntentActivities(
                probe,
                PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_ALL.toLong())
            )
        } else {
            context.packageManager.queryIntentActivities(probe, PackageManager.MATCH_ALL)
        }
        return matches.mapNotNull { it.activityInfo?.packageName }.distinct()
    }

    @Suppress("DEPRECATION")
    private fun isSelfDefaultForUri(context: Context, intent: Intent): Boolean {
        val resolved = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            context.packageManager.resolveActivity(
                intent,
                PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_DEFAULT_ONLY.toLong())
            )
        } else {
            context.packageManager.resolveActivity(intent, PackageManager.MATCH_DEFAULT_ONLY)
        }
        return resolved?.activityInfo?.packageName == context.packageName
    }
}
