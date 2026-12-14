package com.nfcguard.app.data

import android.app.role.RoleManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import com.nfcguard.sdk.model.NfcTagDetails

data class BrowserOption(
    val packageName: String,
    val appLabel: String
)

enum class AppLinkInterceptState {
    PROTECTED_BY_GUARD,
    NEEDS_BROWSER_ROLE,
    BYPASSED_BY_APP
}

data class AppLinkStatus(
    val domain: String,
    val appLabel: String,
    val handlerPackage: String,
    val interceptState: AppLinkInterceptState
)

enum class TagBypassSeverity {
    PROTECTED,
    NEEDS_BROWSER_ROLE,
    APP_LINK_BYPASS,
    AAR_LOCKED,
    CUSTOM_SCHEME
}

data class TagBackgroundDiagnosis(
    val severity: TagBypassSeverity,
    val headline: String,
    val explanation: String,
    val scannedTarget: String,
    val actionPackage: String? = null,
    val needsBrowserRole: Boolean = false
)

/**
 * Manages `WebLinkInterceptorActivity` browser-role settings, resolves external browsers,
 * detects installed App-Link handlers (e.g., Instagram, YouTube) that claim links directly,
 * and diagnoses why a physical NFC tag might bypass background interception on unrooted Android.
 */
object BrowserForwardingHelper {

    private const val WEB_ACTIVITY_CLASS = "com.nfcguard.app.WebLinkInterceptorActivity"

    fun setWebLinkAliasEnabled(context: Context, enabled: Boolean) {
        val state = if (enabled) {
            PackageManager.COMPONENT_ENABLED_STATE_ENABLED
        } else {
            PackageManager.COMPONENT_ENABLED_STATE_DISABLED
        }
        context.packageManager.setComponentEnabledSetting(
            ComponentName(context, WEB_ACTIVITY_CLASS),
            state,
            PackageManager.DONT_KILL_APP
        )
    }

    @Suppress("DEPRECATION")
    fun listExternalBrowsers(context: Context): List<BrowserOption> {
        val probe = Intent(Intent.ACTION_VIEW, Uri.parse("https://example.com")).apply {
            addCategory(Intent.CATEGORY_BROWSABLE)
        }
        val flags = PackageManager.MATCH_ALL
        val resolveInfos = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            context.packageManager.queryIntentActivities(
                probe,
                PackageManager.ResolveInfoFlags.of(flags.toLong())
            )
        } else {
            context.packageManager.queryIntentActivities(probe, flags)
        }

        val pm = context.packageManager
        return resolveInfos
            .mapNotNull { info ->
                val pkg = info.activityInfo?.packageName ?: return@mapNotNull null
                if (pkg == context.packageName) return@mapNotNull null
                val label = info.loadLabel(pm)?.toString()?.takeIf { it.isNotBlank() } ?: pkg
                BrowserOption(pkg, label)
            }
            .distinctBy { it.packageName }
            .sortedBy { it.appLabel.lowercase() }
    }

    @Suppress("DEPRECATION")
    fun isDefaultBrowser(context: Context): Boolean {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val rm = context.getSystemService(RoleManager::class.java)
            if (rm != null && rm.isRoleAvailable(RoleManager.ROLE_BROWSER)) {
                return rm.isRoleHeld(RoleManager.ROLE_BROWSER)
            }
        }
        val probe = Intent(Intent.ACTION_VIEW, Uri.parse("https://example.com")).apply {
            addCategory(Intent.CATEGORY_BROWSABLE)
        }
        val resolved = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            context.packageManager.resolveActivity(
                probe,
                PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_DEFAULT_ONLY.toLong())
            )
        } else {
            context.packageManager.resolveActivity(probe, PackageManager.MATCH_DEFAULT_ONLY)
        }
        return resolved?.activityInfo?.packageName == context.packageName
    }

    fun createBrowserRoleOrSettingsIntent(context: Context): Intent {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val rm = context.getSystemService(RoleManager::class.java)
            if (rm != null && rm.isRoleAvailable(RoleManager.ROLE_BROWSER)) {
                return rm.createRequestRoleIntent(RoleManager.ROLE_BROWSER)
            }
        }
        return Intent(Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS)
    }

    fun inspectInstalledAppLinks(context: Context): List<AppLinkStatus> {
        val probeDomains = listOf(
            "www.instagram.com",
            "instagram.com",
            "instagr.am",
            "ig.me",
            "m.instagram.com",
            "www.youtube.com",
            "youtu.be",
            "www.facebook.com",
            "fb.me",
            "x.com",
            "twitter.com",
            "open.spotify.com",
            "www.reddit.com",
            "www.tiktok.com",
            "vm.tiktok.com",
            "maps.google.com",
            "maps.app.goo.gl",
            "www.amazon.com",
            "amzn.in",
            "wa.me",
            "t.me",
            "www.linkedin.com",
            "www.threads.net",
            "www.snapchat.com",
            "discord.gg"
        )
        val genericBrowserPkgs = listExternalBrowsers(context).map { it.packageName }.toSet()
        return probeDomains
            .mapNotNull { domain -> inspectDomainAppLink(context, domain, genericBrowserPkgs) }
            .sortedBy { statePriority(it.interceptState) }
            .distinctBy { it.handlerPackage }
    }

    @Suppress("DEPRECATION")
    fun inspectDomainAppLink(
        context: Context,
        rawDomainOrUrl: String,
        genericBrowserPkgs: Set<String> = listExternalBrowsers(context).map { it.packageName }.toSet()
    ): AppLinkStatus? {
        val trimmed = rawDomainOrUrl.trim()
        if (trimmed.isEmpty()) return null

        val hasFullHttpUrl = trimmed.startsWith("https://", ignoreCase = true) ||
            trimmed.startsWith("http://", ignoreCase = true)
        val host = if (hasFullHttpUrl) {
            runCatching { Uri.parse(trimmed).host.orEmpty() }.getOrDefault("")
        } else {
            trimmed.substringBefore('/').trim()
        }
        if (host.isEmpty()) return null

        val probeUrls = if (hasFullHttpUrl) {
            listOf(trimmed)
        } else {
            listOf("https://$host/nfcguard_probe", "https://$host/")
        }.distinct()

        val pm = context.packageManager
        val statuses = probeUrls.mapNotNull { url ->
            val probe = Intent(Intent.ACTION_VIEW, Uri.parse(url)).apply {
                addCategory(Intent.CATEGORY_BROWSABLE)
            }
            val allHandlers = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.queryIntentActivities(probe, PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_ALL.toLong()))
            } else {
                pm.queryIntentActivities(probe, PackageManager.MATCH_ALL)
            }

            val defaultResolved = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.resolveActivity(probe, PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_DEFAULT_ONLY.toLong()))
            } else {
                pm.resolveActivity(probe, PackageManager.MATCH_DEFAULT_ONLY)
            }
            val currentDefaultPkg = defaultResolved?.activityInfo?.packageName

            val dedicatedInfo = (listOfNotNull(defaultResolved) + allHandlers).firstOrNull { info ->
                val pkg = info.activityInfo?.packageName
                pkg != null && pkg != "android" && pkg != context.packageName && pkg !in genericBrowserPkgs
            } ?: return@mapNotNull null

            val dedicatedPkg = dedicatedInfo.activityInfo.packageName
            val dedicatedLabel = dedicatedInfo.loadLabel(pm)?.toString()?.takeIf { it.isNotBlank() } ?: dedicatedPkg

            val state = when (currentDefaultPkg) {
                context.packageName -> AppLinkInterceptState.PROTECTED_BY_GUARD
                dedicatedPkg -> AppLinkInterceptState.BYPASSED_BY_APP
                else -> AppLinkInterceptState.NEEDS_BROWSER_ROLE
            }

            AppLinkStatus(
                domain = host,
                appLabel = dedicatedLabel,
                handlerPackage = dedicatedPkg,
                interceptState = state
            )
        }

        return statuses.minByOrNull { statePriority(it.interceptState) }
    }

    /**
     * Inspects a scanned [NfcTagDetails] payload and determines why it will or will not be
     * intercepted in the background on this unrooted device.
     */
    fun diagnoseTagBackgroundInterception(
        context: Context,
        tagDetails: NfcTagDetails
    ): TagBackgroundDiagnosis {
        val aarPackages = tagDetails.allAarPackages().filter { it != context.packageName }
        val uris = tagDetails.allUris()
        val summaryTarget = uris.firstOrNull()
            ?: aarPackages.firstOrNull()
            ?: tagDetails.primaryActionSummary()

        if (aarPackages.isNotEmpty()) {
            val targetPkg = aarPackages.first()
            return TagBackgroundDiagnosis(
                severity = TagBypassSeverity.AAR_LOCKED,
                headline = "Tag Contains App-Lock AAR ($targetPkg)",
                explanation = "Your physical NFC tag includes an Android Application Record pinning it to '$targetPkg'. On unrooted Android, the OS always opens AAR tags directly when NFC Guard is in the background. To scan this tag in the background, erase and rewrite it with ONLY the URL (no Application Record).",
                scannedTarget = summaryTarget,
                actionPackage = targetPkg
            )
        }

        val browserRoleHeld = isDefaultBrowser(context)
        val genericBrowserPkgs = listExternalBrowsers(context).map { it.packageName }.toSet()

        val webUri = uris.firstOrNull {
            it.startsWith("https://", ignoreCase = true) || it.startsWith("http://", ignoreCase = true)
        }
        if (webUri != null) {
            val appLinkStatus = inspectDomainAppLink(context, webUri, genericBrowserPkgs)
            if (appLinkStatus != null && appLinkStatus.interceptState == AppLinkInterceptState.BYPASSED_BY_APP) {
                return TagBackgroundDiagnosis(
                    severity = TagBypassSeverity.APP_LINK_BYPASS,
                    headline = "${appLinkStatus.appLabel} Opens Directly Before NFC Guard",
                    explanation = "Android routes '${appLinkStatus.domain}' straight into ${appLinkStatus.appLabel} because \"Open supported links\" is ON for that app. Tap Fix App Link below and turn OFF \"Open supported links\" (and ensure NFC Guard is set as Browser/Link Guard).",
                    scannedTarget = webUri,
                    actionPackage = appLinkStatus.handlerPackage,
                    needsBrowserRole = !browserRoleHeld
                )
            }
            if (!browserRoleHeld) {
                return TagBackgroundDiagnosis(
                    severity = TagBypassSeverity.NEEDS_BROWSER_ROLE,
                    headline = "Set NFC Guard as Browser / Link Guard",
                    explanation = "Web URL NFC tags go straight to your system default browser unless NFC Guard holds Android's Browser / Link Guard role.",
                    scannedTarget = webUri,
                    needsBrowserRole = true
                )
            }
            return TagBackgroundDiagnosis(
                severity = TagBypassSeverity.PROTECTED,
                headline = "Background Interception Ready for This Tag",
                explanation = if (appLinkStatus != null) {
                    "NFC Guard holds the Link Guard role and ${appLinkStatus.appLabel} no longer steals '${appLinkStatus.domain}'. Background taps will scan here first, then open ${appLinkStatus.appLabel} if allowed."
                } else {
                    "NFC Guard holds the Browser / Link Guard role, so background taps of this link are scanned before opening."
                },
                scannedTarget = webUri
            )
        }

        val customUri = uris.firstOrNull()
        if (customUri != null) {
            val scheme = customUri.substringBefore(':', "").lowercase()
            return TagBackgroundDiagnosis(
                severity = TagBypassSeverity.CUSTOM_SCHEME,
                headline = "Custom App URI Scheme ($scheme://)",
                explanation = "This tag uses a custom scheme ($scheme://) instead of https://. If a native app does not hard-claim NDEF_DISCOVERED for '$scheme://', NFC Guard intercepts it in the background; otherwise rewrite the tag as an https:// URL (without AAR) for guaranteed interception.",
                scannedTarget = customUri
            )
        }

        return TagBackgroundDiagnosis(
            severity = TagBypassSeverity.PROTECTED,
            headline = "Protected NDEF Tag",
            explanation = "Non-web NDEF payload (${tagDetails.techList.joinToString().ifBlank { "NDEF" }}) will route through NFC Guard in the background.",
            scannedTarget = summaryTarget
        )
    }

    fun createOpenByDefaultSettingsIntent(packageName: String): Intent {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            Intent(
                Settings.ACTION_APP_OPEN_BY_DEFAULT_SETTINGS,
                Uri.fromParts("package", packageName, null)
            )
        } else {
            Intent(
                Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                Uri.fromParts("package", packageName, null)
            )
        }
    }

    fun createPackageDetailsSettingsIntent(packageName: String): Intent {
        return Intent(
            Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
            Uri.fromParts("package", packageName, null)
        )
    }

    private fun statePriority(state: AppLinkInterceptState): Int = when (state) {
        AppLinkInterceptState.BYPASSED_BY_APP -> 0
        AppLinkInterceptState.NEEDS_BROWSER_ROLE -> 1
        AppLinkInterceptState.PROTECTED_BY_GUARD -> 2
    }
}
