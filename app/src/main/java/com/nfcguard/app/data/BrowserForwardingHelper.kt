package com.nfcguard.app.data

import android.app.role.RoleManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings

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

/**
 * Manages `WebLinkInterceptorActivity` browser-role settings, resolves external browsers, and
 * detects installed App-Link handlers (e.g., Instagram, YouTube) that claim links directly.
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
            "www.youtube.com",
            "youtu.be",
            "www.facebook.com",
            "x.com",
            "twitter.com",
            "open.spotify.com",
            "www.reddit.com",
            "www.tiktok.com",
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
            .distinctBy { it.handlerPackage }
    }

    @Suppress("DEPRECATION")
    fun inspectDomainAppLink(
        context: Context,
        rawDomainOrUrl: String,
        genericBrowserPkgs: Set<String> = listExternalBrowsers(context).map { it.packageName }.toSet()
    ): AppLinkStatus? {
        val cleaned = rawDomainOrUrl.trim()
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore('/')
            .trim()
        if (cleaned.isEmpty()) return null

        val pm = context.packageManager
        val probe = Intent(Intent.ACTION_VIEW, Uri.parse("https://$cleaned/")).apply {
            addCategory(Intent.CATEGORY_BROWSABLE)
        }
        val allHandlers = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.queryIntentActivities(probe, PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_ALL.toLong()))
        } else {
            pm.queryIntentActivities(probe, PackageManager.MATCH_ALL)
        }

        val dedicatedInfo = allHandlers.firstOrNull { info ->
            val pkg = info.activityInfo?.packageName
            pkg != null && pkg != context.packageName && pkg !in genericBrowserPkgs
        } ?: return null

        val dedicatedPkg = dedicatedInfo.activityInfo.packageName
        val dedicatedLabel = dedicatedInfo.loadLabel(pm)?.toString()?.takeIf { it.isNotBlank() } ?: dedicatedPkg

        val defaultResolved = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.resolveActivity(probe, PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_DEFAULT_ONLY.toLong()))
        } else {
            pm.resolveActivity(probe, PackageManager.MATCH_DEFAULT_ONLY)
        }
        val currentDefaultPkg = defaultResolved?.activityInfo?.packageName

        val state = when (currentDefaultPkg) {
            context.packageName -> AppLinkInterceptState.PROTECTED_BY_GUARD
            dedicatedPkg -> AppLinkInterceptState.BYPASSED_BY_APP
            else -> AppLinkInterceptState.NEEDS_BROWSER_ROLE
        }

        return AppLinkStatus(
            domain = cleaned,
            appLabel = dedicatedLabel,
            handlerPackage = dedicatedPkg,
            interceptState = state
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
}
