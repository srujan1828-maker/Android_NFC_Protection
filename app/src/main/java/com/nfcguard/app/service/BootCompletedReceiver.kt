package com.nfcguard.app.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.nfcguard.app.data.AppPreferences

/**
 * Restarts [NfcGuardBackgroundService] automatically after device reboot or app update when
 * configured by the user.
 */
class BootCompletedReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action == Intent.ACTION_BOOT_COMPLETED || action == Intent.ACTION_MY_PACKAGE_REPLACED) {
            val settings = AppPreferences(context.applicationContext).loadSettings()
            if (settings.backgroundServiceEnabled && settings.startOnBoot) {
                runCatching {
                    NfcGuardBackgroundService.start(context.applicationContext)
                }
            }
        }
    }
}
