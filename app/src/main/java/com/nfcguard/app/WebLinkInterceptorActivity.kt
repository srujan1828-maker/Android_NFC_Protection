package com.nfcguard.app

/**
 * Dedicated Activity entry point for `ROLE_BROWSER` (`ACTION_VIEW` + `APP_BROWSER`), routing
 * Android 12+ background NFC web links through [NfcInterceptorActivity] before forwarding to the
 * user's real browser or native app.
 */
class WebLinkInterceptorActivity : NfcInterceptorActivity()
