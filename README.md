# NFC Guard — Android App & Library Extension

An Android Kotlin SDK (`:nfc-guard`) and standalone **NFC Guard** application (`:app`) that intercept NFC tag reads, run local heuristic checks and live HTTP redirect/reputation inspection, and prompt the user for permission before opening or executing the tag.

## Modules

- **`:nfc-guard`** (`com.nfcguard.sdk`) — Reusable Android library module supporting both **Jetpack Compose** and **XML/Views** Activities.
- **`:app`** (`com.nfcguard.app`) — Complete production **NFC Guard** Android application:
  - **Background Service + Transparent Overlay Gatekeeper**: `NfcGuardBackgroundService` (`stopWithTask="false"`) keeps protection active in the background with persistent notification controls (`Pause`/`Resume`/`Stop`) and High/Critical threat alerts; `BootCompletedReceiver` auto-restarts on boot; `NfcInterceptorActivity` + `WebLinkInterceptorActivity` (`ROLE_BROWSER`) intercept both NFC intents and Android 12+ `ACTION_VIEW` web links over your current screen before forwarding approved links to native apps (e.g., Instagram) or your chosen browser.
  - **Payment-Safe Non-Interference**: `PaymentExclusionDetector` + NDEF-only background manifest filtering (`bypassPaymentTags = true` by default) ensure contactless payments (Google Wallet/HCE, EMV `IsoDep` cards, UPI/wallet schemes) are never interrupted.
  - **Guard Tab**: Background service toggle, one-tap Link/Browser Guard setup (`ROLE_BROWSER`), Installed App Links bypass checker (including custom domain lookup), live NFC status, and manual link/payload scanner.
  - **History Tab**: Persistent filterable audit log of allowed/denied NFC scans (including background interceptions).
  - **Settings Tab**: `LiveUrlInspectorScanner` (live redirect unshortener & TLS check with no API key required), optional Google Safe Browsing v4 / VirusTotal v3 API key configuration, Reader Mode toggle, boot auto-start, threat notification toggle, strict risk policy toggles, and Trusted/Blocked domain lists.

---

## Quick Integration of `:nfc-guard` in Another Android App

### 1. Include the `:nfc-guard` module

In your `settings.gradle.kts`:
```kotlin
include(":nfc-guard")
```
In your app's `build.gradle.kts`:
```kotlin
dependencies {
    implementation(project(":nfc-guard"))
}
```

### 2. Declare NFC permissions & intent filters in `AndroidManifest.xml`

```xml
<uses-permission android:name="android.permission.NFC" />
<uses-permission android:name="android.permission.INTERNET" />

<activity
    android:name=".MainActivity"
    android:launchMode="singleTop"
    android:exported="true">
    <intent-filter>
        <action android:name="android.nfc.action.NDEF_DISCOVERED" />
        <category android:name="android.intent.category.DEFAULT" />
        <data android:scheme="https" />
        <data android:scheme="http" />
    </intent-filter>
</activity>
```

### 3. Attach `nfcGuard` in your `Activity`

#### Jetpack Compose
```kotlin
class MainActivity : ComponentActivity() {

    private val nfcGuard by nfcGuard(
        config = NfcGuardConfig(
            enableOnlineScan = true,
            onlineScanner = LiveUrlInspectorScanner(),
            trustedDomains = setOf("yourdomain.com")
        ),
        onAllowed = { report ->
            NfcActionExecutor.executeDefault(this, report)
        }
    )

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme {
                NfcGuardPermissionHost(guard = nfcGuard)
                // Your app UI...
            }
        }
    }
}
```

#### XML / Views (`AppCompatActivity` or `ComponentActivity`)
```kotlin
class LegacyActivity : AppCompatActivity() {

    private val nfcGuard by nfcGuard(
        config = NfcGuardConfig(
            onlineScanner = LiveUrlInspectorScanner()
        ),
        onAllowed = { report ->
            NfcActionExecutor.executeDefault(this, report)
        }
    )
    // Material permission dialog is shown automatically on NFC read.
}
```

---

## Build & Test

```bash
./gradlew :nfc-guard:testDebugUnitTest :nfc-guard:assembleRelease :app:assembleDebug :app:assembleRelease
```

### Unrooted Android 12+ App-Link Setup (Optional ADB Helper)

To let **NFC Guard** intercept verified App Links (e.g., Instagram, YouTube, Spotify) before those apps open directly—while still opening the native app after you approve—either tap **Configure** on each app in the **Guard** tab or run once over USB debugging:

```powershell
.\scripts\enable-unrooted-app-link-guard.ps1
```
