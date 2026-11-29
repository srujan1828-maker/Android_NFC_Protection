<#
.SYNOPSIS
    Configures an unrooted Android 12+ device over ADB so NFC Guard intercepts app-based web links
    (Instagram, YouTube, Spotify, etc.) before those apps open directly.
.DESCRIPTION
    1. Grants NFC Guard (com.nfcguard.app) the Browser / Link Guard role.
    2. Disables automatic verified App-Link opening (equivalent to turning OFF "Open supported links"
       in Settings -> Apps -> <App> -> Open by default) for common social/media apps so Android routes
       their URLs through NFC Guard first. NFC Guard will still open the native app after you click Allow.
#>
param(
    [string[]]$Packages = @(
        "com.instagram.android",
        "com.instagram.lite",
        "com.google.android.youtube",
        "com.facebook.katana",
        "com.twitter.android",
        "com.spotify.music",
        "com.reddit.frontpage",
        "com.zhiliaoapp.musically",
        "com.ss.android.ugc.trill",
        "com.amazon.mShop.android.shopping",
        "in.amazon.mShop.android.shopping",
        "com.whatsapp",
        "org.telegram.messenger",
        "com.linkedin.android",
        "com.instagram.barcelona",
        "com.snapchat.android",
        "com.discord"
    )
)

$adb = Get-Command adb -ErrorAction SilentlyContinue
if (-not $adb) {
    $sdkAdb = Join-Path $env:LOCALAPPDATA "Android\Sdk\platform-tools\adb.exe"
    if (Test-Path $sdkAdb) { $adb = $sdkAdb } else { throw "adb not found in PATH or Android SDK platform-tools." }
} else {
    $adb = $adb.Source
}

Write-Host "Setting NFC Guard as Browser/Link Guard role..."
& $adb shell cmd role add-role-holder android.app.role.BROWSER com.nfcguard.app

Write-Host "Current Browser role holders:"
& $adb shell cmd role get-role-holders android.app.role.BROWSER

$installed = & $adb shell pm list packages | ForEach-Object { $_.Replace("package:", "").Trim() }

foreach ($pkg in $Packages) {
    if ($installed -contains $pkg) {
        Write-Host "Routing App Links via NFC Guard for: $pkg"
        & $adb shell pm set-app-links-allowed --user 0 --package $pkg false
    }
}

Write-Host "Done! Verify on the Guard tab in NFC Guard."
