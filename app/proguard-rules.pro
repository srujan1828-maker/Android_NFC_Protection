# Preserve NFC Guard app entry points and SDK classes under R8 minification
-keep class com.nfcguard.app.** { *; }
-keep class com.nfcguard.sdk.** { *; }
