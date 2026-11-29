package com.nfcguard.sdk.parser

import android.content.Intent
import android.nfc.NdefMessage
import android.nfc.NdefRecord
import android.nfc.NfcAdapter
import android.nfc.Tag
import android.nfc.tech.Ndef
import android.os.Build
import com.nfcguard.sdk.model.NfcPayloadType
import com.nfcguard.sdk.model.NfcTagDetails
import com.nfcguard.sdk.model.ParsedNdefRecord
import java.nio.charset.Charset
import java.nio.charset.StandardCharsets

/**
 * Parses Android NFC [Intent]s, [Tag]s, and raw NDEF byte streams into [NfcTagDetails].
 */
object NdefPayloadParser {

    private val URI_PREFIXES = arrayOf(
        "",                           // 0x00
        "http://www.",                // 0x01
        "https://www.",               // 0x02
        "http://",                    // 0x03
        "https://",                   // 0x04
        "tel:",                       // 0x05
        "mailto:",                    // 0x06
        "ftp://anonymous:anonymous@", // 0x07
        "ftp://ftp.",                 // 0x08
        "ftps://",                    // 0x09
        "sftp://",                    // 0x0A
        "smb://",                     // 0x0B
        "nfs://",                     // 0x0C
        "ftp://",                     // 0x0D
        "dav://",                     // 0x0E
        "news:",                      // 0x0F
        "telnet://",                  // 0x10
        "imap:",                      // 0x11
        "rtsp://",                    // 0x12
        "urn:",                       // 0x13
        "pop:",                       // 0x14
        "sip:",                       // 0x15
        "sips:",                      // 0x16
        "tftp:",                      // 0x17
        "btspp://",                   // 0x18
        "btl2cap://",                 // 0x19
        "btgoep://",                  // 0x1A
        "tcpobex://",                 // 0x1B
        "irdaobex://",                // 0x1C
        "file://",                    // 0x1D
        "urn:epc:id:",                // 0x1E
        "urn:epc:tag:",               // 0x1F
        "urn:epc:pat:",               // 0x20
        "urn:epc:raw:",               // 0x21
        "urn:epc:",                   // 0x22
        "urn:nfc:"                    // 0x23
    )

    private const val TNF_EMPTY: Short = 0x00
    private const val TNF_WELL_KNOWN: Short = 0x01
    private const val TNF_MIME_MEDIA: Short = 0x02
    private const val TNF_ABSOLUTE_URI: Short = 0x03
    private const val TNF_EXTERNAL_TYPE: Short = 0x04
    private const val TNF_UNKNOWN: Short = 0x05
    private const val TNF_UNCHANGED: Short = 0x06

    /**
     * Checks whether the given Android [Intent] represents an NFC discovery event.
     */
    fun isNfcIntent(intent: Intent?): Boolean {
        val action = intent?.action ?: return false
        return action == NfcAdapter.ACTION_NDEF_DISCOVERED ||
            action == NfcAdapter.ACTION_TECH_DISCOVERED ||
            action == NfcAdapter.ACTION_TAG_DISCOVERED
    }

    /**
     * Extracts [NfcTagDetails] from an NFC discovery [Intent].
     */
    fun parseFromIntent(intent: Intent): NfcTagDetails {
        val tag = extractTag(intent)
        val rawMessages = extractNdefMessages(intent)

        if (rawMessages.isNotEmpty()) {
            val ndef = tag?.let { runCatching { Ndef.get(it) }.getOrNull() }
            return buildTagDetails(
                tag = tag,
                ndef = ndef,
                messages = rawMessages,
                isNdefFormatted = true
            )
        }

        // Fallback: try reading NDEF directly from the Tag object if Intent omitted EXTRA_NDEF_MESSAGES
        if (tag != null) {
            return parseFromTag(tag)
        }

        return NfcTagDetails(
            tagIdHex = "Unknown",
            techList = emptyList(),
            ndefMessageSizeBytes = 0,
            isNdefFormatted = false,
            records = emptyList()
        )
    }

    /**
     * Reads and parses NDEF records directly from a discovered Android [Tag] (e.g. ReaderMode).
     */
    fun parseFromTag(tag: Tag): NfcTagDetails {
        val ndef = runCatching { Ndef.get(tag) }.getOrNull()
        if (ndef != null) {
            var message: NdefMessage? = ndef.cachedNdefMessage
            if (message == null) {
                runCatching {
                    ndef.connect()
                    message = ndef.ndefMessage
                }.also {
                    runCatching { ndef.close() }
                }
            }
            val messages = listOfNotNull(message)
            return buildTagDetails(
                tag = tag,
                ndef = ndef,
                messages = messages,
                isNdefFormatted = true
            )
        }

        return NfcTagDetails(
            tagIdHex = tag.id?.toHexString() ?: "Unknown",
            techList = tag.techList?.map { it.substringAfterLast('.') } ?: emptyList(),
            ndefMessageSizeBytes = 0,
            isWritable = null,
            maxSizeBytes = null,
            isNdefFormatted = false,
            records = emptyList()
        )
    }

    private fun buildTagDetails(
        tag: Tag?,
        ndef: Ndef?,
        messages: List<NdefMessage>,
        isNdefFormatted: Boolean
    ): NfcTagDetails {
        val allRecords = mutableListOf<ParsedNdefRecord>()
        var totalSize = 0
        var recordIndex = 0
        for (message in messages) {
            totalSize += message.toByteArray().size
            for (record in message.records) {
                allRecords += parseAndroidRecord(recordIndex++, record)
            }
        }

        return NfcTagDetails(
            tagIdHex = tag?.id?.toHexString() ?: "Unknown",
            techList = tag?.techList?.map { it.substringAfterLast('.') } ?: emptyList(),
            ndefMessageSizeBytes = totalSize,
            isWritable = ndef?.isWritable,
            maxSizeBytes = ndef?.maxSize,
            isNdefFormatted = isNdefFormatted,
            records = allRecords
        )
    }

    private fun parseAndroidRecord(index: Int, record: NdefRecord): ParsedNdefRecord {
        return parseRawRecord(
            index = index,
            tnf = record.tnf,
            type = record.type ?: ByteArray(0),
            payload = record.payload ?: ByteArray(0),
            nestedParser = { bytes ->
                runCatching {
                    val nested = NdefMessage(bytes)
                    nested.records.mapIndexed { i, r -> parseAndroidRecord(i, r) }
                }.getOrElse { parseRawNdefMessageBytes(bytes) }
            }
        )
    }

    /**
     * Pure-Kotlin NDEF record decoder usable both on Android and in JVM unit tests.
     */
    fun parseRawRecord(
        index: Int,
        tnf: Short,
        type: ByteArray,
        payload: ByteArray,
        nestedParser: (ByteArray) -> List<ParsedNdefRecord> = ::parseRawNdefMessageBytes
    ): ParsedNdefRecord {
        val typeString = String(type, StandardCharsets.US_ASCII)
        val tnfLabel = tnfToLabel(tnf)
        val rawHex = payload.toHexString(maxBytes = 64)

        return when (tnf) {
            TNF_EMPTY -> ParsedNdefRecord(
                index = index,
                tnf = tnf,
                tnfLabel = tnfLabel,
                typeName = "EMPTY",
                payloadType = NfcPayloadType.EMPTY,
                summary = "Empty record",
                rawPayloadHex = rawHex,
                payloadSizeBytes = payload.size
            )

            TNF_WELL_KNOWN -> when (typeString) {
                "U" -> {
                    val uri = decodeRtdUri(payload)
                    ParsedNdefRecord(
                        index = index,
                        tnf = tnf,
                        tnfLabel = tnfLabel,
                        typeName = "RTD_URI (U)",
                        payloadType = NfcPayloadType.URI,
                        summary = uri ?: "(Malformed URI record)",
                        uri = uri,
                        rawPayloadHex = rawHex,
                        payloadSizeBytes = payload.size
                    )
                }

                "T" -> {
                    val (lang, text) = decodeRtdText(payload)
                    ParsedNdefRecord(
                        index = index,
                        tnf = tnf,
                        tnfLabel = tnfLabel,
                        typeName = "RTD_TEXT (T)",
                        payloadType = NfcPayloadType.TEXT,
                        summary = text ?: "(Malformed text record)",
                        text = text,
                        languageCode = lang,
                        rawPayloadHex = rawHex,
                        payloadSizeBytes = payload.size
                    )
                }

                "Sp" -> {
                    val nested = nestedParser(payload)
                    val firstUri = nested.firstNotNullOfOrNull { it.uri }
                    val firstTitle = nested.firstNotNullOfOrNull { it.text }
                    val summary = listOfNotNull(firstTitle, firstUri).joinToString(" -> ")
                        .ifBlank { "Smart Poster (${nested.size} nested record(s))" }
                    ParsedNdefRecord(
                        index = index,
                        tnf = tnf,
                        tnfLabel = tnfLabel,
                        typeName = "RTD_SMART_POSTER (Sp)",
                        payloadType = NfcPayloadType.SMART_POSTER,
                        summary = summary,
                        uri = firstUri,
                        text = firstTitle,
                        rawPayloadHex = rawHex,
                        payloadSizeBytes = payload.size,
                        nestedRecords = nested
                    )
                }

                else -> ParsedNdefRecord(
                    index = index,
                    tnf = tnf,
                    tnfLabel = tnfLabel,
                    typeName = "RTD ($typeString)",
                    payloadType = NfcPayloadType.UNKNOWN,
                    summary = "Well-known record '$typeString' (${payload.size} bytes)",
                    rawPayloadHex = rawHex,
                    payloadSizeBytes = payload.size
                )
            }

            TNF_MIME_MEDIA -> {
                val mime = typeString.lowercase()
                val textPreview = payload.decodePrintableUtf8OrNull()
                ParsedNdefRecord(
                    index = index,
                    tnf = tnf,
                    tnfLabel = tnfLabel,
                    typeName = mime.ifBlank { "MIME" },
                    payloadType = NfcPayloadType.MIME_MEDIA,
                    summary = if (textPreview != null) "$mime: $textPreview" else "$mime (${payload.size} bytes)",
                    text = textPreview,
                    mimeType = mime,
                    rawPayloadHex = rawHex,
                    payloadSizeBytes = payload.size
                )
            }

            TNF_ABSOLUTE_URI -> {
                val uri = typeString.ifBlank { String(payload, StandardCharsets.UTF_8) }
                ParsedNdefRecord(
                    index = index,
                    tnf = tnf,
                    tnfLabel = tnfLabel,
                    typeName = "ABSOLUTE_URI",
                    payloadType = NfcPayloadType.URI,
                    summary = uri,
                    uri = uri,
                    rawPayloadHex = rawHex,
                    payloadSizeBytes = payload.size
                )
            }

            TNF_EXTERNAL_TYPE -> {
                if (typeString == "android.com:pkg") {
                    val pkg = String(payload, StandardCharsets.UTF_8).trim()
                    ParsedNdefRecord(
                        index = index,
                        tnf = tnf,
                        tnfLabel = tnfLabel,
                        typeName = "android.com:pkg (AAR)",
                        payloadType = NfcPayloadType.ANDROID_APPLICATION_RECORD,
                        summary = "Launch app: $pkg",
                        aarPackageName = pkg,
                        rawPayloadHex = rawHex,
                        payloadSizeBytes = payload.size
                    )
                } else {
                    val preview = payload.decodePrintableUtf8OrNull()
                    ParsedNdefRecord(
                        index = index,
                        tnf = tnf,
                        tnfLabel = tnfLabel,
                        typeName = typeString.ifBlank { "EXTERNAL" },
                        payloadType = NfcPayloadType.EXTERNAL_TYPE,
                        summary = preview?.let { "$typeString: $it" } ?: "$typeString (${payload.size} bytes)",
                        text = preview,
                        rawPayloadHex = rawHex,
                        payloadSizeBytes = payload.size
                    )
                }
            }

            else -> ParsedNdefRecord(
                index = index,
                tnf = tnf,
                tnfLabel = tnfLabel,
                typeName = typeString.ifBlank { "UNKNOWN" },
                payloadType = NfcPayloadType.UNKNOWN,
                summary = "Unknown record (${payload.size} bytes)",
                rawPayloadHex = rawHex,
                payloadSizeBytes = payload.size
            )
        }
    }

    /**
     * Parses raw NDEF binary bytes into a list of [ParsedNdefRecord] (used for Smart Poster nested
     * messages and pure-JVM unit tests).
     */
    fun parseRawNdefMessageBytes(bytes: ByteArray): List<ParsedNdefRecord> {
        val result = mutableListOf<ParsedNdefRecord>()
        var offset = 0
        var index = 0
        while (offset < bytes.size) {
            val header = bytes[offset++].toInt() and 0xFF
            val sr = (header and 0x10) != 0
            val il = (header and 0x08) != 0
            val me = (header and 0x40) != 0
            val tnf = (header and 0x07).toShort()

            if (offset >= bytes.size) break
            val typeLength = bytes[offset++].toInt() and 0xFF

            val payloadLength: Int = if (sr) {
                if (offset >= bytes.size) break
                bytes[offset++].toInt() and 0xFF
            } else {
                if (offset + 4 > bytes.size) break
                val len = ((bytes[offset].toInt() and 0xFF) shl 24) or
                    ((bytes[offset + 1].toInt() and 0xFF) shl 16) or
                    ((bytes[offset + 2].toInt() and 0xFF) shl 8) or
                    (bytes[offset + 3].toInt() and 0xFF)
                offset += 4
                len
            }

            val idLength = if (il) {
                if (offset >= bytes.size) break
                bytes[offset++].toInt() and 0xFF
            } else {
                0
            }

            if (payloadLength < 0 || offset + typeLength + idLength + payloadLength > bytes.size) break

            val typeBytes = bytes.copyOfRange(offset, offset + typeLength)
            offset += typeLength
            offset += idLength
            val payloadBytes = bytes.copyOfRange(offset, offset + payloadLength)
            offset += payloadLength

            result += parseRawRecord(index++, tnf, typeBytes, payloadBytes)
            if (me) break
        }
        return result
    }

    fun decodeRtdUri(payload: ByteArray): String? {
        if (payload.isEmpty()) return null
        val prefixCode = payload[0].toInt() and 0xFF
        val prefix = if (prefixCode in URI_PREFIXES.indices) URI_PREFIXES[prefixCode] else ""
        val suffix = String(payload, 1, payload.size - 1, StandardCharsets.UTF_8)
        return prefix + suffix
    }

    fun decodeRtdText(payload: ByteArray): Pair<String?, String?> {
        if (payload.isEmpty()) return null to null
        val status = payload[0].toInt() and 0xFF
        val isUtf16 = (status and 0x80) != 0
        val langLen = status and 0x3F
        if (1 + langLen > payload.size) return null to null
        val lang = String(payload, 1, langLen, StandardCharsets.US_ASCII)
        val charset: Charset = if (isUtf16) StandardCharsets.UTF_16 else StandardCharsets.UTF_8
        val text = String(payload, 1 + langLen, payload.size - 1 - langLen, charset)
        return lang to text
    }

    private fun tnfToLabel(tnf: Short): String = when (tnf) {
        TNF_EMPTY -> "TNF_EMPTY"
        TNF_WELL_KNOWN -> "TNF_WELL_KNOWN"
        TNF_MIME_MEDIA -> "TNF_MIME_MEDIA"
        TNF_ABSOLUTE_URI -> "TNF_ABSOLUTE_URI"
        TNF_EXTERNAL_TYPE -> "TNF_EXTERNAL_TYPE"
        TNF_UNKNOWN -> "TNF_UNKNOWN"
        TNF_UNCHANGED -> "TNF_UNCHANGED"
        else -> "TNF_$tnf"
    }

    @Suppress("DEPRECATION")
    private fun extractTag(intent: Intent): Tag? {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableExtra(NfcAdapter.EXTRA_TAG, Tag::class.java)
        } else {
            intent.getParcelableExtra(NfcAdapter.EXTRA_TAG)
        }
    }

    @Suppress("DEPRECATION")
    private fun extractNdefMessages(intent: Intent): List<NdefMessage> {
        val parcelables = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableArrayExtra(NfcAdapter.EXTRA_NDEF_MESSAGES, NdefMessage::class.java)
        } else {
            intent.getParcelableArrayExtra(NfcAdapter.EXTRA_NDEF_MESSAGES)
        }
        return parcelables?.mapNotNull { it as? NdefMessage } ?: emptyList()
    }

    private fun ByteArray.toHexString(maxBytes: Int = Int.MAX_VALUE): String {
        val limit = minOf(size, maxBytes)
        val sb = StringBuilder(limit * 3)
        for (i in 0 until limit) {
            if (i > 0) sb.append(':')
            sb.append("%02X".format(this[i]))
        }
        if (size > maxBytes) sb.append("...(+${size - maxBytes}B)")
        return sb.toString()
    }

    private fun ByteArray.decodePrintableUtf8OrNull(): String? {
        if (isEmpty() || size > 512) return null
        val str = String(this, StandardCharsets.UTF_8)
        val nonPrintable = str.count { it.isISOControl() && it != '\n' && it != '\r' && it != '\t' }
        return if (nonPrintable == 0) str else null
    }
}
