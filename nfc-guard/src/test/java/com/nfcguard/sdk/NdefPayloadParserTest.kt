package com.nfcguard.sdk

import com.nfcguard.sdk.model.NfcPayloadType
import com.nfcguard.sdk.parser.NdefPayloadParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets

class NdefPayloadParserTest {

    @Test
    fun `decodes RTD URI with https prefix`() {
        val payload = byteArrayOf(0x04) + "example.com/path".toByteArray(StandardCharsets.UTF_8)
        val record = NdefPayloadParser.parseRawRecord(
            index = 0,
            tnf = 0x01,
            type = "U".toByteArray(StandardCharsets.US_ASCII),
            payload = payload
        )

        assertEquals(NfcPayloadType.URI, record.payloadType)
        assertEquals("https://example.com/path", record.uri)
    }

    @Test
    fun `decodes RTD Text UTF-8 with language code`() {
        val lang = "en".toByteArray(StandardCharsets.US_ASCII)
        val text = "Hello NFC".toByteArray(StandardCharsets.UTF_8)
        val payload = byteArrayOf(lang.size.toByte()) + lang + text

        val record = NdefPayloadParser.parseRawRecord(
            index = 0,
            tnf = 0x01,
            type = "T".toByteArray(StandardCharsets.US_ASCII),
            payload = payload
        )

        assertEquals(NfcPayloadType.TEXT, record.payloadType)
        assertEquals("en", record.languageCode)
        assertEquals("Hello NFC", record.text)
    }

    @Test
    fun `decodes Android Application Record`() {
        val pkg = "com.example.wallet".toByteArray(StandardCharsets.UTF_8)
        val record = NdefPayloadParser.parseRawRecord(
            index = 0,
            tnf = 0x04,
            type = "android.com:pkg".toByteArray(StandardCharsets.US_ASCII),
            payload = pkg
        )

        assertEquals(NfcPayloadType.ANDROID_APPLICATION_RECORD, record.payloadType)
        assertEquals("com.example.wallet", record.aarPackageName)
    }

    @Test
    fun `decodes Smart Poster with nested URI and Title`() {
        val uriPayload = byteArrayOf(0x04) + "bank.example.com".toByteArray(StandardCharsets.UTF_8)
        val titleLang = "en".toByteArray(StandardCharsets.US_ASCII)
        val titleText = "Open Bank".toByteArray(StandardCharsets.UTF_8)
        val titlePayload = byteArrayOf(titleLang.size.toByte()) + titleLang + titleText

        val nestedBytes = ByteArrayOutputStream().apply {
            // Record 1: MB=1, ME=0, SR=1, TNF=1, Type="U"
            write(0x91)
            write(1)
            write(uriPayload.size)
            write('U'.code)
            write(uriPayload)

            // Record 2: MB=0, ME=1, SR=1, TNF=1, Type="T"
            write(0x51)
            write(1)
            write(titlePayload.size)
            write('T'.code)
            write(titlePayload)
        }.toByteArray()

        val spRecord = NdefPayloadParser.parseRawRecord(
            index = 0,
            tnf = 0x01,
            type = "Sp".toByteArray(StandardCharsets.US_ASCII),
            payload = nestedBytes
        )

        assertEquals(NfcPayloadType.SMART_POSTER, spRecord.payloadType)
        assertEquals(2, spRecord.nestedRecords.size)
        assertEquals("https://bank.example.com", spRecord.uri)
        assertEquals("Open Bank", spRecord.text)
        assertNotNull(spRecord.nestedRecords[0].uri)
    }
}
