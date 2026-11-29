package com.nfcguard.sdk

import com.nfcguard.sdk.model.ReputationVerdict
import com.nfcguard.sdk.scanner.LiveUrlInspectorScanner
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.charset.StandardCharsets
import kotlin.concurrent.thread

class LiveUrlInspectorScannerTest {

    private lateinit var serverSocket: ServerSocket
    private var port: Int = 0
    @Volatile
    private var running = true

    @Before
    fun setUp() {
        serverSocket = ServerSocket(0, 10, InetAddress.getByName("127.0.0.1"))
        port = serverSocket.localPort
        thread(isDaemon = true) {
            while (running) {
                val client = runCatching { serverSocket.accept() }.getOrNull() ?: break
                thread(isDaemon = true) {
                    client.use { sock ->
                        val reader = BufferedReader(InputStreamReader(sock.getInputStream(), StandardCharsets.US_ASCII))
                        val requestLine = reader.readLine() ?: return@use
                        while (true) {
                            val line = reader.readLine() ?: break
                            if (line.isEmpty()) break
                        }
                        val path = requestLine.split(' ').getOrNull(1).orEmpty()
                        val response = when (path) {
                            "/short" -> "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:$port/evil/update.apk\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            else -> "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        }
                        sock.getOutputStream().write(response.toByteArray(StandardCharsets.US_ASCII))
                        sock.getOutputStream().flush()
                    }
                }
            }
        }
    }

    @After
    fun tearDown() {
        running = false
        runCatching { serverSocket.close() }
    }

    @Test
    fun `resolves redirect to apk download and flags malicious`() = runTest {
        val scanner = LiveUrlInspectorScanner()
        val result = scanner.scanUri("http://127.0.0.1:$port/short")

        assertEquals(ReputationVerdict.MALICIOUS, result.verdict)
        assertTrue(result.checkedTarget.endsWith("/evil/update.apk"))
        assertTrue(result.details?.contains("Redirected (1 hop)") == true)
    }

    @Test
    fun `direct localhost url reports suspicious due to raw IP heuristic`() = runTest {
        val scanner = LiveUrlInspectorScanner()
        val result = scanner.scanUri("http://127.0.0.1:$port/ok")

        assertEquals(ReputationVerdict.SUSPICIOUS, result.verdict)
        assertTrue(result.details?.contains("HTTP 200") == true)
    }
}
