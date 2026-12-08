package org.bakasu.bakasu.data.webui

import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothSocket
import android.os.SystemClock
import android.util.Log
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.InputStream
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import org.bakasu.bakasu.domain.model.WebUiCommandResult
import org.bakasu.bakasu.domain.model.WebUiProcess
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.mockito.Mockito.doAnswer
import org.mockito.Mockito.mock
import org.mockito.Mockito.mockStatic
import org.mockito.Mockito.`when`

/** Only Android socket/clock/log boundaries are mocked. All protocol, dispatch and streams are real. */
class WearWebUiBackendTest {
    private val path = "/data/adb/modules/fixture/webroot/app.js"
    private val text = "let fixture = 'repeat';\n".repeat(1000).toByteArray()

    private class SocketPeer(bytes: ByteArray) {
        val output = ByteArrayOutputStream()
        val closes = AtomicInteger()
        val socket = mock(BluetoothSocket::class.java)
        init {
            val device = mock(BluetoothDevice::class.java)
            `when`(device.address).thenReturn("00:11:22:33:44:55")
            `when`(socket.remoteDevice).thenReturn(device)
            `when`(socket.inputStream).thenReturn(bytes.inputStream())
            `when`(socket.outputStream).thenReturn(output)
            doAnswer {
                closes.incrementAndGet()
                null
            }.`when`(socket).close()
        }
        fun connection() = BridgeConnection(socket) {}
    }

    private fun response(vararg chunks: Pair<Byte, ByteArray>): ByteArray = ByteArrayOutputStream().also { bytes ->
        with(WearWebUiProtocol) {
            DataOutputStream(bytes).apply { chunks.forEach { (type, payload) -> writeFrame(type, payload) } }
        }
    }.toByteArray()

    private fun remote(vararg peers: SocketPeer): RemoteWebUiBackend {
        val transport = mock(CompanionBridgeRepository::class.java)
        val connections = peers.map { it.connection() }
        `when`(transport.connect("peer", WearWebUiProtocol.RPC_PATH)).thenReturn(connections.first(), *connections.drop(1).toTypedArray())
        return RemoteWebUiBackend(transport, "peer", "fixture-token", "fixture", "Fixture")
    }

    @Test
    fun clientSendsCapabilityDecodesGzipAndConfirmsConsumption() {
        mockStatic(Log::class.java).use {
            val wire = ByteArrayOutputStream()
            with(WearWebUiProtocol) {
                DataOutputStream(wire).writeFileChunks(text.inputStream(), fileRequest("fixture-token", path), FileTransferTiming("test") {})
            }
            val peer = SocketPeer(wire.toByteArray())
            val backend = remote(peer)
            val stream = backend.openFile(path)
            assertNotNull(stream)
            assertEquals(0, peer.closes.get())
            assertArrayEquals(text, stream!!.use { it.readBytes() })
            assertEquals(1, peer.closes.get())
            with(WearWebUiProtocol) {
                val input = DataInputStream(peer.output.toByteArray().inputStream())
                val request = JSONObject(input.readFrame().second.decodeToString())
                assertEquals("file", request.getString("op"))
                assertEquals(GZIP_CHUNK_V1, request.getString("fileCodec"))
                assertTrue(input.readBoolean())
                assertEquals(-1, input.read())
            }
        }
    }

    @Test(timeout = 5000)
    fun backendCloseClosesUnreadFileAndReleasesQueuedLane() {
        mockStatic(Log::class.java).use {
            val peer = SocketPeer(response(WearWebUiProtocol.FRAME_CHUNK to text))
            val backend = remote(peer)
            val stream = backend.openFile(path)!!
            backend.close()
            assertEquals(1, peer.closes.get())
            assertEquals(-1, stream.read())
            // This would block forever if close did not release the file semaphore.
            assertNull(backend.openFile(path))
            stream.close()
            backend.close()
            assertEquals(1, peer.closes.get())
        }
    }

    @Test(timeout = 5000)
    fun initialFailureEmptyFileAndExplicitCloseAllReleaseLane() {
        mockStatic(Log::class.java).use {
            val rejected = SocketPeer(response(WearWebUiProtocol.FRAME_ERROR to ByteArray(0)))
            val empty = SocketPeer(response(WearWebUiProtocol.FRAME_CHUNK to ByteArray(0)))
            val nonempty = SocketPeer(response(WearWebUiProtocol.FRAME_CHUNK to text))
            val again = SocketPeer(response(WearWebUiProtocol.FRAME_CHUNK to ByteArray(0)))
            val backend = remote(rejected, empty, nonempty, again)
            assertNull(backend.openFile(path))
            assertArrayEquals(ByteArray(0), backend.openFile(path)!!.readBytes())
            backend.openFile(path)!!.close()
            assertArrayEquals(ByteArray(0), backend.openFile(path)!!.readBytes())
            for (peer in listOf(rejected, empty, nonempty, again)) assertEquals(1, peer.closes.get())
        }
    }

    @Test(timeout = 5000)
    fun missingTerminatorFailsInsteadOfEofAndNextRequestStillRuns() {
        mockStatic(Log::class.java).use {
            val broken = SocketPeer(response(WearWebUiProtocol.FRAME_CHUNK to text))
            val next = SocketPeer(response(WearWebUiProtocol.FRAME_CHUNK to ByteArray(0)))
            val backend = remote(broken, next)
            val stream = backend.openFile(path)!!
            assertThrows(java.io.EOFException::class.java) { stream.readBytes() }
            assertEquals(1, broken.closes.get())
            assertNotNull(backend.openFile(path))
            val input = DataInputStream(broken.output.toByteArray().inputStream())
            with(WearWebUiProtocol) { input.readFrame() }
            assertEquals(-1, input.read()) // No final ACK for a broken stream.
        }
    }

    @Test
    fun ordinaryRpcAndExecRequestsDoNotAdvertiseFileCodec() {
        mockStatic(Log::class.java).use {
            val result = WebUiCommandResult(0, "fixture stdout", "")
            val exec = SocketPeer(response(WearWebUiProtocol.FRAME_OK to with(WearWebUiProtocol) { result.toJson().toByteArray() }))
            val modules = SocketPeer(response(WearWebUiProtocol.FRAME_OK to "[]".toByteArray()))
            val backend = remote(exec, modules)
            assertEquals(result, backend.execute("fixture command"))
            assertEquals("[]", backend.listModules())
            for ((peer, op) in listOf(exec to "exec", modules to "modules")) {
                with(WearWebUiProtocol) {
                    val request = JSONObject(DataInputStream(peer.output.toByteArray().inputStream()).readFrame().second.decodeToString())
                    assertEquals(op, request.getString("op"))
                    assertFalse(request.has("fileCodec"))
                }
                assertEquals(1, peer.closes.get())
            }
        }
    }

    @Test
    fun realServerDispatchKeepsAuthPathRestrictionAndOldClientFallback() = runBlocking {
        mockStatic(Log::class.java).use {
            mockStatic(SystemClock::class.java).use { clock ->
                clock.`when`<Long> { SystemClock.elapsedRealtime() }.thenReturn(1000L)
                val token = WearWebUiSession.offer("fixture", "Fixture", "00:11:22:33:44:55")
                assertNotNull(WearWebUiSession.claim("00:11:22:33:44:55"))
                val sourceCloses = AtomicInteger()
                val backend = object : WebUiBackend {
                    override fun openFile(path: String): InputStream {
                        if (path.endsWith("cancel.js")) {
                            return object : InputStream() {
                                override fun read(): Int = throw CancellationException("fixture cancellation")
                                override fun close() {
                                    sourceCloses.incrementAndGet()
                                }
                            }
                        }
                        return text.inputStream()
                    }
                    override fun execute(command: String) = WebUiCommandResult(3, "fixture", "")
                    override fun spawn(command: String): WebUiProcess = throw AssertionError("Not spawn")
                    override fun listModules() = "[]"
                    override fun listPackages(type: String) = "[]"
                    override fun getPackagesInfo(packageNamesJson: String) = "[]"
                    override fun iconPng(packageName: String, size: Int): ByteArray = byteArrayOf(1)
                }
                try {
                    for ((suppliedToken, file, codec, expected) in listOf(
                        ServerCase(token, path, null, WearWebUiProtocol.FRAME_CHUNK),
                        ServerCase(token, path, WearWebUiProtocol.GZIP_CHUNK_V1, WearWebUiProtocol.FRAME_GZIP_CHUNK),
                        ServerCase("wrong-token", path, WearWebUiProtocol.GZIP_CHUNK_V1, WearWebUiProtocol.FRAME_ERROR),
                        ServerCase(token, "/data/adb/modules/other/webroot/a.js", WearWebUiProtocol.GZIP_CHUNK_V1, WearWebUiProtocol.FRAME_ERROR),
                    )) {
                        val request = JSONObject().put("token", suppliedToken).put("op", "file").put("arg", file)
                        if (codec != null) request.put("fileCodec", codec)
                        val bytes = ByteArrayOutputStream()
                        with(WearWebUiProtocol) {
                            DataOutputStream(bytes).apply {
                                writeFrame(FRAME_OK, request.toString().toByteArray())
                                writeBoolean(true)
                            }
                        }
                        val peer = SocketPeer(bytes.toByteArray())
                        serveWebUiCall(peer.connection(), backend) { throw AssertionError("Not packages") }
                        with(WearWebUiProtocol) {
                            val input = DataInputStream(peer.output.toByteArray().inputStream())
                            assertEquals(expected, input.readFrame().first)
                            if (expected != FRAME_ERROR) assertEquals(0, input.readFrame().second.size)
                        }
                        assertEquals(1, peer.closes.get())
                    }
                    val cancellation = WearWebUiProtocol.fileRequest(token, "/data/adb/modules/fixture/webroot/cancel.js")
                    val peer = SocketPeer(response(WearWebUiProtocol.FRAME_OK to cancellation.toString().toByteArray()))
                    assertThrows(CancellationException::class.java) {
                        runBlocking { serveWebUiCall(peer.connection(), backend) {} }
                    }
                    assertEquals(1, sourceCloses.get())
                    assertEquals(1, peer.closes.get())
                } finally {
                    WearWebUiSession.endCurrent()
                }
            }
        }
    }

    private data class ServerCase(val token: String, val path: String, val codec: String?, val expected: Byte)
}
