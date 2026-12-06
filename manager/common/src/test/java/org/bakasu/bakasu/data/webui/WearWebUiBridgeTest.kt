package org.bakasu.bakasu.data.webui

import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.io.InputStream
import java.lang.management.ManagementFactory
import java.util.Random
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Semaphore
import java.util.concurrent.atomic.AtomicInteger
import java.util.zip.Deflater
import java.util.zip.GZIPOutputStream
import kotlin.concurrent.thread
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import org.bakasu.bakasu.domain.model.WebUiCommandResult
import org.bakasu.bakasu.domain.model.WebUiProcess
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class WearWebUiBridgeTest {
    @Test
    fun fileFrameRejectsMoreThan64KiBBeforeAllocatingPayload() {
        val bytes = ByteArrayOutputStream()
        DataOutputStream(bytes).apply {
            writeByte(WearWebUiProtocol.FRAME_CHUNK.toInt())
            writeInt(WearWebUiProtocol.CHUNK_SIZE + 1)
            write(ByteArray(WearWebUiProtocol.CHUNK_SIZE + 1))
        }
        assertThrows(IllegalArgumentException::class.java) {
            with(WearWebUiProtocol) { DataInputStream(bytes.toByteArray().inputStream()).readFrame() }
        }
    }

    private val text = "const resource = 'gzip regression fixture';\n".repeat(2000).toByteArray().copyOf(WearWebUiProtocol.CHUNK_SIZE)
    private val path = "/data/adb/modules/fixture/webroot/app.js"
    private fun timing() = FileTransferTiming("test") {}
    private fun request() = WearWebUiProtocol.fileRequest("fixture-token", path)

    private fun frames(vararg chunks: Pair<Byte, ByteArray>): ByteArray = ByteArrayOutputStream().also { bytes ->
        with(WearWebUiProtocol) {
            DataOutputStream(bytes).apply { chunks.forEach { (type, payload) -> writeFrame(type, payload) } }
        }
    }.toByteArray()

    private fun send(raw: ByteArray, request: JSONObject = request()): ByteArray = ByteArrayOutputStream().also {
        with(WearWebUiProtocol) { DataOutputStream(it).writeFileChunks(raw.inputStream(), request, timing()) }
    }.toByteArray()

    private fun decode(bytes: ByteArray): ByteArray {
        val input = DataInputStream(bytes.inputStream())
        val timing = timing()
        var ack = 0
        var released = 0
        val stream = with(WearWebUiProtocol) {
            RemoteFileInputStream(input.readFileChunk(timing), { input.readFileChunk(timing) }, { ack++ }, timing) { released++ }
        }
        val result = stream.use { it.readBytes() }
        assertEquals(1, ack)
        assertEquals(1, released)
        return result
    }

    private fun gzip(raw: ByteArray): ByteArray = ByteArrayOutputStream().also {
        object : GZIPOutputStream(it) {
            init {
                def.setLevel(Deflater.BEST_SPEED)
            }
        }.use { gzip -> gzip.write(raw) }
    }.toByteArray()

    private fun badGzip(payload: ByteArray) {
        val bytes = frames(WearWebUiProtocol.FRAME_GZIP_CHUNK to payload)
        assertThrows(IOException::class.java) {
            with(WearWebUiProtocol) { DataInputStream(bytes.inputStream()).readFileChunk(timing()) }
        }
    }

    @Test
    fun optedInFileUsesGzipAndRawEmptyTerminator() {
        val input = DataInputStream(send(text).inputStream())
        with(WearWebUiProtocol) {
            val first = input.readFrame()
            assertEquals(FRAME_GZIP_CHUNK, first.first)
            assertTrue(first.second.size < text.size)
            val end = input.readFrame()
            assertEquals(FRAME_CHUNK, end.first)
            assertEquals(0, end.second.size)
        }
        assertArrayEquals(text, decode(send(text)))
    }

    @Test
    fun oldClientAndUnknownCapabilityGetOnlyOriginalChunks() {
        for (capability in listOf(null, "future-codec")) {
            val request = request()
            request.remove("fileCodec")
            if (capability != null) request.put("fileCodec", capability)
            val input = DataInputStream(send(text, request).inputStream())
            with(LegacyFileProtocol) {
                val chunk = input.readFrame()
                assertEquals(FRAME_CHUNK, chunk.first)
                assertArrayEquals(text, chunk.second)
                assertEquals(0, input.readFrame().second.size)
            }
        }
    }

    @Test
    fun frozenOldServerActuallyIgnoresNewRequestField() {
        val requestBytes = ByteArrayOutputStream()
        with(WearWebUiProtocol) {
            DataOutputStream(requestBytes).apply {
                writeFrame(FRAME_OK, request().toString().toByteArray())
                writeBoolean(true)
            }
        }
        val output = ByteArrayOutputStream()
        legacyServeFile(DataInputStream(requestBytes.toByteArray().inputStream()), DataOutputStream(output), FileBackend(text))
        assertArrayEquals(text, decode(output.toByteArray()))
        with(LegacyFileProtocol) {
            assertEquals(FRAME_CHUNK, DataInputStream(output.toByteArray().inputStream()).readFrame().first)
        }
    }

    @Test
    fun oldClientAndOldServerStillUseOriginalFrames() {
        val request = request().apply { remove("fileCodec") }
        val bytes = ByteArrayOutputStream()
        with(LegacyFileProtocol) {
            DataOutputStream(bytes).apply {
                writeFrame(FRAME_OK, request.toString().toByteArray())
                writeBoolean(true)
            }
        }
        val response = ByteArrayOutputStream()
        legacyServeFile(DataInputStream(bytes.toByteArray().inputStream()), DataOutputStream(response), FileBackend(text))
        with(LegacyFileProtocol) {
            val input = DataInputStream(response.toByteArray().inputStream())
            assertArrayEquals(text, input.readFrame().second)
            assertEquals(0, input.readFrame().second.size)
        }
    }

    @Test
    fun mixedGzipRawAndSmallTailKeep64KiBChunksAndFinalAck() {
        val random = ByteArray(WearWebUiProtocol.CHUNK_SIZE).also { Random(42).nextBytes(it) }
        val raw = text + random + "tail".toByteArray()
        val wire = send(raw)
        with(WearWebUiProtocol) {
            val input = DataInputStream(wire.inputStream())
            assertEquals(FRAME_GZIP_CHUNK, input.readFrame().first)
            assertEquals(FRAME_CHUNK, input.readFrame().first)
            assertEquals(FRAME_CHUNK, input.readFrame().first)
            assertEquals(0, input.readFrame().second.size)
        }
        assertArrayEquals(raw, decode(wire))
    }

    @Test
    fun compressionSavingsMustReachRoundedTenPercent() {
        var accepted = 0
        var bypassed = 0
        for (repeated in 40..240) {
            val raw = ByteArray(1024).also { Random(7).nextBytes(it) }
            raw.fill(65, 0, repeated)
            val compressed = gzip(raw)
            val expected = raw.size - compressed.size >= maxOf(64, (raw.size + 9) / 10)
            val frame = WearWebUiProtocol.encodeFileChunk(raw, true, timing())
            assertEquals(expected, frame.first == WearWebUiProtocol.FRAME_GZIP_CHUNK)
            if (expected) accepted++
            if (!expected) bypassed++
        }
        assertTrue(accepted > 0)
        assertTrue(bypassed > 0)
    }

    @Test
    fun smallFilesAndNonTextExtensionsBypassCompression() {
        for (extension in listOf("js.gz", "svgz", "png", "jpg", "webp", "woff2", "zip", "wasm", "bin")) {
            val request = request().put("arg", "$path.$extension")
            with(WearWebUiProtocol) {
                val frame = DataInputStream(send(text, request).inputStream()).readFrame()
                assertEquals(FRAME_CHUNK, frame.first)
                assertArrayEquals(text, frame.second)
            }
        }
        for (size in listOf(1, 64, 1023)) {
            val raw = ByteArray(size) { 65 }
            with(WearWebUiProtocol) {
                assertEquals(FRAME_CHUNK, DataInputStream(send(raw).inputStream()).readFrame().first)
            }
            assertArrayEquals(raw, decode(send(raw)))
        }
    }

    @Test
    fun whitelistIsCaseInsensitiveAnd1024BytesCanCompress() {
        for (extension in listOf("HTML", "htm", "css", "js", "mjs", "json", "svg", "txt", "xml", "map", "csv", "md")) {
            val wire = send(ByteArray(1024) { 65 }, request().put("arg", "$path.$extension"))
            with(WearWebUiProtocol) { assertEquals(FRAME_GZIP_CHUNK, DataInputStream(wire.inputStream()).readFrame().first) }
        }
    }

    @Test
    fun emptyFileIsOnlyRawTerminatorAndAcknowledgedOnce() {
        assertEquals(5, send(ByteArray(0)).size)
        assertArrayEquals(ByteArray(0), decode(send(ByteArray(0))))
    }

    @Test
    fun gzipCrcDamageIsRejected() {
        val damaged = gzip(text)
        damaged[damaged.size - 8] = (damaged[damaged.size - 8].toInt() xor 1).toByte()
        badGzip(damaged)
    }

    @Test
    fun gzipTruncatedHeaderDeflateAndTrailerAreRejected() {
        val valid = gzip(text)
        for (length in listOf(0, 1, 9, valid.size / 2, valid.size - 1, valid.size - 8)) badGzip(valid.copyOf(length))
    }

    @Test
    fun gzipInvalidFormatTrailingGarbageAndSizeAreRejected() {
        badGzip(byteArrayOf(1, 2, 3))
        badGzip(gzip(text) + byteArrayOf(7))
        badGzip(gzip(text).also { it[it.size - 4] = (it[it.size - 4].toInt() xor 1).toByte() })
        badGzip(gzip(ByteArray(0)))
        badGzip(gzip(ByteArray(WearWebUiProtocol.CHUNK_SIZE + 1)))
        badGzip(gzip(text) + gzip(text))
    }

    @Test
    fun gzipExactOutputLimitIsAccepted() {
        assertArrayEquals(text, decode(frames(WearWebUiProtocol.FRAME_GZIP_CHUNK to gzip(text), WearWebUiProtocol.FRAME_CHUNK to ByteArray(0))))
    }

    @Test
    fun oversizedGzipInputIsRejectedBeforeReadingPayload() {
        val bytes = ByteArrayOutputStream()
        DataOutputStream(bytes).apply {
            writeByte(WearWebUiProtocol.FRAME_GZIP_CHUNK.toInt())
            writeInt(WearWebUiProtocol.CHUNK_SIZE + 1)
        }
        assertThrows(IllegalArgumentException::class.java) {
            with(WearWebUiProtocol) { DataInputStream(bytes.toByteArray().inputStream()).readFileChunk(timing()) }
        }
    }

    @Test
    fun missingTerminatorAndUnexpectedFrameAreErrorsAndRelease() {
        for (remaining in listOf(ByteArray(0), frames(WearWebUiProtocol.FRAME_ERROR to ByteArray(0)), byteArrayOf(5, 0))) {
            val semaphore = Semaphore(0)
            var ack = 0
            val input = DataInputStream(remaining.inputStream())
            val stream = RemoteFileInputStream(byteArrayOf(9), { with(WearWebUiProtocol) { input.readFileChunk(timing()) } }, { ack++ }, timing()) { semaphore.release() }
            assertEquals(9, stream.read())
            assertThrows(IOException::class.java) { stream.read() }
            stream.close()
            assertEquals(0, ack)
            assertEquals(1, semaphore.availablePermits())
            assertEquals(-1, stream.read())
        }
    }

    @Test
    fun malformedLaterGzipClosesAndReleasesWithoutAck() {
        val input = DataInputStream(frames(WearWebUiProtocol.FRAME_GZIP_CHUNK to byteArrayOf(0)).inputStream())
        var released = 0
        val stream = RemoteFileInputStream(byteArrayOf(1), { with(WearWebUiProtocol) { input.readFileChunk(timing()) } }, { throw AssertionError("No ACK on corruption") }, timing()) { released++ }
        assertEquals(1, stream.read())
        assertThrows(IOException::class.java) { stream.read() }
        assertEquals(1, released)
        assertEquals(0, stream.available())
    }

    @Test
    fun explicitCloseAndCancellationReleaseExactlyOnce() {
        var released = 0
        val stream = RemoteFileInputStream(byteArrayOf(1), { throw CancellationException("fixture cancellation") }, { throw AssertionError("No ACK") }, timing()) { released++ }
        assertEquals(1, stream.read())
        assertThrows(CancellationException::class.java) { stream.read() }
        stream.close()
        assertEquals(1, released)
        val unread = RemoteFileInputStream(byteArrayOf(1), { throw AssertionError("No read after close") }, {}, timing()) { released++ }
        unread.close()
        unread.close()
        assertEquals(-1, unread.read())
        assertEquals(2, released)
    }

    @Test(timeout = 5000)
    fun concurrentCloseDiscardsChunkFromAnInFlightReadAndReleasesOnce() {
        val entered = CountDownLatch(1)
        val resume = CountDownLatch(1)
        val released = AtomicInteger()
        val answer = AtomicInteger(-99)
        val stream = RemoteFileInputStream(byteArrayOf(1), {
            entered.countDown()
            resume.await()
            byteArrayOf(2)
        }, { throw AssertionError("No ACK after close") }, timing()) {
            released.incrementAndGet()
            resume.countDown()
        }
        assertEquals(1, stream.read())
        val reader = thread(isDaemon = true) { answer.set(stream.read()) }
        entered.await()
        stream.close()
        reader.join()
        assertEquals(-1, answer.get())
        assertEquals(1, released.get())
    }

    @Test
    fun finalAckFailureStillClosesAndReleases() {
        var released = 0
        val stream = RemoteFileInputStream(ByteArray(0), { throw AssertionError("No read") }, { throw IOException("fixture ACK failure") }, timing()) { released++ }
        assertThrows(IOException::class.java) { stream.read() }
        stream.close()
        assertEquals(1, released)
    }

    @Test
    fun rpcExecAndSpawnFramesRetainOriginalPayloadAndLargerLimit() = runBlocking {
        val result = WebUiCommandResult(7, "stdout", "stderr")
        with(WearWebUiProtocol) {
            assertEquals(result, commandResult(result.toJson()))
            val large = ByteArray(CHUNK_SIZE + 1) { 7 }
            val input = DataInputStream(frames(FRAME_OK to large).inputStream())
            assertArrayEquals(large, input.readFrame().second)
        }
        val events = mutableListOf<Pair<Byte, ByteArray>>()
        var closed = 0
        val process = object : WebUiProcess {
            override fun start(onStdout: (String) -> Unit, onStderr: (String) -> Unit, onComplete: (WebUiCommandResult) -> Unit) {
                onStdout("stdout")
                onStderr("stderr")
                onComplete(result)
            }
            override fun close() {
                closed++
            }
        }
        streamWebUiProcess(process) { type, payload -> events.add(type to payload) }
        assertEquals(listOf(WearWebUiProtocol.FRAME_STDOUT, WearWebUiProtocol.FRAME_STDERR, WearWebUiProtocol.FRAME_EXIT), events.map { it.first })
        assertEquals("stdout", events[0].second.decodeToString())
        assertEquals("stderr", events[1].second.decodeToString())
        assertEquals(result, WearWebUiProtocol.commandResult(events[2].second.decodeToString()))
        assertEquals(1, closed)
    }

    @Test
    fun summaryContainsCountsStagesAndOnlyOneOutcome() {
        val summaries = mutableListOf<String>()
        val timing = FileTransferTiming("fixture", summaries::add)
        timing.acquired()
        timing.connected()
        timing.chunk(WearWebUiProtocol.FRAME_GZIP_CHUNK, 1024, 64)
        timing.chunk(WearWebUiProtocol.FRAME_CHUNK, 0, 0)
        timing.finish("complete")
        timing.finish("closed")
        assertEquals(1, summaries.size)
        val summary = summaries.single()
        for (value in listOf("queue_ms=", "connect_auth_ms=", "first_frame_ms=", "transfer_ms=", "raw_bytes=1024", "wire_bytes=74", "gzip_chunks=1", "codec_us=")) assertTrue(summary.contains(value))
        assertFalse(summary.contains(path))
        assertFalse(summary.contains("fixture-token"))
    }

    @Test
    fun repositoryAssetByteAndCpuMeasurement() {
        // Real asset, injected locally rather than a Bluetooth module payload. Not a radio speed test.
        val asset = java.io.File("src/main/assets/webview/download.js").readBytes()
        val bean = ManagementFactory.getThreadMXBean()
        val iterations = 200
        repeat(20) { decodeWithoutAssertions(send(asset)) }
        val started = bean.currentThreadCpuTime
        var wireBytes = 0
        repeat(iterations) { wireBytes = send(asset).size }
        val encodeCpu = bean.currentThreadCpuTime - started
        val wire = send(asset)
        val decodeStarted = bean.currentThreadCpuTime
        repeat(iterations) { assertArrayEquals(asset, decodeWithoutAssertions(wire)) }
        val decodeCpu = bean.currentThreadCpuTime - decodeStarted
        println("ASSET_BENCH source=common/src/main/assets/webview/download.js raw_bytes=${asset.size} framed_raw_bytes=${asset.size + 10} framed_gzip_bytes=$wireBytes iterations=$iterations encode_cpu_ns=$encodeCpu decode_cpu_ns=$decodeCpu")
        assertTrue(wireBytes < asset.size)
    }

    private fun decodeWithoutAssertions(bytes: ByteArray): ByteArray {
        val input = DataInputStream(bytes.inputStream())
        val output = ByteArrayOutputStream()
        with(WearWebUiProtocol) {
            while (true) {
                val chunk = input.readFileChunk(timing())
                if (chunk.isEmpty()) return output.toByteArray()
                output.write(chunk)
            }
        }
    }

    private class FileBackend(private val bytes: ByteArray) : WebUiBackend {
        override fun openFile(path: String): InputStream = bytes.inputStream()
        override fun execute(command: String): WebUiCommandResult = throw AssertionError("Not a file operation")
        override fun spawn(command: String): WebUiProcess = throw AssertionError("Not a file operation")
        override fun listModules(): String = throw AssertionError("Not a file operation")
        override fun listPackages(type: String): String = throw AssertionError("Not a file operation")
        override fun getPackagesInfo(packageNamesJson: String): String = throw AssertionError("Not a file operation")
        override fun iconPng(packageName: String, size: Int): ByteArray = throw AssertionError("Not a file operation")
    }
}
