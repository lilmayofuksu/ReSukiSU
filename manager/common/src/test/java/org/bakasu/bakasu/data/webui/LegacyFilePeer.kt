package org.bakasu.bakasu.data.webui

import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.InputStream
import org.bakasu.bakasu.domain.model.WebUiCommandResult
import org.json.JSONObject

// Frozen from 231e9084 WearWebUiBridge.kt: frame codec and post-auth file branch.
// Only names and the socket deadline wrapper are adapted for in-memory streams.
internal object LegacyFileProtocol {
    const val CLAIM_PATH = "/resukisu/webui/claim"
    const val SPAWN_PATH = "/resukisu/webui/spawn"
    const val RPC_PATH = "/resukisu/webui/rpc"
    const val CLOSED_PATH = "/resukisu/webui/closed"

    const val FRAME_OK: Byte = 0
    const val FRAME_ERROR: Byte = 1
    const val FRAME_STDOUT: Byte = 2
    const val FRAME_STDERR: Byte = 3
    const val FRAME_EXIT: Byte = 4

    /** One part of a file read; a zero-length chunk ends the stream. */
    const val FRAME_CHUNK: Byte = 5

    /** Keeps every frame small enough for a watch heap. */
    const val CHUNK_SIZE = 64 * 1024

    fun DataOutputStream.writeFrame(type: Byte, payload: ByteArray) {
        require(payload.size <= MAX_FRAME_SIZE) { "Frame too large" }
        writeByte(type.toInt())
        writeInt(payload.size)
        write(payload)
        flush()
    }

    private const val MAX_FRAME_SIZE = 8 * 1024 * 1024

    fun DataInputStream.readFrame(): Pair<Byte, ByteArray> {
        val type = readByte()
        val size = readInt()
        require(size in 0..MAX_FRAME_SIZE) { "Invalid frame size" }
        val payload = ByteArray(size)
        readFully(payload)
        return type to payload
    }

    fun WebUiCommandResult.toJson(): String = JSONObject().put("code", code).put("stdout", stdout).put("stderr", stderr).toString()

    fun commandResult(json: String): WebUiCommandResult = JSONObject(json).let {
        WebUiCommandResult(it.getInt("code"), it.optString("stdout"), it.optString("stderr"))
    }
}

internal fun legacyServeFile(input: DataInputStream, output: DataOutputStream, backend: WebUiBackend) {
    with(LegacyFileProtocol) {
        val request = JSONObject(input.readFrame().second.decodeToString())
        val moduleId = "fixture"
        val arg = request.optString("arg")
        val webRoot = File("/data/adb/modules/$moduleId/webroot")
        val file = File(arg).normalize()
        val stream = if (file.path.startsWith(webRoot.path + "/")) backend.openFile(file.path) else null
        if (stream == null) {
            output.writeFrame(FRAME_ERROR, ByteArray(0))
        } else {
            stream.use { source ->
                val buffer = ByteArray(CHUNK_SIZE)
                while (true) {
                    val read = source.read(buffer)
                    if (read < 0) break
                    output.writeFrame(FRAME_CHUNK, buffer.copyOf(read))
                }
            }
            output.writeFrame(FRAME_CHUNK, ByteArray(0))
            // Wait for the phone to consume the last chunk; closing RFCOMM can discard queued bytes.
            check(input.readBoolean())
        }
    }
}
