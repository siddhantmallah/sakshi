package org.sakshi.app.ble

import java.io.ByteArrayOutputStream
import java.util.UUID

/** Constants and framing of docs/ble-binding.md. */
object Binding {
    val SERVICE: UUID = UUID.fromString("7e3a0001-5a6b-4b53-8a4b-53414b534849")
    val RX: UUID = UUID.fromString("7e3a0002-5a6b-4b53-8a4b-53414b534849")
    val TX: UUID = UUID.fromString("7e3a0003-5a6b-4b53-8a4b-53414b534849")
    val CCCD: UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")

    const val WIRE: Byte = 0x02
    const val CTRL: Byte = 0xA0.toByte()
    const val PING: Byte = 0x01
    const val PONG: Byte = 0x02
    const val PINGS_DONE: Byte = 0x03
    /** Client tells the server its negotiated ATT MTU (u16, big-endian). */
    const val MTU: Byte = 0x04
    const val ABORT: Byte = 0x10
    const val OPENING: Byte = 0x20
    /** The sender's contact card, sealed under the handshake's card key (SPEC 5.7). */
    const val CARD: Byte = 0x21
    /** The sender has nothing more to send after the handshake. */
    const val EXTRAS_DONE: Byte = 0x22
    const val MAX_MESSAGE = 4096

    fun isCtrl(m: ByteArray, kind: Byte) = m.size >= 2 && m[0] == CTRL && m[1] == kind
    fun isProtocol(m: ByteArray) = m.isNotEmpty() && m[0] == WIRE

    fun ctrl(kind: Byte, body: ByteArray = ByteArray(0)) = byteArrayOf(CTRL, kind) + body

    /** Split a message into GATT values of at most `maxValue` bytes. */
    fun fragments(msg: ByteArray, maxValue: Int): List<ByteArray> {
        val chunk = (maxValue - 1).coerceAtLeast(1)
        val parts = if (msg.isEmpty()) listOf(msg) else msg.toList().chunked(chunk).map { it.toByteArray() }
        return parts.mapIndexed { i, p ->
            val fin = if (i == parts.lastIndex) 0x80 else 0
            byteArrayOf((fin or (i and 0x7f)).toByte()) + p
        }
    }

    /** Reassembles fragments; returns a complete message or null. */
    class Reassembler {
        private val buf = ByteArrayOutputStream()
        private var next = 0
        fun push(value: ByteArray): ByteArray? {
            require(value.isNotEmpty()) { "empty fragment" }
            val h = value[0].toInt() and 0xff
            require((h and 0x7f) == next) { "fragment out of order" }
            buf.write(value, 1, value.size - 1)
            require(buf.size() <= MAX_MESSAGE) { "message too long" }
            if (h and 0x80 != 0) {
                next = 0
                return buf.toByteArray().also { buf.reset() }
            }
            next = (next + 1) and 0x7f
            return null
        }
    }
}

/** Byte counts for the evaluation (docs/ble-binding.md, last section). */
data class AirStats(
    var protoSent: Int = 0, var protoRecv: Int = 0,
    var gattSent: Int = 0, var gattRecv: Int = 0,
    var valuesSent: Int = 0, var valuesRecv: Int = 0,
)

/** A step that may fail without affecting the result (e.g. optional extras, cleanup). */
inline fun bestEffort(block: () -> Unit) {
    try {
        block()
    } catch (_: Exception) {
    }
}
