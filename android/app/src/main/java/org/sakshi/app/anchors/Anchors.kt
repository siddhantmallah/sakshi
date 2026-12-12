package org.sakshi.app.anchors

import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

/**
 * Public anchors (SPEC 6.1, 6.2). Choice for this prototype:
 *
 * - Anchor-in ("not before"): the drand quicknet beacon (League of Entropy),
 *   one unpredictable value every 3 s. The beacon value is the round's
 *   32-byte `randomness`. Its time follows from the round number. A verifier
 *   checks the value against drand itself.
 * - Anchor-out ("not after"): OpenTimestamps calendars. The 32-byte chain
 *   head is submitted as a digest; calendars aggregate digests into a
 *   Bitcoin transaction, usually within hours. Until then the receipt is
 *   "pending" and gives no time. The time is the Bitcoin block header time,
 *   which consensus allows to differ from real time by up to about two hours.
 *
 * Neither service needs an account, and nothing here is a Sakshi server.
 * Both see the requester's IP address; the submitted head reveals nothing.
 */
object Anchors {
    const val DRAND_CHAIN = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"
    const val DRAND_GENESIS = 1692803367L
    const val DRAND_PERIOD = 3L
    private const val DRAND = "https://api.drand.sh/$DRAND_CHAIN"
    val CALENDARS = listOf(
        "https://a.pool.opentimestamps.org",
        "https://b.pool.opentimestamps.org",
    )
    private const val BLOCKS = "https://blockstream.info/api"

    data class DrandRound(val round: Long, val randomness: ByteArray, val signature: String) {
        val unixSecs get() = roundTime(round)
        fun hint(): String = JSONObject()
            .put("source", "drand").put("chain", DRAND_CHAIN).put("round", round)
            .put("signature", signature).toString()
    }

    fun roundTime(round: Long) = DRAND_GENESIS + (round - 1) * DRAND_PERIOD

    private fun http(url: String, body: ByteArray? = null, accept: String? = null): Pair<Int, ByteArray> {
        val c = URL(url).openConnection() as HttpURLConnection
        c.connectTimeout = 10_000
        c.readTimeout = 15_000
        c.setRequestProperty("User-Agent", "sakshi-prototype")
        if (accept != null) c.setRequestProperty("Accept", accept)
        if (body != null) {
            c.requestMethod = "POST"
            c.doOutput = true
            c.setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
            c.outputStream.use { it.write(body) }
        }
        val code = c.responseCode
        val bytes = (if (code in 200..299) c.inputStream else c.errorStream)?.use { it.readBytes() } ?: ByteArray(0)
        c.disconnect()
        return code to bytes
    }

    private fun getJson(url: String): JSONObject {
        val (code, b) = http(url)
        require(code == 200) { "$url -> HTTP $code" }
        return JSONObject(String(b))
    }

    fun fetchLatest(): DrandRound = parse(getJson("$DRAND/public/latest"))

    fun fetchRound(round: Long): DrandRound = parse(getJson("$DRAND/public/$round"))

    private fun parse(o: JSONObject) = DrandRound(
        o.getLong("round"), hex(o.getString("randomness")), o.getString("signature")
    )

    /** Verifier side: returns the beacon's time if drand confirms the value. */
    fun verifyBeacon(beacon: ByteArray, hint: String?): Long? {
        val round = hint?.let { runCatching { JSONObject(it).getLong("round") }.getOrNull() } ?: return null
        val r = fetchRound(round)
        return if (r.randomness.contentEquals(beacon)) r.unixSecs else null
    }

    // ---------- OpenTimestamps ----------

    /** Submit a 32-byte digest; returns the hint JSON with every receipt. */
    fun otsSubmit(digest: ByteArray, nowSecs: Long): String {
        val arr = JSONArray()
        val errors = JSONArray()
        for (cal in CALENDARS) {
            try {
                val (code, b) = http("$cal/digest", digest, "application/vnd.opentimestamps.v1")
                if (code == 200) arr.put(JSONObject().put("url", cal).put("receipt", hex(b)))
                else errors.put("$cal: HTTP $code")
            } catch (e: Exception) {
                errors.put("$cal: ${e.message}")
            }
        }
        require(arr.length() > 0) { "no calendar accepted the digest: $errors" }
        return JSONObject().put("source", "opentimestamps").put("digest", hex(digest))
            .put("submitted_unix", nowSecs).put("calendars", arr).toString()
    }

    sealed class Leaf {
        data class Pending(val uri: String, val commitment: ByteArray) : Leaf()
        data class Bitcoin(val height: Long, val msg: ByteArray) : Leaf()
        data class Other(val tag: String) : Leaf()
    }

    private class R(val b: ByteArray) {
        var i = 0
        fun u8(): Int = b[i++].toInt() and 0xff
        fun bytes(n: Int): ByteArray = b.copyOfRange(i, i + n).also { i += n }
        fun varuint(): Long {
            var v = 0L; var shift = 0
            while (true) {
                val x = u8()
                v = v or ((x and 0x7f).toLong() shl shift)
                if (x and 0x80 == 0) return v
                shift += 7
            }
        }
        fun varbytes(): ByteArray = bytes(varuint().toInt())
    }

    private val PENDING = hex("83dfe30d2ef90c8e")
    private val BITCOIN = hex("0588960d73d71901")

    /** Walk an OpenTimestamps timestamp tree from `msg`, collecting leaves. */
    fun leaves(serialized: ByteArray, msg: ByteArray): List<Leaf> {
        val out = mutableListOf<Leaf>()
        walk(R(serialized), msg, out)
        return out
    }

    private fun walk(r: R, msg: ByteArray, out: MutableList<Leaf>) {
        fun one(tag: Int) {
            if (tag == 0x00) {
                val t = r.bytes(8)
                val payload = R(r.varbytes())
                out += when {
                    t.contentEquals(PENDING) -> Leaf.Pending(String(payload.varbytes()), msg)
                    t.contentEquals(BITCOIN) -> Leaf.Bitcoin(payload.varuint(), msg)
                    else -> Leaf.Other(hex(t))
                }
            } else {
                walk(r, op(tag, msg, r), out)
            }
        }
        var tag = r.u8()
        while (tag == 0xff) {
            one(r.u8())
            tag = r.u8()
        }
        one(tag)
    }

    private fun op(tag: Int, msg: ByteArray, r: R): ByteArray = when (tag) {
        0xf0 -> msg + r.varbytes()
        0xf1 -> r.varbytes() + msg
        0x08 -> MessageDigest.getInstance("SHA-256").digest(msg)
        0x02 -> MessageDigest.getInstance("SHA-1").digest(msg)
        0xf2 -> msg.reversedArray()
        0xf3 -> hexStr(msg).toByteArray()
        else -> throw IllegalArgumentException("unsupported OpenTimestamps op 0x%02x".format(tag))
    }

    /** Result of resolving an anchor-out hint. */
    data class OtsResult(val unixSecs: Long?, val detail: String)

    /**
     * Verifier side: upgrade each pending receipt at its calendar, then check
     * each Bitcoin attestation against the block's merkle root.
     */
    fun verifyPublished(head: ByteArray, hint: String?): OtsResult {
        if (hint == null) return OtsResult(null, "no OpenTimestamps receipt in the proof")
        val o = JSONObject(hint)
        if (!hex(o.getString("digest")).contentEquals(head)) return OtsResult(null, "receipt is for another digest")
        val cals = o.getJSONArray("calendars")
        var best: Long? = null
        val notes = mutableListOf<String>()
        for (k in 0 until cals.length()) {
            val receipt = hex(cals.getJSONObject(k).getString("receipt"))
            for (leaf in leaves(receipt, head)) {
                when (leaf) {
                    is Leaf.Bitcoin -> blockTime(leaf)?.let { best = minOf(best ?: it, it) }
                    is Leaf.Pending -> {
                        val (code, b) = http("${leaf.uri}/timestamp/${hexStr(leaf.commitment)}",
                            accept = "application/vnd.opentimestamps.v1")
                        if (code != 200) { notes += "${leaf.uri}: pending (HTTP $code)"; continue }
                        for (l2 in leaves(b, leaf.commitment)) {
                            if (l2 is Leaf.Bitcoin) {
                                val t = blockTime(l2)
                                if (t != null) { best = minOf(best ?: t, t); notes += "${leaf.uri}: Bitcoin block ${l2.height}" }
                                else notes += "${leaf.uri}: block ${l2.height} did not match"
                            }
                        }
                    }
                    is Leaf.Other -> notes += "unknown attestation ${leaf.tag}"
                }
            }
        }
        return OtsResult(best, notes.joinToString("; ").ifEmpty { "no attestation" })
    }

    private fun blockTime(b: Leaf.Bitcoin): Long? {
        val (c1, hash) = http("$BLOCKS/block-height/${b.height}")
        if (c1 != 200) return null
        val blk = getJson("$BLOCKS/block/${String(hash).trim()}")
        val root = hex(blk.getString("merkle_root")).reversedArray()
        return if (root.contentEquals(b.msg)) blk.getLong("timestamp") else null
    }

    fun hex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
    fun hex(b: ByteArray): String = hexStr(b)
    private fun hexStr(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }
}
