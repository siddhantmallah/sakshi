package org.sakshi.app.data

import android.content.Context
import android.util.Log
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import org.json.JSONObject
import uniffi.sakshi_ffi.SakshiDevice
import uniffi.sakshi_ffi.unranged
import java.io.File

/** A contact card (SPEC 5.7): self-asserted, local only, never in a proof. */
data class Card(val name: String, val org: String, val contact: String) {
    fun title() = name.ifBlank { org }.ifBlank { contact }
}

/** Local-only metadata about one encounter; never part of a signed record. */
data class EncounterMeta(
    val index: Long,
    val unixMs: Long,
    val rangingLabel: String, // "hint" or "secure"
    val method: String,       // e.g. "BLE GATT round trip"
    val hintRttUs: Long?,     // BLE round trip, microseconds (hint only)
    val distanceM: Double?,   // from secure ranging, if any
)

/**
 * All app state lives on the device. There is no server. The Rust state is
 * wrapped by [SecureStore]; settings and metadata are plain files in the
 * app's private storage.
 */
class Repo(private val ctx: Context) {
    private val dir = ctx.filesDir
    private val stateFile = File(dir, "state.bin.enc")
    private val prefs = ctx.getSharedPreferences("sakshi", Context.MODE_PRIVATE)
    private val metaFile = File(dir, "encounters.jsonl")
    private val openingsDir = File(dir, "openings").apply { mkdirs() }
    /** My card, the cards people gave me and requests I sent, encrypted. */
    private val cardsFile = File(dir, "cards.json.enc")

    private val _device = MutableStateFlow<SakshiDevice?>(null)
    val device: StateFlow<SakshiDevice?> = _device

    /** Bumped on every change so the UI can refresh lists. */
    val version = MutableStateFlow(0)

    init {
        if (stateFile.exists()) {
            val t0 = System.nanoTime()
            _device.value = SakshiDevice.load(SecureStore.decrypt(stateFile.readBytes()))
            Log.i("SakshiStore", "load in ${(System.nanoTime() - t0) / 1_000_000} ms")
            applySettings()
        }
    }

    fun createIdentity(hybrid: Boolean) {
        val d = SakshiDevice.create(hybrid)
        _device.value = d
        applySettings()
        save()
    }

    @Synchronized
    fun save() {
        val d = _device.value ?: return
        val t0 = System.nanoTime()
        val plain = d.save()
        val tmp = File(dir, "state.bin.enc.tmp")
        tmp.writeBytes(SecureStore.encrypt(plain))
        tmp.renameTo(stateFile)
        Log.i("SakshiStore", "save ${plain.size} bytes in ${(System.nanoTime() - t0) / 1_000_000} ms")
        version.value++
    }

    // ---- settings ----

    /** SPEC 5.4: devices refuse UNRANGED by default. */
    var acceptUnranged: Boolean
        get() = prefs.getBoolean("accept_unranged", false)
        set(v) { prefs.edit().putBoolean("accept_unranged", v).apply(); applySettings(); save() }

    var hybrid: Boolean
        get() = _device.value?.isHybrid() ?: false
        set(v) { _device.value?.setHybrid(v); save() }

    /** Send my opening to the peer after a handshake (names me as their witness). */
    var shareOpening: Boolean
        get() = prefs.getBoolean("share_opening", false)
        set(v) { prefs.edit().putBoolean("share_opening", v).apply(); version.value++ }

    var bleRounds: Int
        get() = prefs.getInt("ble_rounds", 5)
        set(v) { prefs.edit().putInt("ble_rounds", v).apply() }

    private fun applySettings() {
        _device.value?.setMaxRttNs(if (acceptUnranged) unranged() else 100uL)
    }

    // ---- encounter metadata and witness openings ----

    @Synchronized
    fun addMeta(m: EncounterMeta) {
        val o = JSONObject()
            .put("index", m.index).put("unix_ms", m.unixMs)
            .put("label", m.rangingLabel).put("method", m.method)
            .put("hint_rtt_us", m.hintRttUs ?: JSONObject.NULL)
            .put("distance_m", m.distanceM ?: JSONObject.NULL)
        metaFile.appendText(o.toString() + "\n")
        version.value++
    }

    fun meta(): Map<Long, EncounterMeta> {
        if (!metaFile.exists()) return emptyMap()
        return metaFile.readLines().filter { it.isNotBlank() }.map {
            val o = JSONObject(it)
            EncounterMeta(
                o.getLong("index"), o.getLong("unix_ms"), o.getString("label"),
                o.getString("method"),
                if (o.isNull("hint_rtt_us")) null else o.getLong("hint_rtt_us"),
                if (o.isNull("distance_m")) null else o.getDouble("distance_m"),
            )
        }.associateBy { it.index }
    }

    fun saveWitnessOpening(index: Long, opening: ByteArray) {
        File(openingsDir, "$index.bin").writeBytes(opening)
        version.value++
    }

    fun witnessOpening(index: Long): ByteArray? =
        File(openingsDir, "$index.bin").takeIf { it.exists() }?.readBytes()

    // ---- contact cards and witness requests (SPEC 5.7, 5.8) ----

    private var cardsCache: JSONObject? = null

    @Synchronized
    private fun cards(): JSONObject {
        cardsCache?.let { return it }
        val o = if (cardsFile.exists()) JSONObject(String(SecureStore.decrypt(cardsFile.readBytes()))) else JSONObject()
        if (!o.has("peers")) o.put("peers", JSONObject())
        if (!o.has("requests")) o.put("requests", JSONObject())
        cardsCache = o
        return o
    }

    @Synchronized
    private fun saveCards() {
        val tmp = File(dir, "cards.json.enc.tmp")
        tmp.writeBytes(SecureStore.encrypt(cards().toString().toByteArray()))
        tmp.renameTo(cardsFile)
        version.value++
    }

    private fun JSONObject.toCard() = Card(optString("name"), optString("org"), optString("contact"))
    private fun Card.toJson() = JSONObject().put("name", name).put("org", org).put("contact", contact)

    var myCard: Card?
        get() = cards().optJSONObject("me")?.toCard()
        set(v) {
            synchronized(this) { if (v == null) cards().remove("me") else cards().put("me", v.toJson()) }
            saveCards()
        }

    /** Hand my card to people I meet, after each handshake. */
    var shareCard: Boolean
        get() = prefs.getBoolean("share_card", false)
        set(v) { prefs.edit().putBoolean("share_card", v).apply(); version.value++ }

    fun peerCard(index: Long): Card? = cards().getJSONObject("peers").optJSONObject(index.toString())?.toCard()

    fun savePeerCard(index: Long, c: Card) {
        synchronized(this) { cards().getJSONObject("peers").put(index.toString(), c.toJson()) }
        saveCards()
    }

    /** When I last asked the peer of `index` to be named, in unix ms. */
    fun requestedAt(index: Long): Long? =
        cards().getJSONObject("requests").optLong(index.toString(), -1).takeIf { it >= 0 }

    fun markRequested(index: Long) {
        synchronized(this) { cards().getJSONObject("requests").put(index.toString(), System.currentTimeMillis()) }
        saveCards()
    }
}
