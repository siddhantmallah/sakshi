package org.sakshi.app.anchors

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import org.sakshi.app.data.Repo
import org.sakshi.app.eval.EvalLog

/**
 * Anchor-in before meetings (drand) and anchor-out after them
 * (OpenTimestamps). Publication is debounced: one submission covers every
 * encounter before it, so a burst of meetings costs one request.
 */
class Publisher(private val repo: Repo, private val log: EvalLog) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var pending: Job? = null
    val status = MutableStateFlow("")

    private fun now() = System.currentTimeMillis() / 1000

    /** Publish the chain head [delayMs] after the last encounter. */
    fun schedule(delayMs: Long = 120_000) {
        pending?.cancel()
        pending = scope.launch {
            delay(delayMs)
            publishNow()
        }
    }

    suspend fun publishNow(): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            val d = repo.device.value ?: error("no identity")
            val head = d.chainHead()
            val t = System.nanoTime()
            val hint = Anchors.otsSubmit(head, now())
            val ms = (System.nanoTime() - t) / 1e6
            d.markPublished(head, hint)
            repo.save()
            val n = JSONObject(hint).getJSONArray("calendars").length()
            log.append("anchors_phone.csv", "ts_utc_ms,kind,ok,latency_ms,detail",
                "${System.currentTimeMillis()},ots_submit,true,${"%.0f".format(ms)},$n calendars")
            "Published chain head to $n OpenTimestamps calendar(s) in ${"%.0f".format(ms)} ms; Bitcoin confirmation usually follows within hours."
        }.onFailure {
            log.append("anchors_phone.csv", "ts_utc_ms,kind,ok,latency_ms,detail",
                "${System.currentTimeMillis()},ots_submit,false,,${it.message?.replace(",", ";")}")
        }.also { r -> status.value = r.fold({ it }, { "Publish failed: ${it.message}" }) }
    }

    suspend fun fetchBeacon(): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            val d = repo.device.value ?: error("no identity")
            val t = System.nanoTime()
            val r = Anchors.fetchLatest()
            val ms = (System.nanoTime() - t) / 1e6
            d.anchorIn(r.randomness, r.hint())
            repo.save()
            log.append("anchors_phone.csv", "ts_utc_ms,kind,ok,latency_ms,detail",
                "${System.currentTimeMillis()},drand_fetch,true,${"%.0f".format(ms)},round ${r.round} age ${now() - r.unixSecs}s")
            "Anchored drand round ${r.round} (${"%.0f".format(ms)} ms)."
        }.onFailure {
            log.append("anchors_phone.csv", "ts_utc_ms,kind,ok,latency_ms,detail",
                "${System.currentTimeMillis()},drand_fetch,false,,${it.message?.replace(",", ";")}")
        }.also { r -> status.value = r.fold({ it }, { "Beacon fetch failed: ${it.message}" }) }
    }

    /** Seconds since the newest drand anchor, or null if there is none. */
    fun beaconAgeSecs(): Long? {
        val d = repo.device.value ?: return null
        return d.anchors().filter { it.kind == "beacon" }.mapNotNull {
            runCatching { Anchors.roundTime(JSONObject(it.hint).getLong("round")) }.getOrNull()
        }.maxOrNull()?.let { now() - it }
    }

    /** Fetch a beacon if the newest is older than [maxAgeSecs]. */
    fun ensureFreshBeacon(maxAgeSecs: Long) {
        val age = beaconAgeSecs()
        if (age == null || age > maxAgeSecs) scope.launch { fetchBeacon() }
    }
}
