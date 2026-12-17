package org.sakshi.app.ble

import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothStatusCodes
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertisingSet
import android.bluetooth.le.AdvertisingSetCallback
import android.bluetooth.le.AdvertisingSetParameters
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.os.ParcelUuid
import android.os.SystemClock
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import org.sakshi.app.anchors.Publisher
import org.sakshi.app.data.Card
import org.sakshi.app.data.EncounterMeta
import org.sakshi.app.data.Repo
import org.sakshi.app.eval.EvalLog
import uniffi.sakshi_ffi.SakshiDevice
import uniffi.sakshi_ffi.epochOf
import uniffi.sakshi_ffi.unranged
import java.io.ByteArrayOutputStream
import java.security.SecureRandom
import java.util.concurrent.Executors

data class Nearby(val address: String, val token: String, val rssi: Int, val seenMs: Long)

/**
 * Runs Sakshi meetings over Bluetooth LE (docs/ble-binding.md). The
 * protocol itself is the Rust core; this class only moves bytes, measures
 * the GATT round trip (a proximity HINT) and logs what happened.
 *
 * Permissions (BLUETOOTH_SCAN/ADVERTISE/CONNECT) are requested by the UI
 * before any method here is called.
 */
@SuppressLint("MissingPermission")
class MeetController(
    private val ctx: Context,
    private val repo: Repo,
    private val log: EvalLog,
    private val publisher: Publisher,
) {
    private val bt = ctx.getSystemService(BluetoothManager::class.java)
    private val scope = CoroutineScope(SupervisorJob() + Executors.newSingleThreadExecutor().asCoroutineDispatcher())
    private val rng = SecureRandom()

    val events = MutableStateFlow<List<String>>(emptyList())
    val nearby = MutableStateFlow<Map<String, Nearby>>(emptyMap())
    val discoverable = MutableStateFlow(false)
    val scanning = MutableStateFlow(false)
    val busy = MutableStateFlow(false)
    val lastResult = MutableStateFlow<String?>(null)

    private fun note(s: String) {
        val t = java.time.LocalTime.now().withNano(0)
        events.value = (listOf("$t  $s") + events.value).take(200)
    }

    private fun nowEpoch(): ULong = epochOf((System.currentTimeMillis() / 1000).toULong())
    private fun device(): SakshiDevice = repo.device.value ?: error("no identity yet")

    // ======================= responder: advertise + GATT server =======================

    private var server: BluetoothGattServer? = null
    private var txChar: BluetoothGattCharacteristic? = null
    /** Every advertising set this controller started and has not stopped. */
    private val advCallbacks = mutableListOf<AdvertisingSetCallback>()
    private var advJob: Job? = null
    /** The device whose Hello started the current responder session. */
    @Volatile private var peer: BluetoothDevice? = null
    private var peerMtu = 23
    private val mtus = java.util.concurrent.ConcurrentHashMap<String, Int>()
    private var inbox = Channel<ByteArray>(Channel.UNLIMITED)
    private var reasm = Binding.Reassembler()
    private val preparedBuf = ByteArrayOutputStream()
    private var sentAck = Channel<Int>(Channel.CONFLATED)
    private var respJob: Job? = null
    private var stats = AirStats()

    private val serverCb = object : BluetoothGattServerCallback() {
        override fun onConnectionStateChange(d: BluetoothDevice, status: Int, newState: Int) {
            // Connections are not refused here: a phone may report several
            // links (other apps, a host's second address), and cancelling one
            // detaches this app's GATT server from it. The session is bound
            // instead to the first device that writes (see onValue).
            scope.launch {
                if (newState == BluetoothProfile.STATE_CONNECTED) {
                    note("link up")
                } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                    mtus.remove(d.address)
                    if (d == peer) {
                        inbox.close()
                        note("peer disconnected")
                    }
                }
            }
        }

        override fun onMtuChanged(d: BluetoothDevice, mtu: Int) {
            mtus[d.address] = mtu
            scope.launch { if (d == peer) peerMtu = mtu }
        }

        override fun onCharacteristicWriteRequest(
            d: BluetoothDevice, requestId: Int, c: BluetoothGattCharacteristic,
            preparedWrite: Boolean, responseNeeded: Boolean, offset: Int, value: ByteArray,
        ) {
            val ok = c.uuid == Binding.RX
            if (responseNeeded) server?.sendResponse(d, requestId, if (ok) BluetoothGatt.GATT_SUCCESS else BluetoothGatt.GATT_FAILURE, offset, value)
            if (!ok) return
            if (preparedWrite) {
                synchronized(preparedBuf) { preparedBuf.write(value) }
                return
            }
            scope.launch { onValue(d, value) }
        }

        override fun onExecuteWrite(d: BluetoothDevice, requestId: Int, execute: Boolean) {
            server?.sendResponse(d, requestId, BluetoothGatt.GATT_SUCCESS, 0, null)
            val v = synchronized(preparedBuf) { preparedBuf.toByteArray().also { preparedBuf.reset() } }
            if (execute && v.isNotEmpty()) scope.launch { onValue(d, v) }
        }

        override fun onDescriptorWriteRequest(
            d: BluetoothDevice, requestId: Int, desc: BluetoothGattDescriptor,
            preparedWrite: Boolean, responseNeeded: Boolean, offset: Int, value: ByteArray,
        ) {
            if (responseNeeded) server?.sendResponse(d, requestId, BluetoothGatt.GATT_SUCCESS, offset, value)
        }

        override fun onNotificationSent(d: BluetoothDevice, status: Int) {
            sentAck.trySend(status)
        }
    }

    /** Runs on [scope]'s single thread. Starts a session on a first write. */
    private fun onValue(d: BluetoothDevice, v: ByteArray) {
        if (peer == null) {
            if (busy.value) return note("ignored a write while busy as initiator")
            peer = d
            peerMtu = mtus[d.address] ?: 23
            inbox = Channel(Channel.UNLIMITED)
            sentAck = Channel(Channel.CONFLATED)
            reasm = Binding.Reassembler()
            stats = AirStats()
            busy.value = true
            note("peer started a handshake")
            respJob = scope.launch { respond(d) }
        } else if (d != peer) {
            return note("ignored a write from a second device during a handshake")
        }
        // The server API never reports the MTU when the client negotiated it
        // before this app's server saw the link; a write of n bytes proves
        // ATT_MTU >= n + 3. The client also declares it (control MTU).
        peerMtu = maxOf(peerMtu, minOf(v.size + 3, 517))
        stats.gattRecv += v.size
        stats.valuesRecv++
        try {
            reasm.push(v)?.let {
                if (Binding.isProtocol(it)) stats.protoRecv += it.size
                inbox.trySend(it)
            }
        } catch (e: IllegalArgumentException) {
            note("bad fragment: ${e.message}")
            inbox.close(e)
        }
    }

    /** Indicate one message to the connected client, fragment by fragment. */
    private suspend fun indicate(d: BluetoothDevice, msg: ByteArray) {
        if (Binding.isProtocol(msg)) stats.protoSent += msg.size
        // A GATT value is at most 512 bytes even when ATT_MTU - 3 is larger.
        for (frag in Binding.fragments(msg, minOf(peerMtu - 3, 512))) {
            val st = server!!.notifyCharacteristicChanged(d, txChar!!, true, frag)
            check(st == BluetoothStatusCodes.SUCCESS) { "indicate failed: $st" }
            val ack = withTimeout(5_000) { sentAck.receive() }
            check(ack == BluetoothGatt.GATT_SUCCESS) { "indication not confirmed: $ack" }
            stats.gattSent += frag.size
            stats.valuesSent++
        }
    }

    /** Next protocol message; answers the peer's PINGs on the way. */
    private suspend fun nextProtocol(d: BluetoothDevice, timeoutMs: Long = 20_000): ByteArray {
        while (true) {
            val m = withTimeout(timeoutMs) { inbox.receive() }
            when {
                Binding.isCtrl(m, Binding.PING) -> indicate(d, Binding.ctrl(Binding.PONG, m.copyOfRange(2, m.size)))
                Binding.isCtrl(m, Binding.ABORT) -> error("peer aborted: ${String(m, 2, m.size - 2)}")
                Binding.isCtrl(m, Binding.OPENING) -> pendingOpening = m.copyOfRange(2, m.size)
                Binding.isCtrl(m, Binding.MTU) && m.size == 4 ->
                    peerMtu = maxOf(peerMtu, (((m[2].toInt() and 0xff) shl 8) or (m[3].toInt() and 0xff)).coerceIn(23, 517))
                Binding.isProtocol(m) -> return m
                else -> error("unexpected message type")
            }
        }
    }

    private var pendingOpening: ByteArray? = null

    /**
     * After the record is committed, over the same connection: send my
     * opening if I agreed to be named, my sealed contact card if I chose to
     * share it, then EXTRAS_DONE; read the peer's until its EXTRAS_DONE or a
     * short timeout (older peers send no EXTRAS_DONE). Nothing here can undo
     * the record, so every failure is only logged.
     */
    private suspend fun exchangeExtras(
        dev: SakshiDevice,
        index: Long,
        early: ByteArray?,
        send: suspend (ByteArray) -> Unit,
        recv: suspend () -> ByteArray,
    ) {
        val idx = index.toULong()
        runCatching {
            if (repo.shareOpening) send(Binding.ctrl(Binding.OPENING, dev.openingForRecord(idx)))
            val mine = repo.myCard
            if (repo.shareCard && mine != null) send(Binding.ctrl(Binding.CARD, dev.sealMyCard(mine.name, mine.org, mine.contact)))
            send(Binding.ctrl(Binding.EXTRAS_DONE))
        }.onFailure { note("could not send extras: ${it.message}") }
        var opening = early
        var sealedCard: ByteArray? = null
        withTimeoutOrNull(2_500) {
            while (true) {
                val m = recv()
                when {
                    Binding.isCtrl(m, Binding.OPENING) -> opening = m.copyOfRange(2, m.size)
                    Binding.isCtrl(m, Binding.CARD) -> sealedCard = m.copyOfRange(2, m.size)
                    Binding.isCtrl(m, Binding.EXTRAS_DONE) -> break
                }
            }
        }
        opening?.let { op ->
            runCatching { dev.checkWitnessOpening(idx, op) }
                .onSuccess { repo.saveWitnessOpening(index, op); note("peer chose to be named as witness") }
                .onFailure { note("peer's opening rejected: ${it.message}") }
        }
        sealedCard?.let { sc ->
            runCatching { dev.openPeerCard(sc) }
                .onSuccess { c -> repo.savePeerCard(index, Card(c.name, c.org, c.contact)); note("received a contact card") }
                .onFailure { note("peer's card rejected: ${it.message}") }
        }
        dev.forgetLastSession()
    }

    private suspend fun respond(d: BluetoothDevice) {
        val dev = device()
        busy.value = true
        pendingOpening = null
        var stage = "hello"
        val rtts = mutableListOf<Long>()
        val tStart = SystemClock.elapsedRealtimeNanos()
        var tHello = 0L
        try {
            val m1 = nextProtocol(d, 30_000)
            tHello = SystemClock.elapsedRealtimeNanos()
            dev.beginResponder()
            indicate(d, dev.step(m1, nowEpoch(), unranged()).send!!)
            stage = "head"
            indicate(d, dev.step(nextProtocol(d), nowEpoch(), unranged()).send!!)
            stage = "ranging"
            repeat(repo.bleRounds) {
                val nonce = ByteArray(8).also(rng::nextBytes)
                val t = SystemClock.elapsedRealtimeNanos()
                indicate(d, Binding.ctrl(Binding.PING, nonce))
                val r = withTimeout(10_000) { inbox.receive() }
                check(Binding.isCtrl(r, Binding.PONG) && r.copyOfRange(2, r.size).contentEquals(nonce)) { "bad PONG" }
                rtts += (SystemClock.elapsedRealtimeNanos() - t) / 1000
            }
            indicate(d, Binding.ctrl(Binding.PINGS_DONE))
            stage = "sign"
            val m3 = nextProtocol(d)
            // BLE cannot bound distance: the record says UNRANGED (SPEC 5.4).
            val out = dev.step(m3, nowEpoch(), unranged())
            val index = out.recordIndex!!.toLong()
            indicate(d, out.send!!)
            val hsMs = (SystemClock.elapsedRealtimeNanos() - tHello) / 1e6
            repo.save()
            val hint = rtts.minOrNull()
            repo.addMeta(EncounterMeta(index, System.currentTimeMillis(), "hint", "BLE GATT round trip", hint, null))
            exchangeExtras(dev, index, pendingOpening, { indicate(d, it) }, { inbox.receive() })
            logRun("B", true, "done", "", hsMs, (SystemClock.elapsedRealtimeNanos() - tStart) / 1e6, rtts)
            lastResult.value = "Encounter #$index recorded. BLE round trip ${hint?.let { "%.1f ms".format(it / 1000.0) } ?: "n/a"} (hint, not a distance bound)."
            note("handshake done as responder, record #$index")
            publisher.schedule()
        } catch (e: Throwable) {
            dev.abort()
            val reason = e.message ?: e.javaClass.simpleName
            bestEffort { if (peer == d) indicate(d, Binding.ctrl(Binding.ABORT, reason.toByteArray())) }
            val hsMs = if (tHello == 0L) 0.0 else (SystemClock.elapsedRealtimeNanos() - tHello) / 1e6
            logRun("B", false, stage, reason, hsMs, (SystemClock.elapsedRealtimeNanos() - tStart) / 1e6, rtts)
            lastResult.value = "Handshake failed at $stage: $reason"
            note("responder failed at $stage: $reason")
        } finally {
            // Release the session; the initiator closes the link itself.
            if (peer == d) peer = null
            busy.value = false
        }
    }

    private fun logRun(role: String, ok: Boolean, stage: String, reason: String, hsMs: Double, totalMs: Double, rtts: List<Long>) {
        val sorted = rtts.sorted()
        log.append(
            "handshakes_phone.csv",
            "ts_utc_ms,role,ok,fail_stage,reason,handshake_ms,total_ms,mtu,proto_sent,proto_recv,gatt_sent,gatt_recv,values_sent,values_recv,hybrid,rtt_min_us,rtt_median_us,rtts_us",
            listOf(
                System.currentTimeMillis(), role, ok, stage, reason.replace(",", ";"),
                "%.1f".format(hsMs), "%.1f".format(totalMs), peerMtu,
                stats.protoSent, stats.protoRecv, stats.gattSent, stats.gattRecv,
                stats.valuesSent, stats.valuesRecv, repo.hybrid,
                sorted.firstOrNull() ?: "", sorted.getOrNull(sorted.size / 2) ?: "",
                sorted.joinToString(";"),
            ).joinToString(","),
        )
    }

    fun startDiscoverable() {
        if (discoverable.value) return
        val s = bt.openGattServer(ctx, serverCb)
        val svc = BluetoothGattService(Binding.SERVICE, BluetoothGattService.SERVICE_TYPE_PRIMARY)
        val rx = BluetoothGattCharacteristic(
            Binding.RX, BluetoothGattCharacteristic.PROPERTY_WRITE, BluetoothGattCharacteristic.PERMISSION_WRITE
        )
        val tx = BluetoothGattCharacteristic(
            Binding.TX, BluetoothGattCharacteristic.PROPERTY_INDICATE, BluetoothGattCharacteristic.PERMISSION_READ
        )
        tx.addDescriptor(BluetoothGattDescriptor(Binding.CCCD, BluetoothGattDescriptor.PERMISSION_READ or BluetoothGattDescriptor.PERMISSION_WRITE))
        svc.addCharacteristic(rx)
        svc.addCharacteristic(tx)
        s.addService(svc)
        server = s
        txChar = tx
        discoverable.value = true
        advJob = scope.launch {
            // A fresh token every epoch; restart advertising with it. Never
            // while a peer is connected: Android (GATT server isolation) ties
            // the server to the advertising set the peer connected through,
            // and stopping that set detaches the server from the live
            // connection, so the peer's next write fails with "invalid
            // handle" (seen on the SM-S948B, Android 17).
            while (isActive) {
                while (peer != null && isActive) delay(200)
                advertise()
                val ms = 60_000 - System.currentTimeMillis() % 60_000
                delay(ms + 50)
            }
        }
        note("discoverable: advertising and accepting handshakes")
    }

    @Synchronized
    private fun stopAllAdvertising() {
        val adv = bt.adapter.bluetoothLeAdvertiser ?: return
        // Android tracks advertising sets by callback object: one callback per
        // set, and stop every earlier set before starting the next, so an old
        // token never stays on the air (found on the SM-S948B: 4 sets at once).
        advCallbacks.forEach { bestEffort { adv.stopAdvertisingSet(it) } }
        advCallbacks.clear()
    }

    @Synchronized
    private fun advertise() {
        val adv = bt.adapter.bluetoothLeAdvertiser ?: return note("no LE advertiser")
        stopAllAdvertising()
        val token = ByteArray(8).also(rng::nextBytes)
        val params = AdvertisingSetParameters.Builder()
            .setLegacyMode(true).setConnectable(true).setScannable(true)
            .setInterval(AdvertisingSetParameters.INTERVAL_LOW)
            .setTxPowerLevel(AdvertisingSetParameters.TX_POWER_HIGH)
            .build()
        val data = AdvertiseData.Builder().setIncludeDeviceName(false).setIncludeTxPowerLevel(false)
            .addServiceUuid(ParcelUuid(Binding.SERVICE)).build()
        val resp = AdvertiseData.Builder().setIncludeDeviceName(false)
            .addServiceData(ParcelUuid(Binding.SERVICE), token).build()
        val cb = object : AdvertisingSetCallback() {
            override fun onAdvertisingSetStarted(set: AdvertisingSet?, txPower: Int, status: Int) {
                if (status != ADVERTISE_SUCCESS) note("advertising failed: $status")
            }
        }
        advCallbacks += cb
        adv.startAdvertisingSet(params, data, resp, null, null, cb)
    }

    fun stopDiscoverable() {
        advJob?.cancel()
        stopAllAdvertising()
        peer?.let { server?.cancelConnection(it) }
        server?.close()
        server = null
        discoverable.value = false
        note("not discoverable")
    }

    // ======================= scanning =======================

    private val scanCb = object : ScanCallback() {
        override fun onScanResult(callbackType: Int, r: ScanResult) {
            val token = r.scanRecord?.getServiceData(ParcelUuid(Binding.SERVICE))?.joinToString("") { "%02x".format(it) } ?: ""
            val n = Nearby(r.device.address, token, r.rssi, System.currentTimeMillis())
            nearby.value = (nearby.value + (n.address to n)).filterValues { System.currentTimeMillis() - it.seenMs < 30_000 }
        }

        override fun onScanFailed(errorCode: Int) {
            note("scan failed: $errorCode")
            scanning.value = false
        }
    }

    fun startScan() {
        val s = bt.adapter.bluetoothLeScanner ?: return note("no LE scanner")
        val filter = ScanFilter.Builder().setServiceUuid(ParcelUuid(Binding.SERVICE)).build()
        val settings = ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build()
        s.startScan(listOf(filter), settings, scanCb)
        scanning.value = true
        note("scanning for Sakshi devices")
    }

    fun stopScan() {
        bt.adapter.bluetoothLeScanner?.stopScan(scanCb)
        scanning.value = false
    }

    // ======================= initiator: GATT client =======================

    fun meet(address: String) {
        if (busy.value) return note("busy")
        scope.launch { initiate(address) }
    }

    private suspend fun initiate(address: String) {
        val dev = device()
        busy.value = true
        val st = AirStats()
        val inbox = Channel<ByteArray>(Channel.UNLIMITED)
        val re = Binding.Reassembler()
        val connected = CompletableDeferred<Boolean>()
        val mtuDone = CompletableDeferred<Int>()
        val discovered = CompletableDeferred<Boolean>()
        val descDone = CompletableDeferred<Int>()
        var writeDone = CompletableDeferred<Int>()
        val cb = object : BluetoothGattCallback() {
            override fun onConnectionStateChange(g: BluetoothGatt, status: Int, newState: Int) {
                if (newState == BluetoothProfile.STATE_CONNECTED) connected.complete(true)
                else { connected.complete(false); inbox.close() }
            }
            override fun onMtuChanged(g: BluetoothGatt, mtu: Int, status: Int) { mtuDone.complete(mtu) }
            override fun onServicesDiscovered(g: BluetoothGatt, status: Int) { discovered.complete(status == BluetoothGatt.GATT_SUCCESS) }
            override fun onDescriptorWrite(g: BluetoothGatt, d: BluetoothGattDescriptor, status: Int) { descDone.complete(status) }
            override fun onCharacteristicWrite(g: BluetoothGatt, c: BluetoothGattCharacteristic, status: Int) { writeDone.complete(status) }
            override fun onCharacteristicChanged(g: BluetoothGatt, c: BluetoothGattCharacteristic, value: ByteArray) {
                st.gattRecv += value.size; st.valuesRecv++
                runCatching { re.push(value) }.onSuccess { m ->
                    if (m != null) { if (Binding.isProtocol(m)) st.protoRecv += m.size; inbox.trySend(m) }
                }.onFailure { inbox.close(it) }
            }
        }
        var stage = "connect"
        val rtts = mutableListOf<Long>()
        val tStart = SystemClock.elapsedRealtimeNanos()
        var tHello = 0L
        var mtu = 23
        // The settings-based overload exists only from API 37; minSdk is 33.
        @Suppress("DEPRECATION")
        val gatt = bt.adapter.getRemoteDevice(address).connectGatt(ctx, false, cb, BluetoothDevice.TRANSPORT_LE)
        try {
            check(withTimeout(15_000) { connected.await() }) { "connection failed" }
            gatt.requestMtu(517)
            mtu = withTimeout(5_000) { mtuDone.await() }
            gatt.discoverServices()
            check(withTimeout(10_000) { discovered.await() }) { "service discovery failed" }
            val svc = gatt.getService(Binding.SERVICE) ?: error("not a Sakshi device")
            val rx = svc.getCharacteristic(Binding.RX)
            val tx = svc.getCharacteristic(Binding.TX)
            gatt.setCharacteristicNotification(tx, true)
            gatt.writeDescriptor(tx.getDescriptor(Binding.CCCD), BluetoothGattDescriptor.ENABLE_INDICATION_VALUE)
            check(withTimeout(5_000) { descDone.await() } == BluetoothGatt.GATT_SUCCESS) { "could not enable indications" }

            suspend fun send(msg: ByteArray) {
                if (Binding.isProtocol(msg)) st.protoSent += msg.size
                for (f in Binding.fragments(msg, minOf(mtu - 3, 512))) {
                    writeDone = CompletableDeferred()
                    val r = gatt.writeCharacteristic(rx, f, BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT)
                    check(r == BluetoothStatusCodes.SUCCESS) { "write failed: $r" }
                    check(withTimeout(5_000) { writeDone.await() } == BluetoothGatt.GATT_SUCCESS) { "write not acknowledged" }
                    st.gattSent += f.size; st.valuesSent++
                }
            }
            suspend fun next(): ByteArray {
                while (true) {
                    val m = withTimeout(20_000) { inbox.receive() }
                    when {
                        Binding.isCtrl(m, Binding.PING) -> send(Binding.ctrl(Binding.PONG, m.copyOfRange(2, m.size)))
                        Binding.isCtrl(m, Binding.ABORT) -> error("peer aborted: ${String(m, 2, m.size - 2)}")
                        else -> return m
                    }
                }
            }

            stage = "hello"
            tHello = SystemClock.elapsedRealtimeNanos()
            send(Binding.ctrl(Binding.MTU, byteArrayOf((mtu shr 8).toByte(), mtu.toByte())))
            send(dev.beginInitiator(nowEpoch()))
            val m2 = next()
            stage = "head"
            send(dev.step(m2, nowEpoch(), unranged()).send!!)
            val hb = next()
            stage = "ranging"
            while (true) {
                val m = next()
                if (Binding.isCtrl(m, Binding.PINGS_DONE)) break
                error("expected PINGS_DONE")
            }
            repeat(repo.bleRounds) {
                val nonce = ByteArray(8).also(rng::nextBytes)
                val t = SystemClock.elapsedRealtimeNanos()
                send(Binding.ctrl(Binding.PING, nonce))
                val r = withTimeout(10_000) { inbox.receive() }
                check(Binding.isCtrl(r, Binding.PONG) && r.copyOfRange(2, r.size).contentEquals(nonce)) { "bad PONG" }
                rtts += (SystemClock.elapsedRealtimeNanos() - t) / 1000
            }
            stage = "sign"
            send(dev.step(hb, nowEpoch(), unranged()).send!!)
            val m4 = next()
            stage = "commit"
            val out = dev.step(m4, nowEpoch(), unranged())
            val index = out.recordIndex!!.toLong()
            val hsMs = (SystemClock.elapsedRealtimeNanos() - tHello) / 1e6
            repo.save()
            repo.addMeta(EncounterMeta(index, System.currentTimeMillis(), "hint", "BLE GATT round trip", rtts.minOrNull(), null))
            exchangeExtras(dev, index, null, { send(it) }, { inbox.receive() })
            stats = st
            peerMtu = mtu
            logRun("A", true, "done", "", hsMs, (SystemClock.elapsedRealtimeNanos() - tStart) / 1e6, rtts)
            lastResult.value = "Encounter #$index recorded. BLE round trip ${rtts.minOrNull()?.let { "%.1f ms".format(it / 1000.0) } ?: "n/a"} (hint, not a distance bound)."
            note("handshake done as initiator, record #$index")
            publisher.schedule()
        } catch (e: Throwable) {
            dev.abort()
            val reason = e.message ?: e.javaClass.simpleName
            stats = st
            peerMtu = mtu
            val hsMs = if (tHello == 0L) 0.0 else (SystemClock.elapsedRealtimeNanos() - tHello) / 1e6
            logRun("A", false, stage, reason, hsMs, (SystemClock.elapsedRealtimeNanos() - tStart) / 1e6, rtts)
            lastResult.value = "Handshake failed at $stage: $reason"
            note("initiator failed at $stage: $reason")
        } finally {
            gatt.disconnect()
            gatt.close()
            busy.value = false
        }
    }
}
