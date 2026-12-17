package org.sakshi.app.eval

import android.annotation.SuppressLint
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.os.BatteryManager
import android.os.IBinder
import android.os.ParcelUuid
import android.os.PowerManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.sakshi.app.SakshiApp
import org.sakshi.app.ble.Binding
import org.sakshi.app.ble.bestEffort
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Foreground service for real-device evaluation, started from adb:
 *
 *   adb shell am start-foreground-service -n org.sakshi.app/.eval.EvalService \
 *       --es mode scan --ei minutes 60 --es run battery-scan-1
 *
 * Modes:
 *   idle       no radio activity (baseline)
 *   scan       continuous LOW_LATENCY filtered scan (worst case)
 *   responder  advertise + GATT server, accept handshakes (laptop peer tests)
 *   meet       responder + scan (what the Meet screen does)
 *
 * Several steps can run back to back with --es plan "idle:60,scan:60".
 *
 * Every 60 s it logs battery counters to battery_phone.csv. For a valid
 * battery measurement the phone must be unplugged; the `plugged` column
 * records whether it was.
 */
class EvalService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var job: Job? = null
    private val scanResults = AtomicLong(0)
    private val scanning = AtomicBoolean(false)
    private var wake: PowerManager.WakeLock? = null

    override fun onBind(intent: Intent?): IBinder? = null

    private val scanCb = object : ScanCallback() {
        override fun onScanResult(callbackType: Int, result: ScanResult) {
            scanResults.incrementAndGet()
        }

        override fun onScanFailed(errorCode: Int) {
            if (errorCode != SCAN_FAILED_ALREADY_STARTED) scanning.set(false)
        }
    }

    @SuppressLint("MissingPermission")
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == "stop") {
            stopSelf()
            return START_NOT_STICKY
        }
        val mode = intent?.getStringExtra("mode") ?: "idle"
        val minutes = intent?.getIntExtra("minutes", 60) ?: 60
        val run = intent?.getStringExtra("run") ?: "run-${System.currentTimeMillis()}"
        // Optional back-to-back plan, e.g. "idle:60,scan:60,idle:60,scan:60",
        // so several unplugged hours run without anyone touching the phone.
        // Each step is logged under its own run label: <run>-<n>-<mode>.
        val plan = intent?.getStringExtra("plan")
        val steps = plan?.split(",")?.map { s ->
            val (m, min) = s.trim().split(":")
            Step(m, min.toInt())
        } ?: listOf(Step(mode, minutes))
        val labels = if (plan == null) listOf(run) else steps.mapIndexed { i, st -> "$run-${i + 1}-${st.mode}" }

        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel("eval", "Evaluation", NotificationManager.IMPORTANCE_LOW))
        val n = Notification.Builder(this, "eval")
            .setContentTitle("Sakshi evaluation: ${plan ?: mode}")
            .setContentText("$run, ${steps.sumOf { it.minutes }} min")
            .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
            .build()
        startForeground(1, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE)

        // Let a replaced plan finish its cleanup (stop scan, advertising) before
        // the new one starts, or that cleanup would undo the new plan's start.
        val previous = job
        job = scope.launch {
            previous?.cancelAndJoin()
            steps.forEachIndexed { i, st -> runStep(st, labels[i]) }
            stopSelf()
        }
        return START_NOT_STICKY
    }

    private data class Step(val mode: String, val minutes: Int)

    @SuppressLint("MissingPermission")
    private suspend fun runStep(step: Step, run: String) {
        val app = application as SakshiApp
        val bt = getSystemService(BluetoothManager::class.java)
        val (mode, minutes) = step
        // Keep the CPU awake only in modes that must answer the laptop
        // quickly; scan/idle measure the radio as an app would use it.
        if (mode == "responder" || mode == "meet") {
            wake = getSystemService(PowerManager::class.java)
                .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "sakshi:eval").apply { acquire(minutes * 60_000L + 60_000) }
        }
        scanResults.set(0)
        scanning.set(false)
        when (mode) {
            "scan" -> ensureScan(bt)
            "responder" -> app.meet.startDiscoverable()
            "meet" -> { app.meet.startDiscoverable(); app.meet.startScan() }
        }
        val t0 = System.currentTimeMillis()
        try {
            while (System.currentTimeMillis() - t0 < minutes * 60_000L) {
                // Bluetooth can be switched off mid-run (quick settings, a bedtime
                // routine); Android then drops the scan. Restart it when the
                // adapter is back, and log the adapter state either way.
                if (mode == "scan") ensureScan(bt)
                sample(app.log, run, mode, (System.currentTimeMillis() - t0) / 1000)
                delay(60_000L - (System.currentTimeMillis() - t0) % 60_000L)
            }
            sample(app.log, run, mode, (System.currentTimeMillis() - t0) / 1000)
        } finally {
            // Also runs when a new start command cancels this plan, so the
            // next plan never inherits a running scan or wake lock.
            stopStep(bt)
        }
    }

    @SuppressLint("MissingPermission")
    private fun stopStep(bt: BluetoothManager) {
        val app = application as SakshiApp
        bestEffort { bt.adapter.bluetoothLeScanner?.stopScan(scanCb) }
        scanning.set(false)
        bestEffort { app.meet.stopScan(); app.meet.stopDiscoverable() }
        wake?.let { if (it.isHeld) it.release() }
        wake = null
    }

    @SuppressLint("MissingPermission")
    private fun ensureScan(bt: BluetoothManager) {
        if (bt.adapter.state != BluetoothAdapter.STATE_ON) {
            scanning.set(false)
            return
        }
        if (scanning.get()) return
        val scanner = bt.adapter.bluetoothLeScanner ?: return
        bestEffort { scanner.stopScan(scanCb) }  // clear a registration the stack may have dropped
        bestEffort {
            scanner.startScan(
                listOf(ScanFilter.Builder().setServiceUuid(ParcelUuid(Binding.SERVICE)).build()),
                ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build(),
                scanCb,
            )
            scanning.set(true)
        }
    }

    private fun sample(log: EvalLog, run: String, mode: String, elapsed: Long) {
        val bm = getSystemService(BatteryManager::class.java)
        val st = registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        val pm = getSystemService(PowerManager::class.java)
        val btState = runCatching { getSystemService(BluetoothManager::class.java).adapter.state }.getOrDefault(-1)
        // v2 adds the adapter state (10 off, 12 on, 15 BLE-only) and whether
        // this service's scan is registered.
        log.append(
            "battery_phone_v2.csv",
            "ts_utc_ms,run,mode,elapsed_s,level_pct,charge_counter_uah,current_now_ua,voltage_mv,temp_decic,plugged,screen_on,scan_results,bt_state,scanning",
            listOf(
                System.currentTimeMillis(), run, mode, elapsed,
                bm.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY),
                bm.getIntProperty(BatteryManager.BATTERY_PROPERTY_CHARGE_COUNTER),
                bm.getIntProperty(BatteryManager.BATTERY_PROPERTY_CURRENT_NOW),
                st?.getIntExtra(BatteryManager.EXTRA_VOLTAGE, -1) ?: -1,
                st?.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, -1) ?: -1,
                st?.getIntExtra(BatteryManager.EXTRA_PLUGGED, -1) ?: -1,
                pm.isInteractive, scanResults.get(), btState, scanning.get(),
            ).joinToString(","),
        )
    }

    @SuppressLint("MissingPermission")
    override fun onDestroy() {
        bestEffort { getSystemService(BluetoothManager::class.java).adapter.bluetoothLeScanner?.stopScan(scanCb) }
        val app = application as SakshiApp
        bestEffort { app.meet.stopScan(); app.meet.stopDiscoverable() }
        wake?.let { if (it.isHeld) it.release() }
        job?.cancel()
        super.onDestroy()
    }
}
