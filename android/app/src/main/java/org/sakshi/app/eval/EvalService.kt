package org.sakshi.app.eval

import android.annotation.SuppressLint
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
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
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.sakshi.app.SakshiApp
import org.sakshi.app.ble.Binding
import org.sakshi.app.ble.bestEffort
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
    private var wake: PowerManager.WakeLock? = null

    override fun onBind(intent: Intent?): IBinder? = null

    private val scanCb = object : ScanCallback() {
        override fun onScanResult(callbackType: Int, result: ScanResult) {
            scanResults.incrementAndGet()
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

        job?.cancel()
        job = scope.launch {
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
        when (mode) {
            "scan" -> bt.adapter.bluetoothLeScanner?.startScan(
                listOf(ScanFilter.Builder().setServiceUuid(ParcelUuid(Binding.SERVICE)).build()),
                ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build(),
                scanCb,
            )
            "responder" -> app.meet.startDiscoverable()
            "meet" -> { app.meet.startDiscoverable(); app.meet.startScan() }
        }
        val t0 = System.currentTimeMillis()
        while (System.currentTimeMillis() - t0 < minutes * 60_000L) {
            sample(app.log, run, mode, (System.currentTimeMillis() - t0) / 1000)
            delay(60_000L - (System.currentTimeMillis() - t0) % 60_000L)
        }
        sample(app.log, run, mode, (System.currentTimeMillis() - t0) / 1000)
        bestEffort { bt.adapter.bluetoothLeScanner?.stopScan(scanCb) }
        bestEffort { app.meet.stopScan(); app.meet.stopDiscoverable() }
        wake?.let { if (it.isHeld) it.release() }
        wake = null
    }

    private fun sample(log: EvalLog, run: String, mode: String, elapsed: Long) {
        val bm = getSystemService(BatteryManager::class.java)
        val st = registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        val pm = getSystemService(PowerManager::class.java)
        log.append(
            "battery_phone.csv",
            "ts_utc_ms,run,mode,elapsed_s,level_pct,charge_counter_uah,current_now_ua,voltage_mv,temp_decic,plugged,screen_on,scan_results",
            listOf(
                System.currentTimeMillis(), run, mode, elapsed,
                bm.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY),
                bm.getIntProperty(BatteryManager.BATTERY_PROPERTY_CHARGE_COUNTER),
                bm.getIntProperty(BatteryManager.BATTERY_PROPERTY_CURRENT_NOW),
                st?.getIntExtra(BatteryManager.EXTRA_VOLTAGE, -1) ?: -1,
                st?.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, -1) ?: -1,
                st?.getIntExtra(BatteryManager.EXTRA_PLUGGED, -1) ?: -1,
                pm.isInteractive, scanResults.get(),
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
