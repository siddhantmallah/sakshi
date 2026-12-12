package org.sakshi.app.ranging

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.ranging.RangingCapabilities
import android.ranging.RangingManager
import android.ranging.uwb.UwbRangingParams
import kotlinx.coroutines.flow.MutableStateFlow
import java.util.concurrent.Executors

/**
 * What the phone can do for distance, and how a result must be labelled.
 *
 * Labels shown in the UI:
 * - "hint": Bluetooth LE GATT round trip. Milliseconds, dominated by the
 *   connection interval; a relay adds latency within normal variation, so
 *   it is NOT a distance bound and the signed record says UNRANGED.
 * - "secure": only for UWB with provisioned STS keyed from the handshake's
 *   ranging key (wire v2), or Channel Sounding at security level 4 bound to
 *   the session. Even then it is a bound under the radio's adversary model.
 *
 * Status in this prototype: capability detection is implemented and logged.
 * The UWB / Channel Sounding ranging exchange inside the handshake is NOT
 * implemented: it needs two capable phones to develop and test against,
 * and only one was available. Every encounter is therefore labelled "hint".
 */
class RangingSupport(private val ctx: Context) {
    data class Caps(
        val uwbFeature: Boolean,
        val csFeature: Boolean,
        val uwbAvailability: String,
        val csAvailability: String,
        val uwbConfigs: String,
        val csSecurityLevels: String,
        val provisionedStsSupported: Boolean,
    ) {
        fun summary() = "UWB: feature=$uwbFeature, $uwbAvailability, configs=$uwbConfigs (provisioned STS=${provisionedStsSupported}); " +
            "Channel Sounding: feature=$csFeature, $csAvailability, security levels=$csSecurityLevels"
    }

    val caps = MutableStateFlow<Caps?>(null)

    private fun avail(v: Int?): String = when (v) {
        null -> "not reported"
        RangingCapabilities.ENABLED -> "enabled"
        RangingCapabilities.DISABLED_USER -> "disabled by user"
        RangingCapabilities.DISABLED_REGULATORY -> "disabled (regulatory)"
        RangingCapabilities.DISABLED_USER_RESTRICTIONS -> "disabled (restrictions)"
        RangingCapabilities.NOT_SUPPORTED -> "not supported"
        else -> "code $v"
    }

    /** Requires the RANGING permission on Android 16+. */
    fun query() {
        val pm = ctx.packageManager
        val uwbF = pm.hasSystemFeature("android.hardware.uwb")
        val csF = pm.hasSystemFeature("android.hardware.bluetooth_le.channel_sounding")
        if (Build.VERSION.SDK_INT < 36) {
            caps.value = Caps(uwbF, csF, "API < 36", "API < 36", "", "", false)
            return
        }
        val rm = ctx.getSystemService(RangingManager::class.java)
        if (rm == null) {
            caps.value = Caps(uwbF, csF, "no RangingManager", "no RangingManager", "", "", false)
            return
        }
        val ex = Executors.newSingleThreadExecutor()
        val cb = object : RangingManager.RangingCapabilitiesCallback {
            override fun onRangingCapabilities(c: RangingCapabilities) {
                val a = c.technologyAvailability
                val uwb = c.uwbCapabilities
                val configs = uwb?.supportedConfigIds ?: emptyList()
                caps.value = Caps(
                    uwbF, csF,
                    avail(a[RangingManager.UWB]), avail(a[RangingManager.BLE_CS]),
                    configs.joinToString("/"),
                    c.csCapabilities?.supportedSecurityLevels?.sorted()?.joinToString("/") ?: "",
                    UwbRangingParams.CONFIG_PROVISIONED_UNICAST_DS_TWR in configs,
                )
                rm.unregisterCapabilitiesCallback(this)
            }
        }
        try {
            rm.registerCapabilitiesCallback(ex, cb)
        } catch (e: SecurityException) {
            caps.value = Caps(uwbF, csF, "permission denied", "permission denied", "", "", false)
        }
    }

    fun hasPermission() = Build.VERSION.SDK_INT < 36 ||
        ctx.checkSelfPermission("android.permission.RANGING") == PackageManager.PERMISSION_GRANTED
}
