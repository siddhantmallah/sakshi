package org.sakshi.app.eval

import android.content.Context
import android.os.Build
import java.io.File

/**
 * Append-only CSV logs for the evaluation, in the app's external files
 * directory so they can be pulled without root:
 *   adb pull /sdcard/Android/data/org.sakshi.app/files/eval/
 * Every file starts with a comment line naming the device and OS.
 */
class EvalLog(ctx: Context) {
    val dir: File = File(ctx.getExternalFilesDir(null), "eval").apply { mkdirs() }

    val deviceLine: String =
        "# device=${Build.MANUFACTURER} ${Build.MODEL} (${Build.DEVICE}) android=${Build.VERSION.RELEASE} " +
            "sdk=${Build.VERSION.SDK_INT} build=${Build.DISPLAY}"

    @Synchronized
    fun append(name: String, header: String, row: String) {
        val f = File(dir, name)
        if (!f.exists()) f.writeText("$deviceLine\n$header\n")
        f.appendText(row.replace("\n", " ") + "\n")
    }
}
