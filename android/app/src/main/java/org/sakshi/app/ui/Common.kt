package org.sakshi.app.ui

import android.graphics.Bitmap
import androidx.annotation.DrawableRes
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter

/** Largest binary payload of a QR code (version 40, level L). */
const val QR_MAX_BYTES = 2953

fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
fun short(b: ByteArray) = hex(b).take(8)

private val fmt = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss z").withZone(ZoneId.systemDefault())
private val friendly = DateTimeFormatter.ofPattern("d MMM yyyy, HH:mm").withZone(ZoneId.systemDefault())
fun time(unixSecs: Long): String = fmt.format(Instant.ofEpochSecond(unixSecs))
fun epochTime(epoch: ULong): String = time(epoch.toLong() * 60)
fun epochFriendly(epoch: ULong): String = friendly.format(Instant.ofEpochSecond(epoch.toLong() * 60))

fun ago(secs: Long): String = when {
    secs < 90 -> "just now"
    secs < 90 * 60 -> "${secs / 60} min ago"
    secs < 48 * 3600 -> "${secs / 3600} h ago"
    else -> "${secs / 86_400} days ago"
}

// ------------------------------------------------------------------ layout

@Composable
fun ScreenHeader(title: String, subtitle: String? = null) {
    Column(Modifier.fillMaxWidth().padding(top = 20.dp, bottom = 12.dp)) {
        Text(title, style = MaterialTheme.typography.headlineMedium)
        subtitle?.let {
            Text(it, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
fun SectionCard(
    title: String? = null,
    @DrawableRes icon: Int? = null,
    container: Color = MaterialTheme.colorScheme.surfaceContainerLow,
    content: @Composable () -> Unit,
) {
    Card(
        Modifier.fillMaxWidth().padding(vertical = 6.dp),
        shape = MaterialTheme.shapes.large,
        colors = CardDefaults.cardColors(containerColor = container),
    ) {
        Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            if (title != null) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    icon?.let {
                        Icon(painterResource(it), null, Modifier.size(20.dp), tint = MaterialTheme.colorScheme.primary)
                        Spacer(Modifier.width(8.dp))
                    }
                    Text(title, style = MaterialTheme.typography.titleMedium)
                }
            }
            content()
        }
    }
}

@Composable
fun Muted(s: String, modifier: Modifier = Modifier, align: TextAlign? = null) =
    Text(s, modifier, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = align)

@Composable
fun Mono(s: String) = Text(s, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)

@Composable
fun InfoRow(label: String, value: String, mono: Boolean = false) {
    Row(Modifier.fillMaxWidth().padding(vertical = 3.dp), verticalAlignment = Alignment.Top) {
        Text(
            label, Modifier.width(128.dp),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Text(
            value, Modifier.weight(1f),
            style = MaterialTheme.typography.bodyMedium,
            fontFamily = if (mono) FontFamily.Monospace else null,
        )
    }
}

@Composable
fun SettingRow(title: String, detail: String, value: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth().padding(vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f).padding(end = 12.dp)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            Muted(detail)
        }
        Switch(value, onChange)
    }
}

@Composable
fun StatTile(value: String, label: String, modifier: Modifier = Modifier) {
    Surface(modifier, shape = MaterialTheme.shapes.medium, color = MaterialTheme.colorScheme.surfaceContainerLow) {
        Column(Modifier.padding(vertical = 14.dp, horizontal = 12.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            Text(value, style = MaterialTheme.typography.headlineSmall, color = MaterialTheme.colorScheme.primary)
            Muted(label)
        }
    }
}

enum class Tone { Neutral, Info, Warn, Good, Bad }

@Composable
fun Pill(text: String, tone: Tone = Tone.Neutral, @DrawableRes icon: Int? = null) {
    val c = MaterialTheme.colorScheme
    val (bg, fg) = when (tone) {
        Tone.Neutral -> c.surfaceContainerHighest to c.onSurfaceVariant
        Tone.Info -> c.primaryContainer to c.onPrimaryContainer
        Tone.Warn -> c.secondaryContainer to c.onSecondaryContainer
        Tone.Good -> c.tertiaryContainer to c.onTertiaryContainer
        Tone.Bad -> c.errorContainer to c.onErrorContainer
    }
    Row(
        Modifier.clip(RoundedCornerShape(50)).background(bg).padding(horizontal = 10.dp, vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        icon?.let {
            Icon(painterResource(it), null, Modifier.size(14.dp), tint = fg)
            Spacer(Modifier.width(4.dp))
        }
        Text(text, style = MaterialTheme.typography.labelMedium, color = fg)
    }
}

@Composable
fun EmptyState(@DrawableRes icon: Int, title: String, body: String) {
    Column(
        Modifier.fillMaxWidth().padding(vertical = 40.dp, horizontal = 24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Box(
            Modifier.size(72.dp).clip(CircleShape).background(MaterialTheme.colorScheme.primaryContainer),
            contentAlignment = Alignment.Center,
        ) {
            Icon(painterResource(icon), null, Modifier.size(34.dp), tint = MaterialTheme.colorScheme.onPrimaryContainer)
        }
        Spacer(Modifier.height(16.dp))
        Text(title, style = MaterialTheme.typography.titleMedium, textAlign = TextAlign.Center)
        Spacer(Modifier.height(4.dp))
        Muted(body, Modifier.fillMaxWidth(), TextAlign.Center)
    }
}

// ------------------------------------------------------------------ visuals

/**
 * A 5x5 mirrored pattern drawn from the first bytes of a key or pseudonym,
 * so the same identity always looks the same. Decoration only; never a
 * substitute for comparing the hex.
 */
@Composable
fun Identicon(bytes: ByteArray, size: Dp = 44.dp) {
    val hue = ((bytes.getOrElse(0) { 0 }.toInt() and 0xFF) * 360f / 256f)
    val fg = Color.hsl(hue, 0.55f, 0.48f)
    val bg = Color.hsl(hue, 0.45f, 0.92f)
    Canvas(Modifier.size(size).clip(MaterialTheme.shapes.small)) {
        drawRect(bg)
        val cell = this.size.width / 6f
        val pad = cell / 2f
        for (row in 0 until 5) for (col in 0 until 3) {
            val bit = (bytes.getOrElse(1 + row) { 0 }.toInt() shr col) and 1
            if (bit == 1) {
                for (c in setOf(col, 4 - col)) {
                    drawRect(fg, Offset(pad + c * cell, pad + row * cell), Size(cell, cell))
                }
            }
        }
    }
}

/** Four bars for received signal strength. Signal is not distance. */
@Composable
fun SignalBars(rssi: Int) {
    val level = when {
        rssi >= -60 -> 4
        rssi >= -70 -> 3
        rssi >= -80 -> 2
        rssi >= -90 -> 1
        else -> 0
    }
    val on = MaterialTheme.colorScheme.primary
    val off = MaterialTheme.colorScheme.outlineVariant
    Canvas(Modifier.size(width = 22.dp, height = 16.dp)) {
        val w = size.width / 4f
        for (i in 0 until 4) {
            val h = size.height * (i + 1) / 4f
            drawRoundRect(
                if (i < level) on else off,
                Offset(i * w + w * 0.15f, size.height - h),
                Size(w * 0.7f, h),
                CornerRadius(2f, 2f),
            )
        }
    }
}

/** The app mark: two rings, and the point where they meet. */
@Composable
fun SakshiMark(size: Dp = 88.dp) {
    val ring = MaterialTheme.colorScheme.primary
    val dot = MaterialTheme.colorScheme.secondary
    Canvas(Modifier.size(size)) {
        val r = this.size.width * 0.27f
        val stroke = this.size.width * 0.075f
        val cy = this.size.height / 2f
        drawCircle(ring, r, Offset(this.size.width / 2f - r * 0.56f, cy), style = Stroke(stroke))
        drawCircle(ring, r, Offset(this.size.width / 2f + r * 0.56f, cy), style = Stroke(stroke))
        drawCircle(dot, stroke * 0.95f, Offset(this.size.width / 2f, cy))
    }
}

/** Rings that pulse outwards while the phone is discoverable. */
@Composable
fun Pulse(active: Boolean, size: Dp = 96.dp, @DrawableRes icon: Int) {
    val c = MaterialTheme.colorScheme
    val t = rememberInfiniteTransition(label = "pulse")
    val p by t.animateFloat(0f, 1f, infiniteRepeatable(tween(2200, easing = LinearEasing), RepeatMode.Restart), label = "p")
    Box(Modifier.size(size), contentAlignment = Alignment.Center) {
        Canvas(Modifier.size(size)) {
            val max = this.size.minDimension / 2f
            if (active) {
                for (k in 0 until 2) {
                    val f = (p + k * 0.5f) % 1f
                    drawCircle(c.primary.copy(alpha = 0.35f * (1f - f)), max * (0.45f + 0.55f * f))
                }
            }
            drawCircle(if (active) c.primary else c.surfaceContainerHighest, max * 0.45f)
        }
        Icon(
            painterResource(icon), null, Modifier.size(size * 0.28f),
            tint = if (active) c.onPrimary else c.onSurfaceVariant,
        )
    }
}

/** QR code of raw bytes (byte mode, ISO-8859-1 so every byte survives). */
fun qr(bytes: ByteArray, size: Int = 900): Bitmap {
    val hints = mapOf(
        EncodeHintType.CHARACTER_SET to "ISO-8859-1",
        EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.L,
        EncodeHintType.MARGIN to 2,
    )
    val m = QRCodeWriter().encode(String(bytes, Charsets.ISO_8859_1), BarcodeFormat.QR_CODE, size, size, hints)
    val bmp = Bitmap.createBitmap(m.width, m.height, Bitmap.Config.RGB_565)
    for (y in 0 until m.height) for (x in 0 until m.width) bmp.setPixel(x, y, if (m[x, y]) 0xFF000000.toInt() else 0xFFFFFFFF.toInt())
    return bmp
}
