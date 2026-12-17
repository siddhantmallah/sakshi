package org.sakshi.app.ui

import android.content.Intent
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.core.content.FileProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.sakshi.app.MainActivity
import org.sakshi.app.R
import org.sakshi.app.SakshiApp
import org.sakshi.app.data.Card
import org.sakshi.app.anchors.Anchors
import org.sakshi.app.data.SecureStore
import uniffi.sakshi_ffi.AnchorKind
import uniffi.sakshi_ffi.AnchorTime
import uniffi.sakshi_ffi.SakshiException
import uniffi.sakshi_ffi.VerifyPolicy
import uniffi.sakshi_ffi.VerifyReport
import uniffi.sakshi_ffi.checkContactCard
import uniffi.sakshi_ffi.inspectProof
import uniffi.sakshi_ffi.unranged
import uniffi.sakshi_ffi.verifyProof
import uniffi.sakshi_ffi.wireVersion
import java.io.File

private fun Modifier.screen() = this.fillMaxSize().padding(horizontal = 20.dp)

/** Share bytes as a file through the system share sheet. */
fun shareBytes(ctx: android.content.Context, bytes: ByteArray, name: String, text: String? = null) {
    val dir = File(ctx.cacheDir, "proofs").apply { mkdirs() }
    val f = File(dir, name).apply { writeBytes(bytes) }
    val uri = FileProvider.getUriForFile(ctx, "org.sakshi.app.files", f)
    ctx.startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).apply {
        type = "application/octet-stream"
        putExtra(Intent.EXTRA_STREAM, uri)
        text?.let { putExtra(Intent.EXTRA_TEXT, it) }
        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    }, "Share"))
}

private const val OPEN_IN_SAKSHI = "Open the attached file in Sakshi: Encounters, then \"Open request or reply\"."

private fun fromHex(s: String): ByteArray =
    s.filter { it.isLetterOrDigit() }.chunked(2).mapNotNull { it.toIntOrNull(16)?.toByte() }.toByteArray()

// ============================== Onboarding ==============================

@Composable
fun OnboardingScreen(app: SakshiApp) {
    var hybrid by remember { mutableStateOf(false) }
    var working by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    Column(
        Modifier.screen().verticalScroll(rememberScrollState()).padding(top = 56.dp, bottom = 24.dp),
    ) {
        SakshiMark(84.dp)
        Spacer(Modifier.height(12.dp))
        Text("Sakshi", style = MaterialTheme.typography.displaySmall)
        Text("साक्षी · witness", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.secondary)
        Spacer(Modifier.height(8.dp))
        Text(
            "Proof that you were with someone. No GPS, no server, no account.",
            style = MaterialTheme.typography.bodyLarge,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(20.dp))
        SectionCard("How it works") {
            Step(1, "A private identity", "Made on this phone and never broadcast. Each minute you appear under a fresh pseudonym.")
            Step(2, "Meet over Bluetooth", "When two Sakshi phones meet, both sign a record of the meeting.")
            Step(3, "Anchored in public time", "A public randomness beacon before and a public timestamp after bracket when it happened.")
            Step(4, "You decide who sees it", "Show a proof later, to whom you choose. It contains no location.")
        }
        SectionCard(container = MaterialTheme.colorScheme.secondaryContainer) {
            Row(verticalAlignment = Alignment.Top) {
                Icon(painterResource(R.drawable.ic_info), null, Modifier.size(20.dp), tint = MaterialTheme.colorScheme.onSecondaryContainer)
                Spacer(Modifier.width(10.dp))
                Text(
                    "Bluetooth alone cannot prove how close you were. Meetings made without secure ranging are marked as such.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSecondaryContainer,
                )
            }
        }
        SectionCard {
            SettingRow("Post-quantum hybrid mode", "Adds ML-DSA-44 signatures. Records grow from 368 to 7,832 bytes.", hybrid) { hybrid = it }
        }
        Spacer(Modifier.height(8.dp))
        Button(
            onClick = {
                working = true
                scope.launch {
                    withContext(Dispatchers.Default) { app.repo.createIdentity(hybrid) }
                    app.publisher.ensureFreshBeacon(0)
                }
            },
            enabled = !working,
            modifier = Modifier.fillMaxWidth().height(56.dp),
        ) { Text(if (working) "Creating…" else "Create my identity", style = MaterialTheme.typography.titleMedium) }
        Spacer(Modifier.height(10.dp))
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.Center, verticalAlignment = Alignment.CenterVertically) {
            Icon(painterResource(R.drawable.ic_lock), null, Modifier.size(14.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
            Spacer(Modifier.width(6.dp))
            Muted("Keys are protected by the Android Keystore. Nothing is uploaded.")
        }
    }
}

@Composable
private fun Step(n: Int, title: String, body: String) {
    Row(Modifier.fillMaxWidth().padding(vertical = 4.dp), verticalAlignment = Alignment.Top) {
        Box(
            Modifier.size(28.dp).clip(CircleShape).background(MaterialTheme.colorScheme.primaryContainer),
            contentAlignment = Alignment.Center,
        ) {
            Text("$n", style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onPrimaryContainer)
        }
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            Muted(body)
        }
    }
}

// ============================== Identity ==============================

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun IdentityScreen(app: SakshiApp, modifier: Modifier) {
    val d = app.repo.device.collectAsState().value ?: return
    val v by app.repo.version.collectAsState()
    val pubStatus by app.publisher.status.collectAsState()
    val scope = rememberCoroutineScope()
    val keyInfo = remember { SecureStore.describe() }
    val anchors = remember(v) { d.anchors() }
    val id = remember(v) { d.publicId() }
    Column(modifier.screen().verticalScroll(rememberScrollState())) {
        ScreenHeader("Identity", "Who you are inside the proofs you choose to share")
        SectionCard(container = MaterialTheme.colorScheme.primaryContainer) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Identicon(id, 56.dp)
                Spacer(Modifier.width(14.dp))
                Column(Modifier.weight(1f)) {
                    Text("Your identity key", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onPrimaryContainer)
                    Text(
                        "Never sent over the air",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onPrimaryContainer,
                    )
                }
            }
            Surface(shape = MaterialTheme.shapes.small, color = MaterialTheme.colorScheme.surfaceContainerLowest.copy(alpha = 0.6f)) {
                Column(Modifier.fillMaxWidth().padding(10.dp)) { Mono(hex(id).chunked(16).joinToString(" ")) }
            }
            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Pill(keyInfo, Tone.Good, R.drawable.ic_lock)
                Pill("Wire v${wireVersion()}", Tone.Neutral)
                if (d.isHybrid()) Pill("Post-quantum hybrid", Tone.Neutral)
            }
            if (d.isHybrid()) {
                Text("Post-quantum fingerprint", style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onPrimaryContainer)
                Mono(hex(d.pqFingerprint()).chunked(16).joinToString(" "))
            }
        }
        MyCardSection(app)
        Row(Modifier.fillMaxWidth().padding(vertical = 6.dp), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            StatTile(d.chainLen().toString(), "chain entries", Modifier.weight(1f))
            StatTile(anchors.count { it.kind == "beacon" }.toString(), "beacons", Modifier.weight(1f))
            StatTile(anchors.count { it.kind == "published" }.toString(), "published", Modifier.weight(1f))
        }
        SectionCard("Presence chain", R.drawable.ic_anchor) {
            InfoRow("Head", short(d.chainHead()) + "…", mono = true)
            InfoRow("Last beacon", app.publisher.beaconAgeSecs()?.let { ago(it) } ?: "none yet")
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.padding(top = 4.dp)) {
                FilledTonalButton({ scope.launch { app.publisher.fetchBeacon() } }) { Text("Fetch beacon") }
                OutlinedButton({ scope.launch { app.publisher.publishNow() } }) { Text("Publish head") }
            }
            if (pubStatus.isNotEmpty()) Muted(pubStatus)
        }
        SectionCard("Settings") {
            SettingRow(
                "Accept Bluetooth-only encounters",
                "No secure distance measurement. Records are marked UNRANGED and strict verifiers reject them.",
                app.repo.acceptUnranged,
            ) { app.repo.acceptUnranged = it }
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            SettingRow("Hybrid post-quantum signatures", "Used when both phones have it on.", d.isHybrid()) { app.repo.hybrid = it }
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            SettingRow(
                "Name me as witness at every meeting",
                "Sends your opening for that minute straight after each meeting. If off, people can ask you later and you decide each time.",
                app.repo.shareOpening,
            ) { app.repo.shareOpening = it }
        }
        Spacer(Modifier.height(16.dp))
    }
}

@Composable
private fun MyCardSection(app: SakshiApp) {
    val v by app.repo.version.collectAsState()
    val card = remember(v) { app.repo.myCard }
    var editing by remember { mutableStateOf(false) }
    var name by remember(card) { mutableStateOf(card?.name ?: "") }
    var org by remember(card) { mutableStateOf(card?.org ?: "") }
    var contact by remember(card) { mutableStateOf(card?.contact ?: "") }
    var err by remember { mutableStateOf<String?>(null) }
    SectionCard("My contact card", R.drawable.ic_person) {
        Muted("Given to people you meet, after the handshake, if you turn sharing on. It is what you say about yourself: nobody checks it, and it never goes into a proof.")
        if (editing) {
            OutlinedTextField(name, { name = it }, Modifier.fillMaxWidth(), label = { Text("Name") }, singleLine = true)
            OutlinedTextField(org, { org = it }, Modifier.fillMaxWidth(), label = { Text("Organisation (optional)") }, singleLine = true)
            OutlinedTextField(contact, { contact = it }, Modifier.fillMaxWidth(), label = { Text("How to reach you (optional)") }, singleLine = true)
            err?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error) }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button({
                    err = when {
                        name.isBlank() -> "Add a name."
                        runCatching { checkContactCard(name, org, contact) }.isFailure ->
                            "Too long: name and organisation up to 64 bytes, contact up to 128."
                        else -> {
                            app.repo.myCard = Card(name.trim(), org.trim(), contact.trim())
                            editing = false
                            null
                        }
                    }
                }) { Text("Save") }
                TextButton({ editing = false; err = null }) { Text("Cancel") }
            }
        } else {
            if (card == null) {
                Muted("No card yet.")
            } else {
                Text(card.name, style = MaterialTheme.typography.titleSmall)
                if (card.org.isNotBlank()) Text(card.org, style = MaterialTheme.typography.bodyMedium)
                if (card.contact.isNotBlank()) Muted(card.contact)
            }
            FilledTonalButton({ editing = true }) { Text(if (card == null) "Create my card" else "Edit") }
        }
        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
        SettingRow(
            "Share my card when I meet someone",
            if (card == null) "Create a card first." else "Sent encrypted to the person you meet, after each handshake.",
            app.repo.shareCard && card != null,
        ) { if (card != null) app.repo.shareCard = it }
    }
}

// ============================== Meet ==============================

@Composable
fun MeetScreen(app: SakshiApp, modifier: Modifier) {
    val ctx = LocalContext.current
    val meet = app.meet
    val discoverable by meet.discoverable.collectAsState()
    val scanning by meet.scanning.collectAsState()
    val busy by meet.busy.collectAsState()
    val nearby by meet.nearby.collectAsState()
    val events by meet.events.collectAsState()
    val result by meet.lastResult.collectAsState()
    val caps by app.ranging.caps.collectAsState()
    var showLog by remember { mutableStateOf(false) }
    var granted by remember {
        mutableStateOf(MainActivity.PERMISSIONS.all { ctx.checkSelfPermission(it) == android.content.pm.PackageManager.PERMISSION_GRANTED })
    }
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { res ->
        granted = res.filterKeys { it != "android.permission.POST_NOTIFICATIONS" }.values.all { it }
        app.ranging.query()
    }
    LaunchedEffect(Unit) {
        if (!granted) ask.launch(MainActivity.PERMISSIONS) else app.ranging.query()
        app.publisher.ensureFreshBeacon(30 * 60)
    }
    LazyColumn(modifier.screen(), contentPadding = PaddingValues(bottom = 16.dp)) {
        item { ScreenHeader("Meet", "Record a meeting with someone nearby") }
        if (!granted) {
            item {
                SectionCard {
                    EmptyState(R.drawable.ic_bluetooth, "Allow nearby devices", "Sakshi needs Bluetooth access to find and meet people. It never uses your location.")
                    Button({ ask.launch(MainActivity.PERMISSIONS) }, Modifier.fillMaxWidth()) { Text("Allow") }
                }
            }
            return@LazyColumn
        }
        item {
            if (!app.repo.acceptUnranged) {
                SectionCard(container = MaterialTheme.colorScheme.secondaryContainer) {
                    Row(verticalAlignment = Alignment.Top) {
                        Icon(painterResource(R.drawable.ic_warning), null, Modifier.size(20.dp), tint = MaterialTheme.colorScheme.onSecondaryContainer)
                        Spacer(Modifier.width(10.dp))
                        Column {
                            Text("Bluetooth-only meetings are off", style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onSecondaryContainer)
                            Text(
                                "This phone refuses unranged encounters, the protocol default. Turn on \"Accept Bluetooth-only encounters\" in Identity to meet over Bluetooth.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSecondaryContainer,
                            )
                        }
                    }
                }
            }
            SectionCard {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Pulse(discoverable, 88.dp, R.drawable.ic_bluetooth)
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(if (discoverable) "You're discoverable" else "Not discoverable", style = MaterialTheme.typography.titleMedium)
                        Muted(if (discoverable) "A fresh random token every minute. Others can meet you." else "Turn on to let someone nearby meet you.")
                    }
                    Switch(discoverable, { if (it) meet.startDiscoverable() else meet.stopDiscoverable() })
                }
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                SettingRow("Look for people nearby", "Scan for Sakshi devices around you.", scanning) { if (it) meet.startScan() else meet.stopScan() }
            }
            AnimatedVisibility(busy) {
                SectionCard {
                    Text("Handshake in progress…", style = MaterialTheme.typography.bodyMedium)
                    LinearProgressIndicator(Modifier.fillMaxWidth())
                }
            }
            result?.let { r ->
                val ok = r.startsWith("Encounter")
                SectionCard(container = if (ok) MaterialTheme.colorScheme.tertiaryContainer else MaterialTheme.colorScheme.errorContainer) {
                    Row(verticalAlignment = Alignment.Top) {
                        Icon(
                            painterResource(if (ok) R.drawable.ic_check_circle else R.drawable.ic_cancel), null, Modifier.size(20.dp),
                            tint = if (ok) MaterialTheme.colorScheme.onTertiaryContainer else MaterialTheme.colorScheme.onErrorContainer,
                        )
                        Spacer(Modifier.width(10.dp))
                        Text(
                            r, style = MaterialTheme.typography.bodyMedium,
                            color = if (ok) MaterialTheme.colorScheme.onTertiaryContainer else MaterialTheme.colorScheme.onErrorContainer,
                        )
                    }
                }
            }
            Text(
                "Nearby" + if (nearby.isNotEmpty()) " (${nearby.size})" else "",
                style = MaterialTheme.typography.titleMedium,
                modifier = Modifier.padding(top = 14.dp, bottom = 4.dp),
            )
            if (nearby.isEmpty()) {
                Muted(if (scanning) "Looking… Sakshi phones that are discoverable will appear here." else "Turn on \"Look for people nearby\" to find Sakshi phones.")
            }
        }
        items(nearby.values.sortedByDescending { it.rssi }) { n ->
            Card(
                Modifier.fillMaxWidth().padding(vertical = 4.dp),
                shape = MaterialTheme.shapes.medium,
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
            ) {
                Row(Modifier.padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
                    Identicon(fromHex(n.token), 40.dp)
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text("Device ${n.token.take(8)}", style = MaterialTheme.typography.bodyLarge)
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            SignalBars(n.rssi)
                            Spacer(Modifier.width(6.dp))
                            Muted("${n.rssi} dBm · signal, not distance")
                        }
                    }
                    Button({ meet.meet(n.address) }, enabled = !busy) { Text("Meet") }
                }
            }
        }
        item {
            SectionCard("Distance measurement", R.drawable.ic_info) {
                caps?.let { c ->
                    InfoRow("UWB", if (c.uwbFeature) "${c.uwbAvailability}${if (c.provisionedStsSupported) ", provisioned STS" else ""}" else "not on this phone")
                    InfoRow("Channel Sounding", if (c.csFeature) "${c.csAvailability}, security level ${c.csSecurityLevels}" else "not on this phone")
                } ?: Muted("Checking this phone…")
                Muted(
                    "This build measures only the Bluetooth round trip. That is a hint of proximity, not a distance bound: " +
                        "a relay adds delay within normal variation, so meetings are signed as UNRANGED. Secure ranging " +
                        "inside the handshake is not implemented yet.",
                )
            }
            TextButton({ showLog = !showLog }) { Text(if (showLog) "Hide activity log" else "Show activity log (${events.size})") }
        }
        if (showLog) items(events) { Mono(it) }
    }
}

// ============================== Encounters ==============================

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun EncountersScreen(app: SakshiApp, modifier: Modifier, open: (Long) -> Unit) {
    val d = app.repo.device.collectAsState().value ?: return
    val v by app.repo.version.collectAsState()
    val records = remember(v) { d.records().reversed() }
    val meta = remember(v) { app.repo.meta() }
    LazyColumn(modifier.screen(), contentPadding = PaddingValues(bottom = 16.dp)) {
        item {
            ScreenHeader(
                "Encounters",
                when (records.size) { 0 -> "No meetings yet"; 1 -> "1 meeting recorded"; else -> "${records.size} meetings recorded" },
            )
            WitnessInbox(app)
        }
        if (records.isEmpty()) {
            item { EmptyState(R.drawable.ic_people, "No encounters yet", "Meet someone with Sakshi and your signed record of the meeting appears here.") }
        }
        items(records) { r ->
            val m = meta[r.index.toLong()]
            val named = app.repo.witnessOpening(r.index.toLong()) != null
            val peer = app.repo.peerCard(r.index.toLong())
            Card(
                Modifier.fillMaxWidth().padding(vertical = 5.dp).clickable { open(r.index.toLong()) },
                shape = MaterialTheme.shapes.large,
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
            ) {
                Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
                    Identicon(r.peerPseudonym, 44.dp)
                    Spacer(Modifier.width(14.dp))
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(peer?.title() ?: "Unnamed · ${short(r.peerPseudonym)}", style = MaterialTheme.typography.titleSmall)
                        Muted(listOfNotNull(epochFriendly(r.epoch), peer?.org?.takeIf { it.isNotBlank() && it != peer.title() }).joinToString(" · "))
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            if (r.unranged) {
                                Pill("Bluetooth only", Tone.Warn)
                                m?.hintRttUs?.let { Pill("hint %.0f ms".format(it / 1000.0), Tone.Neutral) }
                            } else {
                                Pill("Ranged ${r.rttNs} ns", Tone.Good)
                            }
                            if (named) Pill("Named witness", Tone.Good)
                            if (r.hybrid) Pill("Post-quantum", Tone.Info)
                        }
                    }
                    Icon(painterResource(R.drawable.ic_chevron_right), null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun EncounterDetailScreen(app: SakshiApp, index: Long, modifier: Modifier, back: () -> Unit) {
    val ctx = LocalContext.current
    val d = app.repo.device.collectAsState().value ?: return
    val v by app.repo.version.collectAsState()
    val r = remember(v) { d.records().firstOrNull { it.index.toLong() == index } } ?: return
    var proof by remember { mutableStateOf<ByteArray?>(null) }
    var msg by remember { mutableStateOf<String?>(null) }
    var witnessMsg by remember { mutableStateOf<String?>(null) }
    // Accepts a witness reply (SPEC 5.8) or, as before, a bare opening file.
    val importReply = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        uri ?: return@rememberLauncherForActivityResult
        val bytes = ctx.contentResolver.openInputStream(uri)!!.use { it.readBytes() }
        witnessMsg = try {
            if (isMagic(bytes, "SKWR")) {
                val ok = d.acceptWitnessResponse(bytes)
                if (ok.recordIndex.toLong() != index) error("this reply is for encounter #${ok.recordIndex}")
                app.repo.saveWitnessOpening(index, ok.opening)
                "Witness ${short(ok.witnessId)}… is now named."
            } else {
                val who = d.checkWitnessOpening(index.toULong(), bytes)
                app.repo.saveWitnessOpening(index, bytes)
                "Witness ${short(who)}… is now named."
            }
        } catch (e: Exception) { "Not accepted: ${e.message}" }
    }
    fun share(bytes: ByteArray, name: String) = shareBytes(ctx, bytes, name)
    val named = app.repo.witnessOpening(index) != null
    val peer = remember(v) { app.repo.peerCard(index) }
    val requested = remember(v) { app.repo.requestedAt(index) }
    Column(modifier.screen().verticalScroll(rememberScrollState())) {
        Row(Modifier.padding(top = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            IconButton(back) { Icon(painterResource(R.drawable.ic_arrow_back), "Back to encounters") }
            Text("Encounter #$index", style = MaterialTheme.typography.titleLarge)
        }
        SectionCard(container = MaterialTheme.colorScheme.primaryContainer) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Identicon(r.peerPseudonym, 52.dp)
                Spacer(Modifier.width(14.dp))
                Column {
                    Text(peer?.title() ?: "Unnamed person", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onPrimaryContainer)
                    peer?.org?.takeIf { it.isNotBlank() && it != peer.title() }?.let {
                        Text(it, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onPrimaryContainer)
                    }
                    Text(
                        "${epochFriendly(r.epoch)} · ${if (r.myRole == "A") "you started" else "they started"}",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onPrimaryContainer,
                    )
                }
            }
            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                if (r.unranged) Pill("Bluetooth only (UNRANGED)", Tone.Warn) else Pill("Ranged", Tone.Good)
                Pill(if (named) "Named witness" else "Anonymous witness", if (named) Tone.Good else Tone.Neutral)
                if (r.hybrid) Pill("Post-quantum", Tone.Neutral)
            }
        }
        SectionCard("Details") {
            InfoRow("Minute", epochTime(r.epoch))
            InfoRow("Your role", if (r.myRole == "A") "initiator" else "responder")
            InfoRow("Their pseudonym", short(r.peerPseudonym) + "…", mono = true)
            peer?.contact?.takeIf { it.isNotBlank() }?.let { InfoRow("Their contact", it) }
            InfoRow("Contact card", if (peer == null) "none received" else "their own words, not checked")
            InfoRow("Distance", if (r.unranged) "not measured (Bluetooth only)" else "${r.rttNs} ns round trip")
            InfoRow("Record size", "${r.sizeBytes} bytes")
        }
        SectionCard("Witness", R.drawable.ic_people) {
            if (named) {
                Muted("${peer?.title() ?: "The other person"} agreed to be named. Their opening is attached to this encounter and goes into your proofs.")
            } else {
                Muted(
                    "A proof counts only named witnesses. Ask ${peer?.title() ?: "the other person"} to confirm: send the request through any app, " +
                        "they open it in Sakshi and decide, and you import their reply here. Only their phone can answer it.",
                )
                requested?.let { Muted("Last asked ${ago((System.currentTimeMillis() - it) / 1000)}.") }
                Button({
                    witnessMsg = null
                    runCatching { d.witnessRequest(index.toULong()) }
                        .onSuccess {
                            app.repo.markRequested(index)
                            shareBytes(
                                ctx, it, "witness-request-$index.sakshi-wreq",
                                "Sakshi witness request for our meeting on ${epochFriendly(r.epoch)}. $OPEN_IN_SAKSHI",
                            )
                        }
                        .onFailure { e -> witnessMsg = "Could not make a request: ${e.message}" }
                }, Modifier.fillMaxWidth()) { Text(if (requested == null) "Ask to be my witness" else "Ask again") }
                FilledTonalButton({ importReply.launch(arrayOf("*/*")) }, Modifier.fillMaxWidth()) { Text("Import their reply") }
            }
            OutlinedButton({ share(d.openingForRecord(index.toULong()), "opening-$index.sakshi-opening") }, Modifier.fillMaxWidth()) {
                Text("Name myself as their witness")
            }
            witnessMsg?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
        }
        SectionCard("Proof", R.drawable.ic_verified) {
            Muted("A proof file shows this meeting to a verifier you choose. It contains no location.")
            Button({
                msg = null
                proof = try { d.exportProof(index.toULong(), app.repo.witnessOpening(index)) } catch (e: SakshiException) { msg = e.message; null }
            }, Modifier.fillMaxWidth()) { Text(if (proof == null) "Build proof" else "Rebuild proof") }
            proof?.let { p ->
                if (p.size <= QR_MAX_BYTES) {
                    val bmp = remember(p) { qr(p) }
                    Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                        Surface(shape = MaterialTheme.shapes.large, color = Color.White, shadowElevation = 2.dp) {
                            Image(bmp.asImageBitmap(), "Proof QR code", Modifier.padding(12.dp).size(260.dp))
                        }
                    }
                    Muted("${p.size} bytes · show this code to the verifier, or share the file", Modifier.fillMaxWidth())
                } else {
                    Muted("${p.size} bytes: too large for one QR code (max $QR_MAX_BYTES bytes). Share it as a file.")
                }
                OutlinedButton({ share(p, "presence-$index.sakshi") }, Modifier.fillMaxWidth()) {
                    Icon(painterResource(R.drawable.ic_share), null, Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Share proof file")
                }
            }
            msg?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error) }
        }
        Spacer(Modifier.height(16.dp))
    }
}

private fun isMagic(b: ByteArray, m: String) = b.size >= 4 && String(b, 0, 4, Charsets.US_ASCII) == m

private sealed interface Inbox {
    data class Request(val bytes: ByteArray, val index: Long, val epoch: ULong) : Inbox
    data class Notice(val title: String, val body: String) : Inbox
}

/** Open a witness request (someone asks me) or a reply (someone answered me). */
@Composable
private fun WitnessInbox(app: SakshiApp) {
    val ctx = LocalContext.current
    val d = app.repo.device.collectAsState().value ?: return
    var item by remember { mutableStateOf<Inbox?>(null) }
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        uri ?: return@rememberLauncherForActivityResult
        val bytes = ctx.contentResolver.openInputStream(uri)!!.use { it.readBytes() }
        item = when {
            isMagic(bytes, "SKWQ") -> runCatching { d.checkWitnessRequest(bytes) }.fold(
                { Inbox.Request(bytes, it.recordIndex.toLong(), it.epoch) },
                {
                    Inbox.Notice(
                        "Not for you",
                        "This request does not match any encounter on this phone, or it was not sent by the person you met. Nothing was shared.",
                    )
                },
            )
            isMagic(bytes, "SKWR") -> runCatching { d.acceptWitnessResponse(bytes) }.fold(
                { ok ->
                    val i = ok.recordIndex.toLong()
                    app.repo.saveWitnessOpening(i, ok.opening)
                    val who = app.repo.peerCard(i)?.title() ?: "${short(ok.witnessId)}…"
                    Inbox.Notice("Witness named", "$who is now the named witness of encounter #$i, and will be included in proofs you build for it.")
                },
                { Inbox.Notice("Reply not accepted", "It does not match any of your encounters, or it was not made by the person you met.") },
            )
            else -> Inbox.Notice("Not a witness file", "Open a Sakshi witness request (.sakshi-wreq) or reply (.sakshi-wrep).")
        }
    }
    OutlinedButton({ pick.launch(arrayOf("*/*")) }, Modifier.fillMaxWidth().padding(bottom = 6.dp)) {
        Icon(painterResource(R.drawable.ic_file_open), null, Modifier.size(18.dp))
        Spacer(Modifier.width(8.dp))
        Text("Open request or reply")
    }
    when (val it = item) {
        is Inbox.Request -> {
            val who = app.repo.peerCard(it.index)?.title() ?: "The person you met"
            AlertDialog(
                onDismissRequest = { item = null },
                title = { Text("Witness request") },
                text = {
                    Text(
                        "$who asks you to confirm you were with them on ${epochFriendly(it.epoch)} (encounter #${it.index}). " +
                            "If you agree, Sakshi gives them your opening for that minute: it links your identity key to that meeting, " +
                            "and they can show it in their proofs. Agree only if you were there.",
                    )
                },
                confirmButton = {
                    Button({
                        val req = it
                        item = null
                        runCatching { d.witnessResponse(req.bytes) }
                            .onSuccess { resp ->
                                shareBytes(ctx, resp, "witness-reply-${req.index}.sakshi-wrep", "Sakshi witness reply. $OPEN_IN_SAKSHI")
                            }
                            .onFailure { e -> item = Inbox.Notice("Could not answer", e.message ?: "unknown error") }
                    }) { Text("Agree and send") }
                },
                dismissButton = { TextButton({ item = null }) { Text("Decline") } },
            )
        }
        is Inbox.Notice -> AlertDialog(
            onDismissRequest = { item = null },
            title = { Text(it.title) },
            text = { Text(it.body) },
            confirmButton = { TextButton({ item = null }) { Text("OK") } },
        )
        null -> {}
    }
}

// ============================== Verify ==============================

@Composable
fun VerifyScreen(app: SakshiApp, modifier: Modifier) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var bytes by remember { mutableStateOf<ByteArray?>(null) }
    var report by remember { mutableStateOf<VerifyReport?>(null) }
    var notes by remember { mutableStateOf<List<String>>(emptyList()) }
    var allowUnranged by remember { mutableStateOf(false) }
    var working by remember { mutableStateOf(false) }
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        uri ?: return@rememberLauncherForActivityResult
        bytes = ctx.contentResolver.openInputStream(uri)!!.use { it.readBytes() }
        report = null
        notes = emptyList()
    }
    Column(modifier.screen().verticalScroll(rememberScrollState())) {
        ScreenHeader("Verify", "Check someone's proof against public anchors")
        SectionCard {
            Muted("Checks the signatures, the chain links and both public anchors. Uses the internet only for the two anchor lookups.")
            Button({ pick.launch(arrayOf("*/*")) }, Modifier.fillMaxWidth()) {
                Icon(painterResource(R.drawable.ic_file_open), null, Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text("Open proof file")
            }
            SettingRow("Accept Bluetooth-only proofs", "Strict verifiers reject them: no distance was measured.", allowUnranged) { allowUnranged = it }
        }
        report?.let { r -> ResultBanner(r, notes) }
        bytes?.let { b ->
            val ev = remember(b) { runCatching { inspectProof(b) }.getOrNull() }
            SectionCard("Contents", R.drawable.ic_file_open) {
                if (ev == null) Text("Not a Sakshi proof file.", color = MaterialTheme.colorScheme.error)
                ev?.forEachIndexed { i, e ->
                    if (i > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    InfoRow("Evidence", "#$i, ${b.size} bytes")
                    InfoRow("Prover", short(e.prover) + "…", mono = true)
                    InfoRow("Witness", e.witness?.let { short(it) + "…" } ?: "anonymous", mono = e.witness != null)
                    InfoRow("Minute", epochTime(e.epoch))
                    InfoRow("Distance", if (e.rttNs == unranged()) "not measured (UNRANGED)" else "${e.rttNs} ns")
                }
                Button({
                    working = true
                    scope.launch {
                        val (anchors, n) = withContext(Dispatchers.IO) { lookups(ev ?: emptyList()) }
                        notes = n
                        report = verifyProof(b, anchors, VerifyPolicy(if (allowUnranged) unranged() else 100uL, 86_400uL, 1u, false))
                        working = false
                    }
                }, enabled = ev != null && !working, modifier = Modifier.fillMaxWidth()) {
                    Text(if (working) "Looking up anchors…" else "Look up anchors and verify")
                }
                if (working) LinearProgressIndicator(Modifier.fillMaxWidth())
            }
        }
        if (bytes == null) {
            EmptyState(R.drawable.ic_verified, "No proof opened", "Open a .sakshi file someone shared with you. The verdict uses times this phone looks up itself, never times from the file.")
        }
        Spacer(Modifier.height(16.dp))
    }
}

@Composable
private fun ResultBanner(r: VerifyReport, notes: List<String>) {
    val c = MaterialTheme.colorScheme
    val bg = if (r.ok) c.tertiaryContainer else c.errorContainer
    val fg = if (r.ok) c.onTertiaryContainer else c.onErrorContainer
    SectionCard(container = bg) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(painterResource(if (r.ok) R.drawable.ic_check_circle else R.drawable.ic_cancel), null, Modifier.size(36.dp), tint = fg)
            Spacer(Modifier.width(12.dp))
            Column {
                Text(if (r.ok) "PASS" else "FAIL", style = MaterialTheme.typography.headlineSmall, color = fg)
                Text(if (r.ok) "The proof checks out" else "The proof was rejected", style = MaterialTheme.typography.bodyMedium, color = fg)
            }
        }
        r.reason?.let { Text(it, style = MaterialTheme.typography.bodyMedium, color = fg) }
        if (r.notBefore != null || r.notAfter != null) {
            Surface(shape = MaterialTheme.shapes.medium, color = c.surfaceContainerLowest.copy(alpha = 0.7f)) {
                Row(Modifier.fillMaxWidth().padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Muted("Not before")
                        Text(r.notBefore?.let { time(it.toLong()) } ?: "–", style = MaterialTheme.typography.bodyMedium)
                    }
                    Text("→", style = MaterialTheme.typography.titleLarge, color = c.onSurfaceVariant, textAlign = TextAlign.Center)
                    Column(Modifier.weight(1f).padding(start = 12.dp)) {
                        Muted("Not after")
                        Text(r.notAfter?.let { time(it.toLong()) } ?: "–", style = MaterialTheme.typography.bodyMedium)
                    }
                }
            }
        }
        r.prover?.let { InfoRow("Prover", short(it) + "…", mono = true) }
        r.namedWitnesses.forEach { InfoRow("Witness", short(it) + "…", mono = true) }
        r.evidence.forEachIndexed { i, e -> e.error?.let { InfoRow("Evidence #$i", it) } }
        notes.forEach { Text(it, style = MaterialTheme.typography.bodySmall, color = fg) }
        Text(
            "Window limit used: 24 h, because Bitcoin confirmation of the anchor-out usually takes hours.",
            style = MaterialTheme.typography.bodySmall, color = fg,
        )
    }
}

/** The verifier's own lookups: drand for anchor-in, OpenTimestamps + Bitcoin for anchor-out. */
private fun lookups(ev: List<uniffi.sakshi_ffi.EvidenceSummary>): Pair<List<AnchorTime>, List<String>> {
    val out = mutableListOf<AnchorTime>()
    val notes = mutableListOf<String>()
    for (e in ev) {
        runCatching { Anchors.verifyBeacon(e.beacon, e.beaconHint) }
            .onSuccess { t ->
                if (t != null) { out += AnchorTime(AnchorKind.BEACON, e.beacon, t.toULong()); notes += "anchor-in: drand confirmed, ${time(t)}" }
                else notes += "anchor-in: not confirmed by drand"
            }.onFailure { notes += "anchor-in lookup failed: ${it.message}" }
        runCatching { Anchors.verifyPublished(e.publishedHead, e.publishedHint) }
            .onSuccess { r ->
                r.unixSecs?.let { out += AnchorTime(AnchorKind.PUBLISHED, e.publishedHead, it.toULong()) }
                notes += "anchor-out: ${r.unixSecs?.let { time(it) } ?: "no time yet"} (${r.detail})"
            }.onFailure { notes += "anchor-out lookup failed: ${it.message}" }
    }
    return out to notes
}
