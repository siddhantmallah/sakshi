package org.sakshi.app.ui

import android.content.Intent
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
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
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.core.content.FileProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.sakshi.app.MainActivity
import org.sakshi.app.SakshiApp
import org.sakshi.app.anchors.Anchors
import org.sakshi.app.data.SecureStore
import uniffi.sakshi_ffi.AnchorKind
import uniffi.sakshi_ffi.AnchorTime
import uniffi.sakshi_ffi.SakshiException
import uniffi.sakshi_ffi.VerifyPolicy
import uniffi.sakshi_ffi.VerifyReport
import uniffi.sakshi_ffi.inspectProof
import uniffi.sakshi_ffi.unranged
import uniffi.sakshi_ffi.verifyProof
import uniffi.sakshi_ffi.wireVersion
import java.io.File

private fun Modifier.screen() = this.fillMaxSize().padding(horizontal = 16.dp)

// ============================== Onboarding ==============================

@Composable
fun OnboardingScreen(app: SakshiApp) {
    var hybrid by remember { mutableStateOf(false) }
    var working by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    Column(Modifier.screen().verticalScroll(rememberScrollState()).padding(top = 48.dp)) {
        Text("Sakshi", style = MaterialTheme.typography.displaySmall)
        Text("Proof that you were with someone, without GPS and without a server.", style = MaterialTheme.typography.titleMedium)
        Spacer(Modifier.height(16.dp))
        Section("How it works") {
            Text(
                "• Your phone makes a private identity. It is never broadcast; each minute you appear under a fresh pseudonym.\n" +
                    "• When you meet someone with Sakshi, both phones sign a record of the meeting over Bluetooth.\n" +
                    "• Records go into a private hash chain on this phone. Public anchors (a randomness beacon before, " +
                    "a timestamp after) bracket when it happened.\n" +
                    "• You decide later whether to show a proof, and to whom. It contains no location.\n" +
                    "• Bluetooth alone cannot prove distance. Encounters made without secure ranging are marked as such.",
            )
        }
        Section("Options") {
            Toggle("Post-quantum hybrid mode", "Adds ML-DSA-44 signatures. Records grow from 368 to 7,832 bytes.", hybrid) { hybrid = it }
        }
        Button(
            onClick = {
                working = true
                scope.launch {
                    withContext(Dispatchers.Default) { app.repo.createIdentity(hybrid) }
                    app.publisher.ensureFreshBeacon(0)
                }
            },
            enabled = !working,
            modifier = Modifier.fillMaxWidth().padding(vertical = 12.dp),
        ) { Text(if (working) "Creating…" else "Create my identity") }
        Text("Keys are wrapped by the Android Keystore. Nothing is uploaded.", style = MaterialTheme.typography.bodySmall)
    }
}

// ============================== Identity ==============================

@Composable
fun IdentityScreen(app: SakshiApp, modifier: Modifier) {
    val d = app.repo.device.collectAsState().value ?: return
    val v by app.repo.version.collectAsState()
    val pubStatus by app.publisher.status.collectAsState()
    val scope = rememberCoroutineScope()
    val keyInfo = remember { SecureStore.describe() }
    val anchors = remember(v) { d.anchors() }
    Column(modifier.screen().verticalScroll(rememberScrollState())) {
        Section("My identity") {
            Text("Never sent over the air. Shown to others only inside proofs you choose to share.", style = MaterialTheme.typography.bodySmall)
            Mono(hex(d.publicId()).chunked(16).joinToString(" "))
            if (d.isHybrid()) {
                Text("Post-quantum fingerprint", style = MaterialTheme.typography.labelLarge)
                Mono(hex(d.pqFingerprint()).chunked(16).joinToString(" "))
            }
            Field("Key storage", keyInfo)
            Field("Wire version", wireVersion().toString())
        }
        Section("Presence chain") {
            Field("Entries", d.chainLen().toString())
            Field("Head", short(d.chainHead()) + "…")
            Field("Beacons", anchors.count { it.kind == "beacon" }.toString())
            Field("Published", anchors.count { it.kind == "published" }.toString())
            app.publisher.beaconAgeSecs()?.let { Field("Last beacon", "${it / 60} min ago") }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton({ scope.launch { app.publisher.fetchBeacon() } }) { Text("Fetch beacon") }
                OutlinedButton({ scope.launch { app.publisher.publishNow() } }) { Text("Publish head") }
            }
            if (pubStatus.isNotEmpty()) Text(pubStatus, style = MaterialTheme.typography.bodySmall)
        }
        Section("Settings") {
            Toggle(
                "Accept Bluetooth-only encounters",
                "No secure distance measurement. Records are marked UNRANGED and strict verifiers reject them.",
                app.repo.acceptUnranged,
            ) { app.repo.acceptUnranged = it }
            Toggle("Hybrid post-quantum signatures", "Used when both phones have it on.", d.isHybrid()) { app.repo.hybrid = it }
            Toggle("Let people I meet name me as witness", "Sends them your opening for that minute after each meeting.", app.repo.shareOpening) { app.repo.shareOpening = it }
        }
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
    LazyColumn(modifier.screen()) {
        item {
            Section("Distance measurement on this phone") {
                Text(caps?.summary() ?: "Checking…", style = MaterialTheme.typography.bodySmall)
                Spacer(Modifier.height(6.dp))
                Text(
                    "This build measures the Bluetooth round trip only. That is a HINT of proximity, not a distance bound: " +
                        "a relay adds delay within normal variation. Encounters are signed as UNRANGED. UWB and Channel " +
                        "Sounding ranging inside the handshake are not implemented yet.",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            if (!granted) {
                Button({ ask.launch(MainActivity.PERMISSIONS) }) { Text("Allow nearby devices") }
                return@item
            }
            if (!app.repo.acceptUnranged) {
                Section("Bluetooth-only meetings are off") {
                    Text("This phone refuses unranged encounters (the protocol default). Turn on \"Accept Bluetooth-only encounters\" in Identity to meet over Bluetooth.")
                }
            }
            Section("Meet") {
                Toggle("Discoverable", "Advertise a fresh random token each minute and accept a handshake.", discoverable) {
                    if (it) meet.startDiscoverable() else meet.stopDiscoverable()
                }
                Toggle("Look for people nearby", "Scan for Sakshi devices.", scanning) { if (it) meet.startScan() else meet.stopScan() }
                if (busy) Text("Handshake in progress…", style = MaterialTheme.typography.bodyMedium)
                result?.let { Text(it, style = MaterialTheme.typography.bodyMedium) }
            }
        }
        items(nearby.values.sortedByDescending { it.rssi }) { n ->
            Card(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
                Row(Modifier.padding(12.dp)) {
                    Column(Modifier.weight(1f)) {
                        Text("Nearby device ${n.token.take(8)}")
                        Text("signal ${n.rssi} dBm (not a distance)", style = MaterialTheme.typography.bodySmall)
                    }
                    Button({ meet.meet(n.address) }, enabled = !busy) { Text("Meet") }
                }
            }
        }
        item { Text("Log", style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(top = 12.dp)) }
        items(events) { Text(it, style = MaterialTheme.typography.bodySmall) }
    }
}

// ============================== Encounters ==============================

@Composable
fun EncountersScreen(app: SakshiApp, modifier: Modifier, open: (Long) -> Unit) {
    val d = app.repo.device.collectAsState().value ?: return
    val v by app.repo.version.collectAsState()
    val records = remember(v) { d.records().reversed() }
    val meta = remember(v) { app.repo.meta() }
    LazyColumn(modifier.screen()) {
        item { Text("${records.size} encounter(s)", style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(vertical = 8.dp)) }
        items(records) { r ->
            val m = meta[r.index.toLong()]
            Card(Modifier.fillMaxWidth().padding(vertical = 4.dp).clickable { open(r.index.toLong()) }) {
                Column(Modifier.padding(12.dp)) {
                    Text(epochTime(r.epoch), style = MaterialTheme.typography.titleSmall)
                    Text("with pseudonym ${short(r.peerPseudonym)} · you were ${if (r.myRole == "A") "initiator" else "responder"}")
                    Text(
                        if (r.unranged) "Distance: not measured (UNRANGED). BLE round trip ${m?.hintRttUs?.let { "%.1f ms".format(it / 1000.0) } ?: "n/a"} — hint"
                        else "Distance bound: ${r.rttNs} ns round trip — secure",
                        style = MaterialTheme.typography.bodySmall,
                    )
                    if (app.repo.witnessOpening(r.index.toLong()) != null) Text("Witness agreed to be named", style = MaterialTheme.typography.bodySmall)
                    if (r.hybrid) Text("Hybrid post-quantum", style = MaterialTheme.typography.bodySmall)
                }
            }
        }
    }
}

@Composable
fun EncounterDetailScreen(app: SakshiApp, index: Long, modifier: Modifier, back: () -> Unit) {
    val ctx = LocalContext.current
    val d = app.repo.device.collectAsState().value ?: return
    val v by app.repo.version.collectAsState()
    val r = remember(v) { d.records().firstOrNull { it.index.toLong() == index } } ?: return
    var proof by remember { mutableStateOf<ByteArray?>(null) }
    var msg by remember { mutableStateOf<String?>(null) }
    val importOpening = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        uri ?: return@rememberLauncherForActivityResult
        val bytes = ctx.contentResolver.openInputStream(uri)!!.use { it.readBytes() }
        msg = try {
            val who = d.checkWitnessOpening(index.toULong(), bytes)
            app.repo.saveWitnessOpening(index, bytes)
            "Witness ${short(who)}… added."
        } catch (e: SakshiException) { "Not accepted: ${e.message}" }
    }
    fun share(bytes: ByteArray, name: String) {
        val dir = File(ctx.cacheDir, "proofs").apply { mkdirs() }
        val f = File(dir, name).apply { writeBytes(bytes) }
        val uri = FileProvider.getUriForFile(ctx, "org.sakshi.app.files", f)
        ctx.startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).apply {
            type = "application/octet-stream"
            putExtra(Intent.EXTRA_STREAM, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }, "Share"))
    }
    Column(modifier.screen().verticalScroll(rememberScrollState())) {
        TextButton(back) { Text("‹ Encounters") }
        Section("Encounter #$index") {
            Field("Minute", epochTime(r.epoch))
            Field("Your role", if (r.myRole == "A") "initiator" else "responder")
            Field("Their pseudonym", short(r.peerPseudonym) + "…")
            Field("Distance", if (r.unranged) "UNRANGED (Bluetooth only)" else "${r.rttNs} ns round trip")
            Field("Record", "${r.sizeBytes} bytes")
            Field("Witness", if (app.repo.witnessOpening(index) != null) "named" else "anonymous (does not count for verifiers)")
        }
        Section("Witness") {
            Text("A proof counts only named witnesses. Ask the other person to share their opening for this encounter.", style = MaterialTheme.typography.bodySmall)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton({ importOpening.launch(arrayOf("*/*")) }) { Text("Import their opening") }
                OutlinedButton({ share(d.openingForRecord(index.toULong()), "opening-$index.sakshi-opening") }) { Text("Share mine") }
            }
        }
        Section("Proof") {
            Button({
                msg = null
                proof = try { d.exportProof(index.toULong(), app.repo.witnessOpening(index)) } catch (e: SakshiException) { msg = e.message; null }
            }) { Text("Build proof") }
            proof?.let { p ->
                Text("${p.size} bytes", style = MaterialTheme.typography.bodyMedium)
                if (p.size <= QR_MAX_BYTES) {
                    val bmp = remember(p) { qr(p) }
                    Image(bmp.asImageBitmap(), "Proof QR code", Modifier.size(300.dp))
                } else {
                    Text("Too large for one QR code (max $QR_MAX_BYTES bytes); share it as a file.", style = MaterialTheme.typography.bodySmall)
                }
                OutlinedButton({ share(p, "presence-$index.sakshi") }) { Text("Share as file") }
            }
            msg?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
        }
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
        Section("Verify a proof") {
            Text("Checks signatures, chain links and both public anchors. Needs the internet for the anchor lookups only.", style = MaterialTheme.typography.bodySmall)
            OutlinedButton({ pick.launch(arrayOf("*/*")) }) { Text("Open proof file") }
            Toggle("Accept Bluetooth-only (unranged) proofs", "Strict verifiers reject them: no distance was measured.", allowUnranged) { allowUnranged = it }
        }
        bytes?.let { b ->
            val ev = remember(b) { runCatching { inspectProof(b) }.getOrNull() }
            Section("Contents") {
                if (ev == null) Text("Not a Sakshi proof file.")
                ev?.forEachIndexed { i, e ->
                    Field("Evidence", "#$i, ${b.size} bytes")
                    Field("Prover", short(e.prover) + "…")
                    Field("Witness", e.witness?.let { short(it) + "…" } ?: "anonymous")
                    Field("Minute", epochTime(e.epoch))
                    Field("Distance", if (e.rttNs == unranged()) "UNRANGED" else "${e.rttNs} ns")
                }
                Button({
                    working = true
                    scope.launch {
                        val (anchors, n) = withContext(Dispatchers.IO) { lookups(ev ?: emptyList()) }
                        notes = n
                        report = verifyProof(b, anchors, VerifyPolicy(if (allowUnranged) unranged() else 100uL, 86_400uL, 1u, false))
                        working = false
                    }
                }, enabled = ev != null && !working) { Text(if (working) "Looking up anchors…" else "Look up anchors and verify") }
            }
        }
        report?.let { r ->
            Section(if (r.ok) "PASS" else "FAIL") {
                r.reason?.let { Text(it) }
                r.prover?.let { Field("Prover", short(it) + "…") }
                r.namedWitnesses.forEach { Field("Witness", short(it) + "…") }
                r.notBefore?.let { Field("Not before", time(it.toLong())) }
                r.notAfter?.let { Field("Not after", time(it.toLong())) }
                r.evidence.forEachIndexed { i, e -> e.error?.let { Field("Evidence #$i", it) } }
                notes.forEach { Text(it, style = MaterialTheme.typography.bodySmall) }
                Text("Window limit used: 24 h, because Bitcoin confirmation of the anchor-out usually takes hours.", style = MaterialTheme.typography.bodySmall)
            }
        }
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
