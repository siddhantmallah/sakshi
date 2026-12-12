# Paper updates from the implementation and evaluation of 2026-12-12

Replacement text for Sakshi-paper-IEEE.tex. Every number here comes from a
file in `eval/results/` (or from a test that asserts it), produced by the
named script on the named device. Where something could not be measured, the
text says "not measured" and why. Nothing is estimated unless it is labelled
"computed".

## 0. Provenance

| Quantity | Value | Source file | Produced by | Device, date |
| --- | --- | --- | --- | --- |
| Tests | 45 pass (42 core, 3 FFI) | – | `cargo test --workspace --release` | laptop, 2026-12-12 |
| Clippy | no warnings with `-D warnings` | – | `cargo clippy --workspace --all-targets -- -D warnings` | laptop, 2026-12-12 |
| Record, proof and gathering sizes | 368 / 865 / 64,833 / 2,787 B; hybrid 7,832 / 23,257 B | `eval/results/demo-2026-12-12T*.txt` | `cargo run --release` | deterministic |
| Bytes on the air per handshake (protocol) | 452 / 7,916 B | `tests/postquantum.rs` asserts 7,916; constants in `src/session.rs` | `cargo test` | deterministic |
| Proof file sizes (no hints) | 895 / 23,287 B | stderr of `sakshi bench` | `eval/run_bench.sh host` | deterministic |
| Proof file with real anchor hints | 2,343 B | `eval/results/e2e-1/proof.bin` | `eval/anchor_e2e.py start` | laptop, 2026-12-12 |
| Crypto timings, laptop, 3 runs | see Table B | `eval/results/bench-host-laptop-2026-12-12T0657*Z.csv`, `...T0658*Z.csv` | `eval/run_bench.sh host` | Intel Core Ultra 7 258V, Windows 11, AC power |
| drand fetch, OpenTimestamps submit | 1,732 ms, 2,415 ms (n = 1 each) | `eval/results/anchors_e2e.csv` | `eval/anchor_e2e.py start` | laptop, home connection, 2026-12-12 |
| OpenTimestamps receipts | 242 and 205 B | same | same | same |
| Phone radio features | BLE, BLE Channel Sounding, UWB reported | `adb shell pm list features` | – | Samsung SM-S948B, Android 17 (API 37), build CP4A.261205.008 |

Everything that needs the phone on the radio (handshake latency over
Bluetooth, failure rate against distance and walls, RTT distribution,
battery, address rotation, attacks over the air, timings on the phone's
CPU) is **not measured**: the phone disconnected from the laptop after the
first app build and did not return during the session. The scripts are
written and committed (`eval/run_ble.sh`, `run_attacks.sh`,
`run_battery.sh`, `run_adverts.sh`, `run_bench.sh phone`); see section 7.

---

## 1. Section 10, "Prototype and evaluation" (replace the section)

The reference implementation is a Rust workspace of two crates. `sakshi` is
the protocol core: identities, the handshake state machines, chains,
anchors, proofs, verification and a canonical binary encoding of proofs and
device state. `sakshi-ffi` exposes a small API to Kotlin through UniFFI. It
contains no protocol logic: the Android app moves bytes over Bluetooth and
stores state, and every cryptographic decision is made by the core. The
open verifier is a command-line tool: `sakshi verify proof.bin --anchors
anchors.txt` prints the prover, the witnesses, the epoch, both anchors and
PASS or FAIL. It never takes a time from the proof file. Anchor times come
from the verifier's own lookups (`eval/fetch_anchors.py` queries drand and
OpenTimestamps and checks Bitcoin block headers).

All 45 tests pass: 14 attacks on the core, 5 on radio independence, 6 on
the post-quantum mode, 10 on handshake privacy and key binding, 6 on the
proof and state encoding, 1 unit test in the core and 3 on the FFI. The
encoding tests flip every byte of a proof file in turn and check that each
flip is rejected at decoding or at verification, and that every truncation
is rejected.

**Wire version 2.** The X25519 keys are now inside the signed transcript as
`xbind = H(xpk_A, xpk_B)` (section 8.3). The record grows by 32 bytes; the
messages on the air do not change.

**Table A. Sizes** (deterministic; `cargo run --release`, `sakshi bench`)

| Quantity | Classical | Hybrid |
| --- | --- | --- |
| Encounter record | 368 bytes | 7,832 bytes |
| Bytes on the air per handshake (six protocol messages) | 452 | 7,916 |
| One-witness evidence, nothing else between the anchors | 865 bytes | 23,257 bytes |
| Same, as a proof file (header, flags, counts) | 895 bytes | 23,287 bytes |
| Proof file with real drand and OpenTimestamps lookup hints | 2,343 bytes | not measured |
| Evidence with 1,999 other entries between the anchors | 64,833 bytes | – |
| Gathering proof, 4 members, 3 encounters | 2,787 bytes | – |

**Table B. Timing of the cryptographic core on a laptop.** Release build,
Intel Core Ultra 7 258V, Windows 11, on AC power, 12 December 2026, three
runs of `eval/run_bench.sh host`. The handshake is the six-message session
run in memory (X25519, ChaCha20-Poly1305, two signatures made and four
verified, both sides). Values are the range of the per-run medians and of
the per-run 99th percentiles. Classical n = 500 and hybrid n = 100 per run.

| Operation | Classical median | Classical p99 | Hybrid median | Hybrid p99 |
| --- | --- | --- | --- | --- |
| Handshake, both sides | 0.337 to 0.366 ms | 0.485 to 0.873 ms | 1.198 to 1.238 ms | 1.796 to 2.062 ms |
| Handshake, one side | 0.168 to 0.183 ms | 0.243 to 0.444 ms | 0.560 to 0.598 ms | 1.063 to 1.360 ms |
| Build and encode a one-witness proof | 0.084 to 0.089 ms | 0.104 to 0.118 ms | 0.673 to 1.840 ms | 0.949 to 2.057 ms |
| Decode and verify a one-witness proof | 0.177 to 0.188 ms | 0.218 to 0.255 ms | 0.511 to 0.564 ms | 0.574 to 0.780 ms |

The same timings on the phone's CPU were not measured (section 7). An
earlier, unrecorded run on the same laptop gave a classical median about
twice as high. Its raw file was overwritten, so it is not reported, but it
agrees with the first draft's note that timings vary by about a factor of
two between runs.

Cryptographic cost remains small next to a Bluetooth exchange. Proof size
still grows by 32 bytes per chain entry between the anchors.

### What the prototype does not show (replace the list)

- **Secure distance.** No ranging exchange inside the handshake. UWB and
  Channel Sounding capability is detected and shown, but every encounter
  made by the app is signed as UNRANGED and labelled "hint".
- **Real-radio performance.** Handshake latency over Bluetooth, failure
  rates against distance and walls, the round-trip-time distribution,
  battery cost and address rotation were not measured.
- **Bitcoin-confirmed anchor-out.** The first real chain head submitted to
  OpenTimestamps was still pending when this was written. The time from
  submission to a Bitcoin block, which sets the width of the time bracket,
  is not measured yet.
- **Formal proof.** The Tamarin model was updated for wire version 2 but
  has not been run (section 13).
- **Independent review.** None.

---

## 2. New subsection 10.x, "Android application"

**Architecture.** The app is written in Kotlin with Jetpack Compose and
links the Rust core as `libsakshi_ffi.so` (1.17 MB for arm64-v8a)
through UniFFI-generated bindings. Its layers are:

1. *Core (Rust).* Identity, chain, handshake state machines, proofs,
   verification, encodings. The app never builds or parses a protocol
   message itself.
2. *Storage.* The device state, which includes the identity key and the
   pseudonym seed, is serialised by the core and encrypted with AES-256-GCM
   under a key held in the Android Keystore, in StrongBox where present. The
   Keystore cannot hold the signing keys themselves: a fresh Ed25519 key is
   derived from the seed every 60 seconds, and the Keystore cannot do that
   derivation. The seed is therefore usable in app memory while the app
   runs. There is no server and no backup.
3. *Transport.* A Bluetooth LE binding (`docs/ble-binding.md`). The
   responder runs a GATT server and advertises the service UUID with an
   8-byte random token renewed every epoch; the device name is never
   advertised. The initiator connects as a GATT client. Messages are
   fragmented with a one-byte header, and the binding adds PING/PONG control
   messages so that each side measures its own GATT round trip. The app
   requests `BLUETOOTH_SCAN` with `neverForLocation` and no location
   permission.
4. *Anchors.* Before a meeting the app records the latest drand quicknet
   round (anchor-in). About two minutes after the last encounter it submits
   the chain head to two OpenTimestamps calendars and stores the receipts
   (anchor-out). A burst of encounters costs one submission.
5. *Ranging.* The app queries the Android 16 ranging service for UWB and
   Channel Sounding support and displays it. A distance is labelled
   "secure" only if it comes from ranging keyed by the handshake's ranging
   key `H("sakshi/v2/ranging", channel key)`, which wire version 2
   authenticates. That exchange is not implemented, so every encounter is
   labelled "hint".

**Screens and user flow.**

1. *Onboarding.* Explains what the app does and does not prove, and offers
   the post-quantum hybrid mode. "Create my identity" makes the keys and
   fetches the first beacon. *[Figure placeholder: onboarding screen]*
2. *Identity.* Long-term public key, post-quantum fingerprint, where the
   wrapping key lives (StrongBox, TEE or software), chain length and head,
   anchor counts, and buttons to fetch a beacon or publish the head now.
   Settings: accept Bluetooth-only (unranged) encounters, off by default as
   the specification requires; hybrid mode; and whether to let people you
   meet name you as their witness. *[Figure placeholder: identity screen]*
3. *Meet.* Shows the phone's ranging capabilities and the hint/secure
   rule. "Discoverable" advertises and accepts one handshake at a time;
   "Look for people nearby" lists Sakshi devices by their per-epoch token
   and signal strength, labelled "not a distance". Tapping *Meet* runs the
   handshake; the result line gives the record number and the Bluetooth
   round trip, marked as a hint. *[Figure placeholder: meet screen during a
   handshake]*
4. *Encounters.* Each encounter's minute, the peer's pseudonym, the role,
   the distance status (UNRANGED with the BLE round-trip hint, or a secure
   bound) and whether the witness agreed to be named. *[Figure placeholder:
   encounter list]*
5. *Proof export.* For one encounter: import the witness's opening or share
   your own, then build the proof. Proofs up to 2,953 bytes are shown as one
   QR code (byte mode, error-correction level L), and every proof can be
   shared as a file. *[Figure placeholder: proof QR code]*
6. *Verify.* Open a proof file. The app shows its contents, looks up the
   drand round and the OpenTimestamps receipts (upgrading them and checking
   the Bitcoin block header), runs the core verifier and shows PASS or FAIL
   with the time bracket. Accepting unranged proofs is a verifier choice and
   off by default. *[Figure placeholder: verify screen, PASS and FAIL]*

---

## 3. Section 6, "Networking and deployment" (replacements)

### 6.1 The local link: replace the last two paragraphs before "Scope of the distance claim"

The handshake messages are small. Classically they total 452 bytes in six
messages (106, 106, 50, 50, 74 and 66 bytes). The Bluetooth LE binding
(`docs/ble-binding.md`) carries each message as one or more GATT values,
each with a one-byte fragment header. *Computed* from the binding: with the
largest ATT MTU Android requests (517 bytes, 513-byte values), every
classical message is one value, and the hybrid messages need 3, 3, 1, 1, 5
and 5 values. Over the air the binding also sends PING/PONG control
messages, 10 bytes each, so that each side measures its own GATT round trip.
Handshake latency over Bluetooth, the negotiated MTU and the failure rate
were not measured (section 10).

Wire version 2 resolves the binding question left open in the first draft.
The transcript both devices sign now includes `xbind = H(xpk_A, xpk_B)`, so
both signatures confirm that the two sides used the same X25519 keys. A
man in the middle who replaces the keys can still read both sealed heads
before the handshake fails. But A and B then sign different transcripts, the
first signature check fails, and no record is made. The new test
`substituted_x25519_keys_break_the_handshake` runs exactly this attack, and
the same test fails if `xbind` is removed. The ranging key
`H("sakshi/v2/ranging", channel key)` is therefore confirmed by both
signatures and is session specific: a relay that splits the channel holds a
different ranging key on each side (asserted by the same test). Whether a
phone's ranging service accepts an application-supplied key decides whether
this can be used. Android's ranging API has a `sessionKeyInfo` field for UWB
with provisioned STS; using it inside the handshake is future work.

### 6.1 Scope of the distance claim: add after the first paragraph

In the Android app a Bluetooth-only encounter is signed with `rtt_ns =
UNRANGED`. The GATT round trip is stored next to the record as a local hint
and never enters the signed transcript, so no verifier can mistake it for a
bound. The app labels it "hint". The relay-delay experiment that would show
how far the hint moves under a relay was not run (section 10).

### 6.3 The anchor network: replace the section

The prototype uses two public services, neither run by the author.
Anchor-in is the drand quicknet beacon (one round every 3 seconds; the
beacon value is the round's 32-byte randomness, and its time follows from
the round number). Anchor-out is OpenTimestamps: the 32-byte chain head is
submitted to two calendars, which aggregate it into a Bitcoin transaction;
the "not after" time is the header time of the block that confirms it.
Neither service needs an account. Both see the requester's IP address; the
submitted head reveals nothing about the chain.

One end-to-end run on 12 December 2026 (`eval/anchor_e2e.py`) fetched a
drand round in 1,732 ms (3.5 s after the round was produced), and the
submission to two calendars took 2,415 ms in total and returned receipts of
242 and 205 bytes. These are single observations from one home connection,
not distributions. The receipts were still pending when this was written,
so the time to Bitcoin confirmation, and with it the achievable bracket
width, is not measured yet.

This changes the bracket arithmetic of the first draft. With
OpenTimestamps, "publishes within the hour" means the time of a Bitcoin
block, which comes after submission by the calendars' aggregation interval
plus confirmation time. A Bitcoin header time may also differ from real
time by up to about two hours under the consensus rules. The one-hour
default window in the prototype verifier will reject OpenTimestamps-anchored
proofs whenever confirmation takes longer than that. The app's verifier
therefore uses 24 hours, a policy choice rather than a measurement. A
transparency log that returns a signed timestamp at once would give tighter
brackets at the price of trusting its operator's clock.

The evidence now carries the lookup hints (the drand round and the
OpenTimestamps receipts), so a verifier needs no out-of-band information.
It still needs the network for the two lookups. Offline verification would
need the beacon's BLS signature check and the Bitcoin headers to be
available locally; neither is implemented.

### 6.4 Moving a proof to a verifier: replace the paragraph

A one-witness classical proof file is 895 bytes without lookup hints and
2,343 bytes with real drand and OpenTimestamps hints (measured). Both fit in
one QR code (at most 2,953 bytes in binary mode). The margin with hints is
about 600 bytes, so two witnesses' evidence will not fit. Hybrid proofs
(23,287 bytes) travel as files. Scanning reliability of a near-capacity QR
code on phone screens was not measured.

### 6.5 Failure modes: changes

- **Clock tolerance.** Unchanged in the core: both devices must be in the
  same 60-second epoch at every signing step. Over Bluetooth a handshake
  takes long enough that handshakes near a minute boundary may fail. The
  rate was not measured.
- **Denial of service.** The responder accepts one connection at a time and
  refuses others. Wrong-epoch Hellos are rejected before any signature
  work. Rate limiting is not implemented.
- **Battery.** Not measured (section 10). The app scans only after the user
  turns on "Look for people nearby", and keeps scanning until it is turned
  off; there is no duty cycling yet.

---

## 4. Section 13, "Limitations" (replace the list)

- **No formal proof.** The properties are argued and tested, not proved.
  The Tamarin model now covers wire version 2 and adds a `channel_agreement`
  lemma for the X25519 binding, but it still has not been run: Tamarin has
  no native Windows build and WSL was not installed on the machine used.
  The install steps are in `tamarin/README.md`. A static reading suggests
  that `head_secret_if_channel_unmodified` is stated too strongly, because a
  chain head is reused across sessions until the chain grows. That is a
  hypothesis for the tool to confirm.
- **No secure distance yet.** The app detects UWB and Channel Sounding but
  does not range inside the handshake. All encounters made with it are
  UNRANGED and are rejected by a verifier with a distance policy.
- **Real-radio evaluation incomplete.** The app, the Bluetooth binding, a
  laptop-side peer and the measurement scripts exist. Bluetooth latency,
  failure rates against distance and walls, round-trip-time distributions,
  battery cost, address rotation and the attacks over the air were not
  measured, because only one phone was available and it disconnected
  during the session. Phone-to-phone handshakes need a second phone.
- **The distance bound depends on hardware.** Unchanged (section 6.1).
- **Address rotation is not under the app's control.** Android's public
  API (API 36/37) gives an app no way to choose its advertising address. The
  system uses a resolvable private address on its own rotation schedule,
  which is not the 60-second epoch the specification asks for. The app
  rotates its token every epoch, but within one address period an observer
  can link tokens by address. How often the address changes was not
  measured.
- **Key storage.** The state is wrapped by a Keystore key, but the seed
  that derives every epoch key is in app memory while the app runs. Moving
  per-epoch derivation into secure hardware needs hardware that supports
  it.
- **Anchor latency.** OpenTimestamps gives a trustless "not after" time
  only after Bitcoin confirmation. The resulting bracket was not measured
  (section 6.3).
- **Residual privacy limits.** A peer or active attacker that completes a
  handshake, or an attacker that substitutes the X25519 keys and then
  aborts, learns the chain head. Handshakes within one epoch are linkable.
- **Unaudited post-quantum code.** Unchanged.
- **Collusion and key theft.** Unchanged.
- **Incomplete prior-art search.** Unchanged.

---

## 5. Consequential edits elsewhere in the paper

- Abstract, "Status of this version": add that a Kotlin Android app over
  the Rust core exists and real anchors are used. It is still true that no
  real-radio evaluation is reported and that the Tamarin model has not been
  run.
- Section 4.2, step 5: "appends the 336-byte co-signed record" → "368-byte
  record". Add to step 4: "and a hash of both X25519 keys".
- Section 8.3, last paragraph: replace the sentence that begins "The channel
  keys are also not inside the signed transcript" with: "Wire version 2
  signs a hash of both X25519 keys, so a key substitution makes the
  handshake fail (section 6.1)."
- Table of hybrid costs (old Table 15): record 7,800 → 7,832; proof 23,225
  → 23,257 (evidence) or 23,287 (file); handshake timings as Table B, with
  the hardware named.
- Old Table 14: record 336 → 368; proofs 833 → 865 and 64,801 → 64,833;
  gathering proof 2,691 → 2,787.
- Section 13.3, "Code and specification": "33 tests" → "45 tests"; add the
  Android app, the BLE binding document and the evaluation scripts.

---

## 6. What the results contradict in the current paper

1. **"All 33 tests pass" and the sizes 336, 833, 64,801, 2,691, 7,800 and
   23,225 bytes** are out of date after wire version 2: 45 tests, and 368,
   865, 64,833, 2,787, 7,832 and 23,257 bytes.
2. **Section 6.1 and section 8.3 say the channel keys are not in the
   transcript and that binding the ranging is an open item.** The binding
   itself is now done; only its use by a ranging radio remains open.
3. **Section 6.4: "A one-witness classical proof ... is 833 bytes ... fits
   in one code."** The evidence is 865 bytes, but a usable proof file that
   carries its anchor hints is 2,343 bytes. It still fits, with little
   margin.
4. **Section 6.3: the two-hour worst case and the one-hour default window.**
   With OpenTimestamps as the public log, "not after" is a Bitcoin block
   time, which follows submission by an unmeasured but non-trivial delay
   and may differ from real time by up to about two hours. The paper's
   bracket arithmetic assumed a log that timestamps at once.
5. **Section 8.3 and SPEC 5.6: "the radio link-layer address must rotate
   every epoch".** An Android app cannot do this through the public API.
   The requirement holds for the protocol; what it implies on Android is
   that a stable address persists for the system's rotation period.
6. **Table 15: hybrid handshake "1.7 to 1.9 ms" against classical "0.2 to
   0.3 ms" (a ratio of 6 to 9).** On the laptop, the session-level handshake
   measured 1.20 to 1.24 ms (hybrid) against 0.34 to 0.37 ms (classical)
   medians, a ratio of about 3.5. The quantity differs (the new benchmark
   includes X25519, AEAD and message encoding) and so does the CPU, so this
   is not a like-for-like contradiction. The ratio should not be quoted
   without the hardware. The narrated demo's in-memory handshake on the
   laptop took 0.27 ms classical and 1.26 ms hybrid in one run
   (`eval/results/demo-*.txt`).
7. **Section 10, "No key storage or mobile app."** Both now exist, with the
   Keystore limit described in section 2.
8. **Nothing measured contradicts the security claims.** The attack tests
   all still pass. The over-the-air attacks were not run.

---

## 7. Not measured, and why

| Item | Why | How to measure |
| --- | --- | --- |
| BLE handshake latency, bytes on the air (GATT), failure rate at 0.5/1/2/5/10 m, with and without a wall | The phone disconnected after the first build and did not return during the session; distances need someone to move the devices | `eval/run_ble.sh 1m-los` and so on, 30 handshakes per condition |
| RTT distribution | as above | same runs, `ble-rtt.csv` |
| Battery drain per hour of scanning | phone unavailable; needs an hour unplugged per mode | `eval/run_battery.sh scan 60` and `idle 60` |
| Classical vs hybrid cost on the phone's CPU | phone unavailable | `eval/run_bench.sh phone` |
| Replay, wrong-epoch Hello, tampered head, relay with added delay over the air | phone unavailable (all four pass as in-memory tests) | `eval/run_attacks.sh` |
| Advertising address rotation interval | phone unavailable | `eval/run_adverts.sh 60` |
| UWB / Channel Sounding ranging accuracy | ranging inside the handshake not implemented; needs two capable phones | – |
| Phone-to-phone handshake | needs a second phone | the app's Meet screen on both |
| Bitcoin confirmation delay of the anchor-out | still pending | `python eval/anchor_e2e.py finish --dir eval/results/e2e-1` |
| Tamarin results | tool not installed (no WSL) | `tamarin/README.md` |
| Link-layer bytes, retransmissions | needs a BLE sniffer | – |
| QR scanning reliability near 2,953 bytes | not attempted | – |
