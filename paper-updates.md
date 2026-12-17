# Paper updates from the implementation and evaluation of 2026-12-12

Replacement text for Sakshi-paper-IEEE.tex. Every number here comes from a
file in `eval/results/` (or from a test that asserts it), produced by the
named script on the named device. Where something could not be measured,
the text says "not measured" and why. Nothing is estimated unless it is
labelled "computed". `python eval/analyze.py` regenerates every table from
the raw CSVs; the conditions behind each label are in
`eval/results/conditions.md`.

## 0. Provenance

| Quantity | Source file | Produced by | Device |
| --- | --- | --- | --- |
| Tests (45) and clippy | – | `cargo test --workspace --release`, `cargo clippy --workspace --all-targets -- -D warnings` | laptop |
| Record and proof sizes | `eval/results/demo-*.txt` | `cargo run --release` | deterministic |
| Protocol bytes per handshake (452 / 7,916) | `tests/postquantum.rs` and `ble-runs.csv` | `cargo test`; `eval/run_ble.sh` | measured over the air too |
| Crypto timings, laptop, 3 runs | `bench-host-laptop-*.csv` | `eval/run_bench.sh host` | Intel Core Ultra 7 258V, Windows 11, AC power |
| Crypto timings, phone, 3 runs | `bench-phone-SM-S948B-*.csv` | `eval/run_bench.sh phone` | Samsung SM-S948B (Snapdragon SM8850), Android 17, build CP4A.261205.008, on USB power |
| BLE handshakes, RTT hints, attacks | `ble-runs.csv`, `ble-rtt.csv` | `eval/run_ble.sh`, `eval/run_attacks.sh` (laptop `blepeer` ↔ phone app) | laptop + phone, under 1 m, line of sight |
| Failure rate vs distance and walls | `ble-runs.csv`, `ble-rtt.csv` (labels `0.5m-los` … `10m-los`, `2m-wall`, `5m-wall`) | `eval/run_ble.sh <label>` | laptop + phone, phone unplugged |
| Key-storage save and load times | phone logcat (`SakshiStore`) | the app | phone |
| Battery, idle vs continuous scan (Table G) | `phone/battery_phone_v2.csv` (plan `battery-24h-20261216T0157Z`), `phone/bt-scanstats-20261217.txt` | `EvalService` plan `idle:60,scan:60` ×13 started with `adb shell am start-foreground-service` (as `eval/run_battery.sh plan`); `eval/analyze.py` | phone unplugged and locked overnight, 16–17 Dec 2026 |
| Phone side of the same handshakes | `phone/handshakes_phone.csv` | the app's EvalService | phone |
| Phone anchors | `phone/anchors_phone.csv` | the app | phone, home Wi-Fi |
| Real anchors end to end | `anchors_e2e.csv`, `e2e-*/` | `eval/anchor_e2e.py start/finish` | laptop, home connection |
| Advertising address rotation | `adverts.csv` | `eval/run_adverts.sh 30` | laptop scanning the phone |
| Phone capabilities | screenshot of the Meet screen; `adb shell pm list features` | the app's `RangingSupport` | phone |

All measurements except the battery run (16–17 December 2026) were taken on
12 December 2026 with one phone and one laptop. The phone was on a USB cable for the under-1 m runs and the attacks,
and unplugged for the distance and wall series. Distances were measured by
the operator with a tape (as instructed; not checked by the author of these
notes). The wall was interior brick; its thickness and each device's
distance from it were not recorded.

---

## 1. Section 10, "Prototype and evaluation" (replace the section)

The reference implementation is a Rust workspace of two crates. `sakshi` is
the protocol core: identities, handshake state machines, chains, anchors,
proofs, verification, and a canonical binary encoding of proofs and device
state. `sakshi-ffi` exposes a small API to Kotlin through UniFFI and
contains no protocol logic. The open verifier is a command-line tool:
`sakshi verify proof.bin --anchors anchors.txt` prints the prover, the
witnesses, the epoch, both anchors and PASS or FAIL. It never takes a time
from the proof file: anchor times come from the verifier's own lookups
(`eval/fetch_anchors.py` queries drand, upgrades OpenTimestamps receipts and
checks Bitcoin block headers).

All 45 tests pass: 14 attacks on the core, 5 on radio independence, 6 on
the post-quantum mode, 10 on handshake privacy and key binding, 6 on the
proof and state encoding, 1 unit test and 3 on the FFI. The encoding tests
flip every byte of a proof file in turn and check that each flip is rejected
at decoding or at verification, and that every truncation is rejected.

**Wire version 2.** The X25519 keys are now inside the signed transcript as
`xbind = H(xpk_A, xpk_B)` (section 8.3). The record grows by 32 bytes; the
messages on the air do not change.

**Table A. Sizes** (deterministic; `cargo run --release`, `sakshi bench`,
`eval/anchor_e2e.py`)

| Quantity | Classical | Hybrid |
| --- | --- | --- |
| Encounter record | 368 bytes | 7,832 bytes |
| Protocol bytes per handshake (six messages), also measured over the air | 452 | 7,916 |
| One-witness evidence, nothing else between the anchors | 865 bytes | 23,257 bytes |
| Same, as a proof file | 895 bytes | 23,287 bytes |
| Proof file with real drand and OpenTimestamps lookup hints (3 runs) | 2,203 to 2,343 bytes | not measured |
| Evidence with 1,999 other entries between the anchors | 64,833 bytes | – |
| Gathering proof, 4 members, 3 encounters | 2,787 bytes | – |

**Table B. Timing of the cryptographic core.** Release builds, three runs on
each device, n = 500 (classical) and n = 100 (hybrid) per run. The table
gives the range of the per-run medians and 99th percentiles. The handshake
is the six-message session run in memory (X25519, ChaCha20-Poly1305, two
signatures made and four verified). On the phone the benchmark runs as the
adb shell user, not inside the app process.

| Operation | Laptop, classical | Laptop, hybrid | Phone, classical | Phone, hybrid |
| --- | --- | --- | --- | --- |
| Handshake, both sides, median | 0.337 to 0.366 ms | 1.198 to 1.238 ms | 0.234 to 0.265 ms | 0.920 to 0.987 ms |
| Handshake, both sides, p99 | 0.485 to 0.873 ms | 1.796 to 2.062 ms | 0.701 to 0.833 ms | 1.406 to 1.560 ms |
| Build and encode a one-witness proof, median | 0.084 to 0.089 ms | 0.673 to 1.840 ms | 0.063 to 0.066 ms | 0.831 to 1.387 ms |
| Decode and verify a one-witness proof, median | 0.177 to 0.188 ms | 0.511 to 0.564 ms | 0.141 to 0.148 ms | 0.405 to 0.426 ms |
| Decode and verify, p99 | 0.218 to 0.255 ms | 0.574 to 0.780 ms | 0.150 to 0.156 ms | 0.417 to 0.546 ms |

Laptop: Intel Core Ultra 7 258V, Windows 11, AC power. Phone: Samsung
SM-S948B (Snapdragon SM8850), Android 17, on USB power, battery 87 % and
35 °C. An earlier, unrecorded laptop run gave a classical median about twice
as high; its raw file was overwritten, so it is not reported.

### 10.x Over-the-air evaluation (new subsection)

**Set-up.** One phone (the app as responder) and one laptop (`eval/blepeer`,
which runs the unmodified Rust core as initiator through the Windows
Bluetooth stack). Tables C to E were run under 1 m apart with line of sight,
a distance reported by the operator and not measured; Table F moves the
phone to measured distances and behind a wall. A run
starts with a scan, connects, runs the six protocol messages (plus K GATT
round trips per side as the proximity hint), and disconnects. Thirty runs
per condition. Records are signed UNRANGED (Bluetooth only).

**Table C. Handshakes over Bluetooth LE** (`ble-runs.csv`; the handshake
time runs from the first write to the commit on the laptop)

| Condition | Runs | Connected | Handshake succeeded once connected | Median handshake | p95 | Median connection set-up | Protocol bytes | GATT bytes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Classical, no hint round trips (K = 0) | 30 | 28 | 27 | 1,262 ms | 1,426 ms | 5,712 ms | 452 | 576 |
| Classical, K = 5 | 30 | 27 | 27 | 2,102 ms | 2,714 ms | 6,166 ms | 452 | 686 |
| Hybrid, K = 5 | 30 | 26 | 26 | 3,575 ms | 4,364 ms | 5,685 ms | 7,916 | 8,162 |

The one failure after connecting (classical, K = 0) was the phone refusing
to sign because the 60-second epoch changed during the handshake
(`WrongEpoch`). All other failures occurred before any Sakshi message: the
laptop heard no advertisement within 8 s (2 runs) or Windows did not
complete the connection (7 runs). Connection set-up by Windows, not the
protocol, dominates the time to an encounter. An earlier pair of
conditions (`desk-classical-k5/-k0`) had 6 connect failures each, all
caused by a harness fault (connecting to an address the phone had already
retired); they are kept in the raw data and documented in
`eval/results/conditions.md`.

Classical messages need one GATT value each (with K = 5: 14 writes and 14
indications per handshake, control messages included). Hybrid messages are fragmented
(20 writes and 20 indications). The handshake time is dominated by GATT
round trips at the connection interval Windows chose (60 ms in the phone's
log), not by cryptography, which costs under 1 ms (Table B).

**Table D. GATT round trip used as the proximity hint** (`ble-rtt.csv`;
laptop-measured write-to-indication round trip)

| Condition | n | min | median | p95 | max |
| --- | --- | --- | --- | --- | --- |
| Classical, K = 5 | 135 | 104.3 ms | 120.8 ms | 239.9 ms | 419.8 ms |
| Hybrid, K = 5 | 130 | 116.7 ms | 120.1 ms | 180.0 ms | 422.3 ms |
| Relay with 50 ms added | 130 | 119.0 ms | 209.4 ms | 461.4 ms | 1,228.4 ms |
| Relay with 500 ms added | 140 | 576.6 ms | 600.8 ms | 819.8 ms | 1,285.1 ms |

A Bluetooth round trip of 100 to 400 ms corresponds to nothing physical:
light covers 30,000 km in 100 ms. It is a connection-interval artefact, and
it confirms that the GATT round trip cannot serve as a distance bound.

**Table F. Failure rate against distance** (`ble-runs.csv`, `ble-rtt.csv`;
classical, K = 5, 30 runs per condition, phone unplugged). "Epoch" counts
handshakes the phone refused at signing with `WrongEpoch`; "rotation" counts
scan or connect failures that started between 2 s before and 9 s after a
minute boundary; "other" is everything else.

| Placement | Succeeded (95 % CI) | Median RSSI | Median handshake | p95 | GATT round trip, median (max) | Epoch | Rotation | Other |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 0.5 m, line of sight | 25/30 (0.66–0.93) | −42 dBm | 1,921 ms | 3,017 ms | 120.0 ms (1,800 ms) | 0 | 3 | 2 |
| 1 m, line of sight | 27/30 (0.74–0.97) | −63 dBm | 1,816 ms | 1,962 ms | 120.0 ms (182 ms) | 1 | 2 | 0 |
| 2 m, line of sight | 28/30 (0.79–0.98) | −63 dBm | 1,860 ms | 1,960 ms | 120.0 ms (181 ms) | 0 | 2 | 0 |
| 5 m, line of sight | 29/30 (0.83–0.99) | −59 dBm | 1,861 ms | 1,934 ms | 120.0 ms (217 ms) | 1 | 0 | 0 |
| 10 m, line of sight | 22/30 (0.56–0.86) | −60 dBm | 1,860 ms | 2,035 ms | 120.1 ms (181 ms) | 4 | 4 | 0 |
| 2 m, one interior brick wall | 26/30 (0.70–0.95) | −80.5 dBm | 1,861 ms | 3,045 ms | 120.2 ms (480 ms) | 1 | 2 | 1 |
| 5 m, same wall | 23/30 (0.59–0.88) | −91 dBm | 2,041 ms | 2,343 ms | 120.4 ms (241 ms) | 1 | 1 | 5 |

Up to 10 m in line of sight, and at 2 m through a brick wall, distance had no
visible effect: the handshake time, the round trip and the failure causes
were the same, and the confidence intervals overlap. RSSI did not fall
monotonically with distance (−63 dBm at 1 and 2 m, −59 dBm at 5 m).
Behind the wall at 5 m (−91 dBm) the link reached its edge: a scan right
after the run heard about a third as many advertisements as at close range,
and five failures were unrelated to the minute boundary (one scan miss,
three consecutive service-discovery disconnects, one connect failure).
The other failures in "other" are two scan misses at 0.5 m during which the
signal briefly fell to −92 dBm, consistent with the path being blocked; the
operator did not confirm this. The round trip stayed at 120 ms from 0.5 m to
5 m behind a wall, which is the clearest evidence that it carries no
distance information.

**Failures follow the epoch boundary, not distance.** Across all ten honest
over-the-air conditions (300 runs; Tables C and F), runs that started
between 2 s before and 9 s after a minute boundary failed far more often:

| Run started | Runs | Succeeded | Scan/connect failures | `WrongEpoch` at signing |
| --- | --- | --- | --- | --- |
| 2 s before to 9 s after a minute boundary | 57 | 38 | 19 | 0 |
| Any other time | 243 | 222 | 12 | 9 |

The window was chosen after looking at the data, so this is a description,
not a test. Four of the 12 failures outside it are just outside (9.6, 9.6
and 9.7 s after a boundary, and 2.7 s before one), so a slightly wider
window would show the clustering more strongly, not less.

All nine `WrongEpoch` refusals came from runs that started 49.8 to 53.8 s
into a minute: about 6 s of scan and connection set-up put the final Sign
message after the boundary. The connect failures cluster just after the
boundary, when the phone stops one advertising set and starts the next. Of
the 12 scan/connect failures away from the boundary, 5 are at 5 m behind
the wall and 2 are the 0.5 m scan misses. In the 10 m condition the run
cadence (about 9.6 s, shortened by each failure) happened to lock onto this
phase, which is why that condition shows 4 of each; the 10 m row is not
evidence of a distance effect. Accepting the adjacent epoch (section 6.5)
would remove the `WrongEpoch` refusals; the rotation failures need the
initiator to retry once on the new address.

**Table E. Attacks over the air** (`run_attacks.sh`; 30 runs each)

| Attack | Reached the phone | Rejected | Phone's reason |
| --- | --- | --- | --- |
| Replay of an earlier Hello_A and Head_A | 28 | 28 | `WrongEpoch` at Hello (25, replayed from an earlier minute), `BadChannel` at the head (3, same minute, new channel key) |
| Hello with an epoch two minutes old | 26 | 26 | `WrongEpoch` at Hello |
| One bit flipped in the sealed Head_A | 20 | 20 | `BadChannel` (AEAD failure) |
| Relay simulated by delaying every laptop write 50 ms | 26 | 2 | the 2 were `WrongEpoch` at signing; 24 records were made |
| Same, 500 ms | 28 | 5 | the 5 were `WrongEpoch` at signing; 23 records were made |

The relay rows are the point of the experiment: over Bluetooth alone a
relayed handshake completes. Its only visible effect is a larger GATT round
trip (Table D), which is within the range an honest link also shows. This
is why the app signs such records as UNRANGED and labels the hint "hint".
The relay was simulated in software on the laptop; no relay hardware was
used.

**Epoch boundaries.** The fraction of connected handshakes refused at
signing because the epoch changed mid-handshake rose with handshake
duration: 1 of 28 (classical, about 1.3 s), 2 of 26 (about 4.7 s with 50 ms
delays) and 5 of 28 (about 10 s with 500 ms delays). The phone's own log
over the whole session (239 handshake attempts, including the attacks)
shows 3 genuine boundary aborts at signing. Accepting the adjacent epoch
(section 6.5) would remove this failure mode.

**On the phone.** The phone's log of the under-1 m sessions
(`phone/handshakes_phone.csv`) gives a median of 1,799 ms from receiving
Hello_A to the confirmed Sign_B (n = 159 completed, all conditions
pooled).

**Table G. Battery, phone locked overnight** (`EvalService`, idle and a
continuous filtered `SCAN_MODE_LOW_LATENCY` scan alternating hourly;
`analyze.py`). Only stretches that were unplugged, screen off, Bluetooth
fully on and, for scan steps, with the scan registered are counted.

| Step | Mode | Stretch (IST, 17 Dec 2026) | Minutes | mAh | mAh per hour |
| --- | --- | --- | --- | --- | --- |
| 19 | idle | 01:39–02:44 | 65.0 | 30 | 28 |
| 20 | scan | 02:44–04:00 | 76.7 | 25 | 20 |
| 21 | idle | 04:00–05:00 | 60.0 | 20 | 20 |
| 22 | scan | 05:00–06:00 | 60.0 | 25 | 25 |
| 23 | idle | 06:00–07:01 | 60.1 | 15 | 15 |
| 24 | scan | 07:01–07:34 | 33.1 | 20 | 36 |
| all | idle | | 185 | 65 | 21.1 |
| all | scan | | 170 | 70 | 24.7 |

Android's Bluetooth statistics confirm the scan steps ran in LOW_LATENCY
mode for their whole length with no suspension (for example 02:44:15 to
04:00:59 and 05:00:59 to 06:00:59) and found no matching device. Bluetooth
stayed on all night. The phone was in deep sleep, so the service sampled
only 3 to 9 times an hour; drain is taken from the first and last sample of
each stretch.

The scan steps used 3.6 mAh/h more than the idle steps. That is within the
resolution of the measurement: the phone's charge counter moves in 5 mAh
steps, so each stretch's figure can be off by up to 5 mAh, about ±5 mAh/h
on each pooled rate. The idle hours also drifted down through the night
(28, 20, 15 mAh/h). On this phone, with the screen off and no Sakshi device
in range, a continuous filtered scan cost too little to separate from idle;
the data put it below about 14 mAh/h, about 0.3 % of the 5,000 mAh battery
per hour. The filter runs in the Bluetooth controller, so with nothing
matching the main processor is not woken. The run does not cover a scan
with matching devices nearby (each match wakes the processor), the screen
on, advertising or the Meet screen (advertise and scan), or other phones.
A day-long log with the phone in normal use (14 and 16 December) gave only
short stretches right after use and is not used.

### What the prototype does not show (replace the list)

- **Secure distance.** No ranging exchange inside the handshake. Every
  encounter is UNRANGED.
- **Range limits and other environments.** Line of sight was run to 10 m
  and one brick wall to 5 m, in one building, with one phone and a laptop as the
  second device. Where the link actually stops (beyond 5 m behind a wall)
  was not found.
- **Phone-to-phone.** Not run; needs a second phone.
- **Battery beyond one case.** Measured only for a filtered scan with the
  screen off and nothing matching in range (Table G), where its cost could
  not be separated from idle. Scanning among other Sakshi devices, with the
  screen on, and advertising were not measured.
- **Formal proof.** The Tamarin model was updated for wire version 2 but
  has not been run.
- **Independent review.** None.

---

## 2. New subsection 10.y, "Android application"

**Architecture.** The app is written in Kotlin with Jetpack Compose and
links the Rust core as `libsakshi_ffi.so` (1.17 MB, arm64-v8a) through
UniFFI-generated bindings.

1. *Core (Rust).* Identity, chain, handshake state machines, proofs,
   verification and encodings. The app never builds or parses a protocol
   message.
2. *Storage.* The device state, including the identity key and the
   pseudonym seed, is encrypted with AES-256-GCM under a random data key,
   which is itself encrypted under a Keystore key. On the SM-S948B the app
   reports that key as StrongBox-backed. The Keystore
   cannot hold the signing keys themselves, because a fresh Ed25519 key is
   derived from the seed every 60 seconds. So the seed is in app memory
   while the app runs. There is no server and no backup.
3. *Transport.* A Bluetooth LE binding (`docs/ble-binding.md`): GATT
   server as responder, GATT client as initiator, a one-byte fragment
   header, and control messages for the MTU and for the round-trip hint.
   The app advertises only the service UUID and an 8-byte random token,
   never its name. It requests `BLUETOOTH_SCAN` with `neverForLocation` and
   no location permission.
4. *Anchors.* The app records the latest drand quicknet round before
   meetings: 1,389 ms on the phone, one observation. About two minutes after
   the last of a burst of encounters it submits the chain head to two
   OpenTimestamps calendars: 4,003 ms on the phone for both, one
   observation. A burst of encounters costs one submission.
5. *Ranging.* The app queries the Android 16 ranging service. On the
   SM-S948B it reports UWB enabled, with configurations 1/2/3/4/6 including
   provisioned STS, and Bluetooth Channel Sounding enabled at **security
   level 1 only**. A distance is labelled "secure" only if it comes from
   ranging keyed by the handshake's ranging key. That exchange is not
   implemented, so every encounter is labelled "hint".

**What the phone taught the binding.** Five faults found on Android 17
shaped the binding, and a sixth the storage; each would break a deployment.

- Restarting advertising every epoch with a reused callback leaked
  advertising sets: four ran at once, each still broadcasting an old token.
- Android 17 ties a GATT server to the advertising set a client connected
  through. Stopping that set during a connection (the epoch rotation)
  detached the server, and the peer's next write failed with "invalid
  handle". Rotation is therefore paused while a peer is connected.
- Cancelling an extra link to the same host detached the server in the same
  way. The responder now binds its session to the first device that writes.
- The server is never told an MTU that was negotiated before the app's
  server was attached to the link. It fell back to 20-byte indications, and
  a handshake took 11 to 14 seconds. The client now declares its MTU in a
  control message, which cut the classical handshake to 1.3 to 2.1 s.
- A hybrid phone sends its 1,312-byte ML-DSA key in every Hello, even to a
  classical peer, as the specification says. Against a classical laptop
  this made the phone send 1,418 instead of 106 bytes in its Hello, for a
  record that is classical anyway.
- Sealing the whole device state inside StrongBox was slow: loading a
  266 KB state took 7,994 ms. A save triggered from a settings switch ran on
  the UI thread, Android declared the app not responding, and closing it
  killed the evaluation responder. StrongBox now wraps only a random 32-byte
  data key, and the state is sealed with that key in app memory: a save
  took 50 ms and a load 93 ms afterwards (one observation each). The
  protection still rests on the StrongBox key; the data key is in app
  memory while the app runs, like the seed it protects.

**Screens and user flow.**

1. *Onboarding.* Explains what the app proves and does not prove, and
   offers the hybrid mode. *[Figure placeholder: onboarding screen]*
2. *Identity.* Long-term key, post-quantum fingerprint, key storage
   (StrongBox on the test phone), chain and anchor counts, buttons to
   fetch a beacon or publish the head, and settings: accept Bluetooth-only
   encounters (off by default, as the specification requires), hybrid mode,
   and whether people you meet may name you as their witness. *[Figure
   placeholder: identity screen]*
3. *Meet.* The phone's ranging capabilities and the hint/secure rule, a
   "Discoverable" switch, a list of nearby Sakshi devices by per-epoch
   token and signal strength (labelled "not a distance"), and a *Meet*
   button per device. *[Figure placeholder: meet screen]*
4. *Encounters.* Each encounter's minute, the peer's pseudonym, the role,
   the distance status (UNRANGED with the Bluetooth hint) and whether the
   witness agreed to be named. *[Figure placeholder: encounter list]*
5. *Proof export.* Import the witness's opening or share yours, then build
   the proof. Proofs up to 2,953 bytes are shown as one QR code; every proof
   can be shared as a file. *[Figure placeholder: proof QR code]*
6. *Verify.* Open a proof file. The app looks up the drand round and the
   OpenTimestamps receipts itself, runs the core verifier and shows PASS or
   FAIL with the time bracket. *[Figure placeholder: verify screen]*

---

## 3. Section 6, "Networking and deployment" (replacements)

### 6.1 The local link: replace the two paragraphs before "Scope of the distance claim"

The handshake messages are small. Classically they total 452 bytes in six
messages (106, 106, 50, 50, 74 and 66 bytes); hybrid, 7,916 bytes. Both
totals were measured over the air. The Bluetooth LE binding
(`docs/ble-binding.md`) carries them as GATT writes and indications with a
one-byte fragment header. Under 1 m and line of sight, between a Windows
laptop and an Android 17 phone, a classical handshake took a median of
1,262 ms without hint round trips and 2,102 ms with five per side, and a
hybrid one 3,575 ms (section 10.x, Table C). From 0.5 to 10 m in line of
sight and at 2 m through a brick wall the classical handshake took a median of
1.8 to 1.9 s and 22 to 29 of 30 runs succeeded, with no trend in distance;
at 5 m behind the wall (−91 dBm) 23 of 30 succeeded and weak signal began
to cause failures of its own (Table F). Most failures fell at the minute
boundary, either an epoch refusal or a connection lost to the address
change. Connection set-up took longer than the handshake (medians 5.7 to
6.2 s). The GATT round trip, the only timing Bluetooth offers, had a median
of 120 ms. That is two connection intervals, and as a measure of distance it
means nothing.

Wire version 2 resolves the binding question left open in the first draft.
The transcript both devices sign now includes `xbind = H(xpk_A, xpk_B)`, so
both signatures confirm that the two sides used the same X25519 keys. A man
in the middle who replaces the keys can still read both sealed heads, but
the two sides then sign different transcripts and no record is made (test
`substituted_x25519_keys_break_the_handshake`; the test fails if `xbind` is
removed). The ranging key `H("sakshi/v2/ranging", channel key)` is
therefore confirmed by both signatures and is session specific. Using it
needs a ranging service that accepts an application key. Android's UWB
parameters have a `sessionKeyInfo` field for provisioned STS, which the test
phone supports. Its Channel Sounding reports security level 1 only, which
does not resist distance manipulation.

### 6.1 Scope of the distance claim: add after the first paragraph

Measured, not argued: a relay simulated by delaying every message by 50 ms
or 500 ms still produced co-signed records in 24 of 26 and 23 of 28
connected runs. The refusals were epoch-boundary refusals, not detection.
The GATT round trip rose from a 120 ms median to 209 and 601 ms, but the
honest link already ranged up to 420 ms. Bluetooth-only encounters are
therefore signed UNRANGED, and the round trip is stored only as a local
hint.

### 6.2 Address rotation (new paragraph; replaces the radio-address sentence in 8.3)

SPEC 5.6 requires the link-layer address to change every epoch, or the
address becomes the stable identifier that the encrypted heads were meant to
remove. Android's public API gives an app no direct control of its
advertising address. Measured on the SM-S948B (`eval/run_adverts.sh`, 26.7
minutes, 3,964 advertisement reports heard by the laptop), restarting the
advertising set at each epoch boundary does produce a new address each
epoch:

- 28 addresses and 28 tokens were seen. No token appeared under two
  addresses, and no address carried two tokens.
- In 25 of 26 full one-minute windows exactly one address had more than a
  few reports. The dominant address carried at least 93.4 % of a window's
  reports (median 98.3 %).
- The laptop first heard each new address 0.2 to 4.9 s after the minute
  boundary (median 1.1 s).

So the epoch, the token and the address change together, and an observer
cannot link two epochs by address. Two caveats. The rotation is paused
while a peer is connected, because Android 17 detaches the GATT server when
its advertising set stops (section 10.y); a long connection can stretch
one address across an epoch boundary. And this was measured on one phone
model and OS build; the behaviour comes from the Bluetooth stack, not the
specification, so it must be re-checked per platform.

### 6.3 The anchor network: replace the section

The prototype uses two public services, neither run by the author.
Anchor-in is the drand quicknet beacon: one round every 3 seconds; the
beacon value is the round's 32-byte randomness, and its time follows from
the round number. Anchor-out is OpenTimestamps: the 32-byte chain head is
submitted to two calendars, which aggregate it into a Bitcoin transaction.
The "not after" time is the header time of the confirming block. Neither
service needs an account. Both see the requester's IP address; the head
reveals nothing.

Measured on 12 December 2026 (laptop on a home connection; `anchor_e2e.py`;
phone figures from the app's own log):

- drand fetch: 1,732, 1,052 and 1,043 ms on the laptop (3 runs), and
  1,389 ms on the phone.
- OpenTimestamps submission to two calendars: 2,415, 2,857 and 2,423 ms on
  the laptop, and 4,003 ms on the phone. Receipts were 172 to 242 bytes per
  calendar.
- The first chain head was confirmed in Bitcoin block 979772, whose header
  time was 569 s after submission. The resulting bracket was 577 s wide,
  and the proof verified (PASS) against times the verifier looked up
  itself.
- The receipt was not yet upgradable 4 minutes after submission and was
  found upgraded at the next check, about 4 hours later.
- Two later submissions (35 s apart) were still pending 100 and 101
  minutes after submission and were found confirmed about 7 hours later.
  Both landed in the same block, whose header time was 4,162 and 4,127 s
  after submission; their brackets were 4,169 and 4,133 s wide, and both
  proofs verified (PASS).

Two consequences. First, the "not after" time varied from 9.5 to 69
minutes after submission in three runs, and it could not be checked for at
least an hour after submission in any of them. Second, a Bitcoin header time may
differ from real time by up to about two hours under the consensus rules,
so the bracket's precision is bounded by that, whatever the observed
delay. The app's verifier window is 24 hours, a policy choice. The
prototype's one-hour default would have accepted the measured proof.

The evidence now carries the lookup hints (the drand round and the
OpenTimestamps receipts). A verifier needs no out-of-band information, but
it needs the network for the two lookups.

### 6.4 Moving a proof to a verifier: replace the paragraph

A one-witness classical proof file is 895 bytes without lookup hints and
2,203 to 2,343 bytes with real hints (3 runs). Both fit in one QR code (at
most 2,953 bytes in binary mode), but the margin with hints is about 600
bytes, so two witnesses' evidence will not fit. Hybrid proofs (23,287
bytes) travel as files. QR scanning reliability near capacity was not
measured.

### 6.5 Failure modes: changes

- **Clock tolerance.** Measured: handshakes are refused when the epoch
  changes mid-handshake, at a rate that grows with handshake duration (1 in
  28 at about 1.3 s, 5 in 28 at about 10 s). Across 300 honest runs, all 9
  refusals came from runs started 49.8 to 53.8 s into a minute. Accepting
  the adjacent epoch would remove them.
- **Connection set-up and address rotation.** 26 of 300 honest runs failed
  to connect, 19 of them in runs started between 2 s before and 9 s after a
  minute boundary, when the responder changes address (19 of 57 such runs,
  against 7 of 243 at other times). These failures happen before the
  protocol starts; an initiator should rescan and retry once.
- **Denial of service.** The responder serves one session at a time,
  bound to the first device that writes, and ignores writes from others.
  Wrong-epoch Hellos are rejected before any signature work (26 of 26
  measured). Rate limiting is not implemented.
- **Battery.** A continuous filtered scan with the screen off and nothing
  matching in range cost no more than idle within the counter's
  resolution: 24.7 against 21.1 mAh/h, so below about 14 mAh/h (Table G).
  Scanning near other Sakshi devices and advertising were not measured.

---

## 4. Section 13, "Limitations" (replace the list)

- **No formal proof.** The Tamarin model covers wire version 2 and adds a
  `channel_agreement` lemma, but has not been run: Tamarin has no native
  Windows build and WSL was not installed. The steps are in
  `tamarin/README.md`. A static reading suggests that
  `head_secret_if_channel_unmodified` is stated too strongly, because a
  chain head is reused across sessions; this is a hypothesis for the tool.
- **No secure distance.** Every encounter made with the app is UNRANGED.
  The test phone offers UWB with provisioned STS, which could carry the
  handshake's ranging key. Its Channel Sounding offers only security level
  1. Neither is integrated.
- **Narrow real-radio evaluation.** One phone and one Windows laptop, 30
  runs per condition, line of sight to 10 m and one interior brick wall to
  5 m, in one building; the wall's thickness was not recorded. Other phones,
  phone-to-phone handshakes and the range limit were not measured. Battery
  was measured for one case only: a filtered scan, screen off, nothing
  matching in range, one night.
- **The relay is simulated.** The relay experiment delays messages in
  software; it shows what the hint does, not how real relay hardware
  performs.
- **The distance bound depends on hardware.** Unchanged (section 6.1).
- **Address rotation depends on the platform.** On the test phone the
  advertising address changed every epoch (section 6.2), but only because
  the app restarts its advertising set; no API guarantees it, and rotation
  pauses during a connection.
- **Key storage.** The wrapping key is in StrongBox, but the seed that
  derives every epoch key is in app memory while the app runs.
- **Anchor latency.** In three runs the Bitcoin header time was 9.5, 69
  and 69 minutes after submission, and none could be verified within the
  first hour.
- **Residual privacy limits.** A peer, or an attacker who substitutes the
  X25519 keys before the handshake fails, learns the chain head.
  Handshakes within one epoch are linkable.
- **Unaudited post-quantum code; collusion and key theft; incomplete
  prior-art search.** Unchanged.

---

## 5. Consequential edits elsewhere in the paper

- Abstract, "Status of this version": a Kotlin Android app over the Rust
  core exists, uses real public anchors, and was evaluated over Bluetooth
  against a laptop from 0.5 to 10 m and through a brick wall. Secure ranging is not integrated, and the
  Tamarin model has not been run.
- Section 4.2, step 5: "336-byte" → "368-byte"; step 4: add "and a hash of
  both X25519 keys".
- Section 8.3, last paragraph: replace "The channel keys are also not
  inside the signed transcript ..." with "Wire version 2 signs a hash of
  both X25519 keys, so a key substitution makes the handshake fail
  (section 6.1)." Replace the radio-address limit with section 6.2 above.
- Old Table 14: record 336 → 368; proofs 833 → 865 and 64,801 → 64,833;
  gathering 2,691 → 2,787; timings from Table B with the hardware named.
- Old Table 15: record 7,800 → 7,832; proof 23,225 → 23,257 (evidence) or
  23,287 (file); handshake timings from Table B.
- Section 13.3: "33 tests" → "45 tests"; add the Android app, the BLE
  binding document and `eval/`.

---

## 6. What the results contradict in the current paper

1. **Sizes and test count** (336, 833, 64,801, 2,691, 7,800, 23,225 bytes;
   33 tests) are out of date after wire version 2: 368, 865, 64,833, 2,787,
   7,832, 23,257 bytes; 45 tests.
2. **"The channel keys are not in the transcript; binding the ranging is
   open"** (sections 6.1, 8.3). The binding is done; only its use by a
   ranging radio remains open.
3. **"A one-witness classical proof is 833 bytes and fits in one QR code"**
   (section 6.4). The evidence is 865 bytes, but a proof file that carries
   its anchor hints is 2,203 to 2,343 bytes. It still fits, with about 600
   bytes to spare.
4. **The anchor bracket arithmetic** (section 6.3) assumed a log that
   timestamps at once. With OpenTimestamps the "not after" value was 9.5,
   69 and 69 minutes after submission in three runs, and could be verified
   only after more than an hour. Header times carry a consensus
   tolerance of about two hours.
5. **"Real Bluetooth timings depend on connection intervals and have not
   been measured"** (section 6.1). They are measured now: about 1.3 s for
   the classical handshake and 3.6 s for the hybrid one, dominated by GATT
   round trips.
6. **The paper's ranking of Channel Sounding as a ranging option for
   phones** (section 6.1 table). On the test phone it is available but only
   at security level 1, so it cannot give a secure bound there. Which
   phones offer level 4 needs checking.
7. **Hybrid cost ratio** (old Table 15: 1.7–1.9 ms against 0.2–0.3 ms, a
   ratio of 6–9). Measured ratios are about 3.5 (laptop) and 3.5 to 4
   (phone) for the session-level handshake. The quantity and hardware
   differ from the first draft's, so the ratio should always be quoted with
   both.
8. **"No key storage or mobile app"** (section 10). Both now exist, with the
   Keystore limit in section 10.y.
9. **"The radio address rotation ... has not been tested"** (sections 8.3,
   13). It has been tested: on the SM-S948B the address changed with every
   epoch (section 6.2). An earlier draft of these notes said Android offers
   no such control. That was wrong for this phone, where restarting the
   advertising set suffices, though the API makes no promise.
10. **"Clock tolerance ... honest phones near a minute boundary would fail"**
   (section 6.5) is not contradicted. It is confirmed and quantified, and
   the boundary also costs connections, because the address changes there
   (Table F).
11. **Nothing measured contradicts the security claims.** Every replay,
    wrong-epoch and tampered-head attempt that reached the phone was
    rejected. The relay result is what the paper already says about
    Bluetooth-only proximity.

---

## 7. Not measured, and why

| Item | Why | How to measure |
| --- | --- | --- |
| Range limit (where handshakes stop), other buildings, other wall materials (concrete, plasterboard) | 10 m behind the wall was not attempted | `eval/run_ble.sh 10m-wall` |
| Battery cost of scanning near other Sakshi devices, with the screen on, and of advertising (Meet screen) | only a filtered scan with the screen off and nothing in range was measured (Table G); earlier attempts on 12–14 Dec failed (plugged in, screen on, or Bluetooth switched off overnight; `eval/results/conditions.md`) | `eval/run_battery.sh plan idle:60,scan:60,...` overnight with a second device advertising the Sakshi service in range; for advertising, a `meet` plan after removing the partial wake lock `EvalService` holds in that mode (it keeps the CPU awake for laptop tests) |
| UWB / Channel Sounding ranging | not integrated; needs two capable phones | – |
| Phone-to-phone handshake | needs a second phone | the app's Meet screen on both |
| Hybrid proof file with real hints | not run | `anchor_e2e.py` with `sakshi-dev new --hybrid` |
| Tamarin results | tool not installed (no WSL) | `tamarin/README.md` |
| Link-layer bytes, retransmissions | needs a BLE sniffer | – |
| QR scanning reliability near 2,953 bytes | not attempted | – |

---

## 8. Identifying the witness and asking later (stage 1, 17 December 2026)

Not yet in `Sakshi-paper-IEEE.tex`. Suggested place: a paragraph in 10.4
and a sentence in 8.5 (consent).

**Problem.** An encounter shows only the peer's pseudonym for that minute,
so the owner cannot tell who it was with, and a witness counted only if
they had chosen in advance to send their opening at the meeting.

**Contact cards (SPEC 5.7).** After the record is committed, each side may
send a card it wrote itself (name, organisation, contact; 64, 64 and 128
bytes at most). The card is sealed with ChaCha20-Poly1305 under
`H("sakshi/v2/card", channel_key)`, with the record digest as associated
data and one nonce per direction. It is never part of a record or a proof
and proves nothing about the name. Over Bluetooth it travels as control
messages `A0 21` and `A0 22` (end of extras) after the commit.

**Asking later (SPEC 5.8).** A request names one record by digest and is
signed with the requester's ephemeral key from that record (141 bytes). The
witness's device answers only for a record it holds and only to the other
party, after its owner agrees; the response carries the opening (238 bytes
classical in the test below), which the requester checks against the
record, including the ML-DSA key in a hybrid record. Requests and responses
travel over any channel. The response is not encrypted.

**Tests.** 9 new (54 in all): 8 in `tests/witness.rs`, mostly attacks
(card moved to another encounter, wrong key, reflected, bit flips; forged
requester, stolen pseudonym, wrong record, wrong epoch, wrong-person or
stale opening, truncation), and one FFI end-to-end test.

**Functional check on the devices** (17 December 2026; SM-S948B and the
laptop, `blepeer --card`, a scratch copy of the laptop state; a check that
it works, not a measurement):

- 3 of 3 Bluetooth meetings exchanged cards both ways: the laptop opened the
  phone's card each time, and the phone listed the meetings under the
  laptop's card name.
- The phone asked the laptop to be named for an existing encounter; the
  laptop matched the request to its own record and answered; the phone
  accepted the reply. A newly created identity refused the same request.
- The laptop asked the phone; the app showed the request with the meeting's
  time, and after "Agree and send" the laptop accepted the reply and named
  the phone's identity key.

**Limits.** A card is self-asserted. The response is readable by whoever
carries it. Being named still reveals one long-term key, so proofs that
name the same witness can be linked. Verified identity (credentials from an
issuer the verifier trusts) and unlinkable naming are stage 2 and 3 work.
