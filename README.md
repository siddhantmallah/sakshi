# Sakshi

A serverless protocol for proof of presence: prove "I was with these devices
in this time window" without GPS, without a server, without revealing where.

This repository holds:

- the reference implementation in Rust (`src/`, `tests/`): the protocol
  core, a binary encoding of proofs, and the `sakshi verify` command;
- `ffi/`, a UniFFI layer that exposes the core to Kotlin, and `android/`,
  an Android app that meets other devices over Bluetooth LE
  (`docs/ble-binding.md`) and anchors to drand and OpenTimestamps;
- `eval/`, the scripts and raw data behind every measured number
  (`eval/results/`, summarised in `eval/results/SUMMARY.md`);
- `tamarin/`, a symbolic model of the handshake (not yet run).

| Meet | Encounters | Witness and proof | Verify |
| --- | --- | --- | --- |
| ![Meet](docs/screenshots/meet.png) | ![Encounters](docs/screenshots/encounters.png) | ![Witness and proof](docs/screenshots/witness.png) | ![Verify](docs/screenshots/verify.png) |

## Run it

```
cargo test --workspace # 54 tests: attacks, radios, post-quantum, handshake privacy, encoding, witnesses, FFI
cargo run --release    # narrated demo and timings
cargo run --release -- verify PROOF.bin --anchors anchors.txt
```

Building the Android app and running the evaluation: `BUILDING.md` and
`eval/README.md`.

## Read it in this order

| File | What it is |
| --- | --- |
| `SPEC.md` | The protocol, precise enough to reimplement |
| `src/identity.rs` | Long-term identity, per-epoch pseudonyms, openings |
| `src/encounter.rs` | The handshake and the device's signing rules |
| `src/session.rs` | Radio-independent handshake: bytes in, bytes out, plus the `Ranger` trait a new radio implements |
| `src/channel.rs` | X25519 key agreement and encrypted chain heads (SPEC 5.6) |
| `src/pq.rs` | ML-DSA-44 wrapper for hybrid post-quantum signatures |
| `src/contact.rs` | Optional contact cards exchanged after a handshake, sealed to that one meeting |
| `src/witness.rs` | Asking the person you met, later, to be named as your witness |
| `src/chain.rs` | The private hash chain and anchors |
| `src/proof.rs` | Building and verifying presence and gathering proofs |
| `src/sim.rs` | Simulated beacon, timestamp log and radio ranging |
| `tests/attacks.rs` | One executable attack per security claim |
| `tests/radios.rs` | The same handshake over three radios, one of them imaginary |
| `tests/postquantum.rs` | Hybrid mode against a simulated quantum forger |
| `tests/privacy.rs` | Chain heads never on the wire; no value repeats across epochs |
| `tests/witness.rs` | Cards and later witness requests, against moved, forged and replayed messages |
| `src/main.rs` | Demo |

## Status

Experimental. Not audited. The Android app meets over Bluetooth LE only, so
every encounter it records is UNRANGED: the Bluetooth round trip is a hint
of proximity, not a distance bound. Secure ranging (UWB or Channel
Sounding) is not integrated, and the Tamarin model has not been run.
Measured results and their limits are in `eval/results/` and
`eval/results/conditions.md`; see also SPEC.md sections 10 and 11.

## Licence

Apache License 2.0 (`LICENSE`). Copyright 2026 Siddhant Mallah (`NOTICE`).
