# Sakshi

A serverless protocol for proof of presence: prove "I was with these devices
in this time window" without GPS, without a server, without revealing where.

This repository is the v0 reference implementation (Rust). It implements the
cryptographic core and simulates the radio and the public timeline.

## Run it

```
cargo test --workspace # 45 tests: attacks, radios, post-quantum, handshake privacy, encoding, FFI
cargo run --release    # narrated demo and timings
```

## Read it in this order

| File | What it is |
| --- | --- |
| `SPEC.md` | The protocol, precise enough to reimplement |
| `src/identity.rs` | Long-term identity, per-epoch pseudonyms, openings |
| `src/encounter.rs` | The handshake and the device's signing rules |
| `src/session.rs` | Radio-independent handshake: bytes in, bytes out, plus the `Ranger` trait a new radio implements |
| `src/channel.rs` | X25519 key agreement and encrypted chain heads (SPEC 5.6) |
| `src/pq.rs` | ML-DSA-44 wrapper for hybrid post-quantum signatures |
| `src/chain.rs` | The private hash chain and anchors |
| `src/proof.rs` | Building and verifying presence and gathering proofs |
| `src/sim.rs` | Simulated beacon, timestamp log and radio ranging |
| `tests/attacks.rs` | One executable attack per security claim |
| `tests/radios.rs` | The same handshake over three radios, one of them imaginary |
| `tests/postquantum.rs` | Hybrid mode against a simulated quantum forger |
| `tests/privacy.rs` | Chain heads never on the wire; no value repeats across epochs |
| `src/main.rs` | Demo |

## Status

Experimental. Not audited. The radio layer is simulated. See SPEC.md
sections 10 and 11 for limits and open work.
