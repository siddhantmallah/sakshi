# Sakshi Bluetooth LE binding, version 1 (for wire version 2)

Status: implemented by the Android app (`android/`) and the laptop peer
(`eval/blepeer`). Experimental.

This document says how the six messages of SPEC 5.5 travel over Bluetooth
LE GATT. Bluetooth LE carries the bytes; it does **not** bound distance. A
record made over this binding without UWB or Channel Sounding has
`rtt_ns = UNRANGED` (SPEC 5.4). The GATT round-trip time the binding
measures is a **proximity hint** shown in the app and logged for evaluation.
It is never written into a signed record, because relays of encrypted BLE
links have been shown with only milliseconds of added latency.

## Roles

| Sakshi role | BLE role | Does |
| --- | --- | --- |
| Initiator A | GATT client (central) | Scans, connects, writes |
| Responder B | GATT server (peripheral) | Advertises, accepts, indicates |

A responder runs at most one handshake at a time (SPEC 5.3) and refuses a
second connection while one is active.

## Identifiers

| Item | UUID |
| --- | --- |
| Service | `7e3a0001-5a6b-4b53-8a4b-53414b534849` |
| RX characteristic (client writes, with response) | `7e3a0002-5a6b-4b53-8a4b-53414b534849` |
| TX characteristic (server indicates) | `7e3a0003-5a6b-4b53-8a4b-53414b534849` |

## Advertising and privacy

- Advertisement: flags and the 128-bit service UUID. Scan response: service
  data for the service UUID holding an 8-byte random token.
- The token is drawn fresh every epoch (60 s) and advertising is restarted
  with it. The device name and TX power are **not** advertised.
- The link-layer address must also change (SPEC 5.6). Android's public API
  gives an app no direct control of the advertising address, but each new
  advertising set gets a new private address. Measured on a Samsung
  SM-S948B, Android 17 (`eval/run_adverts.sh`): restarting the set every
  epoch gave one new address per epoch, with no token shared between
  addresses. Re-check this per platform.
- Advertising is NOT restarted while a peer is connected: on Android 17,
  stopping the set a client connected through detaches the GATT server from
  that connection.

## Framing

Each GATT value (a write to RX or an indication on TX) is one fragment:

    header (1 byte) || payload

`header` bit 7 is FIN (last fragment of a message); bits 0..6 are a
fragment counter starting at 0 for each message. A receiver concatenates
payloads until FIN and MUST reject a counter that is out of order. The
sender chooses the payload size: a GATT value is at most min(ATT_MTU - 3,
512) bytes including the header. The laptop peer writes 512-byte values
(Windows falls back to a prepared, long write if the MTU is smaller), and the
Android server accepts prepared writes. A message is at most 4,096 bytes.

A message whose first byte is the wire version (0x02) is a SPEC 5.5
protocol message. A message whose first byte is 0xA0 is a binding control
message:

| Bytes | Meaning |
| --- | --- |
| `A0 01` + 8 bytes | PING: reply with PONG carrying the same 8 bytes |
| `A0 02` + 8 bytes | PONG |
| `A0 03` | PINGS_DONE: the responder finished its own round trips |
| `A0 04` + u16 | MTU: the client's negotiated ATT_MTU, sent before Hello. Needed because Android's GATT server callback does not report an MTU that was exchanged before the app's server was attached to the link (seen on Android 17). The server also takes any received write of n bytes as proof of ATT_MTU >= n + 3, and never sends a value larger than min(ATT_MTU - 3, 512) |
| `A0 10` + UTF-8 | ABORT with a reason |
| `A0 20` + opening | Optional: the sender's opening, sent only if its owner chose to be named |
| `A0 21` + sealed card | Optional: the sender's contact card, sealed under the handshake's card key (SPEC 5.7) |
| `A0 22` | EXTRAS_DONE: the sender has nothing more to send after the handshake |

## Sequence

    A: write   MTU
    A: write   Hello_A
    B: indicate Hello_B
    A: write   Head_A
    B: indicate Head_B
    B: indicate PING  -> A: write PONG      (K times; B's own measurement)
    B: indicate PINGS_DONE
    A: write   PING   -> B: indicate PONG  (K times; A's own measurement)
    A: write   Sign_A
    B: indicate Sign_B                     (B has committed)
    A commits.
    each side: OPENING (optional), CARD (optional), EXTRAS_DONE
    each side reads the other's until EXTRAS_DONE or 2.5 s, then may disconnect.

Older peers send no EXTRAS_DONE; the timeout covers them. Nothing after the
commit can change the record, so a failure there is only logged.

K defaults to 5. Each side keeps the minimum of its own K round trips as
its hint. With UWB or Channel Sounding the ranging exchange happens at the
same point, keyed by `H("sakshi/v2/ranging", channel_key)`, and its result
becomes `rtt_ns` in the record.

## What is counted as "bytes on the air" in the evaluation

- Protocol bytes: the six SPEC 5.5 messages (452 classical, 7,916 hybrid).
- GATT value bytes: protocol plus control messages plus 1 header byte per
  fragment.
- Not counted: ATT/L2CAP/link-layer headers, retransmissions, advertising.
  Measuring those needs a radio sniffer, which was not used.
