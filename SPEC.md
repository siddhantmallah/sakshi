# Sakshi Protocol Specification, version 0 (draft); wire version 2

Status: experimental draft. Not reviewed by independent cryptographers. Do not
rely on it for anything that matters until it has been.

The words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## 1. Purpose

Sakshi lets a device owner prove to any third party the statement:

> "The device holding identity P was within radio range of the devices
> holding identities W1..Wn, at some time between T1 and T2."

without a server taking part in creating the evidence, without GPS, and
without the proof revealing where the meeting happened or whom else P met.

## 2. Roles and terms

| Term | Meaning |
| --- | --- |
| Device | A phone or other hardware running the protocol |
| Prover | The device owner who later presents a proof |
| Witness | The other device in an encounter |
| Verifier | Anyone checking a proof; holds no secrets |
| Epoch | A 60-second interval: `epoch = floor(unix_seconds / 60)` |
| Encounter | One completed handshake between two devices |
| Presence chain | A device's private append-only hash chain |
| Anchor-in | A public unpredictable value recorded in a chain |
| Anchor-out | A chain head published to a public timestamped log |
| Opening | Proof that a one-epoch pseudonym belongs to a long-term identity |

## 3. Cryptographic primitives and encoding

- Signatures: Ed25519 (RFC 8032). Public keys 32 bytes, signatures 64 bytes.
- Hash: SHA-256. `Hash` is 32 bytes.
- Integers are unsigned 64-bit, big-endian.
- Domain-separated hash:

```
H(tag, p1, ..., pn) = SHA-256( u32be(len(tag)) || tag ||
                               u32be(len(p1))  || p1  || ... )
```

`tag` is an ASCII string. All tags in this version start with `sakshi/v0/`.
Implementations MUST reproduce the test vectors produced by the reference
implementation (open item, section 11).

## 4. Identities

### 4.1 Keys

Each device holds:

- `lt_sk`, `lt_pk`: a long-term Ed25519 key pair. `lt_pk` is the identity.
- `seed`: 32 secret random bytes.

`lt_pk` MUST NOT be transmitted during an encounter.

### 4.2 Ephemeral keys

For each epoch `e` the device derives:

```
eph_sk(e) = H("sakshi/v0/eph", seed, e)      // used as the Ed25519 secret seed
epk(e)    = Ed25519 public key of eph_sk(e)
```

Without `seed`, `epk(e)` and `epk(e')` are computationally unlinkable.

### 4.3 Opening

```
m       = H("sakshi/v0/opening", lt_pk, epk, e)
Opening = (lt_pk, epk, e, sig_lt = Sign(lt_sk, m), sig_eph = Sign(eph_sk(e), m))
```

An opening is valid if both signatures verify. `sig_eph` prevents an identity
from claiming a pseudonym whose secret key it does not hold. A device creates
openings only when its owner chooses to disclose.

## 5. Encounter handshake

### 5.1 Messages

Two devices A (initiator) and B (responder) in radio range:

```
1. A -> B : Hello_A = (epoch, epk_A, nonce_A, xpk_A)
2. B -> A : Hello_B = (epoch, epk_B, nonce_B, xpk_B)
   both derive the channel key (5.6)
3. A -> B : Enc(head_A)
4. B -> A : Enc(head_B)
5. Both run a ranging exchange and obtain a round-trip time in ns (5.3)
6. A -> B : rtt, sig_A
7. B -> A : sig_B
```

`nonce` is 32 fresh random bytes. `xpk` is a fresh X25519 public key. `head`
is the sender's current presence chain head (section 6). The head is NOT in
the Hello: see 5.6.

### 5.2 Transcript and record

```
xbind  = H("sakshi/v2/xbind", xpk_A, xpk_B)
t      = H("sakshi/v2/encounter", epoch, epk_A, epk_B, nonce_A, nonce_B,
           head_A, head_B, rtt_ns, xbind)
sig_X  = Sign(eph_sk_X(epoch), t)
Record = (epoch, epk_A, epk_B, nonce_A, nonce_B, head_A, head_B, xbind,
          rtt_ns, sig_A, sig_B)                 // 368 bytes
digest(Record) = H("sakshi/v0/record", t, sig_A, sig_B)
```

`xbind` was added in wire version 2 (see 5.6). Each device computes it from
the X25519 key it sent and the one it received; it is not sent on the wire.

### 5.3 Signing rules

A device MUST refuse to sign unless all of these hold:

1. `epoch` equals the device's own current epoch.
2. Its own `epk`, `nonce` and `head` in the transcript are exactly the ones it
   sent in this handshake, `head` is still its current chain head, and
   `xbind` equals H(xpk_A, xpk_B) computed from the X25519 key it sent and
   the one it received.
3. `epk_A != epk_B`.
4. Its own measured round-trip time is at most its local limit
   (default 100 ns, about 15 m).
5. `rtt_ns` in the transcript is not less than its own measurement.

After receiving the peer's signature a device MUST verify both signatures and
then append the record to its chain. A device MUST NOT run two handshakes
concurrently, because each one commits to the current head.

### 5.4 Radio requirements

The protocol is independent of the radio. A link qualifies if it can carry
four short messages between nearby devices. To give a proximity guarantee it
MUST also provide time-of-flight ranging that resists relay. Today that means
UWB (IEEE 802.15.4z) or Bluetooth Channel Sounding; plain BLE signal strength
does NOT qualify. Any future link that meets the same two requirements can be
used with no change to records, chains or proofs.

A link without secure ranging reports `rtt_ns = 2^64 - 1` (UNRANGED). This is
the weakest possible bound. Devices MUST refuse UNRANGED by default and
verifiers reject it unless their policy opts in, so a record created without
ranging is permanently marked as such.

Binding the ranging exchange cryptographically to the handshake nonces on
real hardware is an open item (section 11).

### 5.5 Wire format (version 2)

Every message starts with `version (1 byte, 0x02) || type (1 byte)`. Version 0, which sent the head in the clear, and version 1, which did not sign the X25519 keys, are not accepted. Message layouts and lengths are identical in versions 1 and 2; only the signed transcript changed.

| Type | Name | Body | Total bytes |
| --- | --- | --- | --- |
| 0x01 | Hello | epoch (8) || epk (32) || nonce (32) || xpk (32) | 106 |
| 0x02 | SignA | rtt_ns (8) || sig_A (64) | 74 |
| 0x03 | SignB | sig_B (64) | 66 |
| 0x04 | HeadA | ChaCha20-Poly1305 ciphertext of head_A (32 + 16-byte tag) | 50 |
| 0x05 | HeadB | as HeadA, from B | 50 |

Flow: A sends Hello; B replies Hello; A sends HeadA; B sends HeadB; A ranges,
signs, sends SignA; B ranges for itself, applies 5.3 against its own
measurement, signs, commits, sends SignB; A verifies and commits. A receiver
MUST reject an unknown version, an unexpected type or a wrong length. The
whole handshake is 452 bytes.

### 5.6 Handshake confidentiality (why the head is not in the Hello)

In wire version 0 the Hello carried the sender's chain head in the clear. The
head is unchanged until the chain next grows, so a radio observer could use it
to link one device across epochs even though the ephemeral keys rotate. This
is the same class of failure that research on Bluetooth tracking found in
real products, where a stable value in a payload defeats address
randomisation.

Version 1 removes the stable value:

- Each Hello carries a fresh X25519 public key `xpk` (a new key pair per
  handshake, never reused).
- `dh = X25519(xsk_self, xpk_peer)`. A receiver MUST reject a low-order peer
  key (an all-zero result).
- `key = H("sakshi/v1/channel", dh, epoch, epk_A, epk_B, nonce_A, nonce_B,
  xpk_A, xpk_B)`.
- Each head is sent as ChaCha20-Poly1305(key, nonce = 12 bytes whose first
  byte is 0 for A and 1 for B, AAD = "sakshi/v1/head").

The record still embeds both real heads.

**Version 2: the X25519 keys are signed.** In version 1 the X25519 keys were
outside the signed transcript. An attacker who replaced them in both
directions became a man in the middle who could read the heads and still let
the handshake complete. That did not allow forging a record, but it meant the
channel key was not authenticated, so it could not safely key a ranging
session: a relay could hold one channel key with each side and answer each
side's ranging locally. Version 2 adds `xbind = H("sakshi/v2/xbind", xpk_A,
xpk_B)` to the signed transcript (5.2), at a cost of 32 bytes per record and
no extra bytes on the wire. If the keys are substituted, A and B compute
different `xbind` values, sign different transcripts, and the handshake fails
at the first signature check (test `substituted_x25519_keys_break_the_handshake`).
The attacker can still read the heads before the failure, which any active
peer can learn anyway. A key derived from the channel key, for example
`H("sakshi/v2/ranging", key)`, is therefore confirmed by both signatures and
can be used to bind a ranging session to the handshake (section 11).

What this does and does not achieve:

- A passive observer sees no value that is stable across handshakes
  (tests `chain_heads_never_appear_on_the_wire`,
  `observer_cannot_link_a_device_across_epochs`).
- An active peer that completes a handshake learns the head. That is
  inherent, because the head goes into the record both parties sign.
- Within one 60-second epoch the ephemeral signing key `epk` is the same, so
  handshakes in one epoch are linkable to each other.
- The radio link-layer address must also rotate every epoch; otherwise it is
  a stable identifier that defeats all of this. That is a radio-binding
  requirement (section 11).
- The key agreement is classical. A recorded handshake could be decrypted
  later by a quantum attacker, which reveals a chain head; the head is not a
  secret that protects a signature. A hybrid X25519 + ML-KEM-768 key agreement
  is future work (section 11). Messages are small enough that the added
  ML-KEM public key (1,184 bytes) and ciphertext (1,088 bytes) are tolerable.

How the bytes are framed on a particular radio (BLE GATT characteristics, UWB
payloads, NFC APDUs) is defined per radio in a binding document, not here.

### 5.7 Contact cards (optional, after the handshake)

A card lets a person recognise who an encounter was with and reach them
later (5.8). It is self-asserted, optional in both directions, and never
part of a record, a chain or a proof.

```
card     = version (1) | u8 len | name | u8 len | org | u8 len | contact
           name, org <= 64 bytes, contact <= 128 bytes, UTF-8, no control characters
card_key = H("sakshi/v2/card", channel_key)
aad      = H("sakshi/v2/card-aad", record_digest)
sealed   = ChaCha20-Poly1305(card_key, nonce = [role, 0 x 11], aad, card)
```

`role` is 0 for the initiator and 1 for the responder, so each direction
uses its own nonce. A card is exchanged only after the record is committed,
over the same link, and is opened with the key of that one handshake; the
digest as associated data stops it from being attached to another
encounter. A card proves nothing about the name in it: binding a key to a
verified identity needs credentials from an issuer the verifier trusts
(section 11).

### 5.8 Asking to be named later

A witness counts only if they disclose their opening (4.3). If they did not
at the meeting, the prover may ask later, over any channel:

```
request  = "SKWQ" | 0x01 | record_digest | epoch (u64) | epk_requester
           | Sign(eph_sk_requester(epoch), H("sakshi/v2/witness-request", record_digest))
response = "SKWR" | 0x01 | record_digest | opening
```

The witness's device MUST answer only if it holds an encounter with that
digest, `epoch` matches it, `epk_requester` is the other party's ephemeral
key in that record, and the signature verifies; and only after its owner
agrees. The requester MUST check that the opening is valid, names the other
party's `epk` and the record's epoch, and in a hybrid record carries the
same ML-DSA key. A stranger who learns a digest therefore cannot obtain an
opening, and a request reveals nothing about the requester beyond the
pseudonym the witness already holds. The response is not encrypted: whoever
carries it learns which long-term identity used that one pseudonym.

## 6. Presence chain

```
head[0]   = H("sakshi/v0/genesis", 32 random bytes)
head[i+1] = H("sakshi/v0/link", head[i], digest(entry[i]))
```

Entries are of two kinds:

| Entry | digest |
| --- | --- |
| Encounter(Record) | `digest(Record)` from 5.2 |
| AnchorIn(beacon) | `H("sakshi/v0/anchor-in", beacon)` |

The chain never leaves the device except as the fragments disclosed in a proof.

### 6.1 Anchor-in ("not before")

`beacon` is a public value that was unpredictable before a known time `t0`
(for example a drand round or a block hash). Every later entry in the chain
was created after `t0`. A device SHOULD add an anchor-in at least hourly while
it has connectivity. No connectivity is needed at encounter time.

### 6.2 Anchor-out ("not after")

The device publishes its current 32-byte `head` to any public append-only
timestamped log (for example OpenTimestamps or a transparency log), obtaining
time `t1`. Every entry before that head existed before `t1`. A device SHOULD
publish as soon as it regains connectivity after an encounter. The published
value reveals nothing about the chain contents.

### 6.3 Entanglement

Each record contains both parties' heads. Therefore:

- A record fits at exactly one position of each party's chain.
- A device that rewrites its history invalidates every later record it signed,
  because those records were signed over heads that no longer exist.
- A peer who holds `head_X` inside a co-signed record can challenge X to show
  that X's chain contains that head (fork audit).

## 7. Evidence and proofs

### 7.1 Evidence (one encounter, from the prover's side)

```
Evidence = (
  record,
  prover_role,           // A or B
  head_before_anchor,    // chain head just before the prover's AnchorIn
  beacon,                // value in that AnchorIn
  pre[],                 // digests of entries between the anchor and the record
  post[],                // digests of entries after the record, up to...
  published_head,        // ...a head the prover published
  prover_opening,
  witness_opening?       // present only if the witness agrees to be named
)
```

`pre` and `post` are bare 32-byte digests. They reveal how many other entries
exist, not what they are.

### 7.2 Presence proof

A list of Evidence with the same prover identity.

### 7.3 Gathering proof

`(members[], evidence[])` where every evidence has a witness opening. The
claim is that the graph with `members` as nodes and verified encounters as
edges is connected.

## 8. Verification

The verifier needs two public lookups: `beacon_time(beacon) -> t0` and
`publish_time(head) -> t1`. For each Evidence, in order:

1. Both record signatures verify and `epk_A != epk_B`.
2. `prover_opening` is valid and matches the prover's `epk` and `epoch`.
3. If present, `witness_opening` is valid and matches the other `epk` and
   `epoch`. Otherwise the witness is anonymous.
4. `fold(link(head_before_anchor, anchor-in digest), pre) == record.head_prover`.
5. `fold(link(record.head_prover, digest(record)), post) == published_head`.
6. `t0` and `t1` exist, `t0 <= t1`, and the epoch overlaps `[t0, t1]`:
   `epoch*60 + 60 >= t0` and `epoch*60 <= t1`.
7. `t1 - t0 <= policy.max_window_secs`.
8. `record.rtt_ns <= policy.max_rtt_ns`.

`fold(h, [d1..dn])` applies `h = H("sakshi/v0/link", h, di)` in order.

Policy then applies thresholds: minimum distinct named witnesses, and minimum
witnesses from a verifier-chosen trusted set. Anonymous witnesses MUST NOT
count towards any threshold, because pseudonyms are free to create.

## 9. Security properties

Assuming Ed25519 is unforgeable, SHA-256 is collision and preimage resistant,
beacons are unpredictable, the public log's timestamps are honest, and ranging
is sound:

| # | Property | Mechanism | Test in `tests/attacks.rs` |
| --- | --- | --- | --- |
| S1 | Nobody can fabricate an encounter with an honest device | Both must sign the transcript | `forged_signature_is_rejected` |
| S2 | Old handshakes cannot be replayed | Fresh nonce and current head in transcript; per-handshake channel key | `replayed_hello_is_rejected`, `head_message_from_another_session_is_rejected` |
| S3 | An honest witness never signs a wrong time | Rule 5.3(1) | `honest_witness_refuses_wrong_epoch` |
| S4 | Even colluders cannot backdate | Anchor-out cannot be published in the past | `colluders_cannot_backdate` |
| S5 | A distant device cannot be relayed in | Rule 5.3(4) | `relay_attack_fails_distance_bound` |
| S6 | History cannot be silently edited | Hash chain plus entanglement | `tampered_chain_is_detected` |
| S7 | A record cannot be claimed by a third party | Two-way opening | `stolen_record_cannot_be_claimed` |
| S8 | Passive observers cannot track a device across epochs | Ephemeral keys, and heads sent only under the channel key (5.6) | `pseudonyms_are_unlinkable_across_epochs`, `observer_cannot_link_a_device_across_epochs`, `chain_heads_never_appear_on_the_wire` |
| S9 | Free pseudonyms do not inflate a proof | Named and trusted thresholds | `anonymous_witnesses_do_not_count`, `trusted_witness_policy` |
| S10 | A man in the middle who swaps the X25519 keys cannot complete a handshake | `xbind` in the transcript (5.6) | `substituted_x25519_keys_break_the_handshake` (in `tests/privacy.rs`) |

## 10. What the protocol does NOT provide

1. **Proof against full collusion.** If every party to an encounter colludes,
   they can co-sign without being together. A proof is only as strong as its
   most independent witness. Verifiers choose which witnesses they trust.
2. **Proof of a human.** It proves a key was present. Binding a key to a
   person needs secure hardware and a biometric unlock at signing time.
3. **Proof of absence.** A device can keep a second chain. The fork audit in
   6.3 detects a fork only when a peer checks.
4. **Proof of place.** Location is deliberately absent. A fixed witness at a
   known place (a notary's device, a shop's beacon) adds place when wanted.
5. **Privacy within an epoch.** A device is linkable for up to 60 seconds, and
   radio fingerprinting is out of scope.

## 11. Open items for implementers

- Rotate the radio link-layer address every epoch (5.6) in each radio binding.
- Hybrid X25519 + ML-KEM-768 handshake key agreement (5.6).
- Publish canonical test vectors for every hash and signature in this document.
- Write radio binding documents: how the section 5.5 messages are carried
  over BLE, UWB and NFC.
- Bind the ranging exchange to `nonce_A`, `nonce_B` (distance-bounding
  protocol in the style of Brands and Chaum) on real radio hardware. Since
  wire version 2 the channel key is authenticated by both signatures, so a
  ranging key derived from it is session-specific; whether a phone's ranging
  API accepts such a key is radio specific.
- Replace the linear `pre`/`post` segments with a Merkle Mountain Range so
  proof size grows with log(n). Measured with wire version 2 (`cargo run
  --release`): 865 bytes with nothing else between the anchors, 64,833 bytes
  with 1,999 other entries between them.
- Zero-knowledge presence proofs: prove "k of this trusted set witnessed me"
  without naming which.
- Witness weighting that resists Sybil identities without a central registry.
- Key storage in the Android Keystore / Secure Enclave, and key rotation.
- Verified identity: credentials from an issuer (an employer, a registry,
  a professional body) that bind a long-term key to a verified name or role,
  in an existing format (W3C Verifiable Credentials, SD-JWT), and a public
  register of fixed institutional witness devices.
- Unlinkable naming: an opening reveals one long-term key, so every proof
  that names a witness can be linked; BBS signatures or zero-knowledge set
  membership would avoid this.
- Encrypting the 5.8 response to the requester, and key recovery and
  revocation for a lost or stolen phone.
- A group handshake cheaper than n(n-1)/2 pairwise encounters.
- Post-quantum: a smaller hybrid proof (the openings dominate its size), and
  a migration plan for identities created before hybrid mode.

## 12. Hybrid post-quantum mode

Records may need to stay convincing for decades. A large quantum computer
would be able to forge Ed25519 signatures. Hybrid mode adds ML-DSA-44
(FIPS 204) alongside Ed25519. A forger must break both schemes.

### 12.1 Keys

```
pq_lt_sk        = MLDSA44.KeyGen( H("sakshi/v0/pq-lt", seed) )
pq_eph_sk(e)    = MLDSA44.KeyGen( H("sakshi/v0/pq-eph", seed, e) )
pq_fingerprint  = H("sakshi/v0/pq-id", pq_lt_pk)
```

ML-DSA-44 public keys are 1,312 bytes and signatures 2,420 bytes. In hybrid
mode an identity is the pair `(lt_pk, pq_fingerprint)`.

### 12.2 Handshake

A hybrid device sends its `pq_epk(e)` with its Hello. A record is hybrid only
if both Hellos carried one; otherwise the handshake proceeds classically.

```
t = H("sakshi/v2/encounter+pq", <the nine classical fields>, pq_epk_A, pq_epk_B)
sig_X    = Ed25519.Sign(eph_sk_X, t)
pq_sig_X = MLDSA44.Sign(pq_eph_sk_X, t)
digest   = H("sakshi/v0/record+pq", t, sig_A, sig_B, pq_sig_A, pq_sig_B)
```

A hybrid record is valid only if all four signatures verify. Because `t`
covers both ML-DSA keys, the post-quantum half cannot be removed or replaced
without invalidating the Ed25519 signatures as well. Hybrid record size:
7,832 bytes.

| Type | Name | Body | Total bytes |
| --- | --- | --- | --- |
| 0x11 | HelloPQ | Hello body || pq_epk (1312) | 1,418 |
| 0x12 | SignAPQ | SignA body || pq_sig_A (2420) | 2,494 |
| 0x13 | SignBPQ | SignB body || pq_sig_B (2420) | 2,486 |

The hybrid handshake totals 7,916 bytes (the two sealed heads, 50 bytes each, are the same in both modes). Over Bluetooth LE this needs
fragmentation; the radio binding document defines it.

### 12.3 Opening

```
m = H("sakshi/v0/opening+pq", lt_pk, epk, e, pq_lt_pk, pq_epk)
```

signed by all four keys: `lt_sk`, `eph_sk(e)`, `pq_lt_sk`, `pq_eph_sk(e)`.

### 12.4 Verification

In addition to section 8:

- If the record and the opening are both hybrid, the opening's `pq_epk` MUST
  equal the record's ML-DSA key for that role.
- With `policy.require_pq`, the record MUST be hybrid and every opening used
  MUST be hybrid.
- If the verifier has pinned a `pq_fingerprint` for an identity, the opening's
  fingerprint MUST match it. After Ed25519 is broken, only pinned fingerprints
  identify anyone, so verifiers SHOULD record fingerprints of identities they
  trust while Ed25519 is still sound.

### 12.5 What is and is not quantum-safe

- SHA-256 chains and anchors: a quantum computer halves the effective
  preimage security to about 128 bits, which remains adequate.
- Hybrid records and openings: safe if either Ed25519 or ML-DSA holds.
- Classical records: forgeable once Ed25519 is. A classical record that was
  anchored-out before that day still has a trustworthy "existed by" time, so
  its age can be shown, but new forgeries cannot be distinguished by signature
  alone.
- Tests: `tests/postquantum.rs`.

