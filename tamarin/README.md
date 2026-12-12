# Tamarin model of the Sakshi handshake

`sakshi_handshake.spthy` models wire version 2 of the encounter handshake
(SPEC.md section 5): Hello with a fresh X25519 key, a channel key, sealed
chain heads, then both parties sign the transcript, which includes
`xbind = h(xpk_A, xpk_B)`, and commit.

## Status: written, not yet run

Tamarin could not be installed in the environment where this was written (the
sandbox cannot reach GitHub releases or Hackage). So the file has not been
parsed or proved by the tool. Treat every statement below as a hypothesis to
confirm. Run it with Tamarin 1.8 or later and Maude 3:

    tamarin-prover --prove sakshi_handshake.spthy

Expect to fix syntax errors or help the prover with a helper lemma before the
first full run.

## Lemmas and what is expected

| Lemma | Meaning | Expected |
| --- | --- | --- |
| `executable` | An honest run commits on both sides | satisfied |
| `agreement_to_responder` | If B commits a record naming key `ea`, the owner of `ea` signed the same keys, nonces and heads, unless that key was compromised | verified |
| `agreement_to_initiator` | The same in the other direction | verified |
| `channel_agreement` | If B commits, the owner of `ea` signed over the same two X25519 keys (added with wire version 2) | verified |
| `no_replay` | One initiator transcript matches at most one responder commit | verified |
| `head_secret_if_channel_unmodified` | If nobody substituted the DH keys and neither owner is corrupted, the adversary never learns a chain head | verified |
| `active_attacker_can_learn_head` | An active attacker who substitutes the DH keys can read the head | satisfiable (a documented limitation) |

## What the model does not cover

- **Distance bounding.** `rtt` is a constant. A faithful model needs the
  physical-layer approach of Mauw et al. (IEEE S&P 2018) and is future work.
- **Unlinkability across epochs.** That is an observational-equivalence
  property (Tamarin diff-equivalence or ProVerif) and is not modelled. The
  secrecy lemma above is a necessary condition for it, not a proof of it.
- **Chain growth, anchors, proofs, verification, post-quantum mode.**

## Decided: the X25519 keys are in the signed transcript (wire version 2)

The question below was decided in favour of binding. The transcript now
includes `xbind = H(xpk_A, xpk_B)` (32 bytes per record, nothing extra on
the wire). See SPEC.md 5.6 and the Rust test
`substituted_x25519_keys_break_the_handshake`. The original argument is kept
for the record.

## The design question (original argument, not a result)

The X25519 keys and the channel key are not inside the signed transcript. That
is enough for record integrity, which the agreement lemmas cover. It is not
enough if the ranging exchange is later bound to the channel key to make
distance bounding session-specific. A relay could substitute the Diffie-Hellman
keys on each side and answer each side's ranging locally. Putting the X25519
keys, or a 32-byte hash of them, into the signed transcript closes that gap at
the cost of 32 bytes per record. This should be decided together with the
distance-bounding design, and then modelled.
