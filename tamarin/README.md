# Tamarin model of the Sakshi handshake

`sakshi_handshake.spthy` models wire version 2 of the encounter handshake
(SPEC.md section 5): Hello with a fresh X25519 key, a channel key, sealed
chain heads, then both parties sign the transcript, which includes
`xbind = h(xpk_A, xpk_B)`, and commit.

## Status: written, not yet run

The model has never been parsed or proved by the tool. First environment: a
sandbox that could not reach GitHub releases or Hackage. Second environment
(2026-12-12, Windows 11 laptop): Tamarin and Maude are not installed and
there is no WSL, and Tamarin has no native Windows build. Treat every
statement below as a hypothesis to confirm.

### Exact install and run steps (Windows 11)

1. In an **administrator** PowerShell, install WSL with Ubuntu, then reboot:

       wsl --install -d Ubuntu-24.04

2. Open "Ubuntu 24.04" from the Start menu, create the Linux user, then:

       sudo apt update && sudo apt install -y build-essential curl git graphviz
       /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
       echo 'eval "$(/home/linuxbrew/.linuxbrew/bin/brew shellenv)"' >> ~/.bashrc
       eval "$(/home/linuxbrew/.linuxbrew/bin/brew shellenv)"
       brew install tamarin-prover/tap/tamarin-prover   # also installs Maude
       tamarin-prover --version                          # expect 1.10 or later
       maude --version                                   # expect 3.x

3. Run the model (the Windows folder is visible under /mnt/c):

       cd /mnt/c/<path to your checkout>/tamarin
       tamarin-prover --prove sakshi_handshake.spthy 2>&1 | tee prove-$(date +%F).log

   The summary at the end of the log lists each lemma as `verified`,
   `falsified` or `analysis incomplete`. Record the Tamarin and Maude
   versions, the date and that log next to any claim in the paper.

4. For an interactive view: `tamarin-prover interactive .` and open
   http://127.0.0.1:3001 in a browser.

### What to expect (static reading, NOT a result)

- `head_secret_if_channel_unmodified` may be **falsified**, and if so the
  lemma, not the model, is too strong. `!Head(A, hd)` is persistent, as a
  real chain head is until the chain grows, so A can send the same `hd` in a
  second session to the adversary acting as an honest-looking peer. The
  adversary then knows `hd` without corrupting anyone, while the first
  session's guard (same `xa`, `xb` on both sides) still holds. A correct
  statement scopes secrecy to heads that are used in no session with an
  adversary-controlled peer, or uses one head per session. Decide after
  seeing Tamarin's counterexample.
- `channel_agreement` is new with wire version 2 and should be verified; it
  is the formal counterpart of the Rust test
  `substituted_x25519_keys_break_the_handshake`.
- Agreement lemmas may need a helper (source) lemma for the `In` facts of
  the sealed heads if Tamarin reports partial deconstructions.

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
