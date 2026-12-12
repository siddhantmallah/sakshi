//! Handshake confidentiality (SPEC section 5.6, wire version 1).
//!
//! In wire version 0 the Hello message carried the sender's chain head in
//! the clear. The head stays the same until the chain grows, so a radio
//! observer could use it to link one device across epochs even though the
//! ephemeral keys rotate. In version 1 each Hello carries a fresh X25519
//! public key instead, and the heads are exchanged afterwards, encrypted
//! under a key derived from the Diffie-Hellman result.
//!
//! What this fixes: a passive observer sees no value that is stable across
//! handshakes. What it does not fix: an active attacker who completes a
//! handshake learns the head, exactly as any honest peer does.
//!
//! The record format is unchanged. The X25519 keys and the channel key are
//! not signed, because the heads, nonces and ephemeral keys that matter to
//! the record are inside the signed transcript. An attacker who swaps the
//! X25519 keys becomes a relay that can read the heads, which any active
//! attacker could learn anyway, and gains no ability to forge a record.

use crate::crypto::{h, Hash};
use crate::encounter::{Hello, Role};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};

/// Length of an encrypted head: 32 bytes plus the 16-byte tag.
pub const SEALED_HEAD_BYTES: usize = 32 + 16;

pub fn x_public(secret: &[u8; 32]) -> [u8; 32] {
    x25519(*secret, X25519_BASEPOINT_BYTES)
}

/// X25519 shared secret, or `None` if the peer key is a low-order point
/// (the result would be all zeros and would not depend on our secret).
pub fn shared(secret: &[u8; 32], peer_pub: &[u8; 32]) -> Option<[u8; 32]> {
    let out = x25519(*secret, *peer_pub);
    if out.iter().all(|&b| b == 0) { None } else { Some(out) }
}

/// Channel key. `a` is the initiator's Hello and `b` the responder's.
pub fn channel_key(dh: &[u8; 32], a: &Hello, b: &Hello) -> Hash {
    let epoch = a.epoch.to_be_bytes();
    h(
        "sakshi/v1/channel",
        &[dh, &epoch, &a.epk, &b.epk, &a.nonce, &b.nonce, &a.xpk, &b.xpk],
    )
}

fn nonce_for(sender: Role) -> Nonce {
    let mut n = [0u8; 12];
    n[0] = match sender {
        Role::A => 0,
        Role::B => 1,
    };
    *Nonce::from_slice(&n)
}

/// Encrypt a chain head. The key is used once per direction, because it
/// depends on fresh nonces and fresh X25519 keys from both sides.
pub fn seal_head(key: &Hash, sender: Role, head: &Hash) -> Vec<u8> {
    let c = ChaCha20Poly1305::new(key.into());
    c.encrypt(&nonce_for(sender), Payload { msg: head, aad: b"sakshi/v1/head" })
        .expect("encryption of 32 bytes cannot fail")
}

pub fn open_head(key: &Hash, sender: Role, sealed: &[u8]) -> Option<Hash> {
    let c = ChaCha20Poly1305::new(key.into());
    let pt = c
        .decrypt(&nonce_for(sender), Payload { msg: sealed, aad: b"sakshi/v1/head" })
        .ok()?;
    pt.try_into().ok()
}
