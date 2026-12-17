//! Contact cards (SPEC section 5.7).
//!
//! After a handshake both people may hand each other a short card they
//! wrote themselves: a name, an organisation and a way to reach them. The
//! card lets the owner of a record recognise who it was with and ask that
//! person later to be named as a witness (see `witness`).
//!
//! A card is optional, self-asserted and never part of a signed record or a
//! proof. It travels encrypted under a key derived from the handshake's
//! channel key, so a radio observer learns nothing from it. The record's
//! digest is the associated data, so a card cannot be moved to another
//! encounter, and each direction uses its own nonce.
//!
//! What a card does not do: it does not prove the name is true. Binding a
//! key to a verified identity is the job of credentials issued by someone
//! the verifier trusts (planned, SPEC section 11).

use crate::crypto::{h, Hash};
use crate::encounter::Role;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};

pub const CARD_VERSION: u8 = 1;
pub const MAX_NAME_BYTES: usize = 64;
pub const MAX_ORG_BYTES: usize = 64;
pub const MAX_CONTACT_BYTES: usize = 128;
/// Largest encoded card: version, three length bytes and the fields.
pub const MAX_CARD_BYTES: usize = 1 + 3 + MAX_NAME_BYTES + MAX_ORG_BYTES + MAX_CONTACT_BYTES;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContactCard {
    pub name: String,
    pub org: String,
    pub contact: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CardError {
    /// A field is longer than its limit, or contains a control character.
    BadField,
    UnsupportedVersion(u8),
    Malformed,
    /// Wrong key, wrong record, wrong direction or tampered ciphertext.
    BadSeal,
}

fn field_ok(s: &str, max: usize) -> bool {
    s.len() <= max && !s.chars().any(char::is_control)
}

impl ContactCard {
    /// A card with surrounding whitespace removed and the limits checked.
    pub fn new(name: &str, org: &str, contact: &str) -> Result<Self, CardError> {
        let c = ContactCard {
            name: name.trim().to_string(),
            org: org.trim().to_string(),
            contact: contact.trim().to_string(),
        };
        c.check()?;
        Ok(c)
    }

    fn check(&self) -> Result<(), CardError> {
        if field_ok(&self.name, MAX_NAME_BYTES)
            && field_ok(&self.org, MAX_ORG_BYTES)
            && field_ok(&self.contact, MAX_CONTACT_BYTES)
        {
            Ok(())
        } else {
            Err(CardError::BadField)
        }
    }

    pub fn is_empty(&self) -> bool {
        self.name.is_empty() && self.org.is_empty() && self.contact.is_empty()
    }

    /// `version | len(name) | name | len(org) | org | len(contact) | contact`,
    /// each length one byte, each field UTF-8. The fields must be within
    /// their limits (`new` and `decode` guarantee it).
    pub fn encode(&self) -> Vec<u8> {
        debug_assert!(self.check().is_ok());
        let mut out = vec![CARD_VERSION];
        for f in [&self.name, &self.org, &self.contact] {
            out.push(f.len() as u8);
            out.extend_from_slice(f.as_bytes());
        }
        out
    }

    pub fn decode(b: &[u8]) -> Result<Self, CardError> {
        let (&v, mut rest) = b.split_first().ok_or(CardError::Malformed)?;
        if v != CARD_VERSION {
            return Err(CardError::UnsupportedVersion(v));
        }
        let mut fields = Vec::with_capacity(3);
        for _ in 0..3 {
            let (&n, tail) = rest.split_first().ok_or(CardError::Malformed)?;
            let n = n as usize;
            if tail.len() < n {
                return Err(CardError::Malformed);
            }
            let s = std::str::from_utf8(&tail[..n]).map_err(|_| CardError::Malformed)?;
            fields.push(s.to_string());
            rest = &tail[n..];
        }
        if !rest.is_empty() {
            return Err(CardError::Malformed);
        }
        let c = ContactCard {
            contact: fields.pop().unwrap(),
            org: fields.pop().unwrap(),
            name: fields.pop().unwrap(),
        };
        c.check()?;
        Ok(c)
    }
}

/// Key for the cards of one handshake, derived from its channel key.
pub fn card_key(channel_key: &Hash) -> Hash {
    h("sakshi/v2/card", &[channel_key])
}

fn nonce_for(sender: Role) -> Nonce {
    let mut n = [0u8; 12];
    n[0] = match sender {
        Role::A => 0,
        Role::B => 1,
    };
    *Nonce::from_slice(&n)
}

fn aad(record_digest: &Hash) -> Hash {
    h("sakshi/v2/card-aad", &[record_digest])
}

/// Encrypt `card` from `sender` for the encounter with `record_digest`.
/// Fails if a field breaks the limits (the fields are public, so a card
/// may have been built without `ContactCard::new`).
pub fn seal_card(
    key: &Hash,
    sender: Role,
    record_digest: &Hash,
    card: &ContactCard,
) -> Result<Vec<u8>, CardError> {
    card.check()?;
    let c = ChaCha20Poly1305::new(key.into());
    Ok(c.encrypt(&nonce_for(sender), Payload { msg: &card.encode(), aad: &aad(record_digest) })
        .expect("encryption of a small buffer cannot fail"))
}

/// Decrypt and decode a card sealed by `sender`.
pub fn open_card(
    key: &Hash,
    sender: Role,
    record_digest: &Hash,
    sealed: &[u8],
) -> Result<ContactCard, CardError> {
    if sealed.len() > MAX_CARD_BYTES + 16 {
        return Err(CardError::Malformed);
    }
    let c = ChaCha20Poly1305::new(key.into());
    let pt = c
        .decrypt(&nonce_for(sender), Payload { msg: sealed, aad: &aad(record_digest) })
        .map_err(|_| CardError::BadSeal)?;
    ContactCard::decode(&pt)
}
