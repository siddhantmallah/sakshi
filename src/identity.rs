//! Long-term identities, per-epoch pseudonyms, and openings (SPEC section 4).
//!
//! A device never puts its long-term key on the air. In each epoch it uses a
//! fresh ephemeral key derived from a secret seed. An `Opening` is the proof,
//! kept private until the owner chooses to disclose it, that an ephemeral key
//! belonged to a long-term identity.
//!
//! In hybrid mode every key has a post-quantum twin (ML-DSA-44) derived from
//! the same seed, and the identity is the pair (Ed25519 key, fingerprint of
//! the ML-DSA key).

use crate::crypto::{h, sign, verify, Hash, PubKey, Sig};
use crate::pq::{self, PqKey, PQ_PK_BYTES, PQ_SIG_BYTES};
use ed25519_dalek::SigningKey;
use rand::RngCore;

/// Length of one epoch in seconds.
pub const EPOCH_SECS: u64 = 60;

pub struct Identity {
    lt: SigningKey,
    seed: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqOpening {
    pub lt_pk: Vec<u8>,
    pub epk: Vec<u8>,
    pub sig_lt: Vec<u8>,
    pub sig_eph: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opening {
    pub lt_pub: PubKey,
    pub epk: PubKey,
    pub epoch: u64,
    /// Long-term key vouches for the ephemeral key.
    pub sig_lt: Sig,
    /// Ephemeral key vouches for the long-term key, so nobody can "adopt"
    /// an ephemeral key whose secret they do not hold.
    pub sig_eph: Sig,
    /// Post-quantum half, present in hybrid mode.
    pub pq: Option<PqOpening>,
}

/// Fingerprint of a long-term ML-DSA public key.
pub fn pq_fingerprint(pq_lt_pk: &[u8]) -> Hash {
    h("sakshi/v0/pq-id", &[pq_lt_pk])
}

impl Identity {
    pub fn generate(rng: &mut impl RngCore) -> Self {
        let mut k = [0u8; 32];
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut k);
        rng.fill_bytes(&mut seed);
        Identity { lt: SigningKey::from_bytes(&k), seed }
    }

    /// The 64 secret bytes (long-term key seed, then pseudonym seed). Used
    /// only to persist an identity; callers must store them encrypted (the
    /// Android app wraps them with a Keystore key).
    pub fn to_secret_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&self.lt.to_bytes());
        out[32..].copy_from_slice(&self.seed);
        out
    }

    pub fn from_secret_bytes(b: &[u8; 64]) -> Self {
        let lt: [u8; 32] = b[..32].try_into().unwrap();
        let seed: [u8; 32] = b[32..].try_into().unwrap();
        Identity { lt: SigningKey::from_bytes(&lt), seed }
    }

    pub fn public(&self) -> PubKey {
        self.lt.verifying_key().to_bytes()
    }

    /// Ephemeral signing key for an epoch. Without the seed, keys of
    /// different epochs are unlinkable.
    pub fn ephemeral(&self, epoch: u64) -> SigningKey {
        SigningKey::from_bytes(&h("sakshi/v0/eph", &[&self.seed, &epoch.to_be_bytes()]))
    }

    pub fn epk(&self, epoch: u64) -> PubKey {
        self.ephemeral(epoch).verifying_key().to_bytes()
    }

    fn pq_lt(&self) -> PqKey {
        PqKey::from_seed(&h("sakshi/v0/pq-lt", &[&self.seed]))
    }

    pub fn pq_ephemeral(&self, epoch: u64) -> PqKey {
        PqKey::from_seed(&h("sakshi/v0/pq-eph", &[&self.seed, &epoch.to_be_bytes()]))
    }

    /// What a verifier pins to recognise this identity after Ed25519 falls.
    pub fn pq_fingerprint(&self) -> Hash {
        pq_fingerprint(&self.pq_lt().public())
    }

    pub fn opening(&self, epoch: u64) -> Opening {
        let eph = self.ephemeral(epoch);
        let epk = eph.verifying_key().to_bytes();
        let lt_pub = self.public();
        let msg = opening_msg(&lt_pub, &epk, epoch, None);
        Opening {
            lt_pub,
            epk,
            epoch,
            sig_lt: sign(&self.lt, &msg),
            sig_eph: sign(&eph, &msg),
            pq: None,
        }
    }

    /// Opening signed by all four keys: Ed25519 and ML-DSA, long-term and
    /// ephemeral.
    pub fn opening_hybrid(&self, epoch: u64) -> Opening {
        let eph = self.ephemeral(epoch);
        let epk = eph.verifying_key().to_bytes();
        let lt_pub = self.public();
        let (pq_lt, pq_eph) = (self.pq_lt(), self.pq_ephemeral(epoch));
        let (pq_lt_pk, pq_epk) = (pq_lt.public(), pq_eph.public());
        let msg = opening_msg(&lt_pub, &epk, epoch, Some((&pq_lt_pk, &pq_epk)));
        Opening {
            lt_pub,
            epk,
            epoch,
            sig_lt: sign(&self.lt, &msg),
            sig_eph: sign(&eph, &msg),
            pq: Some(PqOpening {
                sig_lt: pq_lt.sign(&msg),
                sig_eph: pq_eph.sign(&msg),
                lt_pk: pq_lt_pk,
                epk: pq_epk,
            }),
        }
    }
}

fn opening_msg(lt_pub: &PubKey, epk: &PubKey, epoch: u64, pq: Option<(&[u8], &[u8])>) -> Hash {
    match pq {
        None => h("sakshi/v0/opening", &[lt_pub, epk, &epoch.to_be_bytes()]),
        Some((pq_lt, pq_epk)) => {
            h("sakshi/v0/opening+pq", &[lt_pub, epk, &epoch.to_be_bytes(), pq_lt, pq_epk])
        }
    }
}

impl Opening {
    pub fn verify(&self) -> bool {
        let pq = self.pq.as_ref().map(|p| (p.lt_pk.as_slice(), p.epk.as_slice()));
        let msg = opening_msg(&self.lt_pub, &self.epk, self.epoch, pq);
        let classical =
            verify(&self.lt_pub, &msg, &self.sig_lt) && verify(&self.epk, &msg, &self.sig_eph);
        match &self.pq {
            None => classical,
            Some(p) => {
                classical
                    && pq::verify(&p.lt_pk, &msg, &p.sig_lt)
                    && pq::verify(&p.epk, &msg, &p.sig_eph)
            }
        }
    }

    pub fn pq_fingerprint(&self) -> Option<Hash> {
        self.pq.as_ref().map(|p| pq_fingerprint(&p.lt_pk))
    }

    pub fn size_bytes(&self) -> usize {
        32 + 32 + 8 + 64 + 64
            + if self.pq.is_some() { 2 * PQ_PK_BYTES + 2 * PQ_SIG_BYTES } else { 0 }
    }
}
