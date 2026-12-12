//! The encounter handshake (SPEC section 5).
//!
//!   A -> B : Hello_A  = (epoch, epk_A, nonce_A, xpk_A)
//!   B -> A : Hello_B  = (epoch, epk_B, nonce_B, xpk_B)
//!   A -> B : head_A, sealed under the channel key
//!   B -> A : head_B, sealed under the channel key
//!   both measure the radio round-trip time (distance bounding)
//!   A -> B : sig_A over the transcript
//!   B -> A : sig_B over the transcript
//!   both append the co-signed record to their chains
//!
//! Wire version 2: the transcript also covers `xbind = H(xpk_A, xpk_B)`, so
//! both sides confirm they used the same X25519 keys. An attacker who swaps
//! those keys in transit makes the two transcripts differ and the handshake
//! fails (SPEC 5.6).
//!
//! Because each side's current chain head is inside the signed transcript,
//! the two private chains become entangled: each record is pinned to one
//! exact position in both histories.

use crate::chain::{Chain, Entry};
use crate::crypto::{h, sign, verify, Hash, PubKey, Sig};
use crate::identity::Identity;
use crate::pq::{self, PQ_PK_BYTES, PQ_SIG_BYTES};
use rand::RngCore;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hello {
    pub epoch: u64,
    pub epk: PubKey,
    pub nonce: [u8; 32],
    /// Fresh X25519 public key for the handshake channel (wire version 1).
    pub xpk: [u8; 32],
    /// The sender's chain head. It is NOT sent in the Hello; it travels
    /// encrypted afterwards (see `channel`), so a freshly decoded Hello
    /// holds zeros here until the head message arrives.
    pub head: Hash,
    /// ML-DSA ephemeral public key, sent by devices in hybrid mode.
    pub pq_epk: Option<Vec<u8>>,
}

/// The post-quantum half of a hybrid record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqPart {
    pub epk_a: Vec<u8>,
    pub epk_b: Vec<u8>,
    pub sig_a: Vec<u8>,
    pub sig_b: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncounterRecord {
    pub epoch: u64,
    pub epk_a: PubKey,
    pub epk_b: PubKey,
    pub nonce_a: [u8; 32],
    pub nonce_b: [u8; 32],
    pub head_a: Hash,
    pub head_b: Hash,
    /// `H("sakshi/v2/xbind", xpk_A, xpk_B)`: binds the record to the X25519
    /// keys both sides actually used for the channel (wire version 2).
    pub xbind: Hash,
    /// Upper bound on the radio round-trip time both sides agreed on, in ns.
    pub rtt_ns: u64,
    pub sig_a: Sig,
    pub sig_b: Sig,
    /// Present when both devices ran in hybrid mode.
    pub pq: Option<PqPart>,
}

/// Size of a classical record in bytes (SPEC section 5.2): epoch, six
/// 32-byte fields (epks, nonces, heads), xbind, rtt, two signatures.
pub const RECORD_BYTES: usize = 8 + 32 * 7 + 8 + 64 * 2;
/// Size of a hybrid record in bytes.
pub const HYBRID_RECORD_BYTES: usize = RECORD_BYTES + 2 * PQ_PK_BYTES + 2 * PQ_SIG_BYTES;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    A,
    B,
}

#[derive(Debug, PartialEq, Eq)]
pub enum EncounterError {
    WrongEpoch,
    SelfEncounter,
    NotMyHello,
    TooFar { measured_ns: u64, limit_ns: u64 },
    RttUnderstated,
    BadSignature,
}

/// The X25519 binding value both parties sign (wire version 2).
pub fn xbind(xpk_a: &[u8; 32], xpk_b: &[u8; 32]) -> Hash {
    h("sakshi/v2/xbind", &[xpk_a, xpk_b])
}

impl EncounterRecord {
    pub fn unsigned(a: &Hello, b: &Hello, rtt_ns: u64) -> Self {
        EncounterRecord {
            epoch: a.epoch,
            epk_a: a.epk,
            epk_b: b.epk,
            nonce_a: a.nonce,
            nonce_b: b.nonce,
            head_a: a.head,
            head_b: b.head,
            xbind: xbind(&a.xpk, &b.xpk),
            rtt_ns,
            sig_a: [0; 64],
            sig_b: [0; 64],
            pq: match (&a.pq_epk, &b.pq_epk) {
                (Some(x), Some(y)) => Some(PqPart {
                    epk_a: x.clone(),
                    epk_b: y.clone(),
                    sig_a: Vec::new(),
                    sig_b: Vec::new(),
                }),
                _ => None,
            },
        }
    }

    /// The value both parties sign. In hybrid mode it also covers both
    /// ML-DSA public keys, so neither half can be swapped or stripped.
    pub fn transcript(&self) -> Hash {
        let (epoch, rtt) = (self.epoch.to_be_bytes(), self.rtt_ns.to_be_bytes());
        let mut parts: Vec<&[u8]> = vec![
            &epoch,
            &self.epk_a,
            &self.epk_b,
            &self.nonce_a,
            &self.nonce_b,
            &self.head_a,
            &self.head_b,
            &rtt,
            &self.xbind,
        ];
        match &self.pq {
            None => h("sakshi/v2/encounter", &parts),
            Some(p) => {
                parts.push(&p.epk_a);
                parts.push(&p.epk_b);
                h("sakshi/v2/encounter+pq", &parts)
            }
        }
    }

    /// The value stored in the chains (covers the signatures too).
    pub fn digest(&self) -> Hash {
        let t = self.transcript();
        match &self.pq {
            None => h("sakshi/v0/record", &[&t, &self.sig_a, &self.sig_b]),
            Some(p) => {
                h("sakshi/v0/record+pq", &[&t, &self.sig_a, &self.sig_b, &p.sig_a, &p.sig_b])
            }
        }
    }

    pub fn signatures_valid(&self) -> bool {
        let t = self.transcript();
        let classical = self.epk_a != self.epk_b
            && verify(&self.epk_a, &t, &self.sig_a)
            && verify(&self.epk_b, &t, &self.sig_b);
        match &self.pq {
            None => classical,
            // Hybrid: BOTH schemes must verify for BOTH parties.
            Some(p) => {
                classical
                    && pq::verify(&p.epk_a, &t, &p.sig_a)
                    && pq::verify(&p.epk_b, &t, &p.sig_b)
            }
        }
    }

    pub fn is_hybrid(&self) -> bool {
        self.pq.is_some()
    }

    pub fn size_bytes(&self) -> usize {
        if self.is_hybrid() { HYBRID_RECORD_BYTES } else { RECORD_BYTES }
    }

    pub fn pq_epk(&self, role: Role) -> Option<&[u8]> {
        self.pq.as_ref().map(|p| match role {
            Role::A => p.epk_a.as_slice(),
            Role::B => p.epk_b.as_slice(),
        })
    }

    pub fn epk(&self, role: Role) -> &PubKey {
        match role {
            Role::A => &self.epk_a,
            Role::B => &self.epk_b,
        }
    }

    pub fn head(&self, role: Role) -> &Hash {
        match role {
            Role::A => &self.head_a,
            Role::B => &self.head_b,
        }
    }
}

/// A device: identity + presence chain + local policy.
pub struct Device {
    pub id: Identity,
    pub chain: Chain,
    /// The device refuses to sign if its own measured round trip exceeds
    /// this. 100 ns is about 15 m of radio distance.
    pub max_rtt_ns: u64,
    /// Offer post-quantum hybrid signatures. A record is hybrid only when
    /// both devices offer it.
    pub hybrid: bool,
}

impl Device {
    pub fn new(rng: &mut impl RngCore) -> Self {
        Device { id: Identity::generate(rng), chain: Chain::new(rng), max_rtt_ns: 100, hybrid: false }
    }

    pub fn new_hybrid(rng: &mut impl RngCore) -> Self {
        Device { hybrid: true, ..Device::new(rng) }
    }

    /// Record a public beacon value in the chain ("not before" anchor).
    pub fn anchor_in(&mut self, beacon: Hash) {
        self.chain.append(Entry::AnchorIn(beacon));
    }

    /// A Hello plus the X25519 secret that goes with its `xpk`. Wire
    /// sessions keep the secret; it is used once and then dropped.
    pub fn hello_with_secret(&self, epoch: u64, rng: &mut impl RngCore) -> (Hello, [u8; 32]) {
        let mut nonce = [0u8; 32];
        rng.fill_bytes(&mut nonce);
        let mut xs = [0u8; 32];
        rng.fill_bytes(&mut xs);
        let pq_epk = self.hybrid.then(|| self.id.pq_ephemeral(epoch).public());
        let hello = Hello {
            epoch,
            epk: self.id.epk(epoch),
            nonce,
            xpk: crate::channel::x_public(&xs),
            head: self.chain.head(),
            pq_epk,
        };
        (hello, xs)
    }

    pub fn hello(&self, epoch: u64, rng: &mut impl RngCore) -> Hello {
        self.hello_with_secret(epoch, rng).0
    }

    /// Sign a transcript, after checking everything this device can check
    /// for itself. `now_epoch` is this device's own clock; `my_rtt_ns` is
    /// this device's own measurement of the radio round trip.
    pub fn sign(
        &self,
        rec: &EncounterRecord,
        role: Role,
        my_hello: &Hello,
        peer_xpk: Option<&[u8; 32]>,
        now_epoch: u64,
        my_rtt_ns: u64,
    ) -> Result<Sig, EncounterError> {
        if rec.epoch != now_epoch || my_hello.epoch != now_epoch {
            return Err(EncounterError::WrongEpoch);
        }
        if rec.epk_a == rec.epk_b {
            return Err(EncounterError::SelfEncounter);
        }
        let (epk, nonce, head) = match role {
            Role::A => (&rec.epk_a, &rec.nonce_a, &rec.head_a),
            Role::B => (&rec.epk_b, &rec.nonce_b, &rec.head_b),
        };
        // My fresh nonce and my *current* head must be in the transcript.
        // This is what stops replay and pins the record to my chain.
        if *epk != my_hello.epk
            || *nonce != my_hello.nonce
            || *head != my_hello.head
            || *head != self.chain.head()
        {
            return Err(EncounterError::NotMyHello);
        }
        // The record must bind the X25519 key I sent. The binding is a hash
        // of both keys, so the caller supplies the peer key it received.
        if let Some(peer_xpk) = peer_xpk {
            let expect = match role {
                Role::A => xbind(&my_hello.xpk, peer_xpk),
                Role::B => xbind(peer_xpk, &my_hello.xpk),
            };
            if rec.xbind != expect {
                return Err(EncounterError::NotMyHello);
            }
        }
        // In a hybrid record, my ML-DSA key must be the one I offered.
        if rec.pq.is_some() && rec.pq_epk(role) != my_hello.pq_epk.as_deref() {
            return Err(EncounterError::NotMyHello);
        }
        if my_rtt_ns > self.max_rtt_ns {
            return Err(EncounterError::TooFar { measured_ns: my_rtt_ns, limit_ns: self.max_rtt_ns });
        }
        if rec.rtt_ns < my_rtt_ns {
            return Err(EncounterError::RttUnderstated);
        }
        Ok(sign(&self.id.ephemeral(now_epoch), &rec.transcript()))
    }

    /// The ML-DSA signature over the same transcript. Call only after
    /// `sign` has accepted the record.
    pub fn sign_pq(&self, rec: &EncounterRecord) -> Vec<u8> {
        self.id.pq_ephemeral(rec.epoch).sign(&rec.transcript())
    }

    /// Append a fully signed record to this device's chain.
    pub fn commit(&mut self, rec: &EncounterRecord, role: Role) -> Result<usize, EncounterError> {
        if !rec.signatures_valid() {
            return Err(EncounterError::BadSignature);
        }
        if *rec.head(role) != self.chain.head() {
            return Err(EncounterError::NotMyHello);
        }
        Ok(self.chain.append(Entry::Encounter(Box::new(rec.clone()))))
    }
}

/// Run the whole handshake between two honest devices in one call.
/// `rtt_ns` is what the radio layer measured (both sides see the same
/// physical round trip). Returns the record and its index in each chain.
pub fn encounter(
    a: &mut Device,
    b: &mut Device,
    epoch: u64,
    rtt_ns: u64,
    rng: &mut impl RngCore,
) -> Result<(EncounterRecord, usize, usize), EncounterError> {
    let ha = a.hello(epoch, rng);
    let hb = b.hello(epoch, rng);
    let mut rec = EncounterRecord::unsigned(&ha, &hb, rtt_ns);
    rec.sig_a = a.sign(&rec, Role::A, &ha, Some(&hb.xpk), epoch, rtt_ns)?;
    rec.sig_b = b.sign(&rec, Role::B, &hb, Some(&ha.xpk), epoch, rtt_ns)?;
    if rec.is_hybrid() {
        let (pa, pb) = (a.sign_pq(&rec), b.sign_pq(&rec));
        let p = rec.pq.as_mut().unwrap();
        p.sig_a = pa;
        p.sig_b = pb;
    }
    let ia = a.commit(&rec, Role::A)?;
    let ib = b.commit(&rec, Role::B)?;
    Ok((rec, ia, ib))
}
