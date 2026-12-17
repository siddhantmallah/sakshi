//! Asking to be named as a witness later (SPEC section 5.8).
//!
//! A witness counts for a verifier only if they disclose their opening, the
//! link between their pseudonym for that minute and their long-term
//! identity. They may do so at the meeting, or later, when the prover asks.
//!
//! A request names one record by its digest and is signed with the
//! requester's ephemeral key for that record's epoch, the key that is in
//! the record. The witness's device accepts a request only for a record it
//! holds and only from the other party to it, so a stranger who learns the
//! digest cannot obtain the opening. The request reveals nothing about the
//! requester beyond the pseudonym the witness already holds.
//!
//! The response carries the witness's opening, and the requester checks it
//! against the record before keeping it. Requests and responses travel over
//! any channel the two people choose (a messaging app, email, a file); the
//! response is not encrypted, so whoever carries it can link the witness's
//! identity to that one pseudonym.

use crate::chain::Entry;
use crate::codec::{decode_opening, encode_opening};
use crate::crypto::{h, sign, verify, Hash, PubKey, Sig};
use crate::encounter::{Device, EncounterRecord, Role};
use crate::identity::Opening;

pub const REQUEST_MAGIC: &[u8; 4] = b"SKWQ";
pub const RESPONSE_MAGIC: &[u8; 4] = b"SKWR";
pub const WITNESS_VERSION: u8 = 1;
/// magic, version, digest, epoch, requester's pseudonym, signature.
pub const REQUEST_BYTES: usize = 4 + 1 + 32 + 8 + 32 + 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WitnessRequest {
    pub record_digest: Hash,
    pub epoch: u64,
    pub requester_epk: PubKey,
    pub sig: Sig,
}

#[derive(Clone, Debug)]
pub struct WitnessResponse {
    pub record_digest: Hash,
    pub opening: Opening,
}

#[derive(Debug, PartialEq, Eq)]
pub enum WitnessError {
    Malformed,
    UnsupportedVersion(u8),
    /// This device holds no encounter with that digest.
    NoSuchRecord,
    /// The request does not come from the other party to the record.
    NotThePeer,
    BadSignature,
    /// The opening is invalid or belongs to someone else.
    BadOpening,
}

fn request_message(digest: &Hash) -> Hash {
    h("sakshi/v2/witness-request", &[digest])
}

/// This device's role in `rec`.
pub fn my_role(dev: &Device, rec: &EncounterRecord) -> Role {
    if rec.epk_a == dev.id.epk(rec.epoch) { Role::A } else { Role::B }
}

fn peer_epk(dev: &Device, rec: &EncounterRecord) -> PubKey {
    match my_role(dev, rec) {
        Role::A => rec.epk_b,
        Role::B => rec.epk_a,
    }
}

fn record_at(dev: &Device, index: usize) -> Result<&EncounterRecord, WitnessError> {
    match dev.chain.entries().get(index) {
        Some(Entry::Encounter(r)) => Ok(&**r),
        _ => Err(WitnessError::NoSuchRecord),
    }
}

/// The index and record of the encounter with this digest.
pub fn find_record<'a>(dev: &'a Device, digest: &Hash) -> Option<(usize, &'a EncounterRecord)> {
    dev.chain.entries().iter().enumerate().find_map(|(i, e)| match e {
        Entry::Encounter(r) if r.digest() == *digest => Some((i, &**r)),
        _ => None,
    })
}

/// Ask the other party to record `index` to be named as witness.
pub fn request(dev: &Device, index: usize) -> Result<WitnessRequest, WitnessError> {
    let rec = record_at(dev, index)?;
    let digest = rec.digest();
    let key = dev.id.ephemeral(rec.epoch);
    Ok(WitnessRequest {
        record_digest: digest,
        epoch: rec.epoch,
        requester_epk: dev.id.epk(rec.epoch),
        sig: sign(&key, &request_message(&digest)),
    })
}

/// Check a request received from someone. Returns the index of the record
/// it refers to; the owner should then be asked before answering.
pub fn check_request(dev: &Device, req: &WitnessRequest) -> Result<usize, WitnessError> {
    let (index, rec) = find_record(dev, &req.record_digest).ok_or(WitnessError::NoSuchRecord)?;
    if req.epoch != rec.epoch || req.requester_epk != peer_epk(dev, rec) {
        return Err(WitnessError::NotThePeer);
    }
    if !verify(&req.requester_epk, &request_message(&req.record_digest), &req.sig) {
        return Err(WitnessError::BadSignature);
    }
    Ok(index)
}

/// Answer a valid request with this device's opening for that record.
/// Call only after the owner has agreed.
pub fn respond(dev: &Device, req: &WitnessRequest) -> Result<WitnessResponse, WitnessError> {
    let index = check_request(dev, req)?;
    let rec = record_at(dev, index)?;
    let opening = if rec.is_hybrid() { dev.id.opening_hybrid(rec.epoch) } else { dev.id.opening(rec.epoch) };
    Ok(WitnessResponse { record_digest: req.record_digest, opening })
}

/// Check a response against the record it names. Returns the record index
/// and the witness's long-term identity.
pub fn accept(dev: &Device, resp: &WitnessResponse) -> Result<(usize, PubKey), WitnessError> {
    let (index, rec) = find_record(dev, &resp.record_digest).ok_or(WitnessError::NoSuchRecord)?;
    let o = &resp.opening;
    if !o.verify() || o.epk != peer_epk(dev, rec) || o.epoch != rec.epoch {
        return Err(WitnessError::BadOpening);
    }
    // In a hybrid record the opening must carry the same post-quantum key.
    if let Some(p) = &rec.pq {
        let peer_pq = match my_role(dev, rec) {
            Role::A => &p.epk_b,
            Role::B => &p.epk_a,
        };
        match &o.pq {
            Some(q) if &q.epk == peer_pq => {}
            _ => return Err(WitnessError::BadOpening),
        }
    }
    Ok((index, o.lt_pub))
}

impl WitnessRequest {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(REQUEST_BYTES);
        out.extend_from_slice(REQUEST_MAGIC);
        out.push(WITNESS_VERSION);
        out.extend_from_slice(&self.record_digest);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.requester_epk);
        out.extend_from_slice(&self.sig);
        out
    }

    pub fn decode(b: &[u8]) -> Result<Self, WitnessError> {
        if b.len() < 5 || &b[..4] != REQUEST_MAGIC {
            return Err(WitnessError::Malformed);
        }
        if b[4] != WITNESS_VERSION {
            return Err(WitnessError::UnsupportedVersion(b[4]));
        }
        if b.len() != REQUEST_BYTES {
            return Err(WitnessError::Malformed);
        }
        Ok(WitnessRequest {
            record_digest: b[5..37].try_into().unwrap(),
            epoch: u64::from_be_bytes(b[37..45].try_into().unwrap()),
            requester_epk: b[45..77].try_into().unwrap(),
            sig: b[77..141].try_into().unwrap(),
        })
    }
}

impl WitnessResponse {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(RESPONSE_MAGIC);
        out.push(WITNESS_VERSION);
        out.extend_from_slice(&self.record_digest);
        out.extend(encode_opening(&self.opening));
        out
    }

    pub fn decode(b: &[u8]) -> Result<Self, WitnessError> {
        if b.len() < 5 || &b[..4] != RESPONSE_MAGIC {
            return Err(WitnessError::Malformed);
        }
        if b[4] != WITNESS_VERSION {
            return Err(WitnessError::UnsupportedVersion(b[4]));
        }
        if b.len() < 37 {
            return Err(WitnessError::Malformed);
        }
        Ok(WitnessResponse {
            record_digest: b[5..37].try_into().unwrap(),
            opening: decode_opening(&b[37..]).map_err(|_| WitnessError::Malformed)?,
        })
    }
}
