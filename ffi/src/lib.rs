//! UniFFI surface of the Sakshi core for the Android app.
//!
//! Everything protocol-related (keys, handshake state machines, records,
//! chains, proofs, verification, encodings) is done by the `sakshi` crate.
//! This file only adapts types for Kotlin and keeps one device's state
//! behind a mutex. The app moves bytes over Bluetooth and stores the bytes
//! `save()` returns, encrypted with a key held in the Android Keystore.

use rand::rngs::OsRng;
use sakshi::chain::Entry;
use sakshi::codec::{
    self, Attestation, DeviceState, Proof, ProofFile, ATT_BEACON, ATT_PUBLISHED_HEAD,
};
use sakshi::contact::{open_card, seal_card, ContactCard};
use sakshi::crypto::Hash;
use sakshi::witness::{self, WitnessRequest, WitnessResponse};
use sakshi::encounter::{Device, Role};
use sakshi::identity::EPOCH_SECS;
use sakshi::proof::{verify_evidence, AnchorTable, Policy, PresenceProof};
use sakshi::session::{Initiator, Ranger, Responder, Step, UNRANGED, WIRE_VERSION};
use std::sync::{Arc, Mutex};

uniffi::setup_scaffolding!();

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum SakshiError {
    #[error("a handshake is already running on this device")]
    Busy,
    #[error("no handshake is in progress")]
    NoSession,
    #[error("handshake failed: {reason}")]
    Handshake { reason: String },
    #[error("invalid data: {reason}")]
    InvalidData { reason: String },
    #[error("cannot build proof: {reason}")]
    Proof { reason: String },
}

fn invalid(e: impl std::fmt::Debug) -> SakshiError {
    SakshiError::InvalidData { reason: format!("{e:?}") }
}

fn hash32(v: &[u8]) -> Result<Hash, SakshiError> {
    v.try_into().map_err(|_| SakshiError::InvalidData { reason: "expected 32 bytes".into() })
}

/// What to do after feeding one message to the handshake.
#[derive(uniffi::Record)]
pub struct StepOutcome {
    /// Bytes to send to the peer, if any.
    pub send: Option<Vec<u8>>,
    /// The record is committed to this device's chain.
    pub done: bool,
    pub record_index: Option<u64>,
}

#[derive(uniffi::Record)]
pub struct RecordInfo {
    pub index: u64,
    pub epoch: u64,
    /// "A" (initiator) or "B" (responder).
    pub my_role: String,
    pub peer_pseudonym: Vec<u8>,
    pub rtt_ns: u64,
    pub unranged: bool,
    pub hybrid: bool,
    pub digest: Vec<u8>,
    pub size_bytes: u64,
}

#[derive(uniffi::Record)]
pub struct ContactCardInfo {
    pub record_index: u64,
    pub name: String,
    pub org: String,
    pub contact: String,
}

#[derive(uniffi::Record)]
pub struct WitnessRequestInfo {
    pub record_index: u64,
    pub epoch: u64,
}

#[derive(uniffi::Record)]
pub struct WitnessAccepted {
    pub record_index: u64,
    /// The witness's long-term identity.
    pub witness_id: Vec<u8>,
    /// The opening, ready to store with the record.
    pub opening: Vec<u8>,
}

#[derive(uniffi::Record)]
pub struct AnchorInfo {
    /// "beacon" or "published".
    pub kind: String,
    pub value: Vec<u8>,
    pub hint: String,
    /// Chain index of the entry (beacon) or of the head (published).
    pub chain_index: Option<u64>,
}

#[derive(uniffi::Enum)]
pub enum AnchorKind {
    Beacon,
    Published,
}

/// A time the verifier looked up itself.
#[derive(uniffi::Record)]
pub struct AnchorTime {
    pub kind: AnchorKind,
    pub value: Vec<u8>,
    pub unix_secs: u64,
}

#[derive(uniffi::Record)]
pub struct VerifyPolicy {
    pub max_rtt_ns: u64,
    pub max_window_secs: u64,
    pub min_named_witnesses: u32,
    pub require_pq: bool,
}

#[derive(uniffi::Record)]
pub struct EvidenceSummary {
    pub epoch: u64,
    pub rtt_ns: u64,
    pub hybrid: bool,
    pub prover: Vec<u8>,
    /// None if the witness is anonymous.
    pub witness: Option<Vec<u8>>,
    pub beacon: Vec<u8>,
    pub beacon_hint: Option<String>,
    pub published_head: Vec<u8>,
    pub published_hint: Option<String>,
    /// Per-evidence result, filled by `verify_proof`.
    pub error: Option<String>,
}

#[derive(uniffi::Record)]
pub struct VerifyReport {
    pub ok: bool,
    pub reason: Option<String>,
    pub kind: String,
    pub prover: Option<Vec<u8>>,
    pub named_witnesses: Vec<Vec<u8>>,
    pub not_before: Option<u64>,
    pub not_after: Option<u64>,
    pub evidence: Vec<EvidenceSummary>,
    pub size_bytes: u64,
}

struct Fixed(u64);
impl Ranger for Fixed {
    fn measure_ns(&mut self) -> u64 {
        self.0
    }
    fn name(&self) -> &'static str {
        "app-supplied"
    }
}

enum Session {
    Initiator(Box<Initiator>),
    Responder(Box<Responder>),
}

struct Inner {
    state: DeviceState,
    session: Option<Session>,
    /// The handshake that just finished, kept in memory only so the two
    /// people can exchange contact cards over the same connection.
    last: Option<LastSession>,
}

struct LastSession {
    index: u64,
    role: Role,
    digest: Hash,
    card_key: Hash,
}

/// One device: identity, presence chain, anchors and at most one handshake.
#[derive(uniffi::Object)]
pub struct SakshiDevice {
    inner: Mutex<Inner>,
}

impl SakshiDevice {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }
}

fn role_of(d: &Device, rec: &sakshi::encounter::EncounterRecord) -> Role {
    if rec.epk_a == d.id.epk(rec.epoch) { Role::A } else { Role::B }
}

#[uniffi::export]
impl SakshiDevice {
    /// A new identity with an empty chain. `hybrid` offers ML-DSA-44 too.
    #[uniffi::constructor]
    pub fn create(hybrid: bool) -> Arc<Self> {
        let mut d = Device::new(&mut OsRng);
        d.hybrid = hybrid;
        Arc::new(SakshiDevice {
            inner: Mutex::new(Inner {
                state: DeviceState { device: d, attestations: vec![] },
                session: None,
                last: None,
            }),
        })
    }

    /// Load bytes previously returned by `save`.
    #[uniffi::constructor]
    pub fn load(state: Vec<u8>) -> Result<Arc<Self>, SakshiError> {
        let state = codec::decode_state(&state).map_err(invalid)?;
        Ok(Arc::new(SakshiDevice { inner: Mutex::new(Inner { state, session: None, last: None }) }))
    }

    /// Full state INCLUDING SECRET KEYS. The caller must encrypt it.
    pub fn save(&self) -> Vec<u8> {
        codec::encode_state(&self.lock().state)
    }

    pub fn public_id(&self) -> Vec<u8> {
        self.lock().state.device.id.public().to_vec()
    }

    pub fn pq_fingerprint(&self) -> Vec<u8> {
        self.lock().state.device.id.pq_fingerprint().to_vec()
    }

    pub fn is_hybrid(&self) -> bool {
        self.lock().state.device.hybrid
    }

    pub fn set_hybrid(&self, on: bool) {
        self.lock().state.device.hybrid = on;
    }

    /// The device refuses to sign if its own measurement exceeds this.
    /// `u64::MAX` accepts unranged (Bluetooth-only) encounters.
    pub fn max_rtt_ns(&self) -> u64 {
        self.lock().state.device.max_rtt_ns
    }

    pub fn set_max_rtt_ns(&self, v: u64) {
        self.lock().state.device.max_rtt_ns = v;
    }

    pub fn chain_len(&self) -> u64 {
        self.lock().state.device.chain.len() as u64
    }

    pub fn chain_head(&self) -> Vec<u8> {
        self.lock().state.device.chain.head().to_vec()
    }

    /// Append a public beacon value ("not before"). `hint` tells verifiers
    /// where to look it up (for example a drand round), and is not trusted.
    pub fn anchor_in(&self, beacon: Vec<u8>, hint: String) -> Result<u64, SakshiError> {
        let b = hash32(&beacon)?;
        let mut g = self.lock();
        if g.session.is_some() {
            return Err(SakshiError::Busy);
        }
        g.state.device.anchor_in(b);
        g.state.attestations.push(Attestation { kind: ATT_BEACON, key: b, data: hint.into_bytes() });
        Ok(g.state.device.chain.len() as u64 - 1)
    }

    /// Record that `head` (a past or current head of this chain) was
    /// published, with a hint (for example an OpenTimestamps receipt).
    pub fn mark_published(&self, head: Vec<u8>, hint: String) -> Result<u64, SakshiError> {
        let h = hash32(&head)?;
        let mut g = self.lock();
        let idx = g.state.device.chain.index_of_head(&h).ok_or(SakshiError::InvalidData {
            reason: "not a head of this chain".into(),
        })?;
        g.state.attestations.retain(|a| !(a.kind == ATT_PUBLISHED_HEAD && a.key == h));
        g.state.attestations.push(Attestation {
            kind: ATT_PUBLISHED_HEAD,
            key: h,
            data: hint.into_bytes(),
        });
        Ok(idx as u64)
    }

    pub fn anchors(&self) -> Vec<AnchorInfo> {
        let g = self.lock();
        let chain = &g.state.device.chain;
        g.state
            .attestations
            .iter()
            .map(|a| AnchorInfo {
                kind: if a.kind == ATT_BEACON { "beacon" } else { "published" }.into(),
                value: a.key.to_vec(),
                hint: String::from_utf8_lossy(&a.data).into_owned(),
                chain_index: if a.kind == ATT_BEACON {
                    chain
                        .entries()
                        .iter()
                        .position(|e| matches!(e, Entry::AnchorIn(b) if *b == a.key))
                        .map(|i| i as u64)
                } else {
                    chain.index_of_head(&a.key).map(|i| i as u64)
                },
            })
            .collect()
    }

    /// Start a handshake as the initiator; returns Hello_A.
    pub fn begin_initiator(&self, now_epoch: u64) -> Result<Vec<u8>, SakshiError> {
        let mut g = self.lock();
        if g.session.is_some() {
            return Err(SakshiError::Busy);
        }
        g.last = None;
        let (ini, hello) = Initiator::start(&g.state.device, now_epoch, &mut OsRng);
        g.session = Some(Session::Initiator(Box::new(ini)));
        Ok(hello)
    }

    /// Wait for a Hello as the responder.
    pub fn begin_responder(&self) -> Result<(), SakshiError> {
        let mut g = self.lock();
        if g.session.is_some() {
            return Err(SakshiError::Busy);
        }
        g.last = None;
        g.session = Some(Session::Responder(Box::new(Responder::new())));
        Ok(())
    }

    /// Feed one message from the peer. `measured_rtt_ns` is this device's
    /// own ranging result (or `u64::MAX` if it has none); the core reads it
    /// only at the step where it signs. Any error ends the session.
    pub fn step(
        &self,
        msg: Vec<u8>,
        now_epoch: u64,
        measured_rtt_ns: u64,
    ) -> Result<StepOutcome, SakshiError> {
        let mut g = self.lock();
        let Inner { state, session, last } = &mut *g;
        let mut ranger = Fixed(measured_rtt_ns);
        let res = match session.as_mut().ok_or(SakshiError::NoSession)? {
            Session::Initiator(i) => i.handle(&mut state.device, &msg, &mut ranger),
            Session::Responder(r) => {
                r.handle(&mut state.device, &msg, now_epoch, &mut ranger, &mut OsRng)
            }
        };
        match res {
            Ok(Step::Send(out)) => Ok(StepOutcome { send: Some(out), done: false, record_index: None }),
            Ok(Step::Done { record, index, reply }) => {
                let (role, key) = match session.as_ref() {
                    Some(Session::Initiator(i)) => (Role::A, i.card_key()),
                    Some(Session::Responder(r)) => (Role::B, r.card_key()),
                    None => (Role::A, None),
                };
                *last = key.map(|card_key| LastSession {
                    index: index as u64,
                    role,
                    digest: record.digest(),
                    card_key,
                });
                *session = None;
                Ok(StepOutcome { send: reply, done: true, record_index: Some(index as u64) })
            }
            Err(e) => {
                *session = None;
                Err(SakshiError::Handshake { reason: format!("{e:?}") })
            }
        }
    }

    /// 32-byte key for a ranging session bound to the current handshake,
    /// once the channel key exists (after the Hello exchange).
    pub fn session_ranging_key(&self) -> Option<Vec<u8>> {
        match &self.lock().session {
            Some(Session::Initiator(i)) => i.ranging_key().map(|k| k.to_vec()),
            Some(Session::Responder(r)) => r.ranging_key().map(|k| k.to_vec()),
            None => None,
        }
    }

    pub fn abort(&self) {
        self.lock().session = None;
    }

    pub fn in_session(&self) -> bool {
        self.lock().session.is_some()
    }

    pub fn records(&self) -> Vec<RecordInfo> {
        let g = self.lock();
        let d = &g.state.device;
        d.chain
            .entries()
            .iter()
            .enumerate()
            .filter_map(|(i, e)| match e {
                Entry::Encounter(r) => {
                    let me = role_of(d, r);
                    let peer = if me == Role::A { r.epk_b } else { r.epk_a };
                    Some(RecordInfo {
                        index: i as u64,
                        epoch: r.epoch,
                        my_role: if me == Role::A { "A" } else { "B" }.into(),
                        peer_pseudonym: peer.to_vec(),
                        rtt_ns: r.rtt_ns,
                        unranged: r.rtt_ns == UNRANGED,
                        hybrid: r.is_hybrid(),
                        digest: r.digest().to_vec(),
                        size_bytes: r.size_bytes() as u64,
                    })
                }
                Entry::AnchorIn(_) => None,
            })
            .collect()
    }

    /// This device's opening for the epoch of record `index`, to give to the
    /// peer if the owner agrees to be named as their witness.
    pub fn opening_for_record(&self, index: u64) -> Result<Vec<u8>, SakshiError> {
        let g = self.lock();
        let d = &g.state.device;
        let Some(Entry::Encounter(r)) = d.chain.entries().get(index as usize) else {
            return Err(SakshiError::InvalidData { reason: "no encounter at that index".into() });
        };
        let o = if r.is_hybrid() { d.id.opening_hybrid(r.epoch) } else { d.id.opening(r.epoch) };
        Ok(codec::encode_opening(&o))
    }

    /// Check that a peer's opening is valid and belongs to the peer of
    /// record `index`. Returns the peer's long-term identity.
    pub fn check_witness_opening(&self, index: u64, opening: Vec<u8>) -> Result<Vec<u8>, SakshiError> {
        let g = self.lock();
        let d = &g.state.device;
        let Some(Entry::Encounter(r)) = d.chain.entries().get(index as usize) else {
            return Err(SakshiError::InvalidData { reason: "no encounter at that index".into() });
        };
        let o = codec::decode_opening(&opening).map_err(invalid)?;
        let peer = if role_of(d, r) == Role::A { r.epk_b } else { r.epk_a };
        if !o.verify() || o.epk != peer || o.epoch != r.epoch {
            return Err(SakshiError::InvalidData { reason: "opening does not match the peer".into() });
        }
        Ok(o.lt_pub.to_vec())
    }

    // ---- contact cards (SPEC 5.7) ----

    /// Index of the record made by the handshake that just finished, while
    /// its card key is still held.
    pub fn last_record_index(&self) -> Option<u64> {
        self.lock().last.as_ref().map(|l| l.index)
    }

    /// Seal this device's contact card for the peer of the handshake that
    /// just finished.
    pub fn seal_my_card(&self, name: String, org: String, contact: String) -> Result<Vec<u8>, SakshiError> {
        let g = self.lock();
        let l = g.last.as_ref().ok_or(SakshiError::NoSession)?;
        let card = ContactCard::new(&name, &org, &contact).map_err(invalid)?;
        seal_card(&l.card_key, l.role, &l.digest, &card).map_err(invalid)
    }

    /// Open the peer's sealed card for the handshake that just finished.
    pub fn open_peer_card(&self, sealed: Vec<u8>) -> Result<ContactCardInfo, SakshiError> {
        let g = self.lock();
        let l = g.last.as_ref().ok_or(SakshiError::NoSession)?;
        let peer = if l.role == Role::A { Role::B } else { Role::A };
        let c = open_card(&l.card_key, peer, &l.digest, &sealed).map_err(invalid)?;
        Ok(ContactCardInfo { record_index: l.index, name: c.name, org: c.org, contact: c.contact })
    }

    /// Drop the card key of the finished handshake.
    pub fn forget_last_session(&self) {
        self.lock().last = None;
    }

    // ---- asking to be named as a witness later (SPEC 5.8) ----

    /// A signed request asking the peer of record `index` to be named.
    pub fn witness_request(&self, index: u64) -> Result<Vec<u8>, SakshiError> {
        let g = self.lock();
        Ok(witness::request(&g.state.device, index as usize).map_err(invalid)?.encode())
    }

    /// Check a request someone sent. Returns the record it refers to; ask
    /// the owner before calling `witness_response`.
    pub fn check_witness_request(&self, request: Vec<u8>) -> Result<WitnessRequestInfo, SakshiError> {
        let g = self.lock();
        let req = WitnessRequest::decode(&request).map_err(invalid)?;
        let index = witness::check_request(&g.state.device, &req).map_err(invalid)?;
        Ok(WitnessRequestInfo { record_index: index as u64, epoch: req.epoch })
    }

    /// This device's answer to a valid request: its opening for that record.
    pub fn witness_response(&self, request: Vec<u8>) -> Result<Vec<u8>, SakshiError> {
        let g = self.lock();
        let req = WitnessRequest::decode(&request).map_err(invalid)?;
        Ok(witness::respond(&g.state.device, &req).map_err(invalid)?.encode())
    }

    /// Check a response against the record it names. On success the
    /// opening can be stored as that record's witness opening.
    pub fn accept_witness_response(&self, response: Vec<u8>) -> Result<WitnessAccepted, SakshiError> {
        let g = self.lock();
        let resp = WitnessResponse::decode(&response).map_err(invalid)?;
        let (index, who) = witness::accept(&g.state.device, &resp).map_err(invalid)?;
        Ok(WitnessAccepted {
            record_index: index as u64,
            witness_id: who.to_vec(),
            opening: codec::encode_opening(&resp.opening),
        })
    }

    /// Build a proof file for record `index`, using the earliest published
    /// head after it. Includes the lookup hints for its two anchors.
    pub fn export_proof(
        &self,
        index: u64,
        witness_opening: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, SakshiError> {
        let g = self.lock();
        let d = &g.state.device;
        let i = index as usize;
        let upto = g
            .state
            .attestations
            .iter()
            .filter(|a| a.kind == ATT_PUBLISHED_HEAD)
            .filter_map(|a| d.chain.index_of_head(&a.key))
            .filter(|&j| j > i)
            .min()
            .ok_or(SakshiError::Proof { reason: "no head published after this encounter yet".into() })?;
        let wo = witness_opening.map(|b| codec::decode_opening(&b)).transpose().map_err(invalid)?;
        let ev = d.prove(i, upto, wo).map_err(|e| SakshiError::Proof { reason: format!("{e:?}") })?;
        let hints = g
            .state
            .attestations
            .iter()
            .filter(|a| {
                (a.kind == ATT_BEACON && a.key == ev.beacon)
                    || (a.kind == ATT_PUBLISHED_HEAD && a.key == ev.published_head)
            })
            .cloned()
            .collect();
        Ok(codec::encode_proof_file(&ProofFile {
            proof: Proof::Presence(PresenceProof { evidence: vec![ev] }),
            attestations: hints,
        }))
    }
}

fn summaries(f: &ProofFile) -> Vec<EvidenceSummary> {
    let hint = |kind, key: &Hash| {
        f.attestations
            .iter()
            .find(|a| a.kind == kind && a.key == *key)
            .map(|a| String::from_utf8_lossy(&a.data).into_owned())
    };
    f.proof
        .evidence()
        .iter()
        .map(|e| EvidenceSummary {
            epoch: e.record.epoch,
            rtt_ns: e.record.rtt_ns,
            hybrid: e.record.is_hybrid(),
            prover: e.prover_opening.lt_pub.to_vec(),
            witness: e.witness_opening.as_ref().map(|w| w.lt_pub.to_vec()),
            beacon: e.beacon.to_vec(),
            beacon_hint: hint(ATT_BEACON, &e.beacon),
            published_head: e.published_head.to_vec(),
            published_hint: hint(ATT_PUBLISHED_HEAD, &e.published_head),
            error: None,
        })
        .collect()
}

/// What a proof contains and where to look up its anchor times.
#[uniffi::export]
pub fn inspect_proof(proof: Vec<u8>) -> Result<Vec<EvidenceSummary>, SakshiError> {
    let f = codec::decode_proof_file(&proof).map_err(invalid)?;
    Ok(summaries(&f))
}

/// Verify a proof against anchor times the caller looked up itself.
#[uniffi::export]
pub fn verify_proof(proof: Vec<u8>, anchors: Vec<AnchorTime>, policy: VerifyPolicy) -> VerifyReport {
    let size_bytes = proof.len() as u64;
    let f = match codec::decode_proof_file(&proof) {
        Ok(f) => f,
        Err(e) => {
            return VerifyReport {
                ok: false,
                reason: Some(format!("not a valid proof file: {e:?}")),
                kind: "unknown".into(),
                prover: None,
                named_witnesses: vec![],
                not_before: None,
                not_after: None,
                evidence: vec![],
                size_bytes,
            };
        }
    };
    let mut table = AnchorTable::default();
    for a in anchors {
        let Ok(v) = hash32(&a.value) else { continue };
        match a.kind {
            AnchorKind::Beacon => table.beacons.insert(v, a.unix_secs),
            AnchorKind::Published => table.published.insert(v, a.unix_secs),
        };
    }
    let pol = Policy {
        max_rtt_ns: policy.max_rtt_ns,
        max_window_secs: policy.max_window_secs,
        min_named_witnesses: policy.min_named_witnesses as usize,
        require_pq: policy.require_pq,
        ..Policy::default()
    };
    let mut evidence = summaries(&f);
    for (s, e) in evidence.iter_mut().zip(f.proof.evidence()) {
        if let Err(err) = verify_evidence(e, &pol, &table) {
            s.error = Some(format!("{err:?}"));
        }
    }
    let base = |ok, reason| VerifyReport {
        ok,
        reason,
        kind: String::new(),
        prover: None,
        named_witnesses: vec![],
        not_before: None,
        not_after: None,
        evidence: vec![],
        size_bytes,
    };
    let mut rep = match &f.proof {
        Proof::Presence(p) => match p.verify(&pol, &table) {
            Ok(v) => VerifyReport {
                kind: "presence".into(),
                prover: Some(v.prover.to_vec()),
                named_witnesses: v.named_witnesses.iter().map(|k| k.to_vec()).collect(),
                not_before: Some(v.not_before),
                not_after: Some(v.not_after),
                ..base(true, None)
            },
            Err(e) => VerifyReport { kind: "presence".into(), ..base(false, Some(format!("{e:?}"))) },
        },
        Proof::Gathering(g) => match g.verify(&pol, &table) {
            Ok((nb, na)) => VerifyReport {
                kind: "gathering".into(),
                named_witnesses: g.members.iter().map(|k| k.to_vec()).collect(),
                not_before: Some(nb),
                not_after: Some(na),
                ..base(true, None)
            },
            Err(e) => VerifyReport { kind: "gathering".into(), ..base(false, Some(format!("{e:?}"))) },
        },
    };
    rep.evidence = evidence;
    rep
}

#[uniffi::export]
pub fn wire_version() -> u8 {
    WIRE_VERSION
}

#[uniffi::export]
pub fn epoch_of(unix_secs: u64) -> u64 {
    unix_secs / EPOCH_SECS
}

#[uniffi::export]
pub fn unranged() -> u64 {
    UNRANGED
}

/// Hex helper for the UI.
/// Check a contact card before saving it: length limits and no control
/// characters (SPEC 5.7).
#[uniffi::export]
pub fn check_contact_card(name: String, org: String, contact: String) -> Result<(), SakshiError> {
    ContactCard::new(&name, &org, &contact).map(|_| ()).map_err(invalid)
}

#[uniffi::export]
pub fn to_hex(bytes: Vec<u8>) -> String {
    hex::encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pump(a: &SakshiDevice, b: &SakshiDevice, epoch: u64) -> (u64, u64) {
        b.begin_responder().unwrap();
        let mut to_b = a.begin_initiator(epoch).unwrap();
        loop {
            let ob = b.step(to_b, epoch, 10).unwrap();
            let Some(to_a) = ob.send else { panic!("responder must reply") };
            let oa = a.step(to_a, epoch, 10).unwrap();
            if ob.done {
                assert!(oa.done && oa.send.is_none());
                return (oa.record_index.unwrap(), ob.record_index.unwrap());
            }
            to_b = oa.send.unwrap();
        }
    }

    #[test]
    fn two_devices_meet_export_and_verify() {
        let (a, b) = (SakshiDevice::create(false), SakshiDevice::create(false));
        let t0 = 1_800_000_000u64;
        a.anchor_in(vec![9; 32], r#"{"source":"test"}"#.into()).unwrap();
        b.anchor_in(vec![9; 32], "{}".into()).unwrap();
        let epoch = epoch_of(t0 + 60);
        let (ia, ib) = pump(&a, &b, epoch);
        assert_eq!(a.records().len(), 1);
        assert_eq!(b.records()[0].my_role, "B");
        // Not yet published: export fails.
        assert!(a.export_proof(ia, None).is_err());
        a.mark_published(a.chain_head(), "{}".into()).unwrap();
        let wo = b.opening_for_record(ib).unwrap();
        assert_eq!(a.check_witness_opening(ia, wo.clone()).unwrap(), b.public_id());
        let proof = a.export_proof(ia, Some(wo)).unwrap();
        let anchors = vec![
            AnchorTime { kind: AnchorKind::Beacon, value: vec![9; 32], unix_secs: t0 },
            AnchorTime { kind: AnchorKind::Published, value: a.chain_head(), unix_secs: t0 + 300 },
        ];
        let pol = VerifyPolicy { max_rtt_ns: 100, max_window_secs: 3600, min_named_witnesses: 1, require_pq: false };
        let rep = verify_proof(proof.clone(), anchors, pol);
        assert!(rep.ok, "{:?}", rep.reason);
        assert_eq!(rep.prover.unwrap(), a.public_id());
        // State survives save/load, and the loaded device can meet again.
        let a2 = SakshiDevice::load(a.save()).unwrap();
        assert_eq!(a2.chain_head(), a.chain_head());
        pump(&a2, &b, epoch);
        assert_eq!(a2.records().len(), 2);
    }

    #[test]
    fn one_handshake_at_a_time() {
        let a = SakshiDevice::create(false);
        a.begin_initiator(1).unwrap();
        assert!(matches!(a.begin_responder(), Err(SakshiError::Busy)));
        a.abort();
        a.begin_responder().unwrap();
    }

    #[test]
    fn unranged_refused_by_default() {
        let (a, b) = (SakshiDevice::create(false), SakshiDevice::create(false));
        b.begin_responder().unwrap();
        let m1 = a.begin_initiator(5).unwrap();
        let m2 = b.step(m1, 5, UNRANGED).unwrap().send.unwrap();
        let h_a = a.step(m2, 5, UNRANGED).unwrap().send.unwrap();
        let h_b = b.step(h_a, 5, UNRANGED).unwrap().send.unwrap();
        assert!(matches!(a.step(h_b, 5, UNRANGED), Err(SakshiError::Handshake { .. })));
        assert!(!a.in_session());
    }

    #[test]
    fn cards_and_a_later_witness_request() {
        let (a, b) = (SakshiDevice::create(false), SakshiDevice::create(false));
        let epoch = epoch_of(1_800_000_060);
        let (ia, ib) = pump(&a, &b, epoch);
        assert_eq!((a.last_record_index(), b.last_record_index()), (Some(ia), Some(ib)));
        // Cards cross over the same connection, one each way.
        let from_a = a.seal_my_card("Alice".into(), "ACME".into(), "a@example.org".into()).unwrap();
        let from_b = b.seal_my_card("Bob".into(), String::new(), String::new()).unwrap();
        assert_eq!(b.open_peer_card(from_a.clone()).unwrap().name, "Alice");
        assert_eq!(a.open_peer_card(from_b).unwrap().record_index, ia);
        // A device cannot open its own card as if the peer had sent it.
        assert!(a.open_peer_card(from_a).is_err());
        a.forget_last_session();
        assert!(a.seal_my_card("Alice".into(), String::new(), String::new()).is_err());
        assert!(check_contact_card("x\ny".into(), String::new(), String::new()).is_err());
        // Later: Alice asks Bob to be named; Bob checks and answers.
        let req = a.witness_request(ia).unwrap();
        assert_eq!(b.check_witness_request(req.clone()).unwrap().record_index, ib);
        assert!(a.check_witness_request(req.clone()).is_err(), "only the peer may answer");
        let ok = a.accept_witness_response(b.witness_response(req).unwrap()).unwrap();
        assert_eq!((ok.record_index, ok.witness_id.clone()), (ia, b.public_id()));
        assert_eq!(a.check_witness_opening(ia, ok.opening).unwrap(), b.public_id());
    }
}
