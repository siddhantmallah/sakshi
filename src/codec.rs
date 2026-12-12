//! Canonical binary encoding of records, openings, evidence, proof files and
//! saved device state (SPEC section 7.4).
//!
//! Integers are big-endian. Fixed-size fields have no length prefix. Every
//! decoder checks lengths, rejects unknown tags and trailing bytes, and
//! bounds counts by the bytes that remain, so a hostile file cannot make it
//! allocate more than the file's own size.
//!
//! A proof file can carry *attestations*: opaque hints (JSON in practice)
//! that tell a verifier where to look up the time of a beacon or of a
//! published head, for example a drand round number or an OpenTimestamps
//! receipt. A verifier MUST NOT take a time from an attestation; it looks
//! the time up itself and passes it in as an `AnchorTable`.

use crate::chain::{Chain, Entry};
use crate::crypto::Hash;
use crate::encounter::{Device, EncounterRecord, PqPart, Role};
use crate::identity::{Identity, Opening, PqOpening};
use crate::pq::{PQ_PK_BYTES, PQ_SIG_BYTES};
use crate::proof::{Evidence, GatheringProof, PresenceProof};

pub const PROOF_MAGIC: &[u8; 8] = b"SAKSHIPF";
pub const STATE_MAGIC: &[u8; 8] = b"SAKSHIST";
pub const FORMAT_VERSION: u8 = 1;

const KIND_PRESENCE: u8 = 1;
const KIND_GATHERING: u8 = 2;

/// What an attestation is about.
pub const ATT_BEACON: u8 = 1;
pub const ATT_PUBLISHED_HEAD: u8 = 2;

#[derive(Debug, PartialEq, Eq)]
pub enum CodecError {
    Truncated,
    BadMagic,
    UnsupportedVersion(u8),
    BadTag(u8),
    TrailingBytes,
}

/// A hint attached to a beacon value or a published head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attestation {
    pub kind: u8,
    pub key: Hash,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug)]
pub enum Proof {
    Presence(PresenceProof),
    Gathering(GatheringProof),
}

impl Proof {
    pub fn evidence(&self) -> &[Evidence] {
        match self {
            Proof::Presence(p) => &p.evidence,
            Proof::Gathering(g) => &g.evidence,
        }
    }
}

/// A proof file: the proof plus lookup hints.
#[derive(Clone, Debug)]
pub struct ProofFile {
    pub proof: Proof,
    pub attestations: Vec<Attestation>,
}

/// Everything a device persists.
pub struct DeviceState {
    pub device: Device,
    pub attestations: Vec<Attestation>,
}

// ---------- primitives ----------

#[derive(Default)]
pub struct Writer(pub Vec<u8>);

impl Writer {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u32(&mut self, v: u32) {
        self.0.extend(v.to_be_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend(v.to_be_bytes());
    }
    fn fixed(&mut self, v: &[u8]) {
        self.0.extend_from_slice(v);
    }
    fn var(&mut self, v: &[u8]) {
        self.u32(v.len() as u32);
        self.0.extend_from_slice(v);
    }
    fn flag(&mut self, v: bool) {
        self.u8(v as u8);
    }
}

pub struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Reader { b }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        if self.b.len() < n {
            return Err(CodecError::Truncated);
        }
        let (h, t) = self.b.split_at(n);
        self.b = t;
        Ok(h)
    }
    fn u8(&mut self) -> Result<u8, CodecError> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, CodecError> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, CodecError> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn arr<const N: usize>(&mut self) -> Result<[u8; N], CodecError> {
        Ok(self.take(N)?.try_into().unwrap())
    }
    fn vec(&mut self, n: usize) -> Result<Vec<u8>, CodecError> {
        Ok(self.take(n)?.to_vec())
    }
    fn var(&mut self) -> Result<Vec<u8>, CodecError> {
        let n = self.u32()? as usize;
        self.vec(n)
    }
    fn flag(&mut self) -> Result<bool, CodecError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            t => Err(CodecError::BadTag(t)),
        }
    }
    /// A count of items each at least `min_item` bytes long, bounded by
    /// what is left in the buffer.
    fn count(&mut self, min_item: usize) -> Result<usize, CodecError> {
        let n = self.u32()? as usize;
        if n.saturating_mul(min_item.max(1)) > self.b.len() {
            return Err(CodecError::Truncated);
        }
        Ok(n)
    }
    pub fn finish(self) -> Result<(), CodecError> {
        if self.b.is_empty() { Ok(()) } else { Err(CodecError::TrailingBytes) }
    }
}

// ---------- records and openings ----------

pub fn put_record(w: &mut Writer, r: &EncounterRecord) {
    w.u64(r.epoch);
    for f in [&r.epk_a, &r.epk_b, &r.nonce_a, &r.nonce_b, &r.head_a, &r.head_b, &r.xbind] {
        w.fixed(f);
    }
    w.u64(r.rtt_ns);
    w.fixed(&r.sig_a);
    w.fixed(&r.sig_b);
    w.flag(r.pq.is_some());
    if let Some(p) = &r.pq {
        w.fixed(&p.epk_a);
        w.fixed(&p.epk_b);
        w.fixed(&p.sig_a);
        w.fixed(&p.sig_b);
    }
}

pub fn get_record(r: &mut Reader) -> Result<EncounterRecord, CodecError> {
    let epoch = r.u64()?;
    let (epk_a, epk_b, nonce_a, nonce_b) = (r.arr()?, r.arr()?, r.arr()?, r.arr()?);
    let (head_a, head_b, xbind) = (r.arr()?, r.arr()?, r.arr()?);
    let rtt_ns = r.u64()?;
    let (sig_a, sig_b) = (r.arr()?, r.arr()?);
    let pq = if r.flag()? {
        Some(PqPart {
            epk_a: r.vec(PQ_PK_BYTES)?,
            epk_b: r.vec(PQ_PK_BYTES)?,
            sig_a: r.vec(PQ_SIG_BYTES)?,
            sig_b: r.vec(PQ_SIG_BYTES)?,
        })
    } else {
        None
    };
    Ok(EncounterRecord {
        epoch,
        epk_a,
        epk_b,
        nonce_a,
        nonce_b,
        head_a,
        head_b,
        xbind,
        rtt_ns,
        sig_a,
        sig_b,
        pq,
    })
}

pub fn put_opening(w: &mut Writer, o: &Opening) {
    w.fixed(&o.lt_pub);
    w.fixed(&o.epk);
    w.u64(o.epoch);
    w.fixed(&o.sig_lt);
    w.fixed(&o.sig_eph);
    w.flag(o.pq.is_some());
    if let Some(p) = &o.pq {
        w.fixed(&p.lt_pk);
        w.fixed(&p.epk);
        w.fixed(&p.sig_lt);
        w.fixed(&p.sig_eph);
    }
}

pub fn get_opening(r: &mut Reader) -> Result<Opening, CodecError> {
    let (lt_pub, epk) = (r.arr()?, r.arr()?);
    let epoch = r.u64()?;
    let (sig_lt, sig_eph) = (r.arr()?, r.arr()?);
    let pq = if r.flag()? {
        Some(PqOpening {
            lt_pk: r.vec(PQ_PK_BYTES)?,
            epk: r.vec(PQ_PK_BYTES)?,
            sig_lt: r.vec(PQ_SIG_BYTES)?,
            sig_eph: r.vec(PQ_SIG_BYTES)?,
        })
    } else {
        None
    };
    Ok(Opening { lt_pub, epk, epoch, sig_lt, sig_eph, pq })
}

pub fn encode_opening(o: &Opening) -> Vec<u8> {
    let mut w = Writer::default();
    put_opening(&mut w, o);
    w.0
}

pub fn decode_opening(b: &[u8]) -> Result<Opening, CodecError> {
    let mut r = Reader::new(b);
    let o = get_opening(&mut r)?;
    r.finish()?;
    Ok(o)
}

pub fn encode_record(rec: &EncounterRecord) -> Vec<u8> {
    let mut w = Writer::default();
    put_record(&mut w, rec);
    w.0
}

pub fn decode_record(b: &[u8]) -> Result<EncounterRecord, CodecError> {
    let mut r = Reader::new(b);
    let rec = get_record(&mut r)?;
    r.finish()?;
    Ok(rec)
}

// ---------- evidence and proofs ----------

fn put_digests(w: &mut Writer, d: &[Hash]) {
    w.u32(d.len() as u32);
    for x in d {
        w.fixed(x);
    }
}

fn get_digests(r: &mut Reader) -> Result<Vec<Hash>, CodecError> {
    let n = r.count(32)?;
    (0..n).map(|_| r.arr()).collect()
}

pub fn put_evidence(w: &mut Writer, e: &Evidence) {
    put_record(w, &e.record);
    w.u8(match e.prover_role {
        Role::A => 0,
        Role::B => 1,
    });
    w.fixed(&e.head_before_anchor);
    w.fixed(&e.beacon);
    put_digests(w, &e.pre);
    put_digests(w, &e.post);
    w.fixed(&e.published_head);
    put_opening(w, &e.prover_opening);
    w.flag(e.witness_opening.is_some());
    if let Some(o) = &e.witness_opening {
        put_opening(w, o);
    }
}

pub fn get_evidence(r: &mut Reader) -> Result<Evidence, CodecError> {
    let record = get_record(r)?;
    let prover_role = match r.u8()? {
        0 => Role::A,
        1 => Role::B,
        t => return Err(CodecError::BadTag(t)),
    };
    let head_before_anchor = r.arr()?;
    let beacon = r.arr()?;
    let pre = get_digests(r)?;
    let post = get_digests(r)?;
    let published_head = r.arr()?;
    let prover_opening = get_opening(r)?;
    let witness_opening = if r.flag()? { Some(get_opening(r)?) } else { None };
    Ok(Evidence {
        record,
        prover_role,
        head_before_anchor,
        beacon,
        pre,
        post,
        published_head,
        prover_opening,
        witness_opening,
    })
}

fn put_attestations(w: &mut Writer, a: &[Attestation]) {
    w.u32(a.len() as u32);
    for x in a {
        w.u8(x.kind);
        w.fixed(&x.key);
        w.var(&x.data);
    }
}

fn get_attestations(r: &mut Reader) -> Result<Vec<Attestation>, CodecError> {
    let n = r.count(1 + 32 + 4)?;
    (0..n)
        .map(|_| {
            let kind = r.u8()?;
            if kind != ATT_BEACON && kind != ATT_PUBLISHED_HEAD {
                return Err(CodecError::BadTag(kind));
            }
            Ok(Attestation { kind, key: r.arr()?, data: r.var()? })
        })
        .collect()
}

fn header(r: &mut Reader, magic: &[u8; 8]) -> Result<(), CodecError> {
    if r.take(8)? != magic {
        return Err(CodecError::BadMagic);
    }
    match r.u8()? {
        FORMAT_VERSION => Ok(()),
        v => Err(CodecError::UnsupportedVersion(v)),
    }
}

pub fn encode_proof_file(f: &ProofFile) -> Vec<u8> {
    let mut w = Writer::default();
    w.fixed(PROOF_MAGIC);
    w.u8(FORMAT_VERSION);
    let ev = match &f.proof {
        Proof::Presence(p) => {
            w.u8(KIND_PRESENCE);
            &p.evidence
        }
        Proof::Gathering(g) => {
            w.u8(KIND_GATHERING);
            w.u32(g.members.len() as u32);
            for m in &g.members {
                w.fixed(m);
            }
            &g.evidence
        }
    };
    w.u32(ev.len() as u32);
    for e in ev {
        put_evidence(&mut w, e);
    }
    put_attestations(&mut w, &f.attestations);
    w.0
}

pub fn decode_proof_file(b: &[u8]) -> Result<ProofFile, CodecError> {
    let mut r = Reader::new(b);
    header(&mut r, PROOF_MAGIC)?;
    let kind = r.u8()?;
    let members = match kind {
        KIND_PRESENCE => None,
        KIND_GATHERING => {
            let n = r.count(32)?;
            Some((0..n).map(|_| r.arr()).collect::<Result<Vec<_>, _>>()?)
        }
        t => return Err(CodecError::BadTag(t)),
    };
    let n = r.count(crate::encounter::RECORD_BYTES)?;
    let evidence = (0..n).map(|_| get_evidence(&mut r)).collect::<Result<Vec<_>, _>>()?;
    let attestations = get_attestations(&mut r)?;
    r.finish()?;
    let proof = match members {
        None => Proof::Presence(PresenceProof { evidence }),
        Some(members) => Proof::Gathering(GatheringProof { members, evidence }),
    };
    Ok(ProofFile { proof, attestations })
}

// ---------- device state ----------

const ENTRY_ENCOUNTER: u8 = 1;
const ENTRY_ANCHOR_IN: u8 = 2;

/// Serialise a device, secrets included. The caller encrypts the result.
pub fn encode_state(s: &DeviceState) -> Vec<u8> {
    encode_device(&s.device, &s.attestations)
}

/// As `encode_state`, borrowing the parts.
pub fn encode_device(d: &Device, attestations: &[Attestation]) -> Vec<u8> {
    let mut w = Writer::default();
    w.fixed(STATE_MAGIC);
    w.u8(FORMAT_VERSION);
    w.fixed(&d.id.to_secret_bytes());
    w.flag(d.hybrid);
    w.u64(d.max_rtt_ns);
    w.fixed(&d.chain.genesis());
    w.u32(d.chain.len() as u32);
    for e in d.chain.entries() {
        match e {
            Entry::Encounter(rec) => {
                w.u8(ENTRY_ENCOUNTER);
                put_record(&mut w, rec);
            }
            Entry::AnchorIn(b) => {
                w.u8(ENTRY_ANCHOR_IN);
                w.fixed(b);
            }
        }
    }
    put_attestations(&mut w, attestations);
    w.0
}

pub fn decode_state(b: &[u8]) -> Result<DeviceState, CodecError> {
    let mut r = Reader::new(b);
    header(&mut r, STATE_MAGIC)?;
    let id = Identity::from_secret_bytes(&r.arr()?);
    let hybrid = r.flag()?;
    let max_rtt_ns = r.u64()?;
    let genesis = r.arr()?;
    let n = r.count(33)?;
    let mut entries = Vec::with_capacity(n);
    for _ in 0..n {
        entries.push(match r.u8()? {
            ENTRY_ENCOUNTER => Entry::Encounter(Box::new(get_record(&mut r)?)),
            ENTRY_ANCHOR_IN => Entry::AnchorIn(r.arr()?),
            t => return Err(CodecError::BadTag(t)),
        });
    }
    let attestations = get_attestations(&mut r)?;
    r.finish()?;
    let device = Device { id, chain: Chain::from_entries(genesis, entries), max_rtt_ns, hybrid };
    Ok(DeviceState { device, attestations })
}
