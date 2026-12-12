//! Presence proofs and their verification (SPEC sections 7 and 8).
//!
//! A proof is built by the owner of a chain, from data that never left the
//! device until now. A verifier needs only the proof and read access to two
//! public facts: when a beacon value was published, and when a chain head
//! was published. No server takes part in creating the evidence.

use crate::chain::{anchor_in_digest, fold, link, Entry};
use crate::crypto::{Hash, PubKey};
use crate::encounter::{Device, EncounterRecord, Role};
use crate::identity::{Opening, EPOCH_SECS};
use std::collections::{HashMap, HashSet};

/// Public time sources the verifier trusts. In production: a randomness
/// beacon or block hash for `beacon_time`, a transparency log or blockchain
/// timestamp for `publish_time`.
pub trait AnchorOracle {
    /// Time (unix seconds) at which this beacon value first became public.
    fn beacon_time(&self, beacon: &Hash) -> Option<u64>;
    /// Time (unix seconds) at which this chain head was published.
    fn publish_time(&self, head: &Hash) -> Option<u64>;
}

/// Anchor times supplied by the verifier from its own lookups (for example
/// the output of `eval/fetch_anchors.py`). Never filled from the proof file.
#[derive(Default, Clone, Debug)]
pub struct AnchorTable {
    pub beacons: HashMap<Hash, u64>,
    pub published: HashMap<Hash, u64>,
}

impl AnchorOracle for AnchorTable {
    fn beacon_time(&self, beacon: &Hash) -> Option<u64> {
        self.beacons.get(beacon).copied()
    }
    fn publish_time(&self, head: &Hash) -> Option<u64> {
        self.published.get(head).copied()
    }
}

/// Everything needed to check one encounter from the prover's side.
#[derive(Clone, Debug)]
pub struct Evidence {
    pub record: EncounterRecord,
    pub prover_role: Role,
    /// Chain head just before the prover's AnchorIn entry.
    pub head_before_anchor: Hash,
    /// The public beacon value in that AnchorIn entry.
    pub beacon: Hash,
    /// Digests of chain entries between the anchor and the record.
    pub pre: Vec<Hash>,
    /// Digests of chain entries after the record, up to the published head.
    pub post: Vec<Hash>,
    /// A later chain head that the prover published.
    pub published_head: Hash,
    pub prover_opening: Opening,
    /// Supplied by the witness if they agree to be named.
    pub witness_opening: Option<Opening>,
}

impl Evidence {
    pub fn size_bytes(&self) -> usize {
        self.record.size_bytes()
            + 1
            + 32 * (3 + self.pre.len() + self.post.len())
            + self.prover_opening.size_bytes()
            + self.witness_opening.as_ref().map_or(0, Opening::size_bytes)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ProofError {
    NoAnchorBefore,
    NotAnEncounter,
    BadRecordSignature,
    BadProverOpening,
    BadWitnessOpening,
    /// The disclosed chain segment does not lead to the head inside the record.
    ChainMismatchBefore,
    /// The disclosed chain segment does not lead to the published head.
    ChainMismatchAfter,
    UnknownBeacon,
    HeadNotPublished,
    /// The claimed epoch is outside the time bracket fixed by the anchors.
    EpochOutsideBracket,
    WindowTooWide { secs: u64 },
    TooFar { rtt_ns: u64 },
    MixedProvers,
    NotEnoughWitnesses { have: usize, need: usize },
    NotEnoughTrustedWitnesses { have: usize, need: usize },
    WitnessNotNamed,
    NotConnected,
    /// Policy requires hybrid post-quantum signatures and this evidence
    /// has only classical ones.
    NotPostQuantum,
    /// The identity's ML-DSA key is not the one the verifier pinned.
    PqIdentityMismatch,
    Empty,
}

#[derive(Clone, Debug)]
pub struct Policy {
    /// Largest accepted radio round trip. 100 ns is about 15 m.
    pub max_rtt_ns: u64,
    /// Largest accepted gap between "not before" and "not after".
    pub max_window_secs: u64,
    /// Distinct witnesses who agreed to be named.
    pub min_named_witnesses: usize,
    /// Of those, how many must be in `trusted`.
    pub min_trusted_witnesses: usize,
    pub trusted: HashSet<PubKey>,
    /// Accept only hybrid records with hybrid openings.
    pub require_pq: bool,
    /// Known ML-DSA fingerprints of identities. Once Ed25519 can be forged,
    /// this pin is what an identity IS.
    pub pinned_pq: HashMap<PubKey, Hash>,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            max_rtt_ns: 100,
            max_window_secs: 3600,
            min_named_witnesses: 1,
            min_trusted_witnesses: 0,
            trusted: HashSet::new(),
            require_pq: false,
            pinned_pq: HashMap::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Witness {
    Named(PubKey),
    /// Only the one-epoch pseudonym is known. Costs nothing to fake, so it
    /// is reported but never counted towards a policy threshold.
    Anonymous(PubKey),
}

/// What one verified piece of evidence establishes.
#[derive(Clone, Debug)]
pub struct Fact {
    pub prover: PubKey,
    pub witness: Witness,
    pub not_before: u64,
    pub not_after: u64,
    pub rtt_ns: u64,
}

impl Device {
    /// Build evidence for the encounter at chain index `i`, using the chain
    /// head before entry `published_upto` as the published ("not after")
    /// anchor. The caller must already have published that head.
    pub fn prove(
        &self,
        i: usize,
        published_upto: usize,
        witness_opening: Option<Opening>,
    ) -> Result<Evidence, ProofError> {
        let Entry::Encounter(record) = self.chain.entry(i) else {
            return Err(ProofError::NotAnEncounter);
        };
        let j = self.chain.last_anchor_before(i).ok_or(ProofError::NoAnchorBefore)?;
        let Entry::AnchorIn(beacon) = self.chain.entry(j) else { unreachable!() };
        let prover_role =
            if record.epk_a == self.id.epk(record.epoch) { Role::A } else { Role::B };
        Ok(Evidence {
            record: (**record).clone(),
            prover_role,
            head_before_anchor: self.chain.head_before(j),
            beacon: *beacon,
            pre: self.chain.digests(j + 1, i),
            post: self.chain.digests(i + 1, published_upto),
            published_head: self.chain.head_before(published_upto),
            prover_opening: if record.is_hybrid() {
                self.id.opening_hybrid(record.epoch)
            } else {
                self.id.opening(record.epoch)
            },
            witness_opening,
        })
    }
}

/// Verify one piece of evidence. Pure function of the evidence, the policy
/// and the two public time lookups.
pub fn verify_evidence(
    ev: &Evidence,
    policy: &Policy,
    oracle: &impl AnchorOracle,
) -> Result<Fact, ProofError> {
    let rec = &ev.record;

    // 1. Both devices signed this exact transcript.
    if !rec.signatures_valid() {
        return Err(ProofError::BadRecordSignature);
    }

    // 2. The prover really owns their side of the record.
    let po = &ev.prover_opening;
    if !po.verify() || po.epk != *rec.epk(ev.prover_role) || po.epoch != rec.epoch {
        return Err(ProofError::BadProverOpening);
    }

    // 3. Optional: the witness agreed to be named.
    let other = match ev.prover_role {
        Role::A => Role::B,
        Role::B => Role::A,
    };
    let witness = match &ev.witness_opening {
        Some(wo) => {
            if !wo.verify() || wo.epk != *rec.epk(other) || wo.epoch != rec.epoch {
                return Err(ProofError::BadWitnessOpening);
            }
            Witness::Named(wo.lt_pub)
        }
        None => Witness::Anonymous(*rec.epk(other)),
    };

    // 3b. Post-quantum checks.
    check_pq(po, rec, ev.prover_role, policy)?;
    if let Some(wo) = &ev.witness_opening {
        check_pq(wo, rec, other, policy)?;
    }

    // 4. Chain position. anchor -> ... -> head signed inside the record.
    let after_anchor = link(&ev.head_before_anchor, &anchor_in_digest(&ev.beacon));
    if fold(after_anchor, &ev.pre) != *rec.head(ev.prover_role) {
        return Err(ProofError::ChainMismatchBefore);
    }
    //    record -> ... -> published head.
    let after_record = link(rec.head(ev.prover_role), &rec.digest());
    if fold(after_record, &ev.post) != ev.published_head {
        return Err(ProofError::ChainMismatchAfter);
    }

    // 5. Real-time bracket from the two public anchors.
    let not_before = oracle.beacon_time(&ev.beacon).ok_or(ProofError::UnknownBeacon)?;
    let not_after =
        oracle.publish_time(&ev.published_head).ok_or(ProofError::HeadNotPublished)?;
    let epoch_start = rec.epoch * EPOCH_SECS;
    if not_after < not_before || epoch_start + EPOCH_SECS < not_before || epoch_start > not_after
    {
        return Err(ProofError::EpochOutsideBracket);
    }
    if not_after - not_before > policy.max_window_secs {
        return Err(ProofError::WindowTooWide { secs: not_after - not_before });
    }

    // 6. Distance bound.
    if rec.rtt_ns > policy.max_rtt_ns {
        return Err(ProofError::TooFar { rtt_ns: rec.rtt_ns });
    }

    Ok(Fact { prover: po.lt_pub, witness, not_before, not_after, rtt_ns: rec.rtt_ns })
}

fn check_pq(
    op: &Opening,
    rec: &EncounterRecord,
    role: Role,
    policy: &Policy,
) -> Result<(), ProofError> {
    // A hybrid opening must be for the ML-DSA key used in the record.
    if let (Some(p), Some(epk)) = (&op.pq, rec.pq_epk(role))
        && p.epk != epk
    {
        return Err(ProofError::PqIdentityMismatch);
    }
    if policy.require_pq && (!rec.is_hybrid() || op.pq.is_none()) {
        return Err(ProofError::NotPostQuantum);
    }
    if let Some(pin) = policy.pinned_pq.get(&op.lt_pub)
        && op.pq_fingerprint() != Some(*pin)
    {
        return Err(ProofError::PqIdentityMismatch);
    }
    Ok(())
}

/// "Prover P was with these witnesses in this time window."
#[derive(Clone, Debug)]
pub struct PresenceProof {
    pub evidence: Vec<Evidence>,
}

#[derive(Clone, Debug)]
pub struct Verdict {
    pub prover: PubKey,
    pub named_witnesses: Vec<PubKey>,
    pub trusted_witnesses: usize,
    pub anonymous_witnesses: usize,
    /// Hull of the time brackets of all evidence.
    pub not_before: u64,
    pub not_after: u64,
}

impl PresenceProof {
    pub fn size_bytes(&self) -> usize {
        self.evidence.iter().map(Evidence::size_bytes).sum()
    }

    pub fn verify(
        &self,
        policy: &Policy,
        oracle: &impl AnchorOracle,
    ) -> Result<Verdict, ProofError> {
        if self.evidence.is_empty() {
            return Err(ProofError::Empty);
        }
        let facts: Vec<Fact> = self
            .evidence
            .iter()
            .map(|e| verify_evidence(e, policy, oracle))
            .collect::<Result<_, _>>()?;
        let prover = facts[0].prover;
        if facts.iter().any(|f| f.prover != prover) {
            return Err(ProofError::MixedProvers);
        }
        let mut named = HashSet::new();
        let mut anon = HashSet::new();
        for f in &facts {
            match &f.witness {
                Witness::Named(k) if *k != prover => {
                    named.insert(*k);
                }
                Witness::Named(_) => {}
                Witness::Anonymous(k) => {
                    anon.insert(*k);
                }
            }
        }
        let trusted = named.iter().filter(|k| policy.trusted.contains(*k)).count();
        if named.len() < policy.min_named_witnesses {
            return Err(ProofError::NotEnoughWitnesses {
                have: named.len(),
                need: policy.min_named_witnesses,
            });
        }
        if trusted < policy.min_trusted_witnesses {
            return Err(ProofError::NotEnoughTrustedWitnesses {
                have: trusted,
                need: policy.min_trusted_witnesses,
            });
        }
        let (nb, na) = hull(&facts);
        if na - nb > policy.max_window_secs {
            return Err(ProofError::WindowTooWide { secs: na - nb });
        }
        let mut named: Vec<PubKey> = named.into_iter().collect();
        named.sort();
        Ok(Verdict {
            prover,
            named_witnesses: named,
            trusted_witnesses: trusted,
            anonymous_witnesses: anon.len(),
            not_before: nb,
            not_after: na,
        })
    }
}

fn hull(facts: &[Fact]) -> (u64, u64) {
    (
        facts.iter().map(|f| f.not_before).min().unwrap(),
        facts.iter().map(|f| f.not_after).max().unwrap(),
    )
}

/// "These people were all together in this time window": a set of named
/// encounters whose graph connects every claimed member.
#[derive(Clone, Debug)]
pub struct GatheringProof {
    pub members: Vec<PubKey>,
    pub evidence: Vec<Evidence>,
}

impl GatheringProof {
    pub fn size_bytes(&self) -> usize {
        32 * self.members.len() + self.evidence.iter().map(Evidence::size_bytes).sum::<usize>()
    }

    /// Returns the (not_before, not_after) hull on success.
    pub fn verify(
        &self,
        policy: &Policy,
        oracle: &impl AnchorOracle,
    ) -> Result<(u64, u64), ProofError> {
        if self.evidence.is_empty() || self.members.is_empty() {
            return Err(ProofError::Empty);
        }
        let mut facts = Vec::new();
        // Union-find over long-term identities.
        let mut parent: HashMap<PubKey, PubKey> = HashMap::new();
        fn find(p: &mut HashMap<PubKey, PubKey>, x: PubKey) -> PubKey {
            let px = *p.entry(x).or_insert(x);
            if px == x {
                return x;
            }
            let r = find(p, px);
            p.insert(x, r);
            r
        }
        for e in &self.evidence {
            let f = verify_evidence(e, policy, oracle)?;
            let Witness::Named(w) = f.witness else {
                return Err(ProofError::WitnessNotNamed);
            };
            let (ra, rb) = (find(&mut parent, f.prover), find(&mut parent, w));
            parent.insert(ra, rb);
            facts.push(f);
        }
        let root = find(&mut parent, self.members[0]);
        for m in &self.members {
            if !parent.contains_key(m) || find(&mut parent, *m) != root {
                return Err(ProofError::NotConnected);
            }
        }
        let (nb, na) = hull(&facts);
        if na - nb > policy.max_window_secs {
            return Err(ProofError::WindowTooWide { secs: na - nb });
        }
        Ok((nb, na))
    }
}
