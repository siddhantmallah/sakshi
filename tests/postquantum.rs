//! Hybrid post-quantum mode (SPEC section 12). The "quantum attacker" in
//! these tests is modelled as someone who can produce any Ed25519
//! signature but cannot forge ML-DSA.

use ed25519_dalek::Signer;
use rand::rngs::StdRng;
use rand::SeedableRng;
use sakshi::encounter::{encounter, Device, EncounterRecord, Role, HYBRID_RECORD_BYTES};
use sakshi::identity::EPOCH_SECS;
use sakshi::proof::{Policy, PresenceProof, ProofError};
use sakshi::session::{Initiator, Ranger, Responder, Step};
use sakshi::sim::SimLedger;

const T0: u64 = 1_800_000_000;

fn setup(hybrid_a: bool, hybrid_b: bool) -> (StdRng, SimLedger, Device, Device, u64) {
    let mut rng = StdRng::seed_from_u64(23);
    let mut ledger = SimLedger::default();
    let mut a = if hybrid_a { Device::new_hybrid(&mut rng) } else { Device::new(&mut rng) };
    let mut b = if hybrid_b { Device::new_hybrid(&mut rng) } else { Device::new(&mut rng) };
    let beacon = ledger.emit_beacon(T0, &mut rng);
    a.anchor_in(beacon);
    b.anchor_in(beacon);
    (rng, ledger, a, b, (T0 + 60) / EPOCH_SECS)
}

fn pq_policy() -> Policy {
    Policy { require_pq: true, ..Policy::default() }
}

#[test]
fn hybrid_proof_verifies_under_pq_policy() {
    let (mut rng, mut ledger, mut a, mut b, epoch) = setup(true, true);
    let (rec, i, _) = encounter(&mut a, &mut b, epoch, 10, &mut rng).unwrap();
    assert!(rec.is_hybrid());
    assert_eq!(rec.size_bytes(), HYBRID_RECORD_BYTES);
    ledger.publish(a.chain.head(), T0 + 180);
    let ev = a.prove(i, a.chain.len(), Some(b.id.opening_hybrid(epoch))).unwrap();
    let mut policy = pq_policy();
    policy.pinned_pq.insert(a.id.public(), a.id.pq_fingerprint());
    policy.pinned_pq.insert(b.id.public(), b.id.pq_fingerprint());
    let v = PresenceProof { evidence: vec![ev] }.verify(&policy, &ledger).unwrap();
    assert_eq!(v.named_witnesses, vec![b.id.public()]);
}

#[test]
fn classical_evidence_fails_pq_policy() {
    // One side is an old device: the record is classical and still valid
    // today, but a verifier who demands post-quantum evidence rejects it.
    let (mut rng, mut ledger, mut a, mut b, epoch) = setup(true, false);
    let (rec, i, _) = encounter(&mut a, &mut b, epoch, 10, &mut rng).unwrap();
    assert!(!rec.is_hybrid());
    ledger.publish(a.chain.head(), T0 + 180);
    let ev = a.prove(i, a.chain.len(), Some(b.id.opening(epoch))).unwrap();
    let proof = PresenceProof { evidence: vec![ev] };
    assert!(proof.verify(&Policy::default(), &ledger).is_ok());
    assert_eq!(proof.verify(&pq_policy(), &ledger).unwrap_err(), ProofError::NotPostQuantum);
}

#[test]
fn quantum_attacker_cannot_forge_hybrid_record() {
    // Mallory can forge Alice's Ed25519 signature (we hand her Alice's
    // ephemeral Ed25519 key to model that). She still needs Alice's ML-DSA
    // signature, and substitutes her own.
    let (mut rng, _ledger, alice, mallory, epoch) = setup(true, true);
    let ha = alice.hello(epoch, &mut rng);
    let hm = mallory.hello(epoch, &mut rng);
    let mut rec = EncounterRecord::unsigned(&ha, &hm, 10);
    let t = rec.transcript();
    rec.sig_a = alice.id.ephemeral(epoch).sign(&t).to_bytes(); // "quantum-forged"
    rec.sig_b = mallory.sign(&rec, Role::B, &hm, None, epoch, 10).unwrap();
    let forged = mallory.sign_pq(&rec);
    let p = rec.pq.as_mut().unwrap();
    p.sig_a = forged.clone();
    p.sig_b = forged;
    assert!(!rec.signatures_valid());
}

#[test]
fn pq_half_cannot_be_stripped_or_swapped() {
    let (mut rng, _ledger, mut a, mut b, epoch) = setup(true, true);
    let (rec, _, _) = encounter(&mut a, &mut b, epoch, 10, &mut rng).unwrap();
    assert!(rec.signatures_valid());

    // Downgrade: drop the post-quantum half. The Ed25519 signatures were
    // made over a transcript that included the ML-DSA keys.
    let mut stripped = rec.clone();
    stripped.pq = None;
    assert!(!stripped.signatures_valid());

    // Swap in another ML-DSA key.
    let mut swapped = rec.clone();
    swapped.pq.as_mut().unwrap().epk_a = Device::new_hybrid(&mut rng).id.pq_ephemeral(epoch).public();
    assert!(!swapped.signatures_valid());
}

#[test]
fn pinned_pq_identity_is_enforced() {
    let (mut rng, mut ledger, mut a, mut b, epoch) = setup(true, true);
    let (_, i, _) = encounter(&mut a, &mut b, epoch, 10, &mut rng).unwrap();
    ledger.publish(a.chain.head(), T0 + 180);
    let ev = a.prove(i, a.chain.len(), Some(b.id.opening_hybrid(epoch))).unwrap();
    let mut policy = pq_policy();
    // The verifier knows Bob under a different ML-DSA key.
    policy.pinned_pq.insert(b.id.public(), a.id.pq_fingerprint());
    assert_eq!(
        PresenceProof { evidence: vec![ev] }.verify(&policy, &ledger).unwrap_err(),
        ProofError::PqIdentityMismatch
    );
}

struct Near;
impl Ranger for Near {
    fn measure_ns(&mut self) -> u64 {
        10
    }
    fn name(&self) -> &'static str {
        "near"
    }
}

#[test]
fn hybrid_handshake_over_the_wire() {
    let (mut rng, _ledger, mut a, mut b, epoch) = setup(true, true);
    let (mut ini, m1) = Initiator::start(&a, epoch, &mut rng);
    let mut res = Responder::new();
    let Step::Send(m2) = res.handle(&mut b, &m1, epoch, &mut Near, &mut rng).unwrap() else {
        unreachable!()
    };
    let Step::Send(h_a) = ini.handle(&mut a, &m2, &mut Near).unwrap() else { unreachable!() };
    let Step::Send(h_b) =
        res.handle(&mut b, &h_a, epoch, &mut Near, &mut rng).unwrap()
    else {
        unreachable!()
    };
    let Step::Send(m3) = ini.handle(&mut a, &h_b, &mut Near).unwrap() else { unreachable!() };
    let Step::Done { reply: Some(m4), record: rb, .. } =
        res.handle(&mut b, &m3, epoch, &mut Near, &mut rng).unwrap()
    else {
        unreachable!()
    };
    let Step::Done { record: ra, .. } = ini.handle(&mut a, &m4, &mut Near).unwrap() else {
        unreachable!()
    };
    assert_eq!(ra, rb);
    assert!(ra.is_hybrid() && ra.signatures_valid());
    // Six messages: two hybrid Hellos, two sealed heads, two hybrid signatures.
    let total = m1.len() + m2.len() + h_a.len() + h_b.len() + m3.len() + m4.len();
    assert_eq!(total, 7916);
}
