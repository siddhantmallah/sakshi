//! Each test is one claim from the security analysis (SPEC section 9),
//! written as an executable attack.

use rand::rngs::StdRng;
use rand::SeedableRng;
use sakshi::encounter::{encounter, Device, EncounterError, EncounterRecord, Role};
use sakshi::identity::EPOCH_SECS;
use sakshi::proof::{GatheringProof, Policy, PresenceProof, ProofError};
use sakshi::sim::{rtt_ns, SimLedger};

const T0: u64 = 1_800_000_000; // some moment in 2027
const NEAR: f64 = 2.0; // metres

struct World {
    rng: StdRng,
    ledger: SimLedger,
}

fn world() -> World {
    World { rng: StdRng::seed_from_u64(7), ledger: SimLedger::default() }
}

/// Alice and Bob both anchor to a beacon at T0, meet one minute later, and
/// Alice publishes her head two minutes after that.
fn honest_meeting(w: &mut World) -> (Device, Device, usize) {
    let mut alice = Device::new(&mut w.rng);
    let mut bob = Device::new(&mut w.rng);
    let beacon = w.ledger.emit_beacon(T0, &mut w.rng);
    alice.anchor_in(beacon);
    bob.anchor_in(beacon);
    let epoch = (T0 + 60) / EPOCH_SECS;
    let (_, ia, _) = encounter(&mut alice, &mut bob, epoch, rtt_ns(NEAR), &mut w.rng).unwrap();
    w.ledger.publish(alice.chain.head(), T0 + 180);
    w.ledger.publish(bob.chain.head(), T0 + 180);
    (alice, bob, ia)
}

#[test]
fn honest_proof_verifies() {
    let mut w = world();
    let (alice, bob, i) = honest_meeting(&mut w);
    let epoch = (T0 + 60) / EPOCH_SECS;
    let ev = alice.prove(i, alice.chain.len(), Some(bob.id.opening(epoch))).unwrap();
    let v = PresenceProof { evidence: vec![ev] }.verify(&Policy::default(), &w.ledger).unwrap();
    assert_eq!(v.prover, alice.id.public());
    assert_eq!(v.named_witnesses, vec![bob.id.public()]);
    assert_eq!((v.not_before, v.not_after), (T0, T0 + 180));
}

#[test]
fn forged_signature_is_rejected() {
    // Mallory overheard Alice's Hello and fabricates a record with her.
    let mut w = world();
    let alice = Device::new(&mut w.rng);
    let mut mallory = Device::new(&mut w.rng);
    let beacon = w.ledger.emit_beacon(T0, &mut w.rng);
    mallory.anchor_in(beacon);
    let epoch = (T0 + 60) / EPOCH_SECS;
    let ha = alice.hello(epoch, &mut w.rng);
    let hm = mallory.hello(epoch, &mut w.rng);
    let mut rec = EncounterRecord::unsigned(&ha, &hm, 10);
    rec.sig_b = mallory.sign(&rec, Role::B, &hm, None, epoch, 10).unwrap();
    rec.sig_a = rec.sig_b; // Mallory cannot produce Alice's signature
    assert!(!rec.signatures_valid());
    assert_eq!(mallory.commit(&rec, Role::B), Err(EncounterError::BadSignature));
}

#[test]
fn replayed_hello_is_rejected() {
    // Mallory replays a transcript built on an old Hello of Alice. Alice's
    // device only signs transcripts containing the nonce it just generated.
    let mut w = world();
    let alice = Device::new(&mut w.rng);
    let mallory = Device::new(&mut w.rng);
    let epoch = (T0 + 60) / EPOCH_SECS;
    let old = alice.hello(epoch, &mut w.rng);
    let fresh = alice.hello(epoch, &mut w.rng);
    let hm = mallory.hello(epoch, &mut w.rng);
    let rec = EncounterRecord::unsigned(&old, &hm, 10);
    assert_eq!(alice.sign(&rec, Role::A, &fresh, None, epoch, 10), Err(EncounterError::NotMyHello));
}

#[test]
fn honest_witness_refuses_wrong_epoch() {
    let mut w = world();
    let alice = Device::new(&mut w.rng);
    let mallory = Device::new(&mut w.rng);
    let now = (T0 + 60) / EPOCH_SECS;
    let yesterday = now - 1440;
    let ha = alice.hello(now, &mut w.rng);
    let mut hm = mallory.hello(yesterday, &mut w.rng);
    hm.epoch = yesterday;
    let mut rec = EncounterRecord::unsigned(&ha, &hm, 10);
    rec.epoch = yesterday;
    assert_eq!(alice.sign(&rec, Role::A, &ha, None, now, 10), Err(EncounterError::WrongEpoch));
}

#[test]
fn colluders_cannot_backdate() {
    // Mallory and Carol collude today to "prove" they met yesterday.
    let mut w = world();
    let mut mallory = Device::new(&mut w.rng);
    let mut carol = Device::new(&mut w.rng);
    let yesterday = T0 - 86_400;
    let old_beacon = w.ledger.emit_beacon(yesterday, &mut w.rng);
    let new_beacon = w.ledger.emit_beacon(T0, &mut w.rng);
    let fake_epoch = (yesterday + 60) / EPOCH_SECS;

    // Attempt 1: anchor to today's beacon, claim yesterday's epoch.
    mallory.anchor_in(new_beacon);
    carol.anchor_in(new_beacon);
    let (_, i, _) = encounter(&mut mallory, &mut carol, fake_epoch, 10, &mut w.rng).unwrap();
    w.ledger.publish(mallory.chain.head(), T0 + 120);
    let ev = mallory.prove(i, mallory.chain.len(), Some(carol.id.opening(fake_epoch))).unwrap();
    assert_eq!(
        PresenceProof { evidence: vec![ev] }.verify(&Policy::default(), &w.ledger).unwrap_err(),
        ProofError::EpochOutsideBracket
    );

    // Attempt 2: build a fresh chain on yesterday's (already public) beacon.
    // They still cannot publish a head in the past, so the bracket is a day wide.
    let mut mallory = Device::new(&mut w.rng);
    let mut carol = Device::new(&mut w.rng);
    mallory.anchor_in(old_beacon);
    carol.anchor_in(old_beacon);
    let (_, i, _) = encounter(&mut mallory, &mut carol, fake_epoch, 10, &mut w.rng).unwrap();
    w.ledger.publish(mallory.chain.head(), T0 + 120);
    let ev = mallory.prove(i, mallory.chain.len(), Some(carol.id.opening(fake_epoch))).unwrap();
    assert!(matches!(
        PresenceProof { evidence: vec![ev] }.verify(&Policy::default(), &w.ledger).unwrap_err(),
        ProofError::WindowTooWide { .. }
    ));
}

#[test]
fn relay_attack_fails_distance_bound() {
    // Mallory relays radio between Alice and a far-away accomplice 5 km off.
    let mut w = world();
    let mut alice = Device::new(&mut w.rng);
    let mut far = Device::new(&mut w.rng);
    let epoch = (T0 + 60) / EPOCH_SECS;
    let err = encounter(&mut alice, &mut far, epoch, rtt_ns(5_000.0), &mut w.rng).unwrap_err();
    assert!(matches!(err, EncounterError::TooFar { .. }));
    assert_eq!(alice.chain.len(), 0);
}

#[test]
fn understated_rtt_is_refused_by_honest_device() {
    let mut w = world();
    let alice = Device::new(&mut w.rng);
    let mallory = Device::new(&mut w.rng);
    let epoch = (T0 + 60) / EPOCH_SECS;
    let ha = alice.hello(epoch, &mut w.rng);
    let hm = mallory.hello(epoch, &mut w.rng);
    let rec = EncounterRecord::unsigned(&ha, &hm, 5); // record claims 5 ns
    // ...but Alice measured 60 ns.
    assert_eq!(alice.sign(&rec, Role::A, &ha, None, epoch, 60), Err(EncounterError::RttUnderstated));
}

#[test]
fn tampered_chain_is_detected() {
    let mut w = world();
    let mut alice = Device::new(&mut w.rng);
    let mut bob = Device::new(&mut w.rng);
    let mut carol = Device::new(&mut w.rng);
    let beacon = w.ledger.emit_beacon(T0, &mut w.rng);
    for d in [&mut alice, &mut bob, &mut carol] {
        d.anchor_in(beacon);
    }
    let epoch = (T0 + 60) / EPOCH_SECS;
    let (_, i_bob, _) = encounter(&mut alice, &mut bob, epoch, 10, &mut w.rng).unwrap();
    let (_, i_carol, _) = encounter(&mut alice, &mut carol, epoch, 10, &mut w.rng).unwrap();
    w.ledger.publish(alice.chain.head(), T0 + 180);
    let policy = Policy::default();

    // Baseline: evidence for the Carol encounter is fine.
    let good = alice.prove(i_carol, alice.chain.len(), Some(carol.id.opening(epoch))).unwrap();
    assert!(PresenceProof { evidence: vec![good.clone()] }.verify(&policy, &w.ledger).is_ok());

    // (a) Drop a digest from the disclosed segment.
    let mut ev = alice.prove(i_bob, alice.chain.len(), Some(bob.id.opening(epoch))).unwrap();
    ev.post.pop();
    assert_eq!(
        PresenceProof { evidence: vec![ev] }.verify(&policy, &w.ledger).unwrap_err(),
        ProofError::ChainMismatchAfter
    );

    // (b) Alice deletes the Bob encounter from her chain to hide it. The
    // Carol record was signed over a head that included Bob, so it no
    // longer fits the rewritten chain.
    alice.chain.tamper_remove(i_bob);
    let ev = alice.prove(i_carol - 1, alice.chain.len(), Some(carol.id.opening(epoch))).unwrap();
    assert_eq!(
        PresenceProof { evidence: vec![ev] }.verify(&policy, &w.ledger).unwrap_err(),
        ProofError::ChainMismatchBefore
    );

    // (c) Fork audit: Carol holds Alice's old head inside their record and
    // can see that the rewritten chain never had it.
    assert!(!alice.chain.contains_head(&good.record.head_a));
}

#[test]
fn stolen_record_cannot_be_claimed() {
    // Mallory obtains the Alice-Bob record and claims she was Alice.
    let mut w = world();
    let (alice, bob, i) = honest_meeting(&mut w);
    let mallory = Device::new(&mut w.rng);
    let epoch = (T0 + 60) / EPOCH_SECS;
    let mut ev = alice.prove(i, alice.chain.len(), Some(bob.id.opening(epoch))).unwrap();
    ev.prover_opening = mallory.id.opening(epoch);
    assert_eq!(
        PresenceProof { evidence: vec![ev] }.verify(&Policy::default(), &w.ledger).unwrap_err(),
        ProofError::BadProverOpening
    );
}

#[test]
fn unpublished_head_gives_no_upper_bound() {
    let mut w = world();
    let (mut alice, bob, i) = honest_meeting(&mut w);
    let epoch = (T0 + 60) / EPOCH_SECS;
    alice.anchor_in(w.ledger.emit_beacon(T0 + 300, &mut w.rng)); // head moved, not published
    let ev = alice.prove(i, alice.chain.len(), Some(bob.id.opening(epoch))).unwrap();
    assert_eq!(
        PresenceProof { evidence: vec![ev] }.verify(&Policy::default(), &w.ledger).unwrap_err(),
        ProofError::HeadNotPublished
    );
}

#[test]
fn pseudonyms_are_unlinkable_across_epochs() {
    let mut w = world();
    let alice = Device::new(&mut w.rng);
    let (e1, e2) = (alice.id.epk(100), alice.id.epk(101));
    assert_ne!(e1, e2);
    assert_ne!(e1, alice.id.public());
    assert!(alice.id.opening(100).verify());
    // An opening for one epoch says nothing about another.
    assert_ne!(alice.id.opening(100).epk, e2);
}

#[test]
fn anonymous_witnesses_do_not_count() {
    // Sybil defence: pseudonym-only witnesses cost nothing to fabricate.
    let mut w = world();
    let (alice, _bob, i) = honest_meeting(&mut w);
    let ev = alice.prove(i, alice.chain.len(), None).unwrap();
    assert_eq!(
        PresenceProof { evidence: vec![ev] }.verify(&Policy::default(), &w.ledger).unwrap_err(),
        ProofError::NotEnoughWitnesses { have: 0, need: 1 }
    );
}

#[test]
fn trusted_witness_policy() {
    let mut w = world();
    let (alice, bob, i) = honest_meeting(&mut w);
    let epoch = (T0 + 60) / EPOCH_SECS;
    let proof = PresenceProof {
        evidence: vec![alice.prove(i, alice.chain.len(), Some(bob.id.opening(epoch))).unwrap()],
    };
    let mut policy = Policy { min_trusted_witnesses: 1, ..Policy::default() };
    assert_eq!(
        proof.verify(&policy, &w.ledger).unwrap_err(),
        ProofError::NotEnoughTrustedWitnesses { have: 0, need: 1 }
    );
    policy.trusted.insert(bob.id.public());
    assert_eq!(proof.verify(&policy, &w.ledger).unwrap().trusted_witnesses, 1);
}

#[test]
fn gathering_requires_connected_graph() {
    let mut w = world();
    let mut d: Vec<Device> = (0..4).map(|_| Device::new(&mut w.rng)).collect();
    let beacon = w.ledger.emit_beacon(T0, &mut w.rng);
    for x in d.iter_mut() {
        x.anchor_in(beacon);
    }
    let epoch = (T0 + 60) / EPOCH_SECS;
    // Chain of encounters 0-1, 1-2, 2-3.
    let mut idx = Vec::new();
    for k in 0..3 {
        let (l, r) = d.split_at_mut(k + 1);
        let (_, i, _) = encounter(&mut l[k], &mut r[0], epoch, 10, &mut w.rng).unwrap();
        idx.push(i);
    }
    for x in &d {
        w.ledger.publish(x.chain.head(), T0 + 180);
    }
    let evidence: Vec<_> = (0..3)
        .map(|k| d[k].prove(idx[k], d[k].chain.len(), Some(d[k + 1].id.opening(epoch))).unwrap())
        .collect();
    let members: Vec<_> = d.iter().map(|x| x.id.public()).collect();
    let policy = Policy::default();

    let full = GatheringProof { members: members.clone(), evidence: evidence.clone() };
    assert_eq!(full.verify(&policy, &w.ledger).unwrap(), (T0, T0 + 180));

    // Without the middle encounter the group splits in two.
    let split = GatheringProof { members, evidence: vec![evidence[0].clone(), evidence[2].clone()] };
    assert_eq!(split.verify(&policy, &w.ledger).unwrap_err(), ProofError::NotConnected);
}
