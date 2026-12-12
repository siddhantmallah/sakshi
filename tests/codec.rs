//! Proof files and saved state: round trips, and hostile bytes are rejected
//! without panicking.

use rand::rngs::StdRng;
use rand::SeedableRng;
use sakshi::codec::{
    decode_proof_file, decode_state, encode_proof_file, encode_state, Attestation, DeviceState,
    Proof, ProofFile, ATT_BEACON,
};
use sakshi::encounter::{encounter, Device};
use sakshi::identity::EPOCH_SECS;
use sakshi::proof::{GatheringProof, Policy, PresenceProof};
use sakshi::sim::SimLedger;

const T0: u64 = 1_800_000_000;

fn world(hybrid: bool) -> (StdRng, SimLedger, Device, Device, usize, u64) {
    let mut rng = StdRng::seed_from_u64(21);
    let mut ledger = SimLedger::default();
    let mk = |rng: &mut StdRng| if hybrid { Device::new_hybrid(rng) } else { Device::new(rng) };
    let (mut a, mut b) = (mk(&mut rng), mk(&mut rng));
    let beacon = ledger.emit_beacon(T0, &mut rng);
    a.anchor_in(beacon);
    b.anchor_in(beacon);
    let epoch = (T0 + 60) / EPOCH_SECS;
    let (_, i, _) = encounter(&mut a, &mut b, epoch, 10, &mut rng).unwrap();
    ledger.publish(a.chain.head(), T0 + 300);
    (rng, ledger, a, b, i, epoch)
}

fn presence_file(a: &Device, b: &Device, i: usize, epoch: u64, hybrid: bool) -> ProofFile {
    let wo = if hybrid { b.id.opening_hybrid(epoch) } else { b.id.opening(epoch) };
    let ev = a.prove(i, a.chain.len(), Some(wo)).unwrap();
    let att = Attestation { kind: ATT_BEACON, key: ev.beacon, data: br#"{"source":"sim"}"#.to_vec() };
    ProofFile { proof: Proof::Presence(PresenceProof { evidence: vec![ev] }), attestations: vec![att] }
}

fn verify(f: &ProofFile, ledger: &SimLedger, policy: &Policy) -> bool {
    match &f.proof {
        Proof::Presence(p) => p.verify(policy, ledger).is_ok(),
        Proof::Gathering(g) => g.verify(policy, ledger).is_ok(),
    }
}

#[test]
fn presence_proof_file_round_trips_and_verifies() {
    for hybrid in [false, true] {
        let (_, ledger, a, b, i, epoch) = world(hybrid);
        let f = presence_file(&a, &b, i, epoch, hybrid);
        let bytes = encode_proof_file(&f);
        let g = decode_proof_file(&bytes).unwrap();
        assert_eq!(encode_proof_file(&g), bytes);
        assert_eq!(g.attestations, f.attestations);
        let policy = Policy { require_pq: hybrid, ..Policy::default() };
        assert!(verify(&g, &ledger, &policy));
    }
}

#[test]
fn gathering_proof_file_round_trips() {
    let (_, ledger, a, b, i, epoch) = world(false);
    let ev = a.prove(i, a.chain.len(), Some(b.id.opening(epoch))).unwrap();
    let f = ProofFile {
        proof: Proof::Gathering(GatheringProof {
            members: vec![a.id.public(), b.id.public()],
            evidence: vec![ev],
        }),
        attestations: vec![],
    };
    let g = decode_proof_file(&encode_proof_file(&f)).unwrap();
    assert!(verify(&g, &ledger, &Policy::default()));
}

#[test]
fn every_truncation_is_rejected() {
    let (_, _, a, b, i, epoch) = world(false);
    let bytes = encode_proof_file(&presence_file(&a, &b, i, epoch, false));
    for n in 0..bytes.len() {
        assert!(decode_proof_file(&bytes[..n]).is_err(), "prefix {n} accepted");
    }
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(decode_proof_file(&longer).is_err());
}

/// Flip each byte in turn. The file must either fail to decode or fail to
/// verify; the only exceptions are bytes inside the attestation, which is an
/// unauthenticated lookup hint by design.
#[test]
fn every_single_byte_flip_is_rejected() {
    let (_, ledger, a, b, i, epoch) = world(false);
    let f = presence_file(&a, &b, i, epoch, false);
    let bytes = encode_proof_file(&f);
    let att_len = 4 + 1 + 32 + 4 + f.attestations[0].data.len();
    let signed_part = bytes.len() - att_len;
    for k in 0..signed_part {
        let mut t = bytes.clone();
        t[k] ^= 0x01;
        if let Ok(g) = decode_proof_file(&t) {
            assert!(!verify(&g, &ledger, &Policy::default()), "flip at byte {k} still verifies");
        }
    }
}

#[test]
fn hostile_counts_do_not_allocate() {
    let mut bytes = b"SAKSHIPF\x01\x01".to_vec();
    bytes.extend(u32::MAX.to_be_bytes());
    assert!(decode_proof_file(&bytes).is_err());
}

#[test]
fn device_state_round_trips_and_keeps_working() {
    let (mut rng, _, a, mut b, _, epoch) = world(false);
    let att = vec![Attestation { kind: ATT_BEACON, key: [1; 32], data: b"x".to_vec() }];
    let bytes = encode_state(&DeviceState { device: a, attestations: att.clone() });
    let loaded = decode_state(&bytes).unwrap();
    assert_eq!(loaded.attestations, att);
    assert_eq!(encode_state(&loaded), bytes);
    // The loaded device can meet again, and its chain keeps growing.
    let mut a2 = loaded.device;
    let before = a2.chain.len();
    encounter(&mut a2, &mut b, epoch, 10, &mut rng).unwrap();
    assert_eq!(a2.chain.len(), before + 1);
}
