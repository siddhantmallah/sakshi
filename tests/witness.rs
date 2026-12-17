//! Contact cards (SPEC 5.7) and asking to be named as a witness later
//! (SPEC 5.8). Each test is one claim, most of them an attack.

use rand::rngs::StdRng;
use rand::SeedableRng;
use sakshi::contact::{open_card, seal_card, CardError, ContactCard, MAX_NAME_BYTES};
use sakshi::crypto::Hash;
use sakshi::encounter::{Device, EncounterRecord, Role};
use sakshi::identity::EPOCH_SECS;
use sakshi::session::{Initiator, Ranger, Responder, Step};
use sakshi::sim::{rtt_ns, SimLedger};
use sakshi::witness::{
    accept, check_request, request, respond, WitnessError, WitnessRequest, WitnessResponse,
};

const T0: u64 = 1_800_000_000;

struct Tof;
impl Ranger for Tof {
    fn measure_ns(&mut self) -> u64 {
        rtt_ns(2.0)
    }
    fn name(&self) -> &'static str {
        "tof"
    }
}

fn devices(n: usize, hybrid: bool, rng: &mut StdRng) -> Vec<Device> {
    let mut ledger = SimLedger::default();
    let beacon = ledger.emit_beacon(T0, rng);
    (0..n)
        .map(|_| {
            let mut d = if hybrid { Device::new_hybrid(rng) } else { Device::new(rng) };
            d.anchor_in(beacon);
            d
        })
        .collect()
}

/// One handshake: returns (record, index at A, index at B, card key at A,
/// card key at B).
fn meet(
    a: &mut Device,
    b: &mut Device,
    epoch: u64,
    rng: &mut StdRng,
) -> (EncounterRecord, usize, usize, Hash, Hash) {
    let (mut ini, mut msg) = Initiator::start(a, epoch, rng);
    let mut res = Responder::new();
    let mut ib = None;
    let (rec, ia) = loop {
        match res.handle(b, &msg, epoch, &mut Tof, rng).unwrap() {
            Step::Send(m) => msg = m,
            Step::Done { index, reply, .. } => {
                ib = Some(index);
                msg = reply.unwrap();
            }
        }
        match ini.handle(a, &msg, &mut Tof).unwrap() {
            Step::Send(m) => msg = m,
            Step::Done { record, index, .. } => break (*record, index),
        }
    };
    (rec, ia, ib.unwrap(), ini.card_key().unwrap(), res.card_key().unwrap())
}

fn epoch() -> u64 {
    (T0 + 60) / EPOCH_SECS
}

// ---------------------------------------------------------------- cards

#[test]
fn cards_cross_in_both_directions() {
    let mut rng = StdRng::seed_from_u64(31);
    let mut d = devices(2, false, &mut rng);
    let (a, b) = d.split_at_mut(1);
    let (rec, _, _, ka, kb) = meet(&mut a[0], &mut b[0], epoch(), &mut rng);
    assert_eq!(ka, kb, "both sides derive the same card key");
    let digest = rec.digest();
    let alice = ContactCard::new(" Alice ", "ACME Ltd", "alice@example.org").unwrap();
    let bob = ContactCard::new("Bob", "", "+91 00000 00000").unwrap();
    let from_a = seal_card(&ka, Role::A, &digest, &alice).unwrap();
    let from_b = seal_card(&kb, Role::B, &digest, &bob).unwrap();
    assert_eq!(open_card(&kb, Role::A, &digest, &from_a).unwrap().name, "Alice");
    assert_eq!(open_card(&ka, Role::B, &digest, &from_b).unwrap(), bob);
    // The two directions use different nonces, so the same card sealed by
    // each side gives different bytes.
    assert_ne!(
        seal_card(&ka, Role::A, &digest, &alice).unwrap(),
        seal_card(&ka, Role::B, &digest, &alice).unwrap()
    );
}

#[test]
fn a_card_does_not_open_for_another_encounter_or_eavesdropper() {
    let mut rng = StdRng::seed_from_u64(32);
    let mut d = devices(3, false, &mut rng);
    let (a, rest) = d.split_at_mut(1);
    let (b, c) = rest.split_at_mut(1);
    let (r1, _, _, k1, _) = meet(&mut a[0], &mut b[0], epoch(), &mut rng);
    let (r2, _, _, k2, _) = meet(&mut a[0], &mut c[0], epoch() + 1, &mut rng);
    let card = ContactCard::new("Alice", "", "").unwrap();
    let sealed = seal_card(&k1, Role::A, &r1.digest(), &card).unwrap();
    // Moved to another encounter: the digest is the associated data.
    assert_eq!(open_card(&k1, Role::A, &r2.digest(), &sealed), Err(CardError::BadSeal));
    // Another session's key (an observer, or the third device).
    assert_eq!(open_card(&k2, Role::A, &r1.digest(), &sealed), Err(CardError::BadSeal));
    // Reflected back as if the other side had sent it.
    assert_eq!(open_card(&k1, Role::B, &r1.digest(), &sealed), Err(CardError::BadSeal));
    // One bit flipped anywhere.
    for i in 0..sealed.len() {
        let mut t = sealed.clone();
        t[i] ^= 1;
        assert_eq!(open_card(&k1, Role::A, &r1.digest(), &t), Err(CardError::BadSeal));
    }
}

#[test]
fn card_fields_are_bounded_and_plain() {
    assert_eq!(ContactCard::new(&"x".repeat(MAX_NAME_BYTES + 1), "", ""), Err(CardError::BadField));
    assert_eq!(ContactCard::new("Alice\nBob", "", ""), Err(CardError::BadField));
    let long = ContactCard { name: "x".repeat(300), org: String::new(), contact: String::new() };
    assert_eq!(seal_card(&[7; 32], Role::A, &[1; 32], &long), Err(CardError::BadField));
    let ok = ContactCard::new("Ādya", "भारत", "").unwrap();
    assert_eq!(ContactCard::decode(&ok.encode()).unwrap(), ok);
    // Every truncation, and trailing bytes, are rejected.
    let enc = ok.encode();
    for n in 0..enc.len() {
        assert!(ContactCard::decode(&enc[..n]).is_err());
    }
    let mut longer = enc.clone();
    longer.push(0);
    assert_eq!(ContactCard::decode(&longer), Err(CardError::Malformed));
}

// ---------------------------------------------------------------- witness requests

#[test]
fn ask_later_and_be_named() {
    let mut rng = StdRng::seed_from_u64(33);
    let mut d = devices(2, false, &mut rng);
    let (a, b) = d.split_at_mut(1);
    let (rec, ia, ib, _, _) = meet(&mut a[0], &mut b[0], epoch(), &mut rng);
    // Alice asks Bob, days later, through any channel.
    let req = WitnessRequest::decode(&request(&a[0], ia).unwrap().encode()).unwrap();
    assert_eq!(check_request(&b[0], &req), Ok(ib));
    let resp = WitnessResponse::decode(&respond(&b[0], &req).unwrap().encode()).unwrap();
    let (index, witness) = accept(&a[0], &resp).unwrap();
    assert_eq!(index, ia);
    assert_eq!(witness, b[0].id.public());
    assert_eq!(resp.record_digest, rec.digest());
}

#[test]
fn hybrid_witness_is_named_with_its_pq_key() {
    let mut rng = StdRng::seed_from_u64(34);
    let mut d = devices(2, true, &mut rng);
    let (a, b) = d.split_at_mut(1);
    let (rec, ia, _, _, _) = meet(&mut a[0], &mut b[0], epoch(), &mut rng);
    assert!(rec.is_hybrid());
    let req = request(&a[0], ia).unwrap();
    let resp = respond(&b[0], &req).unwrap();
    assert!(resp.opening.pq.is_some());
    assert!(accept(&a[0], &resp).is_ok());
    // A classical opening for the same minute is not enough for a hybrid record.
    let classical = WitnessResponse { record_digest: rec.digest(), opening: b[0].id.opening(rec.epoch) };
    assert_eq!(accept(&a[0], &classical).err(), Some(WitnessError::BadOpening));
}

#[test]
fn a_stranger_with_the_digest_cannot_get_the_opening() {
    let mut rng = StdRng::seed_from_u64(35);
    let mut d = devices(3, false, &mut rng);
    let (a, rest) = d.split_at_mut(1);
    let (b, eve) = rest.split_at_mut(1);
    let (rec, ia, _, _, _) = meet(&mut a[0], &mut b[0], epoch(), &mut rng);
    // Eve signs with her own key for that minute.
    let mut forged = request(&a[0], ia).unwrap();
    forged.requester_epk = eve[0].id.epk(rec.epoch);
    forged.sig = sakshi::crypto::sign(
        &eve[0].id.ephemeral(rec.epoch),
        &sakshi::crypto::h("sakshi/v2/witness-request", &[&rec.digest()]),
    );
    assert_eq!(check_request(&b[0], &forged), Err(WitnessError::NotThePeer));
    assert!(respond(&b[0], &forged).is_err());
    // Eve keeps Alice's pseudonym but cannot sign for it.
    let mut stolen = request(&a[0], ia).unwrap();
    stolen.sig = forged.sig;
    assert_eq!(check_request(&b[0], &stolen), Err(WitnessError::BadSignature));
}

#[test]
fn requests_are_tied_to_one_record() {
    let mut rng = StdRng::seed_from_u64(36);
    let mut d = devices(3, false, &mut rng);
    let (a, rest) = d.split_at_mut(1);
    let (b, c) = rest.split_at_mut(1);
    let (_, ia1, _, _, _) = meet(&mut a[0], &mut b[0], epoch(), &mut rng);
    let (_, ia2, _, _, _) = meet(&mut a[0], &mut c[0], epoch() + 1, &mut rng);
    // A request for Alice's meeting with Carol means nothing to Bob.
    let other = request(&a[0], ia2).unwrap();
    assert_eq!(check_request(&b[0], &other), Err(WitnessError::NoSuchRecord));
    // Changing the epoch breaks the match even with the right digest.
    let mut req = request(&a[0], ia1).unwrap();
    req.epoch += 1;
    assert_eq!(check_request(&b[0], &req), Err(WitnessError::NotThePeer));
    // Every single-bit change of the encoded request is rejected.
    let enc = request(&a[0], ia1).unwrap().encode();
    for i in 0..enc.len() {
        for bit in 0..8 {
            let mut t = enc.clone();
            t[i] ^= 1 << bit;
            if let Ok(r) = WitnessRequest::decode(&t) {
                assert!(check_request(&b[0], &r).is_err(), "byte {i} bit {bit}");
            }
        }
    }
}

#[test]
fn a_response_from_the_wrong_person_is_refused() {
    let mut rng = StdRng::seed_from_u64(37);
    let mut d = devices(3, false, &mut rng);
    let (a, rest) = d.split_at_mut(1);
    let (b, c) = rest.split_at_mut(1);
    let (rec, _, _, _, _) = meet(&mut a[0], &mut b[0], epoch(), &mut rng);
    // Carol offers her own (valid) opening for that minute.
    let fake = WitnessResponse { record_digest: rec.digest(), opening: c[0].id.opening(rec.epoch) };
    assert_eq!(accept(&a[0], &fake).err(), Some(WitnessError::BadOpening));
    // Bob's opening for a different minute.
    let stale = WitnessResponse { record_digest: rec.digest(), opening: b[0].id.opening(rec.epoch + 5) };
    assert_eq!(accept(&a[0], &stale).err(), Some(WitnessError::BadOpening));
    // Truncated or tampered bytes never decode into an accepted response.
    let good = WitnessResponse { record_digest: rec.digest(), opening: b[0].id.opening(rec.epoch) }.encode();
    for n in 0..good.len() {
        assert!(WitnessResponse::decode(&good[..n]).is_err());
    }
    for i in 0..good.len() {
        let mut t = good.clone();
        t[i] ^= 0x80;
        if let Ok(r) = WitnessResponse::decode(&t) {
            assert!(accept(&a[0], &r).is_err(), "byte {i}");
        }
    }
}
