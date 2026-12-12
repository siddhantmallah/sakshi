//! The same handshake over three different "radios", including one that
//! does not exist yet. The protocol core is identical in every case.

use rand::rngs::StdRng;
use rand::SeedableRng;
use sakshi::encounter::{Device, EncounterError, EncounterRecord};
use sakshi::identity::EPOCH_SECS;
use sakshi::proof::{Policy, PresenceProof, ProofError};
use sakshi::session::{
    decode_hello, Initiator, Ranger, Responder, SessionError, Step, HELLO_MSG_BYTES, UNRANGED,
};
use sakshi::sim::{rtt_ns, SimLedger};

const T0: u64 = 1_800_000_000;

/// Time-of-flight radio (UWB, Bluetooth Channel Sounding).
struct TimeOfFlight(f64);
impl Ranger for TimeOfFlight {
    fn measure_ns(&mut self) -> u64 {
        rtt_ns(self.0)
    }
    fn name(&self) -> &'static str {
        "time-of-flight"
    }
}

/// Classic Bluetooth: carries bytes, cannot measure distance securely.
struct PlainBluetooth;
impl Ranger for PlainBluetooth {
    fn measure_ns(&mut self) -> u64 {
        UNRANGED
    }
    fn name(&self) -> &'static str {
        "plain-bluetooth"
    }
}

/// A radio from the future with centimetre ranging. Adding it took these
/// seven lines and no protocol change.
struct FutureRadio;
impl Ranger for FutureRadio {
    fn measure_ns(&mut self) -> u64 {
        1
    }
    fn name(&self) -> &'static str {
        "future-radio"
    }
}

/// Pump the four messages between two devices, as a radio driver would.
fn run(
    a: &mut Device,
    b: &mut Device,
    epoch: u64,
    ra: &mut impl Ranger,
    rb: &mut impl Ranger,
    rng: &mut StdRng,
) -> Result<(EncounterRecord, usize), SessionError> {
    let (mut ini, m1) = Initiator::start(a, epoch, rng);
    let mut res = Responder::new();
    let Step::Send(m2) = res.handle(b, &m1, epoch, rb, rng)? else { unreachable!() };
    let Step::Send(h_a) = ini.handle(a, &m2, ra)? else { unreachable!() };
    let Step::Send(h_b) = res.handle(b, &h_a, epoch, rb, rng)? else { unreachable!() };
    let Step::Send(m3) = ini.handle(a, &h_b, ra)? else { unreachable!() };
    let Step::Done { reply: Some(m4), .. } = res.handle(b, &m3, epoch, rb, rng)? else {
        unreachable!()
    };
    let Step::Done { record, index, .. } = ini.handle(a, &m4, ra)? else { unreachable!() };
    Ok((*record, index))
}

fn setup() -> (StdRng, SimLedger, Device, Device, u64) {
    let mut rng = StdRng::seed_from_u64(11);
    let mut ledger = SimLedger::default();
    let mut a = Device::new(&mut rng);
    let mut b = Device::new(&mut rng);
    let beacon = ledger.emit_beacon(T0, &mut rng);
    a.anchor_in(beacon);
    b.anchor_in(beacon);
    (rng, ledger, a, b, (T0 + 60) / EPOCH_SECS)
}

fn proof(a: &Device, b: &Device, i: usize, epoch: u64, ledger: &mut SimLedger) -> PresenceProof {
    ledger.publish(a.chain.head(), T0 + 180);
    PresenceProof {
        evidence: vec![a.prove(i, a.chain.len(), Some(b.id.opening(epoch))).unwrap()],
    }
}

#[test]
fn works_over_time_of_flight_radio() {
    let (mut rng, mut ledger, mut a, mut b, epoch) = setup();
    let (rec, i) =
        run(&mut a, &mut b, epoch, &mut TimeOfFlight(2.0), &mut TimeOfFlight(2.0), &mut rng)
            .unwrap();
    assert_eq!(rec.rtt_ns, rtt_ns(2.0));
    assert_eq!((a.chain.len(), b.chain.len()), (2, 2)); // anchor + the record, on both
    assert!(proof(&a, &b, i, epoch, &mut ledger).verify(&Policy::default(), &ledger).is_ok());
}

#[test]
fn works_over_a_radio_that_does_not_exist_yet() {
    let (mut rng, mut ledger, mut a, mut b, epoch) = setup();
    let (rec, i) = run(&mut a, &mut b, epoch, &mut FutureRadio, &mut FutureRadio, &mut rng).unwrap();
    assert_eq!(rec.rtt_ns, 1);
    assert!(proof(&a, &b, i, epoch, &mut ledger).verify(&Policy::default(), &ledger).is_ok());
}

#[test]
fn unranged_link_is_refused_by_default_and_flagged_when_allowed() {
    // Default devices refuse to sign without a distance measurement.
    let (mut rng, mut ledger, mut a, mut b, epoch) = setup();
    let err = run(&mut a, &mut b, epoch, &mut PlainBluetooth, &mut PlainBluetooth, &mut rng)
        .unwrap_err();
    assert!(matches!(err, SessionError::Encounter(EncounterError::TooFar { .. })));

    // Owners may opt in (useful for demos on ordinary phones)...
    a.max_rtt_ns = UNRANGED;
    b.max_rtt_ns = UNRANGED;
    let (rec, i) =
        run(&mut a, &mut b, epoch, &mut PlainBluetooth, &mut PlainBluetooth, &mut rng).unwrap();
    assert_eq!(rec.rtt_ns, UNRANGED);

    // ...but the record says so forever, and a normal verifier rejects it.
    let p = proof(&a, &b, i, epoch, &mut ledger);
    assert_eq!(
        p.verify(&Policy::default(), &ledger).unwrap_err(),
        ProofError::TooFar { rtt_ns: UNRANGED }
    );
    let lenient = Policy { max_rtt_ns: UNRANGED, ..Policy::default() };
    assert!(p.verify(&lenient, &ledger).is_ok());
}

#[test]
fn responder_measures_for_itself() {
    // A cheating initiator claims 5 ns; the responder's own radio says 5 km.
    let (mut rng, _ledger, mut a, mut b, epoch) = setup();
    let err = run(&mut a, &mut b, epoch, &mut TimeOfFlight(0.5), &mut TimeOfFlight(5000.0), &mut rng)
        .unwrap_err();
    assert!(matches!(err, SessionError::Encounter(EncounterError::TooFar { .. })));
    assert_eq!(b.chain.len(), 1); // only the anchor; nothing committed
}

#[test]
fn malformed_and_wrong_version_messages_are_rejected() {
    let (mut rng, _ledger, a, mut b, epoch) = setup();
    let (_ini, m1) = Initiator::start(&a, epoch, &mut rng);
    assert_eq!(m1.len(), HELLO_MSG_BYTES);
    assert!(decode_hello(&m1).is_ok());
    assert_eq!(decode_hello(&m1[..50]), Err(SessionError::Malformed));
    let mut v9 = m1.clone();
    v9[0] = 9;
    assert_eq!(decode_hello(&v9), Err(SessionError::UnsupportedVersion(9)));
    let mut res = Responder::new();
    let garbage = [0u8, 3, 1, 2, 3];
    assert!(res.handle(&mut b, &garbage, epoch, &mut FutureRadio, &mut rng).is_err());
}
