//! The chain-head leak fix (SPEC section 5.6): a passive radio observer must
//! not see any value that is stable across handshakes.

use rand::rngs::StdRng;
use rand::SeedableRng;
use sakshi::encounter::Device;
use sakshi::identity::EPOCH_SECS;
use sakshi::channel::{channel_key, open_head, seal_head, shared, x_public};
use sakshi::encounter::{EncounterError, Role};
use sakshi::session::{
    decode_hello, encode_hello, Initiator, Ranger, Responder, SessionError, Step, HEAD_MSG_BYTES,
};
use sakshi::sim::{rtt_ns, SimLedger};
use std::collections::HashSet;

const T0: u64 = 1_800_000_000;

struct Tof(f64);
impl Ranger for Tof {
    fn measure_ns(&mut self) -> u64 {
        rtt_ns(self.0)
    }
    fn name(&self) -> &'static str {
        "tof"
    }
}

fn setup(n: usize) -> (StdRng, Vec<Device>, u64) {
    let mut rng = StdRng::seed_from_u64(5);
    let mut ledger = SimLedger::default();
    let beacon = ledger.emit_beacon(T0, &mut rng);
    let mut devs = Vec::new();
    for _ in 0..n {
        let mut d = Device::new(&mut rng);
        d.anchor_in(beacon);
        devs.push(d);
    }
    (rng, devs, (T0 + 60) / EPOCH_SECS)
}

/// Every message on the air, tagged with its sender.
type Wire = Vec<(u8, Vec<u8>)>;

/// Pump the six messages and return everything either side sent, tagged
/// with the sender (0 = initiator, 1 = responder). Stops at the first error.
fn capture(
    a: &mut Device,
    b: &mut Device,
    epoch: u64,
    dist_a: f64,
    dist_b: f64,
    rng: &mut StdRng,
) -> (Wire, Result<(), SessionError>) {
    let mut log = Vec::new();
    let (mut ini, m1) = Initiator::start(a, epoch, rng);
    let mut res = Responder::new();
    let (mut ra, mut rb) = (Tof(dist_a), Tof(dist_b));
    log.push((0, m1.clone()));
    macro_rules! step {
        ($e:expr) => {
            match $e {
                Ok(Step::Send(m)) => m,
                Ok(Step::Done { reply, .. }) => reply.unwrap_or_default(),
                Err(e) => return (log, Err(e)),
            }
        };
    }
    let m2 = step!(res.handle(b, &m1, epoch, &mut rb, rng));
    log.push((1, m2.clone()));
    let h_a = step!(ini.handle(a, &m2, &mut ra));
    log.push((0, h_a.clone()));
    let h_b = step!(res.handle(b, &h_a, epoch, &mut rb, rng));
    log.push((1, h_b.clone()));
    let m3 = step!(ini.handle(a, &h_b, &mut ra));
    log.push((0, m3.clone()));
    let m4 = step!(res.handle(b, &m3, epoch, &mut rb, rng));
    log.push((1, m4.clone()));
    let _ = step!(ini.handle(a, &m4, &mut ra));
    (log, Ok(()))
}

fn windows(msgs: &[(u8, Vec<u8>)], who: u8) -> HashSet<Vec<u8>> {
    let mut set = HashSet::new();
    for (s, m) in msgs {
        if *s == who {
            for w in m.windows(32) {
                set.insert(w.to_vec());
            }
        }
    }
    set
}

#[test]
fn chain_heads_never_appear_on_the_wire() {
    let (mut rng, mut d, epoch) = setup(2);
    let (head_a, head_b) = (d[0].chain.head(), d[1].chain.head());
    let (a, b) = d.split_at_mut(1);
    let (log, res) = capture(&mut a[0], &mut b[0], epoch, 1.0, 1.0, &mut rng);
    assert!(res.is_ok());
    assert_eq!(log.len(), 6);
    for (_, m) in &log {
        for w in m.windows(32) {
            assert_ne!(w, head_a, "initiator's chain head visible in clear");
            assert_ne!(w, head_b, "responder's chain head visible in clear");
        }
    }
}

#[test]
fn record_still_embeds_both_real_heads() {
    // Encrypting the heads must not change what the record commits to.
    let (mut rng, mut d, epoch) = setup(2);
    let (head_a, head_b) = (d[0].chain.head(), d[1].chain.head());
    let (a, b) = d.split_at_mut(1);
    let (_, res) = capture(&mut a[0], &mut b[0], epoch, 1.0, 1.0, &mut rng);
    assert!(res.is_ok());
    // Both chains grew by one entry, and each pinned the other's old head.
    assert_eq!(a[0].chain.len(), 2);
    let get = |d: &Device| match d.chain.entry(1) {
        sakshi::chain::Entry::Encounter(r) => r.clone(),
        _ => panic!("entry 1 should be the encounter"),
    };
    let (rec_a, rec_b) = (get(&a[0]), get(&b[0]));
    assert_eq!(rec_a, rec_b);
    assert_eq!(rec_a.head_a, head_a);
    assert_eq!(rec_a.head_b, head_b);
    assert!(rec_a.signatures_valid());
}

#[test]
fn observer_cannot_link_a_device_across_epochs() {
    // Alice's chain does not grow between the two attempts (the first one
    // is aborted because Bob's radio says 5 km), so her chain head is the
    // same in both. Under wire version 0 that head would be a stable
    // identifier. Now no 32-byte value repeats across her two sessions.
    let (mut rng, mut d, epoch) = setup(3);
    let head_before = d[0].chain.head();
    let (rest, bob_carol) = d.split_at_mut(1);
    let (bob, carol) = bob_carol.split_at_mut(1);
    let alice = &mut rest[0];

    let (log1, r1) = capture(alice, &mut bob[0], epoch, 0.5, 5000.0, &mut rng);
    assert!(r1.is_err(), "first attempt must abort so Alice's head stays the same");
    assert_eq!(alice.chain.head(), head_before);

    // Five minutes later: a new epoch, so a new ephemeral signing key.
    let (log2, r2) = capture(alice, &mut carol[0], epoch + 5, 0.5, 0.5, &mut rng);
    assert!(r2.is_ok());

    let w1 = windows(&log1, 0);
    let w2 = windows(&log2, 0);
    assert!(w1.is_disjoint(&w2), "a value repeats across Alice's two handshakes");
    // The responders' own values do not repeat either.
    assert!(windows(&log1, 1).is_disjoint(&windows(&log2, 1)));
}

#[test]
fn tampered_head_message_is_rejected() {
    let (mut rng, mut d, epoch) = setup(2);
    let (a, b) = d.split_at_mut(1);
    let (mut ini, m1) = Initiator::start(&a[0], epoch, &mut rng);
    let mut res = Responder::new();
    let Step::Send(m2) = res.handle(&mut b[0], &m1, epoch, &mut Tof(1.0), &mut rng).unwrap()
    else {
        unreachable!()
    };
    let Step::Send(mut h_a) = ini.handle(&mut a[0], &m2, &mut Tof(1.0)).unwrap() else {
        unreachable!()
    };
    assert_eq!(h_a.len(), HEAD_MSG_BYTES);
    h_a[10] ^= 1;
    let err = res.handle(&mut b[0], &h_a, epoch, &mut Tof(1.0), &mut rng).unwrap_err();
    assert_eq!(err, SessionError::BadChannel);
}

#[test]
fn head_message_from_another_session_is_rejected() {
    // Replaying a sealed head from an earlier handshake fails, because the
    // channel key depends on fresh nonces and fresh X25519 keys.
    let (mut rng, mut d, epoch) = setup(2);
    let (a, b) = d.split_at_mut(1);
    let (log, res) = capture(&mut a[0], &mut b[0], epoch, 1.0, 1.0, &mut rng);
    assert!(res.is_ok());
    let old_head_msg = log[2].1.clone();

    let mut c = Device::new(&mut rng);
    let mut ledger = SimLedger::default();
    c.anchor_in(ledger.emit_beacon(T0, &mut rng));
    let (_ini2, n1) = Initiator::start(&c, epoch, &mut rng);
    let mut res2 = Responder::new();
    res2.handle(&mut b[0], &n1, epoch, &mut Tof(1.0), &mut rng).unwrap();
    let err = res2.handle(&mut b[0], &old_head_msg, epoch, &mut Tof(1.0), &mut rng).unwrap_err();
    assert_eq!(err, SessionError::BadChannel);
}

#[test]
fn low_order_x25519_key_is_rejected() {
    // An all-zero X25519 key would make the shared secret independent of
    // the honest device's secret.
    let (mut rng, mut d, epoch) = setup(2);
    let (a, b) = d.split_at_mut(1);
    let (_ini, mut m1) = Initiator::start(&a[0], epoch, &mut rng);
    for byte in &mut m1[74..106] {
        *byte = 0;
    }
    let mut res = Responder::new();
    let err = res.handle(&mut b[0], &m1, epoch, &mut Tof(1.0), &mut rng).unwrap_err();
    assert_eq!(err, SessionError::BadChannel);
}

#[test]
fn version_zero_messages_are_no_longer_accepted() {
    let (mut rng, mut d, epoch) = setup(2);
    let (a, b) = d.split_at_mut(1);
    let (_ini, mut m1) = Initiator::start(&a[0], epoch, &mut rng);
    m1[0] = 0;
    let mut res = Responder::new();
    let err = res.handle(&mut b[0], &m1, epoch, &mut Tof(1.0), &mut rng).unwrap_err();
    assert_eq!(err, SessionError::UnsupportedVersion(0));
}

#[test]
fn version_one_messages_are_no_longer_accepted() {
    // Wire version 1 did not sign the X25519 keys (SPEC 5.6).
    let (mut rng, mut d, epoch) = setup(2);
    let (a, b) = d.split_at_mut(1);
    let (_ini, mut m1) = Initiator::start(&a[0], epoch, &mut rng);
    m1[0] = 1;
    let mut res = Responder::new();
    let err = res.handle(&mut b[0], &m1, epoch, &mut Tof(1.0), &mut rng).unwrap_err();
    assert_eq!(err, SessionError::UnsupportedVersion(1));
}

/// A man in the middle replaces each side's X25519 key with its own and
/// re-encrypts the heads. It can read both heads (an active attacker learns
/// heads anyway), but because wire version 2 signs H(xpk_A, xpk_B), the two
/// sides sign different transcripts and no record is committed.
#[test]
fn substituted_x25519_keys_break_the_handshake() {
    let (mut rng, mut d, epoch) = setup(2);
    let (a, b) = d.split_at_mut(1);
    let (a, b) = (&mut a[0], &mut b[0]);
    let (len_a, len_b) = (a.chain.len(), b.chain.len());
    let (m_to_b, m_to_a) = ([7u8; 32], [9u8; 32]);

    let (mut ini, m1) = Initiator::start(a, epoch, &mut rng);
    let hello_a = decode_hello(&m1).unwrap();
    let mut hello_a2 = hello_a.clone();
    hello_a2.xpk = x_public(&m_to_b);

    let mut res = Responder::new();
    let Step::Send(m2) =
        res.handle(b, &encode_hello(&hello_a2), epoch, &mut Tof(1.0), &mut rng).unwrap()
    else {
        unreachable!()
    };
    let hello_b = decode_hello(&m2).unwrap();
    let mut hello_b2 = hello_b.clone();
    hello_b2.xpk = x_public(&m_to_a);

    // The attacker's two channel keys: one with A, one with B.
    let k_a = channel_key(&shared(&m_to_a, &hello_a.xpk).unwrap(), &hello_a, &hello_b2);
    let k_b = channel_key(&shared(&m_to_b, &hello_b.xpk).unwrap(), &hello_a2, &hello_b);

    let Step::Send(h_a) = ini.handle(a, &encode_hello(&hello_b2), &mut Tof(1.0)).unwrap() else {
        unreachable!()
    };
    let head_a = open_head(&k_a, Role::A, &h_a[2..]).expect("attacker reads head_A");
    let mut h_a2 = h_a[..2].to_vec();
    h_a2.extend(seal_head(&k_b, Role::A, &head_a));

    let Step::Send(h_b) = res.handle(b, &h_a2, epoch, &mut Tof(1.0), &mut rng).unwrap() else {
        unreachable!()
    };
    let head_b = open_head(&k_b, Role::B, &h_b[2..]).expect("attacker reads head_B");
    let mut h_b2 = h_b[..2].to_vec();
    h_b2.extend(seal_head(&k_a, Role::B, &head_b));
    assert_eq!((head_a, head_b), (a.chain.head(), b.chain.head()));

    // Each side's ranging key differs: a relay must run two ranging sessions.
    assert_ne!(ini.ranging_key(), res.ranging_key());
    let Step::Send(m3) = ini.handle(a, &h_b2, &mut Tof(1.0)).unwrap() else { unreachable!() };
    // B binds (attacker key, xpk_B); A signed (xpk_A, attacker key).
    let err = res.handle(b, &m3, epoch, &mut Tof(1.0), &mut rng).unwrap_err();
    assert_eq!(err, SessionError::Encounter(EncounterError::BadSignature));
    assert_eq!((a.chain.len(), b.chain.len()), (len_a, len_b));
}

#[test]
fn both_sides_derive_the_same_ranging_key() {
    let (mut rng, mut d, epoch) = setup(2);
    let (a, b) = d.split_at_mut(1);
    let (mut ini, m1) = Initiator::start(&a[0], epoch, &mut rng);
    assert!(ini.ranging_key().is_none());
    let mut res = Responder::new();
    let Step::Send(m2) = res.handle(&mut b[0], &m1, epoch, &mut Tof(1.0), &mut rng).unwrap()
    else {
        unreachable!()
    };
    ini.handle(&mut a[0], &m2, &mut Tof(1.0)).unwrap();
    assert!(ini.ranging_key().is_some());
    assert_eq!(ini.ranging_key(), res.ranging_key());
}
