//! Demo: four friends meet, build a gathering proof, a stranger verifies it.
//! Then a few attacks, then timings. Run with `cargo run --release` or
//! `sakshi demo`.

use rand::rngs::OsRng;
use sakshi::crypto::short;
use sakshi::encounter::{encounter, Device, RECORD_BYTES};
use sakshi::identity::EPOCH_SECS;
use sakshi::proof::{GatheringProof, Policy, PresenceProof};
use sakshi::sim::{rtt_ns, SimLedger};
use std::time::Instant;

pub fn run() {
    let mut rng = OsRng;
    let mut ledger = SimLedger::default();
    let t0: u64 = 1_800_000_000;
    let names = ["Asha", "Bilal", "Chen", "Divya"];

    println!("== 1. Four phones, no server, no GPS ==");
    let mut d: Vec<Device> = names.iter().map(|_| Device::new(&mut rng)).collect();
    for (n, x) in names.iter().zip(&d) {
        println!("  {n:<6} identity {}  (never broadcast)", short(&x.id.public()));
    }

    println!("\n== 2. Each phone notes a public beacon (\"not before\" anchor) ==");
    let beacon = ledger.emit_beacon(t0, &mut rng);
    for x in d.iter_mut() {
        x.anchor_in(beacon);
    }
    println!("  beacon {} published at t0", short(&beacon));

    println!("\n== 3. They meet. Phones handshake over short-range radio ==");
    let epoch = (t0 + 60) / EPOCH_SECS;
    let mut idx = Vec::new();
    for k in 0..3 {
        let (l, r) = d.split_at_mut(k + 1);
        let rtt = rtt_ns(1.5 + k as f64);
        let (rec, i, _) = encounter(&mut l[k], &mut r[0], epoch, rtt, &mut rng).unwrap();
        idx.push(i);
        println!(
            "  {} <-> {}  pseudonyms {} / {}  round trip {} ns  record {}",
            names[k],
            names[k + 1],
            short(&rec.epk_a),
            short(&rec.epk_b),
            rec.rtt_ns,
            short(&rec.digest())
        );
    }

    println!("\n== 4. Later, each phone publishes one 32-byte chain head (\"not after\" anchor) ==");
    for x in &d {
        ledger.publish(x.chain.head(), t0 + 300);
    }

    println!("\n== 5. Gathering proof, checked by a stranger ==");
    let evidence: Vec<_> = (0..3)
        .map(|k| d[k].prove(idx[k], d[k].chain.len(), Some(d[k + 1].id.opening(epoch))).unwrap())
        .collect();
    let proof = GatheringProof { members: d.iter().map(|x| x.id.public()).collect(), evidence };
    let policy = Policy::default();
    let (nb, na) = proof.verify(&policy, &ledger).unwrap();
    println!("  VALID: all 4 were together, between t0+{}s and t0+{}s", nb - t0, na - t0);
    println!("  proof size: {} bytes. It contains no location.", proof.size_bytes());

    println!("\n== 6. Attacks ==");
    let mut far = Device::new(&mut rng);
    let e = encounter(&mut d[0], &mut far, epoch, rtt_ns(5000.0), &mut rng).unwrap_err();
    println!("  relay from 5 km away        -> refused: {e:?}");

    let mut ev = d[0].prove(idx[0], d[0].chain.len(), Some(d[1].id.opening(epoch))).unwrap();
    ev.record.epoch += 1;
    let e = PresenceProof { evidence: vec![ev] }.verify(&policy, &ledger).unwrap_err();
    println!("  edit the time in a record   -> rejected: {e:?}");

    let mut ev = d[0].prove(idx[0], d[0].chain.len(), Some(d[1].id.opening(epoch))).unwrap();
    ev.prover_opening = far.id.opening(epoch);
    let e = PresenceProof { evidence: vec![ev] }.verify(&policy, &ledger).unwrap_err();
    println!("  claim someone else's record -> rejected: {e:?}");

    let ev = d[0].prove(idx[0], d[0].chain.len(), None).unwrap();
    let e = PresenceProof { evidence: vec![ev] }.verify(&policy, &ledger).unwrap_err();
    println!("  invent an unnamed witness   -> rejected: {e:?}");

    println!("\n== 7. Timings on this machine ==");
    let n = 2000;
    let mut a = Device::new(&mut rng);
    let mut b = Device::new(&mut rng);
    a.anchor_in(beacon);
    b.anchor_in(beacon);
    let start = Instant::now();
    let mut last = 0;
    for _ in 0..n {
        last = encounter(&mut a, &mut b, epoch, 10, &mut rng).unwrap().1;
    }
    let per_enc = start.elapsed() / n;
    ledger.publish(a.chain.head(), t0 + 300);
    // Short case: anchor, one encounter, publish.
    let mut c = Device::new(&mut rng);
    let mut e2 = Device::new(&mut rng);
    c.anchor_in(beacon);
    e2.anchor_in(beacon);
    let (_, ic, _) = encounter(&mut c, &mut e2, epoch, 10, &mut rng).unwrap();
    ledger.publish(c.chain.head(), t0 + 300);
    let near = PresenceProof {
        evidence: vec![c.prove(ic, c.chain.len(), Some(e2.id.opening(epoch))).unwrap()],
    };
    // Long case: 2000 chain entries between the two anchors.
    let old = PresenceProof {
        evidence: vec![a.prove(last / 2, a.chain.len(), Some(b.id.opening(epoch))).unwrap()],
    };
    let start = Instant::now();
    for _ in 0..n {
        near.verify(&policy, &ledger).unwrap();
    }
    let per_ver = start.elapsed() / n;
    let start = Instant::now();
    old.verify(&policy, &ledger).unwrap();
    let old_ver = start.elapsed();
    println!("  full handshake, both sides (2 signatures made, 4 checked): {per_enc:?}");
    println!("  verify a 1-witness proof: {per_ver:?}");
    println!("  encounter record: {RECORD_BYTES} bytes");
    println!("  proof, nothing else between the anchors: {} bytes", near.size_bytes());
    println!(
        "  proof, {} other entries between the anchors: {} bytes, verified in {old_ver:?}",
        n - 1,
        old.size_bytes()
    );

    println!("\n== 8. Hybrid post-quantum mode (Ed25519 + ML-DSA-44) ==");
    let mut qa = Device::new_hybrid(&mut rng);
    let mut qb = Device::new_hybrid(&mut rng);
    qa.anchor_in(beacon);
    qb.anchor_in(beacon);
    let m = 200;
    let start = Instant::now();
    let mut qi = 0;
    for _ in 0..m {
        qi = encounter(&mut qa, &mut qb, epoch, 10, &mut rng).unwrap().1;
    }
    let per_enc = start.elapsed() / m;
    let mut qc = Device::new_hybrid(&mut rng);
    let mut qd = Device::new_hybrid(&mut rng);
    qc.anchor_in(beacon);
    qd.anchor_in(beacon);
    let (qrec, qj, _) = encounter(&mut qc, &mut qd, epoch, 10, &mut rng).unwrap();
    ledger.publish(qc.chain.head(), t0 + 300);
    let qproof = PresenceProof {
        evidence: vec![qc.prove(qj, qc.chain.len(), Some(qd.id.opening_hybrid(epoch))).unwrap()],
    };
    let qpolicy = Policy { require_pq: true, ..Policy::default() };
    let start = Instant::now();
    for _ in 0..m {
        qproof.verify(&qpolicy, &ledger).unwrap();
    }
    let per_ver = start.elapsed() / m;
    let _ = qi;
    println!("  full hybrid handshake, both sides: {per_enc:?}");
    println!("  verify a 1-witness hybrid proof: {per_ver:?}");
    println!("  hybrid record: {} bytes", qrec.size_bytes());
    println!("  hybrid proof, nothing else between the anchors: {} bytes", qproof.size_bytes());
}
