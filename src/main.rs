//! `sakshi`: the open verifier and a few tools around the reference core.
//!
//!   sakshi                      narrated demo (same as `sakshi demo`)
//!   sakshi verify PROOF [opts]  check a proof file; prints who, when, anchors
//!   sakshi inspect PROOF        list what a proof contains and its lookup hints
//!   sakshi sim-proof OUT ANCH   write a sample proof and its anchor table
//!   sakshi bench [opts]         timing of the crypto core, one CSV row per run
//!
//! The verifier never takes a time from the proof file. Anchor times come
//! from an anchor table the verifier built from its own lookups
//! (`eval/fetch_anchors.py` does this for drand and OpenTimestamps):
//!
//!   beacon    <64 hex chars> <unix seconds>
//!   published <64 hex chars> <unix seconds>

mod demo;

use rand::rngs::OsRng;
use sakshi::codec::{
    decode_proof_file, encode_proof_file, Attestation, Proof, ProofFile, ATT_BEACON,
    ATT_PUBLISHED_HEAD,
};
use sakshi::crypto::Hash;
use sakshi::encounter::{Device, EncounterRecord, Role};
use sakshi::identity::EPOCH_SECS;
use sakshi::proof::{verify_evidence, AnchorTable, Policy, ProofError, Witness};
use sakshi::session::{Initiator, Ranger, Responder, Step, UNRANGED};
use sakshi::sim::SimLedger;
use std::process::ExitCode;
use std::time::Instant;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let res = match args.first().map(String::as_str) {
        None | Some("demo") => {
            demo::run();
            Ok(ExitCode::SUCCESS)
        }
        Some("verify") => cmd_verify(&args[1..]),
        Some("inspect") => cmd_inspect(&args[1..]),
        Some("sim-proof") => cmd_sim_proof(&args[1..]),
        Some("bench") => cmd_bench(&args[1..]),
        Some("-h" | "--help" | "help") => {
            print!("{USAGE}");
            Ok(ExitCode::SUCCESS)
        }
        Some(other) => Err(format!("unknown command {other:?}\n\n{USAGE}")),
    };
    res.unwrap_or_else(|e| {
        eprintln!("sakshi: {e}");
        ExitCode::from(2)
    })
}

const USAGE: &str = "\
usage:
  sakshi [demo]
  sakshi verify PROOF.bin [--anchors FILE] [--max-rtt-ns N | --allow-unranged]
                          [--max-window-secs N] [--min-witnesses N]
                          [--trusted HEX]... [--require-pq]
  sakshi inspect PROOF.bin
  sakshi sim-proof OUT.bin OUT-anchors.txt [--hybrid]
  sakshi bench [--iters N] [--label TEXT]

verify exits 0 on PASS, 1 on FAIL, 2 on a usage or file error.
";

// ---------- small helpers ----------

fn hex32(s: &str) -> Result<Hash, String> {
    let v = hex::decode(s).map_err(|e| format!("bad hex {s:?}: {e}"))?;
    v.try_into().map_err(|_| format!("expected 32 bytes of hex: {s:?}"))
}

fn num(s: Option<&String>, what: &str) -> Result<u64, String> {
    s.ok_or(format!("{what} needs a value"))?.parse().map_err(|e| format!("{what}: {e}"))
}

/// Unix seconds to "YYYY-MM-DD HH:MM:SS UTC" (proleptic Gregorian).
fn utc(t: u64) -> String {
    let (days, secs) = ((t / 86_400) as i64, t % 86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC", secs / 3600, secs / 60 % 60, secs % 60)
}

fn rtt_text(rtt: u64) -> String {
    if rtt == UNRANGED {
        "UNRANGED (no distance measurement)".into()
    } else {
        format!("{rtt} ns (about {:.1} m)", rtt as f64 * 0.299_792_458 / 2.0)
    }
}

fn read_anchor_table(path: &str) -> Result<AnchorTable, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let mut t = AnchorTable::default();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        let [kind, h, time] = f[..] else {
            return Err(format!("{path}:{}: expected `kind hex time`", n + 1));
        };
        let (h, time) = (hex32(h)?, time.parse::<u64>().map_err(|e| format!("{path}: {e}"))?);
        match kind {
            "beacon" => t.beacons.insert(h, time),
            "published" => t.published.insert(h, time),
            k => return Err(format!("{path}:{}: unknown kind {k:?}", n + 1)),
        };
    }
    Ok(t)
}

fn load_proof(path: &str) -> Result<ProofFile, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    decode_proof_file(&bytes).map_err(|e| format!("{path}: not a valid proof file: {e:?}"))
}

fn attestations_for<'a>(f: &'a ProofFile, kind: u8, key: &Hash) -> Vec<&'a Attestation> {
    f.attestations.iter().filter(|a| a.kind == kind && a.key == *key).collect()
}

fn prover_role_name(r: Role) -> &'static str {
    match r {
        Role::A => "initiator (A)",
        Role::B => "responder (B)",
    }
}

// ---------- verify ----------

fn cmd_verify(args: &[String]) -> Result<ExitCode, String> {
    let mut path = None;
    let mut anchors = None;
    let mut policy = Policy::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--anchors" => anchors = Some(it.next().ok_or("--anchors needs a file")?.clone()),
            "--max-rtt-ns" => policy.max_rtt_ns = num(it.next(), a)?,
            "--allow-unranged" => policy.max_rtt_ns = UNRANGED,
            "--max-window-secs" => policy.max_window_secs = num(it.next(), a)?,
            "--min-witnesses" => policy.min_named_witnesses = num(it.next(), a)? as usize,
            "--trusted" => {
                policy.trusted.insert(hex32(it.next().ok_or("--trusted needs a key")?)?);
                policy.min_trusted_witnesses = policy.min_trusted_witnesses.max(1);
            }
            "--require-pq" => policy.require_pq = true,
            p if !p.starts_with("--") && path.is_none() => path = Some(p.to_string()),
            other => return Err(format!("unexpected argument {other:?}")),
        }
    }
    let path = path.ok_or("verify needs a proof file")?;
    let file = load_proof(&path)?;
    let table = match &anchors {
        Some(p) => read_anchor_table(p)?,
        None => AnchorTable::default(),
    };

    let (kind, members) = match &file.proof {
        Proof::Presence(_) => ("presence", None),
        Proof::Gathering(g) => ("gathering", Some(&g.members)),
    };
    let ev = file.proof.evidence();
    println!("proof file   {path}");
    println!("kind         {kind} proof, {} piece(s) of evidence", ev.len());
    println!(
        "policy       max rtt {}, max window {} s, >= {} named witness(es){}{}",
        if policy.max_rtt_ns == UNRANGED { "any (unranged allowed)".into() } else { format!("{} ns", policy.max_rtt_ns) },
        policy.max_window_secs,
        policy.min_named_witnesses,
        if policy.min_trusted_witnesses > 0 { format!(", >= {} trusted", policy.min_trusted_witnesses) } else { String::new() },
        if policy.require_pq { ", hybrid post-quantum required" } else { "" },
    );
    if let Some(m) = members {
        for k in m {
            println!("member       {}", hex::encode(k));
        }
    }

    let mut first_err: Option<ProofError> = None;
    for (n, e) in ev.iter().enumerate() {
        let rec = &e.record;
        println!("\nevidence #{n}");
        println!("  prover       {}  as {}", hex::encode(e.prover_opening.lt_pub), prover_role_name(e.prover_role));
        if let Some(fp) = e.prover_opening.pq_fingerprint() {
            println!("  prover pq id {}", hex::encode(fp));
        }
        match &e.witness_opening {
            Some(w) => println!("  witness      {}  (named)", hex::encode(w.lt_pub)),
            None => println!("  witness      anonymous pseudonym {}", hex::encode(rec.epk(other(e.prover_role)))),
        }
        println!(
            "  epoch        {} = {} .. +60 s",
            rec.epoch,
            utc(rec.epoch * EPOCH_SECS)
        );
        println!("  distance     {}", rtt_text(rec.rtt_ns));
        println!("  signatures   {}", if rec.is_hybrid() { "Ed25519 + ML-DSA-44 (hybrid)" } else { "Ed25519 (classical)" });
        print_anchor("anchor-in ", &e.beacon, table.beacons.get(&e.beacon), &attestations_for(&file, ATT_BEACON, &e.beacon));
        print_anchor("anchor-out", &e.published_head, table.published.get(&e.published_head), &attestations_for(&file, ATT_PUBLISHED_HEAD, &e.published_head));
        println!("  chain        {} entr(ies) between anchor and record, {} after it", e.pre.len(), e.post.len());
        match verify_evidence(e, &policy, &table) {
            Ok(f) => {
                println!("  result       OK: present between {} and {}", utc(f.not_before), utc(f.not_after));
                if let Witness::Anonymous(_) = f.witness {
                    println!("               (anonymous witness: does not count towards thresholds)");
                }
            }
            Err(err) => {
                println!("  result       FAIL: {}", explain(&err));
                first_err.get_or_insert(err);
            }
        }
    }

    println!();
    let overall = match (&file.proof, first_err) {
        (_, Some(e)) => Err(e),
        (Proof::Presence(p), None) => p.verify(&policy, &table).map(|v| {
            format!(
                "prover {} was with {} named witness(es) ({} trusted, {} anonymous ignored) between {} and {}",
                hex::encode(v.prover),
                v.named_witnesses.len(),
                v.trusted_witnesses,
                v.anonymous_witnesses,
                utc(v.not_before),
                utc(v.not_after)
            )
        }),
        (Proof::Gathering(g), None) => g.verify(&policy, &table).map(|(nb, na)| {
            format!("all {} members were together between {} and {}", g.members.len(), utc(nb), utc(na))
        }),
    };
    match overall {
        Ok(msg) => {
            println!("PASS  {msg}");
            Ok(ExitCode::SUCCESS)
        }
        Err(e) => {
            println!("FAIL  {}", explain(&e));
            Ok(ExitCode::from(1))
        }
    }
}

fn other(r: Role) -> Role {
    match r {
        Role::A => Role::B,
        Role::B => Role::A,
    }
}

fn print_anchor(label: &str, key: &Hash, time: Option<&u64>, atts: &[&Attestation]) {
    let t = match time {
        Some(t) => utc(*t),
        None => "time NOT SUPPLIED (look it up; see --anchors)".into(),
    };
    println!("  {label}   {}  {t}", hex::encode(key));
    for a in atts {
        println!("               hint: {}", String::from_utf8_lossy(&a.data).chars().take(160).collect::<String>());
    }
}

fn explain(e: &ProofError) -> String {
    use ProofError::*;
    match e {
        UnknownBeacon => "the anchor-in beacon's time is not in the anchor table".into(),
        HeadNotPublished => "the anchor-out head's publication time is not in the anchor table".into(),
        TooFar { rtt_ns } => format!("round trip {} exceeds the policy limit", rtt_text(*rtt_ns)),
        other => format!("{other:?}"),
    }
}

// ---------- inspect ----------

fn cmd_inspect(args: &[String]) -> Result<ExitCode, String> {
    let path = args.first().ok_or("inspect needs a proof file")?;
    let file = load_proof(path)?;
    let bytes = encode_proof_file(&file).len();
    println!("# {path}: {bytes} bytes");
    for (n, e) in file.proof.evidence().iter().enumerate() {
        let r: &EncounterRecord = &e.record;
        println!("evidence {n} epoch {} rtt_ns {} hybrid {}", r.epoch, r.rtt_ns, r.is_hybrid());
        println!("beacon {}", hex::encode(e.beacon));
        println!("published {}", hex::encode(e.published_head));
    }
    for a in &file.attestations {
        let kind = if a.kind == ATT_BEACON { "beacon" } else { "published" };
        println!("hint {kind} {} {}", hex::encode(a.key), String::from_utf8_lossy(&a.data));
    }
    Ok(ExitCode::SUCCESS)
}

// ---------- sim-proof ----------

fn cmd_sim_proof(args: &[String]) -> Result<ExitCode, String> {
    let hybrid = args.iter().any(|a| a == "--hybrid");
    let paths: Vec<&String> = args.iter().filter(|a| !a.starts_with("--")).collect();
    let [out, anchors_out] = paths[..] else {
        return Err("sim-proof needs OUT.bin and OUT-anchors.txt".into());
    };
    let mut rng = OsRng;
    let mut ledger = SimLedger::default();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let t0 = now - 600;
    let mk = |rng: &mut OsRng| if hybrid { Device::new_hybrid(rng) } else { Device::new(rng) };
    let (mut a, mut b) = (mk(&mut rng), mk(&mut rng));
    let beacon = ledger.emit_beacon(t0, &mut rng);
    a.anchor_in(beacon);
    b.anchor_in(beacon);
    let epoch = (t0 + 120) / EPOCH_SECS;
    let (_, i, _) = sakshi::encounter::encounter(&mut a, &mut b, epoch, 10, &mut rng)
        .map_err(|e| format!("{e:?}"))?;
    let published = a.chain.head();
    let wo = if hybrid { b.id.opening_hybrid(epoch) } else { b.id.opening(epoch) };
    let ev = a.prove(i, a.chain.len(), Some(wo)).map_err(|e| format!("{e:?}"))?;
    let file = ProofFile {
        proof: Proof::Presence(sakshi::proof::PresenceProof { evidence: vec![ev] }),
        attestations: vec![Attestation {
            kind: ATT_BEACON,
            key: beacon,
            data: br#"{"source":"simulated"}"#.to_vec(),
        }],
    };
    let bytes = encode_proof_file(&file);
    std::fs::write(out, &bytes).map_err(|e| e.to_string())?;
    let table = format!(
        "# simulated anchors, not public\nbeacon {} {t0}\npublished {} {}\n",
        hex::encode(beacon),
        hex::encode(published),
        now - 300
    );
    std::fs::write(anchors_out, table).map_err(|e| e.to_string())?;
    println!("wrote {out} ({} bytes) and {anchors_out}", bytes.len());
    Ok(ExitCode::SUCCESS)
}

// ---------- bench ----------

struct Fixed(u64);
impl Ranger for Fixed {
    fn measure_ns(&mut self) -> u64 {
        self.0
    }
    fn name(&self) -> &'static str {
        "fixed"
    }
}

/// Run the six-message handshake in memory; returns elapsed ns per side.
fn session_once(a: &mut Device, b: &mut Device, epoch: u64) -> (u128, u128) {
    let mut rng = OsRng;
    let (mut ta, mut tb) = (0u128, 0u128);
    let t = Instant::now();
    let (mut ini, m1) = Initiator::start(a, epoch, &mut rng);
    ta += t.elapsed().as_nanos();
    let mut res = Responder::new();
    let mut step_b = |b: &mut Device, m: &[u8], res: &mut Responder, tb: &mut u128| {
        let t = Instant::now();
        let s = res.handle(b, m, epoch, &mut Fixed(10), &mut rng).expect("responder");
        *tb += t.elapsed().as_nanos();
        s
    };
    let step_a = |a: &mut Device, m: &[u8], ini: &mut Initiator, ta: &mut u128| {
        let t = Instant::now();
        let s = ini.handle(a, m, &mut Fixed(10)).expect("initiator");
        *ta += t.elapsed().as_nanos();
        s
    };
    let Step::Send(m2) = step_b(b, &m1, &mut res, &mut tb) else { unreachable!() };
    let Step::Send(ha) = step_a(a, &m2, &mut ini, &mut ta) else { unreachable!() };
    let Step::Send(hb) = step_b(b, &ha, &mut res, &mut tb) else { unreachable!() };
    let Step::Send(m3) = step_a(a, &hb, &mut ini, &mut ta) else { unreachable!() };
    let Step::Done { reply: Some(m4), .. } = step_b(b, &m3, &mut res, &mut tb) else { unreachable!() };
    let Step::Done { .. } = step_a(a, &m4, &mut ini, &mut ta) else { unreachable!() };
    (ta, tb)
}

fn cmd_bench(args: &[String]) -> Result<ExitCode, String> {
    let mut iters = 200u64;
    let mut label = String::from("unlabelled");
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--iters" => iters = num(it.next(), a)?,
            "--label" => label = it.next().ok_or("--label needs text")?.clone(),
            other => return Err(format!("unexpected argument {other:?}")),
        }
    }
    let mut rng = OsRng;
    let epoch = 30_000_000;
    println!("label,target,op,mode,iter,ns");
    let target = format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS);
    let row = |op: &str, mode: &str, i: u64, ns: u128| println!("{label},{target},{op},{mode},{i},{ns}");

    for hybrid in [false, true] {
        let mode = if hybrid { "hybrid" } else { "classical" };
        let mk = |rng: &mut OsRng| if hybrid { Device::new_hybrid(rng) } else { Device::new(rng) };
        let (mut a, mut b) = (mk(&mut rng), mk(&mut rng));
        let beacon = [7u8; 32];
        a.anchor_in(beacon);
        b.anchor_in(beacon);
        // Warm-up, not recorded.
        for _ in 0..3 {
            session_once(&mut a, &mut b, epoch);
        }
        let n = if hybrid { iters.min(100) } else { iters };
        for i in 0..n {
            let (ta, tb) = session_once(&mut a, &mut b, epoch);
            row("handshake_initiator", mode, i, ta);
            row("handshake_responder", mode, i, tb);
            row("handshake_both", mode, i, ta + tb);
        }
        // Proof build and verify for the most recent encounter.
        let mut ledger = SimLedger::default();
        let mut c = mk(&mut rng);
        let mut d = mk(&mut rng);
        let bc = ledger.emit_beacon(1, &mut rng);
        c.anchor_in(bc);
        d.anchor_in(bc);
        let ep = 1;
        let (_, ic, _) = sakshi::encounter::encounter(&mut c, &mut d, ep, 10, &mut rng).unwrap();
        ledger.publish(c.chain.head(), 61);
        let policy = Policy { require_pq: hybrid, ..Policy::default() };
        for i in 0..n {
            let t = Instant::now();
            let wo = if hybrid { d.id.opening_hybrid(ep) } else { d.id.opening(ep) };
            let ev = c.prove(ic, c.chain.len(), Some(wo)).unwrap();
            let bytes = encode_proof_file(&ProofFile {
                proof: Proof::Presence(sakshi::proof::PresenceProof { evidence: vec![ev] }),
                attestations: vec![],
            });
            row("proof_build_encode", mode, i, t.elapsed().as_nanos());
            let t = Instant::now();
            let f = decode_proof_file(&bytes).unwrap();
            let Proof::Presence(p) = f.proof else { unreachable!() };
            p.verify(&policy, &ledger).unwrap();
            row("proof_decode_verify", mode, i, t.elapsed().as_nanos());
            if i == 0 {
                eprintln!("{mode}: proof file {} bytes", bytes.len());
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}
