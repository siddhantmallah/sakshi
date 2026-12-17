//! sakshi-dev: drive the exact API the Android app uses (`SakshiDevice`)
//! from the command line, with state in files. For evaluation scripts only:
//! state files here are NOT encrypted (the app wraps them with the Keystore).
//!
//!   sakshi-dev new STATE [--hybrid] [--allow-unranged]
//!   sakshi-dev anchor-in STATE BEACON_HEX HINT_JSON
//!   sakshi-dev head STATE
//!   sakshi-dev mark-published STATE HEAD_HEX HINT_JSON
//!   sakshi-dev meet STATE_A STATE_B (--rtt-ns N | --unranged)
//!   sakshi-dev records STATE
//!   sakshi-dev opening STATE INDEX OUT
//!   sakshi-dev export STATE INDEX OUT [--witness-opening FILE]
//!   sakshi-dev witness-ask STATE INDEX OUT          ask the peer of INDEX to be named
//!   sakshi-dev witness-answer STATE REQUEST OUT     answer a request (writes the reply)
//!   sakshi-dev witness-accept STATE REPLY OUT       check a reply, write the opening
//!
//! `meet` runs the six-message handshake in memory: the link is simulated,
//! so any rtt given is an input, not a measurement.

use sakshi_ffi::{epoch_of, unranged, SakshiDevice};
use std::sync::Arc;

fn load(p: &str) -> Arc<SakshiDevice> {
    SakshiDevice::load(std::fs::read(p).unwrap_or_else(|e| die(&format!("{p}: {e}")))).unwrap_or_else(|e| die(&e.to_string()))
}

fn save(p: &str, d: &SakshiDevice) {
    std::fs::write(p, d.save()).unwrap_or_else(|e| die(&format!("{p}: {e}")));
}

fn die(m: &str) -> ! {
    eprintln!("sakshi-dev: {m}");
    std::process::exit(2)
}

fn hex32(s: &str) -> Vec<u8> {
    let v = hex::decode(s).unwrap_or_else(|e| die(&format!("bad hex: {e}")));
    if v.len() != 32 {
        die("expected 32 bytes of hex");
    }
    v
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let s = |i: usize| a.get(i).map(String::as_str).unwrap_or_else(|| die("missing argument"));
    let flag = |f: &str| a.iter().any(|x| x == f);
    let opt = |f: &str| a.iter().position(|x| x == f).and_then(|i| a.get(i + 1)).cloned();
    match s(0) {
        "new" => {
            let d = SakshiDevice::create(flag("--hybrid"));
            if flag("--allow-unranged") {
                d.set_max_rtt_ns(unranged());
            }
            save(s(1), &d);
            println!("{}", hex::encode(d.public_id()));
        }
        "anchor-in" => {
            let d = load(s(1));
            let i = d.anchor_in(hex32(s(2)), s(3).to_string()).unwrap_or_else(|e| die(&e.to_string()));
            save(s(1), &d);
            println!("anchor-in at chain index {i}");
        }
        "head" => println!("{}", hex::encode(load(s(1)).chain_head())),
        "mark-published" => {
            let d = load(s(1));
            let i = d.mark_published(hex32(s(2)), s(3).to_string()).unwrap_or_else(|e| die(&e.to_string()));
            save(s(1), &d);
            println!("published head at chain index {i}");
        }
        "meet" => {
            let (pa, pb) = (s(1), s(2));
            let (a_dev, b_dev) = (load(pa), load(pb));
            let rtt = if flag("--unranged") {
                unranged()
            } else {
                opt("--rtt-ns").unwrap_or_else(|| die("--rtt-ns N or --unranged")).parse().unwrap_or_else(|_| die("bad rtt"))
            };
            let epoch = epoch_of(now());
            b_dev.begin_responder().unwrap_or_else(|e| die(&e.to_string()));
            let mut to_b = a_dev.begin_initiator(epoch).unwrap_or_else(|e| die(&e.to_string()));
            let (ia, ib) = loop {
                let ob = b_dev.step(to_b, epoch, rtt).unwrap_or_else(|e| die(&format!("responder: {e}")));
                let oa = a_dev
                    .step(ob.send.clone().unwrap_or_else(|| die("no reply")), epoch, rtt)
                    .unwrap_or_else(|e| die(&format!("initiator: {e}")));
                if ob.done {
                    break (oa.record_index.unwrap(), ob.record_index.unwrap());
                }
                to_b = oa.send.unwrap_or_else(|| die("no message"));
            };
            save(pa, &a_dev);
            save(pb, &b_dev);
            println!("record {ia} in {pa}, record {ib} in {pb}, epoch {epoch}");
        }
        "records" => {
            for r in load(s(1)).records() {
                println!(
                    "{} epoch {} role {} rtt_ns {} hybrid {} bytes {}",
                    r.index, r.epoch, r.my_role, r.rtt_ns, r.hybrid, r.size_bytes
                );
            }
        }
        "opening" => {
            let o = load(s(1)).opening_for_record(s(2).parse().unwrap_or_else(|_| die("index"))).unwrap_or_else(|e| die(&e.to_string()));
            std::fs::write(s(3), o).unwrap_or_else(|e| die(&e.to_string()));
        }
        "export" => {
            let w = opt("--witness-opening").map(|f| std::fs::read(f).unwrap_or_else(|e| die(&e.to_string())));
            let p = load(s(1)).export_proof(s(2).parse().unwrap_or_else(|_| die("index")), w).unwrap_or_else(|e| die(&e.to_string()));
            std::fs::write(s(3), &p).unwrap_or_else(|e| die(&e.to_string()));
            println!("wrote {} ({} bytes)", s(3), p.len());
        }
        "witness-ask" => {
            let r = load(s(1)).witness_request(s(2).parse().unwrap_or_else(|_| die("index"))).unwrap_or_else(|e| die(&e.to_string()));
            std::fs::write(s(3), &r).unwrap_or_else(|e| die(&e.to_string()));
            println!("wrote {} ({} bytes)", s(3), r.len());
        }
        "witness-answer" => {
            let d = load(s(1));
            let req = std::fs::read(s(2)).unwrap_or_else(|e| die(&e.to_string()));
            let info = d.check_witness_request(req.clone()).unwrap_or_else(|e| die(&e.to_string()));
            let reply = d.witness_response(req).unwrap_or_else(|e| die(&e.to_string()));
            std::fs::write(s(3), &reply).unwrap_or_else(|e| die(&e.to_string()));
            println!("request is for record {} (epoch {}); wrote {} ({} bytes)", info.record_index, info.epoch, s(3), reply.len());
        }
        "witness-accept" => {
            let reply = std::fs::read(s(2)).unwrap_or_else(|e| die(&e.to_string()));
            let ok = load(s(1)).accept_witness_response(reply).unwrap_or_else(|e| die(&e.to_string()));
            std::fs::write(s(3), &ok.opening).unwrap_or_else(|e| die(&e.to_string()));
            println!("record {}: witness {} named; opening written to {}", ok.record_index, hex::encode(&ok.witness_id), s(3));
        }
        other => die(&format!("unknown command {other:?}")),
    }
}
