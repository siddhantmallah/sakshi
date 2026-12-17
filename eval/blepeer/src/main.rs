//! blepeer: the laptop side of the Sakshi real-radio evaluation.
//!
//! It runs the unmodified Rust core as the initiator (GATT client) against
//! the Android app acting as responder (GATT server), following
//! docs/ble-binding.md, and writes one CSV row per handshake.
//!
//!   blepeer scan  --secs N --out adverts.csv
//!   blepeer run   --n N --label TEXT --out runs.csv --rtt-out rtt.csv
//!                 [--state pc-state.bin] [--hybrid] [--k 5] [--timeout-s 20]
//!                 [--attack none|replay|wrong-epoch|tamper-head|relay-delay]
//!                 [--delay-ms D] [--card "NAME|ORG|CONTACT"]
//!
//! With --card, after each successful handshake the laptop also sends its
//! sealed contact card and EXTRAS_DONE (SPEC 5.7) and reports the phone's.
//!
//! Every row records what happened; nothing is filtered out.

use btleplug::api::{
    Central, CentralEvent, Characteristic, Manager as _, Peripheral as _, ScanFilter, WriteType,
};
use btleplug::platform::{Adapter, Manager, Peripheral};
use futures::stream::StreamExt;
use rand::rngs::OsRng;
use rand::RngCore;
use sakshi::codec::{decode_state, encode_device};
use sakshi::contact::{open_card, seal_card, ContactCard};
use sakshi::encounter::Role;
use sakshi::encounter::Device;
use sakshi::identity::EPOCH_SECS;
use sakshi::session::{Initiator, Ranger, Step, UNRANGED, WIRE_VERSION};
use std::fs::OpenOptions;
use std::io::Write;
use std::pin::Pin;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const SERVICE: Uuid = Uuid::from_u128(0x7e3a0001_5a6b_4b53_8a4b_53414b534849);
const RX: Uuid = Uuid::from_u128(0x7e3a0002_5a6b_4b53_8a4b_53414b534849);
const TX: Uuid = Uuid::from_u128(0x7e3a0003_5a6b_4b53_8a4b_53414b534849);
const CTRL: u8 = 0xA0;
const PING: u8 = 0x01;
const PONG: u8 = 0x02;
const PINGS_DONE: u8 = 0x03;
const MTU: u8 = 0x04;
const ABORT: u8 = 0x10;
const OPENING: u8 = 0x20;
const CARD: u8 = 0x21;
const EXTRAS_DONE: u8 = 0x22;
/// 512-byte GATT values (the largest attribute value) minus the header.
/// If the link MTU is smaller, Windows performs a long (prepared) write.
const WRITE_PAYLOAD: usize = 511;

type Res<T> = Result<T, String>;
type Notes = Pin<Box<dyn futures::Stream<Item = btleplug::api::ValueNotification> + Send>>;

fn now_ms() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis()
}

fn now_epoch() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() / EPOCH_SECS
}

struct Unranged;
impl Ranger for Unranged {
    fn measure_ns(&mut self) -> u64 {
        UNRANGED
    }
    fn name(&self) -> &'static str {
        "ble-gatt (hint only)"
    }
}

#[derive(Default, Clone)]
struct Counters {
    proto_sent: usize,
    proto_recv: usize,
    gatt_sent: usize,
    gatt_recv: usize,
    writes: usize,
    indications: usize,
}

/// One GATT connection with framing (docs/ble-binding.md).
struct Link {
    p: Peripheral,
    rx: Characteristic,
    notes: Notes,
    buf: Vec<u8>,
    next_seq: u8,
    c: Counters,
    delay: Duration,
    mtu: u16,
}

impl Link {
    async fn send(&mut self, msg: &[u8]) -> Res<()> {
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        if msg.first() == Some(&WIRE_VERSION) {
            self.c.proto_sent += msg.len();
        }
        let chunks: Vec<&[u8]> = msg.chunks(WRITE_PAYLOAD).collect();
        for (i, ch) in chunks.iter().enumerate() {
            let fin = if i + 1 == chunks.len() { 0x80 } else { 0 };
            let mut v = vec![fin | (i as u8 & 0x7f)];
            v.extend_from_slice(ch);
            self.c.gatt_sent += v.len();
            self.c.writes += 1;
            self.p.write(&self.rx, &v, WriteType::WithResponse).await.map_err(|e| format!("write: {e}"))?;
        }
        Ok(())
    }

    async fn recv(&mut self, timeout: Duration) -> Res<Vec<u8>> {
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let n = tokio::time::timeout(left, self.notes.next())
                .await
                .map_err(|_| "timeout waiting for the phone".to_string())?
                .ok_or("notification stream ended (disconnected)")?;
            if n.uuid != TX || n.value.is_empty() {
                continue;
            }
            self.c.gatt_recv += n.value.len();
            self.c.indications += 1;
            let (h, body) = (n.value[0], &n.value[1..]);
            if h & 0x7f != self.next_seq {
                return Err(format!("fragment out of order: got {} want {}", h & 0x7f, self.next_seq));
            }
            self.buf.extend_from_slice(body);
            if h & 0x80 != 0 {
                self.next_seq = 0;
                let m = std::mem::take(&mut self.buf);
                if m.first() == Some(&WIRE_VERSION) {
                    self.c.proto_recv += m.len();
                }
                if m.len() >= 2 && m[0] == CTRL && m[1] == ABORT {
                    return Err(format!("phone aborted: {}", String::from_utf8_lossy(&m[2..])));
                }
                return Ok(m);
            }
            self.next_seq = (self.next_seq + 1) & 0x7f;
        }
    }

    /// Answer the responder's PINGs until PINGS_DONE.
    async fn serve_pings(&mut self, timeout: Duration) -> Res<()> {
        loop {
            let m = self.recv(timeout).await?;
            match m.get(..2) {
                Some([CTRL, PING]) => {
                    let mut pong = vec![CTRL, PONG];
                    pong.extend_from_slice(&m[2..]);
                    self.send(&pong).await?;
                }
                Some([CTRL, PINGS_DONE]) => return Ok(()),
                _ => return Err("expected PING or PINGS_DONE".into()),
            }
        }
    }

    /// K write->indication round trips, in microseconds.
    async fn ping(&mut self, k: usize, timeout: Duration) -> Res<Vec<u128>> {
        let mut out = Vec::new();
        for _ in 0..k {
            let mut nonce = [0u8; 8];
            OsRng.fill_bytes(&mut nonce);
            let mut m = vec![CTRL, PING];
            m.extend(nonce);
            let t = Instant::now();
            self.send(&m).await?;
            let r = self.recv(timeout).await?;
            let us = t.elapsed().as_micros();
            if r.len() != 10 || r[..2] != [CTRL, PONG] || r[2..] != nonce {
                return Err("bad PONG".into());
            }
            out.push(us);
        }
        Ok(out)
    }
}

async fn adapter() -> Res<Adapter> {
    let m = Manager::new().await.map_err(|e| e.to_string())?;
    m.adapters().await.map_err(|e| e.to_string())?.into_iter().next().ok_or("no Bluetooth adapter".into())
}

/// Find the Sakshi advertiser heard most recently in THIS scan. The phone
/// moves to a new address every epoch; btleplug keeps old peripherals (and
/// their last RSSI) around, so choosing among all known peripherals picked
/// retired addresses and failed to connect (6 of 30 runs per condition on
/// 2026-12-12, labels desk-classical-k5/k0).
async fn find_phone(c: &Adapter, secs: u64) -> Res<(Peripheral, String, i16)> {
    let mut ev = c.events().await.map_err(|e| e.to_string())?;
    c.start_scan(ScanFilter { services: vec![SERVICE] }).await.map_err(|e| e.to_string())?;
    let deadline = Instant::now() + Duration::from_secs(secs);
    let mut last: Option<(Peripheral, String, i16)> = None;
    while let Ok(Some(e)) = tokio::time::timeout(deadline.saturating_duration_since(Instant::now()), ev.next()).await {
        let id = match &e {
            CentralEvent::ServiceDataAdvertisement { id, service_data } if service_data.contains_key(&SERVICE) => id.clone(),
            _ => continue,
        };
        let Ok(p) = c.peripheral(&id).await else { continue };
        let Ok(Some(props)) = p.properties().await else { continue };
        last = Some((p, props.address.to_string(), props.rssi.unwrap_or(-127)));
        break;
    }
    c.stop_scan().await.ok();
    last.ok_or_else(|| format!("no Sakshi advertisement heard in {secs} s"))
}

async fn open_link(p: Peripheral, delay: Duration, mtu: u16) -> Res<Link> {
    if !p.is_connected().await.unwrap_or(false) {
        p.connect().await.map_err(|e| format!("connect: {e}"))?;
    }
    p.discover_services().await.map_err(|e| format!("discover: {e}"))?;
    let chars = p.characteristics();
    let rx = chars.iter().find(|c| c.uuid == RX).cloned().ok_or("RX characteristic missing")?;
    let tx = chars.iter().find(|c| c.uuid == TX).cloned().ok_or("TX characteristic missing")?;
    let notes = p.notifications().await.map_err(|e| e.to_string())?;
    p.subscribe(&tx).await.map_err(|e| format!("subscribe: {e}"))?;
    Ok(Link { p, rx, notes, buf: vec![], next_seq: 0, c: Counters::default(), delay, mtu })
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Attack {
    None,
    Replay,
    WrongEpoch,
    TamperHead,
    RelayDelay,
}

struct Outcome {
    /// The phone's contact card, if --card was given and the phone sent one.
    peer_card: Option<String>,
    ok: bool,
    stage: &'static str,
    reason: String,
    handshake_ms: f64,
    rtts: Vec<u128>,
    captured: Vec<Vec<u8>>,
}

/// One handshake as initiator. `replay` holds messages captured from an
/// earlier run (Hello_A, Head_A) to send instead of fresh ones.
async fn handshake(
    link: &mut Link,
    dev: &mut Device,
    k: usize,
    timeout: Duration,
    attack: Attack,
    replay: &[Vec<u8>],
    card: Option<&ContactCard>,
) -> Outcome {
    let mut peer_card = None;
    let mut stage = "hello";
    let mut captured = vec![];
    let mut rtts = vec![];
    let t = Instant::now();
    let r: Res<()> = async {
        // Declare the MTU (docs/ble-binding.md): btleplug does not expose it;
        // the phone's Bluetooth log shows Windows negotiating 517.
        link.send(&[CTRL, MTU, (link.mtu >> 8) as u8, link.mtu as u8]).await?;
        let mut epoch = now_epoch();
        if attack == Attack::WrongEpoch {
            epoch -= 2;
        }
        let (mut ini, mut m1) = Initiator::start(dev, epoch, &mut OsRng);
        if attack == Attack::Replay {
            m1 = replay.first().cloned().ok_or("nothing captured to replay")?;
        }
        captured.push(m1.clone());
        link.send(&m1).await?;
        let m2 = link.recv(timeout).await?;
        stage = "head";
        let Step::Send(mut ha) = ini.handle(dev, &m2, &mut Unranged).map_err(|e| format!("{e:?}"))?
        else {
            return Err("unexpected step".into());
        };
        if attack == Attack::Replay {
            ha = replay.get(1).cloned().ok_or("nothing captured to replay")?;
        }
        if attack == Attack::TamperHead {
            let n = ha.len();
            ha[n - 5] ^= 0x01;
        }
        captured.push(ha.clone());
        link.send(&ha).await?;
        let hb = link.recv(timeout).await?;
        stage = "ranging";
        link.serve_pings(timeout).await?;
        rtts = link.ping(k, timeout).await?;
        stage = "sign";
        let Step::Send(m3) = ini.handle(dev, &hb, &mut Unranged).map_err(|e| format!("{e:?}"))?
        else {
            return Err("unexpected step".into());
        };
        link.send(&m3).await?;
        let m4 = link.recv(timeout).await?;
        stage = "commit";
        let digest = match ini.handle(dev, &m4, &mut Unranged).map_err(|e| format!("{e:?}"))? {
            Step::Done { record, .. } => record.digest(),
            _ => return Err("unexpected step".into()),
        };
        if let (Some(c), Some(key)) = (card, ini.card_key()) {
            stage = "extras";
            let sealed = seal_card(&key, Role::A, &digest, c).map_err(|e| format!("{e:?}"))?;
            link.send(&[&[CTRL, CARD][..], &sealed].concat()).await?;
            link.send(&[CTRL, EXTRAS_DONE]).await?;
            let deadline = Instant::now() + Duration::from_secs(3);
            while let Ok(m) = link.recv(deadline.saturating_duration_since(Instant::now())).await {
                match m.get(..2) {
                    Some([CTRL, CARD]) => {
                        peer_card = Some(match open_card(&key, Role::B, &digest, &m[2..]) {
                            Ok(pc) => format!("{} | {} | {}", pc.name, pc.org, pc.contact),
                            Err(e) => format!("rejected: {e:?}"),
                        })
                    }
                    Some([CTRL, OPENING]) => {}
                    Some([CTRL, EXTRAS_DONE]) => break,
                    _ => {}
                }
            }
        }
        Ok(())
    }
    .await;
    let handshake_ms = t.elapsed().as_secs_f64() * 1000.0;
    match r {
        Ok(()) => Outcome { peer_card, ok: true, stage: "done", reason: String::new(), handshake_ms, rtts, captured },
        Err(reason) => Outcome { peer_card, ok: false, stage, reason, handshake_ms, rtts, captured },
    }
}

fn arg<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).map(String::as_str)
}

fn append(path: &str, header: &str, line: &str) -> Res<()> {
    let new = !std::path::Path::new(path).exists();
    let mut f = OpenOptions::new().create(true).append(true).open(path).map_err(|e| e.to_string())?;
    if new {
        writeln!(f, "{header}").map_err(|e| e.to_string())?;
    }
    writeln!(f, "{line}").map_err(|e| e.to_string())
}

async fn cmd_scan(args: &[String]) -> Res<()> {
    let secs: u64 = arg(args, "--secs").unwrap_or("120").parse().map_err(|e| format!("{e}"))?;
    let out = arg(args, "--out").ok_or("--out required")?;
    let c = adapter().await?;
    let mut ev = c.events().await.map_err(|e| e.to_string())?;
    c.start_scan(ScanFilter { services: vec![SERVICE] }).await.map_err(|e| e.to_string())?;
    let end = Instant::now() + Duration::from_secs(secs);
    let mut rows = 0;
    // Check the deadline explicitly: with a steady stream of events a zero
    // timeout still yields the next ready event, so it never expires.
    while Instant::now() < end {
        let Ok(Some(e)) = tokio::time::timeout(end.saturating_duration_since(Instant::now()), ev.next()).await
        else {
            break;
        };
        let id = match &e {
            CentralEvent::DeviceDiscovered(id)
            | CentralEvent::DeviceUpdated(id)
            | CentralEvent::ServiceDataAdvertisement { id, .. } => id.clone(),
            _ => continue,
        };
        let Ok(p) = c.peripheral(&id).await else { continue };
        let Ok(Some(pr)) = p.properties().await else { continue };
        let token = pr.service_data.get(&SERVICE).map(hex::encode).unwrap_or_default();
        if token.is_empty() && !pr.services.contains(&SERVICE) {
            continue;
        }
        append(
            out,
            "ts_ms,address,address_type,rssi,token",
            &format!("{},{},{:?},{},{}", now_ms(), pr.address, pr.address_type, pr.rssi.unwrap_or(0), token),
        )?;
        rows += 1;
    }
    c.stop_scan().await.ok();
    eprintln!("{rows} advertisement rows written to {out}");
    Ok(())
}

async fn cmd_run(args: &[String]) -> Res<()> {
    let n: usize = arg(args, "--n").unwrap_or("30").parse().map_err(|e| format!("{e}"))?;
    let k: usize = arg(args, "--k").unwrap_or("5").parse().map_err(|e| format!("{e}"))?;
    let label = arg(args, "--label").ok_or("--label required")?;
    let out = arg(args, "--out").ok_or("--out required")?;
    let rtt_out = arg(args, "--rtt-out").ok_or("--rtt-out required")?;
    let timeout = Duration::from_secs(arg(args, "--timeout-s").unwrap_or("20").parse().map_err(|e| format!("{e}"))?);
    let hybrid = args.iter().any(|a| a == "--hybrid");
    let card = match arg(args, "--card") {
        None => None,
        Some(c) => {
            let f: Vec<&str> = c.splitn(3, '|').collect();
            let g = |i: usize| f.get(i).copied().unwrap_or("");
            Some(ContactCard::new(g(0), g(1), g(2)).map_err(|e| format!("--card: {e:?}"))?)
        }
    };
    let delay = Duration::from_millis(arg(args, "--delay-ms").unwrap_or("0").parse().map_err(|e| format!("{e}"))?);
    let attack = match arg(args, "--attack").unwrap_or("none") {
        "none" => Attack::None,
        "replay" => Attack::Replay,
        "wrong-epoch" => Attack::WrongEpoch,
        "tamper-head" => Attack::TamperHead,
        "relay-delay" => Attack::RelayDelay,
        a => return Err(format!("unknown attack {a}")),
    };
    let link_delay = if attack == Attack::RelayDelay { delay } else { Duration::ZERO };
    let mtu: u16 = arg(args, "--mtu").unwrap_or("517").parse().map_err(|e| format!("{e}"))?;
    let state_path = arg(args, "--state").unwrap_or("pc-state.bin");
    let mut dev = match std::fs::read(state_path) {
        Ok(b) => decode_state(&b).map_err(|e| format!("{state_path}: {e:?}"))?.device,
        Err(_) => {
            let mut d = Device::new(&mut OsRng);
            d.anchor_in([0u8; 32]);
            d
        }
    };
    dev.hybrid = hybrid;
    dev.max_rtt_ns = UNRANGED; // BLE-only: accept unranged, the record says so
    let c = adapter().await?;
    let mut replay: Vec<Vec<u8>> = vec![];
    let header = "ts_utc_ms,label,run,attack,delay_ms,mode,k,ok,fail_stage,reason,scan_ms,connect_ms,handshake_ms,total_ms,proto_sent,proto_recv,gatt_sent,gatt_recv,writes,indications,rtt_min_us,rtt_median_us,phone_address,rssi,chain_len";
    for run in 0..n {
        let t0 = Instant::now();
        let ts = now_ms();
        let (scan_ms, connect_ms, o, cnt, addr, rssi) = match find_phone(&c, 8).await {
            Err(e) => (t0.elapsed().as_secs_f64() * 1e3, 0.0, Outcome { peer_card: None, ok: false, stage: "scan", reason: e, handshake_ms: 0.0, rtts: vec![], captured: vec![] }, Counters::default(), String::new(), 0),
            Ok((p, addr, rssi)) => {
                let scan_ms = t0.elapsed().as_secs_f64() * 1e3;
                let tc = Instant::now();
                match open_link(p.clone(), link_delay, mtu).await {
                    Err(e) => (scan_ms, tc.elapsed().as_secs_f64() * 1e3, Outcome { peer_card: None, ok: false, stage: "connect", reason: e, handshake_ms: 0.0, rtts: vec![], captured: vec![] }, Counters::default(), addr, rssi),
                    Ok(mut link) => {
                        let connect_ms = tc.elapsed().as_secs_f64() * 1e3;
                        // For the replay attack, first capture an honest run.
                        if attack == Attack::Replay && replay.is_empty() {
                            let o = handshake(&mut link, &mut dev, k, timeout, Attack::None, &[], None).await;
                            replay = o.captured.clone();
                            let _ = p.disconnect().await;
                            tokio::time::sleep(Duration::from_secs(2)).await;
                            link = match open_link(p.clone(), link_delay, mtu).await {
                                Ok(l) => l,
                                Err(e) => return Err(format!("reconnect for replay: {e}")),
                            };
                        }
                        let o = handshake(&mut link, &mut dev, k, timeout, attack, &replay, card.as_ref()).await;
                        let cnt = link.c.clone();
                        let _ = p.disconnect().await;
                        (scan_ms, connect_ms, o, cnt, addr, rssi)
                    }
                }
            }
        };
        let total_ms = t0.elapsed().as_secs_f64() * 1e3;
        let mut sorted = o.rtts.clone();
        sorted.sort();
        let (mn, med) = if sorted.is_empty() { (String::new(), String::new()) } else { (sorted[0].to_string(), sorted[sorted.len() / 2].to_string()) };
        let line = format!(
            "{ts},{label},{run},{attack:?},{},{},{k},{},{},{},{scan_ms:.1},{connect_ms:.1},{:.1},{total_ms:.1},{},{},{},{},{},{},{mn},{med},{addr},{rssi},{}",
            delay.as_millis(),
            if hybrid { "hybrid" } else { "classical" },
            o.ok,
            o.stage,
            o.reason.replace([',', '\n'], ";"),
            o.handshake_ms,
            cnt.proto_sent,
            cnt.proto_recv,
            cnt.gatt_sent,
            cnt.gatt_recv,
            cnt.writes,
            cnt.indications,
            dev.chain.len()
        );
        append(out, header, &line)?;
        for (i, us) in o.rtts.iter().enumerate() {
            append(rtt_out, "ts_utc_ms,label,run,i,rtt_us,delay_ms", &format!("{ts},{label},{run},{i},{us},{}", link_delay.as_millis()))?;
        }
        println!("{label} run {run}: ok={} stage={} {:.0} ms {}", o.ok, o.stage, o.handshake_ms, o.reason);
        if let Some(pc) = &o.peer_card {
            println!("{label} run {run}: phone's card: {pc}");
        }
        std::fs::write(state_path, encode_device(&dev, &[]))
            .map_err(|e| e.to_string())?;
        tokio::time::sleep(Duration::from_millis(1500)).await;
    }
    Ok(())
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.first().map(String::as_str) {
        Some("scan") => cmd_scan(&args[1..]).await,
        Some("run") => cmd_run(&args[1..]).await,
        _ => Err("usage: blepeer scan|run ... (see src/main.rs)".into()),
    };
    if let Err(e) = r {
        eprintln!("blepeer: {e}");
        std::process::exit(1);
    }
}
