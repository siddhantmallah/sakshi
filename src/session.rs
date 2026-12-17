//! Radio-independent handshake sessions (SPEC section 5.5).
//!
//! The protocol core never touches a radio. A session is a pure state
//! machine: bytes in, bytes out. Whatever carries those bytes (Bluetooth,
//! UWB, NFC, light, sound, or a radio not invented yet) only has to do two
//! things: deliver short messages to a nearby device, and, if it can,
//! measure a round-trip time. A new radio is a new `Ranger` plus a byte
//! pipe. Nothing in the protocol, the records or the proofs changes.

use crate::channel::{channel_key, open_head, seal_head, shared, SEALED_HEAD_BYTES};
use crate::contact::card_key;
use crate::encounter::{Device, EncounterError, EncounterRecord, Hello, Role};
use crate::crypto::Hash;
use crate::pq::{PQ_PK_BYTES, PQ_SIG_BYTES};
use rand::RngCore;

/// `rtt_ns` value meaning "this link cannot measure distance". It is the
/// largest possible bound, so every verifier policy rejects it unless the
/// verifier explicitly opts in.
pub const UNRANGED: u64 = u64::MAX;

/// Wire protocol version byte.
/// Version 2 signs a binding of both X25519 keys (SPEC 5.6). Version 1 sent
/// heads encrypted but did not sign the X25519 keys; version 0 sent heads in
/// the clear. Neither is accepted.
pub const WIRE_VERSION: u8 = 2;
const MSG_HELLO: u8 = 0x01;
const MSG_SIGN_A: u8 = 0x02;
const MSG_SIGN_B: u8 = 0x03;
const MSG_HEAD_A: u8 = 0x04;
const MSG_HEAD_B: u8 = 0x05;
// Hybrid (post-quantum) variants carry the ML-DSA key or signature appended.
const MSG_HELLO_PQ: u8 = 0x11;
const MSG_SIGN_A_PQ: u8 = 0x12;
const MSG_SIGN_B_PQ: u8 = 0x13;

pub const HELLO_MSG_BYTES: usize = 2 + 8 + 32 * 3; // 106
pub const HEAD_MSG_BYTES: usize = 2 + SEALED_HEAD_BYTES; // 50
pub const SIGN_A_MSG_BYTES: usize = 2 + 8 + 64; // 74
pub const SIGN_B_MSG_BYTES: usize = 2 + 64; // 66
pub const HELLO_PQ_MSG_BYTES: usize = HELLO_MSG_BYTES + PQ_PK_BYTES; // 1418
pub const SIGN_A_PQ_MSG_BYTES: usize = SIGN_A_MSG_BYTES + PQ_SIG_BYTES; // 2494
pub const SIGN_B_PQ_MSG_BYTES: usize = SIGN_B_MSG_BYTES + PQ_SIG_BYTES; // 2486

/// Key for a ranging session bound to this handshake (SPEC 5.6, 11):
/// `H("sakshi/v2/ranging", channel_key)`. Both sides derive the same value
/// only if nobody substituted the X25519 keys; since wire version 2 a
/// substitution also makes the signatures fail, so a ranging session keyed
/// with this value cannot be completed by a relay that splits the channel.
pub fn ranging_key(channel_key: &Hash) -> Hash {
    crate::crypto::h("sakshi/v2/ranging", &[channel_key])
}

/// The only thing the core asks of a radio beyond carrying bytes.
pub trait Ranger {
    /// Round-trip time to the peer in nanoseconds, or `UNRANGED`.
    fn measure_ns(&mut self) -> u64;
    /// Human-readable link name, for logs.
    fn name(&self) -> &'static str;
}

#[derive(Debug, PartialEq, Eq)]
pub enum SessionError {
    Malformed,
    UnsupportedVersion(u8),
    UnexpectedMessage,
    /// Key agreement failed, or an encrypted head did not authenticate.
    BadChannel,
    Encounter(EncounterError),
}

impl From<EncounterError> for SessionError {
    fn from(e: EncounterError) -> Self {
        SessionError::Encounter(e)
    }
}

/// Result of feeding one message to a session.
#[derive(Debug)]
pub enum Step {
    /// Send these bytes to the peer and wait for the reply.
    Send(Vec<u8>),
    /// The record is committed to this device's chain. If `reply` is set,
    /// send it to the peer so they can commit too.
    Done { record: Box<EncounterRecord>, index: usize, reply: Option<Vec<u8>> },
}

pub fn encode_hello(h: &Hello) -> Vec<u8> {
    let kind = if h.pq_epk.is_some() { MSG_HELLO_PQ } else { MSG_HELLO };
    let mut v = vec![WIRE_VERSION, kind];
    v.extend(h.epoch.to_be_bytes());
    v.extend(h.epk);
    v.extend(h.nonce);
    v.extend(h.xpk);
    if let Some(pq) = &h.pq_epk {
        v.extend(pq);
    }
    v
}

/// Check version, type and exact length; return the body.
fn header(msg: &[u8], kind: u8, len: usize) -> Result<&[u8], SessionError> {
    if msg.len() < 2 {
        return Err(SessionError::Malformed);
    }
    if msg[0] != WIRE_VERSION {
        return Err(SessionError::UnsupportedVersion(msg[0]));
    }
    if msg[1] != kind {
        return Err(SessionError::UnexpectedMessage);
    }
    if msg.len() != len {
        return Err(SessionError::Malformed);
    }
    Ok(&msg[2..])
}

pub fn decode_hello(msg: &[u8]) -> Result<Hello, SessionError> {
    let hybrid = msg.len() >= 2 && msg[1] == MSG_HELLO_PQ;
    let b = if hybrid {
        header(msg, MSG_HELLO_PQ, HELLO_PQ_MSG_BYTES)?
    } else {
        header(msg, MSG_HELLO, HELLO_MSG_BYTES)?
    };
    Ok(Hello {
        epoch: u64::from_be_bytes(b[0..8].try_into().unwrap()),
        epk: b[8..40].try_into().unwrap(),
        nonce: b[40..72].try_into().unwrap(),
        xpk: b[72..104].try_into().unwrap(),
        head: [0u8; 32], // arrives encrypted in the next message

        pq_epk: hybrid.then(|| b[104..].to_vec()),
    })
}

fn encode_head(role: Role, key: &Hash, head: &Hash) -> Vec<u8> {
    let kind = if role == Role::A { MSG_HEAD_A } else { MSG_HEAD_B };
    let mut v = vec![WIRE_VERSION, kind];
    v.extend(seal_head(key, role, head));
    v
}

fn decode_head(msg: &[u8], sender: Role, key: &Hash) -> Result<Hash, SessionError> {
    let kind = if sender == Role::A { MSG_HEAD_A } else { MSG_HEAD_B };
    let b = header(msg, kind, HEAD_MSG_BYTES)?;
    open_head(key, sender, b).ok_or(SessionError::BadChannel)
}

enum IStage {
    AwaitHelloB,
    AwaitHeadB(Hello, Hash),
    AwaitSignB(Box<EncounterRecord>),
    Finished,
}

/// The device that speaks first.
///
/// Messages: Hello_A, Hello_B, Head_A, Head_B, Sign_A, Sign_B.
pub struct Initiator {
    epoch: u64,
    hello: Hello,
    xsecret: [u8; 32],
    stage: IStage,
    ranging: Option<Hash>,
    card: Option<Hash>,
}

impl Initiator {
    /// Returns the session and the first message to send.
    pub fn start(dev: &Device, epoch: u64, rng: &mut impl RngCore) -> (Self, Vec<u8>) {
        let (hello, xsecret) = dev.hello_with_secret(epoch, rng);
        let msg = encode_hello(&hello);
        (Initiator { epoch, hello, xsecret, stage: IStage::AwaitHelloB, ranging: None, card: None }, msg)
    }

    pub fn handle(
        &mut self,
        dev: &mut Device,
        msg: &[u8],
        ranger: &mut impl Ranger,
    ) -> Result<Step, SessionError> {
        match std::mem::replace(&mut self.stage, IStage::Finished) {
            // Expecting Hello_B: derive the channel key, send my head sealed.
            IStage::AwaitHelloB => {
                let peer = decode_hello(msg)?;
                let dh = shared(&self.xsecret, &peer.xpk).ok_or(SessionError::BadChannel)?;
                let key = channel_key(&dh, &self.hello, &peer);
                self.ranging = Some(ranging_key(&key));
                self.card = Some(card_key(&key));
                let out = encode_head(Role::A, &key, &self.hello.head);
                self.stage = IStage::AwaitHeadB(peer, key);
                Ok(Step::Send(out))
            }
            // Expecting Head_B: range, sign, send (rtt, sig_A).
            IStage::AwaitHeadB(mut peer, key) => {
                peer.head = decode_head(msg, Role::B, &key)?;
                let rtt = ranger.measure_ns();
                let mut rec = EncounterRecord::unsigned(&self.hello, &peer, rtt);
                rec.sig_a =
                    dev.sign(&rec, Role::A, &self.hello, Some(&peer.xpk), self.epoch, rtt)?;
                let kind = if rec.is_hybrid() { MSG_SIGN_A_PQ } else { MSG_SIGN_A };
                let mut out = vec![WIRE_VERSION, kind];
                out.extend(rtt.to_be_bytes());
                out.extend(rec.sig_a);
                if rec.is_hybrid() {
                    let pq_sig = dev.sign_pq(&rec);
                    out.extend(&pq_sig);
                    rec.pq.as_mut().unwrap().sig_a = pq_sig;
                }
                self.stage = IStage::AwaitSignB(Box::new(rec));
                Ok(Step::Send(out))
            }
            // Expecting sig_B: verify and commit.
            IStage::AwaitSignB(mut rec) => {
                let b = if rec.is_hybrid() {
                    header(msg, MSG_SIGN_B_PQ, SIGN_B_PQ_MSG_BYTES)?
                } else {
                    header(msg, MSG_SIGN_B, SIGN_B_MSG_BYTES)?
                };
                rec.sig_b = b[..64].try_into().unwrap();
                if let Some(p) = rec.pq.as_mut() {
                    p.sig_b = b[64..].to_vec();
                }
                let index = dev.commit(&rec, Role::A)?;
                Ok(Step::Done { record: rec, index, reply: None })
            }
            IStage::Finished => Err(SessionError::UnexpectedMessage),
        }
    }

    /// The ranging key, available once Hello_B has been processed.
    pub fn ranging_key(&self) -> Option<Hash> {
        self.ranging
    }

    /// Key for exchanging contact cards after this handshake (SPEC 5.7),
    /// available once Hello_B has been processed.
    pub fn card_key(&self) -> Option<Hash> {
        self.card
    }
}

enum RStage {
    AwaitHelloA,
    AwaitHeadA { mine: Hello, peer: Hello, key: Hash },
    AwaitSignA { mine: Hello, peer: Hello },
    Finished,
}

/// The device that answers.
pub struct Responder {
    stage: RStage,
    ranging: Option<Hash>,
    card: Option<Hash>,
}

impl Default for Responder {
    fn default() -> Self {
        Self::new()
    }
}

impl Responder {
    pub fn new() -> Self {
        Responder { stage: RStage::AwaitHelloA, ranging: None, card: None }
    }

    pub fn handle(
        &mut self,
        dev: &mut Device,
        msg: &[u8],
        now_epoch: u64,
        ranger: &mut impl Ranger,
        rng: &mut impl RngCore,
    ) -> Result<Step, SessionError> {
        match std::mem::replace(&mut self.stage, RStage::Finished) {
            // Expecting Hello_A: answer with Hello_B.
            RStage::AwaitHelloA => {
                let peer = decode_hello(msg)?;
                if peer.epoch != now_epoch {
                    return Err(EncounterError::WrongEpoch.into());
                }
                let (mine, xs) = dev.hello_with_secret(now_epoch, rng);
                let dh = shared(&xs, &peer.xpk).ok_or(SessionError::BadChannel)?;
                let key = channel_key(&dh, &peer, &mine);
                self.ranging = Some(ranging_key(&key));
                self.card = Some(card_key(&key));
                let out = encode_hello(&mine);
                self.stage = RStage::AwaitHeadA { mine, peer, key };
                Ok(Step::Send(out))
            }
            // Expecting Head_A: learn the peer's head, send mine sealed.
            RStage::AwaitHeadA { mine, mut peer, key } => {
                peer.head = decode_head(msg, Role::A, &key)?;
                let out = encode_head(Role::B, &key, &mine.head);
                self.stage = RStage::AwaitSignA { mine, peer };
                Ok(Step::Send(out))
            }
            // Expecting (rtt, sig_A): range for myself, sign, commit, reply.
            RStage::AwaitSignA { mine, peer } => {
                let mut rec = EncounterRecord::unsigned(&peer, &mine, 0);
                let b = if rec.is_hybrid() {
                    header(msg, MSG_SIGN_A_PQ, SIGN_A_PQ_MSG_BYTES)?
                } else {
                    header(msg, MSG_SIGN_A, SIGN_A_MSG_BYTES)?
                };
                rec.rtt_ns = u64::from_be_bytes(b[0..8].try_into().unwrap());
                rec.sig_a = b[8..72].try_into().unwrap();
                let my_rtt = ranger.measure_ns();
                rec.sig_b = dev.sign(&rec, Role::B, &mine, Some(&peer.xpk), now_epoch, my_rtt)?;
                let kind = if rec.is_hybrid() { MSG_SIGN_B_PQ } else { MSG_SIGN_B };
                let mut out = vec![WIRE_VERSION, kind];
                out.extend(rec.sig_b);
                if rec.is_hybrid() {
                    let pq_sig = dev.sign_pq(&rec);
                    out.extend(&pq_sig);
                    let p = rec.pq.as_mut().unwrap();
                    p.sig_a = b[72..].to_vec();
                    p.sig_b = pq_sig;
                }
                let index = dev.commit(&rec, Role::B)?;
                Ok(Step::Done { record: Box::new(rec), index, reply: Some(out) })
            }
            RStage::Finished => Err(SessionError::UnexpectedMessage),
        }
    }

    /// The ranging key, available once Hello_A has been processed.
    pub fn ranging_key(&self) -> Option<Hash> {
        self.ranging
    }

    /// Key for exchanging contact cards after this handshake (SPEC 5.7),
    /// available once Hello_A has been processed.
    pub fn card_key(&self) -> Option<Hash> {
        self.card
    }
}
