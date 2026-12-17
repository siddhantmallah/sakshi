//! Sakshi v0: reference implementation of a serverless proof-of-presence
//! protocol. See SPEC.md for the normative description.
//!
//! This crate implements the cryptographic core: identities, the encounter
//! handshake, presence chains, anchors, proofs and verification. The radio
//! and the public timeline are simulated (`sim`).

pub mod chain;
pub mod channel;
pub mod codec;
pub mod contact;
pub mod crypto;
pub mod encounter;
pub mod identity;
pub mod pq;
pub mod proof;
pub mod session;
pub mod sim;
pub mod witness;
