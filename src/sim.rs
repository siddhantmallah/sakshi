//! Simulation stand-ins for the two things a real deployment gets from the
//! physical world: a public timeline and a radio.

use crate::crypto::{h, Hash};
use crate::proof::AnchorOracle;
use rand::RngCore;
use std::collections::HashMap;

/// A simulated public timeline. Stands in for a randomness beacon (drand,
/// a block hash) and a public timestamping log.
#[derive(Default)]
pub struct SimLedger {
    beacons: HashMap<Hash, u64>,
    published: HashMap<Hash, u64>,
}

impl SimLedger {
    /// Emit a fresh unpredictable beacon value at `time`.
    pub fn emit_beacon(&mut self, time: u64, rng: &mut impl RngCore) -> Hash {
        let mut r = [0u8; 32];
        rng.fill_bytes(&mut r);
        let b = h("sim/beacon", &[&r, &time.to_be_bytes()]);
        self.beacons.insert(b, time);
        b
    }

    /// Record that `head` was published at `time` (first publication wins).
    pub fn publish(&mut self, head: Hash, time: u64) {
        self.published.entry(head).or_insert(time);
    }
}

impl AnchorOracle for SimLedger {
    fn beacon_time(&self, beacon: &Hash) -> Option<u64> {
        self.beacons.get(beacon).copied()
    }
    fn publish_time(&self, head: &Hash) -> Option<u64> {
        self.published.get(head).copied()
    }
}

/// Radio round-trip time in nanoseconds over `metres` of distance, after
/// the fixed processing delay has been subtracted (as UWB and Bluetooth
/// Channel Sounding ranging do).
pub fn rtt_ns(metres: f64) -> u64 {
    const C_M_PER_NS: f64 = 0.299_792_458;
    (2.0 * metres / C_M_PER_NS).ceil() as u64
}
