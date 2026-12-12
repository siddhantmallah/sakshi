//! The presence chain: a private, append-only hash chain kept on each device
//! (SPEC section 6).
//!
//!   head[0]   = H("genesis", random)
//!   head[i+1] = H("link", head[i], digest(entry[i]))
//!
//! Entry digests of encounters are indistinguishable from random to anyone
//! who has not seen the record (records contain fresh nonces), so a device
//! can reveal the digests around one encounter without revealing anything
//! about its other encounters.

use crate::crypto::{h, Hash};
use crate::encounter::EncounterRecord;
use rand::RngCore;

#[derive(Clone, Debug)]
pub enum Entry {
    /// A co-signed encounter with another device.
    /// Boxed: a record is ~430 bytes and most entries may be anchors.
    Encounter(Box<EncounterRecord>),
    /// A public, unpredictable value (randomness beacon, block hash). Proves
    /// that everything after it in the chain was created after the beacon
    /// was published ("not before").
    AnchorIn(Hash),
}

impl Entry {
    pub fn digest(&self) -> Hash {
        match self {
            Entry::Encounter(r) => r.digest(),
            Entry::AnchorIn(b) => anchor_in_digest(b),
        }
    }
}

pub fn anchor_in_digest(beacon: &Hash) -> Hash {
    h("sakshi/v0/anchor-in", &[beacon])
}

pub fn link(prev: &Hash, digest: &Hash) -> Hash {
    h("sakshi/v0/link", &[prev, digest])
}

/// Fold a run of entry digests onto a head.
pub fn fold(mut head: Hash, digests: &[Hash]) -> Hash {
    for d in digests {
        head = link(&head, d);
    }
    head
}

pub struct Chain {
    entries: Vec<Entry>,
    /// heads[i] is the head before entry i; heads.last() is the current head.
    heads: Vec<Hash>,
}

impl Chain {
    pub fn new(rng: &mut impl RngCore) -> Self {
        let mut r = [0u8; 32];
        rng.fill_bytes(&mut r);
        Chain { entries: Vec::new(), heads: vec![h("sakshi/v0/genesis", &[&r])] }
    }

    /// Rebuild a chain from its genesis head and entries (used when loading
    /// saved state). Heads are recomputed, never trusted from storage.
    pub fn from_entries(genesis: Hash, entries: Vec<Entry>) -> Self {
        let mut c = Chain { entries: Vec::with_capacity(entries.len()), heads: vec![genesis] };
        for e in entries {
            c.append(e);
        }
        c
    }

    pub fn genesis(&self) -> Hash {
        self.heads[0]
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Position of `head` in this chain: `Some(i)` means `head_before(i)`.
    pub fn index_of_head(&self, head: &Hash) -> Option<usize> {
        self.heads.iter().position(|h| h == head)
    }

    pub fn head(&self) -> Hash {
        *self.heads.last().unwrap()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn append(&mut self, e: Entry) -> usize {
        let next = link(&self.head(), &e.digest());
        self.entries.push(e);
        self.heads.push(next);
        self.entries.len() - 1
    }

    pub fn entry(&self, i: usize) -> &Entry {
        &self.entries[i]
    }

    /// Head before entry `i` (i == len() gives the current head).
    pub fn head_before(&self, i: usize) -> Hash {
        self.heads[i]
    }

    /// Digests of entries in [from, to).
    pub fn digests(&self, from: usize, to: usize) -> Vec<Hash> {
        self.entries[from..to].iter().map(Entry::digest).collect()
    }

    /// Index of the last AnchorIn entry strictly before entry `i`.
    pub fn last_anchor_before(&self, i: usize) -> Option<usize> {
        (0..i).rev().find(|&j| matches!(self.entries[j], Entry::AnchorIn(_)))
    }

    /// Has this chain ever had `head` as its head? Used by peers to audit
    /// for forks: a peer who holds one of my past heads (inside a record we
    /// co-signed) can demand that any chain I show contains it.
    pub fn contains_head(&self, head: &Hash) -> bool {
        self.heads.contains(head)
    }

    /// TEST/ATTACK HELPER: remove an entry and recompute heads, as a cheating
    /// owner might try to do to hide or reorder history.
    pub fn tamper_remove(&mut self, i: usize) {
        self.entries.remove(i);
        let genesis = self.heads[0];
        self.heads = vec![genesis];
        for e in &self.entries {
            let next = link(self.heads.last().unwrap(), &e.digest());
            self.heads.push(next);
        }
    }
}
