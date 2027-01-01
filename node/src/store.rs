//! pqbit-node block store: hash-indexed, bounded fork stash (reorg v2).
//!
//! The v1 store was a plain `Vec<Block>` scanned linearly on every insert and
//! every ancestor lookup. Each comparison called `Block::hash()`, which
//! re-serializes the header (including every transaction's sighash) and runs
//! SHA-256d twice — O(chain_length * block_size) per incoming block. Worse,
//! when the vector filled up at `MAX_FORK_BLOCKS`, new fork siblings were
//! silently dropped, so an attacker could park 512 stale siblings and block
//! legitimate forks from ever being stashed.
//!
//! `BlockStore` keeps an O(1) hash -> slot index, caps only the *non-canonical*
//! stash (canonical chain blocks are never evicted), and evicts the oldest
//! non-canonical block when the stash is full. Canonical membership is tracked
//! explicitly so a reorg can keep competing branches instead of wiping them.

#![allow(dead_code)]

use crate::chain::Block;
use std::collections::{HashMap, HashSet};

/// Max non-canonical blocks retained off our canonical chain.
pub const MAX_FORK_BLOCKS: usize = 512;

pub struct BlockStore {
    /// Validated blocks in arrival order.
    blocks: Vec<Block>,
    /// Cached hash for each slot in `blocks` — never re-hash a stored block.
    hashes: Vec<String>,
    /// O(1) hash -> index into `blocks`. Rebuilt on eviction (cap is small).
    index: HashMap<String, usize>,
    /// Hashes currently on the canonical chain; never evicted.
    canonical: HashSet<String>,
    /// Cap on non-canonical (stashed) blocks.
    cap: usize,
}

impl Default for BlockStore {
    fn default() -> Self {
        Self::with_cap(MAX_FORK_BLOCKS)
    }
}

impl BlockStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Build a store from an existing canonical chain (genesis-side first).
    pub fn from_canonical(blocks: Vec<Block>) -> Self {
        let mut s = Self::new();
        for b in blocks {
            s.push_canonical(b);
        }
        s
    }

    pub fn with_cap(cap: usize) -> Self {
        Self {
            blocks: Vec::new(),
            hashes: Vec::new(),
            index: HashMap::new(),
            canonical: HashSet::new(),
            cap,
        }
    }

    pub fn len(&self) -> usize {
        self.blocks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    pub fn iter(&self) -> std::slice::Iter<'_, Block> {
        self.blocks.iter()
    }

    pub fn as_slice(&self) -> &[Block] {
        &self.blocks
    }

    pub fn get(&self, hash: &str) -> Option<&Block> {
        self.index.get(hash).map(|&i| &self.blocks[i])
    }

    pub fn contains(&self, hash: &str) -> bool {
        self.index.contains_key(hash)
    }

    pub fn stashed_count(&self) -> usize {
        self.blocks.len() - self.canonical.len()
    }

    fn rebuild_index(&mut self) {
        self.index.clear();
        for (i, h) in self.hashes.iter().enumerate() {
            self.index.insert(h.clone(), i);
        }
    }

    /// Insert a validated block into the store, deduplicated in O(1). When
    /// the non-canonical stash is full, evict the oldest stashed (non-canonical)
    /// block; never evict a canonical block. Returns true if inserted.
    pub fn insert(&mut self, b: Block) -> bool {
        let hash = b.hash();
        if self.index.contains_key(&hash) {
            return false;
        }
        if self.stashed_count() >= self.cap {
            let oldest = self.hashes.iter().position(|h| !self.canonical.contains(h));
            let Some(pos) = oldest else {
                return false; // all retained blocks are canonical
            };
            self.blocks.remove(pos);
            self.hashes.remove(pos);
            self.rebuild_index();
        }
        self.index.insert(hash.clone(), self.blocks.len());
        self.blocks.push(b);
        self.hashes.push(hash);
        true
    }

    /// Insert a newly applied canonical block.
    pub fn push_canonical(&mut self, b: Block) {
        let hash = b.hash();
        if self.index.contains_key(&hash) {
            self.canonical.insert(hash);
            return;
        }
        self.index.insert(hash.clone(), self.blocks.len());
        self.blocks.push(b);
        self.hashes.push(hash.clone());
        self.canonical.insert(hash);
    }

    /// Walk back from `prev_hash` to genesis via the hash index, returning the
    /// ancestor chain in genesis-side-first order (empty if `prev_hash` is
    /// empty). Used when a freshly received, not-yet-stored block extends a
    /// known branch.
    pub fn ancestors_of(&self, prev_hash: &str) -> Option<Vec<Block>> {
        if prev_hash.is_empty() {
            return Some(Vec::new());
        }
        self.canonical_chain(prev_hash)
    }

    /// Walk `tip_hash` back to genesis via the hash index — O(branch depth),
    /// with no `Vec` scans and no repeated hashing of stored blocks.
    /// Returns blocks in genesis-side-first order, or None if an ancestor is
    /// missing from the store.
    /// Canonical block at `height` (1-based). None if missing.
    pub fn canonical_at_height(&self, height: u64) -> Option<Block> {
        if height == 0 {
            return None;
        }
        for (i, b) in self.blocks.iter().enumerate() {
            if b.height == height && self.canonical.contains(&self.hashes[i]) {
                return Some(b.clone());
            }
        }
        None
    }

    pub fn canonical_chain(&self, tip_hash: &str) -> Option<Vec<Block>> {
        let mut chain = Vec::new();
        let mut cur = tip_hash.to_string();
        loop {
            let &i = self.index.get(&cur)?;
            let b = &self.blocks[i];
            chain.push(b.clone());
            if b.prev_hash.is_empty() {
                break;
            }
            cur = b.prev_hash.clone();
        }
        chain.reverse();
        Some(chain)
    }

    /// Truncate back to `new_len` slots, rebuilding the index and dropping
    /// canonical membership for removed blocks. Used to undo in-memory store
    /// insertions if a durable log write fails during block ingestion.
    pub fn truncate_to_len(&mut self, new_len: usize) {
        if new_len >= self.blocks.len() {
            return;
        }
        self.blocks.truncate(new_len);
        self.hashes.truncate(new_len);
        self.rebuild_index();
        self.canonical.retain(|h| self.index.contains_key(h));
    }

    /// Update canonical membership after a reorg without discarding stashed
    /// competing branches. A disconnected old branch becomes non-canonical,
    /// so re-enforce the stash cap (evict oldest non-canonical blocks) after
    /// the membership switches — otherwise every deep reorg would grow the
    /// stash without bound.
    pub fn set_canonical(&mut self, hashes: &[String]) {
        self.canonical.clear();
        for h in hashes {
            self.canonical.insert(h.clone());
        }
        while self.stashed_count() > self.cap {
            let oldest = self.hashes.iter().position(|h| !self.canonical.contains(h));
            let Some(pos) = oldest else { break };
            self.blocks.remove(pos);
            self.hashes.remove(pos);
            self.rebuild_index();
        }
    }

    /// Hashes of the canonical chain ending at `tip_hash`, in height order.
    pub fn canonical_hashes(&self, tip_hash: &str) -> Option<Vec<String>> {
        let mut out = Vec::new();
        let mut cur = tip_hash.to_string();
        loop {
            let &i = self.index.get(&cur)?;
            out.push(cur.clone());
            cur = self.blocks[i].prev_hash.clone();
            if cur.is_empty() {
                break;
            }
        }
        out.reverse();
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::{coinbase, mine_block, ChainState};
    use pqbit_core::generate_pq_keypair;
    use pqbit_core::SigAlgo;

    const D: u32 = 4;

    fn fake_chain(n: u64, seed: u64) -> Vec<Block> {
        let pk = generate_pq_keypair(SigAlgo::MlDsa44)
            .unwrap()
            .public_key
            .bytes;
        let mut st = ChainState::new(D);
        let mut out = Vec::new();
        for h in 1..=n {
            let b = Block {
                height: h,
                prev_hash: st.tip_hash.clone(),
                timestamp: 1_700_000_000 + seed + h,
                transactions: vec![coinbase(pk.clone(), 50, h)],
                utxo_root: String::new(),

                nonce: 0,
            };
            let b = mine_block(b, D, 1_000_000).unwrap();
            st.apply_block(&b, 50).unwrap();
            out.push(b);
        }
        out
    }

    #[test]
    fn hash_index_finds_ancestors_in_o_one() {
        let chain = fake_chain(20, 0);
        let mut store = BlockStore::new();
        for b in &chain {
            store.push_canonical(b.clone());
        }
        assert_eq!(store.len(), 20);
        assert_eq!(store.canonical_chain(&chain[19].hash()).unwrap().len(), 20);
        assert!(store.get(&chain[7].hash()).is_some());
        assert!(store.canonical_chain("deadbeef").is_none());
    }

    #[test]
    fn stash_cap_evicts_oldest_non_canonical_not_canonical() {
        let chain = fake_chain(6, 0);
        let mut store = BlockStore::with_cap(3);
        for b in &chain {
            store.push_canonical(b.clone());
        }
        // canonical chain exceeds the stash cap and is never evicted
        assert_eq!(store.len(), 6);
        let siblings = fake_chain(6, 100_000);
        for b in &siblings {
            store.insert(b.clone());
            assert!(store.stashed_count() <= 3);
        }
        assert_eq!(store.len(), 9);
        for b in &chain {
            assert!(store.contains(&b.hash()), "canonical block evicted");
        }
        assert!(store.contains(&siblings[5].hash()), "newest sibling kept");
        assert!(
            !store.contains(&siblings[0].hash()),
            "oldest sibling evicted"
        );
    }

    #[test]
    fn reorg_enforces_stash_cap_on_disconnected_branch() {
        let old = fake_chain(3, 0);
        let new = fake_chain(2, 50_000);
        let mut store = BlockStore::with_cap(2);
        for b in &old {
            store.push_canonical(b.clone());
        }
        for b in &new {
            store.insert(b.clone());
        }
        let new_hashes: Vec<String> = new.iter().map(|b| b.hash()).collect();
        store.set_canonical(&new_hashes);
        // Both new blocks stay canonical; the 3 disconnected old blocks
        // become non-canonical, so the oldest one is pruned to respect cap 2.
        assert_eq!(store.stashed_count(), 2);
        assert_eq!(store.canonical_hashes(&new[1].hash()).unwrap().len(), 2);
        for b in &new {
            assert!(store.contains(&b.hash()), "canonical block evicted");
        }
        assert!(
            !store.contains(&old[0].hash()),
            "oldest non-canonical pruned"
        );
        assert!(store.contains(&old[2].hash()), "newest disconnected kept");
    }

    #[test]
    fn reorg_keeps_competing_forks() {
        let chain = fake_chain(3, 0);
        let fork = fake_chain(3, 50_000);
        let mut store = BlockStore::new();
        for b in &chain {
            store.push_canonical(b.clone());
        }
        for b in &fork {
            assert!(store.insert(b.clone()));
        }
        let new_hashes: Vec<String> = fork.iter().map(|b| b.hash()).collect();
        store.set_canonical(&new_hashes);
        assert!(store.contains(&chain[2].hash()), "old tip kept as fork");
        assert_eq!(store.canonical_chain(&fork[2].hash()).unwrap().len(), 3);
    }
}
