//! pqbit-node mempool: transaction admission + relay (phase 3).
//!
//! Honest scope:
//!   1. read-only PQ validation of standalone and chained txs
//!      (chain::validate_spend_against),
//!   2. duplicate protection: exact-txid and conflicting-inputs,
//!   3. bounded pool (MAX_POOL txs), lowest-feerate non-ancestor package
//!      evicted with descendant cascade, unconfirmed chains bounded by
//!      MAX_CHAIN_DEPTH,
//!   4. wire relay: TX / GETMEMPOOL / MEMPOOL messages on the existing
//!      framing, reusing gossip_round's connection pattern,
//!   5. miner integration: `serve` packs mempool spends into new blocks on top
//!      of the coinbase via a dependency-aware fee-rate assembler — after
//!      genesis this is how a founder mines on equal footing with everyone
//!      else (coinbase to own key, spends require their own UTXOs + PQ
//!      signature, no special privileges).
//!
//! Fee policy (v1): implicit fee = input_sum - output_sum, paid to the miner
//! through the coinbase (consensus-enforced in `chain::apply_block`); the
//! assembler orders admissible transactions by fee per 1e6 weight units using
//! cached admission-time validation (no repeated PQ verification in O(n^2)),
//! re-checking dependencies after every pick. A full pool evicts the
//! lowest-feerate package (tx + unconfirmed descendants) that is not an
//! ancestor of the incoming tx, and only if the incoming feerate is strictly
//! higher. Replace-by-fee is supported: a conflicting tx may evict every
//! conflicting tx and its descendants only when its fee strictly exceeds the
//! summed fee of that evicted package. Node policy can set a minimum relay
//! feerate (`set_min_feerate`, CLI `serve --min-feerate`, default 0 on
//! testnet). Block assembly is CPFP-aware: candidates are scored by ancestor
//! package feerate and the winning package is included parents-first.

#![allow(dead_code)]

use crate::chain::{
    coinbase, tx_weight, ChainState, NodeError, UtxoKey, UtxoVal, MAX_BLOCK_WEIGHT,
};
use pqbit_core::Transaction;
use std::collections::{HashMap, HashSet};

/// Hard cap: mempool holds at most MAX_POOL transactions (feerate eviction).
pub const MAX_POOL: usize = 4096;
/// Hard cap on unconfirmed ancestor depth (bounds chained-package DoS).
pub const MAX_CHAIN_DEPTH: u8 = 8;

pub struct Mempool {
    /// txid_hex → transaction, insertion-ordered via a Vec of txids.
    txs: HashMap<String, Transaction>,
    order: Vec<String>,
    /// txid_hex → fee (input_sum - output_sum) computed at admission.
    fees: HashMap<String, u64>,
    /// txid_hex → unconfirmed ancestor depth (0 = spends only chain UTXOs).
    depth: HashMap<String, u8>,
    /// Every prevout currently spent by a pooled tx: (txid_hex, vout) → txid_hex.
    spent: HashMap<UtxoKey, String>,
    /// Every output created by a pooled tx: (txid_hex, vout) → txid_hex.
    created: HashMap<UtxoKey, String>,
    /// parent txid_hex → direct child txids (for cascade eviction).
    children: HashMap<String, Vec<String>>,
    /// Node policy: minimum fee*1e6/weight accepted for relay (0 = any fee).
    min_feerate: u128,
    /// Network id used to derive transaction ids (mainnet = 1).
    network_id: u32,
}

#[derive(Debug)]
pub enum MempoolError {
    /// Full validation failed (PQ sig, unknown prevout, overspend).
    Invalid(NodeError),
    /// Exact same txid is already pooled.
    Duplicate,
    /// A pooled tx already spends one of these prevouts.
    Conflicting,
    /// Unconfirmed ancestor chain exceeds MAX_CHAIN_DEPTH.
    TooDeep,
    /// Pool at MAX_POOL and the incoming tx does not outbid the lowest-feerate
    /// evictable package (or every pooled tx is an ancestor of the incoming tx).
    Full,
    /// Incoming tx feerate is below the node's minimum relay feerate.
    InsufficientFee,
}

impl std::fmt::Display for MempoolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MempoolError::Invalid(e) => write!(f, "invalid tx: {e}"),
            MempoolError::Duplicate => write!(f, "duplicate txid"),
            MempoolError::Conflicting => write!(f, "conflicts with pooled tx"),
            MempoolError::TooDeep => write!(f, "unconfirmed chain too deep"),
            MempoolError::Full => write!(f, "mempool full"),
            MempoolError::InsufficientFee => write!(f, "fee below minimum relay feerate"),
        }
    }
}

impl Mempool {
    pub fn new() -> Self {
        Self {
            txs: HashMap::new(),
            order: Vec::new(),
            fees: HashMap::new(),
            depth: HashMap::new(),
            spent: HashMap::new(),
            created: HashMap::new(),
            children: HashMap::new(),
            min_feerate: 0,
            network_id: pqbit_core::NETWORK_ID_MAINNET,
        }
    }

    fn txid(&self, tx: &Transaction) -> String {
        hex::encode(tx.sighash_with_network(self.network_id))
    }

    pub fn set_network_id(&mut self, network_id: u32) {
        self.network_id = network_id;
    }

    /// Set the node's minimum relay feerate in pq-sats per 1e6 weight units
    /// (0 disables the floor; the default keeps zero-fee testnet txs relayable).
    pub fn set_min_feerate(&mut self, rate: u128) {
        self.min_feerate = rate;
    }

    /// Validate + admit one transaction, including spends of unconfirmed
    /// parents already in the pool. On a full pool, the lowest-feerate package
    /// (tx + unconfirmed descendants) that is not an ancestor of the incoming
    /// tx is evicted before admitting it, and only when the incoming tx's
    /// feerate is strictly higher, so the validated parent chain always
    /// survives and free/low-fee churn cannot displace paying transactions.
    pub fn accept(&mut self, tx: &Transaction, chain: &ChainState) -> Result<(), MempoolError> {
        self.network_id = chain.network_id;
        let txid = self.txid(tx);
        if self.txs.contains_key(&txid) {
            return Err(MempoolError::Duplicate);
        }
        // Cheap conflict / parent / depth checks before any PQ verification.
        let mut parents: HashSet<String> = HashSet::new();
        let mut conflicts: HashSet<String> = HashSet::new();
        let mut overlay: HashMap<UtxoKey, UtxoVal> = HashMap::new();
        let mut depth = 0u8;
        for txin in &tx.inputs {
            let key = (hex::encode(txin.prev_txid), txin.vout);
            if let Some(other) = self.spent.get(&key) {
                // Conflict is checked later as a replace-by-fee candidate; the
                // input still has to resolve to a chain UTXO or pooled parent
                // for validation below.
                conflicts.insert(other.clone());
            }
            if chain.utxos.contains_key(&key) {
                continue;
            }
            let Some(parent_id) = self.created.get(&key) else {
                return Err(MempoolError::Invalid(NodeError::UnknownUtxo));
            };
            // Parent's output key must not already exist in the committed set.
            if chain.utxos.contains_key(&key) {
                return Err(MempoolError::Invalid(NodeError::DoubleSpend));
            }
            let parent = self.txs.get(parent_id).expect("parent in pool");
            let out = parent
                .outputs
                .get(key.1 as usize)
                .expect("parent output index");
            overlay.insert(key.clone(), (out.value, out.pubkey.clone()));
            if parents.insert(parent_id.clone()) {
                depth = depth.max(
                    self.depth
                        .get(parent_id)
                        .copied()
                        .unwrap_or(0)
                        .saturating_add(1),
                );
            }
        }
        if depth > MAX_CHAIN_DEPTH {
            return Err(MempoolError::TooDeep);
        }
        // Replace-by-fee: every conflicting pooled tx and all of its
        // unconfirmed descendants are evicted together. The incoming tx may
        // not depend on any tx it evicts, and its fee must strictly exceed
        // the summed fee of the evicted package (anti-churn rule). Its own
        // fee is known only after PQ validation.
        let evicted = if conflicts.is_empty() {
            HashSet::new()
        } else {
            let evicted = self.descendant_closure(&conflicts);
            if parents.iter().any(|p| evicted.contains(p)) {
                return Err(MempoolError::Conflicting);
            }
            evicted
        };
        // Verify every PQ signature against the prevout's committed pubkey.
        let fee = chain
            .validate_spend_against(tx, &overlay)
            .map_err(MempoolError::Invalid)?;
        let incoming_rate = Self::feerate(fee, tx_weight(tx));
        if incoming_rate < self.min_feerate {
            return Err(MempoolError::InsufficientFee);
        }
        if !evicted.is_empty() {
            let evicted_fee = evicted
                .iter()
                .map(|id| self.fees.get(id).copied().unwrap_or(0))
                .fold(0u64, u64::saturating_add);
            if fee <= evicted_fee {
                return Err(MempoolError::Conflicting);
            }
        }
        for victim in &evicted {
            self.drop_tx(victim);
        }

        // Evict by package feerate, but never an ancestor of the incoming tx:
        // dropping a parent after validation (its overlay is already built)
        // would leave a dangling tx referencing a prevout that no longer
        // exists in the pool or chain. Evicting an ancestor's descendant is
        // impossible when the ancestor itself is excluded (drop cascades
        // downward), so the whole ancestor closure stays intact.
        let ancestors = self.ancestor_txids(&parents);
        while self.txs.len() >= MAX_POOL {
            // Lowest package feerate wins as victim; ties go to the oldest
            // insertion. The package includes every pooled descendant so a
            // low-fee parent with a high-fee child is protected by its
            // combined rate, and dropping it removes exactly what was priced.
            let mut best: Option<(u128, usize, String)> = None;
            for (i, id) in self.order.iter().enumerate() {
                if ancestors.contains(id) {
                    continue;
                }
                let (pkg_fee, pkg_weight) = self.package_stats(id);
                let rate = Self::feerate(pkg_fee, pkg_weight);
                let better = match &best {
                    Some((br, bi, _)) => rate < *br || (rate == *br && i < *bi),
                    None => true,
                };
                if better {
                    best = Some((rate, i, id.clone()));
                }
            }
            let Some((victim_rate, _, victim)) = best else {
                return Err(MempoolError::Full);
            };
            if incoming_rate <= victim_rate {
                return Err(MempoolError::Full);
            }
            self.drop_tx(&victim);
        }

        for txin in &tx.inputs {
            let key = (hex::encode(txin.prev_txid), txin.vout);
            self.spent.insert(key, txid.clone());
        }
        for i in 0..tx.outputs.len() {
            let key = (txid.clone(), i as u32);
            if let Some(existing) = self.created.insert(key, txid.clone()) {
                // Should be impossible: output collision was rejected by
                // validate_spend_against or the committed UTXO check above.
                debug_assert_eq!(existing, txid);
            }
        }
        for parent_id in parents {
            self.children
                .entry(parent_id)
                .or_default()
                .push(txid.clone());
        }
        self.order.push(txid.clone());
        self.txs.insert(txid.clone(), tx.clone());
        self.fees.insert(txid.clone(), fee);
        self.depth.insert(txid, depth);
        Ok(())
    }

    /// Fee density in sats per 1e6 weight units (same scale as mining).
    fn feerate(fee: u64, weight: usize) -> u128 {
        (fee as u128) * 1_000_000 / (weight.max(1) as u128)
    }

    /// Total fee and weight of `root` plus all pooled descendants (its
    /// unconfirmed package). Each descendant is counted once even if it has
    /// multiple unconfirmed parents.
    fn package_stats(&self, root: &str) -> (u64, usize) {
        let mut seen: HashSet<&str> = HashSet::new();
        let mut stack: Vec<&str> = vec![root];
        let mut fee = 0u64;
        let mut weight = 0usize;
        while let Some(id) = stack.pop() {
            if !seen.insert(id) {
                continue;
            }
            if let Some(t) = self.txs.get(id) {
                fee = fee.saturating_add(self.fees.get(id).copied().unwrap_or(0));
                weight = weight.saturating_add(tx_weight(t));
            }
            if let Some(kids) = self.children.get(id) {
                for kid in kids {
                    stack.push(kid.as_str());
                }
            }
        }
        (fee, weight)
    }

    /// `roots` plus every pooled tx that descends from them (all of which must
    /// be evicted together when an ancestor is removed).
    fn descendant_closure(&self, roots: &HashSet<String>) -> HashSet<String> {
        let mut out = HashSet::new();
        let mut stack: Vec<String> = roots.iter().cloned().collect();
        while let Some(id) = stack.pop() {
            if !out.insert(id.clone()) {
                continue;
            }
            if let Some(kids) = self.children.get(&id) {
                for kid in kids {
                    if !out.contains(kid) {
                        stack.push(kid.clone());
                    }
                }
            }
        }
        out
    }

    /// Transitive unconfirmed ancestors of a tx set (parents, grandparents, …).
    fn ancestor_txids(&self, direct: &HashSet<String>) -> HashSet<String> {
        let mut out = HashSet::new();
        let mut stack: Vec<String> = direct.iter().cloned().collect();
        while let Some(id) = stack.pop() {
            if !out.insert(id.clone()) {
                continue;
            }
            if let Some(t) = self.txs.get(&id) {
                for txin in &t.inputs {
                    let key = (hex::encode(txin.prev_txid), txin.vout);
                    if let Some(parent_id) = self.created.get(&key) {
                        if !out.contains(parent_id) {
                            stack.push(parent_id.clone());
                        }
                    }
                }
            }
        }
        out
    }

    /// Fee left by a pooled transaction (input_sum - output_sum).
    pub fn fee_of(&self, tx: &Transaction) -> u64 {
        self.fees.get(&self.txid(tx)).copied().unwrap_or(0)
    }

    pub fn get(&self, txid: &str) -> Option<&Transaction> {
        self.txs.get(txid)
    }

    pub fn len(&self) -> usize {
        self.txs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.txs.is_empty()
    }

    /// Transactions in insertion (first-seen) order.
    pub fn txs(&self) -> Vec<&Transaction> {
        self.order
            .iter()
            .filter_map(|id| self.txs.get(id))
            .collect()
    }

    /// Remove one tx from all indices, then cascade-drop every pooled
    /// descendant that depended on its unconfirmed outputs.
    fn drop_tx(&mut self, id: &str) {
        let mut stack = vec![id.to_string()];
        while let Some(cur) = stack.pop() {
            if let Some(kids) = self.children.remove(&cur) {
                stack.extend(kids);
            }
            if let Some(t) = self.txs.remove(&cur) {
                for txin in &t.inputs {
                    let key = (hex::encode(txin.prev_txid), txin.vout);
                    if self.spent.get(&key).map(String::as_str) == Some(cur.as_str()) {
                        self.spent.remove(&key);
                    }
                }
                for i in 0..t.outputs.len() {
                    let key = (cur.clone(), i as u32);
                    if self.created.get(&key).map(String::as_str) == Some(cur.as_str()) {
                        self.created.remove(&key);
                    }
                }
                let txid = hex::encode(t.sighash_with_network(self.network_id));
                for kids in self.children.values_mut() {
                    kids.retain(|k| k != &txid);
                }
                self.order.retain(|o| o != &txid);
            }
            self.fees.remove(&cur);
            self.depth.remove(&cur);
        }
    }

    /// Remove one mined tx from the pool *without* dropping its descendants
    /// (their prevouts are now confirmed in the chain), then cascade-drop any
    /// pooled tx conflicting with a mined prevout.
    pub fn remove_mined(&mut self, tx: &Transaction) {
        self.remove_mined_one(tx);
        self.recompute_depths();
    }

    fn remove_mined_one(&mut self, tx: &Transaction) {
        let txid = self.txid(tx);
        // Detach from parent's child list before unlinking children.
        for kids in self.children.values_mut() {
            kids.retain(|k| k != &txid);
        }
        self.children.remove(&txid);
        if let Some(t) = self.txs.remove(&txid) {
            for txin in &t.inputs {
                let key = (hex::encode(txin.prev_txid), txin.vout);
                if self.spent.get(&key).map(String::as_str) == Some(txid.as_str()) {
                    self.spent.remove(&key);
                }
            }
            for i in 0..t.outputs.len() {
                let key = (txid.clone(), i as u32);
                if self.created.get(&key).map(String::as_str) == Some(txid.as_str()) {
                    self.created.remove(&key);
                }
            }
            self.order.retain(|o| o != &txid);
        }
        self.fees.remove(&txid);
        self.depth.remove(&txid);

        let mut to_drop: Vec<String> = Vec::new();
        for txin in &tx.inputs {
            let key = (hex::encode(txin.prev_txid), txin.vout);
            if let Some(other) = self.spent.get(&key) {
                if *other != txid {
                    to_drop.push(other.clone());
                }
            }
        }
        for id in to_drop {
            self.drop_tx(&id);
        }
    }

    /// Drain every pooled tx that appears in a mined block (and conflicts).
    /// Depth recomputation runs once after the whole batch, not per tx.
    pub fn remove_mined_txs(&mut self, block: &crate::chain::Block) {
        for tx in &block.transactions {
            self.remove_mined_one(tx);
        }
        self.recompute_depths();
    }

    /// Recompute unconfirmed ancestor depths from the parent/child graph using
    /// a topological (Kahn) pass. A tx with several unconfirmed parents gets
    /// `1 + max(parent depths)`; the previous DFS-from-roots marked a shared
    /// child on its first visit and could undercount the longest path, letting
    /// a later child bypass MAX_CHAIN_DEPTH after a mined block was removed.
    fn recompute_depths(&mut self) {
        self.depth.clear();
        for id in self.txs.keys() {
            self.depth.insert(id.clone(), 0);
        }
        let mut indegree: HashMap<String, usize> =
            self.txs.keys().map(|id| (id.clone(), 0usize)).collect();
        for kids in self.children.values() {
            for kid in kids {
                if let Some(deg) = indegree.get_mut(kid) {
                    *deg += 1;
                }
            }
        }
        let mut ready: Vec<String> = indegree
            .iter()
            .filter(|(_, &d)| d == 0)
            .map(|(id, _)| id.clone())
            .collect();
        ready.sort();
        while let Some(id) = ready.pop() {
            let d = self.depth.get(&id).copied().unwrap_or(0);
            if let Some(kids) = self.children.get(&id).cloned() {
                for kid in kids {
                    let nd = d.saturating_add(1);
                    let entry = self.depth.entry(kid.clone()).or_insert(0);
                    if nd > *entry {
                        *entry = nd;
                    }
                    if let Some(deg) = indegree.get_mut(&kid) {
                        *deg = deg.saturating_sub(1);
                        if *deg == 0 {
                            ready.push(kid);
                        }
                    }
                }
            }
            indegree.remove(&id);
        }
    }

    /// Assemble a complete block body (coinbase first, then spends) from the
    /// pool, maximizing fee density subject to `MAX_BLOCK_WEIGHT` and UTXO
    /// dependencies.
    ///
    /// Selection is CPFP-aware: each candidate is scored by its **ancestor
    /// package feerate** (the tx plus every unconfirmed ancestor still in the
    /// pool). The winning package is then included parents-first, so a low-fee
    /// parent can be mined when a high-fee child subsidizes it. Each tx was
    /// PQ-verified at admission; selecting it only requires cheap hash-set
    /// dependency checks (`spent` and `picked_outputs`), so assembly repeats no
    /// signature verification. The coinbase pays `reward + sum(fees)` —
    /// consensus verifies this exact bound in `chain::apply_block`.
    pub fn block_package(
        &self,
        chain: &ChainState,
        miner_pk: &[u8],
        reward: u64,
    ) -> Vec<Transaction> {
        let height = chain.tip_height + 1;
        let mut remaining: Vec<(&String, &Transaction)> = self.txs.iter().collect();
        let mut picked: Vec<Transaction> = Vec::new();
        let mut picked_outputs: HashSet<UtxoKey> = HashSet::new();
        let mut spent: HashSet<UtxoKey> = HashSet::new();
        let mut fees = 0u64;
        // header (height, timestamp, nonce, prev_hash len, ntx) + 64-char hash
        let mut weight = 8 + 8 + 8 + 4 + 4 + 64;
        let cb_size = tx_weight(&coinbase(miner_pk.to_vec(), reward, height));
        let budget = MAX_BLOCK_WEIGHT.saturating_sub(cb_size);
        // Roots whose ancestor package did not fit the remaining weight are
        // skipped for this block, so lower-fee but smaller transactions can
        // still fill the space instead of the greedy loop stopping early.
        let mut excluded: HashSet<String> = HashSet::new();

        loop {
            let remaining_ids: HashSet<String> =
                remaining.iter().map(|(id, _)| (*id).clone()).collect();
            let mut best: Option<(u128, usize, String, Vec<String>, u64, usize)> = None;
            for (i, (stored_id, _)) in remaining.iter().enumerate() {
                if excluded.contains(*stored_id) {
                    continue;
                }
                let (ids, pkg_fee, pkg_weight) = self.ancestor_package(stored_id, &remaining_ids);
                let pkg_set: HashSet<&str> = ids.iter().map(String::as_str).collect();
                let admissible = ids.iter().all(|id| {
                    let t = self.txs.get(id).expect("package tx in pool");
                    t.inputs.iter().all(|txin| {
                        let key = (hex::encode(txin.prev_txid), txin.vout);
                        if spent.contains(&key) {
                            return false;
                        }
                        if chain.utxos.contains_key(&key) || picked_outputs.contains(&key) {
                            return true;
                        }
                        self.created
                            .get(&key)
                            .is_some_and(|pid| pkg_set.contains(pid.as_str()))
                    })
                });
                if !admissible {
                    continue; // a dependency is already spent or unavailable
                }
                let score = Self::feerate(pkg_fee, pkg_weight);
                let better = match &best {
                    Some((bs, bi, _, _, _, _)) => score > *bs || (score == *bs && i < *bi),
                    None => true,
                };
                if better {
                    best = Some((score, i, (*stored_id).clone(), ids, pkg_fee, pkg_weight));
                }
            }
            let Some((_, _, root_id, ids, pkg_fee, pkg_weight)) = best else {
                break;
            };
            if weight + pkg_weight > budget {
                excluded.insert(root_id);
                continue;
            }
            for id in ids {
                let pos = remaining
                    .iter()
                    .position(|(stored_id, _)| **stored_id == id)
                    .expect("package tx in remaining");
                let (_, tx) = remaining.remove(pos);
                spent.extend(
                    tx.inputs
                        .iter()
                        .map(|txin| (hex::encode(txin.prev_txid), txin.vout)),
                );
                picked_outputs.extend((0..tx.outputs.len() as u32).map(|i| (id.clone(), i)));
                picked.push(tx.clone());
            }
            weight += pkg_weight;
            fees = fees.saturating_add(pkg_fee);
        }

        let mut body = Vec::with_capacity(picked.len() + 1);
        body.push(coinbase(
            miner_pk.to_vec(),
            reward.saturating_add(fees),
            height,
        ));
        body.extend(picked);
        body
    }

    /// Unconfirmed ancestor package of `root` restricted to txs still in
    /// `remaining_ids`, returned parents-first (root last) with summed fee and
    /// weight. Ancestors already picked are absent, so their outputs resolve
    /// through `picked_outputs`.
    fn ancestor_package(
        &self,
        root: &str,
        remaining_ids: &HashSet<String>,
    ) -> (Vec<String>, u64, usize) {
        let mut closure: HashSet<String> = HashSet::new();
        let mut stack = vec![root.to_string()];
        while let Some(id) = stack.pop() {
            if !closure.insert(id.clone()) {
                continue;
            }
            if let Some(t) = self.txs.get(&id) {
                for txin in &t.inputs {
                    let key = (hex::encode(txin.prev_txid), txin.vout);
                    if let Some(pid) = self.created.get(&key) {
                        if remaining_ids.contains(pid) && !closure.contains(pid) {
                            stack.push(pid.clone());
                        }
                    }
                }
            }
        }
        // Deterministic parents-first topological order (Kahn).
        let mut pending: Vec<String> = closure.iter().cloned().collect();
        pending.sort();
        let mut ordered: Vec<String> = Vec::with_capacity(pending.len());
        let mut done: HashSet<String> = HashSet::new();
        while !pending.is_empty() {
            let pos = pending.iter().position(|id| {
                self.txs.get(id).is_some_and(|t| {
                    t.inputs.iter().all(|txin| {
                        let key = (hex::encode(txin.prev_txid), txin.vout);
                        match self.created.get(&key) {
                            Some(pid) if closure.contains(pid) => done.contains(pid),
                            _ => true,
                        }
                    })
                })
            });
            let Some(pos) = pos else {
                break; // cycles are impossible: admission bounds depth
            };
            let id = pending.remove(pos);
            done.insert(id.clone());
            ordered.push(id);
        }
        for id in pending {
            ordered.push(id);
        }
        let fee = ordered
            .iter()
            .map(|id| self.fees.get(id).copied().unwrap_or(0))
            .fold(0u64, u64::saturating_add);
        let weight = ordered
            .iter()
            .map(|id| tx_weight(self.txs.get(id).expect("pooled tx")))
            .sum();
        (ordered, fee, weight)
    }

    /// Wire codec: u32 count + count × tx payloads.
    pub fn encode_all(txs: &[&Transaction]) -> Vec<u8> {
        let mut o = Vec::new();
        o.extend_from_slice(&(txs.len() as u32).to_le_bytes());
        for t in txs {
            o.extend_from_slice(&encode_tx(t));
        }
        o
    }

    /// Decode a MEMPOOL/TX payload; errors on any count or length that could
    /// not fit MAX_POOL / MAX_MSG.
    pub fn decode_all(d: &[u8]) -> Result<Vec<Transaction>, super::net::NetError> {
        let mut r = Reader::new(d);
        let n = r.u32()? as usize;
        if n > MAX_POOL {
            return Err(super::net::NetError::TooLarge);
        }
        let mut out = Vec::with_capacity(n.min(64));
        for _ in 0..n {
            out.push(r.tx()?);
        }
        Ok(out)
    }
}

/// Decode a single tx payload (as written by `encode_tx` — e.g. the `send --out` file).
pub fn decode_tx(d: &[u8]) -> Result<Transaction, super::net::NetError> {
    let mut r = Reader::new(d);
    r.tx()
}

use super::net::{NetError, MAX_MSG};

struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, pos: 0 }
    }
    fn remaining(&self) -> usize {
        self.b.len().saturating_sub(self.pos)
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], NetError> {
        if self.pos + n > self.b.len() {
            return Err(NetError::Truncated);
        }
        let s = &self.b[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    fn u32(&mut self) -> Result<u32, NetError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, NetError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn bytes(&mut self) -> Result<Vec<u8>, NetError> {
        let l = self.u32()? as usize;
        if l > MAX_MSG {
            return Err(NetError::TooLarge);
        }
        Ok(self.take(l)?.to_vec())
    }
    fn tx(&mut self) -> Result<Transaction, NetError> {
        let version = self.u32()?;
        let locktime = self.u32()?;
        let nin = self.u32()? as usize;
        // 32-byte prev_txid + 4-byte vout + 4-byte signature length per input
        if nin > self.remaining() / 40 {
            return Err(NetError::Truncated);
        }
        let mut inputs = Vec::new();
        for _ in 0..nin {
            let mut prev_txid = [0u8; 32];
            prev_txid.copy_from_slice(self.take(32)?);
            let vout = self.u32()?;
            let signature = self.bytes()?;
            inputs.push(pqbit_core::TxIn {
                prev_txid,
                vout,
                signature,
            });
        }
        let nout = self.u32()? as usize;
        // 8-byte value + 4-byte pubkey length per output
        if nout > self.remaining() / 12 {
            return Err(NetError::Truncated);
        }
        let mut outputs = Vec::new();
        for _ in 0..nout {
            let value = self.u64()?;
            let pubkey = self.bytes()?;
            outputs.push(pqbit_core::TxOut { value, pubkey });
        }
        Ok(Transaction {
            version,
            inputs,
            outputs,
            locktime,
        })
    }
}

pub fn encode_tx(tx: &Transaction) -> Vec<u8> {
    let mut o = Vec::new();
    o.extend_from_slice(&tx.version.to_le_bytes());
    o.extend_from_slice(&tx.locktime.to_le_bytes());
    o.extend_from_slice(&(tx.inputs.len() as u32).to_le_bytes());
    for i in &tx.inputs {
        o.extend_from_slice(&i.prev_txid);
        o.extend_from_slice(&i.vout.to_le_bytes());
        o.extend_from_slice(&(i.signature.len() as u32).to_le_bytes());
        o.extend_from_slice(&i.signature);
    }
    o.extend_from_slice(&(tx.outputs.len() as u32).to_le_bytes());
    for out in &tx.outputs {
        o.extend_from_slice(&out.value.to_le_bytes());
        o.extend_from_slice(&(out.pubkey.len() as u32).to_le_bytes());
        o.extend_from_slice(&out.pubkey);
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqbit_core::{generate_pq_keypair, sign_pq, SigAlgo, TxIn, TxOut};

    const D: u32 = 8;
    const REWARD: u64 = 50;

    #[test]
    fn hostile_tx_counts_rejected_before_allocation() {
        let mut t = Vec::new();
        t.extend_from_slice(&1u32.to_le_bytes()); // version
        t.extend_from_slice(&0u32.to_le_bytes()); // locktime
        t.extend_from_slice(&(MAX_MSG as u32).to_le_bytes()); // nin
        assert!(matches!(decode_tx(&t), Err(NetError::Truncated)));

        let mut t = Vec::new();
        t.extend_from_slice(&1u32.to_le_bytes()); // version
        t.extend_from_slice(&0u32.to_le_bytes()); // locktime
        t.extend_from_slice(&0u32.to_le_bytes()); // nin
        t.extend_from_slice(&(MAX_MSG as u32).to_le_bytes()); // nout
        assert!(matches!(decode_tx(&t), Err(NetError::Truncated)));
    }

    /// Mine one real block paying `kp`, return (state, block).
    fn one_block(kp: &pqbit_core::KeyPair) -> (ChainState, crate::chain::Block) {
        let mut st = ChainState::test_new(D);
        let blk = crate::chain::Block {
            height: st.tip_height + 1,
            prev_hash: st.tip_hash.clone(),
            timestamp: 1_700_000_000,
            transactions: vec![crate::chain::coinbase(
                kp.public_key.bytes.clone(),
                REWARD,
                st.tip_height + 1,
            )],
            utxo_root: String::new(),

            nonce: 0,
        };
        let mined = crate::chain::mine_block(blk, D, 2_000_000).expect("mine");
        st.apply_block(&mined, REWARD).expect("apply");
        (st, mined)
    }

    /// A spend of kp's coinbase UTXO to `to`, fully ML-DSA-signed.
    fn signed_spend(kp: &pqbit_core::KeyPair, st: &ChainState, to: Vec<u8>) -> Transaction {
        let ((txid, vout), (value, _)) = st
            .utxos
            .iter()
            .next()
            .map(|(k, v)| (k.clone(), v.clone()))
            .unwrap();
        let mut tx = Transaction {
            version: 1,
            inputs: vec![TxIn {
                prev_txid: hex::decode(&txid).unwrap().try_into().unwrap(),
                vout,
                signature: vec![],
            }],
            outputs: vec![TxOut { value, pubkey: to }],
            locktime: 0,
        };
        tx.inputs[0].signature =
            sign_pq(SigAlgo::MlDsa44, &kp.secret_key.bytes, &tx.sighash()).unwrap();
        tx
    }

    #[test]
    fn accept_validates_rejects_garbage() {
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let (st, blk) = one_block(&kp);
        let mut pool = Mempool::new();

        // valid spend → accepted
        let good = signed_spend(&kp, &st, vec![0xCD; 1312]);
        pool.accept(&good, &st).expect("valid accepted");
        assert_eq!(pool.len(), 1);

        // unsigned version of the same spend → invalid signature
        let mut bad = good.clone();
        bad.inputs[0].signature = vec![0xAA; 100];
        // recompute nothing: sighash changes only via inputs, so this is the
        // same txid; make it a *different* tx instead by changing output value
        bad.outputs[0].value = 49;
        // A conflicting tx must pass PQ validation before it can be treated as
        // an RBF candidate, so the bad signature itself is what rejects it
        // (the consensus validator agrees).
        assert!(matches!(
            pool.accept(&bad, &st),
            Err(MempoolError::Invalid(NodeError::BadSignature))
        ));
        assert_eq!(st.validate_spend(&bad), Err(NodeError::BadSignature));

        let _ = blk;
    }

    #[test]
    fn duplicate_and_conflict_rejected() {
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let (st, _) = one_block(&kp);
        let mut pool = Mempool::new();

        let tx = signed_spend(&kp, &st, vec![0xCD; 1312]);
        pool.accept(&tx, &st).expect("first ok");
        assert!(matches!(
            pool.accept(&tx, &st),
            Err(MempoolError::Duplicate)
        ));

        // same prevout, different tx (different output) → conflict
        let mut tx2 = tx.clone();
        tx2.outputs[0].pubkey = vec![0xEE; 1312];
        // sighash changed → new txid, but inputs identical → conflicting
        tx2.inputs[0].signature =
            sign_pq(SigAlgo::MlDsa44, &kp.secret_key.bytes, &tx2.sighash()).unwrap();
        assert!(matches!(
            pool.accept(&tx2, &st),
            Err(MempoolError::Conflicting)
        ));
    }

    #[test]
    fn remove_mined_drops_tx_and_conflicts() {
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let (st, _) = one_block(&kp);
        let mut pool = Mempool::new();

        let tx = signed_spend(&kp, &st, vec![0xCD; 1312]);
        pool.accept(&tx, &st).expect("ok");
        pool.remove_mined(&tx);
        assert!(pool.is_empty());

        // re-accept works after removal (prevout released)
        pool.accept(&tx, &st).expect("re-accept after mined");
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn wire_roundtrip() {
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let (st, _) = one_block(&kp);
        let tx = signed_spend(&kp, &st, vec![0xCD; 1312]);
        let refs = vec![&tx];
        let dec = Mempool::decode_all(&Mempool::encode_all(&refs)).expect("decode");
        assert_eq!(dec.len(), 1);
        assert_eq!(dec[0].sighash(), tx.sighash());
    }

    #[test]
    fn truncated_wire_caught() {
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let (st, _) = one_block(&kp);
        let tx = signed_spend(&kp, &st, vec![0xCD; 1312]);
        let refs = vec![&tx];
        let enc = Mempool::encode_all(&refs);
        assert!(matches!(
            Mempool::decode_all(&enc[..enc.len() - 5]),
            Err(NetError::Truncated)
        ));
    }

    #[test]
    fn mined_block_packs_pooled_spend() {
        // Full miner story: fund, pool a spend, mine a block that packs it,
        // pool drains, UTXO moves to the recipient.
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let (mut st, _) = one_block(&kp);
        let mut pool = Mempool::new();

        let to = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let tx = signed_spend(&kp, &st, to.public_key.bytes.clone());
        pool.accept(&tx, &st).expect("pooled");

        let blk = crate::chain::Block {
            height: st.tip_height + 1,
            prev_hash: st.tip_hash.clone(),
            timestamp: 1_700_000_100,
            transactions: vec![
                crate::chain::coinbase(kp.public_key.bytes.clone(), REWARD, st.tip_height + 1),
                tx.clone(),
            ],
            utxo_root: String::new(),

            nonce: 0,
        };
        let mined = crate::chain::mine_block(blk, D, 2_000_000).expect("mine");
        st.apply_block(&mined, REWARD).expect("applied with spend");
        pool.remove_mined(&tx);

        assert!(pool.is_empty(), "pooled tx must drain after mining");
        // recipient now holds the spent value as a UTXO
        let txid = hex::encode(tx.sighash());
        assert!(st.utxos.contains_key(&(txid, 0u32)));
    }

    /// Sign a spend of one specific UTXO, paying `value` to `to`.
    fn spend_utxo(
        kp: &pqbit_core::KeyPair,
        key: &(String, u32),
        value: u64,
        to: Vec<u8>,
    ) -> Transaction {
        let mut tx = Transaction {
            version: 1,
            inputs: vec![TxIn {
                prev_txid: hex::decode(&key.0).unwrap().try_into().unwrap(),
                vout: key.1,
                signature: vec![],
            }],
            outputs: vec![TxOut { value, pubkey: to }],
            locktime: 0,
        };
        tx.inputs[0].signature =
            sign_pq(SigAlgo::MlDsa44, &kp.secret_key.bytes, &tx.sighash()).unwrap();
        tx
    }

    #[test]
    fn block_package_orders_by_feerate_and_pays_fees_to_coinbase() {
        use crate::chain::block_weight;
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let to = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let mut st = ChainState::test_new(D);
        for h in 1..=2 {
            let blk = crate::chain::Block {
                height: h,
                prev_hash: st.tip_hash.clone(),
                timestamp: 1_700_000_000 + h,
                transactions: vec![crate::chain::coinbase(
                    kp.public_key.bytes.clone(),
                    REWARD,
                    h,
                )],
                utxo_root: String::new(),

                nonce: 0,
            };
            let mined = crate::chain::mine_block(blk, D, 2_000_000).unwrap();
            st.apply_block(&mined, REWARD).unwrap();
        }
        let mut keys: Vec<(String, u32)> = st.utxos.keys().cloned().collect();
        keys.sort();
        let low = spend_utxo(&kp, &keys[0], 49, to.public_key.bytes.clone()); // fee 1
        let high = spend_utxo(&kp, &keys[1], 40, to.public_key.bytes.clone()); // fee 10

        let mut pool = Mempool::new();
        pool.accept(&low, &st).expect("low fee accepted");
        pool.accept(&high, &st).expect("high fee accepted");
        assert_eq!(pool.fee_of(&low), 1);
        assert_eq!(pool.fee_of(&high), 10);

        let body = pool.block_package(&st, &kp.public_key.bytes, REWARD);
        assert_eq!(body.len(), 3); // coinbase + 2 spends
        assert_eq!(body[0].outputs[0].value, REWARD + 11);
        assert_eq!(body[1].sighash(), high.sighash(), "highest feerate first");
        assert_eq!(body[2].sighash(), low.sighash());

        let blk = crate::chain::Block {
            height: st.tip_height + 1,
            prev_hash: st.tip_hash.clone(),
            timestamp: 1_700_000_100,
            transactions: body,
            utxo_root: String::new(),

            nonce: 0,
        };
        assert!(block_weight(&blk) <= crate::chain::MAX_BLOCK_WEIGHT);
        let mined = crate::chain::mine_block(blk, D, 2_000_000).expect("mine");
        st.apply_block(&mined, REWARD)
            .expect("assembled block is consensus-valid");
        assert_eq!(st.total_supply, 3 * REWARD + 11);
    }

    #[test]
    fn block_package_respects_child_after_parent_dependency() {
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let to = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let (st, _) = one_block(&kp);
        let key = st.utxos.keys().next().unwrap().clone();
        let parent = spend_utxo(&kp, &key, 49, to.public_key.bytes.clone()); // fee 1
        let child = spend_utxo(
            &to,
            &(hex::encode(parent.sighash()), 0),
            34,
            kp.public_key.bytes.clone(),
        ); // fee 15, higher than parent but depends on it
        let mut pool = Mempool::new();
        // Simulate a chained-pool entry (v1 admission is standalone-only).
        let pid = hex::encode(parent.sighash());
        let cid = hex::encode(child.sighash());
        pool.txs.insert(pid.clone(), parent.clone());
        pool.txs.insert(cid.clone(), child.clone());
        pool.fees.insert(pid.clone(), 1);
        pool.fees.insert(cid.clone(), 15);
        pool.order = vec![pid, cid];

        let body = pool.block_package(&st, &kp.public_key.bytes, REWARD);
        assert_eq!(body.len(), 3);
        assert_eq!(body[1].sighash(), parent.sighash(), "parent before child");
        assert_eq!(body[2].sighash(), child.sighash());
        assert_eq!(body[0].outputs[0].value, REWARD + 16);

        let blk = crate::chain::Block {
            height: st.tip_height + 1,
            prev_hash: st.tip_hash.clone(),
            timestamp: 1_700_000_100,
            transactions: body,
            utxo_root: String::new(),

            nonce: 0,
        };
        let mined = crate::chain::mine_block(blk, D, 2_000_000).expect("mine");
        st.clone()
            .apply_block(&mined, REWARD)
            .expect("parent+child block valid");
    }

    #[test]
    fn chained_admission_verifies_child_against_unconfirmed_parent() {
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let to = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let (mut st, _) = one_block(&kp);
        let key = st.utxos.keys().next().unwrap().clone();
        let parent = spend_utxo(&kp, &key, 45, to.public_key.bytes.clone()); // fee 5
        let child = spend_utxo(
            &to,
            &(hex::encode(parent.sighash()), 0),
            30,
            kp.public_key.bytes.clone(),
        ); // fee 15

        let mut pool = Mempool::new();
        pool.accept(&parent, &st).expect("parent admitted");

        // Tampering with the child's signature must be caught at admission
        // (PQ verification uses the parent's committed pubkey).
        let mut forged = child.clone();
        forged.inputs[0].signature[0] ^= 1;
        assert!(matches!(
            pool.accept(&forged, &st),
            Err(MempoolError::Invalid(NodeError::BadSignature))
        ));

        pool.accept(&child, &st)
            .expect("child admitted against unconfirmed parent");
        assert_eq!(pool.len(), 2);
        assert_eq!(pool.fee_of(&parent), 5);
        assert_eq!(pool.fee_of(&child), 15);
        assert_eq!(pool.depth[&hex::encode(parent.sighash())], 0);
        assert_eq!(pool.depth[&hex::encode(child.sighash())], 1);

        let body = pool.block_package(&st, &kp.public_key.bytes, REWARD);
        assert_eq!(body.len(), 3);
        assert_eq!(body[0].outputs[0].value, REWARD + 20);
        assert_eq!(body[1].sighash(), parent.sighash());
        assert_eq!(body[2].sighash(), child.sighash());
        let blk = crate::chain::Block {
            height: st.tip_height + 1,
            prev_hash: st.tip_hash.clone(),
            timestamp: 1_700_000_100,
            transactions: body,
            utxo_root: String::new(),

            nonce: 0,
        };
        let mined = crate::chain::mine_block(blk, D, 2_000_000).expect("mine");
        st.apply_block(&mined, REWARD)
            .expect("chained block is consensus-valid");
        assert_eq!(st.total_supply, 2 * REWARD + 20);

        // Mining the parent keeps the child in the pool and lowers its depth.
        pool.remove_mined(&parent);
        assert_eq!(pool.len(), 1);
        assert_eq!(pool.depth[&hex::encode(child.sighash())], 0);
    }

    #[test]
    fn recompute_depths_uses_longest_parent_path_for_multi_parent_tx() {
        let mut pool = Mempool::new();
        let mut ids = vec!["r".to_string(), "x".to_string(), "m".to_string()];
        for i in 1..=8u8 {
            ids.push(format!("p{i}"));
        }
        for id in &ids {
            pool.txs.insert(id.clone(), Transaction::default());
            pool.order.push(id.clone());
            pool.fees.insert(id.clone(), 0);
        }
        for i in 1..=8u8 {
            let parent = if i == 1 {
                "r".to_string()
            } else {
                format!("p{}", i - 1)
            };
            pool.children
                .entry(parent)
                .or_default()
                .push(format!("p{i}"));
        }
        // m spends outputs of both x (root, depth 0) and p8 (depth 8).
        pool.children
            .entry("x".to_string())
            .or_default()
            .push("m".to_string());
        pool.children
            .entry("p8".to_string())
            .or_default()
            .push("m".to_string());

        pool.recompute_depths();
        assert_eq!(pool.depth.get("p8"), Some(&8));
        assert_eq!(
            pool.depth.get("m"),
            Some(&9),
            "multi-parent tx depth is 1 + max(parent depths), not first visit"
        );
    }

    #[test]
    fn unconfirmed_chain_depth_is_bounded() {
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let (st, _) = one_block(&kp);
        let mut pool = Mempool::new();
        let mut key = st.utxos.keys().next().unwrap().clone();
        for depth in 0..=MAX_CHAIN_DEPTH as u16 + 1 {
            let tx = spend_utxo(&kp, &key, 49 - depth as u64, kp.public_key.bytes.clone());
            let res = pool.accept(&tx, &st);
            if depth == MAX_CHAIN_DEPTH as u16 + 1 {
                assert!(matches!(res, Err(MempoolError::TooDeep)));
            } else {
                res.expect("within depth cap");
            }
            key = (hex::encode(tx.sighash()), 0);
        }
        assert_eq!(pool.len(), MAX_CHAIN_DEPTH as usize + 1);
    }

    #[test]
    fn conflicting_mined_tx_cascade_evicts_children() {
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let to = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let (mut st, _) = one_block(&kp);
        let key = st.utxos.keys().next().unwrap().clone();
        let parent = spend_utxo(&kp, &key, 45, to.public_key.bytes.clone());
        let child = spend_utxo(
            &to,
            &(hex::encode(parent.sighash()), 0),
            30,
            kp.public_key.bytes.clone(),
        );
        let mut pool = Mempool::new();
        pool.accept(&parent, &st).unwrap();
        pool.accept(&child, &st).unwrap();

        // A conflicting spend of the same coinbase UTXO wins the race into a
        // block; the pooled parent AND its child must both be evicted.
        let winner = spend_utxo(&kp, &key, 40, kp.public_key.bytes.clone());
        let blk = crate::chain::Block {
            height: st.tip_height + 1,
            prev_hash: st.tip_hash.clone(),
            timestamp: 1_700_000_100,
            transactions: vec![
                crate::chain::coinbase(kp.public_key.bytes.clone(), REWARD, 2),
                winner.clone(),
            ],
            utxo_root: String::new(),

            nonce: 0,
        };
        let mined = crate::chain::mine_block(blk, D, 2_000_000).expect("mine");
        st.apply_block(&mined, REWARD).unwrap();
        pool.remove_mined_txs(&mined);
        assert!(pool.is_empty(), "parent and child both evicted");
        assert!(pool.spent.is_empty());
        assert!(pool.created.is_empty());
        assert!(pool.children.is_empty());
    }

    #[test]
    fn full_pool_eviction_never_drops_an_ancestor_of_the_new_tx() {
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let to = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let (st, _) = one_block(&kp);
        let key = st.utxos.keys().next().unwrap().clone();
        let parent = spend_utxo(&kp, &key, 45, to.public_key.bytes.clone());
        let child = spend_utxo(
            &to,
            &(hex::encode(parent.sighash()), 0),
            30,
            kp.public_key.bytes.clone(),
        );
        let grandchild = spend_utxo(
            &kp,
            &(hex::encode(child.sighash()), 0),
            20,
            to.public_key.bytes.clone(),
        );
        let mut pool = Mempool::new();
        pool.accept(&parent, &st).unwrap();
        pool.accept(&child, &st).unwrap();
        assert_eq!(pool.order[0], hex::encode(parent.sighash()));
        assert_eq!(pool.order[1], hex::encode(child.sighash()));

        // Fill to MAX_POOL with inert entries behind the real ancestor chain.
        // Their fake input is not in the UTXO set, so block_package never
        // selects them.
        let dummy = Transaction {
            version: 1,
            inputs: vec![TxIn {
                prev_txid: [9u8; 32],
                vout: 0,
                signature: vec![],
            }],
            outputs: vec![],
            locktime: 0,
        };
        while pool.txs.len() < MAX_POOL {
            let id = format!("dummy{:04}", pool.txs.len());
            pool.txs.insert(id.clone(), dummy.clone());
            pool.fees.insert(id.clone(), 0);
            pool.depth.insert(id.clone(), 0);
            pool.order.push(id);
        }
        let victim = pool.order[2].clone();
        assert!(victim.starts_with("dummy"));
        pool.accept(&grandchild, &st)
            .expect("full pool admits after evicting a non-ancestor");
        assert_eq!(pool.len(), MAX_POOL);
        let p = hex::encode(parent.sighash());
        let c = hex::encode(child.sighash());
        let g = hex::encode(grandchild.sighash());
        assert!(pool.txs.contains_key(&p), "parent survives eviction");
        assert!(pool.txs.contains_key(&c), "child survives eviction");
        assert!(pool.txs.contains_key(&g), "grandchild admitted");
        assert!(
            !pool.txs.contains_key(&victim),
            "oldest non-ancestor evicted"
        );
        // The packaged block sees parent, child, grandchild in order.
        let body = pool.block_package(&st, &kp.public_key.bytes, REWARD);
        assert_eq!(body.len(), 4);
        assert_eq!(body[1].sighash(), parent.sighash());
        assert_eq!(body[2].sighash(), child.sighash());
        assert_eq!(body[3].sighash(), grandchild.sighash());
    }

    #[test]
    fn min_relay_feerate_rejects_underpriced_txs() {
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let to = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let (st, _) = one_block(&kp);
        let key = st.utxos.keys().next().unwrap().clone();
        let zero_fee = spend_utxo(&kp, &key, 50, to.public_key.bytes.clone());
        let one_fee = spend_utxo(&kp, &key, 49, to.public_key.bytes.clone());
        let w = tx_weight(&one_fee);
        let rate_one = Mempool::feerate(1, w);

        // Floor above 1 sat's feerate rejects both txs.
        let mut pool = Mempool::new();
        pool.set_min_feerate(rate_one + 1);
        assert!(matches!(
            pool.accept(&one_fee, &st),
            Err(MempoolError::InsufficientFee)
        ));
        assert!(pool.is_empty());

        // Floor at exactly 1 sat's feerate rejects fee 0 and accepts fee 1.
        let mut pool = Mempool::new();
        pool.set_min_feerate(rate_one);
        assert!(matches!(
            pool.accept(&zero_fee, &st),
            Err(MempoolError::InsufficientFee)
        ));
        pool.accept(&one_fee, &st).expect("fee 1 meets the floor");
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn rbf_replaces_conflicting_package_only_with_strictly_higher_fee() {
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let to = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let (st, _) = one_block(&kp);
        let key = st.utxos.keys().next().unwrap().clone();
        let mut pool = Mempool::new();

        let parent = spend_utxo(&kp, &key, 49, to.public_key.bytes.clone()); // fee 1
        let child = spend_utxo(
            &to,
            &(hex::encode(parent.sighash()), 0),
            34,
            kp.public_key.bytes.clone(),
        ); // fee 15
        pool.accept(&parent, &st).expect("parent");
        pool.accept(&child, &st).expect("child");
        assert_eq!(pool.len(), 2);

        // Fee 10 does not exceed the evicted package fee (1 + 15 = 16).
        let too_low = spend_utxo(&kp, &key, 40, to.public_key.bytes.clone());
        assert!(matches!(
            pool.accept(&too_low, &st),
            Err(MempoolError::Conflicting)
        ));
        assert_eq!(pool.len(), 2);

        // Fee 20 > 16 replaces the parent and cascades to the child.
        let replacement = spend_utxo(&kp, &key, 30, kp.public_key.bytes.clone());
        pool.accept(&replacement, &st)
            .expect("strictly higher fee replaces");
        let rid = hex::encode(replacement.sighash());
        assert_eq!(pool.len(), 1);
        assert!(pool.txs.contains_key(&rid));
        assert!(!pool.txs.contains_key(&hex::encode(parent.sighash())));
        assert!(!pool.txs.contains_key(&hex::encode(child.sighash())));
        assert!(pool.spent.values().all(|v| v == &rid));
        assert_eq!(pool.fee_of(&replacement), 20);
    }

    #[test]
    fn full_pool_evicts_lowest_feerate_not_oldest_and_rejects_lowball() {
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let to = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let (st, _) = one_block(&kp);
        let key = st.utxos.keys().next().unwrap().clone();
        let incoming = spend_utxo(&kp, &key, 40, to.public_key.bytes.clone()); // fee 10
        assert!(incoming.inputs[0].signature.len() == 2420);

        // Realistic 3800 WU dummy shape, inserted manually with chosen fees.
        let dummy = Transaction {
            version: 1,
            inputs: vec![TxIn {
                prev_txid: [9u8; 32],
                vout: 0,
                signature: vec![0u8; 2420],
            }],
            outputs: vec![TxOut {
                value: 1,
                pubkey: vec![0xAB; 1312],
            }],
            locktime: 0,
        };
        let fill = |pool: &mut Mempool, cheap_fee: Option<u64>| {
            for i in 0..MAX_POOL {
                let id = format!("dummy{i:04}");
                pool.txs.insert(id.clone(), dummy.clone());
                // Oldest entry always pays well; index 1 is the cheap one
                // when enabled, so FIFO would evict the oldest while feerate
                // eviction must pick index 1.
                let fee = match cheap_fee {
                    Some(f) if i == 1 => f,
                    Some(_) if i == 0 => 100_000,
                    Some(_) => 50_000,
                    None => 50_000,
                };
                pool.fees.insert(id.clone(), fee);
                pool.depth.insert(id.clone(), 0);
                pool.order.push(id);
            }
        };

        // 1) Lowball incoming (fee 0) cannot displace any paying pool entry.
        let lowball = spend_utxo(&kp, &key, 50, to.public_key.bytes.clone());
        let mut pool = Mempool::new();
        fill(&mut pool, None);
        assert!(matches!(
            pool.accept(&lowball, &st),
            Err(MempoolError::Full)
        ));
        assert_eq!(pool.len(), MAX_POOL);
        assert!(!pool.txs.contains_key(&hex::encode(lowball.sighash())));

        // 2) Incoming fee 10 / 3800 WU beats the 1 sat dummy, so that dummy
        // is evicted — not the oldest high-fee entry.
        let mut pool = Mempool::new();
        fill(&mut pool, Some(1));
        let oldest = pool.order[0].clone();
        let cheap = pool.order[1].clone();
        assert!(pool.fees[&cheap] == 1 && pool.fees[&oldest] == 100_000);
        pool.accept(&incoming, &st)
            .expect("incoming outbids the cheap entry");
        assert_eq!(pool.len(), MAX_POOL);
        assert!(
            pool.txs.contains_key(&oldest),
            "oldest high-fee entry stays"
        );
        assert!(!pool.txs.contains_key(&cheap), "lowest feerate evicted");
        assert!(pool.txs.contains_key(&hex::encode(incoming.sighash())));
    }

    #[test]
    fn block_package_cpfp_picks_ancestor_package_by_combined_feerate() {
        use crate::chain::block_weight;
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let to = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let mut st = ChainState::test_new(D);
        for h in 1..=2 {
            let blk = crate::chain::Block {
                height: h,
                prev_hash: st.tip_hash.clone(),
                timestamp: 1_700_000_000 + h,
                transactions: vec![crate::chain::coinbase(
                    kp.public_key.bytes.clone(),
                    REWARD,
                    h,
                )],
                utxo_root: String::new(),

                nonce: 0,
            };
            let mined = crate::chain::mine_block(blk, D, 2_000_000).unwrap();
            st.apply_block(&mined, REWARD).unwrap();
        }
        let mut keys: Vec<(String, u32)> = st.utxos.keys().cloned().collect();
        keys.sort();
        // Parent fee 1, child fee 40: package feerate (41 / 7600) beats the
        // competing standalone tx (10 / 3800) even though the parent alone
        // loses to it.
        let parent = spend_utxo(&kp, &keys[0], 49, to.public_key.bytes.clone());
        let child = spend_utxo(
            &to,
            &(hex::encode(parent.sighash()), 0),
            9,
            kp.public_key.bytes.clone(),
        );
        let competitor = spend_utxo(&kp, &keys[1], 40, to.public_key.bytes.clone());
        let mut pool = Mempool::new();
        pool.accept(&parent, &st).unwrap();
        pool.accept(&child, &st).unwrap();
        pool.accept(&competitor, &st).unwrap();

        let body = pool.block_package(&st, &kp.public_key.bytes, REWARD);
        assert_eq!(body.len(), 4);
        assert_eq!(body[1].sighash(), parent.sighash(), "package parent first");
        assert_eq!(body[2].sighash(), child.sighash());
        assert_eq!(body[3].sighash(), competitor.sighash());
        assert_eq!(body[0].outputs[0].value, REWARD + 1 + 40 + 10);

        let blk = crate::chain::Block {
            height: st.tip_height + 1,
            prev_hash: st.tip_hash.clone(),
            timestamp: 1_700_001_000,
            transactions: body,
            utxo_root: String::new(),

            nonce: 0,
        };
        assert!(block_weight(&blk) <= crate::chain::MAX_BLOCK_WEIGHT);
        let mined = crate::chain::mine_block(blk, D, 2_000_000).expect("mine");
        st.apply_block(&mined, REWARD)
            .expect("CPFP-assembled block is consensus-valid");
    }

    #[test]
    fn block_package_skips_oversized_package_and_fills_with_smaller_tx() {
        use crate::chain::{tx_weight, MAX_BLOCK_WEIGHT};
        use pqbit_core::{Transaction, TxIn, TxOut};
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let pk = kp.public_key.bytes.clone();
        let mut chain = ChainState::test_new(4);
        let make_fat = |prev: [u8; 32], pk: &[u8]| Transaction {
            version: 1,
            inputs: vec![TxIn {
                prev_txid: prev,
                vout: 0,
                signature: vec![0u8; 2420],
            }],
            outputs: (0..40)
                .map(|_| TxOut {
                    value: 1,
                    pubkey: pk.to_vec(),
                })
                .collect(),
            locktime: 0,
        };
        let mut pool = Mempool::new();
        let add = |pool: &mut Mempool, tx: Transaction, fee: u64| -> String {
            let id = hex::encode(tx.sighash());
            pool.order.push(id.clone());
            pool.fees.insert(id.clone(), fee);
            pool.txs.insert(id.clone(), tx);
            id
        };
        // 17 fat fillers (55,436 WU each, 400k fee) leave ~56k of block budget.
        for i in 0..17u8 {
            let prev = [i; 32];
            chain
                .utxos
                .insert((hex::encode(prev), 0), (1_000_000, pk.clone()));
            let tx = make_fat(prev, &pk);
            add(&mut pool, tx, 400_000);
        }
        // A 9-tx CPFP chain: root fee 0, each child fee 40k. The deepest
        // package has the highest feerate but is far too big for the remaining
        // ~56k budget; the root alone is cheap (feerate 0). Chain depth is 8.
        let root_prev = [100u8; 32];
        chain
            .utxos
            .insert((hex::encode(root_prev), 0), (1_000_000, pk.clone()));
        let root = make_fat(root_prev, &pk);
        let mut parent_sighash = root.sighash();
        let mut parent_id = add(&mut pool, root, 0);
        for _ in 0..8 {
            let child = make_fat(parent_sighash, &pk);
            pool.created
                .insert((parent_id.clone(), 0), parent_id.clone());
            parent_sighash = child.sighash();
            parent_id = add(&mut pool, child, 40_000);
        }
        // A small low-fee tx (3,800 WU, fee 100) does fit the remaining space.
        let small_prev = [101u8; 32];
        chain
            .utxos
            .insert((hex::encode(small_prev), 0), (1_000_000, pk.clone()));
        let small = Transaction {
            version: 1,
            inputs: vec![TxIn {
                prev_txid: small_prev,
                vout: 0,
                signature: vec![0u8; 2420],
            }],
            outputs: vec![TxOut {
                value: 1,
                pubkey: pk.clone(),
            }],
            locktime: 0,
        };
        let small_id = add(&mut pool, small, 100);

        let body = pool.block_package(&chain, &pk, REWARD);
        // Old greedy loop stopped at the first package that did not fit.
        assert!(
            body.iter().any(|tx| hex::encode(tx.sighash()) == small_id),
            "small tx must fill the remaining block space"
        );
        assert_eq!(body.len(), 19, "coinbase + 17 fillers + small tx");
        let weight = 8 + 8 + 8 + 4 + 4 + 64 + body.iter().map(tx_weight).sum::<usize>();
        assert!(weight <= MAX_BLOCK_WEIGHT);
        assert_eq!(body[0].outputs[0].value, REWARD + 17 * 400_000 + 100);
    }

    #[test]
    fn dropping_parent_cascades_to_descendants_and_cleans_indices() {
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let to = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let (st, _) = one_block(&kp);
        let key = st.utxos.keys().next().unwrap().clone();
        let parent = spend_utxo(&kp, &key, 45, to.public_key.bytes.clone());
        let child = spend_utxo(
            &to,
            &(hex::encode(parent.sighash()), 0),
            30,
            kp.public_key.bytes.clone(),
        );
        let mut pool = Mempool::new();
        pool.accept(&parent, &st).unwrap();
        pool.accept(&child, &st).unwrap();
        pool.drop_tx(&hex::encode(parent.sighash()));
        assert!(pool.is_empty());
        assert!(pool.spent.is_empty());
        assert!(pool.created.is_empty());
        assert!(pool.children.is_empty());
        assert!(pool.order.is_empty());
    }
}
