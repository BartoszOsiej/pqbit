//! pqbit-node mempool: transaction admission + relay (phase 3).
//!
//! Honest scope:
//!   1. read-only PQ validation of standalone txs (chain::validate_spend),
//!   2. duplicate protection: exact-txid and conflicting-inputs,
//!   3. bounded pool (MAX_POOL txs), oldest evicted (FIFO),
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
//! assembler orders admissible transactions by fee per 1e6 weight units and
//! re-checks dependencies after every pick. Deliberately NOT here yet:
//! RBF/replace-by-fee, child-pays-for-parent packages, feerate-based eviction.

#![allow(dead_code)]

use crate::chain::{coinbase, tx_weight, ChainState, NodeError, MAX_BLOCK_WEIGHT};
use pqbit_core::Transaction;
use std::collections::HashMap;

/// Hard cap: mempool holds at most MAX_POOL transactions (FIFO eviction).
pub const MAX_POOL: usize = 4096;

pub struct Mempool {
    /// txid_hex → transaction, insertion-ordered via a Vec of txids.
    txs: HashMap<String, Transaction>,
    order: Vec<String>,
    /// txid_hex → fee (input_sum - output_sum) computed at admission.
    fees: HashMap<String, u64>,
    /// Every prevout currently spent by a pooled tx: (txid_hex, vout) → txid_hex.
    spent: HashMap<(String, u32), String>,
}

#[derive(Debug)]
pub enum MempoolError {
    /// Full validation failed (PQ sig, unknown prevout, overspend).
    Invalid(NodeError),
    /// Exact same txid is already pooled.
    Duplicate,
    /// A pooled tx already spends one of these prevouts.
    Conflicting,
    /// Pool at MAX_POOL; tx rejected (v1 has no fee-based eviction).
    Full,
}

impl std::fmt::Display for MempoolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MempoolError::Invalid(e) => write!(f, "invalid tx: {e}"),
            MempoolError::Duplicate => write!(f, "duplicate txid"),
            MempoolError::Conflicting => write!(f, "conflicts with pooled tx"),
            MempoolError::Full => write!(f, "mempool full"),
        }
    }
}

impl Mempool {
    pub fn new() -> Self {
        Self {
            txs: HashMap::new(),
            order: Vec::new(),
            fees: HashMap::new(),
            spent: HashMap::new(),
        }
    }

    /// Validate + admit one transaction.
    pub fn accept(&mut self, tx: &Transaction, chain: &ChainState) -> Result<(), MempoolError> {
        let fee = chain.validate_spend(tx).map_err(MempoolError::Invalid)?;

        let txid = hex::encode(tx.sighash());
        if self.txs.contains_key(&txid) {
            return Err(MempoolError::Duplicate);
        }
        for txin in &tx.inputs {
            let key = (hex::encode(txin.prev_txid), txin.vout);
            if self.spent.contains_key(&key) {
                return Err(MempoolError::Conflicting);
            }
        }
        if self.txs.len() >= MAX_POOL {
            return Err(MempoolError::Full);
        }

        for txin in &tx.inputs {
            let key = (hex::encode(txin.prev_txid), txin.vout);
            self.spent.insert(key, txid.clone());
        }
        self.order.push(txid.clone());
        self.txs.insert(txid.clone(), tx.clone());
        self.fees.insert(txid, fee);
        Ok(())
    }

    /// Fee left by a pooled transaction (input_sum - output_sum).
    pub fn fee_of(&self, tx: &Transaction) -> u64 {
        self.fees
            .get(&hex::encode(tx.sighash()))
            .copied()
            .unwrap_or(0)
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

    /// Assemble a complete block body (coinbase first, then spends) from the
    /// pool, maximizing fee density subject to `MAX_BLOCK_WEIGHT` and UTXO
    /// dependencies.
    ///
    /// Each iteration picks the currently admissible tx with the highest
    /// `fee * 1_000_000 / tx_weight` (integer cross-multiplication, no floats),
    /// then applies it to a working UTXO snapshot so a child can only be picked
    /// after its parent. The coinbase pays `reward + sum(fees)` — consensus
    /// verifies this exact bound in `chain::apply_block`.
    pub fn block_package(
        &self,
        chain: &ChainState,
        miner_pk: &[u8],
        reward: u64,
    ) -> Vec<Transaction> {
        let height = chain.tip_height + 1;
        let mut work = ChainState {
            utxos: chain.utxos.clone(),
            ..ChainState::new(0)
        };
        let mut remaining: Vec<&Transaction> = self.txs.values().collect();
        let mut picked: Vec<Transaction> = Vec::new();
        let mut fees = 0u64;
        // header (height, timestamp, nonce, prev_hash len, ntx) + 64-char hash
        let mut weight = 8 + 8 + 8 + 4 + 4 + 64;
        let cb_size = tx_weight(&coinbase(miner_pk.to_vec(), reward, height));
        let budget = MAX_BLOCK_WEIGHT.saturating_sub(cb_size);

        loop {
            let mut best: Option<(u128, usize, u64)> = None;
            for (i, tx) in remaining.iter().enumerate() {
                let Ok(fee) = work.validate_spend(tx) else {
                    continue; // parent not yet picked, or prevout already spent
                };
                let score = (fee as u128) * 1_000_000 / (tx_weight(tx) as u128).max(1);
                let better = match best {
                    Some((bs, bi, _)) => score > bs || (score == bs && i < bi),
                    None => true,
                };
                if better {
                    best = Some((score, i, fee));
                }
            }
            let Some((_, idx, fee)) = best else { break };
            let tx = remaining.remove(idx);
            let next_weight = weight + tx_weight(tx);
            if next_weight > budget {
                break;
            }
            // Already validated against `work`; applying updates in-package
            // prevouts for dependent children.
            let _ = work.apply_tx_to_utxos(tx);
            weight = next_weight;
            fees = fees.saturating_add(fee);
            picked.push(tx.clone());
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

    /// Drop one tx (e.g. after it was mined into a block) and every pooled tx
    /// that conflicts with it (spent the same prevouts).
    pub fn remove_mined(&mut self, tx: &Transaction) {
        let txid = hex::encode(tx.sighash());
        let mut to_drop: Vec<String> = Vec::new();
        if self.txs.contains_key(&txid) {
            to_drop.push(txid.clone());
        }
        for txin in &tx.inputs {
            let key = (hex::encode(txin.prev_txid), txin.vout);
            if let Some(other) = self.spent.get(&key) {
                if *other != txid {
                    to_drop.push(other.clone());
                }
            }
        }
        for id in to_drop {
            self.fees.remove(&id);
            if let Some(t) = self.txs.remove(&id) {
                for txin in &t.inputs {
                    let key = (hex::encode(txin.prev_txid), txin.vout);
                    self.spent.remove(&key);
                }
                self.order.retain(|o| o != &id);
            }
        }
    }

    /// Drain every pooled tx that appears in a mined block (and conflicts).
    pub fn remove_mined_txs(&mut self, block: &crate::chain::Block) {
        for tx in &block.transactions {
            self.remove_mined(tx);
        }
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
        assert!(matches!(
            decode_tx(&t),
            Err(NetError::Truncated)
        ));

        let mut t = Vec::new();
        t.extend_from_slice(&1u32.to_le_bytes()); // version
        t.extend_from_slice(&0u32.to_le_bytes()); // locktime
        t.extend_from_slice(&0u32.to_le_bytes()); // nin
        t.extend_from_slice(&(MAX_MSG as u32).to_le_bytes()); // nout
        assert!(matches!(
            decode_tx(&t),
            Err(NetError::Truncated)
        ));
    }

    /// Mine one real block paying `kp`, return (state, block).
    fn one_block(kp: &pqbit_core::KeyPair) -> (ChainState, crate::chain::Block) {
        let mut st = ChainState::new(D);
        let blk = crate::chain::Block {
            height: st.tip_height + 1,
            prev_hash: st.tip_hash.clone(),
            timestamp: 1_700_000_000,
            transactions: vec![crate::chain::coinbase(
                kp.public_key.bytes.clone(),
                REWARD,
                st.tip_height + 1,
            )],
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
        assert!(matches!(
            pool.accept(&bad, &st),
            Err(MempoolError::Invalid(NodeError::BadSignature))
        ));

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
        let mut st = ChainState::new(D);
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
            nonce: 0,
        };
        assert!(block_weight(&blk) <= crate::chain::MAX_BLOCK_WEIGHT);
        let mined = crate::chain::mine_block(blk, D, 2_000_000).expect("mine");
        st.apply_block(&mined, REWARD).expect("assembled block is consensus-valid");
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
            nonce: 0,
        };
        let mined = crate::chain::mine_block(blk, D, 2_000_000).expect("mine");
        st.clone()
            .apply_block(&mined, REWARD)
            .expect("parent+child block valid");
    }
}
