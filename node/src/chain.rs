//! pqbit-node chain: blocks, PoW, UTXO set with post-quantum validation.
//!
//! Testnet-grade primitives (wagons, no networking yet): SHA-256d PoW with
//! difficulty expressed as leading zero bits, UTXO accounting with ML-DSA-44
//! spend authorization via pqbit-core. Phase-2 skeleton a real p2p node grows from.

use pqbit_core::{algo_for_pubkey, verify_pq, Transaction, TxIn, TxOut, NETWORK_ID_MAINNET};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

/// A block in the pqbit testnet chain.
#[derive(Debug, Clone)]
pub struct Block {
    /// Height (genesis = 0).
    pub height: u64,
    /// Hash of the previous block (hex-encoded, "" for genesis).
    pub prev_hash: String,
    /// UNIX timestamp of block creation.
    pub timestamp: u64,
    /// Transactions included in this block (coinbase first).
    pub transactions: Vec<Transaction>,
    /// PoW nonce.
    pub nonce: u64,
    /// Commitment to the UTXO set resulting from applying this block (hex).
    /// Empty on legacy/test blocks; enforced when non-empty.
    pub utxo_root: String,
}

impl Block {
    /// Canonical block header serialization for hashing/mining.
    pub fn header_preimage(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(96);
        buf.extend_from_slice(&self.height.to_le_bytes());
        buf.extend_from_slice(self.prev_hash.as_bytes());
        buf.extend_from_slice(&self.timestamp.to_le_bytes());
        buf.extend_from_slice(&self.nonce.to_le_bytes());
        buf.extend_from_slice(self.utxo_root.as_bytes());
        for tx in &self.transactions {
            // Commit the full transaction including signature bytes; using
            // `sighash()` alone left 2,420 B (ML-DSA) / 7,856 B (SLH-DSA)
            // signatures uncommitted in the block hash and PoW preimage, so
            // distinct blocks collided on the same hash and a relay could swap
            // witness bytes without breaking PoW.
            buf.extend_from_slice(&tx.tx_commitment());
        }
        buf
    }

    /// PoW digest: SHA-256d of the header (the same bytes `hash()` encodes).
    fn pow_digest(&self) -> [u8; 32] {
        let h1 = Sha256::digest(self.header_preimage());
        let h2 = Sha256::digest(h1);
        let mut out = [0u8; 32];
        out.copy_from_slice(&h2);
        out
    }

    /// Block hash: SHA-256d of the header (hex).
    pub fn hash(&self) -> String {
        hex::encode(self.pow_digest())
    }

    /// Does this block satisfy `difficulty` leading zero bits of its
    /// SHA-256d block hash?
    pub fn meets_target(&self, difficulty: u32) -> bool {
        leading_zero_bits(&self.pow_digest()) >= difficulty as usize
    }
}

/// Count leading zero bits of a digest (PoW measure).
pub fn leading_zero_bits(d: &[u8]) -> usize {
    let mut z = 0usize;
    for &b in d {
        if b == 0 {
            z += 8;
        } else {
            z += b.leading_zeros() as usize;
            break;
        }
    }
    z
}

/// Coinbase transaction: mints `reward` sats to `pubkey` (PQ verifying key).
///
/// The block height is committed inside `prev_txid[0..8]` (LE) — the sighash
/// preimage commits prevouts but not signatures, so the height MUST live in a
/// committed field or every coinbase would collide on the same txid.
pub fn coinbase(pubkey: Vec<u8>, reward: u64, height: u64) -> Transaction {
    let mut prev = [0u8; 32];
    prev[0..8].copy_from_slice(&height.to_le_bytes());
    Transaction {
        version: 1,
        inputs: vec![TxIn {
            prev_txid: prev,
            vout: u32::MAX,
            signature: Vec::new(),
        }],
        outputs: vec![TxOut {
            value: reward,
            pubkey,
        }],
        locktime: 0,
    }
}

/// Supply cap and emission schedule (CHAIN_PARAMS.md §3).
pub const MAX_SUPPLY: u64 = 21_000_000 * 100_000_000;
pub const INITIAL_SUBSIDY: u64 = 50 * 100_000_000;
pub const HALVING_INTERVAL: u64 = 210_000;
/// Testnet v2 genesis timestamp (2026-01-01 00:00:00 UTC).
pub const TESTNET_GENESIS_TIMESTAMP: u64 = 1_767_225_600;
/// Mainnet genesis timestamp (2027-01-01 00:00:00 UTC, per CHAIN_PARAMS.md).
pub const MAINNET_GENESIS_TIMESTAMP: u64 = 1_798_761_600;

/// Consensus block subsidy: 0 at genesis, 50 pqc from height 2, halving every
/// 210,000 blocks.
pub fn block_subsidy(height: u64) -> u64 {
    if height <= 1 {
        return 0;
    }
    let halvings = (height - 2) / HALVING_INTERVAL;
    if halvings >= 64 {
        0
    } else {
        INITIAL_SUBSIDY >> halvings
    }
}

/// Frozen hash of the testnet v2 genesis block.
#[allow(dead_code)]
pub const TESTNET_GENESIS_HASH: &str =
    "0000232c6b13eb2af0395e41b365e8ec41fe8ef5ef7788d5942eb227708fda12";

/// Frozen hashes and nonces of the genesis blocks (CHAIN_PARAMS.md v1.0).
pub const MAINNET_GENESIS_HASH: &str =
    "000000ec315809adce1fe3e1d3fe19da6a217e0bf9e09a4aacc25aa3734fa2d6";
pub const MAINNET_GENESIS_NONCE: u64 = 18_057_015;
pub const TESTNET_GENESIS_NONCE: u64 = 26_350;

/// Fixed genesis public key for the public testnet (the repository dev key).
pub const TESTNET_GENESIS_PUBKEY_HEX: &str = include_str!("../../pqbit.pk");

/// Founder public key for mainnet. The matching secret key was generated
/// offline and is NOT in this repository (keys/*.sk is gitignored).
pub const MAINNET_GENESIS_PUBKEY_HEX: &str = "a1ece35191b9e1bea1f03f0925bd9b8ca80365e4101e4a53faefb7afff57a852d55fc62d1fbeebd1e9a5e92ecff9b070c2b35b5765e60e49177b3743f5366eca9b8e2a55c5ac82225be2030dab22b8d9a52124954ba224de7c111b5703d95437d635aa181c305d78b1b35ae95209c36feda7926f5bdca480cd0b874c8b63dceae02d3039ebc162faa2c35eb1a1014c7b313a0dd0cee65588cab845afe4426dfdb35051cfa5b7da4464ffc1af4499f1a620239109708b9d40671a653391162a325a15c7aee77082c29dad9e1d2dd9f38f38c8e66c64a393665f5fc69624d00ce593817873e5a18fad02ab12c4badf1625fc94302cde76bcef7b4fd087670842ab22b903165c11d1db88ed43986f9064c7daea2bf19ee22117216ee989407cdd1a2e94c2b491a9b0d12aa0a85169dbde5a7785318ac5b7aec975c1460034602032c434170ee3675e999f91373b151604f575f9bda128f8fbb4dc0d3e563f4656dcccac3eb7592644be44f00b653129d1deb8be8f599dc52b7c7b13e1dcff1a4fdcc213bbd28aa8f10ad0bbecacbef63a25515e29fff7de3f9da915bb6609f4316884213b576e9b6939a26b7326b14e61cacf0d0d501baa61ae69585b39fd9c63aaf9bcdf5e6d1557321f51b330f9a14f08caedcaa8ec527711d32fa295246d4cd1def5bbb2648fdd610edd1e7d7026bf87badb49e8180b611065be1624c02d0ed869a9318d2a8b4e9fdf12fc128eefde4892bef22048b874fc816f1207cb892b709342b93d0ef6a921e9c0f8356bc4170c2417d354482651f058798ef1e6148cffccdc16acd8eb07f02d628f9a73844b7065987796acb7f5caa62c9598d7751277dcff3716b9d9078cb5689e1e2830ea04b8fe8b60210e637f3dcb52bc689a3f3faf1bde317cb447d671624564740d125d0e2a74d1439ccdbb5acfcbcf47c4a59c0e97bcab179a628d30e8d8d6eb0e79662e6d1edce7815498a327d1bc19d00c1be9c37557b5f639884bf9f58ff6cfa6b10b4c116a2d5fa0d947b3c4dee2619a1bc8361c42b1d661ec0cde2fd8b8e4943084c3fc4af38c6e7d1cd7455a0ccb34369210ac9cc9e63ea7c8190773ed1bb1325639ad36ec170d1025bee6ae4cfef28737754835e6bf3bd16f72318802bb4cbdf48c836564e2c97f228e1cfebb9032b53eaaf8b0dbbe0fcd1e2c039fae8dc9fa31c6c25e6450fd1d71e4b613c3ec518e306a8b79516fbe39bb73ba0bdf47c2898acfbd05a11b38270b00ae99c00d9841ad8eed5850d18bc3448ed712cfbe0ee76206ec4ac969c04c18a319edaf2cf3571587fdae0279cf727f037f92771bf378402b1bb6c9f61b9211abc6e463a84dc5326d2f8687181e254f78f20040f58f776e6bb09684b1cddea34c1f478289fe97a7def4b3950c030e895e616933a38143d7a39ddf4b2cb9c37363c374ff083a95e6b612be9505460ed9a8a1835695a16e0863cb38e3365378964f31513b162ee20acfa45cb88d711755778a1ec7857e436306a3c20f9e0bc909309d19608f7c08cddb52bed28848908fffe338c5409a4e62d020706e2c217467278beca4b356a778ed4de8b389ad26f8da48fe754cbf14166839bc517864b7a339f4b1077ce00803eeb6e4afaa00046524e81c934491bdb4af8232a0845211c6e114f7c778bf5a84ee6c83362290660f4bd9a0de3b2c8e36b121debb9aaa94c10ba92446272e0f5d51396e5a8a995e6b5829e30d4aeb179f007c113361b48591467b90ba003b676fe3f346589c3df3576f660efd5d3e25be8ab93bf46d6def884505cbd22860776c11acb44383ac02d0e00df3f012ec1eb969f92851af706cbacbe90c4881c6ce";

/// Genesis timestamp for a network.
pub const fn genesis_timestamp(network: Network) -> u64 {
    match network {
        Network::Mainnet => MAINNET_GENESIS_TIMESTAMP,
        Network::Testnet => TESTNET_GENESIS_TIMESTAMP,
    }
}

/// Deterministic genesis block (height 1, zero subsidy, fixed timestamp).
/// Nonce and hash are frozen constants; PoW is checked by tests and peers.
pub fn genesis_block(network: Network) -> Block {
    let (raw, nonce) = match network {
        Network::Mainnet => (MAINNET_GENESIS_PUBKEY_HEX, MAINNET_GENESIS_NONCE),
        Network::Testnet => (TESTNET_GENESIS_PUBKEY_HEX, TESTNET_GENESIS_NONCE),
    };
    let pk = hex::decode(raw.trim()).expect("genesis pubkey hex");
    let mut blk = Block {
        height: 1,
        prev_hash: String::new(),
        timestamp: genesis_timestamp(network),
        transactions: vec![coinbase(pk, 0, 1)],
        utxo_root: String::new(),
        nonce,
    };
    let mut probe = ChainState::new_with_network(network.id(), 0);
    probe.apply_block(&blk, 0).expect("genesis pre-state valid");
    blk.utxo_root = probe.utxo_root();
    blk
}

/// Maximum tolerated block timestamp ahead of local wall clock (seconds).
/// Bounds how far a miner can push timestamps into the future.
pub const MAX_FUTURE_SKEW_SECS: u64 = 2 * 3600;
/// Median-time-past window (number of previous canonical block timestamps).
pub const MTP_WINDOW: usize = 11;

/// Is `tx` the unique canonical coinbase for `height`? The height lives in
/// `prev_txid[0..8]` (LE), the remaining 24 bytes are zero, and the dummy
/// input has `vout = u32::MAX` and an empty signature. Enforcing this prevents
/// cross-height coinbase txid collisions and free 24-byte miner data fields.
pub fn is_canonical_coinbase(tx: &Transaction, height: u64) -> bool {
    tx.version == 1
        && tx.locktime == 0
        && tx.inputs.len() == 1
        && tx.outputs.len() == 1
        && tx.inputs[0].vout == u32::MAX
        && tx.inputs[0].signature.is_empty()
        && tx.inputs[0].prev_txid[0..8] == height.to_le_bytes()
        && tx.inputs[0].prev_txid[8..] == [0u8; 24]
}

/// ML-DSA-44 verifying key size in bytes (FIPS 204). Outputs must commit a
/// well-formed PQ key or the funds would be permanently unspendable.
#[allow(unused_imports)]
pub use pqbit_core::ML_DSA_44_PK_BYTES;
/// ML-DSA-44 signature size in bytes (FIPS 204) — 37.8x a 64-byte Schnorr sig.
#[allow(unused_imports)]
pub use pqbit_core::ML_DSA_44_SIG_BYTES;
/// SLH-DSA-SHA2-128s verifying key size in bytes (FIPS 205).
#[allow(unused_imports)]
pub use pqbit_core::SLH_DSA_SHA2_128S_PK_BYTES;
/// Schnorr / ECDSA signature size for comparison (not supported by pqbit).
#[allow(dead_code)]
pub const LEGACY_SIG_BYTES: usize = 64;

/// PQ weight unit = one encoded wire byte (DRAFT v0.1, open question #2 in
/// GENESIS.md). Unlike Bitcoin's 4x non-witness discount, pqbit has no legacy
/// witness discount: a 2420-byte ML-DSA signature costs its full 2420 units.
/// 1,000,000 units keeps an encoded block far below the 4 MiB wire frame while
/// bounding per-block PQ verification CPU.
pub const MAX_BLOCK_WEIGHT: usize = 1_000_000;
/// Per-transaction weight cap (bounds ML-DSA verification work per tx).
pub const MAX_TX_WEIGHT: usize = 64_000;

/// Consensus network. Identifiers and magic are frozen in CHAIN_PARAMS.md.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    Mainnet,
    Testnet,
}

#[allow(dead_code)]
impl Network {
    pub const fn id(self) -> u32 {
        match self {
            Network::Mainnet => 1,
            Network::Testnet => 2,
        }
    }

    pub const fn magic(self) -> u32 {
        match self {
            Network::Mainnet => 0x5051_4254,
            Network::Testnet => 0x5051_5454,
        }
    }

    pub const fn default_port(self) -> u16 {
        match self {
            Network::Mainnet => 18444,
            Network::Testnet => 18445,
        }
    }

    pub const fn initial_difficulty(self) -> u32 {
        match self {
            Network::Mainnet => 24,
            Network::Testnet => 16,
        }
    }

    pub const fn address_prefix(self) -> &'static str {
        "pq1"
    }

    /// Frozen genesis hash published in CHAIN_PARAMS.md.
    pub const fn genesis_hash(self) -> &'static str {
        match self {
            Network::Mainnet => MAINNET_GENESIS_HASH,
            Network::Testnet => TESTNET_GENESIS_HASH,
        }
    }
}

/// Coinbase outputs become spendable after this many blocks.
pub const COINBASE_MATURITY: u64 = 100;

/// Target block interval: 5 minutes (300 seconds).
pub const TARGET_BLOCK_SECS: u64 = 5 * 60;
/// Difficulty retarget window in blocks: 144 blocks (12 hours at 5 min).
pub const RETARGET_INTERVAL: u64 = 144;
/// Difficulty bounds in leading zero bits.
pub const MIN_DIFFICULTY: u32 = 1;
pub const MAX_DIFFICULTY: u32 = 64;

/// Encoded wire size of one transaction (weight in bytes).
pub fn tx_weight(tx: &Transaction) -> usize {
    4 + 4 + 4 + 4 // version, locktime, nin, nout
        + tx
            .inputs
            .iter()
            .map(|i| 32 + 4 + 4 + i.signature.len())
            .sum::<usize>()
        + tx
            .outputs
            .iter()
            .map(|o| 8 + 4 + o.pubkey.len())
            .sum::<usize>()
}

/// Encoded wire size of one block (weight in bytes).
pub fn block_weight(b: &Block) -> usize {
    8 + 8 + 8 + 4 + 4 // height, timestamp, nonce, prev_hash len, ntx
        + b.prev_hash.len()
        + b.transactions.iter().map(tx_weight).sum::<usize>()
}

/// Errors the node can surface.
#[derive(Debug, PartialEq)]
pub enum NodeError {
    BadPrevHash,
    BadPoW,
    Overspend,
    BadSignature,
    DoubleSpend,
    UnknownUtxo,
    BadPubKey,
    TooHeavy,
    BadCoinbase,
    BadTimestamp,
    BadStateCommitment,
    ImmatureCoinbase,
}

impl std::fmt::Display for NodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            NodeError::BadPrevHash => "prev_hash does not chain",
            NodeError::BadPoW => "block does not meet PoW target",
            NodeError::Overspend => "outputs exceed inputs or value overflows u64",
            NodeError::BadSignature => "PQ signature invalid",
            NodeError::DoubleSpend => "UTXO spent twice or output collides",
            NodeError::UnknownUtxo => "input references unknown UTXO",
            NodeError::BadPubKey => {
                "output pubkey is not a supported PQ key (ML-DSA-44 or SLH-DSA-SHA2-128s)"
            }
            NodeError::TooHeavy => "tx or block exceeds PQ weight budget",
            NodeError::BadCoinbase => "coinbase is not canonical for this height",
            NodeError::BadTimestamp => {
                "block timestamp outside future skew / median-time-past bounds"
            }
            NodeError::BadStateCommitment => {
                "block UTXO commitment does not match the resulting UTXO set"
            }
            NodeError::ImmatureCoinbase => "coinbase output is not mature yet",
        };
        f.write_str(s)
    }
}
impl std::error::Error for NodeError {}

/// Deterministic Merkle commitment to a UTXO set.
///
/// Leaves are SHA-256 of the canonical entry bytes (txid, vout, value, pubkey)
/// for each UTXO, sorted by (txid, vout); the tree duplicates the last leaf
/// when a level has an odd count. An empty set commits to SHA-256("").
pub fn utxo_entry_bytes(txid: &str, vout: u32, value: u64, pk: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(32 + 4 + 8 + 4 + pk.len());
    if let Ok(bytes) = hex::decode(txid) {
        buf.extend_from_slice(&bytes);
    } else {
        buf.extend_from_slice(txid.as_bytes());
    }
    buf.extend_from_slice(&vout.to_le_bytes());
    buf.extend_from_slice(&value.to_le_bytes());
    buf.extend_from_slice(&(pk.len() as u32).to_le_bytes());
    buf.extend_from_slice(pk);
    buf
}

fn merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return Sha256::digest(b"").into();
    }
    let mut level: Vec<[u8; 32]> = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            let left = level[i];
            let right = if i + 1 < level.len() {
                level[i + 1]
            } else {
                level[i]
            };
            let mut buf = [0u8; 64];
            buf[..32].copy_from_slice(&left);
            buf[32..].copy_from_slice(&right);
            next.push(Sha256::digest(buf).into());
            i += 2;
        }
        level = next;
    }
    level[0]
}

fn utxo_root_of(utxos: &HashMap<UtxoKey, UtxoVal>, _supply: u64) -> String {
    let mut entries: Vec<(&str, u32, u64, &[u8])> = utxos
        .iter()
        .map(|((txid, vout), (value, pk))| (txid.as_str(), *vout, *value, pk.as_slice()))
        .collect();
    entries.sort_by(|a, b| a.0.cmp(b.0).then(a.1.cmp(&b.1)));
    let leaves: Vec<[u8; 32]> = entries
        .iter()
        .map(|(txid, vout, value, pk)| {
            Sha256::digest(utxo_entry_bytes(txid, *vout, *value, pk)).into()
        })
        .collect();
    hex::encode(merkle_root(&leaves))
}

/// Inclusion proof for one UTXO in the current state root.
#[derive(Debug, Clone)]
pub struct UtxoProof {
    pub txid: String,
    pub vout: u32,
    pub value: u64,
    pub pubkey: String,
    pub root: String,
    /// (sibling_hash_hex, sibling_is_on_the_right)
    pub path: Vec<(String, bool)>,
}

impl ChainState {
    pub fn utxo_proof(&self, txid: &str, vout: u32) -> Option<UtxoProof> {
        let mut entries: Vec<(&str, u32, u64, &[u8])> = self
            .utxos
            .iter()
            .map(|((t, v), (value, pk))| (t.as_str(), *v, *value, pk.as_slice()))
            .collect();
        entries.sort_by(|a, b| a.0.cmp(b.0).then(a.1.cmp(&b.1)));
        let index = entries
            .iter()
            .position(|(t, v, _, _)| *t == txid && *v == vout)?;
        let leaves: Vec<[u8; 32]> = entries
            .iter()
            .map(|(t, v, val, pk)| Sha256::digest(utxo_entry_bytes(t, *v, *val, pk)).into())
            .collect();
        let (value, pk) = self.utxos.get(&(txid.to_string(), vout)).cloned()?;
        let mut path = Vec::new();
        let mut level = leaves;
        let mut idx = index;
        while level.len() > 1 {
            let sibling_idx = if idx % 2 == 0 { idx + 1 } else { idx - 1 };
            let sibling_hash = if sibling_idx < level.len() {
                level[sibling_idx]
            } else {
                level[idx]
            };
            let sibling_on_right = idx % 2 == 0;
            path.push((hex::encode(sibling_hash), sibling_on_right));
            // build next level
            let mut next = Vec::with_capacity(level.len().div_ceil(2));
            let mut i = 0;
            while i < level.len() {
                let left = level[i];
                let right = if i + 1 < level.len() {
                    level[i + 1]
                } else {
                    level[i]
                };
                let mut buf = [0u8; 64];
                buf[..32].copy_from_slice(&left);
                buf[32..].copy_from_slice(&right);
                next.push(Sha256::digest(buf).into());
                i += 2;
            }
            level = next;
            idx /= 2;
        }
        Some(UtxoProof {
            txid: txid.to_string(),
            vout,
            value,
            pubkey: hex::encode(pk),
            root: self.utxo_root(),
            path,
        })
    }
}

pub fn verify_utxo_proof(proof: &UtxoProof) -> bool {
    let pk = match hex::decode(&proof.pubkey) {
        Ok(b) => b,
        Err(_) => return false,
    };
    let leaf = Sha256::digest(utxo_entry_bytes(&proof.txid, proof.vout, proof.value, &pk));
    let mut hash: [u8; 32] = leaf.into();
    for (sib_hex, sib_right) in &proof.path {
        let sib = match hex::decode(sib_hex) {
            Ok(b) if b.len() == 32 => {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&b);
                arr
            }
            _ => return false,
        };
        let mut buf = [0u8; 64];
        if *sib_right {
            buf[..32].copy_from_slice(&hash);
            buf[32..].copy_from_slice(&sib);
        } else {
            buf[..32].copy_from_slice(&sib);
            buf[32..].copy_from_slice(&hash);
        }
        hash = Sha256::digest(buf).into();
    }
    hex::encode(hash) == proof.root
}

/// key: (txid_hex, vout) -> value + pubkey
pub type UtxoKey = (String, u32);
pub type UtxoVal = (u64, Vec<u8>);

/// Look up a UTXO in an uncommitted block delta over the committed set.
/// `None` in the delta means "spent by an earlier tx in this block".
fn get_utxo(
    base: &HashMap<UtxoKey, UtxoVal>,
    delta: &HashMap<UtxoKey, Option<UtxoVal>>,
    key: &UtxoKey,
) -> Option<UtxoVal> {
    if let Some(entry) = delta.get(key) {
        return entry.clone();
    }
    base.get(key).cloned()
}

/// One canonical block's reversible UTXO delta (reorg v2 undo log).
///
/// `spent` holds the *pre-block* value of every UTXO that this block removed
/// or overwrote; `created` holds keys that did not exist before the block.
/// Rolling back removes `created` and restores `spent`, plus the previous tip
/// metadata — O(block delta) instead of replaying the chain from genesis.
#[derive(Debug, Clone, Default)]
pub struct UndoEntry {
    pub block_hash: String,
    /// Canonical block timestamp (median-time-past input).
    pub timestamp: u64,
    pub spent: Vec<(UtxoKey, UtxoVal)>,
    pub created: Vec<UtxoKey>,
    pub prev_tip_height: u64,
    pub prev_tip_hash: String,
    pub prev_total_supply: u64,
    /// Difficulty required for this block (restored on rollback so the
    /// retarget checkpoint at height H is reorg-safe).
    pub prev_difficulty: u32,
    /// Confirmed coinbase UTXOs spent by this block, with their heights.
    pub coinbase_spent: Vec<(UtxoKey, u64)>,
    /// Coinbase UTXO created by this block (at most one).
    pub coinbase_created: Vec<UtxoKey>,
}

/// The UTXO set + chain tip state.
#[derive(Default, Clone)]
pub struct ChainState {
    /// key: (txid_hex, vout) -> value + pubkey
    pub utxos: HashMap<UtxoKey, UtxoVal>,
    /// Network id committed in every transaction sighash.
    pub network_id: u32,
    /// Coinbase maturity in blocks (0 only in test fixtures).
    pub coinbase_maturity: u64,
    /// Confirmed coinbase UTXO key -> height that created it.
    pub coinbase_heights: HashMap<UtxoKey, u64>,
    pub tip_height: u64,
    pub tip_hash: String,
    pub total_supply: u64,
    pub difficulty: u32,
    /// Undo record for each canonical block at height 1, 2, ... (reorg v2).
    pub undo: Vec<UndoEntry>,
}

impl ChainState {
    pub fn new(difficulty: u32) -> Self {
        Self::new_with_network(NETWORK_ID_MAINNET, difficulty)
    }

    pub fn new_with_network(network_id: u32, difficulty: u32) -> Self {
        Self {
            network_id,
            difficulty,
            coinbase_maturity: COINBASE_MATURITY,
            ..Default::default()
        }
    }

    /// Test fixture: mainnet network id with coinbase maturity disabled so
    /// tests focused on other consensus rules can spend coinbases immediately.
    #[cfg(test)]
    pub fn test_new(difficulty: u32) -> Self {
        Self {
            network_id: NETWORK_ID_MAINNET,
            difficulty,
            ..Default::default()
        }
    }

    /// Start a fresh chain with the fixed genesis block applied at height 1.
    pub fn from_genesis(network: Network) -> (Self, Block) {
        let g = genesis_block(network);
        let mut st = Self::new_with_network(network.id(), network.initial_difficulty());
        st.apply_block(&g, 0).expect("genesis valid");
        (st, g)
    }

    #[cfg(test)]
    pub fn test_new_with_network(network_id: u32, difficulty: u32) -> Self {
        Self {
            network_id,
            difficulty,
            ..Default::default()
        }
    }

    /// Total spendable value owned by `pubkey` (sum of UTXOs paying to it).
    pub fn balance_of(&self, pubkey: &[u8]) -> u64 {
        self.utxos
            .values()
            .filter(|(_, pk)| pk.as_slice() == pubkey)
            .fold(0u64, |acc, (v, _)| acc.saturating_add(*v))
    }

    /// (txid, vout, value) list of UTXOs owned by `pubkey`.
    pub fn utxos_of(&self, pubkey: &[u8]) -> Vec<((String, u32), u64)> {
        self.utxos
            .iter()
            .filter(|(_, (_, pk))| pk.as_slice() == pubkey)
            .map(|((txid, vout), (v, _))| ((txid.clone(), *vout), *v))
            .collect()
    }

    /// Append a validated block: PoW, chaining, coinbase, every spend PQ-verified.
    ///
    /// All transaction checks run against a local UTXO delta first and are
    /// committed only when the entire block is valid. A single bad transaction
    /// can never leave `self` partially mutated. All value sums use checked
    /// arithmetic: release-mode `u64` wrapping would let a crafted tx mint.
    pub fn apply_block(&mut self, block: &Block, reward: u64) -> Result<(), NodeError> {
        // 1. chaining
        if block.height != self.tip_height + 1 || block.prev_hash != self.tip_hash {
            return Err(NodeError::BadPrevHash);
        }
        // 2. PoW
        if !block.meets_target(self.difficulty) {
            return Err(NodeError::BadPoW);
        }
        // 2b. PQ weight budget (bounds both frame size and verify CPU)
        if block_weight(block) > MAX_BLOCK_WEIGHT {
            return Err(NodeError::TooHeavy);
        }
        // 2c. timestamp rules. Deterministic consensus (once MTP_WINDOW blocks
        // exist): MTP <= timestamp <= MTP + MAX_FUTURE_SKEW_SECS, where MTP is
        // the median of the last 11 canonical timestamps. Storing timestamps in
        // the undo log makes both bounds reorg-safe; no node-local clock enters
        // consensus. The wall-clock check below is an additional local policy
        // guarding the first MTP_WINDOW bootstrap blocks against a far-future
        // stamp poisoning the median.
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if block.timestamp > now.saturating_add(MAX_FUTURE_SKEW_SECS) {
            return Err(NodeError::BadTimestamp);
        }
        if self.undo.len() >= MTP_WINDOW {
            let mut ts: Vec<u64> = self
                .undo
                .iter()
                .rev()
                .take(MTP_WINDOW)
                .map(|u| u.timestamp)
                .collect();
            ts.sort_unstable();
            let mtp = ts[ts.len() / 2];
            if block.timestamp < mtp || block.timestamp > mtp.saturating_add(MAX_FUTURE_SKEW_SECS) {
                return Err(NodeError::BadTimestamp);
            }
        }
        // 2d. a block must contain a coinbase (first transaction); an empty
        // transaction list used to pass the loop below with minted = 0 and
        // advance the tip with no coinbase at all.
        if block.transactions.is_empty() {
            return Err(NodeError::BadCoinbase);
        }
        // 3. transactions into an uncommitted delta
        let mut delta: HashMap<UtxoKey, Option<UtxoVal>> = HashMap::new();
        let mut minted = 0u64;
        let mut fees = 0u64;
        let mut coinbase_key: Option<UtxoKey> = None;
        for (idx, tx) in block.transactions.iter().enumerate() {
            if idx == 0 {
                // coinbase: no inputs to verify; canonical shape (height bound,
                // single dummy input, exactly one PQ output) whose value is
                // capped at reward + fees of the spends in this block.
                if !is_canonical_coinbase(tx, block.height) {
                    return Err(NodeError::BadCoinbase);
                }
                let out = &tx.outputs[0];
                if algo_for_pubkey(&out.pubkey).is_none() {
                    return Err(NodeError::BadPubKey);
                }
                minted = out.value;
                let key = (hex::encode(tx.sighash_with_network(self.network_id)), 0u32);
                if get_utxo(&self.utxos, &delta, &key).is_some() {
                    return Err(NodeError::DoubleSpend);
                }
                coinbase_key = Some(key.clone());
                delta.insert(key, Some((out.value, out.pubkey.clone())));
            } else {
                for txin in &tx.inputs {
                    let key = (hex::encode(txin.prev_txid), txin.vout);
                    if coinbase_key.as_ref() == Some(&key) {
                        return Err(NodeError::ImmatureCoinbase);
                    }
                    if let Some(&h) = self.coinbase_heights.get(&key) {
                        if block.height < h.saturating_add(self.coinbase_maturity) {
                            return Err(NodeError::ImmatureCoinbase);
                        }
                    }
                }
                fees = fees
                    .checked_add(self.apply_spend(tx, &mut delta)?)
                    .ok_or(NodeError::Overspend)?;
            }
        }
        // Fee accounting: input - output of every spend goes to the miner via
        // the coinbase, never silently burned. Fees are transfers (already in
        // `total_supply`), only `minted` increases supply.
        let allowed = reward.checked_add(fees).ok_or(NodeError::Overspend)?;
        if minted > allowed {
            return Err(NodeError::Overspend);
        }
        let new_supply = self
            .total_supply
            .checked_add(minted)
            .ok_or(NodeError::Overspend)?;
        if new_supply > MAX_SUPPLY {
            return Err(NodeError::Overspend);
        }
        // State commitment: a non-empty root must match the UTXO set that
        // results from applying this block. Empty roots are allowed for legacy
        // and test blocks; every mined block carries a real root.
        if !block.utxo_root.is_empty() {
            let mut new_utxos = self.utxos.clone();
            for (k, v) in &delta {
                match v {
                    Some(val) => {
                        new_utxos.insert(k.clone(), val.clone());
                    }
                    None => {
                        new_utxos.remove(k);
                    }
                }
            }
            if block.utxo_root != utxo_root_of(&new_utxos, new_supply) {
                return Err(NodeError::BadStateCommitment);
            }
        }
        // 4. build the reversible delta before touching committed state
        let mut rec = UndoEntry {
            block_hash: block.hash(),
            timestamp: block.timestamp,
            prev_tip_height: self.tip_height,
            prev_tip_hash: self.tip_hash.clone(),
            prev_total_supply: self.total_supply,
            prev_difficulty: self.difficulty,
            ..Default::default()
        };
        for (k, v) in &delta {
            if v.is_none() {
                if let Some(h) = self.coinbase_heights.get(k) {
                    rec.coinbase_spent.push((k.clone(), *h));
                }
            }
        }
        if let Some(k) = &coinbase_key {
            rec.coinbase_created.push(k.clone());
        }
        for (k, v) in &delta {
            match self.utxos.get(k) {
                Some(old) => {
                    // existing key: save original value if removed or overwritten
                    if v.is_none() || *v != Some(old.clone()) {
                        rec.spent.push((k.clone(), old.clone()));
                    }
                }
                None => {
                    if v.is_some() {
                        rec.created.push(k.clone());
                    }
                }
            }
        }
        // 5. atomic commit
        for (k, v) in delta {
            match v {
                Some(val) => {
                    self.utxos.insert(k, val);
                }
                None => {
                    self.utxos.remove(&k);
                }
            }
        }
        for (k, _) in &rec.coinbase_spent {
            self.coinbase_heights.remove(k);
        }
        if let Some(k) = coinbase_key {
            self.coinbase_heights.insert(k, block.height);
        }
        self.total_supply = new_supply;
        self.tip_height = block.height;
        self.tip_hash = rec.block_hash.clone();
        self.undo.push(rec);
        // Retarget after every RETARGET_INTERVAL blocks. The new difficulty
        // applies to the next block, so the block just applied is still
        // checked against the old target. Deterministic from canonical
        // timestamps only; rollback restores `prev_difficulty`.
        if block.height.is_multiple_of(RETARGET_INTERVAL) {
            self.difficulty = self.retarget_difficulty();
        }
        Ok(())
    }

    /// Next difficulty from the last RETARGET_INTERVAL canonical block
    /// timestamps. One-bit step per window (+/-), clamped to
    /// [MIN_DIFFICULTY, MAX_DIFFICULTY]. A window is 143 intervals, so its
    /// target span is (RETARGET_INTERVAL - 1) * TARGET_BLOCK_SECS; the actual
    /// span is clamped to 1/4 .. 4x target before deciding.
    fn retarget_difficulty(&self) -> u32 {
        let n = RETARGET_INTERVAL as usize;
        if n < 2 || self.undo.len() < n {
            return self.difficulty;
        }
        let window = &self.undo[self.undo.len() - n..];
        let first = window[0].timestamp;
        let last = window[n - 1].timestamp;
        let actual = last.saturating_sub(first);
        let target = (RETARGET_INTERVAL - 1) * TARGET_BLOCK_SECS;
        let actual = actual.clamp(target / 4, target.saturating_mul(4));
        let next = if actual * 4 < target * 3 {
            self.difficulty.saturating_add(1)
        } else if actual * 3 > target * 4 {
            self.difficulty.saturating_sub(1)
        } else {
            self.difficulty
        };
        next.clamp(MIN_DIFFICULTY, MAX_DIFFICULTY)
    }

    /// Deterministic commitment to the current UTXO set (SHA-256 of sorted
    /// entries plus total supply). Used as the block's state root.
    pub fn utxo_root(&self) -> String {
        utxo_root_of(&self.utxos, self.total_supply)
    }

    /// Canonical block hash at `height` (height 1 = first undo record).
    pub fn canonical_hash_at(&self, height: u64) -> Option<&str> {
        if height == 0 {
            return Some("");
        }
        self.undo
            .get((height - 1) as usize)
            .map(|u| u.block_hash.as_str())
    }

    /// Undo the current tip block. Returns its hash and the exact set of
    /// disconnected blocks' transactions is left to the caller (the undo
    /// record only stores UTXO state, not full blocks).
    pub fn roll_back_one(&mut self) -> Option<UndoEntry> {
        let rec = self.undo.pop()?;
        for k in &rec.created {
            self.utxos.remove(k);
        }
        for (k, v) in &rec.spent {
            self.utxos.insert(k.clone(), v.clone());
        }
        for k in &rec.coinbase_created {
            self.coinbase_heights.remove(k);
        }
        for (k, h) in &rec.coinbase_spent {
            self.coinbase_heights.insert(k.clone(), *h);
        }
        self.tip_height = rec.prev_tip_height;
        self.tip_hash = rec.prev_tip_hash.clone();
        self.total_supply = rec.prev_total_supply;
        self.difficulty = rec.prev_difficulty;
        Some(rec)
    }

    /// Roll back to `height`, returning the number of blocks disconnected.
    pub fn roll_back_to(&mut self, height: u64) -> usize {
        let mut n = 0;
        while self.tip_height > height && self.roll_back_one().is_some() {
            n += 1;
        }
        n
    }

    /// Reorg from the current canonical tip to `branch` (genesis-side first,
    /// ending at the new tip) using the undo log. `old_branch` is the current
    /// canonical chain (genesis-side first) used to restore state if a new
    /// block fails validation. Only blocks after the common prefix are
    /// validated/applied — O(divergence), not O(chain length).
    /// Returns the number of disconnected canonical blocks.
    #[allow(dead_code)]
    pub fn reorg_to(
        &mut self,
        branch: &[Block],
        old_branch: &[Block],
        reward: u64,
    ) -> Result<usize, NodeError> {
        self.reorg_to_with_reward(branch, old_branch, |_| reward)
    }

    /// Reorg using a height-dependent subsidy function (mainnet/testnet).
    pub fn reorg_to_with_reward<F: Fn(u64) -> u64>(
        &mut self,
        branch: &[Block],
        old_branch: &[Block],
        reward_at: F,
    ) -> Result<usize, NodeError> {
        if branch.is_empty() || branch[0].height != 1 || !branch[0].prev_hash.is_empty() {
            return Err(NodeError::BadPrevHash);
        }
        let mut common = 0usize;
        for (i, b) in branch.iter().enumerate() {
            if self.canonical_hash_at(b.height) == Some(b.hash().as_str()) {
                common = i + 1;
            } else {
                break;
            }
        }
        if (common as u64) >= self.tip_height {
            return Err(NodeError::BadPrevHash); // new branch must be strictly longer
        }
        let disconnected = self.roll_back_to(common as u64);
        let mut applied: Vec<Block> = Vec::new();
        for b in &branch[common..] {
            if let Err(e) = self.apply_block(b, reward_at(b.height)) {
                // Undo the new blocks accepted so far, then re-apply the
                // previously canonical suffix (both were valid when applied).
                for _ in 0..applied.len() {
                    let _ = self.roll_back_one();
                }
                if old_branch.len() > common {
                    for old in &old_branch[common..] {
                        let _ = self.apply_block(old, reward_at(old.height));
                    }
                }
                return Err(e);
            }
            applied.push(b.clone());
        }
        Ok(disconnected)
    }

    /// Read-only validation of a standalone transaction against the current
    /// UTXO set (no mutation). Returns `input_sum - output_sum` (the fee).
    /// Used by the mempool before admitting a tx; the state-changing path is
    /// `apply_spend`.
    pub fn validate_spend(&self, tx: &Transaction) -> Result<u64, NodeError> {
        self.validate_spend_against(tx, &HashMap::new())
    }

    /// Read-only validation of a transaction against committed UTXOs plus an
    /// overlay of unconfirmed parent outputs (chained mempool admission).
    /// Every PQ signature is verified against the exact pubkey committed by
    /// its prevout, so a child can never forge a spend of a parent's output.
    pub fn validate_spend_against(
        &self,
        tx: &Transaction,
        overlay: &HashMap<UtxoKey, UtxoVal>,
    ) -> Result<u64, NodeError> {
        let next_height = self.tip_height + 1;
        for txin in &tx.inputs {
            let key = (hex::encode(txin.prev_txid), txin.vout);
            if let Some(&h) = self.coinbase_heights.get(&key) {
                if next_height < h.saturating_add(self.coinbase_maturity) {
                    return Err(NodeError::ImmatureCoinbase);
                }
            }
        }
        validate_tx_io(self.network_id, tx, |key| {
            overlay
                .get(key)
                .cloned()
                .or_else(|| self.utxos.get(key).cloned())
        })
    }

    /// Apply one validated spend directly to `self.utxos` (no PoW/coinbase).
    /// Helper for simulating in-package prevouts; the mempool assembler uses a
    /// lighter key-set dependency check because it validates at admission.
    #[allow(dead_code)]
    pub fn apply_tx_to_utxos(&mut self, tx: &Transaction) -> Result<u64, NodeError> {
        let fee = self.validate_spend(tx)?;
        for txin in &tx.inputs {
            let key = (hex::encode(txin.prev_txid), txin.vout);
            self.utxos.remove(&key);
            self.coinbase_heights.remove(&key);
        }
        let txid = hex::encode(tx.sighash_with_network(self.network_id));
        for (i, out) in tx.outputs.iter().enumerate() {
            self.utxos
                .insert((txid.clone(), i as u32), (out.value, out.pubkey.clone()));
        }
        Ok(fee)
    }

    /// Verify one spend transaction against `base` + uncommitted `delta`,
    /// returning the fee left by the transaction.
    fn apply_spend(
        &self,
        tx: &Transaction,
        delta: &mut HashMap<UtxoKey, Option<UtxoVal>>,
    ) -> Result<u64, NodeError> {
        let fee = validate_tx_io(self.network_id, tx, |key| get_utxo(&self.utxos, delta, key))?;
        let sighash = tx.sighash_with_network(self.network_id);
        for txin in &tx.inputs {
            let key = (hex::encode(txin.prev_txid), txin.vout);
            if delta.get(&key) == Some(&None) {
                return Err(NodeError::DoubleSpend);
            }
            delta.insert(key, None);
        }
        let txid = hex::encode(sighash);
        for (i, out) in tx.outputs.iter().enumerate() {
            let key = (txid.clone(), i as u32);
            if get_utxo(&self.utxos, delta, &key).is_some() {
                return Err(NodeError::DoubleSpend);
            }
            delta.insert(key, Some((out.value, out.pubkey.clone())));
        }
        Ok(fee)
    }
}

/// Value-overflow-safe, PQ-verified validation of a transaction's inputs and
/// outputs. `lookup` abstracts the committed set vs. an in-block delta.
/// Returns the fee (`input_sum - output_sum`) left for the miner.
fn validate_tx_io(
    network_id: u32,
    tx: &Transaction,
    lookup: impl Fn(&UtxoKey) -> Option<UtxoVal>,
) -> Result<u64, NodeError> {
    if tx_weight(tx) > MAX_TX_WEIGHT {
        return Err(NodeError::TooHeavy);
    }
    if tx.inputs.is_empty() || tx.outputs.is_empty() {
        return Err(NodeError::Overspend);
    }
    let sighash = tx.sighash_with_network(network_id);
    let mut seen_inputs: HashSet<UtxoKey> = HashSet::with_capacity(tx.inputs.len());
    let mut input_sum = 0u64;
    for txin in &tx.inputs {
        let key = (hex::encode(txin.prev_txid), txin.vout);
        // A single tx repeating the same prevout would count that UTXO's value
        // multiple times in `input_sum` when validated against the committed
        // set (mempool path), while the in-block delta path rejects it. Reject
        // duplicates up front so both paths agree and cannot mint.
        if !seen_inputs.insert(key.clone()) {
            return Err(NodeError::DoubleSpend);
        }
        let (value, pubkey) = lookup(&key).ok_or(NodeError::UnknownUtxo)?;
        // The committed output key's length IS the output type (day-one dual
        // PQ outputs): 1312 B = ML-DSA-44, 32 B = SLH-DSA-SHA2-128s. Bind the
        // signature algorithm and its exact length to that key so a signature
        // from the other scheme can never authorize a spend.
        let algo = algo_for_pubkey(&pubkey).ok_or(NodeError::BadPubKey)?;
        if txin.signature.len() != algo.signature_bytes() {
            return Err(NodeError::BadSignature);
        }
        let ok = verify_pq(algo, &pubkey, &sighash, &txin.signature)
            .map_err(|_| NodeError::BadSignature)?;
        if !ok {
            return Err(NodeError::BadSignature);
        }
        input_sum = input_sum.checked_add(value).ok_or(NodeError::Overspend)?;
    }
    let mut output_sum = 0u64;
    for out in &tx.outputs {
        if algo_for_pubkey(&out.pubkey).is_none() {
            return Err(NodeError::BadPubKey);
        }
        output_sum = output_sum
            .checked_add(out.value)
            .ok_or(NodeError::Overspend)?;
    }
    if output_sum > input_sum {
        return Err(NodeError::Overspend);
    }
    Ok(input_sum - output_sum)
}

/// Simple miner: increment nonce until target met.
/// The header preimage is built once; only the 8 nonce bytes change per try,
/// so transaction commitments are not re-encoded for every hash.
pub fn mine_block(mut block: Block, difficulty: u32, max_nonce: u64) -> Option<Block> {
    let mut preimage = block.header_preimage();
    let nonce_off = 8 + block.prev_hash.len() + 8;
    for nonce in 0..max_nonce {
        preimage[nonce_off..nonce_off + 8].copy_from_slice(&nonce.to_le_bytes());
        let h1 = Sha256::digest(&preimage);
        let h2 = Sha256::digest(h1);
        if leading_zero_bits(&h2) >= difficulty as usize {
            block.nonce = nonce;
            return Some(block);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqbit_core::{generate_pq_keypair, SigAlgo};

    const D: u32 = 8; // testnet-toy difficulty: 8 leading zero bits

    fn mine_next(state: &ChainState, miner_pk: Vec<u8>, reward: u64) -> Block {
        let mut b = Block {
            height: state.tip_height + 1,
            prev_hash: state.tip_hash.clone(),
            timestamp: 1_700_000_000 + state.tip_height,
            transactions: vec![coinbase(miner_pk, reward, state.tip_height + 1)],
            utxo_root: String::new(),
            nonce: 0,
        };
        let mut cloned = state.clone();
        cloned.difficulty = 0;
        let _ = cloned.apply_block(&b, reward);
        b.utxo_root = cloned.utxo_root();
        mine_block(b, state.difficulty, 10_000_000).expect("mine within budget")
    }

    #[test]
    fn block_without_coinbase_is_rejected() {
        let mut st = ChainState::test_new(D);
        let empty = Block {
            height: 1,
            prev_hash: String::new(),
            timestamp: 1_700_000_000,
            transactions: vec![],
            utxo_root: String::new(),

            nonce: 0,
        };
        let mined = mine_block(empty, D, 10_000_000).expect("empty block mines");
        assert_eq!(st.apply_block(&mined, 50), Err(NodeError::BadCoinbase));
        assert_eq!(st.tip_height, 0);
        assert_eq!(st.total_supply, 0);
        assert!(st.utxos.is_empty());
    }

    #[test]
    fn utxo_merkle_proof_roundtrip() {
        let mut st = ChainState::test_new(0);
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let b1 = mine_next(&st, kp.public_key.bytes.clone(), 50);
        st.apply_block(&b1, 50).unwrap();
        let b2 = mine_next(&st, kp.public_key.bytes.clone(), 50);
        st.apply_block(&b2, 50).unwrap();
        let (k, _) = st.utxos.iter().next().unwrap();
        let (txid, vout) = (k.0.as_str(), k.1);
        let proof = st.utxo_proof(txid, vout).expect("proof");
        assert!(verify_utxo_proof(&proof));
        let mut bad = proof.clone();
        bad.value += 1;
        assert!(!verify_utxo_proof(&bad));
    }

    #[test]
    fn state_commitment_is_checked_on_apply() {
        let mut st = ChainState::test_new(0);
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let blk = mine_next(&st, kp.public_key.bytes.clone(), 50);
        let mut tampered = blk.clone();
        tampered.utxo_root = "0".repeat(64);
        assert_eq!(
            st.apply_block(&tampered, 50),
            Err(NodeError::BadStateCommitment)
        );
    }

    #[test]
    fn genesis_mines_and_applies() {
        let mut st = ChainState::test_new(D);
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let blk = mine_next(&st, kp.public_key.bytes.clone(), 50);
        st.apply_block(&blk, 50).unwrap();
        assert_eq!(st.tip_height, 1);
        assert_eq!(st.total_supply, 50);
        assert_eq!(st.utxos.len(), 1);
    }

    #[test]
    fn pow_is_double_sha256_of_header() {
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let mut blk = Block {
            height: 1,
            prev_hash: String::new(),
            timestamp: 1_700_000_000,
            transactions: vec![coinbase(kp.public_key.bytes.clone(), 50, 1)],
            utxo_root: String::new(),

            nonce: 0,
        };
        // A nonce that passes a single SHA-256 but fails the double hash must
        // be rejected: PoW is measured on SHA-256d, the same digest as the
        // block hash.
        let mut single_only = false;
        for nonce in 0..100_000u64 {
            blk.nonce = nonce;
            let digest = hex::decode(blk.hash()).unwrap();
            assert_eq!(
                blk.meets_target(D),
                leading_zero_bits(&digest) >= D as usize,
                "meets_target must match the block hash"
            );
            let single = Sha256::digest(blk.header_preimage());
            if leading_zero_bits(&single) >= D as usize && !blk.meets_target(D) {
                single_only = true;
                break;
            }
        }
        assert!(single_only, "expected a single-SHA-256-only nonce to exist");
    }

    #[test]
    fn difficulty_retargets_toward_five_minute_blocks() {
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let mut st = ChainState::test_new(D);
        for h in 1..=RETARGET_INTERVAL {
            let blk = Block {
                height: h,
                prev_hash: st.tip_hash.clone(),
                // 1-minute blocks: 5x faster than the 5-minute target.
                timestamp: 1_700_000_000 + h * 60,
                transactions: vec![coinbase(kp.public_key.bytes.clone(), 50, h)],
                utxo_root: String::new(),

                nonce: 0,
            };
            let mined = mine_block(blk, st.difficulty, 10_000_000).expect("mine");
            st.apply_block(&mined, 50).expect("apply");
        }
        assert_eq!(
            st.difficulty,
            D + 1,
            "a fast window must raise difficulty by one bit"
        );
        // A block that only meets the old target is rejected at the new one.
        let blk = Block {
            height: RETARGET_INTERVAL + 1,
            prev_hash: st.tip_hash.clone(),
            timestamp: 1_700_000_000 + (RETARGET_INTERVAL + 1) * 60,
            transactions: vec![coinbase(
                kp.public_key.bytes.clone(),
                50,
                RETARGET_INTERVAL + 1,
            )],
            utxo_root: String::new(),

            nonce: 0,
        };
        let mut stale = None;
        for nonce in 0..100_000u64 {
            let mut b = blk.clone();
            b.nonce = nonce;
            if b.meets_target(D) && !b.meets_target(D + 1) {
                stale = Some(b);
                break;
            }
        }
        let stale = stale.expect("a stale-target nonce exists");
        assert_eq!(st.apply_block(&stale, 50), Err(NodeError::BadPoW));
        let mined = mine_block(blk, st.difficulty, 10_000_000).expect("mine at new target");
        st.apply_block(&mined, 50).expect("apply at new target");
        // Rolling back across the retarget checkpoint restores the old target.
        st.roll_back_to(RETARGET_INTERVAL - 1);
        assert_eq!(st.difficulty, D);
        assert_eq!(st.tip_height, RETARGET_INTERVAL - 1);
    }

    #[test]
    fn slow_window_lowers_difficulty() {
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let mut st = ChainState::test_new(D);
        for h in 1..=RETARGET_INTERVAL {
            let blk = Block {
                height: h,
                prev_hash: st.tip_hash.clone(),
                // 15-minute blocks: 3x slower than the 5-minute target.
                timestamp: 1_700_000_000 + h * 900,
                transactions: vec![coinbase(kp.public_key.bytes.clone(), 50, h)],
                utxo_root: String::new(),

                nonce: 0,
            };
            let mined = mine_block(blk, st.difficulty, 10_000_000).expect("mine");
            st.apply_block(&mined, 50).expect("apply");
        }
        assert_eq!(
            st.difficulty,
            D - 1,
            "a slow window must lower difficulty by one bit"
        );
    }

    #[test]
    fn pow_rejects_low_work_block() {
        let mut st = ChainState::test_new(D);
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let mut blk = Block {
            height: 1,
            prev_hash: String::new(),
            timestamp: 0,
            transactions: vec![coinbase(kp.public_key.bytes.clone(), 50, 1)],
            utxo_root: String::new(),

            nonce: 0,
        };
        // find a nonce that does NOT meet target (easy at D=8: most don't)
        let mut found_low = false;
        for nonce in 0..10_000u64 {
            blk.nonce = nonce;
            if !blk.meets_target(D) {
                found_low = true;
                break;
            }
        }
        assert!(found_low, "expected a low-work nonce to exist");
        assert_eq!(st.apply_block(&blk, 50), Err(NodeError::BadPoW));
    }

    #[test]
    fn spend_requires_valid_pq_signature() {
        // build chain of 2 blocks: miner A mines twice
        let mut st = ChainState::test_new(D);
        let a = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        for _ in 0..2 {
            let blk = mine_next(&st, a.public_key.bytes.clone(), 50);
            st.apply_block(&blk, 50).unwrap();
        }

        // A spends one UTXO to B with a REAL ML-DSA signature
        let b = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let ((txid, vout), (value, _)) = st
            .utxos
            .iter()
            .next()
            .map(|(k, v)| (k.clone(), v.clone()))
            .unwrap();
        let mut spend = Transaction {
            version: 1,
            inputs: vec![TxIn {
                prev_txid: hex::decode(&txid).unwrap().try_into().unwrap(),
                vout,
                signature: vec![],
            }],
            outputs: vec![TxOut {
                value,
                pubkey: b.public_key.bytes.clone(),
            }],
            locktime: 0,
        };
        let sig =
            pqbit_core::sign_pq(SigAlgo::MlDsa44, &a.secret_key.bytes, &spend.sighash()).unwrap();
        spend.inputs[0].signature = sig;

        let blk = Block {
            height: st.tip_height + 1,
            prev_hash: st.tip_hash.clone(),
            timestamp: 1_700_000_100,
            transactions: vec![
                coinbase(a.public_key.bytes.clone(), 50, st.tip_height + 1),
                spend,
            ],
            utxo_root: String::new(),

            nonce: 0,
        };
        let blk = mine_block(blk, D, 10_000_000).unwrap();
        st.apply_block(&blk, 50).unwrap();
        assert_eq!(st.tip_height, 3);
    }

    #[test]
    fn tampered_signature_is_rejected() {
        let mut st = ChainState::test_new(D);
        let a = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let blk = mine_next(&st, a.public_key.bytes.clone(), 50);
        st.apply_block(&blk, 50).unwrap();

        let b = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let ((txid, vout), (value, _)) = st
            .utxos
            .iter()
            .next()
            .map(|(k, v)| (k.clone(), v.clone()))
            .unwrap();
        let mut spend = Transaction {
            version: 1,
            inputs: vec![TxIn {
                prev_txid: hex::decode(&txid).unwrap().try_into().unwrap(),
                vout,
                signature: vec![0xAA; 100], // garbage
            }],
            outputs: vec![TxOut {
                value,
                pubkey: b.public_key.bytes.clone(),
            }],
            locktime: 0,
        };
        let _ = &mut spend;
        let blk = Block {
            height: st.tip_height + 1,
            prev_hash: st.tip_hash.clone(),
            timestamp: 1_700_000_200,
            transactions: vec![
                coinbase(a.public_key.bytes.clone(), 50, st.tip_height + 1),
                spend,
            ],
            utxo_root: String::new(),

            nonce: 0,
        };
        let blk = mine_block(blk, D, 10_000_000).unwrap();
        assert_eq!(st.apply_block(&blk, 50), Err(NodeError::BadSignature));
    }

    #[test]
    fn double_spend_is_impossible() {
        let mut st = ChainState::test_new(D);
        let a = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let blk = mine_next(&st, a.public_key.bytes.clone(), 50);
        st.apply_block(&blk, 50).unwrap();

        let ((txid, vout), (value, _)) = st
            .utxos
            .iter()
            .next()
            .map(|(k, v)| (k.clone(), v.clone()))
            .unwrap();
        let make_spend = |to: &Vec<u8>| {
            let mut tx = Transaction {
                version: 1,
                inputs: vec![TxIn {
                    prev_txid: hex::decode(&txid).unwrap().try_into().unwrap(),
                    vout,
                    signature: vec![],
                }],
                outputs: vec![TxOut {
                    value,
                    pubkey: to.clone(),
                }],
                locktime: 0,
            };
            tx.inputs[0].signature =
                pqbit_core::sign_pq(SigAlgo::MlDsa44, &a.secret_key.bytes, &tx.sighash()).unwrap();
            tx
        };
        let b = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let c = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();

        // spend 1: B gets coins (block 2)
        let s1 = make_spend(&b.public_key.bytes);
        let blk1 = Block {
            height: st.tip_height + 1,
            prev_hash: st.tip_hash.clone(),
            timestamp: 1_700_000_300,
            transactions: vec![
                coinbase(a.public_key.bytes.clone(), 50, st.tip_height + 1),
                s1,
            ],
            utxo_root: String::new(),

            nonce: 0,
        };
        let blk1 = mine_block(blk1, D, 10_000_000).unwrap();
        st.apply_block(&blk1, 50).unwrap();

        // spend 2: same UTXO to C (block 3) — must fail: UTXO already consumed
        let s2 = make_spend(&c.public_key.bytes);
        let blk2 = Block {
            height: st.tip_height + 1,
            prev_hash: st.tip_hash.clone(),
            timestamp: 1_700_000_400,
            transactions: vec![
                coinbase(a.public_key.bytes.clone(), 50, st.tip_height + 1),
                s2,
            ],
            utxo_root: String::new(),

            nonce: 0,
        };
        let blk2 = mine_block(blk2, D, 10_000_000).unwrap();
        let res = st.apply_block(&blk2, 50);
        assert_eq!(res, Err(NodeError::UnknownUtxo));
    }

    #[test]
    fn u64_overflow_cannot_mint_money() {
        use pqbit_core::{sign_pq, TxIn, TxOut};
        let a = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let mut st = ChainState::test_new(D);
        // Two synthetic UTXOs of u64::MAX each: summing inputs used to wrap
        // to 0 in release mode, freeing an arbitrary output.
        let fake_txid = "11".repeat(32);
        st.utxos.insert(
            (fake_txid.clone(), 0),
            (u64::MAX, a.public_key.bytes.clone()),
        );
        st.utxos
            .insert(("22".repeat(32), 0), (u64::MAX, a.public_key.bytes.clone()));

        let mut tx = Transaction {
            version: 1,
            inputs: vec![
                TxIn {
                    prev_txid: [0x11; 32],
                    vout: 0,
                    signature: vec![],
                },
                TxIn {
                    prev_txid: [0x22; 32],
                    vout: 0,
                    signature: vec![],
                },
            ],
            outputs: vec![TxOut {
                value: 100,
                pubkey: a.public_key.bytes.clone(),
            }],
            locktime: 0,
        };
        tx.inputs[0].signature =
            sign_pq(SigAlgo::MlDsa44, &a.secret_key.bytes, &tx.sighash()).unwrap();
        tx.inputs[1].signature = tx.inputs[0].signature.clone();
        assert_eq!(st.validate_spend(&tx), Err(NodeError::Overspend));

        // Output-side overflow: two u64::MAX outputs wrap to well below input.
        let mut st2 = ChainState::test_new(D);
        st2.utxos
            .insert((fake_txid, 0), (u64::MAX, a.public_key.bytes.clone()));
        let mut tx2 = Transaction {
            version: 1,
            inputs: vec![TxIn {
                prev_txid: [0x11; 32],
                vout: 0,
                signature: vec![],
            }],
            outputs: vec![
                TxOut {
                    value: u64::MAX,
                    pubkey: a.public_key.bytes.clone(),
                },
                TxOut {
                    value: u64::MAX,
                    pubkey: a.public_key.bytes.clone(),
                },
            ],
            locktime: 0,
        };
        tx2.inputs[0].signature =
            sign_pq(SigAlgo::MlDsa44, &a.secret_key.bytes, &tx2.sighash()).unwrap();
        assert_eq!(st2.validate_spend(&tx2), Err(NodeError::Overspend));
        assert_eq!(st2.utxos.len(), 1, "rejected tx must not mutate UTXO set");
    }

    #[test]
    fn invalid_block_leaves_utxo_set_untouched() {
        use pqbit_core::{sign_pq, TxIn, TxOut};
        let a = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let b = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let mut st = ChainState::test_new(D);
        let blk1 = mine_next(&st, a.public_key.bytes.clone(), 50);
        st.apply_block(&blk1, 50).unwrap();
        let before = st.utxos.clone();

        // First tx legitimately spends coinbase 50 -> 40; second tx is garbage
        // (bad signature). Block must be rejected atomically: coinbase UTXO
        // still exists, tip unchanged, no 40-sat output left behind.
        let mut spend = Transaction {
            version: 1,
            inputs: vec![TxIn {
                prev_txid: [0u8; 32],
                vout: 0,
                signature: vec![],
            }],
            outputs: vec![TxOut {
                value: 40,
                pubkey: b.public_key.bytes.clone(),
            }],
            locktime: 0,
        };
        // coinbase txid is its sighash, not all zeroes — point to the real one
        let cb_txid = hex::encode(blk1.transactions[0].sighash());
        let cb_bytes = hex::decode(&cb_txid).unwrap();
        spend.inputs[0].prev_txid.copy_from_slice(&cb_bytes);
        spend.inputs[0].signature =
            sign_pq(SigAlgo::MlDsa44, &a.secret_key.bytes, &spend.sighash()).unwrap();

        // `bad` spends the output created by `spend` inside the same block
        // (present only in the uncommitted delta) with a corrupted signature.
        let mut bad = Transaction {
            version: 1,
            inputs: vec![TxIn {
                prev_txid: hex::decode(hex::encode(spend.sighash()))
                    .unwrap()
                    .try_into()
                    .unwrap(),
                vout: 0,
                signature: vec![],
            }],
            outputs: vec![TxOut {
                value: 30,
                pubkey: b.public_key.bytes.clone(),
            }],
            locktime: 0,
        };
        bad.inputs[0].signature =
            sign_pq(SigAlgo::MlDsa44, &b.secret_key.bytes, &bad.sighash()).unwrap();
        bad.inputs[0].signature[0] ^= 0xFF;

        let blk2 = Block {
            height: 2,
            prev_hash: st.tip_hash.clone(),
            timestamp: 1_700_000_100,
            transactions: vec![coinbase(a.public_key.bytes.clone(), 50, 2), spend, bad],
            utxo_root: String::new(),

            nonce: 0,
        };
        let blk2 = mine_block(blk2, D, 10_000_000).unwrap();
        assert_eq!(st.apply_block(&blk2, 50), Err(NodeError::BadSignature));
        assert_eq!(st.utxos, before, "UTXO set must be unchanged on bad block");
        assert_eq!(st.tip_height, 1);
        assert_eq!(st.total_supply, 50);
    }

    #[test]
    fn coinbase_must_commit_valid_pq_key() {
        let mut st = ChainState::test_new(D);
        let mut blk = mine_next(&st, vec![0xAB; 10], 50);
        // re-mine after shrinking payload so PoW stays valid
        blk = mine_block(Block { nonce: 0, ..blk }, D, 10_000_000).unwrap();
        assert_eq!(st.apply_block(&blk, 50), Err(NodeError::BadPubKey));
        assert_eq!(st.tip_height, 0);
        assert!(st.utxos.is_empty());
    }

    #[test]
    fn pq_weight_budget_measured_with_real_ml_dsa_signatures() {
        use pqbit_core::{sign_pq, TxIn, TxOut};
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        assert_eq!(kp.public_key.bytes.len(), ML_DSA_44_PK_BYTES);

        let mut tx = Transaction {
            version: 1,
            inputs: vec![TxIn {
                prev_txid: [0x11; 32],
                vout: 0,
                signature: vec![],
            }],
            outputs: vec![TxOut {
                value: 1,
                pubkey: kp.public_key.bytes.clone(),
            }],
            locktime: 0,
        };
        tx.inputs[0].signature =
            sign_pq(SigAlgo::MlDsa44, &kp.secret_key.bytes, &tx.sighash()).unwrap();
        assert_eq!(tx.inputs[0].signature.len(), ML_DSA_44_SIG_BYTES);
        assert_eq!(
            ML_DSA_44_SIG_BYTES * 100 / LEGACY_SIG_BYTES,
            3781,
            "ML-DSA-44 sig is 37.8x a Schnorr sig"
        );

        let legacy = Transaction {
            inputs: vec![TxIn {
                signature: vec![0u8; LEGACY_SIG_BYTES],
                ..tx.inputs[0].clone()
            }],
            outputs: vec![TxOut {
                pubkey: vec![0u8; 32],
                ..tx.outputs[0].clone()
            }],
            ..tx.clone()
        };
        println!(
            "pqbit weight: 1-in/1-out ML-DSA-44 = {} WU vs legacy 64B/32B = {} WU ({:.1}x)",
            tx_weight(&tx),
            tx_weight(&legacy),
            tx_weight(&tx) as f64 / tx_weight(&legacy) as f64
        );
        assert!(tx_weight(&tx) > 20 * tx_weight(&legacy));

        // Overweight tx (too many PQ outputs) is rejected by validate_spend.
        let mut fat = tx.clone();
        for _ in 0..50 {
            fat.outputs.push(TxOut {
                value: 0,
                pubkey: vec![0xAB; ML_DSA_44_PK_BYTES],
            });
        }
        let mut st = ChainState::test_new(D);
        assert_eq!(st.validate_spend(&fat), Err(NodeError::TooHeavy));

        // Overweight block (400 real-weight spends > 1,000,000 WU) is rejected.
        let mut blk = mine_next(&st, kp.public_key.bytes.clone(), 50);
        let cb = blk.transactions.remove(0);
        blk.transactions.push(cb);
        for _ in 0..400 {
            blk.transactions.push(tx.clone());
        }
        assert!(block_weight(&blk) > MAX_BLOCK_WEIGHT);
        assert!(block_weight(&blk) < 4 * 1024 * 1024);
        let blk = mine_block(Block { nonce: 0, ..blk }, D, 10_000_000).unwrap();
        assert_eq!(st.apply_block(&blk, 50), Err(NodeError::TooHeavy));
        assert_eq!(st.tip_height, 0);
    }

    /// Deterministic coinbase-only chain for reorg/undo tests (cheap D=4).
    fn coinbase_chain(n: u64, seed: u64, pk: &[u8], reward: u64) -> Vec<Block> {
        let mut st = ChainState::test_new(4);
        let mut out = Vec::new();
        for h in 1..=n {
            let blk = Block {
                height: h,
                prev_hash: st.tip_hash.clone(),
                timestamp: 1_700_000_000 + seed + h,
                transactions: vec![coinbase(pk.to_vec(), reward, h)],
                utxo_root: String::new(),

                nonce: 0,
            };
            let blk = mine_block(blk, st.difficulty, 1_000_000).expect("mine");
            st.apply_block(&blk, reward).expect("apply");
            out.push(blk);
        }
        out
    }

    fn reference_state(chain: &[Block], reward: u64) -> ChainState {
        let mut st = ChainState::test_new(4);
        for b in chain {
            st.apply_block(b, reward).expect("apply");
        }
        st
    }

    #[test]
    fn undo_log_restores_exact_utxo_set_including_spends() {
        use pqbit_core::{sign_pq, Transaction, TxIn, TxOut};
        let a = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let b = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let blocks = coinbase_chain(3, 0, &a.public_key.bytes, 50);
        let mut st = reference_state(&blocks, 50);

        // Signed spend in block 4: consumes one coinbase UTXO, creates a new one.
        let ((txid, vout), (value, _)) = st.utxos.iter().next().unwrap();
        let (txid, vout, value) = (txid.clone(), *vout, *value);
        let mut spend = Transaction {
            version: 1,
            inputs: vec![TxIn {
                prev_txid: hex::decode(&txid).unwrap().try_into().unwrap(),
                vout,
                signature: vec![],
            }],
            outputs: vec![TxOut {
                value,
                pubkey: b.public_key.bytes.clone(),
            }],
            locktime: 0,
        };
        spend.inputs[0].signature =
            sign_pq(SigAlgo::MlDsa44, &a.secret_key.bytes, &spend.sighash()).unwrap();
        let blk4 = Block {
            height: 4,
            prev_hash: st.tip_hash.clone(),
            timestamp: 1_700_000_004,
            transactions: vec![coinbase(a.public_key.bytes.clone(), 50, 4), spend.clone()],
            utxo_root: String::new(),

            nonce: 0,
        };
        let blk4 = mine_block(blk4, 4, 1_000_000).unwrap();
        st.apply_block(&blk4, 50).unwrap();
        assert!(st.utxos.contains_key(&(hex::encode(spend.sighash()), 0)));
        assert_eq!(st.undo.len(), 4);

        // Roll back one block: spent UTXO returns, created output disappears.
        let rec = st.roll_back_one().expect("undo");
        assert_eq!(rec.spent.len(), 1); // the consumed coinbase prevout
        assert_eq!(rec.created.len(), 2); // new coinbase + spend output
        assert_eq!(st.tip_height, 3);
        assert_eq!(st.utxos, reference_state(&blocks, 50).utxos);
        assert_eq!(st.total_supply, 150);
        assert!(!st.utxos.contains_key(&(hex::encode(spend.sighash()), 0)));
    }

    #[test]
    fn reorg_to_is_atomic_on_invalid_branch() {
        let pk = generate_pq_keypair(SigAlgo::MlDsa44)
            .unwrap()
            .public_key
            .bytes;
        let a = coinbase_chain(8, 0, &pk, 50); // canonical chain A
                                               // Rival branch B shares block 1 with A, then diverges from height 2.
        let mut b = vec![a[0].clone()];
        let mut st_b = reference_state(&b, 50);
        for h in 2..=10 {
            let blk = Block {
                height: h,
                prev_hash: st_b.tip_hash.clone(),
                timestamp: 1_700_100_000 + h,
                transactions: vec![coinbase(pk.clone(), 50, h)],
                utxo_root: String::new(),

                nonce: 0,
            };
            let blk = mine_block(blk, 4, 1_000_000).expect("mine");
            st_b.apply_block(&blk, 50).expect("apply");
            b.push(blk);
        }
        let mut st = reference_state(&a, 50);
        let before = st.clone();

        // Corrupt one new block's PoW on the rival branch.
        let bad_idx = 9;
        let good_nonce = b[bad_idx].nonce;
        b[bad_idx].nonce = 0;
        while b[bad_idx].meets_target(4) {
            b[bad_idx].nonce += 1;
        }
        assert_eq!(st.reorg_to(&b, &a, 50), Err(NodeError::BadPoW));
        assert_eq!(st.utxos, before.utxos, "UTXO set restored on failure");
        assert_eq!(st.tip_height, before.tip_height);
        assert_eq!(st.tip_hash, before.tip_hash);
        assert_eq!(st.total_supply, before.total_supply);
        assert_eq!(st.undo.len(), before.undo.len());

        // Valid branch B: disconnect heights 2..8 (7 blocks), apply 9 new ones.
        b[bad_idx].nonce = good_nonce;
        assert_eq!(st.reorg_to(&b, &a, 50).unwrap(), 7);
        let expected = reference_state(&b, 50);
        assert_eq!(st.utxos, expected.utxos);
        assert_eq!(st.total_supply, expected.total_supply);
        assert_eq!(st.tip_hash, expected.tip_hash);
        assert_eq!(st.undo.len(), 10);
    }

    #[test]
    fn undo_reorg_vs_replay_measurement() {
        use std::time::Instant;
        let pk = generate_pq_keypair(SigAlgo::MlDsa44)
            .unwrap()
            .public_key
            .bytes;
        let n = 200;
        let a = coinbase_chain(n, 0, &pk, 50);
        // Rival branch shares heights 1..=189 with A, then adds 15 new blocks.
        let mut b = a[..189].to_vec();
        let mut st_b = reference_state(&b, 50);
        for h in 190..=204 {
            let blk = Block {
                height: h,
                prev_hash: st_b.tip_hash.clone(),
                // +1 s continuation of the shared prefix's timestamp cadence
                // (deterministic MTP future bound forbids multi-hour jumps).
                timestamp: 1_700_000_000 + h + 1,
                transactions: vec![coinbase(pk.clone(), 50, h)],
                utxo_root: String::new(),

                nonce: 0,
            };
            let blk = mine_block(blk, st_b.difficulty, 1_000_000).expect("mine");
            st_b.apply_block(&blk, 50).expect("apply");
            b.push(blk);
        }
        let mut st = st_b.clone();
        // Roll back B to the shared ancestor and apply A to build canonical A.
        st.roll_back_to(189);
        for blk in &a[189..] {
            st.apply_block(blk, 50).expect("apply A");
        }
        assert_eq!(st.tip_hash, a[n as usize - 1].hash());
        let before = st.clone();

        let t0 = Instant::now();
        let replayed = reference_state(&b, 50);
        let replay_us = t0.elapsed().as_micros();

        let t1 = Instant::now();
        let disconnected = st.reorg_to(&b, &a, 50).unwrap();
        let undo_us = t1.elapsed().as_micros();

        assert_eq!(disconnected, 11);
        assert_eq!(st.utxos, replayed.utxos);
        assert_eq!(st.tip_hash, replayed.tip_hash);
        println!(
            "reorg @ {n} blocks: undo-log {} us ({} disconnected) vs replay-from-genesis {} us; UTXOs={}",
            undo_us,
            disconnected,
            replay_us,
            st.utxos.len()
        );
        assert_eq!(before.tip_height, n);
    }

    #[test]
    fn day_one_slh_dsa_output_spend_roundtrip() {
        use pqbit_core::{sign_pq, Transaction, TxIn, TxOut};
        let slh = generate_pq_keypair(SigAlgo::SlhDsaSha2_128s).unwrap();
        let ml = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        assert_eq!(slh.public_key.bytes.len(), SLH_DSA_SHA2_128S_PK_BYTES);

        let mut st = ChainState::test_new(D);
        let cb = mine_block(
            Block {
                height: 1,
                prev_hash: String::new(),
                timestamp: 1_700_000_000,
                transactions: vec![coinbase(slh.public_key.bytes.clone(), 50, 1)],
                utxo_root: String::new(),

                nonce: 0,
            },
            D,
            1_000_000,
        )
        .unwrap();
        st.apply_block(&cb, 50).unwrap();
        assert_eq!(st.utxos.len(), 1);

        let cb_sighash = cb.transactions[0].sighash();
        let mut spend = Transaction {
            version: 1,
            inputs: vec![TxIn {
                prev_txid: cb_sighash,
                vout: 0,
                signature: vec![],
            }],
            outputs: vec![TxOut {
                value: 50,
                pubkey: ml.public_key.bytes.clone(),
            }],
            locktime: 0,
        };
        spend.inputs[0].signature = sign_pq(
            SigAlgo::SlhDsaSha2_128s,
            &slh.secret_key.bytes,
            &spend.sighash(),
        )
        .unwrap();
        assert_eq!(
            spend.inputs[0].signature.len(),
            pqbit_core::SLH_DSA_SHA2_128S_SIG_BYTES
        );
        st.validate_spend(&spend).expect("SLH-DSA spend validates");

        let blk2 = mine_block(
            Block {
                height: 2,
                prev_hash: st.tip_hash.clone(),
                timestamp: 1_700_000_001,
                transactions: vec![coinbase(ml.public_key.bytes.clone(), 50, 2), spend.clone()],
                utxo_root: String::new(),

                nonce: 0,
            },
            D,
            1_000_000,
        )
        .unwrap();
        st.apply_block(&blk2, 50).unwrap();
        assert_eq!(st.tip_height, 2);
        assert_eq!(st.total_supply, 100);
        assert!(st.utxos.contains_key(&(hex::encode(spend.sighash()), 0)));
        assert_eq!(st.roll_back_to(1), 1);
        assert_eq!(st.utxos.len(), 1);
        assert_eq!(st.total_supply, 50);
    }

    #[test]
    fn cross_algorithm_signatures_are_rejected() {
        use pqbit_core::{sign_pq, Transaction, TxIn, TxOut};
        let slh = generate_pq_keypair(SigAlgo::SlhDsaSha2_128s).unwrap();
        let ml = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();

        // Case A: UTXO commits ML-DSA-44 key, attacker signs with SLH-DSA key.
        let mut st = ChainState::test_new(D);
        let cb_ml = mine_block(
            Block {
                height: 1,
                prev_hash: String::new(),
                timestamp: 1_700_000_000,
                transactions: vec![coinbase(ml.public_key.bytes.clone(), 50, 1)],
                utxo_root: String::new(),

                nonce: 0,
            },
            D,
            1_000_000,
        )
        .unwrap();
        st.apply_block(&cb_ml, 50).unwrap();
        let mut spend = Transaction {
            version: 1,
            inputs: vec![TxIn {
                prev_txid: cb_ml.transactions[0].sighash(),
                vout: 0,
                signature: sign_pq(SigAlgo::SlhDsaSha2_128s, &slh.secret_key.bytes, &[0u8; 32])
                    .unwrap(),
            }],
            outputs: vec![TxOut {
                value: 50,
                pubkey: slh.public_key.bytes.clone(),
            }],
            locktime: 0,
        };
        spend.inputs[0].signature = sign_pq(
            SigAlgo::SlhDsaSha2_128s,
            &slh.secret_key.bytes,
            &spend.sighash(),
        )
        .unwrap();
        assert_eq!(st.validate_spend(&spend), Err(NodeError::BadSignature));

        // Case B: UTXO commits SLH-DSA key, attacker signs with ML-DSA key.
        let mut st2 = ChainState::test_new(D);
        let cb_slh = mine_block(
            Block {
                height: 1,
                prev_hash: String::new(),
                timestamp: 1_700_000_000,
                transactions: vec![coinbase(slh.public_key.bytes.clone(), 50, 1)],
                utxo_root: String::new(),

                nonce: 0,
            },
            D,
            1_000_000,
        )
        .unwrap();
        st2.apply_block(&cb_slh, 50).unwrap();
        let mut spend2 = Transaction {
            version: 1,
            inputs: vec![TxIn {
                prev_txid: cb_slh.transactions[0].sighash(),
                vout: 0,
                signature: vec![],
            }],
            outputs: vec![TxOut {
                value: 50,
                pubkey: ml.public_key.bytes.clone(),
            }],
            locktime: 0,
        };
        spend2.inputs[0].signature =
            sign_pq(SigAlgo::MlDsa44, &ml.secret_key.bytes, &spend2.sighash()).unwrap();
        assert_eq!(st2.validate_spend(&spend2), Err(NodeError::BadSignature));

        // Valid signature, but a non-standard 33-byte output key is rejected
        // as BadPubKey (a 32-byte ECDSA-style key is SLH-DSA here, so length
        // alone discriminates the two day-one output types).
        let mut bad = Transaction {
            version: 1,
            inputs: vec![TxIn {
                prev_txid: cb_ml.transactions[0].sighash(),
                vout: 0,
                signature: vec![],
            }],
            outputs: vec![TxOut {
                value: 50,
                pubkey: vec![0x02; 33],
            }],
            locktime: 0,
        };
        bad.inputs[0].signature =
            sign_pq(SigAlgo::MlDsa44, &ml.secret_key.bytes, &bad.sighash()).unwrap();
        assert_eq!(st.validate_spend(&bad), Err(NodeError::BadPubKey));
    }

    #[test]
    fn slh_dsa_weight_budget_measurement() {
        use pqbit_core::{sign_pq, Transaction, TxIn, TxOut};
        let a = generate_pq_keypair(SigAlgo::SlhDsaSha2_128s).unwrap();
        let b = generate_pq_keypair(SigAlgo::SlhDsaSha2_128s).unwrap();
        let mut tx = Transaction {
            version: 1,
            inputs: vec![TxIn {
                prev_txid: [9u8; 32],
                vout: 0,
                signature: vec![],
            }],
            outputs: vec![TxOut {
                value: 50,
                pubkey: b.public_key.bytes.clone(),
            }],
            locktime: 0,
        };
        tx.inputs[0].signature =
            sign_pq(SigAlgo::SlhDsaSha2_128s, &a.secret_key.bytes, &tx.sighash()).unwrap();
        let w = tx_weight(&tx);
        println!(
            "SLH-DSA-SHA2-128s 1-in/1-out tx = {} WU (pk {} B, sig {} B); MAX_TX_WEIGHT={}",
            w,
            a.public_key.bytes.len(),
            tx.inputs[0].signature.len(),
            MAX_TX_WEIGHT
        );
        assert!(w < MAX_TX_WEIGHT);
        assert!(w > 7_000); // 7956 WU = 48.5x a 164 WU legacy 1-in/1-out spend
    }

    /// Measurement backing WHITEPAPER §4.1 / §9: SLH-DSA verification is
    /// hash-based and slower than ML-DSA, so worst-case block verification
    /// CPU is measured rather than assumed. Timing is printed, not asserted
    /// (machine-dependent); the test checks both schemes verify correctly.
    #[test]
    fn pq_verification_cost_measurement() {
        use std::time::Instant;
        let n = 20u32;
        let mut ml_us = 0u128;
        let mut slh_us = 0u128;
        for algo in [SigAlgo::MlDsa44, SigAlgo::SlhDsaSha2_128s] {
            let kp = generate_pq_keypair(algo).unwrap();
            let msg = b"pqbit verification cost probe";
            let sig = pqbit_core::sign_pq(algo, &kp.secret_key.bytes, msg).unwrap();
            let t0 = Instant::now();
            for _ in 0..n {
                assert!(pqbit_core::verify_pq(algo, &kp.public_key.bytes, msg, &sig).unwrap());
            }
            let us = t0.elapsed().as_micros() / n as u128;
            match algo {
                SigAlgo::MlDsa44 => {
                    ml_us = us;
                    assert_eq!(kp.public_key.bytes.len(), ML_DSA_44_PK_BYTES);
                    assert_eq!(sig.len(), ML_DSA_44_SIG_BYTES);
                }
                SigAlgo::SlhDsaSha2_128s => {
                    slh_us = us;
                    assert_eq!(kp.public_key.bytes.len(), SLH_DSA_SHA2_128S_PK_BYTES);
                    assert_eq!(sig.len(), pqbit_core::SLH_DSA_SHA2_128S_SIG_BYTES);
                }
            }
            println!(
                "verify {algo:?}: {us} us/tx (pk {} B, sig {} B)",
                kp.public_key.bytes.len(),
                sig.len()
            );
        }
        // Worst case at MAX_BLOCK_WEIGHT: 1-in/1-out 3800 WU (ML-DSA) or
        // 7956 WU (SLH-DSA) per spend, coinbase excluded.
        let ml_txs = MAX_BLOCK_WEIGHT / 3_800;
        let slh_txs = MAX_BLOCK_WEIGHT / 7_956;
        println!(
            "max-weight block verify budget: ML-DSA ~{} ms ({} txs), SLH-DSA ~{} ms ({} txs)",
            ml_txs as u128 * ml_us / 1000,
            ml_txs,
            slh_txs as u128 * slh_us / 1000,
            slh_txs
        );
    }

    #[test]
    fn fees_are_paid_to_miner_not_burned() {
        use pqbit_core::{sign_pq, Transaction, TxIn, TxOut};
        let a = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let b = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let mut st = ChainState::test_new(D);
        let cb1 = mine_block(
            Block {
                height: 1,
                prev_hash: String::new(),
                timestamp: 1_700_000_000,
                transactions: vec![coinbase(a.public_key.bytes.clone(), 50, 1)],
                utxo_root: String::new(),

                nonce: 0,
            },
            D,
            1_000_000,
        )
        .unwrap();
        st.apply_block(&cb1, 50).unwrap();

        // Spend 50 -> 40 (fee 10).
        let mut spend = Transaction {
            version: 1,
            inputs: vec![TxIn {
                prev_txid: cb1.transactions[0].sighash(),
                vout: 0,
                signature: vec![],
            }],
            outputs: vec![TxOut {
                value: 40,
                pubkey: b.public_key.bytes.clone(),
            }],
            locktime: 0,
        };
        spend.inputs[0].signature =
            sign_pq(SigAlgo::MlDsa44, &a.secret_key.bytes, &spend.sighash()).unwrap();
        assert_eq!(st.validate_spend(&spend), Ok(10));

        // Coinbase claiming reward + fee (60) is valid; supply = 50 + 60 = 110.
        let cb2 = mine_block(
            Block {
                height: 2,
                prev_hash: st.tip_hash.clone(),
                timestamp: 1_700_000_001,
                transactions: vec![coinbase(a.public_key.bytes.clone(), 60, 2), spend.clone()],
                utxo_root: String::new(),

                nonce: 0,
            },
            D,
            1_000_000,
        )
        .unwrap();
        st.apply_block(&cb2, 50).unwrap();
        assert_eq!(st.total_supply, 110);
        assert_eq!(st.balance_of(&b.public_key.bytes), 40);
        assert_eq!(st.balance_of(&a.public_key.bytes), 60);

        // Coinbase claiming more than reward + fees is rejected atomically.
        let mut st2 = ChainState::test_new(D);
        st2.apply_block(&cb1, 50).unwrap();
        let greedy = mine_block(
            Block {
                height: 2,
                prev_hash: st2.tip_hash.clone(),
                timestamp: 1_700_000_001,
                transactions: vec![coinbase(a.public_key.bytes.clone(), 61, 2), spend],
                utxo_root: String::new(),

                nonce: 0,
            },
            D,
            1_000_000,
        )
        .unwrap();
        assert_eq!(st2.apply_block(&greedy, 50), Err(NodeError::Overspend));
        assert_eq!(st2.tip_height, 1);
        assert_eq!(st2.total_supply, 50);
    }

    #[test]
    fn coinbase_extra_outputs_cannot_mint_unaccounted_supply() {
        use pqbit_core::TxOut;
        let a = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let b = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let mut st = ChainState::test_new(D);
        let mut cb = coinbase(a.public_key.bytes.clone(), 50, 1);
        cb.outputs.push(TxOut {
            value: 50,
            pubkey: b.public_key.bytes.clone(),
        });
        let blk = mine_block(
            Block {
                height: 1,
                prev_hash: String::new(),
                timestamp: 1_700_000_000,
                transactions: vec![cb],
                utxo_root: String::new(),

                nonce: 0,
            },
            D,
            1_000_000,
        )
        .unwrap();
        assert_eq!(st.apply_block(&blk, 50), Err(NodeError::BadCoinbase));
        assert_eq!(st.utxos.len(), 0);
        assert_eq!(st.total_supply, 0);
    }

    #[test]
    fn coinbase_must_bind_exact_block_height() {
        let a = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let mut st = ChainState::test_new(D);
        // Height-1 coinbase inside a height-1 block is canonical...
        let cb = coinbase(a.public_key.bytes.clone(), 50, 1);
        assert!(is_canonical_coinbase(&cb, 1));
        let b1 = mine_block(
            Block {
                height: 1,
                prev_hash: String::new(),
                timestamp: 1_700_000_000,
                transactions: vec![cb.clone()],
                utxo_root: String::new(),

                nonce: 0,
            },
            D,
            1_000_000,
        )
        .unwrap();
        st.apply_block(&b1, 50).unwrap();

        // ...but replaying it at height 2 (or with dirty filler bytes) fails.
        let b2 = mine_block(
            Block {
                height: 2,
                prev_hash: st.tip_hash.clone(),
                timestamp: 1_700_000_001,
                transactions: vec![cb],
                utxo_root: String::new(),

                nonce: 0,
            },
            D,
            1_000_000,
        )
        .unwrap();
        assert_eq!(st.apply_block(&b2, 50), Err(NodeError::BadCoinbase));
        let mut dirty = coinbase(a.public_key.bytes.clone(), 50, 2);
        dirty.inputs[0].prev_txid[31] = 1;
        assert!(!is_canonical_coinbase(&dirty, 2));
    }

    #[test]
    fn timestamp_bounds_reject_future_and_mtp_regressions() {
        let a = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut st = ChainState::test_new(D);
        // Far-future timestamp rejected immediately.
        let far = mine_block(
            Block {
                height: 1,
                prev_hash: String::new(),
                timestamp: now + MAX_FUTURE_SKEW_SECS + 10,
                transactions: vec![coinbase(a.public_key.bytes.clone(), 50, 1)],
                utxo_root: String::new(),

                nonce: 0,
            },
            D,
            1_000_000,
        )
        .unwrap();
        assert_eq!(st.apply_block(&far, 50), Err(NodeError::BadTimestamp));
        assert_eq!(st.tip_height, 0);

        // Build MTP_WINDOW canonical blocks with timestamps around `now`.
        for h in 1..=(MTP_WINDOW as u64) {
            let blk = mine_block(
                Block {
                    height: h,
                    prev_hash: st.tip_hash.clone(),
                    timestamp: now - 3600 + h * 60,
                    transactions: vec![coinbase(a.public_key.bytes.clone(), 50, h)],
                    utxo_root: String::new(),

                    nonce: 0,
                },
                D,
                1_000_000,
            )
            .unwrap();
            st.apply_block(&blk, 50).unwrap();
        }
        // Median of the last 11 is now - 3600 + 6*60; a stamp below it fails.
        let old = mine_block(
            Block {
                height: st.tip_height + 1,
                prev_hash: st.tip_hash.clone(),
                timestamp: now - 3600,
                transactions: vec![coinbase(a.public_key.bytes.clone(), 50, st.tip_height + 1)],
                utxo_root: String::new(),

                nonce: 0,
            },
            D,
            1_000_000,
        )
        .unwrap();
        assert_eq!(st.apply_block(&old, 50), Err(NodeError::BadTimestamp));
        // A stamp >= median passes.
        let good = mine_block(
            Block {
                height: st.tip_height + 1,
                prev_hash: st.tip_hash.clone(),
                timestamp: now - 3600 + (MTP_WINDOW as u64 + 1) * 60,
                transactions: vec![coinbase(a.public_key.bytes.clone(), 50, st.tip_height + 1)],
                utxo_root: String::new(),

                nonce: 0,
            },
            D,
            1_000_000,
        )
        .unwrap();
        st.apply_block(&good, 50).unwrap();
        assert_eq!(st.tip_height, MTP_WINDOW as u64 + 1);
        // Rollback removes the timestamp too (reorg-safe MTP window).
        assert_eq!(st.roll_back_one().unwrap().timestamp, good.timestamp);
    }

    #[test]
    fn timestamp_mtp_future_bound_is_wall_clock_independent() {
        let a = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut st = ChainState::test_new(D);
        for h in 1..=(MTP_WINDOW as u64) {
            let blk = mine_block(
                Block {
                    height: h,
                    prev_hash: st.tip_hash.clone(),
                    timestamp: now - 3600 + h * 60,
                    transactions: vec![coinbase(a.public_key.bytes.clone(), 50, h)],
                    utxo_root: String::new(),

                    nonce: 0,
                },
                D,
                1_000_000,
            )
            .unwrap();
            st.apply_block(&blk, 50).unwrap();
        }
        // Median of last 11 = now - 3600 + 6*60 = now - 3240.
        let mtp = now - 3600 + (MTP_WINDOW as u64 / 2 + 1) * 60;
        let prev = st.tip_hash.clone();
        let height = st.tip_height + 1;
        // MTP + 7200 + 10 is still <= wall_now + 7200, so the local-policy
        // check alone would accept it; deterministic consensus must reject it.
        let far = mine_block(
            Block {
                height,
                prev_hash: prev.clone(),
                timestamp: mtp + MAX_FUTURE_SKEW_SECS + 10,
                transactions: vec![coinbase(a.public_key.bytes.clone(), 50, height)],
                utxo_root: String::new(),

                nonce: 0,
            },
            D,
            1_000_000,
        )
        .unwrap();
        assert_eq!(st.apply_block(&far, 50), Err(NodeError::BadTimestamp));
        let edge = mine_block(
            Block {
                height,
                prev_hash: prev,
                timestamp: mtp + MAX_FUTURE_SKEW_SECS,
                transactions: vec![coinbase(a.public_key.bytes.clone(), 50, height)],
                utxo_root: String::new(),

                nonce: 0,
            },
            D,
            1_000_000,
        )
        .unwrap();
        st.apply_block(&edge, 50).unwrap();
    }

    #[test]
    fn block_hash_and_pow_commit_signature_bytes() {
        use pqbit_core::sign_pq;
        let a = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let b = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let mut st = ChainState::test_new(D);
        let cb1 = mine_block(
            Block {
                height: 1,
                prev_hash: String::new(),
                timestamp: 1_700_000_000,
                transactions: vec![coinbase(a.public_key.bytes.clone(), 50, 1)],
                utxo_root: String::new(),

                nonce: 0,
            },
            D,
            1_000_000,
        )
        .unwrap();
        st.apply_block(&cb1, 50).unwrap();
        let mut spend = Transaction {
            version: 1,
            inputs: vec![TxIn {
                prev_txid: cb1.transactions[0].sighash(),
                vout: 0,
                signature: vec![],
            }],
            outputs: vec![TxOut {
                value: 45,
                pubkey: b.public_key.bytes.clone(),
            }],
            locktime: 0,
        };
        spend.inputs[0].signature =
            sign_pq(SigAlgo::MlDsa44, &a.secret_key.bytes, &spend.sighash()).unwrap();
        let blk = mine_block(
            Block {
                height: 2,
                prev_hash: st.tip_hash.clone(),
                timestamp: 1_700_000_001,
                transactions: vec![coinbase(a.public_key.bytes.clone(), 55, 2), spend.clone()],
                utxo_root: String::new(),

                nonce: 0,
            },
            D,
            1_000_000,
        )
        .unwrap();
        let mut swapped = blk.clone();
        swapped.transactions[1].inputs[0].signature[0] ^= 1;
        assert_eq!(
            blk.transactions[1].sighash(),
            swapped.transactions[1].sighash(),
            "sighash / outpoint txid is unchanged"
        );
        assert_ne!(
            blk.hash(),
            swapped.hash(),
            "signature substitution must change the block hash and PoW preimage"
        );
        // Swapping witness bytes invalidates PoW outright; even if an attacker
        // re-mines that forged block, consensus still rejects the signature.
        assert_eq!(st.clone().apply_block(&swapped, 50), Err(NodeError::BadPoW));
        let forged = mine_block(swapped, D, 1_000_000).unwrap();
        assert_eq!(
            st.clone().apply_block(&forged, 50),
            Err(NodeError::BadSignature)
        );
        st.apply_block(&blk, 50).unwrap();
    }

    #[test]
    fn duplicate_inputs_inside_one_tx_are_rejected() {
        use pqbit_core::{sign_pq, TxIn};
        let a = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let b = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let mut st = ChainState::test_new(D);
        let cb = mine_block(
            Block {
                height: 1,
                prev_hash: String::new(),
                timestamp: 1_700_000_000,
                transactions: vec![coinbase(a.public_key.bytes.clone(), 50, 1)],
                utxo_root: String::new(),

                nonce: 0,
            },
            D,
            1_000_000,
        )
        .unwrap();
        st.apply_block(&cb, 50).unwrap();

        let prev = cb.transactions[0].sighash();
        let mut tx = Transaction {
            version: 1,
            inputs: vec![
                TxIn {
                    prev_txid: prev,
                    vout: 0,
                    signature: vec![],
                },
                TxIn {
                    prev_txid: prev,
                    vout: 0,
                    signature: vec![],
                },
            ],
            outputs: vec![TxOut {
                value: 90,
                pubkey: b.public_key.bytes.clone(),
            }],
            locktime: 0,
        };
        let sig = sign_pq(SigAlgo::MlDsa44, &a.secret_key.bytes, &tx.sighash()).unwrap();
        tx.inputs[0].signature = sig.clone();
        tx.inputs[1].signature = sig;
        // Mempool path (committed UTXO lookup) and in-block delta path must
        // both reject it as DoubleSpend — neither may count 50 + 50 = 100.
        assert_eq!(st.validate_spend(&tx), Err(NodeError::DoubleSpend));
        let blk = mine_block(
            Block {
                height: 2,
                prev_hash: st.tip_hash.clone(),
                timestamp: 1_700_000_001,
                transactions: vec![coinbase(a.public_key.bytes.clone(), 50, 2), tx],
                utxo_root: String::new(),

                nonce: 0,
            },
            D,
            1_000_000,
        )
        .unwrap();
        assert_eq!(st.apply_block(&blk, 50), Err(NodeError::DoubleSpend));
        assert_eq!(st.total_supply, 50);
    }

    #[test]
    fn spend_signed_for_other_network_is_rejected() {
        use pqbit_core::{sign_pq, Transaction, TxIn, TxOut};
        let a = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let b = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let mut st = ChainState::test_new_with_network(pqbit_core::NETWORK_ID_TESTNET, 4);
        let cb = Block {
            height: 1,
            prev_hash: String::new(),
            timestamp: 1_700_000_000,
            transactions: vec![coinbase(a.public_key.bytes.clone(), 50, 1)],
            utxo_root: String::new(),
            nonce: 0,
        };
        let cb = mine_block(cb, 4, 1_000_000).unwrap();
        st.apply_block(&cb, 50).unwrap();
        let prev = cb.transactions[0].sighash_with_network(pqbit_core::NETWORK_ID_TESTNET);
        let mut spend = Transaction {
            version: 1,
            inputs: vec![TxIn {
                prev_txid: prev,
                vout: 0,
                signature: vec![],
            }],
            outputs: vec![TxOut {
                value: 40,
                pubkey: b.public_key.bytes.clone(),
            }],
            locktime: 0,
        };
        // Signature made for mainnet must not authorize a testnet spend.
        spend.inputs[0].signature = sign_pq(
            SigAlgo::MlDsa44,
            &a.secret_key.bytes,
            &spend.sighash_with_network(pqbit_core::NETWORK_ID_MAINNET),
        )
        .unwrap();
        assert_eq!(st.validate_spend(&spend), Err(NodeError::BadSignature));
        spend.inputs[0].signature = sign_pq(
            SigAlgo::MlDsa44,
            &a.secret_key.bytes,
            &spend.sighash_with_network(pqbit_core::NETWORK_ID_TESTNET),
        )
        .unwrap();
        assert!(st.validate_spend(&spend).is_ok());
    }

    #[test]
    fn coinbase_maturity_enforced_at_100_blocks() {
        use pqbit_core::{sign_pq, Transaction, TxIn, TxOut};
        let a = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let b = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let mut st = ChainState::new_with_network(pqbit_core::NETWORK_ID_MAINNET, 4);
        let mut first_txid = [0u8; 32];
        for h in 1..=100u64 {
            let blk = Block {
                height: h,
                prev_hash: st.tip_hash.clone(),
                timestamp: 1_700_000_000 + h,
                transactions: vec![coinbase(a.public_key.bytes.clone(), 50, h)],
                utxo_root: String::new(),
                nonce: 0,
            };
            let blk = mine_block(blk, st.difficulty, 1_000_000).unwrap();
            if h == 1 {
                first_txid = blk.transactions[0].sighash_with_network(st.network_id);
            }
            st.apply_block(&blk, 50).unwrap();
        }
        let mut spend = Transaction {
            version: 1,
            inputs: vec![TxIn {
                prev_txid: first_txid,
                vout: 0,
                signature: vec![],
            }],
            outputs: vec![TxOut {
                value: 40,
                pubkey: b.public_key.bytes.clone(),
            }],
            locktime: 0,
        };
        spend.inputs[0].signature = sign_pq(
            SigAlgo::MlDsa44,
            &a.secret_key.bytes,
            &spend.sighash_with_network(st.network_id),
        )
        .unwrap();
        // At tip height 100 the block 1 coinbase is mature for block 101.
        assert!(st.validate_spend(&spend).is_ok());
        let blk = Block {
            height: 101,
            prev_hash: st.tip_hash.clone(),
            timestamp: 1_700_000_101,
            transactions: vec![coinbase(a.public_key.bytes.clone(), 50, 101), spend],
            utxo_root: String::new(),
            nonce: 0,
        };
        let blk = mine_block(blk, st.difficulty, 1_000_000).unwrap();
        assert!(st.apply_block(&blk, 50).is_ok());
    }

    #[test]
    fn immature_coinbase_spend_is_rejected() {
        use pqbit_core::{sign_pq, Transaction, TxIn, TxOut};
        let a = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let b = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let mut st = ChainState::new_with_network(pqbit_core::NETWORK_ID_MAINNET, 4);
        let blk1 = Block {
            height: 1,
            prev_hash: String::new(),
            timestamp: 1_700_000_001,
            transactions: vec![coinbase(a.public_key.bytes.clone(), 50, 1)],
            utxo_root: String::new(),
            nonce: 0,
        };
        let blk1 = mine_block(blk1, 4, 1_000_000).unwrap();
        let cb_txid = blk1.transactions[0].sighash_with_network(st.network_id);
        st.apply_block(&blk1, 50).unwrap();
        let mut spend = Transaction {
            version: 1,
            inputs: vec![TxIn {
                prev_txid: cb_txid,
                vout: 0,
                signature: vec![],
            }],
            outputs: vec![TxOut {
                value: 40,
                pubkey: b.public_key.bytes.clone(),
            }],
            locktime: 0,
        };
        spend.inputs[0].signature = sign_pq(
            SigAlgo::MlDsa44,
            &a.secret_key.bytes,
            &spend.sighash_with_network(st.network_id),
        )
        .unwrap();
        assert_eq!(st.validate_spend(&spend), Err(NodeError::ImmatureCoinbase));
        let blk2 = Block {
            height: 2,
            prev_hash: st.tip_hash.clone(),
            timestamp: 1_700_000_002,
            transactions: vec![coinbase(a.public_key.bytes.clone(), 50, 2), spend],
            utxo_root: String::new(),
            nonce: 0,
        };
        let blk2 = mine_block(blk2, st.difficulty, 1_000_000).unwrap();
        assert_eq!(st.apply_block(&blk2, 50), Err(NodeError::ImmatureCoinbase));
        assert_eq!(st.tip_height, 1);
    }

    #[test]
    fn subsidy_schedule_matches_genesis_params() {
        assert_eq!(block_subsidy(1), 0, "genesis mints nothing");
        assert_eq!(block_subsidy(2), 50 * 100_000_000);
        assert_eq!(block_subsidy(210_001), 50 * 100_000_000);
        assert_eq!(block_subsidy(210_002), 25 * 100_000_000);
        assert_eq!(block_subsidy(u64::MAX), 0);
    }

    #[test]
    fn testnet_genesis_is_deterministic_and_valid() {
        let g = genesis_block(Network::Testnet);
        assert_eq!(g.height, 1);
        assert!(g.prev_hash.is_empty());
        assert_eq!(g.transactions.len(), 1);
        assert_eq!(g.transactions[0].outputs[0].value, 0);
        assert!(g.meets_target(Network::Testnet.initial_difficulty()));
        assert_eq!(genesis_block(Network::Testnet).hash(), g.hash());
        assert_eq!(g.hash(), TESTNET_GENESIS_HASH);
        assert_eq!(g.nonce, TESTNET_GENESIS_NONCE);
        let (st, _) = ChainState::from_genesis(Network::Testnet);
        assert_eq!(st.tip_height, 1);
        assert_eq!(st.total_supply, 0);
    }

    #[test]
    fn mainnet_genesis_is_frozen() {
        let g = genesis_block(Network::Mainnet);
        assert_eq!(g.height, 1);
        assert_eq!(g.timestamp, MAINNET_GENESIS_TIMESTAMP);
        assert_eq!(g.timestamp, 1_798_761_600);
        assert_eq!(g.transactions[0].outputs[0].value, 0);
        assert_eq!(
            g.transactions[0].outputs[0].pubkey,
            hex::decode(MAINNET_GENESIS_PUBKEY_HEX).unwrap()
        );
        assert!(g.meets_target(Network::Mainnet.initial_difficulty()));
        assert_eq!(genesis_block(Network::Mainnet).hash(), g.hash());
        assert_eq!(g.hash(), MAINNET_GENESIS_HASH);
        assert_eq!(g.nonce, MAINNET_GENESIS_NONCE);
        let (st, _) = ChainState::from_genesis(Network::Mainnet);
        assert_eq!(st.tip_height, 1);
        assert_eq!(st.total_supply, 0);
    }
}
