//! pqbit-node crash-safe block log (append-only, checksummed, std-only).
//!
//! A node that keeps its chain only in RAM forgets every block on restart and
//! re-mines from genesis. The block log makes validated canonical blocks
//! durable without serializing the UTXO HashMap: blocks are the source of
//! truth, and boot replays them through the *full* consensus path (PoW, PQ
//! signatures, weight budget), rebuilding `utxos`, `total_supply` and the
//! undo log deterministically.
//!
//! Disk record format (little-endian):
//!
//! ```text
//! "PQBL" (4 B) | u32 payload_len | payload (net::encode_block) | sha256(payload)[0..8]
//! ```
//!
//! A torn trailing record (partial header, partial payload, or checksum
//! mismatch) is truncated back to the last valid record on open. Reorgs
//! replace the whole log via write-to-temp + fsync + atomic rename + dir
//! fsync, so a crash can never leave a half-rewritten chain on disk.

use crate::chain::Block;
use crate::net::{decode_block, encode_block};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Record magic: "PQBL" (pqbit block log).
pub const MAGIC: &[u8; 4] = b"PQBL";
/// Magic + u32 LE payload length.
const HEADER_LEN: usize = 8;
/// Truncated SHA-256 checksum trailing each payload.
const CKSUM_LEN: usize = 8;
/// Upper bound for one record payload (matches net::MAX_MSG).
const MAX_RECORD: usize = 4 * 1024 * 1024;

fn checksum(payload: &[u8]) -> [u8; 8] {
    let d = Sha256::digest(payload);
    let mut out = [0u8; 8];
    out.copy_from_slice(&d[..8]);
    out
}

/// Result of scanning a block log on disk.
#[derive(Debug)]
pub struct LoadResult {
    pub blocks: Vec<Block>,
    /// Number of bytes truncated from a torn / corrupt tail.
    pub truncated_bytes: u64,
    /// Byte offset of the last valid record boundary.
    pub valid_len: u64,
}

/// Scan `bytes` for valid records. Stops at the first malformed record.
fn scan(bytes: &[u8]) -> LoadResult {
    let mut blocks = Vec::new();
    let mut pos = 0usize;
    loop {
        let remaining = bytes.len() - pos;
        if remaining == 0 {
            break;
        }
        if remaining < HEADER_LEN + CKSUM_LEN || &bytes[pos..pos + 4] != MAGIC {
            break;
        }
        let len = u32::from_le_bytes(bytes[pos + 4..pos + 8].try_into().unwrap()) as usize;
        if len > MAX_RECORD || remaining < HEADER_LEN + len + CKSUM_LEN {
            break;
        }
        let payload = &bytes[pos + HEADER_LEN..pos + HEADER_LEN + len];
        let want = &bytes[pos + HEADER_LEN + len..pos + HEADER_LEN + len + CKSUM_LEN];
        if checksum(payload) != *want {
            break;
        }
        let Ok(block) = decode_block(payload) else {
            break;
        };
        blocks.push(block);
        pos += HEADER_LEN + len + CKSUM_LEN;
    }
    LoadResult {
        blocks,
        truncated_bytes: (bytes.len() - pos) as u64,
        valid_len: pos as u64,
    }
}

/// Open (creating if needed) a checksummed block log, repairing any torn tail.
pub struct BlockLog {
    path: PathBuf,
    file: File,
}

impl BlockLog {
    pub fn open(path: &Path) -> std::io::Result<Self> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        let res = scan(&bytes);
        if res.truncated_bytes > 0 {
            file.set_len(res.valid_len)?;
            file.sync_all()?;
        }
        file.seek(SeekFrom::End(0))?;
        Ok(Self::from_file(file, path.to_path_buf()))
    }

    /// Wrap an already-open file handle (used by tests to inject I/O errors
    /// without relying on OS-specific devices or exhausting disk space).
    pub fn from_file(file: File, path: PathBuf) -> Self {
        Self { path, file }
    }

    /// Read the valid prefix without modifying the file.
    pub fn load(path: &Path) -> std::io::Result<LoadResult> {
        let mut bytes = Vec::new();
        match File::open(path) {
            Ok(mut f) => {
                f.read_to_end(&mut bytes)?;
                Ok(scan(&bytes))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(LoadResult {
                blocks: Vec::new(),
                truncated_bytes: 0,
                valid_len: 0,
            }),
            Err(e) => Err(e),
        }
    }

    /// Append one validated canonical block and fsync before returning.
    pub fn append(&mut self, b: &Block) -> std::io::Result<()> {
        let payload = encode_block(b);
        let len = u32::try_from(payload.len())
            .map_err(|_| std::io::Error::other("record exceeds u32 length"))?;
        self.file.seek(SeekFrom::End(0))?;
        self.file.write_all(MAGIC)?;
        self.file.write_all(&len.to_le_bytes())?;
        self.file.write_all(&payload)?;
        self.file.write_all(&checksum(&payload))?;
        self.file.flush()?;
        self.file.sync_data()
    }

    /// Atomically replace the log with a new canonical chain (after a reorg).
    /// Write temp + fsync + rename + parent-dir fsync: no partial rewrite can
    /// ever be observed on disk.
    pub fn rewrite(&mut self, blocks: &[Block]) -> std::io::Result<()> {
        let tmp = self.path.with_extension("log.tmp");
        {
            let mut f = File::create(&tmp)?;
            for b in blocks {
                let payload = encode_block(b);
                let len = u32::try_from(payload.len())
                    .map_err(|_| std::io::Error::other("record exceeds u32 length"))?;
                f.write_all(MAGIC)?;
                f.write_all(&len.to_le_bytes())?;
                f.write_all(&payload)?;
                f.write_all(&checksum(&payload))?;
            }
            f.sync_all()?;
        }
        fs::rename(&tmp, &self.path)?;
        if let Some(dir) = self.path.parent() {
            if let Ok(d) = File::open(dir) {
                let _ = d.sync_all();
            }
        }
        self.file = OpenOptions::new().read(true).write(true).open(&self.path)?;
        self.file.seek(SeekFrom::End(0))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::{coinbase, mine_block, ChainState, NodeError};
    use pqbit_core::{generate_pq_keypair, sign_pq, SigAlgo, Transaction, TxIn, TxOut};
    use std::time::{SystemTime, UNIX_EPOCH};

    const D: u32 = 4;

    fn test_path(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("pqbit-log-{tag}-{nanos}.bin"))
    }

    fn chain_blocks(n: u64, seed: u64, pk: &[u8], reward: u64) -> Vec<Block> {
        let mut st = ChainState::test_new(D);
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
            let blk = mine_block(blk, D, 1_000_000).expect("mine");
            st.apply_block(&blk, reward).expect("apply");
            out.push(blk);
        }
        out
    }

    fn replay(blocks: &[Block], reward: u64) -> Result<ChainState, NodeError> {
        let mut st = ChainState::test_new(D);
        for b in blocks {
            st.apply_block(b, reward)?;
        }
        Ok(st)
    }

    #[test]
    fn append_and_load_roundtrip() {
        let path = test_path("roundtrip");
        let pk = generate_pq_keypair(SigAlgo::MlDsa44)
            .unwrap()
            .public_key
            .bytes;
        let blocks = chain_blocks(4, 0, &pk, 50);
        {
            let mut log = BlockLog::open(&path).unwrap();
            for b in &blocks {
                log.append(b).unwrap();
            }
        }
        let res = BlockLog::load(&path).unwrap();
        assert_eq!(res.truncated_bytes, 0);
        assert_eq!(res.blocks.len(), 4);
        assert_eq!(res.blocks[3].hash(), blocks[3].hash());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn torn_tail_is_truncated_and_append_recovers() {
        let path = test_path("torn");
        let pk = generate_pq_keypair(SigAlgo::MlDsa44)
            .unwrap()
            .public_key
            .bytes;
        let blocks = chain_blocks(2, 0, &pk, 50);
        {
            let mut log = BlockLog::open(&path).unwrap();
            log.append(&blocks[0]).unwrap();
            log.append(&blocks[1]).unwrap();
        }
        // Simulate a crash mid-write of the next record.
        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(b"PQBL\x20\x00\x00\x00partial").unwrap();
        drop(f);

        let res = BlockLog::load(&path).unwrap();
        assert_eq!(res.blocks.len(), 2);
        assert!(res.truncated_bytes > 0);
        {
            let mut log = BlockLog::open(&path).unwrap();
            let clean = fs::metadata(&path).unwrap().len();
            assert_eq!(clean, res.valid_len);
            log.append(&blocks[1].clone()).unwrap(); // append after repair
        }
        assert_eq!(BlockLog::load(&path).unwrap().blocks.len(), 3);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn bitflip_in_checksum_or_payload_stops_replay() {
        let path = test_path("bitflip");
        let pk = generate_pq_keypair(SigAlgo::MlDsa44)
            .unwrap()
            .public_key
            .bytes;
        let blocks = chain_blocks(3, 0, &pk, 50);
        {
            let mut log = BlockLog::open(&path).unwrap();
            for b in &blocks {
                log.append(b).unwrap();
            }
        }
        let mut bytes = fs::read(&path).unwrap();
        let second_start = HEADER_LEN
            + HEADER_LEN
            + u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize
            + CKSUM_LEN;
        bytes[second_start + HEADER_LEN + 3] ^= 0x01; // corrupt payload byte
        fs::write(&path, &bytes).unwrap();

        let res = BlockLog::load(&path).unwrap();
        assert_eq!(res.blocks.len(), 1, "valid prefix only");
        assert!(res.truncated_bytes > 0);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn rewrite_replaces_chain_atomically() {
        let path = test_path("rewrite");
        let pk = generate_pq_keypair(SigAlgo::MlDsa44)
            .unwrap()
            .public_key
            .bytes;
        let a = chain_blocks(5, 0, &pk, 50);
        let b = chain_blocks(7, 100_000, &pk, 50);
        {
            let mut log = BlockLog::open(&path).unwrap();
            for blk in &a {
                log.append(blk).unwrap();
            }
            log.rewrite(&b).unwrap();
        }
        let res = BlockLog::load(&path).unwrap();
        assert_eq!(res.truncated_bytes, 0);
        assert_eq!(res.blocks.len(), 7);
        assert_eq!(res.blocks[6].hash(), b[6].hash());
        assert!(!path.with_extension("log.tmp").exists());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn boot_replay_rebuilds_utxos_undo_and_spends() {
        let path = test_path("boot");
        let a = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let b = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let pk = a.public_key.bytes.clone();
        let blocks = chain_blocks(2, 0, &pk, 50);
        let mut st = replay(&blocks, 50).unwrap();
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
        let blk3 = Block {
            height: 3,
            prev_hash: st.tip_hash.clone(),
            timestamp: 1_700_000_003,
            transactions: vec![coinbase(pk, 50, 3), spend],
            utxo_root: String::new(),

            nonce: 0,
        };
        let blk3 = mine_block(blk3, D, 1_000_000).unwrap();
        st.apply_block(&blk3, 50).unwrap();

        {
            let mut log = BlockLog::open(&path).unwrap();
            for blk in &blocks {
                log.append(blk).unwrap();
            }
            log.append(&blk3).unwrap();
        }
        let loaded = BlockLog::load(&path).unwrap().blocks;
        let mut rebuilt = replay(&loaded, 50).unwrap();
        assert_eq!(rebuilt.tip_hash, st.tip_hash);
        assert_eq!(rebuilt.total_supply, st.total_supply);
        assert_eq!(rebuilt.utxos, st.utxos);
        assert_eq!(rebuilt.undo.len(), 3);
        assert_eq!(rebuilt.roll_back_to(2), 1);
        assert_eq!(rebuilt.utxos, replay(&blocks, 50).unwrap().utxos);
        fs::remove_file(path).unwrap();
    }
}
