//! pqbit-node p2p layer (phase 3).
//!
//! Honest scope:
//!   1. length-prefixed framing (4-byte LE) with a hard 4 MiB cap,
//!   2. magic/version handshake so two nodes can greet each other,
//!   3. Ping/Pong liveness,
//!   4. full-block PULL sync: `GetBlocks(from_height)` → every block above it,
//!   5. addr manager: GETADDR/ADDR exchange + self-announcement, so a node
//!      that only knows one peer learns the rest of the mesh,
//!   6. push/pull GOSSIP rounds: a node taller than its peer pushes blocks,
//!      a node shorter than its peer pulls them — every block is PQ-validated
//!      before it touches our chain,
//!   7. mempool relay: TX / GETMEMPOOL / MEMPOOL — a gossip round also syncs
//!      the transaction pool (every tx ML-DSA-validated before admission),
//!   8. `mine_one`: mine a fresh block on the current tip packing pooled
//!      transactions — the primitive behind `serve --keep-mining`.
//!
//! Deliberately NOT here yet: persistent connections, unsolicited re-relay
//! (periodic rounds propagate instead — bounded traffic), NAT traversal.
//! Boring, auditable, std-only.

#![allow(dead_code)]

use crate::chain::{mine_block, Block, ChainState, NodeError};
use crate::mempool::Mempool;
use crate::persist::BlockLog;
pub use crate::store::{BlockStore, MAX_FORK_BLOCKS};
use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Protocol magic: "PQBT".
pub const MAGIC: u32 = crate::chain::Network::Mainnet.magic();
/// Wire protocol version (bump on breaking change).
pub const VERSION: u32 = 5;
/// Hard cap for a single framed message (4 MiB; a full PQ block is far below).
pub const MAX_MSG: usize = 4 * 1024 * 1024;
/// Minimum encoded size of one element on the wire. Untrusted counts are
/// bounded against the remaining payload bytes BEFORE any allocation, so a
/// 4-byte count cannot amplify into a 4 MiB Vec capacity (OOM amplifier).
const MIN_BLOCK_BYTES: usize = 8 + 8 + 8 + 4 + 4; // height, ts, nonce, prev_hash len, ntx
const MIN_TX_BYTES: usize = 4 + 4 + 4 + 4; // version, locktime, nin, nout
const MIN_TXIN_BYTES: usize = 32 + 4 + 4; // prev_txid, vout, signature len
const MIN_TXOUT_BYTES: usize = 8 + 4; // value, pubkey len
/// Per-read timeout; a silent peer gets dropped instead of pinned.
pub const READ_TIMEOUT: Duration = Duration::from_secs(15);
/// Max entries an addr book will hold (mesh cap for v1).
pub const MAX_BOOK: usize = 512;
/// Max blocks in one MSG_BLOCKS batch (bounds per-message CPU).
pub const MAX_BLOCKS_PER_MSG: usize = 256;
/// Encoded byte budget for one MSG_BLOCKS payload, leaving room for the
/// message-type byte and 4-byte frame length under MAX_MSG.
const MAX_BLOCKS_BATCH_BYTES: usize = MAX_MSG - 64;
/// Max addrs accepted in one ADDR message.
pub const MAX_ADDR_MSG: usize = 1024;
/// Max concurrent inbound P2P connections (one thread each). Excess
/// connections are dropped before a thread is spawned, so slow-loris floods
/// cannot exhaust memory/threads regardless of source IP.
pub const MAX_INBOUND_CONNS: usize = 256;
/// Max concurrent status/explorer HTTP connections (local-only endpoint).
pub const MAX_STATUS_CONNS: usize = 32;

pub const MSG_HANDSHAKE: u8 = 0x01;
pub const MSG_PING: u8 = 0x02;
pub const MSG_PONG: u8 = 0x03;
pub const MSG_GETBLOCKS: u8 = 0x04;
pub const MSG_BLOCKS: u8 = 0x05;
pub const MSG_GETADDR: u8 = 0x06;
pub const MSG_ADDR: u8 = 0x07;
pub const MSG_TX: u8 = 0x08;
pub const MSG_GETMEMPOOL: u8 = 0x09;
pub const MSG_MEMPOOL: u8 = 0x0A;

/// Errors the p2p layer can surface.
#[derive(Debug)]
pub enum NetError {
    Io(std::io::Error),
    /// Frame larger than MAX_MSG.
    TooLarge,
    /// Payload ended mid-field.
    Truncated,
    /// Peer magic mismatch.
    BadMagic,
    /// Message type byte we do not know.
    UnknownMsg(u8),
    /// Peer sent a block our chain rejected (PQ/PoW/chaining).
    BadBlock(NodeError),
    /// Connection rejected by inbound rate limiting.
    RateLimited,
}

impl std::fmt::Display for NetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NetError::Io(e) => write!(f, "io: {e}"),
            NetError::TooLarge => write!(f, "frame exceeds MAX_MSG"),
            NetError::Truncated => write!(f, "payload truncated mid-field"),
            NetError::BadMagic => write!(f, "peer magic mismatch"),
            NetError::UnknownMsg(k) => write!(f, "unknown message type 0x{k:02x}"),
            NetError::BadBlock(e) => write!(f, "peer sent invalid block: {e}"),
            NetError::RateLimited => write!(f, "connection rate limited"),
        }
    }
}
impl std::error::Error for NetError {}
impl From<std::io::Error> for NetError {
    fn from(e: std::io::Error) -> Self {
        NetError::Io(e)
    }
}

// ---------------------------------------------------------------------------
// framing
// ---------------------------------------------------------------------------

/// Read one length-prefixed frame (4-byte LE length + payload).
pub fn read_frame(r: &mut impl Read) -> Result<Vec<u8>, NetError> {
    let mut lenb = [0u8; 4];
    r.read_exact(&mut lenb)?;
    let len = u32::from_le_bytes(lenb) as usize;
    if len > MAX_MSG {
        return Err(NetError::TooLarge);
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

/// Write one length-prefixed frame.
pub fn write_frame(w: &mut impl Write, data: &[u8]) -> Result<(), NetError> {
    if data.len() > MAX_MSG {
        return Err(NetError::TooLarge);
    }
    w.write_all(&(data.len() as u32).to_le_bytes())?;
    w.write_all(data)?;
    w.flush()?;
    Ok(())
}

/// A decoded wire message: 1 type byte + payload.
pub struct Message {
    pub kind: u8,
    pub payload: Vec<u8>,
}

pub fn read_message(r: &mut impl Read) -> Result<Message, NetError> {
    let buf = read_frame(r)?;
    if buf.is_empty() {
        return Err(NetError::Truncated);
    }
    Ok(Message {
        kind: buf[0],
        payload: buf[1..].to_vec(),
    })
}

pub fn write_message(w: &mut impl Write, kind: u8, payload: &[u8]) -> Result<(), NetError> {
    // Reject before allocating a copy of an oversized payload: one
    // GETMEMPOOL from a peer must never trigger a 100+ MiB scratch buffer.
    if payload.len() >= MAX_MSG {
        return Err(NetError::TooLarge);
    }
    let mut buf = Vec::with_capacity(payload.len() + 1);
    buf.push(kind);
    buf.extend_from_slice(payload);
    write_frame(w, &buf)
}

// ---------------------------------------------------------------------------
// payload codecs (explicit, no serde: the wire format is the spec)
// ---------------------------------------------------------------------------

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
}

fn push_u32(o: &mut Vec<u8>, v: u32) {
    o.extend_from_slice(&v.to_le_bytes());
}
fn push_u64(o: &mut Vec<u8>, v: u64) {
    o.extend_from_slice(&v.to_le_bytes());
}
fn push_bytes(o: &mut Vec<u8>, v: &[u8]) {
    push_u32(o, v.len() as u32);
    o.extend_from_slice(v);
}

pub fn encode_handshake(magic: u32, version: u32, best_height: u64) -> Vec<u8> {
    let mut o = Vec::with_capacity(16);
    push_u32(&mut o, magic);
    push_u32(&mut o, version);
    push_u64(&mut o, best_height);
    o
}

/// (magic, version, best_height)
pub fn decode_handshake(p: &[u8]) -> Result<(u32, u32, u64), NetError> {
    let mut r = Reader::new(p);
    Ok((r.u32()?, r.u32()?, r.u64()?))
}

pub fn encode_u64(v: u64) -> Vec<u8> {
    v.to_le_bytes().to_vec()
}

pub fn decode_u64(p: &[u8]) -> Result<u64, NetError> {
    Reader::new(p).u64()
}

/// Canonical block encoding (matches `Block` field order, no compression).
pub fn encode_block(b: &Block) -> Vec<u8> {
    let mut o = Vec::new();
    push_u64(&mut o, b.height);
    push_u64(&mut o, b.timestamp);
    push_u64(&mut o, b.nonce);
    push_bytes(&mut o, b.prev_hash.as_bytes());
    push_bytes(&mut o, b.utxo_root.as_bytes());
    push_u32(&mut o, b.transactions.len() as u32);
    for tx in &b.transactions {
        push_u32(&mut o, tx.version);
        push_u32(&mut o, tx.locktime);
        push_u32(&mut o, tx.inputs.len() as u32);
        for i in &tx.inputs {
            o.extend_from_slice(&i.prev_txid);
            push_u32(&mut o, i.vout);
            push_bytes(&mut o, &i.signature);
        }
        push_u32(&mut o, tx.outputs.len() as u32);
        for out in &tx.outputs {
            push_u64(&mut o, out.value);
            push_bytes(&mut o, &out.pubkey);
        }
    }
    o
}

pub fn decode_block(d: &[u8]) -> Result<Block, NetError> {
    read_block(&mut Reader::new(d))
}

fn read_block(r: &mut Reader<'_>) -> Result<Block, NetError> {
    let height = r.u64()?;
    let timestamp = r.u64()?;
    let nonce = r.u64()?;
    let prev_hash = String::from_utf8(r.bytes()?).map_err(|_| NetError::Truncated)?;
    let utxo_root = String::from_utf8(r.bytes()?).map_err(|_| NetError::Truncated)?;
    let ntx = r.u32()? as usize;
    if ntx > r.remaining() / MIN_TX_BYTES {
        return Err(NetError::Truncated);
    }
    let mut transactions = Vec::new();
    for _ in 0..ntx {
        let version = r.u32()?;
        let locktime = r.u32()?;
        let nin = r.u32()? as usize;
        if nin > r.remaining() / MIN_TXIN_BYTES {
            return Err(NetError::Truncated);
        }
        let mut inputs = Vec::new();
        for _ in 0..nin {
            let mut prev_txid = [0u8; 32];
            prev_txid.copy_from_slice(r.take(32)?);
            let vout = r.u32()?;
            let signature = r.bytes()?;
            inputs.push(pqbit_core::TxIn {
                prev_txid,
                vout,
                signature,
            });
        }
        let nout = r.u32()? as usize;
        if nout > r.remaining() / MIN_TXOUT_BYTES {
            return Err(NetError::Truncated);
        }
        let mut outputs = Vec::new();
        for _ in 0..nout {
            let value = r.u64()?;
            let pubkey = r.bytes()?;
            outputs.push(pqbit_core::TxOut { value, pubkey });
        }
        transactions.push(pqbit_core::Transaction {
            version,
            inputs,
            outputs,
            locktime,
        });
    }
    Ok(Block {
        height,
        prev_hash,
        timestamp,
        transactions,
        nonce,
        utxo_root,
    })
}

/// Select a bounded batch of blocks above `from_height` whose encoded
/// MSG_BLOCKS payload fits in one frame. A single ML-DSA block is kilobytes,
/// so an unbounded reply eventually exceeds MAX_MSG and breaks chain sync.
#[cfg_attr(not(test), allow(dead_code))]
fn block_batch(blocks: &[Block], from_height: u64) -> Vec<Block> {
    let mut batch = Vec::new();
    let mut bytes = 4usize; // u32 block count
    for b in blocks {
        if b.height <= from_height || batch.len() >= MAX_BLOCKS_PER_MSG {
            continue;
        }
        let size = encode_block(b).len();
        if bytes + size > MAX_BLOCKS_BATCH_BYTES {
            break;
        }
        bytes += size;
        batch.push(b.clone());
    }
    batch
}

/// Select a bounded batch of *canonical* blocks above `from_height` in
/// height order. The fork stash can hold PoW-valid stashed blocks with heights
/// above our tip; serving those in sync replies let a peer's sync cursor jump
/// past unapplied canonical blocks and stall a pull. Walk only the canonical
/// hash chain ending at `tip_hash`.
fn block_batch_canonical(store: &BlockStore, tip_hash: &str, from_height: u64) -> Vec<Block> {
    let Some(hashes) = store.canonical_hashes(tip_hash) else {
        return Vec::new();
    };
    let mut batch = Vec::new();
    let mut bytes = 4usize; // u32 block count
    for h in &hashes {
        let Some(b) = store.get(h) else { continue };
        if b.height <= from_height {
            continue;
        }
        if batch.len() >= MAX_BLOCKS_PER_MSG {
            break;
        }
        let size = encode_block(b).len();
        if bytes + size > MAX_BLOCKS_BATCH_BYTES {
            break;
        }
        bytes += size;
        batch.push(b.clone());
    }
    batch
}

/// Encode at most `max_payload` bytes of pooled txs in first-seen order as a
/// `MSG_MEMPOOL` payload. With 4,096 slots × up to 64 KB of PQ signatures, a
/// full `encode_all` reply would exceed the 4 MiB frame cap; capping the batch
/// keeps GETMEMPOOL replies bounded and peer-reject-free.
fn mempool_batch(pool: &Mempool, max_payload: usize) -> Vec<u8> {
    let mut o = Vec::new();
    push_u32(&mut o, 0);
    let mut count = 0u32;
    for tx in pool.txs() {
        let enc = crate::mempool::encode_tx(tx);
        if o.len() + 4 + enc.len() > max_payload {
            break;
        }
        o.extend_from_slice(&enc);
        count += 1;
    }
    o[0..4].copy_from_slice(&count.to_le_bytes());
    o
}

pub fn encode_blocks(blocks: &[Block]) -> Vec<u8> {
    let mut o = Vec::new();
    push_u32(&mut o, blocks.len() as u32);
    for b in blocks {
        o.extend_from_slice(&encode_block(b));
    }
    o
}

pub fn decode_blocks(p: &[u8]) -> Result<Vec<Block>, NetError> {
    let mut r = Reader::new(p);
    let n = r.u32()? as usize;
    // Cap the count before decoding: a 4 MiB payload of 32-byte minimal block
    // headers would otherwise allocate ~131k Block values before the caller's
    // MAX_BLOCKS_PER_MSG check runs.
    if n > MAX_BLOCKS_PER_MSG {
        return Err(NetError::TooLarge);
    }
    if n > r.remaining() / MIN_BLOCK_BYTES {
        return Err(NetError::Truncated);
    }
    let mut out = Vec::new();
    for _ in 0..n {
        out.push(read_block(&mut r)?);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// addr codec
// ---------------------------------------------------------------------------

/// ADDR payload: u32 count + count × length-prefixed "ip:port" strings.
pub fn encode_addrs(addrs: &[String]) -> Vec<u8> {
    let mut o = Vec::new();
    push_u32(&mut o, addrs.len() as u32);
    for a in addrs {
        push_bytes(&mut o, a.as_bytes());
    }
    o
}

pub fn decode_addrs(p: &[u8]) -> Result<Vec<String>, NetError> {
    let mut r = Reader::new(p);
    let n = r.u32()? as usize;
    if n > MAX_ADDR_MSG {
        return Err(NetError::TooLarge);
    }
    let mut out = Vec::with_capacity(n.min(64));
    for _ in 0..n {
        let s = String::from_utf8(r.bytes()?).map_err(|_| NetError::Truncated)?;
        out.push(s);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// addr book
// ---------------------------------------------------------------------------

/// Peer address book: addr → last-seen (UNIX secs). Self-announcement plus
/// GETADDR gossip makes a one-seed node discover the rest of the mesh.
///
/// PERSISTENT PEER STORE (Q1 milestone): when built `with_persistence`, the
/// book survives restarts. Plain-text file, one `last_seen addr` per line —
/// no serde, per repo rules. Writes are atomic (tmp + rename) and flushed
/// after every merge batch (and on drop); a corrupt or missing file loads as
/// an empty book — the mesh re-discovers peers anyway, so fail-open is safe.
#[derive(Default)]
pub struct AddrBook {
    map: HashMap<String, u64>,
    persist_path: Option<PathBuf>,
    dirty: bool,
}

impl AddrBook {
    pub fn new() -> Self {
        Self::default()
    }

    /// In-memory book that loads (and later flushes to) `path`.
    pub fn with_persistence(path: &Path) -> Self {
        let mut book = Self {
            map: HashMap::new(),
            persist_path: Some(path.to_path_buf()),
            dirty: false,
        };
        match std::fs::read_to_string(path) {
            Ok(raw) => {
                for line in raw.lines() {
                    let mut parts = line.splitn(2, ' ');
                    let (seen, addr) = match (parts.next(), parts.next()) {
                        (Some(s), Some(a)) if !a.is_empty() => (s, a),
                        _ => continue, // junk line: skip, don't poison the book
                    };
                    let seen: u64 = match seen.parse() {
                        Ok(v) => v,
                        Err(_) => continue,
                    };
                    if Self::addr_sane(addr) && book.map.len() < MAX_BOOK {
                        book.map.insert(addr.to_string(), seen);
                    }
                }
            }
            // missing file = first run; unreadable = warn but continue (mesh
            // re-discovers peers, so an empty book is never fatal)
            Err(e) if e.kind() != ErrorKind::NotFound => {
                eprintln!("pqbit-net: peer store unreadable ({}): {e}", path.display());
            }
            Err(_) => {}
        }
        book
    }

    /// Accept only canonical `SocketAddr` spellings with a real port and a
    /// specified IP. A loose "contains ':'" check let peers stuff the 512-slot
    /// book with junk (`::::`, `999.999.999.999:0`, non-canonical IPv6 forms)
    /// and crowd out reachable nodes. Canonical spelling also collapses alias
    /// duplicates into one entry.
    fn addr_sane(addr: &str) -> bool {
        if addr.is_empty() || addr.len() > 64 {
            return false;
        }
        match addr.parse::<std::net::SocketAddr>() {
            Ok(sa) => sa.port() != 0 && !sa.ip().is_unspecified() && sa.to_string() == addr,
            Err(_) => false,
        }
    }

    /// Merge one addr. Returns true if it was new. Rejects junk and, when the
    /// book is full, unknown addrs (known ones just get their last-seen bumped).
    pub fn merge(&mut self, addr: &str, now: u64) -> bool {
        if !Self::addr_sane(addr) {
            return false;
        }
        if let Some(seen) = self.map.get_mut(addr) {
            *seen = now;
            self.dirty = true;
            return false;
        }
        if self.map.len() >= MAX_BOOK {
            return false;
        }
        self.map.insert(addr.to_string(), now);
        self.dirty = true;
        true
    }

    /// Write the book to disk if it changed. Atomic: tmp file + rename.
    pub fn flush(&mut self) {
        let Some(path) = &self.persist_path else {
            return;
        };
        if !self.dirty {
            return;
        }
        let mut body = String::with_capacity(self.map.len() * 32);
        for (addr, seen) in &self.map {
            body.push_str(&seen.to_string());
            body.push(' ');
            body.push_str(addr);
            body.push('\n');
        }
        let tmp = path.with_extension("txt.tmp");
        if std::fs::write(&tmp, body)
            .and_then(|_| std::fs::rename(&tmp, path))
            .is_ok()
        {
            self.dirty = false;
        }
    }

    pub fn addrs(&self) -> Vec<String> {
        self.map.keys().cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

impl Drop for AddrBook {
    fn drop(&mut self) {
        self.flush();
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// inbound rate limiting (Q1 milestone)
// ---------------------------------------------------------------------------

/// Max inbound connections accepted per sliding window, per peer IP.
/// Generous enough for our own gossip cadence (a 2 s interval is ~30 conns
/// per minute) while stopping floods of hundreds.
pub const MAX_CONN_PER_WINDOW: usize = 30;
/// Sliding window length in seconds.
pub const WINDOW_SECS: u64 = 60;
/// Hard cap of tracked peer IPs (memory guard): beyond this the oldest-touched
/// entry is evicted — an attacker cannot grow the map without talking, and
/// talking is itself rate-limited.
pub const MAX_TRACKED_PEERS: usize = 4096;

/// Sliding-window inbound connection limiter, keyed by peer IP. Std-only,
/// no dependencies; state is per node (each `NodeState` owns one).
#[derive(Default)]
pub struct RateLimiter {
    /// peer ip -> timestamps (unix secs, ascending) of accepted connections
    hits: HashMap<String, Vec<u64>>,
    max_per_window: usize,
    window_secs: u64,
    max_tracked: usize,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self::with_limits(MAX_CONN_PER_WINDOW, WINDOW_SECS, MAX_TRACKED_PEERS)
    }

    /// Explicit limits (the knob tests — and a future config flag — turn).
    pub fn with_limits(max_per_window: usize, window_secs: u64, max_tracked: usize) -> Self {
        Self {
            hits: HashMap::new(),
            max_per_window,
            window_secs,
            max_tracked,
        }
    }

    /// May this inbound connection be accepted? Lazily prunes the peer's
    /// timestamps; evicts the oldest-touched peer when the map is full.
    pub fn allow(&mut self, ip: &str, now: u64) -> bool {
        let cutoff = now.saturating_sub(self.window_secs);
        if let Some(ts) = self.hits.get_mut(ip) {
            ts.retain(|&t| t > cutoff);
            if ts.len() >= self.max_per_window {
                return false;
            }
            ts.push(now);
            return true;
        }
        if self.hits.len() >= self.max_tracked {
            // evict the peer whose newest hit is oldest (least recently active)
            if let Some(oldest) = self
                .hits
                .iter()
                .min_by_key(|(_, ts)| ts.last().copied().unwrap_or(0))
                .map(|(k, _)| k.clone())
            {
                self.hits.remove(&oldest);
            }
        }
        self.hits.insert(ip.to_string(), vec![now]);
        true
    }

    /// How many IPs are currently tracked (observability / tests).
    pub fn tracked(&self) -> usize {
        self.hits.len()
    }

    /// Accepted-and-unexpired connection count for one IP (tests).
    pub fn recent_hits(&self, ip: &str, now: u64) -> usize {
        let cutoff = now.saturating_sub(self.window_secs);
        self.hits
            .get(ip)
            .map(|ts| ts.iter().filter(|&&t| t > cutoff).count())
            .unwrap_or(0)
    }
}

// ---------------------------------------------------------------------------
// node state
// ---------------------------------------------------------------------------

/// Everything a connection handler or gossip round needs. All shared state is
/// behind Arc<Mutex<…>> so inbound threads and the gossiper see one node.
#[derive(Clone)]
pub struct NodeState {
    /// Consensus network for magic/handshake checks.
    pub network: crate::chain::Network,
    /// The addr we advertise to peers ("ip:port" they can dial back).
    pub listen: String,
    /// Coinbase reward cap (validation parameter for test fixtures).
    pub reward: u64,
    /// When true, validate/mine with block_subsidy(height) instead of `reward`.
    pub consensus_reward: bool,
    /// Hash-indexed validated block store + bounded fork stash (reorg v2).
    pub blocks: Arc<Mutex<BlockStore>>,
    /// The authoritative chain state (UTXO set + tip).
    pub chain: Arc<Mutex<ChainState>>,
    /// Known peer addresses.
    pub book: Arc<Mutex<AddrBook>>,
    /// Unconfirmed transaction pool.
    pub pool: Arc<Mutex<Mempool>>,
    /// Coinbase paying key (mining + announce identity).
    pub miner_key: Arc<Vec<u8>>,
    /// Inbound connection limiter (per node).
    pub rate: Arc<Mutex<RateLimiter>>,
    /// Optional crash-safe on-disk canonical block log (`serve --chain-file`).
    pub chain_log: Arc<Mutex<Option<BlockLog>>>,
    /// Serializes block ingestion across P2P connection threads so chain,
    /// store, and durable log always advance in the same order.
    pub ingest: Arc<Mutex<()>>,
}

impl NodeState {
    pub fn reward_at(&self, height: u64) -> u64 {
        if self.consensus_reward {
            crate::chain::block_subsidy(height)
        } else {
            self.reward
        }
    }

    pub fn best_height(&self) -> u64 {
        self.chain.lock().expect("chain poisoned").tip_height
    }

    /// Append one canonical block to the durable log, if enabled.
    fn append_log_block(&self, b: &Block) -> Result<(), NetError> {
        if let Some(log) = self.chain_log.lock().expect("log poisoned").as_mut() {
            log.append(b)?;
        }
        Ok(())
    }

    /// Atomically replace the durable log with the new canonical chain.
    fn rewrite_log(&self, blocks: &[Block]) -> Result<(), NetError> {
        if let Some(log) = self.chain_log.lock().expect("log poisoned").as_mut() {
            log.rewrite(blocks)?;
        }
        Ok(())
    }

    /// Store a block that does not extend our tip (a fork sibling). Kept in a
    /// hash-indexed stash bounded by MAX_FORK_BLOCKS non-canonical blocks;
    /// when full, the oldest stashed sibling is evicted (canonical blocks are
    /// never evicted). O(1) duplicate check, no linear scan.
    fn stash_block(&self, b: &Block) {
        self.blocks
            .lock()
            .expect("store poisoned")
            .insert(b.clone());
    }

    /// Validate + apply one incoming block (reorg v2).
    ///
    /// Fork choice: a block is applied when it extends our tip. A same-height
    /// sibling is stashed. A strictly taller branch whose ancestors are all
    /// known triggers a REORG via the UTXO undo log: we roll back only to the
    /// fork point, validate/apply only the new suffix, and atomically restore
    /// the old tip if any new block fails. Only transactions from *actually
    /// disconnected canonical blocks* return to the mempool (v1 wrongly swept
    /// every non-branch block in the store, including unvalidated stashed
    /// siblings, burning ML-DSA verification CPU). Competing forks stay in the
    /// hash-indexed store instead of being wiped.
    pub fn apply_incoming(&self, incoming: &Block) -> Result<(), NetError> {
        // Multiple P2P connection threads ingest concurrently. Without one
        // ingestion lock, thread A could commit a block to `chain`, thread B
        // could commit its child to `chain`/`store`/durable log first, and A's
        // later log append would write the parent *after* the child — breaking
        // boot replay. Serialize all chain/store/log transitions together.
        let _ingest = self.ingest.lock().expect("ingest poisoned");
        let (tip_height, tip_hash, difficulty) = {
            let chain = self.chain.lock().expect("chain poisoned");
            (chain.tip_height, chain.tip_hash.clone(), chain.difficulty)
        };
        // Cheap PoW gate BEFORE touching any shared state: forged siblings and
        // push floods must cost the sender real work, not just a TCP connect.
        if !incoming.meets_target(difficulty) {
            return Err(NetError::BadBlock(NodeError::BadPoW));
        }
        let in_hash = incoming.hash(); // computed once, cached in the store
        if incoming.height <= tip_height {
            // same height, different hash → fork sibling: stash it
            if incoming.height == tip_height && in_hash != tip_hash {
                self.stash_block(incoming);
            }
            return Ok(());
        }
        if incoming.prev_hash == tip_hash {
            // clean extension: record the store state so a durable-log failure
            // can roll back memory to exactly the pre-block state (no silent
            // divergence between RAM and chain.bin).
            let (store_len_before, old_hashes) = {
                let store = self.blocks.lock().expect("store poisoned");
                (
                    store.len(),
                    store.canonical_hashes(&tip_hash).unwrap_or_default(),
                )
            };
            {
                let mut chain = self.chain.lock().expect("chain poisoned");
                chain
                    .apply_block(incoming, self.reward_at(incoming.height))
                    .map_err(NetError::BadBlock)?;
            }
            self.blocks
                .lock()
                .expect("store poisoned")
                .push_canonical(incoming.clone());
            if let Err(e) = self.append_log_block(incoming) {
                let _ = self.chain.lock().expect("chain poisoned").roll_back_one();
                let mut store = self.blocks.lock().expect("store poisoned");
                store.truncate_to_len(store_len_before);
                store.set_canonical(&old_hashes);
                return Err(e);
            }
            return Ok(());
        }
        // Taller but not chaining on our tip → possible reorg. The incoming
        // branch must already be fully known in our hash-indexed store, chained
        // back to genesis. A gap larger than the bound cannot be complete.
        if incoming.height - tip_height > MAX_FORK_BLOCKS as u64 {
            self.stash_block(incoming);
            return Ok(());
        }
        let ordered = {
            let store = self.blocks.lock().expect("store poisoned");
            let Some(mut ancestors) = store.ancestors_of(&incoming.prev_hash) else {
                drop(store);
                self.stash_block(incoming);
                return Ok(());
            };
            ancestors.push(incoming.clone());
            ancestors
        };
        // Current canonical chain (genesis-side first), needed for exact
        // orphaned-tx extraction and atomic restore on a bad new block.
        let (old_branch, store_len_before, old_hashes) = {
            let store = self.blocks.lock().expect("store poisoned");
            let Some(chain) = store.canonical_chain(&tip_hash) else {
                drop(store);
                self.stash_block(incoming);
                return Ok(());
            };
            (
                chain,
                store.len(),
                store.canonical_hashes(&tip_hash).unwrap_or_default(),
            )
        };
        // REORG: undo log roll back to the common prefix, then apply only the
        // new suffix (our difficulty + reward, atomic on failure).
        let disconnected = {
            let consensus = self.consensus_reward;
            let base = self.reward;
            let reward_at = |h: u64| {
                if consensus {
                    crate::chain::block_subsidy(h)
                } else {
                    base
                }
            };
            let mut chain = self.chain.lock().expect("chain poisoned");
            chain
                .reorg_to_with_reward(&ordered, &old_branch, reward_at)
                .map_err(NetError::BadBlock)?
        };
        let new_hashes: Vec<String> = ordered.iter().map(|b| b.hash()).collect();
        {
            let mut store = self.blocks.lock().expect("store poisoned");
            for b in &ordered {
                store.push_canonical(b.clone()); // adds any not-yet-stored tip
            }
            store.set_canonical(&new_hashes); // stashed forks survive the reorg
        }
        if let Err(e) = self.rewrite_log(&ordered) {
            // Durable rewrite failed (e.g. ENOSPC): restore the old canonical
            // tip in memory so RAM never claims blocks absent from chain.bin.
            let common = old_branch.len().saturating_sub(disconnected);
            {
                let mut chain = self.chain.lock().expect("chain poisoned");
                chain.roll_back_to(common as u64);
                for old in &old_branch[common..] {
                    let reward = self.reward_at(old.height);
                    let _ = chain.apply_block(old, reward);
                }
            }
            let mut store = self.blocks.lock().expect("store poisoned");
            store.truncate_to_len(store_len_before);
            store.set_canonical(&old_hashes);
            return Err(e);
        }
        // Only transactions from blocks we actually disconnected return to
        // the mempool; stashed sibling blocks are NOT canonical.
        if disconnected > 0 {
            let fork_height = tip_height - disconnected as u64;
            let orphaned_txs: Vec<pqbit_core::Transaction> = old_branch[fork_height as usize..]
                .iter()
                .flat_map(|b| b.transactions.iter().skip(1).cloned())
                .collect();
            // Lock order is chain → pool everywhere (mine_one and the status
            // endpoint hold chain while taking pool; taking pool first here
            // could deadlock with them).
            let chain = self.chain.lock().expect("chain poisoned");
            let mut pool = self.pool.lock().expect("pool poisoned");
            for tx in &orphaned_txs {
                let _ = pool.accept(tx, &chain);
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// connection handler
// ---------------------------------------------------------------------------

/// Serve one connection: handshake, then answer Ping / GetBlocks / GetAddr,
/// merge announced addrs, and accept pushed blocks (validated) until EOF.
pub fn handle_conn(mut stream: TcpStream, state: &NodeState) -> Result<(), NetError> {
    // inbound rate limit first: even a handshake flood burns one bucket entry
    // per IP, not memory, and over-limit peers are dropped before any work
    {
        let peer_ip = stream
            .peer_addr()
            .map(|a| a.ip().to_string())
            .unwrap_or_default();
        let mut lim = state.rate.lock().expect("rate poisoned");
        if !lim.allow(&peer_ip, now_unix()) {
            return Err(NetError::RateLimited);
        }
    }
    stream.set_read_timeout(Some(READ_TIMEOUT))?;
    let m = read_message(&mut stream)?;
    if m.kind != MSG_HANDSHAKE {
        return Err(NetError::UnknownMsg(m.kind));
    }
    let expected_magic = state.network.magic();
    let (magic, _version, _their_height) = decode_handshake(&m.payload)?;
    if magic != expected_magic {
        return Err(NetError::BadMagic);
    }
    write_message(
        &mut stream,
        MSG_HANDSHAKE,
        &encode_handshake(expected_magic, VERSION, state.best_height()),
    )?;

    loop {
        let m = match read_message(&mut stream) {
            Ok(m) => m,
            Err(NetError::Io(e)) if e.kind() == ErrorKind::UnexpectedEof => return Ok(()),
            Err(NetError::Io(e))
                if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut =>
            {
                return Ok(()); // silent peer: close politely
            }
            Err(e) => return Err(e),
        };
        match m.kind {
            MSG_PING => {
                let n = decode_u64(&m.payload)?;
                write_message(&mut stream, MSG_PONG, &encode_u64(n))?;
            }
            MSG_GETBLOCKS => {
                let from = decode_u64(&m.payload)?;
                let tip = state.chain.lock().expect("chain poisoned").tip_hash.clone();
                let reply = {
                    let store = state.blocks.lock().expect("store poisoned");
                    block_batch_canonical(&store, &tip, from)
                };
                write_message(&mut stream, MSG_BLOCKS, &encode_blocks(&reply))?;
            }
            MSG_GETADDR => {
                let addrs = state.book.lock().expect("book poisoned").addrs();
                write_message(&mut stream, MSG_ADDR, &encode_addrs(&addrs))?;
            }
            MSG_ADDR => {
                let addrs = decode_addrs(&m.payload)?;
                let mut book = state.book.lock().expect("book poisoned");
                let now = now_unix();
                for a in addrs {
                    if a == state.listen {
                        continue; // never gossip ourselves to ourselves
                    }
                    book.merge(&a, now);
                }
                book.flush(); // learned addrs survive a restart
            }
            MSG_BLOCKS => {
                // Unsolicited push from a taller peer. Validate every block;
                // one bad block and we drop the connection (misbehaving peer).
                let blocks = decode_blocks(&m.payload)?;
                if blocks.len() > MAX_BLOCKS_PER_MSG {
                    return Err(NetError::TooLarge);
                }
                for b in &blocks {
                    state.apply_incoming(b)?;
                }
            }
            MSG_TX => {
                let txs = Mempool::decode_all(&m.payload)?;
                // chain → pool lock order (same as mining and status).
                let chain = state.chain.lock().expect("chain poisoned");
                let mut pool = state.pool.lock().expect("pool poisoned");
                for tx in &txs {
                    // admission errors are fine: duplicates/conflicts happen
                    // in every healthy network; a *signature* failure here is
                    // also not fatal for the connection (tx-level rejection).
                    let _ = pool.accept(tx, &chain);
                }
            }
            MSG_GETMEMPOOL => {
                let payload = {
                    let pool = state.pool.lock().expect("pool poisoned");
                    mempool_batch(&pool, MAX_MSG - 5)
                };
                write_message(&mut stream, MSG_MEMPOOL, &payload)?;
            }
            other => return Err(NetError::UnknownMsg(other)),
        }
    }
}

// ---------------------------------------------------------------------------
// status HTTP endpoint (explorer-lite, Q1)
// ---------------------------------------------------------------------------

/// Static single-file explorer dashboard served at `/`.
/// Fetches `/status` client-side; renders chain health. All markup is static
/// (values inserted via textContent — no HTML injection surface). Dark theme,
/// monospace, no external assets — works offline on a headless box.
const EXPLORER_HTML: &str = r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>pqbit explorer</title>
<style>
  :root{color-scheme:dark}
  *{box-sizing:border-box;margin:0}
  body{background:#0b0e11;color:#d7dce3;font:15px/1.55 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
       display:flex;min-height:100vh;align-items:center;justify-content:center;padding:24px}
  .wrap{width:100%;max-width:640px}
  h1{font-size:19px;font-weight:600;letter-spacing:.04em;margin-bottom:2px}
  h1 span{color:#f7931a}
  .sub{color:#7d8894;font-size:12px;margin-bottom:18px}
  .grid{display:grid;grid-template-columns:1fr 1fr;gap:10px}
  .card{background:#12161b;border:1px solid #1f262e;padding:14px 16px}
  .card.wide{grid-column:1/-1}
  .k{color:#7d8894;font-size:11px;text-transform:uppercase;letter-spacing:.08em}
  .v{font-size:21px;font-weight:600;margin-top:4px;word-break:break-all}
  .v.sm{font-size:13px;font-weight:400}
  .ok{color:#4cc38a}.bad{color:#e5534b}
  footer{color:#5b6673;font-size:11px;margin-top:18px;text-align:center}
  a{color:#f7931a;text-decoration:none}
</style></head><body><div class="wrap">
<h1>pqbit <span>explorer</span></h1>
<div class="sub">post-quantum Bitcoin - testnet node status (auto-refresh 5s)</div>
<div class="grid">
  <div class="card"><div class="k">Tip height</div><div class="v" id="height">-</div></div>
  <div class="card"><div class="k">Total supply</div><div class="v" id="supply">-</div></div>
  <div class="card"><div class="k">Difficulty (leading zero bits)</div><div class="v" id="difficulty">-</div></div>
  <div class="card"><div class="k">Mempool size</div><div class="v" id="mempool">-</div></div>
  <div class="card"><div class="k">Peers known</div><div class="v" id="peers">-</div></div>
  <div class="card"><div class="k">Blocks stored</div><div class="v" id="blocks">-</div></div>
  <div class="card"><div class="k">Fork stash (non-canonical)</div><div class="v" id="forks">-</div></div>
  <div class="card wide"><div class="k">Tip hash</div><div class="v sm" id="hash">-</div></div>
  <div class="card wide"><div class="k">Signature algorithms</div><div class="v sm">ML-DSA-44 (FIPS 204) + SLH-DSA-SHA2-128s (FIPS 205) - no ECDSA fallback</div></div>
  <div class="card wide"><div class="k">Node status</div><div class="v sm" id="node">connecting...</div></div>
</div>
<footer>pqbit - quantum-resistant from genesis - <a href="/status">raw JSON</a></footer>
<script>
function set(k,v){document.getElementById(k).textContent=v}
async function refresh(){
  try{
    const r=await fetch('/status');
    if(!r.ok)throw 0;
    const j=await r.json();
    set('height',j.tip_height);set('supply',j.total_supply);
    set('difficulty',j.difficulty);set('mempool',j.mempool_size);
    set('peers',j.peers_known);set('blocks',j.blocks_stored);set('forks',j.forks_stashed);
    set('hash',j.tip_hash);
    const n=document.getElementById('node');
    n.textContent=j.status==='ok'?'ok - serving':'degraded';
    n.className='v sm '+(j.status==='ok'?'ok':'bad');
  }catch(e){
    const n=document.getElementById('node');
    n.textContent='unreachable';n.className='v sm bad';
  }
}
refresh();setInterval(refresh,5000);
</script></div></body></html>
"#;

/// Minimal read-only status endpoint for operators and the future explorer:
/// `GET /status` returns one JSON object with chain health; anything else is a
/// 404. std-only — the JSON is hand-rolled (per repo rules), the surface is
/// deliberately tiny: no paths beyond /status, no methods beyond GET-by-lenience,
/// connection closes after one response.
/// Decrements the active-connection counter when a handler exits (including
/// on early return); the accept loop holds one permit per spawned thread.
struct ConnGuard(Arc<AtomicUsize>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_conn(counter: &Arc<AtomicUsize>, max: usize) -> Option<ConnGuard> {
    if counter.fetch_add(1, Ordering::AcqRel) >= max {
        counter.fetch_sub(1, Ordering::AcqRel);
        return None;
    }
    Some(ConnGuard(Arc::clone(counter)))
}

pub fn status_server(listener: TcpListener, state: NodeState) -> std::io::Result<()> {
    let active = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        match stream {
            Ok(mut s) => {
                let Some(guard) = try_acquire_conn(&active, MAX_STATUS_CONNS) else {
                    drop(s);
                    continue;
                };
                let state = state.clone();
                std::thread::spawn(move || {
                    let _guard = guard;
                    let _ = handle_status_conn(&mut s, &state);
                });
            }
            Err(_) => continue,
        }
    }
    Ok(())
}

fn handle_status_conn(stream: &mut TcpStream, state: &NodeState) -> std::io::Result<()> {
    stream.set_read_timeout(Some(READ_TIMEOUT))?;
    // read the request head (we only need the path); stop at end of headers
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 8192 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let head = String::from_utf8_lossy(&buf);
    let path = head.split_whitespace().nth(1).unwrap_or("");
    // Explorer dashboard: a hand-rolled single-file HTML page served at `/`.
    // It fetches `/status` client-side and renders chain health. Same tiny
    // surface rules as the JSON endpoint: GET-by-lenience, one response,
    // connection closed. Everything below is static bytes — no templating,
    // no client data reflected (XSS-safe by construction).
    if path == "/" || path == "/index.html" || path == "/explorer" {
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            EXPLORER_HTML.len(),
            EXPLORER_HTML
        );
        stream.write_all(resp.as_bytes())?;
        return stream.flush();
    }
    let (code, body) = if let Some(hs) = path.strip_prefix("/block/") {
        if let Ok(h) = hs.trim_end_matches('/').parse::<u64>() {
            let store = state.blocks.lock().expect("store poisoned");
            if let Some(b) = store.canonical_at_height(h) {
                let txids: Vec<String> = b
                    .transactions
                    .iter()
                    .map(|t| hex::encode(t.sighash()))
                    .collect();
                let txids_json = txids
                    .iter()
                    .map(|id| format!("\"{}\"", id))
                    .collect::<Vec<_>>()
                    .join(",");
                (
                    "200 OK",
                    format!(
                        "{{\"height\":{},\"hash\":\"{}\",\"prev_hash\":\"{}\",\"timestamp\":{},\"nonce\":{},\"utxo_root\":\"{}\",\"tx_count\":{},\"txids\":[{}]}}",
                        b.height,
                        b.hash(),
                        b.prev_hash,
                        b.timestamp,
                        b.nonce,
                        b.utxo_root,
                        b.transactions.len(),
                        txids_json
                    ),
                )
            } else {
                (
                    "404 Not Found",
                    "{\"error\":\"block not found\"}".to_string(),
                )
            }
        } else {
            ("400 Bad Request", "{\"error\":\"bad height\"}".to_string())
        }
    } else if path == "/mempool" || path == "/mempool/" {
        let pool = state.pool.lock().expect("pool poisoned");
        let items: Vec<String> = pool
            .txs()
            .iter()
            .map(|tx| {
                let id = hex::encode(tx.sighash());
                let fee = pool.fee_of(tx);
                format!(
                    "{{\"txid\":\"{}\",\"fee\":{},\"inputs\":{},\"outputs\":{}}}",
                    id,
                    fee,
                    tx.inputs.len(),
                    tx.outputs.len()
                )
            })
            .collect();
        // txs() is already in insertion order; keep it stable.
        let body = format!(
            "{{\"count\":{},\"txs\":[{}]}}",
            items.len(),
            items.join(",")
        );
        ("200 OK", body)
    } else if let Some(rest) = path.strip_prefix("/utxo-proof/") {
        let parts: Vec<&str> = rest.trim_end_matches('/').split('/').collect();
        if parts.len() == 2 {
            let txid = parts[0].to_string();
            if let Ok(vout) = parts[1].parse::<u32>() {
                let chain = state.chain.lock().expect("chain poisoned");
                if let Some(proof) = chain.utxo_proof(&txid, vout) {
                    let verified = crate::chain::verify_utxo_proof(&proof);
                    let path_json = proof
                        .path
                        .iter()
                        .map(|(h, right)| format!("{{\"hash\":\"{}\",\"right\":{}}}", h, right))
                        .collect::<Vec<_>>()
                        .join(",");
                    (
                        "200 OK",
                        format!(
                            "{{\"txid\":\"{}\",\"vout\":{},\"value\":{},\"pubkey\":\"{}\",\"root\":\"{}\",\"verified\":{},\"path\":[{}]}}",
                            proof.txid, proof.vout, proof.value, proof.pubkey, proof.root, verified, path_json
                        ),
                    )
                } else {
                    (
                        "404 Not Found",
                        "{\"error\":\"utxo not found\"}".to_string(),
                    )
                }
            } else {
                ("400 Bad Request", "{\"error\":\"bad vout\"}".to_string())
            }
        } else {
            (
                "400 Bad Request",
                "{\"error\":\"use /utxo-proof/<txid>/<vout>\"}".to_string(),
            )
        }
    } else if let Some(id) = path.strip_prefix("/tx/") {
        let wanted = id.trim_end_matches('/').to_string();
        let pool = state.pool.lock().expect("pool poisoned");
        if let Some(tx) = pool.get(&wanted) {
            let body = format!(
                "{{\"txid\":\"{}\",\"status\":\"mempool\",\"fee\":{},\"inputs\":{},\"outputs\":{},\"bytes\":{}}}",
                wanted,
                pool.fee_of(tx),
                tx.inputs.len(),
                tx.outputs.len(),
                crate::mempool::encode_tx(tx).len()
            );
            ("200 OK", body)
        } else {
            drop(pool);
            let store = state.blocks.lock().expect("store poisoned");
            let mut found: Option<(u64, String)> = None;
            'outer: for b in store.as_slice() {
                for tx in &b.transactions {
                    let txid = hex::encode(tx.sighash());
                    if txid == wanted {
                        found = Some((b.height, txid));
                        break 'outer;
                    }
                }
            }
            if let Some((height, txid)) = found {
                (
                    "200 OK",
                    format!(
                        "{{\"txid\":\"{}\",\"status\":\"confirmed\",\"block_height\":{}}}",
                        txid, height
                    ),
                )
            } else {
                ("404 Not Found", "{\"error\":\"tx not found\"}".to_string())
            }
        }
    } else if path == "/status" || path == "/status/" {
        let chain = state.chain.lock().expect("chain poisoned");
        let pool = state.pool.lock().expect("pool poisoned");
        let store = state.blocks.lock().expect("store poisoned");
        let book = state.book.lock().expect("book poisoned");
        (
            "200 OK",
            format!(
                "{{\"magic\":\"PQBT\",\"wire_version\":{},\"tip_height\":{},\"tip_hash\":\"{}\",\"utxo_root\":\"{}\",\"total_supply\":{},\"difficulty\":{},\"mempool_size\":{},\"blocks_stored\":{},\"forks_stashed\":{},\"peers_known\":{},\"sig_algo\":\"ML-DSA-44+SLH-DSA-SHA2-128s\",\"status\":\"ok\"}}",
                VERSION,
                chain.tip_height,
                chain.tip_hash,
                chain.utxo_root(),
                chain.total_supply,
                chain.difficulty,
                pool.len(),
                store.len(),
                store.stashed_count(),
                book.len(),
            ),
        )
    } else {
        ("404 Not Found", "{{\"error\":\"not found\"}}".to_string())
    };
    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        code,
        body.len(),
        body
    );
    stream.write_all(resp.as_bytes())?;
    stream.flush()
}

/// Bind + accept loop (one thread per connection, bounded by MAX_INBOUND_CONNS).
pub fn serve(listener: TcpListener, state: NodeState) -> std::io::Result<()> {
    serve_limited(listener, state, MAX_INBOUND_CONNS)
}

fn serve_limited(listener: TcpListener, state: NodeState, max_conns: usize) -> std::io::Result<()> {
    let active = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                // Drop excess connections before spawning a thread: a peer
                // holding sockets open (slow-loris) cannot pin unbounded
                // threads; the slot is freed when the handler thread exits.
                let Some(guard) = try_acquire_conn(&active, max_conns) else {
                    drop(s);
                    continue;
                };
                let state = state.clone();
                std::thread::spawn(move || {
                    let _guard = guard;
                    if let Err(e) = handle_conn(s, &state) {
                        if !matches!(e, NetError::RateLimited) {
                            eprintln!("pqbit-net: peer dropped: {e}");
                        }
                        // rate-limited peers are dropped silently: refusing to
                        // talk to floods is policy, not an error worth logging
                    }
                });
            }
            Err(e) => eprintln!("pqbit-net: accept error: {e}"),
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// gossip (client side)
// ---------------------------------------------------------------------------

/// What one gossip round achieved.
#[derive(Debug, Default, PartialEq)]
pub struct GossipRound {
    pub their_height: u64,
    /// Blocks we pulled and applied (peer was taller).
    pub pulled: usize,
    /// Blocks we pushed (we were taller).
    pub pushed: usize,
    /// New addresses learned from the peer's book.
    pub learned: usize,
    /// New transactions admitted into our pool from the peer.
    pub txs: usize,
}

/// One connect-sync-disconnect round against `peer`:
/// handshake → self-announce → GETADDR → pull or push, depending on heights.
pub fn gossip_round(peer: &str, state: &NodeState) -> Result<GossipRound, NetError> {
    let mut s = TcpStream::connect(peer)?;
    s.set_read_timeout(Some(READ_TIMEOUT))?;

    let our_height = state.best_height();
    write_message(
        &mut s,
        MSG_HANDSHAKE,
        &encode_handshake(state.network.magic(), VERSION, our_height),
    )?;
    let m = read_message(&mut s)?;
    if m.kind != MSG_HANDSHAKE {
        return Err(NetError::UnknownMsg(m.kind));
    }
    let (magic, _v, their_height) = decode_handshake(&m.payload)?;
    if magic != state.network.magic() {
        return Err(NetError::BadMagic);
    }
    let mut round = GossipRound {
        their_height,
        ..Default::default()
    };

    // we just talked to this peer: bump its freshness so the persistent
    // store keeps dialable, recently-alive addrs (and flushes the bump)
    {
        let mut book = state.book.lock().expect("book poisoned");
        book.merge(peer, now_unix());
        book.flush();
    }

    // 1. announce ourselves so the peer's book grows (mesh formation)
    let announce = [state.listen.clone()];
    write_message(&mut s, MSG_ADDR, &encode_addrs(&announce))?;
    // 2. ask for their book
    write_message(&mut s, MSG_GETADDR, &[])?;
    let m = read_message(&mut s)?;
    if m.kind != MSG_ADDR {
        return Err(NetError::UnknownMsg(m.kind));
    }
    {
        let mut book = state.book.lock().expect("book poisoned");
        let now = now_unix();
        for a in decode_addrs(&m.payload)? {
            if a == state.listen {
                continue;
            }
            if book.merge(&a, now) {
                round.learned += 1;
            }
        }
        book.flush(); // learned addrs survive a restart
    }

    // 3. sync blocks FIRST: a tx can only validate against a UTXO set that
    // already contains its prevout, so chain sync precedes mempool relay.
    if their_height > our_height {
        // Pull in bounded batches: a PQ chain outgrows a single 4 MiB frame
        // quickly (~1.5k ML-DSA blocks), so one GETBLOCKS is not enough.
        let mut cursor = our_height;
        while cursor < their_height {
            write_message(&mut s, MSG_GETBLOCKS, &encode_u64(cursor))?;
            let m = read_message(&mut s)?;
            if m.kind != MSG_BLOCKS {
                return Err(NetError::UnknownMsg(m.kind));
            }
            let blocks = decode_blocks(&m.payload)?;
            if blocks.len() > MAX_BLOCKS_PER_MSG {
                return Err(NetError::TooLarge);
            }
            if blocks.is_empty() {
                break; // peer has nothing above cursor
            }
            let mut advanced = false;
            for b in &blocks {
                state.apply_incoming(b)?;
                // Advance only when our chain actually reached this height.
                // A peer can send a PoW-valid far-future block whose parent is
                // unknown (it gets stashed, not applied); letting its declared
                // height move the cursor would skip every missing block and
                // stall the pull at a fake tip.
                let best = state.best_height();
                if b.height > cursor && best >= b.height {
                    cursor = b.height;
                    advanced = true;
                    round.pulled += 1;
                }
            }
            if !advanced {
                break;
            }
        }
    } else if our_height > their_height {
        let tip = state.chain.lock().expect("chain poisoned").tip_hash.clone();
        let blocks = {
            let store = state.blocks.lock().expect("store poisoned");
            block_batch_canonical(&store, &tip, their_height)
        };
        if !blocks.is_empty() {
            write_message(&mut s, MSG_BLOCKS, &encode_blocks(&blocks))?;
            round.pushed = blocks.len();
        }
    }

    // 4. mempool relay: broadcast ours, fetch theirs (every tx validated on
    // admission; duplicates/conflicts are normal noise, not errors)
    let ours_payload = {
        let pool = state.pool.lock().expect("pool poisoned");
        // Bound the broadcast like GETMEMPOOL replies: a full pool of large
        // PQ transactions exceeds MAX_MSG, and an oversized MSG_TX made every
        // gossip round fail before the mempool pull could run.
        mempool_batch(&pool, MAX_MSG - 5)
    };
    write_message(&mut s, MSG_TX, &ours_payload)?;
    write_message(&mut s, MSG_GETMEMPOOL, &[])?;
    let m = read_message(&mut s)?;
    if m.kind != MSG_MEMPOOL {
        return Err(NetError::UnknownMsg(m.kind));
    }
    {
        // chain → pool lock order (same as mining and status).
        let chain = state.chain.lock().expect("chain poisoned");
        let mut pool = state.pool.lock().expect("pool poisoned");
        for tx in Mempool::decode_all(&m.payload)? {
            if pool.accept(&tx, &chain).is_ok() {
                round.txs += 1;
            }
        }
    }

    Ok(round)
}

/// Background gossip loop: periodic rounds to every known peer (seeds first,
/// then anything learned along the way). Runs until `stop` is set.
pub fn gossiper_loop(
    seeds: Vec<String>,
    state: NodeState,
    interval: Duration,
    stop: Arc<AtomicBool>,
) {
    loop {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        let mut targets: Vec<String> = seeds.clone();
        targets.extend(state.book.lock().expect("book poisoned").addrs());
        targets.sort();
        targets.dedup();
        // bound work per round: at most 8 peers per tick
        for peer in targets.into_iter().take(8) {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            match gossip_round(&peer, &state) {
                Ok(r) => {
                    if r.pulled > 0 || r.pushed > 0 || r.learned > 0 || r.txs > 0 {
                        eprintln!(
                            "pqbit-net: gossip {peer}: +{} pulled, {} pushed, {} addrs, +{} txs (their tip {})",
                            r.pulled, r.pushed, r.learned, r.txs, r.their_height
                        );
                    }
                }
                Err(e) => eprintln!("pqbit-net: gossip {peer} failed: {e}"),
                // (success log handled above)
            }
        }
        std::thread::sleep(interval);
    }
}

// ---------------------------------------------------------------------------
// mining
// ---------------------------------------------------------------------------

/// Mine one block on the current tip, packing every pooled transaction
/// (coinbase first). On success the pool is drained of the mined txs.
/// Returns the mined block. This is the primitive behind `--keep-mining`:
/// founder and everyone else mine by the same rules after genesis.
pub fn mine_one(state: &NodeState, max_nonce: u64) -> Result<Block, NetError> {
    // Snapshot the fee-rate-ordered template and the current difficulty under
    // a SHORT lock — the PoW loop itself runs lock-free so network handling is
    // never starved by mining. Difficulty comes from the chain state so a
    // retarget at RETARGET_INTERVAL takes effect on the next block.
    let (tip_height, tip_hash, difficulty, next_reward, txs, utxo_root) = {
        let chain = state.chain.lock().expect("chain poisoned");
        let next_reward = state.reward_at(chain.tip_height + 1);
        let txs = state.pool.lock().expect("pool poisoned").block_package(
            &chain,
            &state.miner_key,
            next_reward,
        );
        let blk = Block {
            height: chain.tip_height + 1,
            prev_hash: chain.tip_hash.clone(),
            timestamp: now_unix(),
            transactions: txs.clone(),
            utxo_root: String::new(),
            nonce: 0,
        };
        // Compute the post-state commitment without PoW: clone the chain,
        // relax difficulty, and apply the candidate block.
        let mut cloned = chain.clone();
        cloned.difficulty = 0;
        let root = if cloned.apply_block(&blk, next_reward).is_ok() {
            cloned.utxo_root()
        } else {
            String::new()
        };
        (
            chain.tip_height,
            chain.tip_hash.clone(),
            chain.difficulty,
            next_reward,
            txs,
            root,
        )
    };
    let blk = Block {
        height: tip_height + 1,
        prev_hash: tip_hash,
        timestamp: now_unix(),
        transactions: txs,
        utxo_root,
        nonce: 0,
    };
    let mined = mine_block(blk, difficulty, max_nonce).ok_or(NetError::Io(
        std::io::Error::other("mining budget exhausted"),
    ))?;
    // Re-validate under the locks: the tip may have moved while we mined
    // (a peer block won the race) — then our block is simply stale, drop it.
    // Take the ingestion lock so chain, store, and durable log commit in the
    // same order as an incoming P2P block or reorg (otherwise a concurrent
    // reorg rewrite could drop this block from the log while RAM keeps it).
    let _ingest = state.ingest.lock().expect("ingest poisoned");
    let (store_len_before, old_hashes) = {
        let mut chain = state.chain.lock().expect("chain poisoned");
        if chain.tip_height + 1 != mined.height || chain.tip_hash != mined.prev_hash {
            return Err(NetError::Io(std::io::Error::other(
                "stale block: tip moved while mining",
            )));
        }
        let (store_len_before, old_hashes) = {
            let store = state.blocks.lock().expect("store poisoned");
            (
                store.len(),
                store.canonical_hashes(&mined.prev_hash).unwrap_or_default(),
            )
        };
        chain
            .apply_block(&mined, next_reward)
            .map_err(NetError::BadBlock)?;
        state
            .blocks
            .lock()
            .expect("store poisoned")
            .push_canonical(mined.clone());
        (store_len_before, old_hashes)
    };
    // Durable append BEFORE draining the pool. If the log write fails, roll
    // back chain + store exactly like apply_incoming does: RAM must never
    // claim a canonical block that is absent from chain.bin, and the pooled
    // txs must stay available for the next mining attempt.
    let append_res = match state.chain_log.lock().expect("log poisoned").as_mut() {
        Some(log) => log.append(&mined),
        None => Ok(()),
    };
    if let Err(e) = append_res {
        let _ = state.chain.lock().expect("chain poisoned").roll_back_one();
        let mut store = state.blocks.lock().expect("store poisoned");
        store.truncate_to_len(store_len_before);
        store.set_canonical(&old_hashes);
        return Err(NetError::Io(e));
    }
    state
        .pool
        .lock()
        .expect("pool poisoned")
        .remove_mined_txs(&mined);
    Ok(mined)
}

// ---------------------------------------------------------------------------
// one-shot pull (kept as a primitive for a future `sync` subcommand)
// ---------------------------------------------------------------------------

/// One-shot client: connect, handshake, pull blocks above `from_height`.
/// Returns (their best height, blocks).
pub fn pull_blocks(addr: &str, from_height: u64) -> Result<(u64, Vec<Block>), NetError> {
    let mut s = TcpStream::connect(addr)?;
    s.set_read_timeout(Some(READ_TIMEOUT))?;
    write_message(
        &mut s,
        MSG_HANDSHAKE,
        &encode_handshake(MAGIC, VERSION, from_height),
    )?;
    let m = read_message(&mut s)?;
    if m.kind != MSG_HANDSHAKE {
        return Err(NetError::UnknownMsg(m.kind));
    }
    let (magic, _v, their_height) = decode_handshake(&m.payload)?;
    if magic != MAGIC {
        return Err(NetError::BadMagic);
    }
    if their_height <= from_height {
        return Ok((their_height, Vec::new()));
    }
    write_message(&mut s, MSG_GETBLOCKS, &encode_u64(from_height))?;
    let m = read_message(&mut s)?;
    if m.kind != MSG_BLOCKS {
        return Err(NetError::UnknownMsg(m.kind));
    }
    Ok((their_height, decode_blocks(&m.payload)?))
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::coinbase;
    use pqbit_core::{generate_pq_keypair, SigAlgo, Transaction, TxOut};

    const D: u32 = 8;
    const REWARD: u64 = 50;

    #[test]
    fn hostile_counts_rejected_before_allocation() {
        // A 4-byte count of 4 MiB elements used to allocate hundreds of MB
        // via Vec::with_capacity before reading a single element.
        let huge = (MAX_MSG as u32).to_le_bytes();
        assert!(matches!(decode_blocks(&huge), Err(NetError::TooLarge)));

        // More than MAX_BLOCKS_PER_MSG minimal blocks is rejected before any
        // Block value is constructed, even if the bytes could parse.
        let mut many = ((MAX_BLOCKS_PER_MSG + 1) as u32).to_le_bytes().to_vec();
        many.resize(4 + (MAX_BLOCKS_PER_MSG + 1) * MIN_BLOCK_BYTES, 0);
        assert!(matches!(decode_blocks(&many), Err(NetError::TooLarge)));

        // Block header fields + ntx = 4 MiB, no transaction bytes follow.
        let mut b = Vec::new();
        b.extend_from_slice(&1u64.to_le_bytes()); // height
        b.extend_from_slice(&1u64.to_le_bytes()); // timestamp
        b.extend_from_slice(&0u64.to_le_bytes()); // nonce
        push_u32(&mut b, 0); // prev_hash len
        b.extend_from_slice(&(MAX_MSG as u32).to_le_bytes()); // ntx
        assert!(matches!(decode_block(&b), Err(NetError::Truncated)));

        // Transaction counts: version, locktime, then huge nin / nout.
        let mut t = Vec::new();
        t.extend_from_slice(&1u32.to_le_bytes()); // version
        t.extend_from_slice(&0u32.to_le_bytes()); // locktime
        t.extend_from_slice(&(MAX_MSG as u32).to_le_bytes()); // nin
        assert!(matches!(decode_block(&t), Err(NetError::Truncated)));
    }

    fn fake_block(height: u64, prev: &str) -> Block {
        Block {
            height,
            prev_hash: prev.to_string(),
            timestamp: 1_700_000_000 + height,
            transactions: vec![Transaction {
                version: 1,
                inputs: vec![],
                outputs: vec![TxOut {
                    value: 50_000_000,
                    pubkey: vec![0xAB; 1312], // ML-DSA-44 pk size
                }],
                locktime: 0,
            }],
            utxo_root: String::new(),

            nonce: height * 7,
        }
    }

    /// Mine a real `n`-block chain (PQ coinbase, real PoW) and return
    /// (ChainState, blocks).
    fn mined_chain(n: u64) -> (ChainState, Vec<Block>) {
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).expect("keygen");
        let mut st = ChainState::test_new(D);
        let mut blocks = Vec::new();
        for h in 1..=n {
            let blk = Block {
                height: st.tip_height + 1,
                prev_hash: st.tip_hash.clone(),
                timestamp: 1_700_000_000 + h,
                transactions: vec![crate::chain::coinbase(
                    kp.public_key.bytes.clone(),
                    REWARD,
                    st.tip_height + 1,
                )],
                utxo_root: String::new(),

                nonce: 0,
            };
            let mined = crate::chain::mine_block(blk, st.difficulty, 2_000_000).expect("mine");
            st.apply_block(&mined, REWARD).expect("apply");
            blocks.push(mined);
        }
        (st, blocks)
    }

    fn node_with(chain: ChainState, blocks: Vec<Block>, listen: &str) -> NodeState {
        NodeState {
            network: crate::chain::Network::Mainnet,
            listen: listen.to_string(),
            reward: REWARD,
            consensus_reward: false,
            blocks: Arc::new(Mutex::new(BlockStore::from_canonical(blocks))),
            chain: Arc::new(Mutex::new(chain)),
            book: Arc::new(Mutex::new(AddrBook::new())),
            pool: Arc::new(Mutex::new(Mempool::new())),
            miner_key: Arc::new(vec![0xAB; 1312]),
            rate: Arc::new(Mutex::new(RateLimiter::new())),
            chain_log: Arc::new(Mutex::new(None)),
            ingest: Arc::new(Mutex::new(())),
        }
    }

    /// Spawn a one-connection server for `state` and return its dial address.
    fn spawn_server(state: NodeState) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr").to_string();
        std::thread::spawn(move || {
            let (s, _) = listener.accept().expect("accept");
            let _ = handle_conn(s, &state);
        });
        addr
    }

    #[test]
    fn block_codec_roundtrip() {
        let b = fake_block(7, "deadbeef");
        let enc = encode_block(&b);
        let dec = decode_block(&enc).expect("decode");
        assert_eq!(dec.height, b.height);
        assert_eq!(dec.prev_hash, b.prev_hash);
        assert_eq!(dec.timestamp, b.timestamp);
        assert_eq!(dec.nonce, b.nonce);
        assert_eq!(dec.transactions.len(), 1);
        assert_eq!(dec.transactions[0].outputs[0].pubkey, vec![0xAB; 1312]);
    }

    #[test]
    fn blocks_roundtrip_many() {
        let blocks: Vec<Block> = (0..5).map(|i| fake_block(i, "aa")).collect();
        let dec = decode_blocks(&encode_blocks(&blocks)).expect("decode many");
        assert_eq!(dec.len(), 5);
        assert_eq!(dec[3].nonce, 21);
    }

    #[test]
    fn block_batch_respects_count_and_byte_budget() {
        // Count cap: small blocks must stop at MAX_BLOCKS_PER_MSG.
        let small: Vec<Block> = (1..=(MAX_BLOCKS_PER_MSG + 5) as u64)
            .map(|h| fake_block(h, "aa"))
            .collect();
        let b = block_batch(&small, 0);
        assert_eq!(b.len(), MAX_BLOCKS_PER_MSG);
        assert!(encode_blocks(&b).len() <= MAX_MSG);

        // Byte cap: fat PQ blocks must stop before the 4 MiB frame limit,
        // even though the count cap has not been reached.
        let fat: Vec<Block> = (1..=40u64)
            .map(|h| {
                let mut blk = fake_block(h, "bb");
                blk.transactions[0].outputs[0].pubkey = vec![0xAB; 160 * 1024];
                blk
            })
            .collect();
        let b = block_batch(&fat, 0);
        assert!(b.len() < MAX_BLOCKS_PER_MSG);
        assert!(b.len() > 1);
        assert!(encode_blocks(&b).len() <= MAX_BLOCKS_BATCH_BYTES);
        assert!(
            encode_blocks(&b).len() + encode_block(&fat[b.len()]).len() > MAX_BLOCKS_BATCH_BYTES
        );
    }

    #[test]
    fn sync_replies_serve_only_canonical_blocks_in_height_order() {
        let (st, blocks) = mined_chain(5);
        let tip = st.tip_hash.clone();
        let n = node_with(st, blocks.clone(), "10.0.0.31:18444");
        // Stash a PoW-looking block with a higher height and unknown parent;
        // it is not on our canonical chain and must never be served as if it
        // were (in older order it could make a peer's sync cursor jump).
        n.blocks.lock().unwrap().insert(fake_block(9, "deadbeef"));
        let store = n.blocks.lock().unwrap();
        let batch = block_batch_canonical(&store, &tip, 0);
        let heights: Vec<u64> = batch.iter().map(|b| b.height).collect();
        assert_eq!(heights, vec![1, 2, 3, 4, 5]);
        let from2 = block_batch_canonical(&store, &tip, 2);
        let heights2: Vec<u64> = from2.iter().map(|b| b.height).collect();
        assert_eq!(heights2, vec![3, 4, 5]);
    }

    #[test]
    fn mempool_batch_respects_frame_budget() {
        use pqbit_core::sign_pq;
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let to = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let mut st = ChainState::test_new(D);
        let mut pool = Mempool::new();
        let mut prev = String::new();
        for h in 1..=2u64 {
            let blk = mine_block(
                Block {
                    height: h,
                    prev_hash: prev,
                    timestamp: 1_700_000_000 + h,
                    transactions: vec![coinbase(kp.public_key.bytes.clone(), REWARD, h)],
                    utxo_root: String::new(),

                    nonce: 0,
                },
                D,
                1_000_000,
            )
            .unwrap();
            st.apply_block(&blk, REWARD).unwrap();
            prev = blk.hash();
            let key = st
                .utxos
                .keys()
                .find(|(txid, _)| txid == &hex::encode(blk.transactions[0].sighash()))
                .cloned()
                .unwrap();
            let mut tx = pqbit_core::Transaction {
                version: 1,
                inputs: vec![pqbit_core::TxIn {
                    prev_txid: hex::decode(&key.0).unwrap().try_into().unwrap(),
                    vout: key.1,
                    signature: vec![],
                }],
                outputs: vec![pqbit_core::TxOut {
                    value: REWARD - 5,
                    pubkey: to.public_key.bytes.clone(),
                }],
                locktime: 0,
            };
            tx.inputs[0].signature =
                sign_pq(SigAlgo::MlDsa44, &kp.secret_key.bytes, &tx.sighash()).unwrap();
            pool.accept(&tx, &st).unwrap();
        }
        assert_eq!(pool.len(), 2);
        // 3800 B per ML-DSA tx: a 4000 B budget fits exactly one.
        let payload = mempool_batch(&pool, 4000);
        assert!(payload.len() <= 4000);
        assert_eq!(Mempool::decode_all(&payload).unwrap().len(), 1);
        // Full frame budget includes both.
        let full = mempool_batch(&pool, MAX_MSG - 5);
        assert_eq!(Mempool::decode_all(&full).unwrap().len(), 2);
        // write_message rejects before allocating a copy of an oversized frame.
        let big = vec![0u8; MAX_MSG];
        assert!(matches!(
            write_message(&mut std::io::sink(), MSG_MEMPOOL, &big),
            Err(NetError::TooLarge)
        ));
    }

    #[test]
    fn gossip_tx_broadcast_is_frame_budgeted() {
        // 76 fat PQ spends exceed MAX_MSG when encoded as one TX payload.
        // gossip_round must still complete (bounded broadcast) instead of
        // failing at write_message before the mempool pull.
        use pqbit_core::{sign_pq, TxIn};
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let to = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let mut st = ChainState::test_new(D);
        let mut blocks = Vec::new();
        for h in 1..=76u64 {
            let blk = mine_block(
                Block {
                    height: h,
                    prev_hash: st.tip_hash.clone(),
                    timestamp: 1_700_000_000 + h,
                    transactions: vec![coinbase(kp.public_key.bytes.clone(), REWARD, h)],
                    utxo_root: String::new(),

                    nonce: 0,
                },
                D,
                1_000_000,
            )
            .unwrap();
            st.apply_block(&blk, REWARD).unwrap();
            blocks.push(blk);
        }
        let mut pool = Mempool::new();
        for blk in &blocks {
            let txid = hex::encode(blk.transactions[0].sighash());
            let mut tx = Transaction {
                version: 1,
                inputs: vec![TxIn {
                    prev_txid: hex::decode(&txid).unwrap().try_into().unwrap(),
                    vout: 0,
                    signature: vec![],
                }],
                // 40 ML-DSA outputs pad the tx to ~55 KB (under MAX_TX_WEIGHT).
                outputs: (0..40)
                    .map(|_| TxOut {
                        value: 1,
                        pubkey: to.public_key.bytes.clone(),
                    })
                    .collect(),
                locktime: 0,
            };
            tx.inputs[0].signature =
                sign_pq(SigAlgo::MlDsa44, &kp.secret_key.bytes, &tx.sighash()).unwrap();
            pool.accept(&tx, &st).unwrap();
        }
        assert_eq!(pool.len(), 76);
        assert!(
            Mempool::encode_all(&pool.txs()).len() > MAX_MSG,
            "fixture must exceed one frame unbounded"
        );
        let tip_a = st.tip_hash.clone();
        let a = node_with(st, blocks, "10.0.0.21:18444");
        *a.pool.lock().unwrap() = pool;
        let b = node_with(ChainState::test_new(D), Vec::new(), "10.0.0.22:18444");
        let addr_b = spawn_server(b.clone());

        let r = gossip_round(&addr_b, &a).expect("bounded tx broadcast round");
        assert_eq!(r.pushed, 76);
        assert_eq!(b.best_height(), 76);
        assert_eq!(b.chain.lock().unwrap().tip_hash, tip_a);
        assert!(!b.pool.lock().unwrap().is_empty(), "bounded batch relayed");
    }

    #[test]
    fn inbound_connection_cap_drops_excess_before_handshake() {
        let node = node_with(ChainState::test_new(D), Vec::new(), "10.0.0.29:18444");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            let _ = serve_limited(listener, node, 1);
        });
        let mut c1 = TcpStream::connect(&addr).unwrap();
        c1.set_read_timeout(Some(READ_TIMEOUT)).unwrap();
        write_message(&mut c1, MSG_HANDSHAKE, &encode_handshake(MAGIC, VERSION, 0)).unwrap();
        let m = read_message(&mut c1).expect("first connection handshakes");
        assert_eq!(m.kind, MSG_HANDSHAKE);
        // The first handler is now blocked reading its next frame and holds
        // the only permit; a second connection must be dropped silently.
        let mut c2 = TcpStream::connect(&addr).unwrap();
        c2.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let _ = write_message(&mut c2, MSG_HANDSHAKE, &encode_handshake(MAGIC, VERSION, 0));
        match read_message(&mut c2) {
            Err(NetError::Io(e))
                if matches!(
                    e.kind(),
                    ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::BrokenPipe
                ) => {}
            other => panic!(
                "excess connection must be dropped, got {:?}",
                other.map(|m| m.kind)
            ),
        }
        drop(c1);
    }

    #[test]
    fn gossip_pull_ignores_far_future_block_for_cursor() {
        // A malicious peer advertises a huge height and answers GETBLOCKS with
        // a PoW-valid far-future block whose parent we do not know. The block
        // is stashed, not applied, and the sync cursor must not jump to its
        // declared height (otherwise the pull stops before real blocks).
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let far = mine_block(
            Block {
                height: 1_000_000,
                prev_hash: "deadbeef".to_string(),
                timestamp: 1_700_000_000,
                transactions: vec![coinbase(kp.public_key.bytes.clone(), REWARD, 1_000_000)],
                utxo_root: String::new(),

                nonce: 0,
            },
            D,
            2_000_000,
        )
        .expect("mine far-future block");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(READ_TIMEOUT)).unwrap();
            let _hs = read_message(&mut s).unwrap();
            write_message(
                &mut s,
                MSG_HANDSHAKE,
                &encode_handshake(MAGIC, VERSION, 1_000_000),
            )
            .unwrap();
            let _announce = read_message(&mut s).unwrap();
            let _getaddr = read_message(&mut s).unwrap();
            write_message(&mut s, MSG_ADDR, &encode_addrs(&[])).unwrap();
            let _getblocks = read_message(&mut s).unwrap();
            write_message(&mut s, MSG_BLOCKS, &encode_blocks(&[far])).unwrap();
            let _tx = read_message(&mut s).unwrap();
            let _gm = read_message(&mut s).unwrap();
            write_message(&mut s, MSG_MEMPOOL, &Mempool::encode_all(&[])).unwrap();
        });
        let c = node_with(ChainState::test_new(D), Vec::new(), "10.0.0.19:18444");
        let r = gossip_round(&addr, &c).expect("round with hostile far-future block");
        assert_eq!(c.best_height(), 0, "far-future block was not applied");
        assert_eq!(r.pulled, 0, "stashed block is not counted as pulled");
    }

    #[test]
    fn gossip_pull_more_than_one_batch() {
        // A PQ chain of 260 blocks exceeds MAX_BLOCKS_PER_MSG in one reply;
        // gossip_round must pull it in multiple GETBLOCKS batches.
        let n = MAX_BLOCKS_PER_MSG as u64 + 4;
        let (st_b, blocks_b) = mined_chain(n);
        let tip_b = st_b.tip_hash.clone();
        let b = node_with(st_b, blocks_b, "10.0.0.17:18444");
        let addr_b = spawn_server(b.clone());

        let c = node_with(ChainState::test_new(D), Vec::new(), "10.0.0.18:18444");
        let r = gossip_round(&addr_b, &c).expect("multi-batch pull");
        assert_eq!(r.pulled, n as usize);
        assert_eq!(c.best_height(), n);
        assert_eq!(c.chain.lock().unwrap().tip_hash, tip_b);
    }

    #[test]
    fn truncated_payload_is_caught() {
        let enc = encode_block(&fake_block(1, "ff"));
        assert!(matches!(
            decode_block(&enc[..enc.len() - 3]),
            Err(NetError::Truncated)
        ));
    }

    #[test]
    fn addr_codec_and_book() {
        let addrs = vec!["10.0.0.1:18444".to_string(), "[::1]:18445".to_string()];
        let dec = decode_addrs(&encode_addrs(&addrs)).expect("decode addrs");
        assert_eq!(dec, addrs);

        let mut book = AddrBook::new();
        assert!(book.merge("1.2.3.4:1", 100));
        assert!(!book.merge("1.2.3.4:1", 200), "dup is not new");
        assert!(!book.merge("", 1), "empty rejected");
        assert!(!book.merge("no port", 1), "needs a colon");
        assert!(!book.merge("1.2.3.4:1 with space", 1));
        // Reject malformed, unspecified, zero-port, and non-canonical addrs so
        // an ADDR flood cannot systematically occupy the 512-slot book.
        assert!(!book.merge("::::", 1));
        assert!(!book.merge("999.999.999.999:18444", 1));
        assert!(!book.merge("0.0.0.0:18444", 1));
        assert!(!book.merge("[::]:18444", 1));
        assert!(!book.merge("1.2.3.4:0", 1));
        assert!(
            !book.merge("[0:0:0:0:0:0:0:1]:18444", 1),
            "non-canonical IPv6"
        );
        assert!(book.merge("[::1]:18445", 2), "canonical IPv6 accepted");
        assert_eq!(book.len(), 2);
        assert!(book.addrs().contains(&"1.2.3.4:1".to_string()));
        assert!(book.addrs().contains(&"[::1]:18445".to_string()));
    }

    #[test]
    fn peer_store_survives_restart() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("pqbit-peers-test-{}.txt", std::process::id()));
        let _ = std::fs::remove_file(&path);

        // "session 1": learn two peers, flush, drop
        {
            let mut book = AddrBook::with_persistence(&path);
            assert!(book.is_empty(), "fresh file = empty book");
            assert!(book.merge("10.0.0.9:18444", 1_000));
            assert!(book.merge("10.0.0.8:18445", 2_000));
            assert!(
                !book.merge("10.0.0.8:18445", 2_500),
                "known addr bumps, not adds"
            );
            book.flush();
        }

        // "session 2": a new process loads what session 1 learned
        {
            let book = AddrBook::with_persistence(&path);
            assert_eq!(book.len(), 2, "both peers survive the restart");
            assert!(book.addrs().contains(&"10.0.0.9:18444".to_string()));
            assert!(book.addrs().contains(&"10.0.0.8:18445".to_string()));
        }

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn peer_store_rejects_junk_and_renders_garbage_harmless() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("pqbit-peers-junk-{}.txt", std::process::id()));
        // corrupt file: junk lines, missing timestamps, insane addrs, valid line
        std::fs::write(
            &path,
            "not a peer line\n9999 bad addr with spaces\n\nabc:1\n777 10.1.1.1:18444\n",
        )
        .expect("write junk store");
        let book = AddrBook::with_persistence(&path);
        assert_eq!(book.len(), 1, "only the valid line survives");
        assert!(book.addrs().contains(&"10.1.1.1:18444".to_string()));
        let _ = std::fs::remove_file(&path);

        // missing parent dir: load is empty, flush fails silently, node keeps running
        let mut book = AddrBook::with_persistence(Path::new("/nonexistent-dir-peers/x.txt"));
        assert!(book.is_empty());
        assert!(book.merge("10.9.9.9:1", 5));
        book.flush(); // must not panic even though the write fails
    }

    #[test]
    fn peer_store_in_memory_book_never_writes() {
        // default book (no persistence) must stay exactly that: no file I/O
        let mut book = AddrBook::new();
        assert!(book.merge("1.1.1.1:1", 1));
        book.flush(); // no-op without a persist path
        assert_eq!(book.len(), 1);
    }

    #[test]
    fn rate_limiter_allows_then_floods_fail() {
        let mut rl = RateLimiter::with_limits(3, 60, 1024);
        assert!(rl.allow("10.0.0.1", 1_000));
        assert!(rl.allow("10.0.0.1", 1_001));
        assert!(rl.allow("10.0.0.1", 1_002));
        assert!(
            !rl.allow("10.0.0.1", 1_003),
            "4th conn inside window must fail"
        );
        assert_eq!(rl.recent_hits("10.0.0.1", 1_004), 3);
        // another peer is unaffected (per-IP buckets)
        assert!(rl.allow("10.0.0.2", 1_005));
        // window slides: old hits expire, the IP is fine again
        assert!(
            rl.allow("10.0.0.1", 1_000 + 61),
            "window passed: allowed again"
        );
        assert_eq!(rl.recent_hits("10.0.0.1", 1_062), 1);
    }

    #[test]
    fn rate_limiter_evicts_stale_peers() {
        let mut rl = RateLimiter::with_limits(10, 60, 2);
        assert!(rl.allow("10.0.0.1", 1_000));
        assert!(rl.allow("10.0.0.2", 1_001));
        // 3rd peer evicts the least-recently-active one (10.0.0.1)
        assert!(rl.allow("10.0.0.3", 1_002));
        assert_eq!(rl.tracked(), 2);
        assert!(rl.allow("10.0.0.2", 1_003), "recent peer still tracked");
    }

    #[test]
    fn status_endpoint_serves_json_and_404() {
        let (st, blocks) = mined_chain(2);
        let node = node_with(st, blocks, "127.0.0.1:1");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr").to_string();
        std::thread::spawn(move || {
            let _ = status_server(listener, node);
        });

        let get = |path: &str| {
            let mut c = TcpStream::connect(&addr).expect("dial");
            use std::io::Write as _;
            write!(c, "GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
            let mut out = String::new();
            use std::io::Read as _;
            c.read_to_string(&mut out).unwrap();
            out
        };

        let resp = get("/status");
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(resp.contains("\"tip_height\":2"));
        assert!(resp.contains("\"sig_algo\":\"ML-DSA-44+SLH-DSA-SHA2-128s\""));
        assert!(resp.contains("\"status\":\"ok\""));
        assert!(resp.contains("\"utxo_root\":\""));

        let block = get("/block/1");
        assert!(block.starts_with("HTTP/1.1 200 OK"));
        assert!(block.contains("\"height\":1"));
        assert!(block.contains("\"tx_count\":1"));
        assert!(block.contains("\"utxo_root\":\""));

        let mempool = get("/mempool");
        assert!(mempool.starts_with("HTTP/1.1 200 OK"));
        assert!(mempool.contains("\"count\":0"));

        let miss = get("/nope");
        assert!(miss.starts_with("HTTP/1.1 404 Not Found"));
    }

    #[test]
    fn rate_limited_inbound_conn_is_rejected() {
        // live: 2-conn limiter; the 3rd inbound connection from 127.0.0.1 is
        // dropped before handshake by handle_conn itself
        let st = node_with(ChainState::test_new(D), Vec::new(), "127.0.0.1:1");
        *st.rate.lock().unwrap() = RateLimiter::with_limits(2, 60, 1024);
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr").to_string();
        std::thread::spawn(move || {
            for s in listener.incoming().flatten() {
                let st = st.clone();
                std::thread::spawn(move || {
                    let _ = handle_conn(s, &st); // errors expected on the 3rd
                });
            }
        });
        let dial = |s: &str, hs: bool| {
            let mut c = TcpStream::connect(s).expect("dial");
            if hs {
                write_message(&mut c, MSG_HANDSHAKE, &encode_handshake(MAGIC, VERSION, 0)).unwrap();
                let _ = read_message(&mut c).unwrap();
            }
        };
        dial(&addr, true); // 1 ok
        dial(&addr, true); // 2 ok
                           // 3rd: connect succeeds (kernel), but no handshake reply ever comes.
                           // handle_conn drops the socket before reading, so the write can race
                           // with the RST; either way no handshake reply may arrive.
        let mut c = TcpStream::connect(&addr).expect("dial");
        let _ = write_message(&mut c, MSG_HANDSHAKE, &encode_handshake(MAGIC, VERSION, 0));
        let res = read_message(&mut c);
        assert!(res.is_err(), "rate-limited conn must not get a handshake");
    }

    #[test]
    fn end_to_end_sync_two_nodes() {
        // node A: a real 2-block chain mined with the actual PQ miner
        let (st, store) = mined_chain(2);
        let tip = st.tip_hash.clone();
        let a = node_with(st, store, "127.0.0.1:1");

        let addr = spawn_server(a.clone());

        // node B: fresh, pulls everything, applies, reaches the same tip
        let (their_height, blocks) = pull_blocks(&addr, 0).expect("pull");
        assert_eq!(their_height, 2);
        assert_eq!(blocks.len(), 2);
        let mut st_b = ChainState::test_new(D);
        for b in &blocks {
            st_b.apply_block(b, REWARD).expect("B applies valid block");
        }
        assert_eq!(st_b.tip_hash, tip, "B must land on A's tip");
        assert_eq!(st_b.total_supply, 100); // 2 × 50
    }

    #[test]
    fn gossip_push_updates_shorter_peer() {
        // A has 2 blocks, B is empty. A runs a gossip round against B:
        // B must learn A's addr (announcement) and receive both blocks (push),
        // validated through the full PQ chain.
        let (st_a, blocks_a) = mined_chain(2);
        let tip_a = st_a.tip_hash.clone();
        let a = node_with(st_a, blocks_a, "10.0.0.9:18444");

        let (st_b, empty) = (ChainState::test_new(D), Vec::new());
        let b = node_with(st_b, empty, "10.0.0.8:18444");

        let addr_b = spawn_server(b.clone());

        let r = gossip_round(&addr_b, &a).expect("gossip round");
        assert_eq!(r.pushed, 2, "A pushes both blocks");
        assert_eq!(r.pulled, 0);
        assert_eq!(r.their_height, 0);

        // Push is fire-and-forget: the server applies async. Wait (bounded)
        // for B to converge.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while b.best_height() < 2 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }

        // B applied and validated: same tip, same supply
        assert_eq!(b.best_height(), 2);
        assert_eq!(b.chain.lock().unwrap().tip_hash, tip_a);
        assert_eq!(b.chain.lock().unwrap().total_supply, 100);
        assert_eq!(b.blocks.lock().unwrap().len(), 2);

        // B's book grew with A's announced addr
        assert!(b
            .book
            .lock()
            .unwrap()
            .addrs()
            .contains(&"10.0.0.9:18444".to_string()));
    }

    #[test]
    fn gossip_pull_by_shorter_client() {
        // Tall B serves; empty C dials B as a client: C must pull all 3 blocks
        // (client was shorter) and land on B's tip.
        let (st_b, blocks_b) = mined_chain(3);
        let tip_b = st_b.tip_hash.clone();
        let b = node_with(st_b, blocks_b, "10.0.0.7:18444");
        let addr_b = spawn_server(b.clone());

        let c = node_with(ChainState::test_new(D), Vec::new(), "10.0.0.6:18444");
        let r = gossip_round(&addr_b, &c).expect("gossip round");
        assert_eq!(r.pulled, 3);
        assert_eq!(r.pushed, 0);
        assert_eq!(r.their_height, 3);
        assert_eq!(c.best_height(), 3);
        assert_eq!(c.chain.lock().unwrap().tip_hash, tip_b);
    }

    #[test]
    fn addr_propagation_via_getaddr() {
        // B already knows A. C dials B: C must learn A's addr from B's book
        // (GETADDR), and B must learn C's addr (C's announcement).
        let (st, empty) = (ChainState::test_new(D), Vec::<Block>::new());
        let a = node_with(st, empty, "10.0.0.1:18444"); // only referenced by addr
        let a_addr = a.listen.clone();

        let b = node_with(ChainState::test_new(D), Vec::new(), "10.0.0.2:18444");
        b.book.lock().unwrap().merge(&a_addr, now_unix());
        let addr_b = spawn_server(b.clone());

        let c = node_with(ChainState::test_new(D), Vec::new(), "10.0.0.3:18444");
        let r = gossip_round(&addr_b, &c).expect("round C→B");
        assert_eq!(r.learned, 1, "C learns exactly A");
        assert!(c.book.lock().unwrap().addrs().contains(&a_addr));
        assert!(b
            .book
            .lock()
            .unwrap()
            .addrs()
            .contains(&"10.0.0.3:18444".to_string()));
    }

    #[test]
    fn gossiper_loop_converges_two_nodes() {
        // A serves continuously; B's gossiper loop (seeds = [A]) must pull
        // A's chain until the tips match, then stay quiet.
        let (st_a, blocks_a) = mined_chain(2);
        let tip_a = st_a.tip_hash.clone();
        let a = node_with(st_a, blocks_a, "127.0.0.1:2");

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr_a = listener.local_addr().expect("addr").to_string();
        let a_srv = a.clone();
        std::thread::spawn(move || {
            // multiple rounds will dial: serve until process ends
            for s in listener.incoming() {
                let st = a_srv.clone();
                std::thread::spawn(move || {
                    let _ = handle_conn(s.expect("sock"), &st);
                });
            }
        });

        let b = node_with(ChainState::test_new(D), Vec::new(), "127.0.0.1:3");
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = Arc::clone(&stop);
        let b2 = b.clone();
        let seeds = vec![addr_a.clone()];
        let handle = std::thread::spawn(move || {
            gossiper_loop(seeds, b2, Duration::from_millis(25), stop2);
        });

        // wait (bounded) for convergence
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while b.best_height() < 2 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        stop.store(true, Ordering::Relaxed);
        let _ = handle.join();

        assert_eq!(b.best_height(), 2, "gossiper loop must converge to A's tip");
        assert_eq!(b.chain.lock().unwrap().tip_hash, tip_a);
    }

    #[test]
    fn mempool_relays_over_wire() {
        // A mines a chain with a KNOWN key, pools a signed spend, then runs a
        // gossip round against empty B. B's pool must end up holding the tx.
        use pqbit_core::{sign_pq, TxIn, TxOut};

        let kp = generate_pq_keypair(SigAlgo::MlDsa44).expect("keygen");
        let (st_a, blocks_a) = {
            let mut st = ChainState::test_new(D);
            let blk = Block {
                height: 1,
                prev_hash: String::new(),
                timestamp: 1_700_000_000,
                transactions: vec![crate::chain::coinbase(
                    kp.public_key.bytes.clone(),
                    REWARD,
                    1,
                )],
                utxo_root: String::new(),

                nonce: 0,
            };
            let mined = crate::chain::mine_block(blk, D, 2_000_000).expect("mine");
            st.apply_block(&mined, REWARD).expect("apply");
            (st, vec![mined])
        };
        let a = node_with(st_a, blocks_a, "10.0.0.11:18444");

        // signed spend of the coinbase UTXO
        let ((txid, vout), (value, _)) = a
            .chain
            .lock()
            .unwrap()
            .utxos
            .iter()
            .next()
            .map(|(k, v)| (k.clone(), v.clone()))
            .unwrap();
        let mut tx = pqbit_core::Transaction {
            version: 1,
            inputs: vec![TxIn {
                prev_txid: hex::decode(&txid).unwrap().try_into().unwrap(),
                vout,
                signature: vec![],
            }],
            outputs: vec![TxOut {
                value,
                pubkey: vec![0xEE; 1312],
            }],
            locktime: 0,
        };
        tx.inputs[0].signature =
            sign_pq(SigAlgo::MlDsa44, &kp.secret_key.bytes, &tx.sighash()).expect("sign");
        a.pool
            .lock()
            .unwrap()
            .accept(&tx, &a.chain.lock().unwrap())
            .expect("pool A");

        let b = node_with(ChainState::test_new(D), Vec::new(), "10.0.0.12:18444");
        let addr_b = spawn_server(b.clone());

        let r = gossip_round(&addr_b, &a).expect("round");
        assert_eq!(r.pushed, 1, "A is taller: pushes its block");

        // Push is fire-and-forget: B's handler applies the block and admits
        // the relayed txs async. Wait (bounded) for both to land.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while (b.best_height() < 1 || b.pool.lock().unwrap().is_empty())
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(b.best_height(), 1, "B applied the pushed block");
        assert_eq!(b.pool.lock().unwrap().len(), 1, "tx relayed over wire");
    }

    #[test]
    fn mine_one_packs_pool_and_drains() {
        // Known-key chain, one pooled spend → mine_one must produce a block
        // containing coinbase + spend, apply it, and drain the pool.
        use pqbit_core::{sign_pq, TxIn, TxOut};

        let kp = generate_pq_keypair(SigAlgo::MlDsa44).expect("keygen");
        let (st, blocks) = {
            let mut st = ChainState::test_new(D);
            let blk = Block {
                height: 1,
                prev_hash: String::new(),
                timestamp: 1_700_000_000,
                transactions: vec![crate::chain::coinbase(
                    kp.public_key.bytes.clone(),
                    REWARD,
                    1,
                )],
                utxo_root: String::new(),

                nonce: 0,
            };
            let mined = crate::chain::mine_block(blk, D, 2_000_000).expect("mine");
            st.apply_block(&mined, REWARD).expect("apply");
            (st, vec![mined])
        };
        let mut n = node_with(st, blocks, "10.0.0.13:18444");
        n.miner_key = Arc::new(kp.public_key.bytes.clone());

        let ((txid, vout), (value, _)) = n
            .chain
            .lock()
            .unwrap()
            .utxos
            .iter()
            .next()
            .map(|(k, v)| (k.clone(), v.clone()))
            .unwrap();
        let mut tx = pqbit_core::Transaction {
            version: 1,
            inputs: vec![TxIn {
                prev_txid: hex::decode(&txid).unwrap().try_into().unwrap(),
                vout,
                signature: vec![],
            }],
            outputs: vec![TxOut {
                value,
                pubkey: vec![0x77; 1312],
            }],
            locktime: 0,
        };
        tx.inputs[0].signature =
            sign_pq(SigAlgo::MlDsa44, &kp.secret_key.bytes, &tx.sighash()).expect("sign");
        n.pool
            .lock()
            .unwrap()
            .accept(&tx, &n.chain.lock().unwrap())
            .expect("pool");

        let blk = mine_one(&n, 2_000_000).expect("mine_one");
        assert_eq!(blk.transactions.len(), 2, "coinbase + pooled spend");
        assert_eq!(n.best_height(), 2);
        assert!(
            n.pool.lock().unwrap().is_empty(),
            "pool drained after mining"
        );
    }

    #[test]
    fn reorg_to_longer_fork_branch() {
        // Two miners build different blocks at height 2 (fork). The fork with
        // MORE work (height 3) wins: node must reorg and orphan our block 2.
        use pqbit_core::{generate_pq_keypair, SigAlgo};
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).expect("keygen");

        // common ancestor: block 1
        let mut st0 = ChainState::test_new(D);
        let b1 = {
            let blk = Block {
                height: 1,
                prev_hash: String::new(),
                timestamp: 1_700_000_000,
                transactions: vec![crate::chain::coinbase(
                    kp.public_key.bytes.clone(),
                    REWARD,
                    1,
                )],
                utxo_root: String::new(),

                nonce: 0,
            };
            let mined = crate::chain::mine_block(blk, D, 2_000_000).expect("mine");
            st0.apply_block(&mined, REWARD).expect("apply");
            mined
        };

        // our branch: block 2A on top of block 1
        let mut st_a = st0.clone();
        let b2a = {
            let blk = Block {
                height: 2,
                prev_hash: st_a.tip_hash.clone(),
                timestamp: 1_700_000_100,
                transactions: vec![crate::chain::coinbase(
                    kp.public_key.bytes.clone(),
                    REWARD,
                    2,
                )],
                utxo_root: String::new(),

                nonce: 0,
            };
            let mined = crate::chain::mine_block(blk, D, 2_000_000).expect("mine");
            st_a.apply_block(&mined, REWARD).expect("apply");
            mined
        };

        // node holds branch A (tip = 2A)
        let n = node_with(st_a, vec![b1.clone(), b2a.clone()], "10.0.0.21:18444");
        assert_eq!(n.best_height(), 2);

        // rival branch: blocks 2B and 3 (LONGER) — mined off the same block 1
        let mut st_b = st0.clone();
        let b2b = {
            let blk = Block {
                height: 2,
                prev_hash: st_b.tip_hash.clone(),
                timestamp: 1_700_000_200,
                transactions: vec![crate::chain::coinbase(
                    kp.public_key.bytes.clone(),
                    REWARD,
                    2,
                )],
                utxo_root: String::new(),

                nonce: 0,
            };
            let mined = crate::chain::mine_block(blk, D, 2_000_000).expect("mine");
            st_b.apply_block(&mined, REWARD).expect("apply");
            mined
        };
        let b3 = {
            let blk = Block {
                height: 3,
                prev_hash: st_b.tip_hash.clone(),
                timestamp: 1_700_000_300,
                transactions: vec![crate::chain::coinbase(
                    kp.public_key.bytes.clone(),
                    REWARD,
                    3,
                )],
                utxo_root: String::new(),

                nonce: 0,
            };
            let mined = crate::chain::mine_block(blk, D, 2_000_000).expect("mine");
            st_b.apply_block(&mined, REWARD).expect("apply");
            mined
        };

        // 2B arrives first: same height sibling → stashed, tip unchanged
        n.apply_incoming(&b2b).expect("stash sibling");
        assert_eq!(n.best_height(), 2);

        // block 3 arrives: branch (1←2B←3) is fully known & LONGER → reorg
        n.apply_incoming(&b3).expect("reorg");
        assert_eq!(n.best_height(), 3, "reorged to the longer branch");
        assert_eq!(n.chain.lock().unwrap().tip_hash, b3.hash());
        // reorg v2 keeps competing forks; only canonical membership changes
        let store = n.blocks.lock().unwrap();
        let canonical: Vec<String> = store
            .canonical_hashes(&b3.hash())
            .expect("winning branch in store");
        assert_eq!(canonical, vec![b1.hash(), b2b.hash(), b3.hash()]);
        assert!(store.contains(&b2a.hash()), "orphaned fork stays stashed");
        assert_eq!(store.stashed_count(), 1);
    }

    #[test]
    fn bad_push_block_is_rejected() {
        // A pushes a garbage block to B: B must reject it (BadBlock) and its
        // chain must stay untouched.
        let b = node_with(ChainState::test_new(D), Vec::new(), "10.0.0.5:18444");
        let junk = fake_block(1, ""); // no PoW, wrong chaining
        let err = b.apply_incoming(&junk).unwrap_err();
        assert!(matches!(err, NetError::BadBlock(_)));
        assert_eq!(b.best_height(), 0);
        assert!(b.blocks.lock().unwrap().is_empty());
    }

    #[test]
    fn forged_sibling_rejected_and_fork_store_bounded() {
        use pqbit_core::generate_pq_keypair;
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).expect("keygen");
        let mut st0 = ChainState::test_new(D);
        let b1 = {
            let blk = Block {
                height: 1,
                prev_hash: String::new(),
                timestamp: 1_700_000_000,
                transactions: vec![crate::chain::coinbase(
                    kp.public_key.bytes.clone(),
                    REWARD,
                    1,
                )],
                utxo_root: String::new(),

                nonce: 0,
            };
            let mined = crate::chain::mine_block(blk, D, 2_000_000).expect("mine");
            st0.apply_block(&mined, REWARD).expect("apply");
            mined
        };
        let n = node_with(st0, vec![b1], "10.0.0.22:18444");

        // No PoW: rejected before touching the store.
        let junk = fake_block(1, "deadbeef");
        assert!(matches!(
            n.apply_incoming(&junk),
            Err(NetError::BadBlock(_))
        ));
        assert_eq!(n.blocks.lock().unwrap().len(), 1);

        // Valid-PoW siblings still cannot grow the store past MAX_FORK_BLOCKS.
        for ts in 0..(MAX_FORK_BLOCKS + 10) {
            // empty tx list keeps the PoW preimage tiny (this test exercises
            // the PoW gate + store cap, not transaction validation)
            let blk = Block {
                height: 1,
                prev_hash: "deadbeef".into(),
                timestamp: 1_700_000_000 + ts as u64,
                transactions: vec![],
                utxo_root: String::new(),

                nonce: 0,
            };
            let mined = crate::chain::mine_block(blk, D, 2_000_000).expect("mine");
            n.apply_incoming(&mined).expect("valid PoW sibling");
        }
        {
            let store = n.blocks.lock().unwrap();
            assert_eq!(store.stashed_count(), MAX_FORK_BLOCKS);
            assert_eq!(store.len(), MAX_FORK_BLOCKS + 1); // canonical tip kept
        }
        assert_eq!(n.best_height(), 1);
    }

    #[test]
    fn reorg_v2_does_not_pool_txs_from_stashed_siblings() {
        use pqbit_core::{generate_pq_keypair, sign_pq, Transaction, TxIn, TxOut};
        let a = generate_pq_keypair(SigAlgo::MlDsa44).expect("keygen");
        let b = generate_pq_keypair(SigAlgo::MlDsa44).expect("keygen");
        let pk = a.public_key.bytes.clone();
        let mine = |h: u64, prev: String, ts: u64, txs: Vec<pqbit_core::Transaction>| {
            let blk = Block {
                height: h,
                prev_hash: prev,
                timestamp: ts,
                transactions: txs,
                utxo_root: String::new(),

                nonce: 0,
            };
            crate::chain::mine_block(blk, D, 2_000_000).expect("mine")
        };

        // Canonical chain A: b1 <- b2a
        let mut st = ChainState::test_new(D);
        let b1 = mine(
            1,
            String::new(),
            1_700_000_000,
            vec![coinbase(pk.clone(), REWARD, 1)],
        );
        st.apply_block(&b1, REWARD).unwrap();
        let b2a = mine(
            2,
            b1.hash(),
            1_700_000_001,
            vec![coinbase(pk.clone(), REWARD, 2)],
        );
        st.apply_block(&b2a, REWARD).unwrap();
        let n = node_with(st, vec![b1.clone(), b2a.clone()], "10.0.0.24:18444");

        // Rival branch 1 <- b2b <- b3 (longer) wins a reorg.
        let b2b = mine(
            2,
            b1.hash(),
            1_700_000_002,
            vec![coinbase(pk.clone(), REWARD, 2)],
        );
        n.apply_incoming(&b2b).expect("stash sibling 2B");
        let b3 = mine(
            3,
            b2b.hash(),
            1_700_000_003,
            vec![coinbase(pk.clone(), REWARD, 3)],
        );
        n.apply_incoming(&b3).expect("reorg to 2B/3");
        assert_eq!(n.best_height(), 3);

        // A competing sibling 3C on b2b carrying a VALID spend of b2b's
        // coinbase. It is stashed (never canonical), but its tx would validate
        // against the winning chain — v1's "every non-branch store block is
        // orphaned" sweep would inject this ghost tx into our mempool.
        let cb_sighash = b2b.transactions[0].sighash();
        let mut spend = Transaction {
            version: 1,
            inputs: vec![TxIn {
                prev_txid: cb_sighash,
                vout: 0,
                signature: vec![],
            }],
            outputs: vec![TxOut {
                value: REWARD,
                pubkey: b.public_key.bytes.clone(),
            }],
            locktime: 0,
        };
        spend.inputs[0].signature =
            sign_pq(SigAlgo::MlDsa44, &a.secret_key.bytes, &spend.sighash()).unwrap();
        let b3c = mine(
            3,
            b2b.hash(),
            1_700_000_004,
            vec![coinbase(pk.clone(), REWARD, 3), spend],
        );
        n.apply_incoming(&b3c).expect("stash sibling 3C");

        // Extend the winning branch: triggers apply_incoming with 0 disconnected
        // canonical blocks. v2 only returns txs from disconnected blocks.
        let b4 = mine(
            4,
            b3.hash(),
            1_700_000_005,
            vec![coinbase(pk.clone(), REWARD, 4)],
        );
        n.apply_incoming(&b4).expect("extend winning branch");
        assert_eq!(n.best_height(), 4);
        assert!(
            n.pool.lock().unwrap().is_empty(),
            "stashed tx leaked into mempool"
        );
        {
            let store = n.blocks.lock().unwrap();
            assert!(store.contains(&b3c.hash()), "competing fork must survive");
            assert_eq!(
                store.canonical_hashes(&b4.hash()).unwrap(),
                vec![b1.hash(), b2b.hash(), b3.hash(), b4.hash()]
            );
        }
    }

    #[test]
    fn mine_one_packs_fee_into_coinbase_and_drains_pool() {
        use pqbit_core::sign_pq;
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).expect("keygen");
        let to = generate_pq_keypair(SigAlgo::MlDsa44).expect("keygen");
        let mut st = ChainState::test_new(D);
        let b1 = crate::chain::mine_block(
            Block {
                height: 1,
                prev_hash: String::new(),
                timestamp: 1_700_000_000,
                transactions: vec![coinbase(kp.public_key.bytes.clone(), REWARD, 1)],
                utxo_root: String::new(),

                nonce: 0,
            },
            D,
            2_000_000,
        )
        .expect("mine");
        st.apply_block(&b1, REWARD).unwrap();
        let n = node_with(st, vec![b1.clone()], "10.0.0.25:18444");

        let mut spend = Transaction {
            version: 1,
            inputs: vec![pqbit_core::TxIn {
                prev_txid: b1.transactions[0].sighash(),
                vout: 0,
                signature: vec![],
            }],
            outputs: vec![TxOut {
                value: REWARD - 7,
                pubkey: to.public_key.bytes.clone(),
            }],
            locktime: 0,
        };
        spend.inputs[0].signature =
            sign_pq(SigAlgo::MlDsa44, &kp.secret_key.bytes, &spend.sighash()).unwrap();
        n.pool
            .lock()
            .unwrap()
            .accept(&spend, &n.chain.lock().unwrap())
            .unwrap();

        let mined = mine_one(&n, 2_000_000).expect("mine fee block");
        assert_eq!(mined.transactions.len(), 2);
        assert_eq!(mined.transactions[0].outputs[0].value, REWARD + 7);
        assert_eq!(mined.transactions[1].sighash(), spend.sighash());
        assert!(n.pool.lock().unwrap().is_empty());
        assert_eq!(n.chain.lock().unwrap().total_supply, 2 * REWARD + 7);
        assert_eq!(n.best_height(), 2);
    }

    /// If durable-log I/O fails, RAM must roll back to the exact pre-block
    /// state instead of claiming a canonical block absent from `chain.bin`.
    #[test]
    fn durable_log_failure_rolls_back_in_memory_chain() {
        use crate::persist::BlockLog;
        let dir = std::env::temp_dir().join(format!("pqbit-logfail-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("chain.bin");
        std::fs::write(&path, b"").unwrap();
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let mut n = node_with(ChainState::test_new(D), vec![], "10.0.0.26:18444");
        // Read-only handle: append() must fail with EBADF, simulating ENOSPC.
        let ro = std::fs::File::open(&path).unwrap();
        n.chain_log = Arc::new(Mutex::new(Some(BlockLog::from_file(ro, path.clone()))));
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let blk = crate::chain::mine_block(
            Block {
                height: 1,
                prev_hash: String::new(),
                timestamp: now,
                transactions: vec![coinbase(kp.public_key.bytes.clone(), REWARD, 1)],
                utxo_root: String::new(),

                nonce: 0,
            },
            D,
            1_000_000,
        )
        .expect("mine");
        assert!(matches!(n.apply_incoming(&blk), Err(NetError::Io(_))));
        assert_eq!(n.best_height(), 0);
        assert_eq!(n.chain.lock().unwrap().undo.len(), 0);
        assert_eq!(n.chain.lock().unwrap().total_supply, 0);
        assert_eq!(n.blocks.lock().unwrap().len(), 0);
        assert_eq!(n.blocks.lock().unwrap().canonical_hashes(""), None);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn mining_log_failure_rolls_back_chain_store_and_keeps_pool() {
        use crate::persist::BlockLog;
        use pqbit_core::{sign_pq, TxIn};
        let dir = std::env::temp_dir().join(format!("pqbit-minefail-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("chain.bin");
        std::fs::write(&path, b"").unwrap();
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let blk1 = crate::chain::mine_block(
            Block {
                height: 1,
                prev_hash: String::new(),
                timestamp: now,
                transactions: vec![coinbase(kp.public_key.bytes.clone(), REWARD, 1)],
                utxo_root: String::new(),

                nonce: 0,
            },
            D,
            1_000_000,
        )
        .expect("mine block 1");
        let mut n = node_with(ChainState::test_new(D), vec![], "10.0.0.28:18444");
        n.apply_incoming(&blk1).expect("apply block 1");
        let tip_before = n.chain.lock().unwrap().tip_hash.clone();
        let supply_before = n.chain.lock().unwrap().total_supply;
        let txid = hex::encode(blk1.transactions[0].sighash());
        let mut spend = Transaction {
            version: 1,
            inputs: vec![TxIn {
                prev_txid: hex::decode(&txid).unwrap().try_into().unwrap(),
                vout: 0,
                signature: vec![],
            }],
            outputs: vec![TxOut {
                value: REWARD - 5,
                pubkey: kp.public_key.bytes.clone(),
            }],
            locktime: 0,
        };
        spend.inputs[0].signature =
            sign_pq(SigAlgo::MlDsa44, &kp.secret_key.bytes, &spend.sighash()).unwrap();
        n.pool
            .lock()
            .unwrap()
            .accept(&spend, &n.chain.lock().unwrap())
            .unwrap();
        // Read-only handle: append() fails with EBADF, simulating ENOSPC.
        let ro = std::fs::File::open(&path).unwrap();
        n.chain_log = Arc::new(Mutex::new(Some(BlockLog::from_file(ro, path.clone()))));

        assert!(matches!(mine_one(&n, 2_000_000), Err(NetError::Io(_))));
        assert_eq!(n.best_height(), 1, "failed mine must not advance tip");
        assert_eq!(n.chain.lock().unwrap().tip_hash, tip_before);
        assert_eq!(n.chain.lock().unwrap().total_supply, supply_before);
        assert_eq!(n.chain.lock().unwrap().undo.len(), 1);
        assert_eq!(n.blocks.lock().unwrap().len(), 1);
        assert_eq!(n.blocks.lock().unwrap().stashed_count(), 0);
        assert_eq!(
            n.blocks.lock().unwrap().canonical_hashes(&tip_before),
            Some(vec![tip_before.clone()])
        );
        assert_eq!(n.pool.lock().unwrap().len(), 1, "pool tx retained");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn concurrent_incoming_blocks_keep_chain_store_and_log_ordered() {
        use crate::persist::BlockLog;
        let dir = std::env::temp_dir().join(format!("pqbit-ingest-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("chain.bin");
        let _ = std::fs::remove_file(&path);
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let blk = crate::chain::mine_block(
            Block {
                height: 1,
                prev_hash: String::new(),
                timestamp: now,
                transactions: vec![coinbase(kp.public_key.bytes.clone(), REWARD, 1)],
                utxo_root: String::new(),

                nonce: 0,
            },
            D,
            1_000_000,
        )
        .expect("mine");
        let mut n = node_with(ChainState::test_new(D), vec![], "10.0.0.27:18444");
        n.chain_log = Arc::new(Mutex::new(Some(BlockLog::open(&path).unwrap())));
        let barrier = Arc::new(std::sync::Barrier::new(4));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let n = n.clone();
            let blk = blk.clone();
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                n.apply_incoming(&blk)
            }));
        }
        let mut ok = 0;
        for h in handles {
            match h.join().unwrap() {
                Ok(()) => ok += 1,
                Err(NetError::BadBlock(NodeError::BadPrevHash)) => {}
                Err(e) => panic!("unexpected concurrent ingest error: {e:?}"),
            }
        }
        assert_eq!(ok, 4, "duplicate incoming block is idempotent");
        assert_eq!(n.best_height(), 1);
        assert_eq!(n.blocks.lock().unwrap().len(), 1);
        assert_eq!(BlockLog::load(&path).unwrap().blocks.len(), 1);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn cross_network_handshake_is_rejected() {
        let node = node_with(ChainState::test_new(D), Vec::new(), "10.0.0.30:18444");
        let addr = spawn_server(node);
        let mut c = TcpStream::connect(&addr).unwrap();
        c.set_read_timeout(Some(READ_TIMEOUT)).unwrap();
        write_message(
            &mut c,
            MSG_HANDSHAKE,
            &encode_handshake(crate::chain::Network::Testnet.magic(), VERSION, 0),
        )
        .unwrap();
        match read_message(&mut c) {
            Err(NetError::Io(e))
                if matches!(
                    e.kind(),
                    ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::BrokenPipe
                ) => {}
            other => panic!(
                "testnet magic must not handshake with a mainnet node, got {:?}",
                other.map(|m| m.kind)
            ),
        }
    }

    #[test]
    fn consensus_reward_follows_height_schedule() {
        let mut node = node_with(ChainState::test_new(D), Vec::new(), "10.0.0.31:18444");
        node.consensus_reward = true;
        assert_eq!(node.reward_at(1), 0);
        assert_eq!(node.reward_at(2), 50 * 100_000_000);
        assert_eq!(node.reward_at(210_002), 25 * 100_000_000);
    }
}
