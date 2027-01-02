//! pqbit-node — lightweight post-quantum Bitcoin testnet node (Hartwell Labs).
//!
//! Phase-3 CLI adds `serve`: a gossiping p2p peer. It mines its chain, then
//! exchanges addr books and blocks with peers it dials (seeds) — pull when
//! they are taller, push when we are, every block PQ-validated on arrival.

mod chain;
mod mempool;
mod net;
mod persist;
mod store;

use chain::{mine_block, Block, ChainState, Network};
use clap::{Parser, Subcommand};
use pqbit_core::{algo_for_pubkey, generate_pq_keypair, SigAlgo};
use sha2::{Digest, Sha256};
use std::sync::Arc;

/// Selectable day-one PQ output type (FIPS 204 / FIPS 205).
#[derive(Clone, Copy, clap::ValueEnum)]
enum PqAlgo {
    /// ML-DSA-44 (1312 B key, 2420 B sig) — compact, fast
    #[value(name = "ml-dsa-44")]
    MlDsa44,
    /// SLH-DSA-SHA2-128s (32 B key, 7856 B sig) — conservative hash-based
    #[value(name = "slh-dsa-sha2-128s")]
    SlhDsaSha2_128s,
}

impl PqAlgo {
    fn sig_algo(self) -> SigAlgo {
        match self {
            PqAlgo::MlDsa44 => SigAlgo::MlDsa44,
            PqAlgo::SlhDsaSha2_128s => SigAlgo::SlhDsaSha2_128s,
        }
    }
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum NetChoice {
    #[value(name = "mainnet")]
    Mainnet,
    #[value(name = "testnet")]
    Testnet,
}

impl NetChoice {
    fn network(self) -> Network {
        match self {
            NetChoice::Mainnet => Network::Mainnet,
            NetChoice::Testnet => Network::Testnet,
        }
    }
}

#[derive(Parser)]
#[command(
    name = "pqbit-node",
    about = "Post-quantum Bitcoin testnet node (Hartwell Labs)",
    version
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Mine a fresh local chain: `pqbit-node mine --blocks 3`
    Mine {
        #[arg(long, default_value_t = 3)]
        blocks: u64,
        #[arg(long, default_value_t = 12)]
        difficulty: u32,
        #[arg(long, default_value_t = 50)]
        reward: u64,
        /// Payout address (pubkey hex); defaults to a fresh keypair
        #[arg(long)]
        payout: Option<String>,
        /// Dump the UTXO set after mining ("value pubkey_hex" lines)
        #[arg(long)]
        dump_utxos: Option<String>,
        /// Extended dump format: "value pubkey_hex txid_hex vout" (for `send`)
        #[arg(long, default_value_t = false)]
        extended: bool,
        /// Consensus network (testnet default)
        #[arg(long, value_enum, default_value = "testnet")]
        network: NetChoice,
    },
    /// Verify the PQ signing machinery end-to-end (keygen → sign → verify)
    SelfTest,
    /// Validate a signed tx (wire hex from `send`) against a UTXO dump;
    /// exit 0 = would enter mempool. Future RPC injection point.
    Submit {
        /// Path to file with the tx wire-hex (from `send --out`)
        #[arg(long)]
        tx: String,
        /// Extended UTXO dump (from `mine/serve --dump-utxos --extended`)
        #[arg(long)]
        utxos: String,
        /// Consensus network (testnet default)
        #[arg(long, value_enum, default_value = "testnet")]
        network: NetChoice,
    },
    /// Push a signed tx to a LIVE node over the p2p wire (handshake + MSG_TX);
    /// the node validates it into its mempool, miners will pack it.
    Broadcast {
        /// host:port of the node (its --listen address)
        #[arg(long)]
        addr: String,
        /// Path to file with the tx wire-hex (from `send --out`)
        #[arg(long)]
        tx: String,
        /// Consensus network (testnet default)
        #[arg(long, value_enum, default_value = "testnet")]
        network: NetChoice,
    },
    /// Generate a new PQ keypair (a wallet): prints the public key (used as
    /// the payout address in coinbase/outputs) and the secret key.
    ///
    /// Use --passphrase to encrypt pqbit.sk at rest (PBKDF2-SHA256 + stream cipher).
    Wallet {
        /// Write keys to files instead of stdout (pqbit.pk / pqbit.sk)
        #[arg(long, default_value_t = false)]
        write: bool,
        /// PQ signature scheme for the generated address
        #[arg(long, value_enum, default_value = "ml-dsa-44")]
        algo: PqAlgo,
        /// Encrypt the secret key file with this passphrase
        #[arg(long)]
        passphrase: Option<String>,
    },
    /// Show balance for a payout address (public key hex) by scanning an
    /// UTXO-export file (plain text, one `value pubkey_hex` per line; written
    /// by `serve --dump-utxos` at shutdown — no serde, per repo rules).
    Balance {
        /// Public key hex (the payout address)
        #[arg(long)]
        address: String,
        /// UTXO export file ("value pubkey_hex" lines)
        #[arg(long)]
        utxos: String,
    },
    /// Build a signed spend from YOUR secret key (pqbit.sk) to a recipient
    /// address, writing the wire-encoded transaction to a file. v1 spends
    /// the FIRST UTXO found in `--owned` (an export listing your UTXOs with
    /// txid/vout: "value pubkey_hex txid_hex vout" — extended dump from
    /// `serve --dump-utxos --extended`).
    Send {
        #[arg(long, default_value = "pqbit.sk")]
        sk: String,
        /// Public key file (wallet --write creates it); UTXOs are matched by pubkey
        #[arg(long, default_value = "pqbit.pk")]
        pk: String,
        #[arg(long)]
        owned: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        out: String,
        /// Explicit fee in pq-sats (input - output), paid to the miner
        #[arg(long, default_value_t = 0)]
        fee: u64,
        /// Amount to send in pq-sats (default: sweep all owned UTXOs)
        #[arg(long)]
        amount: Option<u64>,
        /// Passphrase for an encrypted pqbit.sk file
        #[arg(long)]
        passphrase: Option<String>,
        /// Consensus network (signature domain; testnet default)
        #[arg(long, value_enum, default_value = "testnet")]
        network: NetChoice,
    },
    /// Mine a local chain and gossip with peers: `pqbit-node serve --seed 127.0.0.1:18445`
    Serve {
        #[arg(long, default_value_t = 5)]
        blocks: u64,
        #[arg(long, default_value_t = 12)]
        difficulty: u32,
        #[arg(long, default_value_t = 50)]
        reward: u64,
        /// Listen address (default: testnet 127.0.0.1:18445, mainnet 18444)
        #[arg(long)]
        listen: Option<String>,
        /// Peer address to gossip with (repeatable)
        #[arg(long = "seed")]
        seeds: Vec<String>,
        /// Persistent peer store file (addr book survives restarts)
        #[arg(long = "peers-file")]
        peers_file: Option<String>,
        /// Crash-safe append-only block log (chain survives restarts)
        #[arg(long = "chain-file")]
        chain_file: Option<String>,
        /// Serve a read-only JSON status endpoint on 127.0.0.1:PORT (explorer-lite)
        #[arg(long = "status-port")]
        status_port: Option<u16>,
        /// Gossip interval in seconds
        #[arg(long, default_value_t = 10)]
        interval: u64,
        /// Keep mining new blocks on the tip forever (packs mempool txs)
        #[arg(long, default_value_t = false)]
        keep_mining: bool,
        /// Payout address for coinbase (pubkey hex); defaults to a fresh key
        #[arg(long)]
        payout: Option<String>,
        /// Dump the UTXO set ("value pubkey_hex" lines) to this file after mining
        #[arg(long)]
        dump_utxos: Option<String>,
        /// Extended dump: "value pubkey_hex txid_hex vout" (for `send`)
        #[arg(long, default_value_t = false)]
        extended: bool,
        /// Minimum relay feerate in pq-sats per 1e6 weight units (0 = any fee)
        #[arg(long = "min-feerate", default_value_t = 0)]
        min_feerate: u64,
        /// Consensus network (testnet default)
        #[arg(long, value_enum, default_value = "testnet")]
        network: NetChoice,
    },
}

/// Encode a PQ verifying key as `pq1` + hex(pubkey) + 8 hex checksum chars.
fn address_encode(pubkey: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"pqbit-address-v1");
    h.update(pubkey);
    let d = h.finalize();
    format!("pq1{}{}", hex::encode(pubkey), hex::encode(&d[..4]))
}

/// Decode a `pq1...` address (or legacy raw hex pubkey) into pubkey bytes.
fn address_decode(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if !s.starts_with("pq1") {
        return hex::decode(s).map_err(|_| "bad address hex".to_string());
    }
    let body = &s[3..];
    if body.len() < 8 {
        return Err("address too short".to_string());
    }
    let (pk_hex, ck_hex) = body.split_at(body.len() - 8);
    let pk = hex::decode(pk_hex).map_err(|_| "bad address hex".to_string())?;
    if algo_for_pubkey(&pk).is_none() {
        return Err("unsupported PQ public key length".to_string());
    }
    let want = address_encode(&pk);
    if !want.eq_ignore_ascii_case(s) || !ck_hex.eq_ignore_ascii_case(&want[want.len() - 8..]) {
        return Err("bad address checksum".to_string());
    }
    Ok(pk)
}

/// Create a file readable/writable only by its owner (0600 on Unix).
#[cfg(unix)]
fn create_private_file(path: &str) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn create_private_file(path: &str) -> std::io::Result<std::fs::File> {
    std::fs::File::create(path)
}

const WALLET_KDF_ITERS: u32 = 200_000;
const WALLET_MAGIC: &str = "pqsk1";

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let d = Sha256::digest(key);
        k[..32].copy_from_slice(&d);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut ih = Sha256::new();
    ih.update(ipad);
    ih.update(data);
    let inner = ih.finalize();
    let mut oh = Sha256::new();
    oh.update(opad);
    oh.update(inner);
    oh.finalize().into()
}

fn pbkdf2_sha256(password: &[u8], salt: &[u8], iters: u32) -> [u8; 32] {
    let mut block = Vec::with_capacity(salt.len() + 4);
    block.extend_from_slice(salt);
    block.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(password, &block);
    let mut out = u;
    let mut i = 1u32;
    while i < iters {
        u = hmac_sha256(password, &u);
        for (o, b) in out.iter_mut().zip(u.iter()) {
            *o ^= *b;
        }
        i += 1;
    }
    out
}

fn keystream(key: &[u8], nonce: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut counter: u32 = 0;
    while out.len() < len {
        let mut h = Sha256::new();
        h.update(key);
        h.update(nonce);
        h.update(counter.to_le_bytes());
        let block = h.finalize();
        out.extend_from_slice(&block);
        counter = counter.saturating_add(1);
    }
    out.truncate(len);
    out
}

fn xor_bytes(data: &[u8], ks: &[u8]) -> Vec<u8> {
    data.iter().zip(ks.iter()).map(|(a, b)| a ^ b).collect()
}

fn wallet_encrypt(secret_hex: &str, password: &str) -> String {
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 16];
    use rand::RngCore;
    let mut rng = rand::rngs::OsRng;
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut nonce);
    let key = pbkdf2_sha256(password.as_bytes(), &salt, WALLET_KDF_ITERS);
    let plain = secret_hex.as_bytes();
    let ks = keystream(&key, &nonce, plain.len());
    let ct = xor_bytes(plain, &ks);
    let mut mac_data = Vec::new();
    mac_data.extend_from_slice(b"pqsk1-mac");
    mac_data.extend_from_slice(&salt);
    mac_data.extend_from_slice(&nonce);
    mac_data.extend_from_slice(&ct);
    mac_data.extend_from_slice(&WALLET_KDF_ITERS.to_le_bytes());
    let mac = hmac_sha256(&key, &mac_data);
    format!(
        "{WALLET_MAGIC}${}${}${}${}${}",
        WALLET_KDF_ITERS,
        hex::encode(salt),
        hex::encode(nonce),
        hex::encode(ct),
        hex::encode(mac)
    )
}

fn wallet_decrypt(contents: &str, password: &str) -> Result<String, String> {
    let parts: Vec<&str> = contents.trim().split('$').collect();
    if parts.len() != 6 || parts[0] != WALLET_MAGIC {
        return Err("not an encrypted pqbit key file".to_string());
    }
    let iters: u32 = parts[1].parse().map_err(|_| "bad kdf iters")?;
    let salt = hex::decode(parts[2]).map_err(|_| "bad salt")?;
    let nonce = hex::decode(parts[3]).map_err(|_| "bad nonce")?;
    let ct = hex::decode(parts[4]).map_err(|_| "bad ciphertext")?;
    let mac = hex::decode(parts[5]).map_err(|_| "bad mac")?;
    let key = pbkdf2_sha256(password.as_bytes(), &salt, iters);
    let mut mac_data = Vec::new();
    mac_data.extend_from_slice(b"pqsk1-mac");
    mac_data.extend_from_slice(&salt);
    mac_data.extend_from_slice(&nonce);
    mac_data.extend_from_slice(&ct);
    mac_data.extend_from_slice(&iters.to_le_bytes());
    let expected = hmac_sha256(&key, &mac_data);
    if mac.len() != expected.len()
        || mac
            .iter()
            .zip(expected.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            != 0
    {
        return Err("wrong password or corrupted key file".to_string());
    }
    let ks = keystream(&key, &nonce, ct.len());
    let plain = xor_bytes(&ct, &ks);
    String::from_utf8(plain).map_err(|_| "decrypted key is not utf8".to_string())
}

fn read_secret_key(path: &str, passphrase: Option<&str>) -> String {
    let raw = std::fs::read_to_string(path)
        .expect("read sk")
        .trim()
        .to_string();
    if raw.starts_with(&format!("{WALLET_MAGIC}$")) {
        let pw = passphrase.unwrap_or_else(|| {
            eprintln!("ERROR: key file is encrypted; pass --passphrase");
            std::process::exit(1);
        });
        match wallet_decrypt(&raw, pw) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("ERROR: {e}");
                std::process::exit(1);
            }
        }
    } else {
        raw
    }
}

#[derive(Debug)]
struct SpendPlan {
    inputs: Vec<(u64, String, u32)>,
    send_value: u64,
    change: u64,
}

/// Select owned UTXOs to cover `amount + fee` (or sweep when `amount` is None).
/// Returns selected inputs, send value, change, and fee.
fn plan_spend(
    mut owned: Vec<(u64, String, u32)>,
    amount: Option<u64>,
    fee: u64,
) -> Result<SpendPlan, String> {
    if owned.is_empty() {
        return Err("no owned UTXO".to_string());
    }
    // Deterministic: largest-first reduces input count for typical wallets.
    owned.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)));
    let total: u64 = owned.iter().map(|(v, _, _)| *v).sum();
    let send_value = amount.unwrap_or_else(|| total.saturating_sub(fee));
    let needed = send_value
        .checked_add(fee)
        .ok_or_else(|| "amount+fee overflow".to_string())?;
    let mut selected = Vec::new();
    let mut sum: u64 = 0;
    for u in owned {
        if sum >= needed {
            break;
        }
        sum = sum.saturating_add(u.0);
        selected.push(u);
    }
    if sum < needed {
        return Err(format!(
            "not enough funds: need {needed} (amount {send_value} + fee {fee}), have {sum}"
        ));
    }
    Ok(SpendPlan {
        inputs: selected,
        send_value,
        change: sum - needed,
    })
}

fn main() {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Mine {
            blocks,
            difficulty,
            reward,
            payout,
            dump_utxos,
            extended,
            network,
        } => {
            let net = network.network();
            if net == Network::Mainnet {
                eprintln!("mainnet genesis is not frozen yet; use --network testnet");
                std::process::exit(1);
            }
            let _ = reward;
            println!("pqbit-node :: miner ({:?})", net);
            println!("  difficulty : {difficulty} leading zero bits");
            println!(
                "  subsidy    : {} pq-sats / block from height 2",
                chain::INITIAL_SUBSIDY
            );
            println!();
            let (mut st, genesis) = ChainState::from_genesis(net);
            st.difficulty = difficulty;
            println!("  genesis    : {} (height 1, subsidy 0)", genesis.hash());
            let kp = generate_pq_keypair(SigAlgo::MlDsa44).expect("keygen");
            let payout_pk: Vec<u8> = match &payout {
                Some(h) => address_decode(h).expect("payout address"),
                None => kp.public_key.bytes.clone(),
            };
            let t0 = std::time::Instant::now();
            for i in 1..=blocks {
                let height = st.tip_height + 1;
                let rewd = chain::block_subsidy(height);
                let mut blk = Block {
                    height,
                    prev_hash: st.tip_hash.clone(),
                    timestamp: std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs(),
                    transactions: vec![chain::coinbase(payout_pk.clone(), rewd, height)],
                    utxo_root: String::new(),

                    nonce: 0,
                };
                let mut cloned = st.clone();
                cloned.difficulty = 0;
                let _ = cloned.apply_block(&blk, rewd);
                blk.utxo_root = cloned.utxo_root();
                let mined = mine_block(blk, st.difficulty, 200_000_000).expect("mining budget");
                let h = mined.hash();
                let took = t0.elapsed().as_secs_f64();
                st.apply_block(&mined, rewd).expect("valid block");
                println!(
                    "  block {i:>3}  hash={}…  nonce={:>10}  supply={}  ({:.1}s total)",
                    &h[..16],
                    mined.nonce,
                    st.total_supply,
                    took
                );
            }
            println!();
            println!("  chain tip  : {}", &st.tip_hash[..32]);
            println!("  utxos      : {}", st.utxos.len());
            println!("  status     : OK — PoW + PQ coinbase committed");
            if let Some(path) = &dump_utxos {
                use std::io::Write;
                let mut f = std::fs::File::create(path).expect("create utxo dump");
                for ((txid, vout), (v, pk)) in st.utxos.iter() {
                    if extended {
                        let _ = writeln!(f, "{v} {} {txid} {vout}", hex::encode(pk));
                    } else {
                        let _ = writeln!(f, "{v} {}", hex::encode(pk));
                    }
                }
                println!("  utxo dump : {path}");
            }
        }
        Cmd::Wallet {
            write,
            algo,
            passphrase,
        } => {
            let sig_algo = algo.sig_algo();
            let kp = generate_pq_keypair(sig_algo).expect("keygen");
            if write {
                use std::io::Write;
                let mut pk = std::fs::File::create("pqbit.pk").expect("create pk");
                pk.write_all(hex::encode(&kp.public_key.bytes).as_bytes())
                    .expect("write pk");
                // Secret key file is created owner-only (0600): never leave it
                // world-readable under a default umask before the user chmods.
                let mut sk = create_private_file("pqbit.sk").expect("create sk");
                let sk_payload = match &passphrase {
                    Some(pw) => wallet_encrypt(&hex::encode(&kp.secret_key.bytes), pw),
                    None => hex::encode(&kp.secret_key.bytes),
                };
                sk.write_all(sk_payload.as_bytes()).expect("write sk");
                println!(
                    "wrote pqbit.pk (public / payout address) and pqbit.sk (SECRET — mode 600, keep offline)"
                );
            } else {
                println!(
                    "pqbit wallet ({})",
                    match sig_algo {
                        SigAlgo::MlDsa44 => "ML-DSA-44 / FIPS 204",
                        SigAlgo::SlhDsaSha2_128s => "SLH-DSA-SHA2-128s / FIPS 205",
                    }
                );
                println!();
                println!("  address (pq1...):");
                println!("    {}", address_encode(&kp.public_key.bytes));
                println!("  public key hex:");
                println!("    {}", hex::encode(&kp.public_key.bytes));
                println!();
                println!("  secret key (NEVER share; this is the only copy):",);
                println!("    {}", hex::encode(&kp.secret_key.bytes));
                println!();
                println!(
                    "usage: the public key hex is what others pay to; the secret
key signs spends. Re-run with --write to store as files."
                );
            }
        }
        Cmd::Balance { address, utxos } => {
            let raw = std::fs::read_to_string(&utxos).expect("read utxos file");
            let pk_bytes = address_decode(&address).expect("address");
            let address = address.trim().to_string();
            let mut st = ChainState::new(0);
            for line in raw.lines() {
                let it: Vec<&str> = line.split_whitespace().collect();
                match it.len() {
                    // simple dump: "value pubkey"
                    2 => {
                        let v: u64 = it[0].parse().unwrap_or(0);
                        if let Ok(pk) = hex::decode(it[1]) {
                            // synthetic key: empty txid is fine for balance lookups
                            st.utxos
                                .insert((String::new(), st.utxos.len() as u32), (v, pk));
                        }
                    }
                    // extended dump: "value pubkey txid vout"
                    4 => {
                        let v: u64 = it[0].parse().unwrap_or(0);
                        if let Ok(pk) = hex::decode(it[1]) {
                            st.utxos
                                .insert((it[2].to_string(), it[3].parse().unwrap_or(0)), (v, pk));
                        }
                    }
                    _ => {}
                }
            }
            let total = st.balance_of(&pk_bytes);
            let count = st.utxos_of(&pk_bytes).len();
            println!("address   : {}…", &address[..16.min(address.len())]);
            println!("utxos     : {count}");
            println!("balance   : {total} pq-sats");
        }
        Cmd::Send {
            sk,
            pk,
            owned,
            to,
            out,
            fee,
            amount,
            passphrase,
            network,
        } => {
            let net = network.network();
            use pqbit_core::{sign_pq, verify_pq, Transaction, TxIn, TxOut};
            use std::io::Write;

            let sk_hex = read_secret_key(&sk, passphrase.as_deref());
            let sk_bytes = hex::decode(&sk_hex).expect("sk hex");
            let pk_hex = std::fs::read_to_string(&pk)
                .expect("read pk (run `wallet --write` first)")
                .trim()
                .to_string();
            let pk_bytes = hex::decode(&pk_hex).expect("pk hex");
            let algo = algo_for_pubkey(&pk_bytes).unwrap_or_else(|| {
                eprintln!("ERROR: public key is not a supported PQ output type");
                std::process::exit(1);
            });
            let to_bytes = address_decode(&to).expect("to address");
            if algo_for_pubkey(&to_bytes).is_none() {
                eprintln!("ERROR: recipient key is not a supported PQ output type");
                std::process::exit(1);
            }

            // Collect owned UTXOs: extended dump format "value pubkey txid vout".
            // Pick enough inputs to cover amount+fee (or sweep all when amount is None).
            let raw = std::fs::read_to_string(&owned).expect("read owned");
            let mut owned_utxos: Vec<(u64, String, u32)> = Vec::new();
            for line in raw.lines() {
                let it: Vec<&str> = line.split_whitespace().collect();
                if it.len() == 4 && it[1] == pk_hex {
                    owned_utxos.push((
                        it[0].parse().expect("value"),
                        it[2].to_string(),
                        it[3].parse().expect("vout"),
                    ));
                }
            }
            if owned_utxos.is_empty() {
                eprintln!("ERROR: no owned UTXO in file (need --extended dump)");
                std::process::exit(1);
            }
            let plan = match plan_spend(owned_utxos, amount, fee) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    std::process::exit(1);
                }
            };
            let selected = plan.inputs;
            let selected_sum: u64 = selected.iter().map(|(v, _, _)| *v).sum();
            let target = plan.send_value;
            let change = plan.change;

            let mut tx = Transaction {
                version: 1,
                inputs: selected
                    .iter()
                    .map(|(_, txid_hex, vout)| TxIn {
                        prev_txid: hex::decode(txid_hex)
                            .expect("txid")
                            .try_into()
                            .expect("32 bytes"),
                        vout: *vout,
                        signature: vec![],
                    })
                    .collect(),
                outputs: {
                    let mut outs = vec![TxOut {
                        value: target,
                        pubkey: to_bytes.clone(),
                    }];
                    if change > 0 {
                        outs.push(TxOut {
                            value: change,
                            pubkey: pk_bytes.clone(),
                        });
                    }
                    outs
                },
                locktime: 0,
            };
            let msg = tx.sighash_with_network(net.id());
            for inp in &mut tx.inputs {
                inp.signature = sign_pq(algo, &sk_bytes, &msg).expect("sign");
            }

            // self-check before writing: every spend must verify against our own pk
            let ok = tx
                .inputs
                .iter()
                .all(|inp| verify_pq(algo, &pk_bytes, &msg, &inp.signature).unwrap_or(false));
            if !ok {
                eprintln!("ERROR: signed tx failed self-verification against {pk} — aborting");
                std::process::exit(1);
            }

            let wire = crate::mempool::encode_tx(&tx);
            let mut f = std::fs::File::create(&out).expect("create out");
            f.write_all(hex::encode(&wire).as_bytes()).expect("write");
            println!("signed spend:");
            println!(
                "  inputs  : {} ({} pq-sats total)",
                tx.inputs.len(),
                selected_sum
            );
            println!(
                "  to      : {}… ({} pq-sats)",
                &to[..16.min(to.len())],
                target
            );
            if change > 0 {
                println!("  change  : {change} pq-sats (back to sender)");
            }
            println!("  fee     : {fee} pq-sats (paid to miner)");
            println!("  tx file : {out} (wire hex — inject via `submit` or `broadcast`)");
        }
        Cmd::Submit { tx, utxos, network } => {
            let net = network.network();
            use crate::mempool::Mempool;

            let hex_str = std::fs::read_to_string(&tx)
                .expect("read tx file")
                .trim()
                .to_string();
            let wire = hex::decode(&hex_str).expect("tx hex");
            let decoded = mempool::decode_tx(&wire).expect("decode tx");
            let transaction = &decoded;

            // rebuild a ChainState from the extended UTXO dump
            let mut st = ChainState::new_with_network(net.id(), 0);
            let raw = std::fs::read_to_string(&utxos).expect("read utxos");
            for line in raw.lines() {
                let it: Vec<&str> = line.split_whitespace().collect();
                if it.len() == 4 {
                    let v: u64 = it[0].parse().expect("value");
                    let pk = hex::decode(it[1]).expect("pk hex");
                    let txid = it[2].to_string();
                    let vout: u32 = it[3].parse().expect("vout");
                    st.utxos.insert((txid, vout), (v, pk));
                }
            }

            let mut pool = Mempool::new();
            match pool.accept(transaction, &st) {
                Ok(()) => {
                    let txid = hex::encode(transaction.sighash_with_network(net.id()));
                    println!(
                        "tx {}… ACCEPTED ({} input(s), {} output(s)) — valid against UTXO dump",
                        &txid[..16],
                        transaction.inputs.len(),
                        transaction.outputs.len()
                    );
                }
                Err(e) => {
                    eprintln!("REJECTED: {e:?}");
                    std::process::exit(1);
                }
            }
        }
        Cmd::Broadcast { addr, tx, network } => {
            let net = network.network();
            let hex_str = std::fs::read_to_string(&tx)
                .expect("read tx file")
                .trim()
                .to_string();
            let wire = hex::decode(&hex_str).expect("tx hex");
            // wrap in MEMPOOL-style payload: u32 count + tx payload
            let mut payload = Vec::with_capacity(4 + wire.len());
            payload.extend_from_slice(&1u32.to_le_bytes());
            payload.extend_from_slice(&wire);

            let stream = std::net::TcpStream::connect(&addr).unwrap_or_else(|e| {
                eprintln!("ERROR: cannot connect to {addr}: {e}");
                std::process::exit(1);
            });
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(10)))
                .ok();
            let mut stream = stream;

            // handshake
            net::write_message(
                &mut stream,
                net::MSG_HANDSHAKE,
                &net::encode_handshake(net.magic(), net::VERSION, 0),
            )
            .unwrap_or_else(|e| {
                eprintln!("ERROR: handshake write: {e}");
                std::process::exit(1);
            });
            let reply = net::read_message(&mut stream).unwrap_or_else(|e| {
                eprintln!("ERROR: handshake read: {e}");
                std::process::exit(1);
            });
            if reply.kind != net::MSG_HANDSHAKE {
                eprintln!(
                    "ERROR: expected handshake reply, got kind {:#x}",
                    reply.kind
                );
                std::process::exit(1);
            }
            match net::decode_handshake(&reply.payload) {
                Ok((magic, _, _)) if magic == net.magic() => {}
                _ => {
                    eprintln!("ERROR: peer is on a different network (expected {net:?})");
                    std::process::exit(1);
                }
            }

            // push the tx
            net::write_message(&mut stream, net::MSG_TX, &payload).unwrap_or_else(|e| {
                eprintln!("ERROR: tx push: {e}");
                std::process::exit(1);
            });
            println!(
                "tx pushed to {addr} ({} bytes wire) — node will validate into mempool",
                wire.len()
            );
            // graceful close: drop after flush; node closes on EOF/timeout
            drop(stream);
        }
        Cmd::SelfTest => {
            let msg = b"pqbit selftest";
            let mut all_ok = true;
            for algo in [SigAlgo::MlDsa44, SigAlgo::SlhDsaSha2_128s] {
                let kp = generate_pq_keypair(algo).expect("keygen");
                let sig = pqbit_core::sign_pq(algo, &kp.secret_key.bytes, msg).expect("sign");
                let ok = pqbit_core::verify_pq(algo, &kp.public_key.bytes, msg, &sig)
                    .expect("verify")
                    && algo_for_pubkey(&kp.public_key.bytes) == Some(algo);
                println!(
                    "{} keygen/sign/verify (pk {} B, sig {} B): {}",
                    match algo {
                        SigAlgo::MlDsa44 => "ML-DSA-44",
                        SigAlgo::SlhDsaSha2_128s => "SLH-DSA-SHA2-128s",
                    },
                    algo.pubkey_bytes(),
                    algo.signature_bytes(),
                    if ok { "PASS" } else { "FAIL" }
                );
                all_ok &= ok;
            }
            std::process::exit(if all_ok { 0 } else { 1 });
        }
        Cmd::Serve {
            blocks,
            difficulty,
            reward,
            listen,
            seeds,
            interval,
            keep_mining,
            payout,
            dump_utxos,
            extended,
            peers_file,
            chain_file,
            status_port,
            min_feerate,
            network,
        } => {
            let net = network.network();
            if net == Network::Mainnet {
                eprintln!("mainnet genesis is not frozen yet; use --network testnet");
                std::process::exit(1);
            }
            let listen = listen.unwrap_or_else(|| format!("127.0.0.1:{}", net.default_port()));
            let _ = reward;
            println!(
                "pqbit-node :: p2p peer ({:?}, phase 3 — gossip: addr exchange + push/pull)",
                net
            );
            println!(
                "  mining {} blocks @ {} bits, serving on {}",
                blocks, difficulty, listen
            );
            println!();
            let (mut st, genesis) = ChainState::from_genesis(net);
            st.difficulty = difficulty;
            println!("  genesis    : {} (height 1, subsidy 0)", genesis.hash());
            let kp = generate_pq_keypair(SigAlgo::MlDsa44).expect("keygen");
            let payout_pk: Vec<u8> = match &payout {
                Some(h) => address_decode(h).expect("payout address"),
                None => kp.public_key.bytes.clone(),
            };
            // Boot replay: if a chain file exists, validate every stored block
            // through the full consensus path, rebuilding UTXOs + undo log.
            let mut loaded_blocks: Vec<chain::Block> = Vec::new();
            let log_opt: Option<persist::BlockLog> = match &chain_file {
                Some(p) => {
                    let path = std::path::Path::new(p);
                    let res = persist::BlockLog::load(path).expect("read chain log");
                    if !res.blocks.is_empty() {
                        if res.blocks[0].hash() != genesis.hash() {
                            eprintln!("chain file genesis does not match testnet v2 genesis");
                            std::process::exit(1);
                        }
                        let mut replay =
                            ChainState::new_with_network(net.id(), net.initial_difficulty());
                        for blk in &res.blocks {
                            replay
                                .apply_block(blk, chain::block_subsidy(blk.height))
                                .expect("stored block invalid");
                        }
                        st = replay;
                        loaded_blocks = res.blocks;
                    }
                    let mut log = persist::BlockLog::open(path).expect("open chain log");
                    if loaded_blocks.is_empty() {
                        log.append(&genesis).expect("append genesis to chain log");
                        loaded_blocks.push(genesis.clone());
                    }
                    println!(
                        "  chain store: {p} ({} blocks replayed, {} B torn tail repaired)",
                        loaded_blocks.len(),
                        res.truncated_bytes
                    );
                    Some(log)
                }
                None => {
                    loaded_blocks.push(genesis.clone());
                    None
                }
            };
            let chain_log = std::sync::Arc::new(std::sync::Mutex::new(log_opt));
            let store: std::sync::Arc<std::sync::Mutex<store::BlockStore>> = std::sync::Arc::new(
                std::sync::Mutex::new(store::BlockStore::from_canonical(loaded_blocks)),
            );
            for i in 1..=blocks {
                let height = st.tip_height + 1;
                let rewd = chain::block_subsidy(height);
                let mut blk = chain::Block {
                    height,
                    prev_hash: st.tip_hash.clone(),
                    timestamp: std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs(),
                    transactions: vec![chain::coinbase(payout_pk.clone(), rewd, height)],
                    utxo_root: String::new(),

                    nonce: 0,
                };
                let mut cloned = st.clone();
                cloned.difficulty = 0;
                let _ = cloned.apply_block(&blk, rewd);
                blk.utxo_root = cloned.utxo_root();
                let mined =
                    chain::mine_block(blk, st.difficulty, 200_000_000).expect("mining budget");
                st.apply_block(&mined, rewd).expect("valid block");
                store.lock().expect("store").push_canonical(mined.clone());
                if let Some(log) = chain_log.lock().expect("log poisoned").as_mut() {
                    log.append(&mined).expect("append block to chain log");
                }
                println!(
                    "  block {i:>3}  tip={}…  supply={}",
                    &st.tip_hash[..16],
                    st.total_supply
                );
            }
            println!();
            println!(
                "  serving   : {listen}  (magic={:#010x}, wire v{})",
                net.magic(),
                net::VERSION
            );
            if !seeds.is_empty() {
                println!(
                    "  gossiping : {} @ {}s interval",
                    seeds.join(", "),
                    interval
                );
            }
            println!("  peers can : handshake, ping, GetBlocks, GetAddr, push blocks");

            let mut pool = mempool::Mempool::new();
            pool.set_min_feerate(min_feerate as u128);
            if min_feerate > 0 {
                println!("  min relay  : {min_feerate} pq-sats per 1e6 WU");
            }
            let state = net::NodeState {
                network: net,
                listen: listen.clone(),
                reward: chain::block_subsidy(2),
                consensus_reward: true,
                blocks: Arc::clone(&store),
                chain: std::sync::Arc::new(std::sync::Mutex::new(st)),
                book: std::sync::Arc::new(std::sync::Mutex::new(match &peers_file {
                    Some(p) => {
                        let b = net::AddrBook::with_persistence(std::path::Path::new(p));
                        println!("  peer store: {p} ({} addrs loaded)", b.len());
                        b
                    }
                    None => net::AddrBook::new(),
                })),
                pool: std::sync::Arc::new(std::sync::Mutex::new(pool)),
                miner_key: Arc::new(payout_pk.clone()),
                rate: std::sync::Arc::new(std::sync::Mutex::new(net::RateLimiter::new())),
                chain_log,
                ingest: Arc::new(std::sync::Mutex::new(())),
            };
            if let Some(path) = &dump_utxos {
                use std::io::Write;
                let mut f = std::fs::File::create(path).expect("create utxo dump");
                let chain_now = state.chain.lock().expect("chain poisoned");
                for ((txid, vout), (v, pk)) in chain_now.utxos.iter() {
                    if extended {
                        let _ = writeln!(f, "{v} {} {txid} {vout}", hex::encode(pk));
                    } else {
                        let _ = writeln!(f, "{v} {}", hex::encode(pk));
                    }
                }
                drop(chain_now);
                println!("  utxo dump : {path}");
            }
            if keep_mining {
                println!("  mining    : continuous (packs mempool txs, reward to our key)");
                let m = state.clone();
                std::thread::spawn(move || loop {
                    match net::mine_one(&m, 200_000_000) {
                        Ok(b) => {
                            eprintln!(
                                "pqbit-mine: block {}  txs={}  tip={}…",
                                b.height,
                                b.transactions.len() - 1,
                                &b.hash()[..16]
                            );
                        }
                        Err(e) => eprintln!("pqbit-mine: {e}"),
                    }
                    std::thread::sleep(std::time::Duration::from_millis(500));
                });
            }
            // background gossiper (seeds + peer-store entries + learned addrs)
            // while we accept peers — a persistent peer store alone is enough:
            // peers learned in a previous run are dial targets too.
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            if !seeds.is_empty() || peers_file.is_some() {
                let g = state.clone();
                let s2 = seeds.clone();
                let stop2 = Arc::clone(&stop);
                std::thread::spawn(move || {
                    net::gossiper_loop(s2, g, std::time::Duration::from_secs(interval), stop2);
                });
            }
            if let Some(port) = status_port {
                let sstat = state.clone();
                let saddr = format!("127.0.0.1:{port}");
                let sl = std::net::TcpListener::bind(&saddr).expect("bind status port");
                println!("  status    : http://{saddr}/status");
                std::thread::spawn(move || {
                    if let Err(e) = net::status_server(sl, sstat) {
                        eprintln!("pqbit-status: {e}");
                    }
                });
            }
            let listener = std::net::TcpListener::bind(&listen).expect("bind");
            let _ = net::serve(listener, state); // runs until process ends
            let _ = stop;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_spend_sweeps_all_when_amount_missing() {
        let utxos = vec![(30, "a".repeat(64), 0), (20, "b".repeat(64), 1)];
        let p = plan_spend(utxos, None, 3).expect("plan");
        assert_eq!(p.send_value, 47);
        assert_eq!(p.change, 0);
        assert_eq!(p.inputs.len(), 2);
    }

    #[test]
    fn plan_spend_selects_multiple_and_returns_change() {
        let utxos = vec![
            (10, "a".repeat(64), 0),
            (25, "b".repeat(64), 0),
            (15, "c".repeat(64), 1),
        ];
        let p = plan_spend(utxos, Some(30), 2).expect("plan");
        assert_eq!(p.send_value, 30);
        // largest-first: 25 + 15 covers 32
        let sum: u64 = p.inputs.iter().map(|(v, _, _)| *v).sum();
        assert_eq!(sum, 40);
        assert_eq!(p.change, 8);
        assert_eq!(p.inputs.len(), 2);
    }

    #[test]
    fn wallet_encrypt_decrypt_roundtrip() {
        let sk = "abcd1234deadbeef";
        let enc = wallet_encrypt(sk, "pass-1");
        assert!(enc.starts_with("pqsk1$"));
        let dec = wallet_decrypt(&enc, "pass-1").expect("decrypt");
        assert_eq!(dec, sk);
        let err = wallet_decrypt(&enc, "wrong").unwrap_err();
        assert!(err.contains("wrong password"));
    }

    #[test]
    fn plan_spend_rejects_insufficient_funds() {
        let utxos = vec![(10, "a".repeat(64), 0)];
        let err = plan_spend(utxos, Some(10), 1).unwrap_err();
        assert!(err.contains("not enough funds"));
    }

    #[test]
    #[cfg(unix)]
    fn wallet_secret_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!(
            "pqbit-sk-perm-{}-{}.tmp",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let p = path.to_string_lossy().to_string();
        {
            use std::io::Write;
            let mut f = create_private_file(&p).expect("create private file");
            f.write_all(b"secret").expect("write");
        }
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "secret key file must be owner-only");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn pq1_address_roundtrip_and_checksum() {
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).expect("keygen");
        let addr = address_encode(&kp.public_key.bytes);
        assert!(addr.starts_with("pq1"));
        assert_eq!(address_decode(&addr).expect("decode"), kp.public_key.bytes);
        // Legacy raw hex still decodes.
        assert_eq!(
            address_decode(&hex::encode(&kp.public_key.bytes)).expect("legacy"),
            kp.public_key.bytes
        );
        // Any checksum change is rejected.
        let mut bad = addr.clone();
        let last = if bad.ends_with('0') { '1' } else { '0' };
        bad.pop();
        bad.push(last);
        assert!(address_decode(&bad).is_err());
    }
}
