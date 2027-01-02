# pqbit Chain Parameters — v1.0 (FROZEN)

> **Status: FROZEN 2027-01-02** (mainnet v1.0). All §7 items are resolved and
> the genesis hashes below are pinned by tests in `node/src/chain.rs`.
> Testnet v2 uses the same rules with different network identifiers and a
> development genesis key. Testnet v1 (wire v4) is not compatible.

## 1. Networks

| Parameter | Mainnet | Testnet v2 |
|---|---|---|
| `network_id` | `1` | `2` |
| Wire `MAGIC` | `0x5051_4254` (`PQBT`) | `0x5051_5454` (`PQTT`) |
| Default P2P port | `18444` | `18445` |
| Initial difficulty (leading zero bits) | `24` | `16` |
| Target block interval | `300 s` | `300 s` |
| Difficulty retarget | every `144` blocks, ±1 bit | same |
| Coinbase maturity | `100` blocks | `100` blocks |
| Max tx weight | `64_000` WU | same |
| Max block weight | `1_000_000` WU | same |
| Address prefix | `pq1` | `pq1` (testnet only in test builds) |

`network_id` is part of the transaction sighash preimage (see §4). A node on
one network rejects handshakes, blocks and transactions from the other network.

## 2. Genesis block

Genesis is height `1` in the current `ChainState` model (state is empty at
height `0`; the first applied block is height `1`).

| Field | Value |
|---|---|
| Height | `1` |
| `prev_hash` | empty string |
| Timestamp | `1798761600` (2027-01-01 00:00:00 UTC) |
| Transactions | one canonical coinbase, paid to the founder public key |
| Coinbase value | `0` pq-sats (no premine, no genesis allocation) |
| `utxo_root` | Merkle root of the single 0-value UTXO |
| Initial difficulty | `24` leading zero bits |
| Nonce | `18057015` |
| Genesis hash | `000000ec315809adce1fe3e1d3fe19da6a217e0bf9e09a4aacc25aa3734fa2d6` |

The founder public key is generated offline for mainnet and pinned as
`MAINNET_GENESIS_PUBKEY_HEX` in `node/src/chain.rs`. Its secret key is not in
the repository (`keys/*.sk` is gitignored). The repository files `pqbit.pk` /
`pqbit.sk` are development keys and MUST NOT be used for mainnet.

Testnet v2 genesis: timestamp `1767225600` (2026-01-01 00:00:00 UTC), nonce
`26350`, development key from `pqbit.pk`, hash
`0000232c6b13eb2af0395e41b365e8ec41fe8ef5ef7788d5942eb227708fda12`.

The founder stash (≤ 100 pqc, single public address, never moved) comes only
from honest mining after genesis. Genesis itself mints nothing.

## 3. Monetary policy

All values are in pq-sats (8 decimals, `1 pqc = 100_000_000` pq-sats).

| Parameter | Value |
|---|---|
| Supply cap | `21_000_000` pqc (`2_100_000_000_000_000` pq-sats) |
| Initial subsidy (from height 2) | `50` pqc (`5_000_000_000` pq-sats) |
| Halving interval | `210_000` blocks |
| Subsidy formula | `subsidy(h) = 0` for `h == 1`; otherwise `5_000_000_000 >> ((h - 2) / 210_000)` |
| Fees | added to the coinbase; never burned |
| Coinbase cap | `minted <= subsidy(h) + sum(fees in block)` |
| Supply cap check | `total_supply + minted <= 2_100_000_000_000_000` |

`reward` is no longer a CLI parameter on mainnet; it is a deterministic
function of block height.

## 4. Consensus rule changes for mainnet

1. **Network-bound sighash.** The canonical preimage starts with
   `network_id` as 4 bytes little-endian, followed by the existing fields:
   `version || inputs (prev_txid, vout) || outputs (value, pubkey_len, pubkey) || locktime`.
   The transaction id (outpoint key) stays `SHA-256d(preimage)`. A signature
   made for one network is invalid on the other.
2. **Coinbase maturity.** A UTXO created by a coinbase at height `h` can be
   spent only in a block at height `>= h + 100`. The mempool applies the same
   rule against `tip_height + 1`.
3. **Fixed genesis.** The first block must equal the published genesis block
   (height, timestamp, coinbase, `utxo_root`, nonce, hash). A node with a
   different genesis refuses the chain.
4. **No arbitrary subsidy/difficulty flags on mainnet.** `serve` and `mine`
   use the network parameters. Test/dev flags are testnet-only.

## 5. Address format v1

`pq1` + lowercase hex of the full verifying key + 8 hex checksum characters.

- Checksum = first 4 bytes of `SHA-256("pqbit-address-v1" || pubkey)`.
- SLH-DSA-SHA2-128s address: 75 characters.
- ML-DSA-44 address: 2635 characters (long, but exact and self-contained).
- Wallets accept both `pq1...` and legacy raw hex on testnet.
- v1 outputs commit the full verifying key; a short hash-based address requires
  a future output-type change.

## 6. Parameters unchanged

- Signature algorithms: ML-DSA-44 (FIPS 204), SLH-DSA-SHA2-128s (FIPS 205).
- PoW: SHA-256d over the header preimage, leading zero bits.
- State commitment: Merkle UTXO root in the header, enforced on apply.
- Timestamp rules: median-time-past window of 11 blocks, max future skew 7200 s.
- Wire frame cap: 4 MiB; block batch cap: 256; fork stash cap: 512.

## 7. Frozen items (resolved)

1. Founder mainnet public key: generated offline; pubkey pinned in code, secret key kept out of the repository.
2. Initial difficulty `24` (enough to be non-trivial, retargets ±1 bit per 144 blocks).
3. Genesis timestamp `2027-01-01 00:00:00 UTC`.
4. Genesis coinbase value `0` (no premine).
5. Address format `pq1<hex(pubkey)><8 hex checksum>`.
6. Default ports `18444` (mainnet) / `18445` (testnet).

After freeze, any consensus change requires a new `network_id` and a new
release. Existing testnet v1 chains are not compatible and are not migrated.
