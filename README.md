<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/BartoszOsiej/BartoszOsiej/stats/svg/banner-dark.svg" />
  <img alt="Bartosz Osiej — systems developer, Hartwell Labs" src="https://raw.githubusercontent.com/BartoszOsiej/BartoszOsiej/stats/svg/banner-light.svg" width="100%" />
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/BartoszOsiej/BartoszOsiej/stats/svg/rule-dark.svg" />
  <img alt="" src="https://raw.githubusercontent.com/BartoszOsiej/BartoszOsiej/stats/svg/rule-light.svg" width="100%" />
</picture>

<!-- self-hosted animated header: https://github.com/BartoszOsiej/BartoszOsiej -->

# pqbit — Post-Quantum Bitcoin

> **Bitcoin as it would be designed in 2026, with fifteen years of hindsight:**
> quantum-resistant from genesis, lightweight by construction, fair-launch by constitution.

Part of [Hartwell Labs](https://bartoszosiej.github.io/) · Founder: Bartosz Osiej

[![Rust](https://img.shields.io/badge/Rust-1.99.1-DEA584?style=flat-square&logo=rust)](https://www.rust-lang.org/)
[![CI](https://github.com/BartoszOsiej/pqbit/actions/workflows/ci.yml/badge.svg)](https://github.com/BartoszOsiej/pqbit/actions/workflows/ci.yml)
[![CodeQL](https://img.shields.io/badge/CodeQL-rust%20%2B%20actions-blue?style=flat-square)](https://github.com/BartoszOsiej/pqbit/security/code-scanning)
[![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-114%20passing-brightgreen?style=flat-square)](#verification)

## Why

~7 million BTC sit in quantum-exposed addresses (ECDSA public keys revealed on-chain). BIP-360 (P2MR) was merged into the Bitcoin BIPs repository in February 2026 — the migration conversation is live, but Bitcoin moves slowly by design.

**pqbit is the chain that doesn't need to migrate — because it was born post-quantum.**

Not "a faster Bitcoin". Not "a better store of value". One thesis, executed cleanly: *take everything Bitcoin got right (UTXO, Proof-of-Work, fixed supply, conservative engineering) and build it on NIST-standardized post-quantum signatures from block one.*

## Constitution (non-negotiable)

| Principle | Commitment |
|---|---|
| **Fair launch** | No premine. No presale. No VC allocation. Founders mine like everyone else. |
| **Founder stash** | Maximum **100 coins**, single public address, publicly declared — and *never moved*. Moving one coin ends the project's narrative. |
| **PQC from genesis** | ML-DSA-44 (FIPS 204) + SLH-DSA-SHA2-128s (FIPS 205). No ECDSA fallback at consensus layer. |
| **Fixed supply** | Capped, predictable emission schedule (final parameters published before genesis). |
| **Lightweight** | Compact blocks + SPV light client. A laptop participates fully — node *and* miner. |
| **Kill criteria** | If 6 months after mainnet genesis fewer than 50 nodes exist outside the founding team, the coin experiment is frozen and the project returns to pure research. No sunk-cost. |

## Status

**Mainnet genesis frozen; testnet v2 active.** The repository provides:

- `pqbit-core` — quantum-resistant transaction model: TxIn/TxOut/Transaction, canonical sighash preimage, PQ signature verification via [bitcoinpqc](https://crates.io/crates/bitcoinpqc) (ML-DSA-44, SLH-DSA-SHA2-128s)
- `pqbit-node` — testnet chain engine: blocks, SHA-256d PoW (leading-zero-bits difficulty), coinbase with height commitment, **UTXO set with ML-DSA spend authorization**, CLI miner
- **Test suite 114/114 green** (core 8 + node 106): Merkle UTXO state root + inclusion proof (`/utxo-proof`), wallet `send` selects multiple UTXOs and returns change, UTXO state-root commitment in block header (checked on apply; miners compute post-state root), Kahn longest-path mempool depth recompute per mined batch, bounded concurrent P2P/status connections (excess dropped before thread spawn), block assembly continues past oversized packages, mining log-failure rollback (chain/store/pool), wallet secret key file mode 0600 + recipient PQ key validation, genesis mining, PoW rejection, difficulty retarget (5-minute target, 144-block window, rollback-safe), measured ML-DSA/SLH-DSA verification cost, feerate-based package eviction + RBF with strict fee bump + minimum relay feerate + CPFP block assembly, sync-cursor hardening against far-future stashed blocks, block-count decode cap, empty-block rejection, valid PQ spend (ML-DSA-44 + SLH-DSA-SHA2-128s), cross-algorithm forgery rejection, tampered-signature rejection, double-spend impossibility (including duplicate inputs in one tx and extra coinbase outputs), fee accounting + fee-rate block assembly, wire codecs, gossip convergence, mempool relay, fork-choice reorg v2 (undo log + hash-indexed fork store), crash-safe block log / torn-write repair, rate limiting, live flood rejection
- [CHAIN_PARAMS.md](CHAIN_PARAMS.md) — frozen v1.0 mainnet parameters (networks, genesis hashes, emission, address format, consensus changes)
- [GENESIS.md](GENESIS.md) — draft v0.1 of genesis parameters, open for public review
- [WHITEPAPER.md](WHITEPAPER.md) — technical whitepaper (DRAFT v0.1): primitives, wire format, consensus, reorg/persistence engineering, twenty-one real bugs, open problems

Live demo (release build, difficulty 14):

```text
$ pqbit-node mine --network testnet --blocks 3 --difficulty 8
  genesis    : 0000232c6b13eb2af0395e41b365e8ec41fe8ef5ef7788d5942eb227708fda12 (height 1, subsidy 0)
  block   1  ...  supply=5000000000
  block   2  ...  supply=10000000000
  block   3  ...  supply=15000000000
  status     : OK — PoW + PQ coinbase committed
```

**Phase 3 (in progress): peer-to-peer — length-prefixed framing with a 4 MiB cap, magic/version handshake, Ping/Pong liveness, full-block pull sync, and now **gossip**: an addr manager (`GETADDR`/`ADDR` + self-announcement, so one seed reveals the mesh) and push/pull relay — `pqbit-node serve --seed host:port` mines a local chain, then exchanges addr books and blocks with peers on a timer: pull when they are taller, push when we are. Every arriving block goes through the full PQ chain validation before it touches our tip. A bounded mempool (4096 txs, FIFO eviction, duplicate/conflict protection, read-only ML-DSA validation before admission) now feeds the miner: `serve` packs pooled spends into new blocks on top of the coinbase, `--keep-mining` mints continuously, and gossip rounds now relay mempool transactions too (TX/GETMEMPOOL/MEMPOOL) — chain sync always precedes mempool sync, because a spend can only validate once its prevout exists. 21 tests incl. an end-to-end two-node convergence test; std-only, no new dependencies). Wire spec is the code: explicit field-order codecs in `node/src/net.rs`.

**Mining no longer starves the network:** the PoW loop runs lock-free (template snapshotted under a short lock, result re-validated against a possibly-moved tip). **Fork choice is in: longest-chain reorg (v1).** A same-height sibling is stashed; when a taller branch is fully known it wins by replay from genesis, orphaned blocks' txs return to the mempool (31 tests incl. a fork/reorg scenario). **Persistent peer store is in:** `serve --peers-file peers.txt` loads known peers at boot and atomically flushes merges after every gossip round — a restart re-discovers the mesh from disk alone (live proof: a node with zero seeds pulled blocks from a peer it knew only from the file). **Inbound rate limiting is in:** a per-peer-IP sliding-window limiter (30 conns/min default, hard cap on tracked peers) drops handshake floods before they touch any state — the third connection from a flooding IP never sees a handshake reply (30 tests incl. a live flood-rejection test). **Status endpoint (explorer-lite) is in:** `serve --status-port 8080` exposes a read-only JSON health object (tip height/hash, supply, difficulty, mempool size, peers, sig algo) on `GET /status` — the foundation for the upcoming block explorer. **Explorer UI is in:** opening `http://<node>:8080/` in a browser now serves a self-contained dark-theme dashboard (no external assets, std-only HTTP) that fetches `/status` every 5s and renders tip height, supply, difficulty, mempool, peers and tip hash — values inserted via textContent only, so the page has no HTML-injection surface. **Wire hardening is in:** untrusted element counts in `decode_blocks`/`read_block`/`decode_tx` are bounded against remaining payload bytes before any `Vec` allocation (a 4-byte count used to amplify into hundreds of MB), and incoming blocks are PoW-gated before touching a fork store capped at 512. **Bounded sync is in:** MSG_BLOCKS replies are capped at 256 blocks AND a 4 MiB byte budget, and gossip_round pulls long PQ chains in multiple GETBLOCKS batches (with ~2.4 KB ML-DSA signatures a single unbounded reply would break sync after ~1.5k blocks). **Consensus atomicity is in:** `apply_block` stages all txs in an uncommitted UTXO delta and commits only when every PQ signature, pubkey length and checked `u64` value sum passes — release-mode overflow could previously mint money, and a late bad tx could leave a half-applied block in the UTXO set. **PQ weight budget (draft) is in:** 1 WU = 1 encoded wire byte, `MAX_TX_WEIGHT = 64_000`, `MAX_BLOCK_WEIGHT = 1_000_000` enforced in both mempool and block validation. Measured with real ML-DSA-44 keys/signatures: 2420 B sig (37.8x Schnorr), 1-in/1-out tx = 3800 WU vs 164 WU legacy (23.2x). Exact genesis value stays open in `GENESIS.md`. **Reorg v2 is in:** the block store is hash-indexed (O(1) dedup/ancestor lookup, cached hashes, non-canonical fork stash capped at 512 with oldest-sibling eviction — canonical blocks are never evicted), and `ChainState` keeps a per-block UTXO undo log. Reorgs roll back only to the fork point and apply only the new suffix, restoring the old tip atomically if any new block fails; competing forks survive instead of being wiped, and only transactions from *actually disconnected canonical blocks* return to the mempool (v1 swept stashed siblings' txs too). Measured on a 200-block chain with an 11-block divergence: 7.0 ms undo-log reorg vs 18.5 ms replay-from-genesis. `GET /status` now also reports `forks_stashed`. **Crash-safe chain persistence is in:** `serve --chain-file chain.bin` appends checksummed records (`PQBL` + u32 length + `net::encode_block` + 8-byte truncated SHA-256) with `fsync` on every canonical block; boot replays the log through the full consensus path (PoW, ML-DSA signatures, weight budget) to rebuild UTXOs and the undo log, a torn/corrupt tail is truncated to the last valid record, and reorgs replace the whole log atomically (temp + fsync + rename + dir fsync). Live proof: a node mined 3 blocks, restarted from disk with `--blocks 0` replaying all 3, mined 1 more, and a second restart repaired a 12-byte injected torn tail while keeping the same tip. **Day-one dual PQ outputs are in:** every output commits a verifying key whose length is its output type — 1312 B = ML-DSA-44 (FIPS 204), 32 B = SLH-DSA-SHA2-128s (FIPS 205); anything else is `BadPubKey` (unspendable). Spend validation derives the algorithm and exact signature length (2420 B / 7856 B) from the prevout key, so a cross-algorithm signature can never authorize a spend, with no script interpreter and no wire-format change. `wallet --algo slh-dsa-sha2-128s` and `send` (algorithm inferred from `pqbit.pk`) work end-to-end; measured 1-in/1-out weight: 3800 WU ML-DSA-44 vs 7956 WU SLH-DSA-SHA2-128s (48.5× legacy). `GENESIS.md` open question #4 updated. **Fee accounting is in:** every spend's implicit `fee = input_sum - output_sum` is summed (checked `u64`) and paid to the miner through the coinbase — `apply_block` enforces `minted <= reward + block fees`, so fees can no longer be silently burned, and supply changes only by the coinbase mint. `Mempool::block_package` picks the highest `fee * 1e6 / tx_weight` admissible transaction each round (integer math, parent-before-child dependency re-check, `MAX_BLOCK_WEIGHT` cap), and `mine_one` mines that template with `coinbase = reward + fees`. `GENESIS.md` open question #5 updated. **Chained mempool is in:** `Mempool::accept` admits spends of unconfirmed parents (PQ-verified against the parent's committed pubkey via `validate_spend_against`), caps unconfirmed ancestor depth at 8 (`MAX_CHAIN_DEPTH`), evicts descendants on parent drop/conflict, and FIFO-evicts oldest entries (plus descendants) at `MAX_POOL = 4096`; `block_package` uses cached admission-time validation with cheap hash-set dependency checks instead of re-verifying PQ signatures in an O(n²) loop. **Coinbase + timestamp consensus hardening is in:** `is_canonical_coinbase` binds the coinbase shape to `block.height` (height in `prev_txid[0..8]` LE, 24 zero filler bytes, single dummy input, single PQ output), and timestamps are bounded by `MAX_FUTURE_SKEW_SECS = 7200` plus a reorg-safe 11-block median-time-past floor stored in the undo log. **Signature commitment + deterministic timestamps are in:** `Transaction::encode()` / `tx_commitment()` commit every witness signature (length-prefixed) into `header_preimage` and PoW, so signature bytes cannot be swapped without changing the block hash; UTXO outpoints stay on the non-malleable `sighash()`. Timestamps are bounded deterministically by `median(last 11 canonical timestamps) <= ts <= MTP + 7200` (reorg-safe via `UndoEntry.timestamp`), with `ts <= wall_now + 7200` kept only as bootstrap local policy. [WHITEPAPER.md](WHITEPAPER.md) (DRAFT v0.1) now documents the full design, measurements, fifteen real bugs and open problems. Found a real bug with us: the first coinbase design collided txids across blocks (height lived in the uncommitted signature field) — caught by the double-spend test, fixed by committing height in the prevout.

## Mine today (free, no server)

**Mainnet genesis is frozen.** The chain starts from
`000000ec315809adce1fe3e1d3fe19da6a217e0bf9e09a4aacc25aa3734fa2d6`
(difficulty 24, timestamp 2027-01-01, zero premine). Mine the next block:

```bash
cargo run --release -- mine --network mainnet --blocks 1 --payout <your-pq1-address>
```

**Testnet v2** starts from
`0000232c6b13eb2af0395e41b365e8ec41fe8ef5ef7788d5942eb227708fda12`
(difficulty 16; use `--difficulty 8` for a fast local test):

```bash
cargo run --release -- mine --network testnet --blocks 3 --difficulty 8 --payout <your-pq1-address>
```

Without `--difficulty`, each network uses its initial difficulty (24 mainnet,
16 testnet). A public seed node is not hosted yet; miners run a local chain or
connect with `serve --seed host:port`.

## Quick start

```bash
git clone https://github.com/BartoszOsiej/pqbit
cd pqbit
cargo test --release          # 114 tests: core, dual-PQ chain, fees, chained mempool, reorg/undo, store, persistence, p2p, rate limit, status, wallet cycle

# generate a wallet (payout address + signing key):
cargo run -p pqbit --bin pqbit-node -- wallet --write
# or a conservative hash-based SLH-DSA-SHA2-128s address (day-one output type):
cargo run -p pqbit --bin pqbit-node -- wallet --write --algo slh-dsa-sha2-128s

# mine to YOUR address, export the UTXO set, check the balance:
cargo run -p pqbit --bin pqbit-node -- mine --blocks 3 --difficulty 12 \
  --payout <public-key-hex> --dump-utxos utxos.txt --extended
cargo run -p pqbit --bin pqbit-node -- balance \
  --address <public-key-hex> --utxos utxos.txt

# sign a spend of an owned UTXO (self-verifies the signature before writing):
cargo run -p pqbit --bin pqbit-node -- send \
  --pk pqbit.pk --sk pqbit.sk --owned utxos.txt \
  --to <recipient-pubkey-hex> --fee 7 --out tx.hex

# validate a signed tx against the UTXO set (offline check):
cargo run -p pqbit --bin pqbit-node -- submit --tx tx.hex --utxos utxos.txt

# push a signed tx to a LIVE node: it validates into its mempool and the
# next mined block packs it (end-to-end transfer):
cargo run -p pqbit --bin pqbit-node -- broadcast --addr 127.0.0.1:18444 --tx tx.hex

# mempool relay is automatic: any peer gossiping with the node pulls the
# pending tx into its own mempool within one interval (live-verified)

# run a node that mines, gossips, and keeps its chain across restarts:
cargo run -p pqbit --bin pqbit-node -- serve \
  --blocks 5 --difficulty 12 --listen 127.0.0.1:18444 \
  --chain-file chain.bin --status-port 8080 --keep-mining

# a second node joins by seed and syncs (blocks + mempool):
cargo run -p pqbit --bin pqbit-node -- serve \
  --blocks 0 --difficulty 12 --listen 127.0.0.1:18445 \
  --seed 127.0.0.1:18444 --interval 5 --keep-mining
```

Anyone can run a node and mine by the same rules — the founder has no
privilege beyond a ≤100-coin stash that can never be spent (see
[GENESIS.md](GENESIS.md)).

## Verification

All 114 tests pass in CI on every push (unit, dual-PQ chain, fee policy, chained mempool,
wire-codec, gossip convergence, mempool relay, fork-choice reorg v2 / undo log,
crash-safe block log). Run locally:

```bash
cargo test --release
```

## FAQ

**Is this a token sale?** No. Never presale. The only monetary event is mining from genesis.

**Why not just wait for BIP-360 activation on Bitcoin?** If it activates, this project served as a working reference implementation and a research contribution. If the market wants a quantum-resistant chain *now*, pqbit exists. Both outcomes are wins.

**What about quantum-safe but slower signatures?** That's the honest trade-off: PQ signatures are larger (ML-DSA-44 ≈ 2.4 KB vs. Schnorr's 64 B). We budget for it: compact blocks, efficient UTXO commitments, and a light client are core features, not afterthoughts.

**Is the founder stash going to be dumped?** The 100-coin founder address will be published at genesis and watched publicly. It is a reputational bond, not an allocation.

## Acknowledgments

Standing on the shoulders of: [rust-bitcoin](https://github.com/rust-bitcoin/rust-bitcoin), [bitcoinpqc](https://github.com/bitcoinpqc/bitcoinpqc) (the FIPS-certified PQ signature bridge), the BIP-360 authors, and fifteen years of Bitcoin Core engineering discipline.

## Hartwell Labs ecosystem

pqbit is the flagship research project of **Hartwell Labs**:

| Project | What | Landing |
|---|---|---|
| pqbit | Post-quantum Bitcoin | https://bartoszosiej.github.io/pqbit/ |
| quantum-shield | ML-KEM-768 file encryption (pqguard) | https://hartwell-labs.pl/quantum-shield/ |
| fortis | Post-quantum measured boot | https://hartwell-labs.pl/fortis/ |
| talus-process-monitor | eBPF ransomware detect & respond | https://hartwell-labs.pl/talus-process-monitor/ |
| externum | Language compiling to Python/Bash/bytecode | https://hartwell-labs.pl/externum/ |
| NV2_ENGINE | Voxel engine, neural terrain | https://bartoszosiej.github.io/NV2_ENGINE/ |
| Docs | Full documentation hub (Fumadocs) | https://bartoszosiej.github.io/Docs/ |

## License

MIT — like Bitcoin Core. Built in the open by [Hartwell Labs](https://bartoszosiej.github.io/).
