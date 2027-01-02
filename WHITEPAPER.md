# pqbit: A Post-Quantum UTXO Blockchain Node on Linux

**Technical whitepaper — DRAFT v0.1, open review**  
Hartwell Labs · Bartosz Osiej · 2027-01-01  
Repository: https://github.com/BartoszOsiej/pqbit · License: MIT

> **Status:** this describes a working **node in Rust** (mainnet genesis frozen,
> testnet v2 active), not a launched
> mainnet. No coin sale, no premine, no price claims, no launch date. Genesis
> parameters remain open in [GENESIS.md](GENESIS.md); several policy constants
> are explicitly undecided. The PoW function is settled on SHA-256d, the target
> block interval on 5 minutes, the weight budget constants are final, and
> SLH-DSA verification cost is measured (§4). Everything below is verifiable by
> running `cargo test --release` (114/114 tests) and inspecting the code.

---

## 1. Why a post-quantum UTXO chain

Bitcoin's transaction authorization rests on ECDSA/Schnorr over secp256k1. A
cryptographically relevant quantum computer running Shor's algorithm recovers a
private key from a revealed public key; the exposure window is not limited to
future transactions. Addresses whose public key is already on-chain — P2PK,
reused P2PKH, bare multisig, and Taproot outputs with revealed script paths —
are vulnerable to *harvest now, decrypt later*. Roughly 7 million BTC sit in
such exposed output sets, and BIP-360 (P2MR, merged into the BIPs repository in
February 2026) exists precisely to migrate them to quantum-resistant commitments.

Migration of an incumbent chain is a coordination problem with a long tail of
legacy outputs, unclaimed coins, and consensus risk. pqbit takes the opposite
position: **no legacy ECDSA fallback, ever**. Every output is quantum-resistant
from block 1. There is no translation layer, no hybrid signature, and no
migration debate baked into the consensus rules. That choice costs bytes — a
ML-DSA-44 signature is 2,420 B versus 64 B for Schnorr — and the whole node is
an exercise in paying that cost honestly rather than hiding it behind marketing.

This document describes the engineering actually implemented in the testnet
node, including twenty-one real bugs found and fixed during development, the
cryptographic and wire format decisions, and the limits of the current design.

## 2. Cryptographic primitives

pqbit uses only NIST-standardized algorithms via `bitcoinpqc` 0.4:

| Primitive | Role | Key / signature size |
|---|---|---|
| ML-DSA-44 (FIPS 204) | Primary spend authorization | 1,312 B pk / 2,420 B sig |
| SLH-DSA-SHA2-128s (FIPS 205) | Conservative hash-based output type | 32 B pk / 7,856 B sig |
| SHA-256 | Sighash, record checksum | 32 B |
| SHA-256d | PoW target, block hash (`block.hash()`), txid, `tx_commitment()` | 32 B |

No custom primitives, no unreviewed curves, no "quantum-resistant" hash
renaming.

### 2.1 Day-one dual output types, zero script interpreter

An output commits a serialized verifying key in `TxOut.pubkey`. Its **length is
its output type**:

- 1,312 B → ML-DSA-44
- 32 B → SLH-DSA-SHA2-128s
- any other length → `BadPubKey` (unspendable, rejected at validation)

`algo_for_pubkey()` in `pqbit-core` performs this mapping. When a transaction
input spends a prevout, `validate_tx_io` resolves the algorithm *from the
prevout's key length* and additionally requires the signature length to equal
the exact FIPS size for that algorithm (2,420 B or 7,856 B) before invoking
verification. A signature produced by the other scheme, a truncated signature,
or a 64-byte legacy-style signature can never authorize a spend. This gives
algorithm agility for two schemes with no extra witness byte, no opcode, no VM,
and no wire-format change: `pubkey` was already length-prefixed.

The sighash preimage is deterministic and length-delimited:

```text
version (u32 LE)
|| for each input: prev_txid (32 B) || vout (u32 LE)
|| for each output: value (u64 LE) || pubkey_len (u32 LE) || pubkey
|| locktime (u32 LE)
```

`txid` is double SHA-256 of that preimage (`sighash()`). Signature fields are
intentionally not committed in `txid` (so outpoints stay malleability-resistant
and inputs can be signed independently), which required fixing an early
coinbase collision — see §7.1. `Transaction::encode()` additionally appends
length-prefixed signatures, and `tx_commitment()` = SHA-256d of the full
encoding; block headers commit *that*, not the un-witnessed `txid` (see §7.8).

## 3. Block and wire format

A `Block` has `height: u64`, `prev_hash: String` (hex, `""` for genesis),
`timestamp: u64`, `transactions: Vec<Transaction>` (coinbase first), and
`nonce: u64`. `header_preimage` commits height, prev_hash, timestamp, nonce,
and the `tx_commitment()` (full transaction including signatures) of every
transaction; `block.hash()` is SHA-256d of that preimage.

Network framing is length-prefixed with magic `0x50514254` (`PQBT`), a wire
version (`3`), a 1-byte message kind, a `u32` payload length capped at
`MAX_MSG = 4 MiB`, and a 4-byte truncated SHA-256 checksum. Codecs are explicit
field-order functions in `node/src/net.rs` — the code is the wire spec; no
serde, no schema evolution magic.

Transaction encoding (1-in/1-out ML-DSA-44):

```text
version 4 | locktime 4 | nin 4 | prev_txid 32 | vout 4 | sig_len 4 | sig 2420
| nout 4 | value 8 | pk_len 4 | pk 1312                    = 3800 bytes
```

### 3.1 The 4 MiB sync cliff

`MSG_BLOCKS` originally replied with *every* block above the peer's height in
one frame. With ~3.8 KB signatures and coinbase outputs, an unbounded reply
exceeded the 4 MiB frame cap after roughly a thousand blocks, so a syncing node
could never catch up to a mature chain. Replies are now bounded twice: at most
256 blocks **and** a 4 MiB byte budget, and `gossip_round` pulls long chains
across multiple `GETBLOCKS`/`BLOCKS` rounds. Replies are cut from the
canonical hash chain ending at our tip (`block_batch_canonical`), not from the
raw block store: stashed fork blocks with heights above our tip used to be
served in arrival order and could make the peer's sync cursor skip past
unapplied canonical blocks.

## 4. Consensus rules implemented today

1. **Chaining:** `block.height == tip_height + 1` and `block.prev_hash == tip_hash`.
2. **PoW:** `block.meets_target(difficulty)` — at least `difficulty` leading
   zero bits of the SHA-256d block hash (the same digest `block.hash()`
   encodes). SHA-256d is the chosen PoW function: no ASIC-resistance claim is
   made, security rests on the post-quantum signatures, and SHA-256d has no
   exotic primitives. The earlier single-SHA-256 testnet gauge did not match
   the documented PoW hash and was removed.
2b. **Timestamp (deterministic once the window fills):** with 11 or more
   canonical blocks, `median(last 11) <= timestamp <= median(last 11) + 7200`
   (`MAX_FUTURE_SKEW_SECS`). Both bounds use only canonical block timestamps
   stored in `UndoEntry`, so they are wall-clock-independent and reorg-safe.
   Before the window fills, a node-local `timestamp <= wall_now + 7200` policy
   check guards the bootstrap against far-future timestamps poisoning the
   median; that guard is local policy, not a consensus rule. See §7.9.
2c. **Difficulty retarget:** after every 144 blocks (12 h at 5 min), the next
   difficulty comes from the last 144 canonical timestamps. The 143-interval
   span is clamped to 1/4..4× its 5-minute target (143 × 300 = 42,900 s); a span under
   3/4 of target raises difficulty by one leading zero bit, a span over 4/3
   lowers it by one, both clamped to 1..64. The retarget is deterministic from
   block timestamps only and `UndoEntry.prev_difficulty` makes rollback across
   a checkpoint restore the previous target. Blocks 1–144 use the genesis
   difficulty; the node's mining loop reads the current target from chain
   state.
3. **Weight budget (final):** 1 WU = 1 encoded wire byte, no witness discount.
   `MAX_TX_WEIGHT = 64_000`, `MAX_BLOCK_WEIGHT = 1_000_000`, target block
   interval `TARGET_BLOCK_SECS = 300` (5 minutes).
4. **Coinbase:** a block must contain at least the coinbase; first transaction
   only; **exactly one** output committing a
   valid PQ key; value `minted <= subsidy + sum(block fees)`. Extra coinbase
   outputs are rejected, otherwise they would mint UTXOs outside `minted` and
   `total_supply`. `is_canonical_coinbase` enforces the exact shape:
   version 1, locktime 0, one dummy input with `vout = u32::MAX` and empty
   signature, `prev_txid[0..8]` = `block.height` (LE) and 24 trailing zero
   bytes, one PQ output. Coinbase txids therefore cannot collide across
   heights, and miners get no free 24-byte data field.
5. **Spends:** inputs and outputs non-empty; no prevout may repeat within one
   transaction; each prevout must exist and be unspent; algorithm derived from
   prevout key; exact signature length; `verify_pq` must return true; all value
   sums use checked `u64`; `output_sum <= input_sum`; output keys must be valid
   PQ keys.
6. **Fees:** `fee = input_sum - output_sum` per spend, summed into the coinbase
   allowance. Fees are transfers, not issuance: `total_supply` changes only by
   `minted`.
7. **Fork choice:** longest chain by height, difficulty constant (testnet).

### 4.1 Measured weights

| 1-in/1-out spend | pk | sig | Weight (WU) | vs legacy 164 WU |
|---|---:|---:|---:|---:|
| Schnorr / ECDSA (reference only, *not supported*) | 32 B | 64 B | 164 | 1.0× |
| ML-DSA-44 | 1,312 B | 2,420 B | 3,800 | 23.2× |
| SLH-DSA-SHA2-128s | 32 B | 7,856 B | 7,956 | 48.5× |

`MAX_BLOCK_WEIGHT = 1,000,000` admits roughly 263 ML-DSA-44 1-in/1-out spends
per block, far below the 4 MiB wire frame and bounding per-block PQ verification
CPU. Both weight caps are enforced in `validate_tx_io` and `apply_block` — a
path that shares code with the mempool's admission check.

**Measured verification cost (release build, dev machine, `cargo test --release
pq_verification_cost_measurement -- --nocapture`):** ML-DSA-44 ≈ 238 µs per
spend verification, SLH-DSA-SHA2-128s ≈ 1,664 µs (≈7× slower, hash-based). At
the full weight cap that is ≈63 ms for a block of 263 ML-DSA-44 spends versus
≈208 ms for 125 SLH-DSA-SHA2-128s spends — a ≈3.3× worst-case CPU difference
priced by only 2.1× more weight (7,956 vs 3,800 WU). Both are far below the
300 s block interval, so no consensus verification cap is needed at v1. The fee
market still prices data correctly: an SLH spend pays 2.1× the fee rate of an
ML spend, and a 10× slower device still validates the worst-case block in
≈2 s. Sync over exclusively SLH-DSA history costs ≈1.66 ms per spend.

## 5. State management, reorgs, and durability

### 5.1 Atomic `apply_block` (bug #4)

An early implementation mutated `self.utxos` while iterating transactions and
used ordinary `+` on `u64` values. In release builds (`overflow-checks = false`)
a crafted input could wrap the output sum and mint money out of thin air; a
late invalid transaction could leave a half-applied block in the UTXO set.

`apply_block` now stages every transaction into an uncommitted
`HashMap<UtxoKey, Option<UtxoVal>>` delta, validates PQ signatures and checked
value sums against that delta, and commits only after the entire block passes.
The same delta supplies the reversible undo record for reorgs.

### 5.2 Reorg v2: hash-indexed fork store + UTXO undo log (bug #5)

Version 1 of fork choice had three structural defects:

- The fork store was an unbounded `Vec<Block>` searched linearly by hashing
  every stored block per ancestor step — O(chain length × branch depth) per
  reorg, and a memory amplifier fed by unauthenticated peers.
- On reorg, `*store = ordered` replaced the whole store, wiping competing forks.
- `store.iter().filter(|b| !new_hashes.contains(...))` treated *every*
  non-branch block as orphaned and swept its transactions into the mempool —
  including unvalidated stashed siblings. An attacker could stuff a stashed
  fork with valid-but-unconfirmed spends and force the node to burn ML-DSA
  verification CPU on ghost transactions.

Reorg v2 replaces this with:

- `BlockStore` (`node/src/store.rs`): cached block hashes, an O(1)
  `HashMap<String, usize>` hash index, canonical membership tracking, and a cap
  of 512 **non-canonical** stashed blocks with oldest-sibling eviction. The cap
  is re-enforced after a reorg (`set_canonical`), since the disconnected old
  branch becomes non-canonical; otherwise repeated deep reorgs would grow the
  stash without bound. Canonical blocks are never evicted, so chain growth
  never disables stashing.
- `UndoEntry` / `ChainState::reorg_to` (`node/src/chain.rs`): each canonical
  block stores the exact pre-block values of removed/overwritten UTXOs plus the
  keys created. A reorg rolls back only to the fork point, validates and applies
  only the new suffix, and atomically restores the old tip if any new block
  fails.
- Orphaned-tx extraction is limited to transactions from *actually
  disconnected canonical blocks*; stashed siblings never enter the mempool.
- `GET /status` exposes `forks_stashed`.

Measured on a 200-block chain with an 11-block divergence: **7.0 ms** undo-log
reorg versus **18.5 ms** replay-from-genesis, with byte-identical UTXO sets.

### 5.3 Crash-safe block log (`node/src/persist.rs`)

A RAM-only node forgets its chain on restart. `serve --chain-file chain.bin`
appends checksummed records:

```text
"PQBL" (4 B) | u32 LE payload_len | payload (net::encode_block) | sha256(payload)[0..8]
```

Every canonical block is `fsync`ed before it is reported as accepted. On open,
a torn trailing record or checksum mismatch is truncated back to the last valid
record boundary and `fsync`ed; boot replays all valid blocks through the *full*
consensus path (PoW, PQ signatures, weight budget), rebuilding `utxos`,
`total_supply`, and the undo log deterministically. After a reorg, the whole log
is replaced via write-to-temp + `fsync` + atomic rename + directory `fsync`, so
a crash cannot expose a half-rewritten chain.

Live proof: a node mined 3 blocks, restarted with `--blocks 0` replaying all 3,
mined a 4th, and a second restart repaired a 12-byte injected torn tail while
keeping the identical tip hash and supply.

`NodeState::ingest` (a shared `Arc<Mutex<()>>`) serializes block ingestion across
P2P connection threads so `chain`, `BlockStore`, and the durable log always
advance in the same order — without it, two threads could append a parent after
its child to `chain.bin`, breaking boot replay. If a log append or reorg rewrite
still fails (e.g. ENOSPC), ingestion rolls back the in-memory chain (`roll_back_one`
or `roll_back_to` + old suffix reapply), truncates store insertions
(`truncate_to_len`), and restores the previous canonical hash set so RAM never
claims a block absent from disk. Both paths have regression tests, including a
four-thread race on the same incoming block. `mine_one` takes the same
`ingest` lock around its stale-tip recheck, apply, store push, and log append,
so a concurrent reorg rewrite cannot drop a freshly mined block from the log
while RAM keeps it. Shared-state lock order is fixed at `chain → pool`
(status, mining, inbound TX admission, gossip mempool merge, and reorg orphan
re-admission all follow it), ruling out a `chain`/`pool` deadlock between a
mining node and its P2P threads.

## 6. P2P, mempool, and fee policy

- **Transport:** length-prefixed framing with magic/version handshake,
  Ping/Pong liveness, `GETBLOCKS`/`BLOCKS` pull sync, `ADDR`/`GETADDR` address
  exchange, push block relay, and `TX`/`GETMEMPOOL`/`MEMPOOL` transaction relay.
  Chain sync always precedes mempool sync so a spend can only be admitted once
  its prevout exists.
- **Peer store:** `serve --peers-file` loads known peers at boot and atomically
  flushes merges after every gossip round; a node with zero seeds can re-discover
  the mesh from disk alone.
- **Rate limiting:** per-peer-IP sliding-window limiter (30 connections/min
  default, hard cap on tracked peers) rejects handshake floods before any
  shared state is touched; tested with a live flood-rejection test.
- **Outbound / addr-book framing guards:** `AddrBook` accepts only canonical
  parseable `SocketAddr` values with a non-zero port and specified IP (junk and
  alias spellings cannot occupy the 512-slot book). `MSG_MEMPOOL` replies are
  byte-budgeted via `mempool_batch` (<= `MAX_MSG - 5`), and `write_message`
  rejects oversized payloads *before* copying them, so a single GETMEMPOOL
  request cannot trigger a 100+ MiB scratch allocation when the pool holds
  4,096 PQ transactions. The periodic `MSG_TX` mempool broadcast in
  `gossip_round` uses the same byte-budgeted batch, so a large pool cannot
  make every gossip round fail at the frame cap.
- **Mempool:** bounded at 4,096 txs (feerate eviction), exact-txid and
  conflicting-prevout protection, read-only PQ signature validation before
  admission. Chained spends of unconfirmed parents are admitted using
  `ChainState::validate_spend_against` (parent outputs form a verified overlay;
  the child's PQ signature is still checked against the exact pubkey committed
  by its parent), with unconfirmed ancestor depth capped at 8
  (`MAX_CHAIN_DEPTH`). A full pool evicts the lowest-feerate **package** (tx
  plus all its unconfirmed descendants, counting each descendant once) among
  entries that are not a transitive ancestor of the incoming transaction. The
  incoming tx must have a strictly higher own feerate (`fee * 1e6 / tx_weight`)
  than the victim package, so free/low-fee churn cannot displace paying
  transactions; a tie is rejected (`MempoolError::Full`). Descendant cascade
  keeps `spent`, `created`, and `children` consistent whenever a parent is
  dropped, evicted, or outspent by a mined tx. **RBF:** a tx conflicting with
  pooled prevouts replaces the conflicting tx set plus all its unconfirmed
  descendants only when its fee is strictly greater than the summed fee of the
  evicted package; the incoming tx may not spend an output of a tx it evicts.
  **Minimum relay feerate:** node policy via `serve --min-feerate` (pq-sats per
  1e6 WU, default 0 on testnet); under-priced txs are rejected with
  `MempoolError::InsufficientFee`. **CPFP:** block assembly scores each
  candidate by its ancestor-package feerate (tx plus unconfirmed ancestor
  closure still in the pool) and includes the winning package parents-first,
  so a low-fee parent can be mined when a high-fee child pays for it.
- **Fee policy (v1):** `Mempool::block_package` greedily picks the admissible
  transaction with the highest integer fee density
  (`fee * 1,000,000 / tx_weight`), rechecking UTXO dependencies after every pick
  so a child is only selected after its parent, capped by `MAX_BLOCK_WEIGHT`.
  Because each tx was PQ-verified at admission, the O(n²) selection loop uses
  cheap hash-set dependency checks rather than re-running ML-DSA/SLH-DSA
  verification for every candidate. `mine_one` mines that template and sets
  `coinbase = subsidy + sum(fees)`. No relay feerate floor, RBF, or CPFP
  package eviction yet.

Live proof: a node mined 16 blocks including one 7-sat fee spend; final supply
was 807 pq-sats = 800 subsidy + 7 fee, and boot replay from `chain.bin`
reproduced the identical tip and supply.

## 7. Twenty-one real bugs found during development

1. **Coinbase txid collision.** Height was stored in `prev_txid` but the
   signature field was empty and not committed in the sighash preimage; every
   coinbase paid to the same key produced the same txid, so block 2's coinbase
   collided with block 1's UTXO. Fixed by committing block height in
   `prev_txid[0..8]` (LE). Caught by the double-spend test.
2. **4 B → ~320 MB allocation amplifier.** `read_block` trusted a 4-byte
   transaction count and preallocated a `Vec` before checking the remaining
   payload bytes. Bounded all element counts against `remaining / min_elem_bytes`
   before allocating.
3. **Unauthenticated unbounded fork store.** Peers could push arbitrary
   same-height siblings into an unbounded `Vec` before PoW was checked. Added a
   cheap PoW gate *before* any shared mutable state and capped the non-canonical
   stash at 512 with oldest-sibling eviction.
4. **Release-mode `u64` wrap + non-atomic `apply_block`.** Ordinary `+` on
   untrusted values wrapped in release builds, and a late bad tx could leave a
   partially applied block. Replaced with checked arithmetic and an uncommitted
   UTXO delta committed only on full success.
5. **4 MiB sync cliff + reorg v1 sweep.** Unbounded `MSG_BLOCKS` replies broke
   sync on long PQ chains (§3.1); reorg v1 swept stashed siblings' txs into the
   mempool and hashed the whole store per ancestor step (§5.2). Fixed by
   bounded pagination and the hash-indexed store + undo log.
6. **Coinbase extra-output inflation.** `apply_block` checked only
   `coinbase.outputs[0]` against the subsidy + fees cap while committing *every*
   coinbase output to the UTXO set. A malicious miner could append a second
   coinbase output of arbitrary value and mint unaccounted coins outside
   `total_supply`. Fixed by requiring `coinbase.outputs.len() == 1`.
7. **Duplicate prevout within one transaction.** `validate_tx_io` used a
   stateless lookup closure, so the mempool path could read the same prevout
   twice in a single transaction and sum its value twice into `input_sum`
   (minting via a too-large output), while the in-block delta path rejected it
   with a different error. Fixed by a per-transaction `HashSet<UtxoKey>` of
   seen inputs plus non-empty input/output requirements, so both paths agree
   and return `DoubleSpend`.
8. **Uncommitted signatures in block hash and PoW.** `header_preimage` used
   `tx.sighash()` for every transaction, but `sighash()` excludes signatures —
   2,420 B (ML-DSA-44) or 7,856 B (SLH-DSA-SHA2-128s) per input. Two blocks
   differing only in witness bytes therefore collided on the same `block.hash()`
   (breaking `BlockStore` deduplication and canonical hash identity), and a
   relay could substitute signature bytes without invalidating PoW. Fixed by
   committing `tx_commitment()` = SHA-256d of the full encoding including
   length-prefixed signatures, while UTXO outpoints stay on the non-malleable
   `sighash()`.
9. **Node-local wall clock in timestamp consensus.** `apply_block` originally
   enforced only `timestamp <= local_now + 7200` plus an MTP lower floor, so two
   nodes with skewed clocks could disagree on block validity — consensus must
   not depend on local time. Added a deterministic MTP upper bound
   `timestamp <= median(last 11) + 7200` (reorg-safe via `UndoEntry.timestamp`),
   retaining the wall-clock check strictly as bootstrap local policy.
10. **Empty block without a coinbase.** `apply_block` iterated the
    transaction list and checked `is_canonical_coinbase` only when index 0 was
    visited, so a `transactions: []` block passed with `minted = 0` and advanced
    `tip_height`/`tip_hash`/`total_supply` (unchanged) with no coinbase at all.
    Fixed by rejecting an empty transaction list with `BadCoinbase` before the
    delta is built.
11. **`chain`/`pool` lock-order inversion and unserialized mining commit.**
    Inbound TX admission, gossip mempool merge, and reorg orphan re-admission
    locked `pool` before `chain`, while mining and the status endpoint locked
    `chain` first — a mining node could deadlock with a peer pushing a
transaction. `mine_one` also committed chain/store/log without the ingestion
lock, so a concurrent reorg rewrite could drop a freshly mined block from the
    durable log while RAM kept it. Fixed by the fixed order `chain → pool`
    everywhere and taking `ingest` in the mining commit.
12. **Unbounded `MSG_TX` mempool broadcast.** `gossip_round` encoded the whole
    pool in one `MSG_TX` frame; 76 padded PQ transactions exceed `MAX_MSG`, so
    `write_message` failed and every gossip round aborted before the mempool
    pull. Reused the byte-budgeted `mempool_batch` for the broadcast.
13. **FIFO eviction could drop an ancestor of the incoming transaction.**
    Admission validated against unconfirmed parents, then evicted the oldest
    pooled tx; if that was a parent or grandparent, the newly admitted child
    referenced a prevout that no longer existed anywhere. Fixed by skipping
    the transitive ancestor closure of the incoming tx during eviction.
14. **Sync replies served stashed fork blocks.** `GETBLOCKS` and push sync
    iterated the raw store in arrival order, including non-canonical fork
    blocks; a stashed PoW-valid block above our tip could advance a peer's
    sync cursor past unapplied canonical blocks. Replies now come from
    `canonical_hashes(tip)` in height order.
15. **Fork-stash cap not enforced across reorgs.** A reorg turns the
    disconnected old branch into non-canonical blocks, but `set_canonical`
    never pruned them back to `MAX_FORK_BLOCKS`; repeated deep reorgs grew the
    stash without bound. Fixed by pruning oldest non-canonical blocks after
    the canonical set switches.
16. **Decoded block count only bounded by payload bytes.** `decode_blocks`
    allowed up to `remaining / 32` (~131k) entries before `handle_conn` applied
    `MAX_BLOCKS_PER_MSG`, allocating that many `Block` values from a 4 MiB
    frame. Fixed by rejecting `n > MAX_BLOCKS_PER_MSG` before decoding.
17. **Sync cursor trusted a stashed far-future block.** The gossip pull loop
    moved `cursor` to any received block's declared height before/regardless
    of whether the block was applied. A malicious peer could advertise height
    1,000,000, answer `GETBLOCKS` with a PoW-valid orphan at that height (which
    `apply_incoming` merely stashed), and make the node consider itself synced
    past every missing block. Fixed by advancing the cursor only when the
    chain actually reached that height.
18. **Mining left RAM ahead of the durable log on append failure.**
    `mine_one` applied the mined block to chain/store and drained the mempool
    *before* appending to `chain.bin`; an I/O error then returned without
    rollback, leaving RAM claiming a canonical block absent from disk. Fixed by
    appending before draining the pool and rolling back chain + store on error,
    matching `apply_incoming`; the pooled txs stay available to mine again.
19. **Oversized package ended block assembly early.** When the highest-feerate
    ancestor package did not fit the remaining block weight, `block_package`
    hit `break` and left the rest of the block empty, even though smaller
    lower-fee transactions would have fit. Fixed by excluding only that root
    for the current block and continuing the greedy selection.
20. **Unbounded inbound connection threads (slow-loris).** Both `serve` and
    `status_server` spawned one thread per accepted TCP connection with no
    concurrency cap; idle handlers held 15 s read timeouts and could pin
    unbounded threads/memory. Added an active-connection counter with a
    permit guard (256 P2P, 32 status): excess sockets are dropped before any
    thread is spawned, and the slot is released when the handler exits.
21. **Depth undercount in `recompute_depths` (and per-tx O(n²) work).**
    After a mined tx left the pool, a DFS from roots marked each child on its
    first visit, so a tx spending outputs of two unconfirmed parents got the
    depth of whichever parent was visited first instead of `1 + max(parents)`;
    a later child could then pass the `MAX_CHAIN_DEPTH` check. The root scan
    was also O(n²) and ran once per mined transaction. Replaced with one Kahn
    topological pass (longest path) per batch in `remove_mined_txs`.

## 8. Fair-launch constitution

- **Zero premine, zero presale.** There is no allocation to buy or negotiate.
- **Founder stash ≤ 100 pq-coin**, single public address published at genesis,
  **never spent**; one moved coin voids the project's narrative.
- **Founder mining rights = everyone else's.** Same difficulty, same subsidy,
  same rules, no privilege. Anything mined honestly belongs to the miner.
- **Lab revenue** only around the protocol: grants, enterprise support,
  documentation — never token sales.
- **Kill criterion:** fewer than 50 non-founder nodes 6 months after genesis →
  the coin experiment is frozen and the project reverts to research.

Proposed monetary policy in `GENESIS.md` (all open for review): 21,000,000 cap,
8 decimals (`pq-sat`), 50 coin/block initial subsidy, 5-minute target interval.
None of these are finalized.

## 9. Open problems

1. **State commitments (partial):** every block carries a Merkle UTXO root in
   its header (enforced on `apply_block`); miners compute the post-state root
   before PoW. `/utxo-proof/<txid>/<vout>` returns a Merkle inclusion proof.
   A full light-client sync protocol is still open.
2. **Formal review:** the core is MIT-licensed and test-covered but has **not**
   been independently audited. Do not run it with real value.

## 10. Reproducing the measurements

```bash
git clone https://github.com/BartoszOsiej/pqbit
cd pqbit
cargo test --release
cargo test --release -- --nocapture   # prints PQ weight and reorg timings
cargo clippy --release --all-targets

# live persistent node with status endpoint
cargo run -p pqbit --bin pqbit-node -- release -- \
  serve --blocks 3 --difficulty 12 \
  --chain-file chain.bin --status-port 8080 --keep-mining

# day-one conservative address, explicit fee spend
cargo run -p pqbit --bin pqbit-node -- wallet --write --algo slh-dsa-sha2-128s
cargo run -p pqbit --bin pqbit-node -- send --fee 7 \
  --pk pqbit.pk --sk pqbit.sk --owned utxos.txt --to <pubkey-hex> --out tx.hex
```

---

*No investment advice, no coin promotion, no launch promises. Technical review
and bug reports are welcome via GitHub Issues on
[BartoszOsiej/pqbit](https://github.com/BartoszOsiej/pqbit/issues).*
