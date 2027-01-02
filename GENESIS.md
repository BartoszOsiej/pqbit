# pqbit Genesis Parameters — DRAFT v0.1 (open review)

> **See also:** [CHAIN_PARAMS.md](CHAIN_PARAMS.md) — frozen v1.0 mainnet
> parameters (mainnet genesis hash
> `000000ec315809adce1fe3e1d3fe19da6a217e0bf9e09a4aacc25aa3734fa2d6`).

> **Status: DRAFT.** Nothing here is final. This document exists so the community
> can tear it apart **before** genesis, not after. Comment via GitHub Issues on
> [BartoszOsiej/pqbit](https://github.com/BartoszOsiej/pqbit) or Telegram [@hartwell_info](https://t.me/hartwell_info).

Proposed by: Hartwell Labs (Bartosz Osiej, founder) · 2026-09-20

## 1. Monetary policy

| Parameter | Proposed value | Rationale |
|---|---|---|
| **Supply cap** | **21,000,000** pqc | Same scarcity contract as Bitcoin. Reinventing this number buys nothing and costs trust. |
| **Divisibility** | 8 decimals (`pq-sat`) | Tooling compatibility; wallets/explorers reuse Bitcoin conventions. |
| **Block interval** | **5 minutes** (300 s) | 10 min was tuned for 2010 hardware. 5 min halves confirmation latency at the same security-per-day. Difficulty retargets every 144 blocks (12 h) toward this interval by ±1 leading zero bit, clamped to 1..64. |
| **Initial reward** | **50 pqc/block** | Halving every 210,000 blocks (~2 years at 5 min blocks). Supply curve mirrors BTC, shifted for the shorter interval. |
| **Emission end** | ~2140 equivalent | Standard asymptotic halving. |

## 2. Consensus & cryptography

| Parameter | Proposed value | Rationale |
|---|---|---|
| **Signature (primary)** | **ML-DSA-44** (FIPS 204) | Compact (≈2.4 KB sig, 1312 B pk), fast verify, NIST-standardized. |
| **Signature (alt)** | **SLH-DSA-SHA2-128s** (FIPS 205) | Conservative hash-based option; same UTXO model, different output type. Measured verify cost ≈1,664 µs vs ≈238 µs for ML-DSA-44 (≈7×): a max-weight SLH-only block validates in ≈208 ms vs ≈63 ms ML-only, far below the 5-minute interval; fee weight is 7,956 vs 3,800 WU. |
| **Legacy ECDSA** | **None. No fallback. Ever.** | The entire thesis. No migration path = no migration debate. |
| **Hash** | SHA-256d (PoW target + block hash), SHA-256 (sighash, checksums) | Battle-tested; no exotic primitives. |
| **PoW** | **SHA-256d** leading-zero-bit target on the header | Implemented in `node/src/chain.rs`: `meets_target` counts leading zero bits of the SHA-256d block hash. No ASIC-resistance claim; security rests on the post-quantum signatures. |

## 3. Founders & allocation

| Item | Commitment |
|---|---|
| **Premine / presale** | **Zero.** There is no allocation to buy, join, or negotiate. |
| **Founder stash** | **≤ 100 pqc**, single public address, published at genesis, **never spent**. Watched publicly; one moved coin voids the project's own narrative. |
| **Founder mining rights** | **The founder mines like anyone else.** After genesis, the founder may mine blocks at the same difficulty, with the same reward and the same rules as every other participant — coinbase pays their own key exactly like any miner's. What is forbidden is *privilege*, not participation: no premine, no extra subsidy, no early access to the founder stash, no rule changes favoring the founder's keys. Anything mined honestly belongs to the miner who did the work — founder or not. |
| **Lab revenue** | Around the protocol only: grants, enterprise support, documentation. Never token sales. |
| **Kill criteria** | < 50 non-founder nodes 6 months after genesis → coin experiment frozen, project reverts to research. Pre-signed exit, no sunk cost. |

## 4. Open questions (we are wrong about something — help find what)

1. **PoW algorithm.** *Resolved: SHA-256d.* RandomX-class (CPU-friendly, botnet exposure) and memory-hard/Equihash-class options were rejected because ASIC-resistance claims age badly, memory-hard variants need large bespoke implementations, and the project already depends on SHA-256d for block hashes and txids. The single-SHA-256 testnet gauge was replaced so code and documentation agree.
2. **Block size / PQ weight budget.** ML-DSA sigs are ~37× larger than Schnorr. Compact blocks + UTXO commitments help. *Resolved in `node/src/chain.rs`*: 1 WU = 1 encoded wire byte, no witness discount, `MAX_TX_WEIGHT = 64_000`, `MAX_BLOCK_WEIGHT = 1_000_000`. Measured on real ML-DSA-44 signatures: 2420 B sig (37.8× 64 B Schnorr), 1-in/1-out tx 3800 WU vs 164 WU legacy (23.2×); SLH-DSA-SHA2-128s 1-in/1-out = 7956 WU. The block cap admits ~263 ML-DSA-44 spends and stays below the 4 MiB wire frame.
3. **5 vs 10 minute blocks.** *Resolved: 5 minutes (300 s)*, implemented with a deterministic 144-block retarget (±1 bit per window, 1/4..4× clamp) so testnet can measure orphan rate against this target.
4. **SLH-DSA rollout.** *Resolved toward day one in the node implementation:* two output types distinguished solely by committed verifying-key length — 1312 B = ML-DSA-44 (FIPS 204), 32 B = SLH-DSA-SHA2-128s (FIPS 205). The input's signature algorithm and exact signature length (2420 B / 7856 B) are bound to the prevout's key type, so cross-algorithm signatures are rejected without a script interpreter or new wire fields. Measured 1-in/1-out weight: 3800 WU (ML-DSA-44) vs 7956 WU (SLH-DSA-SHA2-128s) vs 164 WU legacy. `wallet --algo slh-dsa-sha2-128s` generates day-one conservative addresses; **no ECDSA fallback**. Still open for community review before genesis.
5. **Fee policy.** *Implemented in the testnet node:* explicit implicit fee `fee = sum(inputs) - sum(outputs)` per spend, consensus-capped coinbase `minted <= subsidy + sum(block fees)` (so fees are transfers to the miner, never silently burned), and a dependency-aware fee-rate block assembler (`fee * 1e6 / tx_weight`, integer math, parent-before-child). A full pool now evicts the lowest-feerate package (including descendants) only when the incoming tx's own feerate is strictly higher, never an ancestor of the incoming tx. Replace-by-fee is implemented with a strict package-fee bump (incoming fee must exceed the summed fee of all evicted conflicts and descendants). A minimum relay feerate floor is available as node policy (`serve --min-feerate`, default 0 on testnet) and rejects under-priced txs. CPFP is implemented in block assembly: candidates are scored by ancestor-package feerate (tx plus unconfirmed ancestors) and the winning package is mined parents-first. SLH-DSA verification cost is measured (≈7× ML-DSA per tx, §2) and does not need a consensus CPU cap at the 1,000,000 WU cap.

## 5. What is NOT being decided here

Marketing, exchanges, "community funds", airdrops, partnerships. Genesis parameters only. The chain either earns its users or it doesn't.

---

* pqbit repo: https://github.com/BartoszOsiej/pqbit
* Phase 2 node (blocks, PoW, PQ-validated UTXO): `node/src/chain.rs` — 9/9 tests
* Landing: https://bartoszosiej.github.io/pqbit/
