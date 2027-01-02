//! pqbit-core — post-quantum Bitcoin core primitives (Hartwell Labs)
//!
//! Quantum-resistant transaction model built on NIST-standardized ML-DSA-44
//! (FIPS 204) and SLH-DSA-SHA2-128s (FIPS 205), following the direction of
//! Bitcoin BIP-360 (P2MR, merged into the BIPs repo February 2026).
//! Lightweight UTXO model, fair-launch design.

pub use bitcoinpqc::KeyPair;
use bitcoinpqc::{Algorithm, PublicKey, SecretKey, Signature};
use std::fmt;

/// Network id committed in every transaction sighash (mainnet = 1).
pub const NETWORK_ID_MAINNET: u32 = 1;
/// Network id for the public testnet (wire v5).
pub const NETWORK_ID_TESTNET: u32 = 2;

/// Signature algorithms supported at genesis. Both are NIST FIPS standards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigAlgo {
    /// ML-DSA-44 (FIPS 204) — compact signatures, fast verification.
    MlDsa44,
    /// SLH-DSA-SHA2-128s (FIPS 205) — larger signatures, conservative hash-based security.
    SlhDsaSha2_128s,
}

impl SigAlgo {
    pub fn algorithm(self) -> Algorithm {
        match self {
            SigAlgo::MlDsa44 => Algorithm::ML_DSA_44,
            SigAlgo::SlhDsaSha2_128s => Algorithm::SLH_DSA_SHA2_128S,
        }
    }

    /// Exact serialized verifying-key length in bytes (FIPS 204 / 205).
    pub fn pubkey_bytes(self) -> usize {
        match self {
            SigAlgo::MlDsa44 => ML_DSA_44_PK_BYTES,
            SigAlgo::SlhDsaSha2_128s => SLH_DSA_SHA2_128S_PK_BYTES,
        }
    }

    /// Exact serialized signature length in bytes (FIPS 204 / 205).
    pub fn signature_bytes(self) -> usize {
        match self {
            SigAlgo::MlDsa44 => ML_DSA_44_SIG_BYTES,
            SigAlgo::SlhDsaSha2_128s => SLH_DSA_SHA2_128S_SIG_BYTES,
        }
    }
}

/// ML-DSA-44 verifying key size in bytes (FIPS 204).
pub const ML_DSA_44_PK_BYTES: usize = 1312;
/// ML-DSA-44 signature size in bytes (FIPS 204).
pub const ML_DSA_44_SIG_BYTES: usize = 2420;
/// SLH-DSA-SHA2-128s verifying key size in bytes (FIPS 205).
pub const SLH_DSA_SHA2_128S_PK_BYTES: usize = 32;
/// SLH-DSA-SHA2-128s signature size in bytes (FIPS 205).
pub const SLH_DSA_SHA2_128S_SIG_BYTES: usize = 7856;

/// Resolve the output's signature algorithm from its committed verifying key.
///
/// pqbit day-one output types are discriminated by key length alone (no extra
/// witness byte, no new wire fields, no script interpreter): 1312 B = ML-DSA-44,
/// 32 B = SLH-DSA-SHA2-128s. Any other length is rejected as unspendable.
/// Both lengths are fixed by FIPS 204/205, so the mapping is unambiguous.
pub fn algo_for_pubkey(pubkey: &[u8]) -> Option<SigAlgo> {
    match pubkey.len() {
        ML_DSA_44_PK_BYTES => Some(SigAlgo::MlDsa44),
        SLH_DSA_SHA2_128S_PK_BYTES => Some(SigAlgo::SlhDsaSha2_128s),
        _ => None,
    }
}

/// Resolve the algorithm from an exact serialized signature length.
pub fn algo_for_sig_len(len: usize) -> Option<SigAlgo> {
    match len {
        ML_DSA_44_SIG_BYTES => Some(SigAlgo::MlDsa44),
        SLH_DSA_SHA2_128S_SIG_BYTES => Some(SigAlgo::SlhDsaSha2_128s),
        _ => None,
    }
}

/// A quantum-resistant UTXO.
#[derive(Debug, Clone)]
pub struct TxOut {
    /// Value in satoshis.
    pub value: u64,
    /// Serialized post-quantum verifying key committing this output.
    pub pubkey: Vec<u8>,
}

/// Input spending a previous quantum-resistant output.
#[derive(Debug, Clone)]
pub struct TxIn {
    /// Reference to the UTXO being spent.
    pub prev_txid: [u8; 32],
    /// Index of the output in the previous transaction.
    pub vout: u32,
    /// Serialized ML-DSA or SLH-DSA signature over the sighash.
    pub signature: Vec<u8>,
}

/// A quantum-resistant transaction.
#[derive(Debug, Clone, Default)]
pub struct Transaction {
    pub version: u32,
    pub inputs: Vec<TxIn>,
    pub outputs: Vec<TxOut>,
    pub locktime: u32,
}

impl Transaction {
    /// Canonical pre-signature serialization bound to a network id (sighash basis).
    ///
    /// The 4-byte little-endian network id is the first field, so a signature
    /// made for mainnet is invalid on testnet and vice versa.
    pub fn sighash_preimage_with_network(&self, network_id: u32) -> Vec<u8> {
        let mut buf =
            Vec::with_capacity(4 + 4 + self.inputs.len() * 44 + self.outputs.len() * 40 + 4);
        buf.extend_from_slice(&network_id.to_le_bytes());
        buf.extend_from_slice(&self.version.to_le_bytes());
        for txin in &self.inputs {
            buf.extend_from_slice(&txin.prev_txid);
            buf.extend_from_slice(&txin.vout.to_le_bytes());
        }
        for txout in &self.outputs {
            buf.extend_from_slice(&txout.value.to_le_bytes());
            buf.extend_from_slice(&(txout.pubkey.len() as u32).to_le_bytes());
            buf.extend_from_slice(&txout.pubkey);
        }
        buf.extend_from_slice(&self.locktime.to_le_bytes());
        buf
    }

    /// Canonical pre-signature serialization for the default mainnet id (`1`).
    pub fn sighash_preimage(&self) -> Vec<u8> {
        self.sighash_preimage_with_network(NETWORK_ID_MAINNET)
    }

    /// Sighash (double SHA-256 of the preimage) bound to `network_id`.
    ///
    /// Deliberately excludes signatures: this is both the signing message and
    /// the non-malleable outpoint txid used by UTXO keys.
    pub fn sighash_with_network(&self, network_id: u32) -> [u8; 32] {
        use bitcoin::hashes::{sha256d::Hash, Hash as _};
        let h = Hash::hash(&self.sighash_preimage_with_network(network_id));
        *h.as_byte_array()
    }

    /// Sighash for the default mainnet id (`1`).
    pub fn sighash(&self) -> [u8; 32] {
        self.sighash_with_network(NETWORK_ID_MAINNET)
    }

    /// Canonical full-transaction serialization bound to `network_id`,
    /// including every witness signature after the pre-signature fields.
    pub fn encode_with_network(&self, network_id: u32) -> Vec<u8> {
        let mut buf = self.sighash_preimage_with_network(network_id);
        for txin in &self.inputs {
            buf.extend_from_slice(&(txin.signature.len() as u32).to_le_bytes());
            buf.extend_from_slice(&txin.signature);
        }
        buf
    }

    /// Canonical full-transaction serialization for the default mainnet id (`1`).
    pub fn encode(&self) -> Vec<u8> {
        self.encode_with_network(NETWORK_ID_MAINNET)
    }

    /// SHA-256d commitment to the *entire* transaction including signatures.
    ///
    /// Block headers/PoW commit this value, so signature bytes cannot be
    /// swapped in a block without changing the block hash and invalidating its
    /// proof of work. Outpoint txids stay on the network-bound sighash
    /// (malleability-resistant).
    pub fn tx_commitment(&self) -> [u8; 32] {
        use bitcoin::hashes::{sha256d::Hash, Hash as _};
        let h = Hash::hash(&self.encode());
        *h.as_byte_array()
    }
}

/// Errors surfaced by the PQ layer.
#[derive(Debug, PartialEq)]
pub enum PqBitError {
    SignatureRejected,
    UnsupportedAlgorithm,
    MalformedTransaction,
}

impl fmt::Display for PqBitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PqBitError::SignatureRejected => write!(f, "PQ signature rejected"),
            PqBitError::UnsupportedAlgorithm => write!(f, "unsupported signature algorithm"),
            PqBitError::MalformedTransaction => write!(f, "malformed transaction"),
        }
    }
}

impl std::error::Error for PqBitError {}

/// Verify one PQ signature against a message and verifying key.
pub fn verify_pq(
    algo: SigAlgo,
    pubkey: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, PqBitError> {
    let pk = PublicKey::try_from_slice(algo.algorithm(), pubkey)
        .map_err(|_| PqBitError::MalformedTransaction)?;
    let sig = Signature::try_from_slice(algo.algorithm(), signature)
        .map_err(|_| PqBitError::MalformedTransaction)?;
    match bitcoinpqc::verify(&pk, message, &sig) {
        Ok(()) => Ok(true),
        Err(_) => Ok(false),
    }
}

/// Sign a message with a PQ secret key; returns the serialized signature.
pub fn sign_pq(algo: SigAlgo, secret: &[u8], message: &[u8]) -> Result<Vec<u8>, PqBitError> {
    let sk = SecretKey::try_from_slice(algo.algorithm(), secret)
        .map_err(|_| PqBitError::MalformedTransaction)?;
    bitcoinpqc::sign(&sk, message)
        .map(|s| s.bytes)
        .map_err(|_| PqBitError::SignatureRejected)
}

/// Generate a quantum-resistant keypair (wallet primitive).
pub fn generate_pq_keypair(algo: SigAlgo) -> Result<KeyPair, PqBitError> {
    use rand::RngCore;
    let mut entropy = [0u8; 128];
    rand::rngs::OsRng.fill_bytes(&mut entropy);
    bitcoinpqc::generate_keypair(algo.algorithm(), &entropy)
        .map_err(|_| PqBitError::UnsupportedAlgorithm)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ml_dsa_keygen_sign_verify_roundtrip() {
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).expect("keygen");
        let msg = b"pqbit genesis";
        let sig = sign_pq(SigAlgo::MlDsa44, &kp.secret_key.bytes, msg).expect("sign");
        let ok = verify_pq(SigAlgo::MlDsa44, &kp.public_key.bytes, msg, &sig).expect("verify");
        assert!(ok, "ML-DSA roundtrip must verify");
    }

    #[test]
    fn tampered_message_is_rejected() {
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).expect("keygen");
        let sig = sign_pq(SigAlgo::MlDsa44, &kp.secret_key.bytes, b"real message").expect("sign");
        let ok = verify_pq(
            SigAlgo::MlDsa44,
            &kp.public_key.bytes,
            b"tampered message",
            &sig,
        )
        .expect("verify runs");
        assert!(!ok, "tampered message must not verify");
    }

    #[test]
    fn public_key_size_matches_crate_spec() {
        let kp = generate_pq_keypair(SigAlgo::MlDsa44).expect("keygen");
        assert_eq!(
            kp.public_key.bytes.len(),
            bitcoinpqc::public_key_size(Algorithm::ML_DSA_44)
        );
    }

    #[test]
    fn slh_dsa_keygen_sign_verify_roundtrip_and_sizes() {
        let kp = generate_pq_keypair(SigAlgo::SlhDsaSha2_128s).expect("keygen");
        let msg = b"pqbit day-one SLH-DSA output";
        let sig = sign_pq(SigAlgo::SlhDsaSha2_128s, &kp.secret_key.bytes, msg).expect("sign");
        assert_eq!(
            kp.public_key.bytes.len(),
            bitcoinpqc::public_key_size(Algorithm::SLH_DSA_SHA2_128S)
        );
        assert_eq!(
            sig.len(),
            bitcoinpqc::signature_size(Algorithm::SLH_DSA_SHA2_128S)
        );
        assert_eq!(
            algo_for_pubkey(&kp.public_key.bytes),
            Some(SigAlgo::SlhDsaSha2_128s)
        );
        assert_eq!(algo_for_sig_len(sig.len()), Some(SigAlgo::SlhDsaSha2_128s));
        assert!(
            verify_pq(SigAlgo::SlhDsaSha2_128s, &kp.public_key.bytes, msg, &sig).expect("verify")
        );
        assert!(!verify_pq(
            SigAlgo::SlhDsaSha2_128s,
            &kp.public_key.bytes,
            b"tampered",
            &sig
        )
        .expect("verify"));
    }

    #[test]
    fn output_type_discrimination_is_unambiguous() {
        let ml = generate_pq_keypair(SigAlgo::MlDsa44).unwrap();
        let slh = generate_pq_keypair(SigAlgo::SlhDsaSha2_128s).unwrap();
        assert_eq!(
            algo_for_pubkey(&ml.public_key.bytes),
            Some(SigAlgo::MlDsa44)
        );
        assert_eq!(
            algo_for_pubkey(&slh.public_key.bytes),
            Some(SigAlgo::SlhDsaSha2_128s)
        );
        assert_eq!(algo_for_pubkey(&[0u8; 33]), None);
        assert_eq!(
            algo_for_sig_len(ML_DSA_44_SIG_BYTES),
            Some(SigAlgo::MlDsa44)
        );
        assert_eq!(
            algo_for_sig_len(SLH_DSA_SHA2_128S_SIG_BYTES),
            Some(SigAlgo::SlhDsaSha2_128s)
        );
        assert_eq!(algo_for_sig_len(64), None);
    }

    #[test]
    fn sighash_is_network_bound() {
        let mut tx = Transaction::default();
        tx.inputs.push(TxIn {
            prev_txid: [7u8; 32],
            vout: 0,
            signature: vec![],
        });
        tx.outputs.push(TxOut {
            value: 100_000_000,
            pubkey: vec![1u8; ML_DSA_44_PK_BYTES],
        });
        assert_ne!(
            tx.sighash_with_network(NETWORK_ID_MAINNET),
            tx.sighash_with_network(NETWORK_ID_TESTNET),
            "mainnet and testnet sighashes must differ"
        );
        assert_eq!(tx.sighash(), tx.sighash_with_network(NETWORK_ID_MAINNET));
    }

    #[test]
    fn sighash_is_deterministic() {
        let mut tx = Transaction::default();
        tx.inputs.push(TxIn {
            prev_txid: [7u8; 32],
            vout: 0,
            signature: vec![],
        });
        tx.outputs.push(TxOut {
            value: 100_000_000,
            pubkey: vec![1u8; 1312],
        });
        assert_eq!(tx.sighash(), tx.sighash(), "sighash must be deterministic");
    }

    #[test]
    fn tx_commitment_binds_signatures_without_changing_sighash() {
        let mut tx = Transaction::default();
        tx.inputs.push(TxIn {
            prev_txid: [7u8; 32],
            vout: 0,
            signature: vec![0xAA; ML_DSA_44_SIG_BYTES],
        });
        tx.outputs.push(TxOut {
            value: 100_000_000,
            pubkey: vec![1u8; ML_DSA_44_PK_BYTES],
        });
        let sighash = tx.sighash();
        let commitment = tx.tx_commitment();
        assert_eq!(
            tx.encode().len(),
            tx.sighash_preimage().len() + 4 + ML_DSA_44_SIG_BYTES
        );
        tx.inputs[0].signature[0] ^= 1;
        assert_eq!(
            tx.sighash(),
            sighash,
            "outpoint txid stays malleability-resistant"
        );
        assert_ne!(
            tx.tx_commitment(),
            commitment,
            "witness bytes are committed"
        );
    }
}
