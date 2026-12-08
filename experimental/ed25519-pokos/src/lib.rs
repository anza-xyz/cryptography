//! Proof of Knowledge of Seed (POKOS) for Ed25519.
//!
//! This crate proves, in zero knowledge, that the prover knows a seed from which an
//! Ed25519 public key derives, without revealing the seed or the secret key.
//!
//! # Protocol shape
//!
//! The public statement is `(commit_of_seed, public_key, context)`.  The prover holds
//! the secret `seed` and proves the following chain in zero knowledge:
//!
//! ```text
//! commit_of_seed  = SHA512(domain_commit || seed)
//! scalar          = clamp(SHA512(seed)[0..32])
//! public_key      = scalar · B
//! ```
//!
//! The last two lines are Ed25519 key generation as RFC 8032 defines it, so `seed` is the
//! 32-byte secret key of an ordinary Ed25519 key pair.  A single Plonky3 STARK proves the
//! whole chain: two SHA-512 compressions, then a fixed-base scalar multiplication on the
//! Ed25519 curve.  Nothing but the proof authenticates the statement.
//!
//! The `context` is 32 bytes that the proof is bound to through its Fiat-Shamir
//! transcript, and that the chain does not otherwise use.  It says what the proof
//! authorizes, for example a hash of the post-quantum public key that takes over the
//! account, so that a proof made for one purpose does not verify for another.
//!
//! # Quick start
//!
//! ```rust,ignore
//! use ed25519_pokos::{Context, Seed, gen_pokos, verify_pokos, serialize_proof, deserialize_proof};
//!
//! let seed: Seed = [7_u8; 32];
//! let context: Context = [0_u8; 32];
//!
//! // Prover side
//! let proof = gen_pokos(seed, context)?;
//! let bytes = serialize_proof(&proof);
//!
//! // Verifier side
//! let proof = deserialize_proof(&bytes)?;
//! assert_eq!(proof.statement.context, context);
//! verify_pokos(&proof)?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::fmt;

use sha2::{Digest, Sha512};

// ─── Byte-length constants ────────────────────────────────────────────────────

/// Byte length of a SHA-512 digest (64 bytes = 512 bits).
pub const SHA512_DIGEST_LEN: usize = 64;

/// Byte length of an Ed25519 seed (32 bytes).
pub const ED25519_SEED_LEN: usize = 32;

/// Byte length of an Ed25519 compressed public key (32 bytes).
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;

/// Byte length of the context a proof is bound to (32 bytes).
pub const CONTEXT_LEN: usize = 32;

// ─── SHA-512 block-layout constants ──────────────────────────────────────────

/// Byte length of a domain-separation prefix within a fixed seed-chain block.
///
/// The commit block of the seed chain is structured as
/// `domain[0..32] || payload[0..32] || SHA-512 padding`.
/// This constant names the domain portion's length.
pub const DOMAIN_LEN: usize = 32;

/// Total byte length of the message before padding (`domain || payload`).
///
/// Equals `DOMAIN_LEN + ED25519_SEED_LEN` = 64 bytes.
pub const FIXED_MESSAGE_LEN: usize = DOMAIN_LEN + ED25519_SEED_LEN;

/// Number of 64-bit words in a single 128-byte SHA-512 input block (= 16).
pub const FIXED_BLOCK_WORDS: usize = 16;

/// Number of 64-bit words occupied by the 32-byte payload (= 4).
pub const PAYLOAD_WORD_COUNT: usize = 4;

/// Word index of the SHA-512 message-length field within the fixed block.
///
/// SHA-512 padding places the 64-bit big-endian bit-length in the last word
/// of the 128-byte block (word index 15, bytes 120..127).
pub const LENGTH_WORD_INDEX: usize = 15;

// ─── Domain-separation labels ─────────────────────────────────────────────────

/// Domain prefix used when hashing the seed to produce `commit_of_seed`.
const COMMIT_OF_SEED_DOMAIN: [u8; DOMAIN_LEN] = domain32(b"ed25519-pokos/commit/v2");

/// Magic bytes at the start of a serialized [`SeedChainProofEnvelope`].
///
/// "EPKOS003" — Ed25519 POKOS format version 3.
const PROOF_FORMAT_MAGIC: &[u8; 8] = b"EPKOS003";

mod curve;
pub mod private_seed_chain;
pub mod prover;
mod sha512;
pub mod verifier;

// ─── Type aliases ─────────────────────────────────────────────────────────────

/// A 32-byte Ed25519 seed.
pub type Seed = [u8; ED25519_SEED_LEN];

/// A 64-byte SHA-512 digest.
pub type DigestBytes = [u8; SHA512_DIGEST_LEN];

/// A SHA-512 digest of a seed, used as the public commitment.
///
/// Computed as `SHA512(COMMIT_OF_SEED_DOMAIN || seed)`.
pub type CommitOfSeedDigest = DigestBytes;

/// A compressed Ed25519 public key.
pub type PublicKeyBytes = [u8; ED25519_PUBLIC_KEY_LEN];

/// The context a proof is bound to: 32 bytes chosen by the protocol that uses the proof.
///
/// A proof verifies only under the context it was made for.  The bytes are opaque to
/// this crate.  They are meant to hold a hash of what the proof authorizes, such as the
/// post-quantum public key that takes over the account.
pub type Context = [u8; CONTEXT_LEN];

// ─── Public types ─────────────────────────────────────────────────────────────

/// The public statement proved by a [`SeedChainProofEnvelope`]: "I know a seed that
/// `commit_of_seed` commits to and from which `public_key` derives, and I say so for
/// `context`."
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeedChainStatement {
    /// `SHA512(COMMIT_OF_SEED_DOMAIN || seed)` — public commitment to the seed.
    pub commit_of_seed: CommitOfSeedDigest,
    /// The Ed25519 public key whose secret key is the seed.
    pub public_key: PublicKeyBytes,
    /// What the proof is bound to.  The verifier must check that it is the expected one.
    pub context: Context,
}

/// A complete, self-contained proof envelope for the POKOS statement: the public
/// statement and the STARK proof that it derives from some hidden seed.
///
/// Use [`gen_pokos`] to produce an envelope and [`verify_pokos`] to check it.
/// For wire transport, see [`serialize_proof`] and [`deserialize_proof`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedChainProofEnvelope {
    /// The public outputs of the seed-chain derivation.
    pub statement: SeedChainStatement,
    /// The encoded Plonky3 STARK proof of the chain.  The encoding is internal to this
    /// crate.
    pub proof: Vec<u8>,
}

/// Errors returned by [`gen_pokos`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProveError {
    /// The Plonky3 prover failed.  Holds its message.
    Prover(String),
    /// The proof could not be encoded, for example because it is larger than the
    /// verifier would decode.  Holds the encoder's message.
    Encoding(String),
}

impl fmt::Display for ProveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Prover(message) => write!(f, "the STARK prover failed: {message}"),
            Self::Encoding(message) => write!(f, "the proof could not be encoded: {message}"),
        }
    }
}

impl std::error::Error for ProveError {}

/// Errors returned by [`verify_pokos`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// The STARK proof is invalid or does not match the public statement.
    InvalidProof,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidProof => f.write_str("the proof does not verify for the statement"),
        }
    }
}

impl std::error::Error for VerifyError {}

/// Errors returned by [`deserialize_proof`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeserializeError {
    /// The byte slice ends before all expected fields have been read.
    Truncated,
    /// The leading magic bytes do not match `PROOF_FORMAT_MAGIC`.
    InvalidMagic,
    /// The byte slice contains extra data after the last expected field.
    TrailingBytes,
}

impl fmt::Display for DeserializeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "the serialized proof is truncated",
            Self::InvalidMagic => "the serialized proof has an unknown format version",
            Self::TrailingBytes => "the serialized proof has trailing bytes",
        })
    }
}

impl std::error::Error for DeserializeError {}

pub use prover::{commit_of_seed, gen_pokos, public_key, statement_from_seed};
pub use verifier::{deserialize_proof, serialize_proof, verify_pokos};

// ─── Crate-internal helpers ───────────────────────────────────────────────────

/// Computes a raw SHA-512 digest of `message`.
fn sha512(message: &[u8]) -> DigestBytes {
    let digest = Sha512::digest(message);
    let mut bytes = [0_u8; SHA512_DIGEST_LEN];
    bytes.copy_from_slice(&digest);
    bytes
}

/// Pads a byte-string label to a 32-byte domain-separation prefix.
///
/// Copies `label` into the first `label.len()` bytes of a zero-filled
/// `[u8; 32]`.  Panics at compile time if `label.len() > 32`.
const fn domain32(label: &[u8]) -> [u8; DOMAIN_LEN] {
    let mut out = [0_u8; DOMAIN_LEN];
    let mut i = 0;
    while i < label.len() {
        out[i] = label[i];
        i += 1;
    }
    out
}

/// Builds the single padded 128-byte SHA-512 block for a domain-separated seed-chain segment.
///
/// The block layout is:
/// ```text
/// [domain: 32 bytes] [payload: 32 bytes] [0x80] [zeros] [bit_length: 8 bytes]
/// ```
/// `payload` must be exactly [`ED25519_SEED_LEN`] (32) bytes.
///
/// The resulting block is a valid, fully padded SHA-512 message that fits in
/// exactly one block, which is the structural invariant the AIR relies on.
pub(crate) fn fixed_single_block(domain: &[u8; DOMAIN_LEN], payload: &[u8]) -> [u8; 128] {
    assert_eq!(
        payload.len(),
        ED25519_SEED_LEN,
        "fixed seed-chain block expects a 32-byte payload"
    );

    let mut block = [0_u8; 128];
    block[..DOMAIN_LEN].copy_from_slice(domain);
    block[DOMAIN_LEN..FIXED_MESSAGE_LEN].copy_from_slice(payload);
    block[FIXED_MESSAGE_LEN] = 0x80;
    block[120..128].copy_from_slice(&((FIXED_MESSAGE_LEN as u64) * 8).to_be_bytes());
    block
}

/// Parses a 128-byte SHA-512 block into 16 big-endian 64-bit words.
pub(crate) fn block_words(block: [u8; 128]) -> [u64; FIXED_BLOCK_WORDS] {
    let mut words = [0_u64; FIXED_BLOCK_WORDS];
    for (i, chunk) in block.as_chunks::<8>().0.iter().enumerate() {
        words[i] = u64::from_be_bytes(*chunk);
    }
    words
}

/// Concatenates a 32-byte domain prefix and an arbitrary payload into one message.
///
/// Used by the prover to form the input to each domain-separated SHA-512 call
/// before passing it to the standard `sha2` crate (outside the circuit).
pub(crate) fn encode_domain_message(domain: &[u8; DOMAIN_LEN], payload: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(FIXED_MESSAGE_LEN);
    message.extend_from_slice(domain);
    message.extend_from_slice(payload);
    message
}

/// Builds the single padded 128-byte SHA-512 block of Ed25519 key expansion, `SHA512(seed)`.
///
/// The block layout is:
/// ```text
/// [seed: 32 bytes] [0x80] [zeros] [bit_length: 8 bytes]
/// ```
pub(crate) fn key_expansion_block(seed: &Seed) -> [u8; 128] {
    let mut block = [0_u8; 128];
    block[..ED25519_SEED_LEN].copy_from_slice(seed);
    block[ED25519_SEED_LEN] = 0x80;
    block[120..128].copy_from_slice(&((ED25519_SEED_LEN as u64) * 8).to_be_bytes());
    block
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_seed() -> Seed {
        [7_u8; ED25519_SEED_LEN]
    }

    const CONTEXT: Context = [3_u8; CONTEXT_LEN];

    #[test]
    fn rejects_wrong_context() {
        let mut proof = gen_pokos(sample_seed(), CONTEXT).unwrap();
        proof.statement.context[0] ^= 1;

        assert_eq!(verify_pokos(&proof), Err(VerifyError::InvalidProof));
    }

    #[test]
    fn round_trip_proof_verifies() {
        let proof = gen_pokos(sample_seed(), CONTEXT).unwrap();

        assert_eq!(verify_pokos(&proof), Ok(()));
    }

    #[test]
    fn proof_serialization_round_trip() {
        let proof = gen_pokos(sample_seed(), CONTEXT).unwrap();
        let encoded = serialize_proof(&proof);
        let decoded = deserialize_proof(&encoded).unwrap();

        assert_eq!(decoded, proof);
        assert_eq!(verify_pokos(&decoded), Ok(()));
    }

    #[test]
    fn statement_holds_the_ed25519_public_key() {
        use solana_ed25519::ed_sigs::{SigningKey, VerificationKeyBytes};

        let expected = VerificationKeyBytes::from(&SigningKey::from(sample_seed()));

        assert_eq!(
            statement_from_seed(sample_seed(), CONTEXT).public_key,
            <[u8; 32]>::from(expected)
        );
    }

    #[test]
    fn rejects_wrong_commitment() {
        let mut proof = gen_pokos(sample_seed(), CONTEXT).unwrap();
        proof.statement.commit_of_seed[0] ^= 1;

        assert_eq!(verify_pokos(&proof), Err(VerifyError::InvalidProof));
    }

    #[test]
    fn rejects_wrong_public_key() {
        let mut proof = gen_pokos(sample_seed(), CONTEXT).unwrap();
        let other_seed = [9_u8; ED25519_SEED_LEN];
        proof.statement.public_key = statement_from_seed(other_seed, CONTEXT).public_key;

        assert_eq!(verify_pokos(&proof), Err(VerifyError::InvalidProof));
    }

    #[test]
    fn rejects_tampered_proof() {
        let mut proof = gen_pokos(sample_seed(), CONTEXT).unwrap();
        proof.proof[0] ^= 1;

        assert_eq!(verify_pokos(&proof), Err(VerifyError::InvalidProof));
    }

    #[test]
    fn rejects_invalid_serialized_magic() {
        let proof = gen_pokos(sample_seed(), CONTEXT).unwrap();
        let mut encoded = serialize_proof(&proof);
        encoded[0] ^= 1;

        assert_eq!(
            deserialize_proof(&encoded),
            Err(DeserializeError::InvalidMagic)
        );
    }

    #[test]
    fn rejects_trailing_bytes() {
        let proof = gen_pokos(sample_seed(), CONTEXT).unwrap();
        let mut encoded = serialize_proof(&proof);
        encoded.push(0);

        assert_eq!(
            deserialize_proof(&encoded),
            Err(DeserializeError::TrailingBytes)
        );
    }

    #[test]
    fn rejects_overflowing_proof_length() {
        let mut encoded = Vec::new();
        encoded.extend_from_slice(PROOF_FORMAT_MAGIC);
        encoded.extend_from_slice(&[0_u8; SHA512_DIGEST_LEN]);
        encoded.extend_from_slice(&[0_u8; ED25519_PUBLIC_KEY_LEN]);
        encoded.extend_from_slice(&[0_u8; CONTEXT_LEN]);
        encoded.extend_from_slice(&u64::MAX.to_be_bytes());

        assert_eq!(
            deserialize_proof(&encoded),
            Err(DeserializeError::Truncated)
        );
    }

    #[test]
    fn fixed_block_layout_is_stable() {
        let seed = sample_seed();
        let block = fixed_single_block(&COMMIT_OF_SEED_DOMAIN, &seed);
        let words = block_words(block);

        let mut expected_word = [0_u8; 8];
        expected_word.copy_from_slice(&COMMIT_OF_SEED_DOMAIN[..8]);
        assert_eq!(words[0], u64::from_be_bytes(expected_word));

        for (i, word) in words[4..4 + PAYLOAD_WORD_COUNT].iter().enumerate() {
            let mut expected = [0_u8; 8];
            expected.copy_from_slice(&seed[i * 8..(i + 1) * 8]);
            assert_eq!(*word, u64::from_be_bytes(expected));
        }

        assert_eq!(words[8], 0x8000_0000_0000_0000);
        assert_eq!(words[LENGTH_WORD_INDEX], (FIXED_MESSAGE_LEN as u64) * 8);
    }

    #[test]
    fn key_expansion_block_is_the_padded_seed() {
        let words = block_words(key_expansion_block(&sample_seed()));

        assert_eq!(words[0], u64::from_be_bytes([7; 8]));
        assert_eq!(words[PAYLOAD_WORD_COUNT], 0x8000_0000_0000_0000);
        assert_eq!(words[LENGTH_WORD_INDEX], 256);
    }
}
