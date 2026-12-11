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
//! use ed25519_pokos::{Context, Seed, gen_pokos, public_key, verify_pokos, serialize_proof, deserialize_proof};
//!
//! let seed: Seed = [7_u8; 32];
//! let context: Context = [0_u8; 32];
//! let public_key = public_key(&seed); // in practice, known to the verifier already
//!
//! // Prover side
//! let proof = gen_pokos(&seed, context)?;
//! let bytes = serialize_proof(&proof);
//!
//! // Verifier side: `public_key` is the Ed25519 key the verifier cares about.
//! let proof = deserialize_proof(&bytes)?;
//! verify_pokos(&proof, &public_key, &context)?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::fmt;

// ─── Byte-length constants ────────────────────────────────────────────────────

/// Byte length of a SHA-512 digest (64 bytes = 512 bits).
pub const SHA512_DIGEST_LEN: usize = 64;

/// Byte length of an Ed25519 seed (32 bytes).
pub const ED25519_SEED_LEN: usize = 32;

/// Byte length of an Ed25519 compressed public key (32 bytes).
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;

/// Byte length of the context a proof is bound to (32 bytes).
pub const CONTEXT_LEN: usize = 32;

/// Magic bytes at the start of a serialized [`SeedChainProofEnvelope`].
///
/// "EPKOS001" — Ed25519 POKOS format version 1.
const PROOF_FORMAT_MAGIC: &[u8; 8] = b"EPKOS001";

mod curve;
mod prover;
mod segments;
mod stark;
mod verifier;

// ─── Type aliases ─────────────────────────────────────────────────────────────

/// A 32-byte Ed25519 seed.
pub type Seed = [u8; ED25519_SEED_LEN];

/// A 64-byte SHA-512 digest.
pub type DigestBytes = [u8; SHA512_DIGEST_LEN];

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
    /// The public commitment to the seed: `SHA512(domain_commit || seed)`.
    pub commit_of_seed: DigestBytes,
    /// The Ed25519 public key whose secret key is the seed.
    pub public_key: PublicKeyBytes,
    /// What the proof is bound to.  The caller passes the expected context to
    /// [`verify_pokos`], which rejects the proof if this one differs.
    pub context: Context,
}

/// A complete, self-contained proof envelope for the POKOS statement: the public
/// statement and the STARK proof that it derives from some hidden seed.
///
/// Use [`gen_pokos`] to produce an envelope and [`verify_pokos`] to check it against the
/// public key and context the verifier expects.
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
    /// The envelope holds a public key other than the expected one.
    PublicKeyMismatch,
    /// The envelope is bound to a context other than the expected one.
    ContextMismatch,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidProof => f.write_str("the proof does not verify for the statement"),
            Self::PublicKeyMismatch => f.write_str("the proof is for a different public key"),
            Self::ContextMismatch => f.write_str("the proof is bound to a different context"),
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
pub use stark::{TRACE_COLS, TRACE_ROWS};
pub use verifier::{deserialize_proof, serialize_proof, verify_pokos};

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_seed() -> Seed {
        [7_u8; ED25519_SEED_LEN]
    }

    const CONTEXT: Context = [3_u8; CONTEXT_LEN];

    /// Verifies an envelope against the statement it carries.
    fn verify_own(proof: &SeedChainProofEnvelope) -> Result<(), VerifyError> {
        verify_pokos(proof, &proof.statement.public_key, &proof.statement.context)
    }

    #[test]
    fn rejects_wrong_context() {
        let mut proof = gen_pokos(&sample_seed(), CONTEXT).unwrap();
        proof.statement.context[0] ^= 1;

        assert_eq!(verify_own(&proof), Err(VerifyError::InvalidProof));
    }

    #[test]
    fn verify_for_checks_the_expected_key_and_context() {
        let proof = gen_pokos(&sample_seed(), CONTEXT).unwrap();
        let key = public_key(&sample_seed());
        let other_key = public_key(&[9_u8; ED25519_SEED_LEN]);
        let other_context = [4_u8; CONTEXT_LEN];

        assert_eq!(verify_pokos(&proof, &key, &CONTEXT), Ok(()));
        assert_eq!(
            verify_pokos(&proof, &other_key, &CONTEXT),
            Err(VerifyError::PublicKeyMismatch)
        );
        assert_eq!(
            verify_pokos(&proof, &key, &other_context),
            Err(VerifyError::ContextMismatch)
        );
    }

    #[test]
    fn round_trip_proof_verifies() {
        let proof = gen_pokos(&sample_seed(), CONTEXT).unwrap();

        assert_eq!(verify_own(&proof), Ok(()));
    }

    #[test]
    fn proof_serialization_round_trip() {
        let proof = gen_pokos(&sample_seed(), CONTEXT).unwrap();
        let encoded = serialize_proof(&proof);
        let decoded = deserialize_proof(&encoded).unwrap();

        assert_eq!(decoded, proof);
        assert_eq!(verify_own(&decoded), Ok(()));
    }

    #[test]
    fn statement_holds_the_ed25519_public_key() {
        use solana_ed25519::ed_sigs::{SigningKey, VerificationKeyBytes};

        let expected = VerificationKeyBytes::from(&SigningKey::from(sample_seed()));

        assert_eq!(
            statement_from_seed(&sample_seed(), CONTEXT).public_key,
            <[u8; 32]>::from(expected)
        );
    }

    #[test]
    fn rejects_wrong_commitment() {
        let mut proof = gen_pokos(&sample_seed(), CONTEXT).unwrap();
        proof.statement.commit_of_seed[0] ^= 1;

        assert_eq!(verify_own(&proof), Err(VerifyError::InvalidProof));
    }

    #[test]
    fn rejects_wrong_public_key() {
        let mut proof = gen_pokos(&sample_seed(), CONTEXT).unwrap();
        let other_seed = [9_u8; ED25519_SEED_LEN];
        proof.statement.public_key = statement_from_seed(&other_seed, CONTEXT).public_key;

        assert_eq!(verify_own(&proof), Err(VerifyError::InvalidProof));
    }

    #[test]
    fn rejects_tampered_proof() {
        let mut proof = gen_pokos(&sample_seed(), CONTEXT).unwrap();
        proof.proof[0] ^= 1;

        assert_eq!(verify_own(&proof), Err(VerifyError::InvalidProof));
    }

    #[test]
    fn rejects_invalid_serialized_magic() {
        let proof = gen_pokos(&sample_seed(), CONTEXT).unwrap();
        let mut encoded = serialize_proof(&proof);
        encoded[0] ^= 1;

        assert_eq!(
            deserialize_proof(&encoded),
            Err(DeserializeError::InvalidMagic)
        );
    }

    #[test]
    fn rejects_trailing_bytes() {
        let proof = gen_pokos(&sample_seed(), CONTEXT).unwrap();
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
}
