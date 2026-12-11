//! Prover-side entry points for the POKOS proof envelope.
//!
//! [`statement_from_seed`] computes the public [`SeedChainStatement`] of a seed, and
//! [`gen_pokos`] runs the STARK prover and wraps the result into a
//! [`SeedChainProofEnvelope`].

use crate::segments::commit_message;
use crate::stark::prove_seed_chain;
use crate::{
    Context, DigestBytes, ProveError, PublicKeyBytes, Seed, SeedChainProofEnvelope,
    SeedChainStatement,
};
use sha2::{Digest, Sha512};
use solana_ed25519::ed_sigs::{SigningKey, VerificationKeyBytes};

/// Computes the public seed commitment: `SHA512(domain_commit || seed)`.
///
/// This is the value published as `commit_of_seed` in the [`SeedChainStatement`].
/// It binds the proof to a specific seed without revealing it.
pub fn commit_of_seed(seed: &Seed) -> DigestBytes {
    Sha512::digest(commit_message(seed).as_slice()).into()
}

/// Computes the Ed25519 public key whose secret key is `seed`, as RFC 8032 defines it.
pub fn public_key(seed: &Seed) -> PublicKeyBytes {
    // The signing key wipes itself when dropped.
    VerificationKeyBytes::from(&SigningKey::from(*seed)).into()
}

/// Computes the public [`SeedChainStatement`] of a seed and a context, without running
/// the proof.
pub fn statement_from_seed(seed: &Seed, context: Context) -> SeedChainStatement {
    SeedChainStatement {
        commit_of_seed: commit_of_seed(seed),
        public_key: public_key(seed),
        context,
    }
}

/// Generates a complete [`SeedChainProofEnvelope`] for `seed`, bound to `context`.
///
/// This is the main prover entry point.  It assembles the public
/// [`SeedChainStatement`] and runs the Plonky3 STARK prover over the seed chain.  The
/// proof verifies only under `context`.
///
/// The seed is borrowed, so wiping it stays with the caller.  The secret values this
/// crate derives from it are wiped as they go out of scope, with two exceptions it
/// cannot reach: the big integers of the witness arithmetic, and the copies of the trace
/// that the Plonky3 prover makes.  See the readme.
///
/// # Errors
///
/// Returns a [`ProveError`] if the Plonky3 prover fails or the proof cannot be encoded.
/// Neither happens for an honest run under the built-in settings.
pub fn gen_pokos(seed: &Seed, context: Context) -> Result<SeedChainProofEnvelope, ProveError> {
    Ok(SeedChainProofEnvelope {
        statement: statement_from_seed(seed, context),
        proof: prove_seed_chain(seed, context)?,
    })
}
