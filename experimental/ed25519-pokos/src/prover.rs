//! Prover-side entry points for the POKOS proof envelope.
//!
//! [`statement_from_seed`] computes the public [`SeedChainStatement`] of a seed, and
//! [`gen_pokos`] runs the STARK prover and wraps the result into a
//! [`SeedChainProofEnvelope`].

use crate::sha512::prove_private_seed_chain;
use crate::{
    COMMIT_OF_SEED_DOMAIN, Context, DigestBytes, PublicKeyBytes, Seed, SeedChainProofBundle,
    SeedChainProofEnvelope, SeedChainStatement, encode_domain_message, sha512,
};
use solana_ed25519::ed_sigs::{SigningKey, VerificationKeyBytes};

/// Computes the public seed commitment: `SHA512(COMMIT_OF_SEED_DOMAIN || seed)`.
///
/// This is the value published as `commit_of_seed` in the [`SeedChainStatement`].
/// It binds the proof to a specific seed without revealing it.
pub fn commit_of_seed(seed: Seed) -> DigestBytes {
    sha512(&encode_domain_message(&COMMIT_OF_SEED_DOMAIN, &seed))
}

/// Computes the Ed25519 public key whose secret key is `seed`, as RFC 8032 defines it.
pub fn public_key(seed: Seed) -> PublicKeyBytes {
    VerificationKeyBytes::from(&SigningKey::from(seed)).into()
}

/// Computes the public [`SeedChainStatement`] of a seed and a context, without running
/// the proof.
pub fn statement_from_seed(seed: Seed, context: Context) -> SeedChainStatement {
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
/// # Errors
///
/// Returns `Err(String)` if the STARK prover fails (e.g. internal Plonky3
/// error) or if the proof settings do not meet the minimum verifier policy.
pub fn gen_pokos(seed: Seed, context: Context) -> Result<SeedChainProofEnvelope, String> {
    Ok(SeedChainProofEnvelope {
        statement: statement_from_seed(seed, context),
        proof: SeedChainProofBundle {
            sealed_proof: prove_private_seed_chain(seed, context)?.sealed_proof,
        },
    })
}
