//! Prover-side entry points for the POKOS proof envelope.
//!
//! This module is responsible for everything the *prover* does:
//!
//! 1. **Key derivation** — [`derive_secret_key_material`] computes the derivation
//!    chain from a `seed`, producing the PRF output, the Ed25519 secret key
//!    (`sk_seed`) and its public key.
//! 2. **Statement assembly** — [`statement_from_seed`] turns derivation output
//!    into the [`SeedChainStatement`] that the STARK proof is bound to.
//! 3. **Proof generation** — [`gen_pokos`] runs the STARK prover and wraps the
//!    result into a [`SeedChainProofEnvelope`].

use crate::sha512::prove_private_seed_chain;
use crate::{
    COMMIT_OF_SEED_DOMAIN, DERIVE_SK_DOMAIN, DerivedSecretKeyMaterial, DigestBytes,
    ED25519_SEED_LEN, Seed, SeedChainProofEnvelope, SeedChainStatement, Sha512ProofBundle,
    encode_domain_message, sha512,
};
use solana_ed25519::ed_sigs::{SigningKey, VerificationKeyBytes};

/// Computes the public seed commitment: `SHA512(COMMIT_OF_SEED_DOMAIN || seed)`.
///
/// This is the value published as `commit_of_seed` in the [`SeedChainStatement`].
/// It binds the proof to a specific seed without revealing it.
pub fn commit_of_seed(seed: Seed) -> DigestBytes {
    sha512(&encode_domain_message(&COMMIT_OF_SEED_DOMAIN, &seed))
}

/// Derives all secret material from `seed`.
///
/// Executes the derivation chain:
///
/// ```text
/// prf_output = SHA512(DERIVE_SK_DOMAIN || seed)
/// sk_seed    = prf_output[0..32]
/// public_key = Ed25519 public key of the secret key sk_seed
/// ```
///
/// The returned [`DerivedSecretKeyMaterial`] is the prover's private witness.
/// It should be treated as sensitive and not persisted beyond the proof
/// generation call.
pub fn derive_secret_key_material(seed: Seed) -> DerivedSecretKeyMaterial {
    let prf_output = sha512(&encode_domain_message(&DERIVE_SK_DOMAIN, &seed));
    let mut sk_seed = [0_u8; ED25519_SEED_LEN];
    sk_seed.copy_from_slice(&prf_output[..ED25519_SEED_LEN]);

    DerivedSecretKeyMaterial {
        prf_output,
        sk_seed,
        public_key: VerificationKeyBytes::from(&SigningKey::from(sk_seed)).into(),
    }
}

/// Computes the public [`SeedChainStatement`] from a seed, without running the proof.
pub fn statement_from_seed(seed: Seed) -> SeedChainStatement {
    SeedChainStatement {
        commit_of_seed: commit_of_seed(seed),
        public_key: derive_secret_key_material(seed).public_key,
    }
}

/// Generates a complete [`SeedChainProofEnvelope`] for `seed`.
///
/// This is the main prover entry point.  It assembles the public
/// [`SeedChainStatement`] and runs the Plonky3 STARK prover over the seed chain.
///
/// # Errors
///
/// Returns `Err(String)` if the STARK prover fails (e.g. internal Plonky3
/// error) or if the proof settings do not meet the minimum verifier policy.
pub fn gen_pokos(seed: Seed) -> Result<SeedChainProofEnvelope, String> {
    Ok(SeedChainProofEnvelope {
        statement: statement_from_seed(seed),
        sha512_proof: Sha512ProofBundle {
            sealed_proof: prove_private_seed_chain(seed)?.sealed_proof,
        },
    })
}
