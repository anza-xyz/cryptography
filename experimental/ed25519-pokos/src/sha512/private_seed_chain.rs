//! Proves and verifies the seed chain with Plonky3.

use super::{
    INITIAL_STATE, ProofSettings, Sha512Circuit,
    air::{
        DIGEST_LIMBS, MessageAirBundle, PUBLIC_VALUE_COUNT, PrivateSeedChainBlocks, SeedChainAir,
        public_key_values, state_public_values,
    },
    proof_api::{
        Blinding, deserialize_seed_chain_proof, meets_minimum_verifier_policy,
        serialize_seed_chain_proof, setup_config,
    },
};
use crate::{
    Context, ProveError, Seed, SeedChainStatement,
    private_seed_chain::{SegmentKind, segment_block},
};
use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::KoalaBear;
use p3_uni_stark::{prove, verify};

/// Builds the trace of the seed chain of `seed`, and the public values it leads to.
///
/// This lays out the two padded SHA-512 blocks and the scalar multiplication, but does
/// not run the prover.
pub(crate) fn build_seed_chain_trace(seed: Seed) -> MessageAirBundle {
    Sha512Circuit::build_private_seed_chain_air_bundle(&PrivateSeedChainBlocks {
        commit: segment_block(SegmentKind::Commit, seed),
        expand: segment_block(SegmentKind::Expand, seed),
    })
}

/// Proves the seed chain of `seed`, bound to `context`, under [`ProofSettings::active`].
///
/// Returns the encoded proof.
pub(crate) fn prove_seed_chain(seed: Seed, context: Context) -> Result<Vec<u8>, ProveError> {
    prove_seed_chain_with_settings(seed, context, ProofSettings::active())
}

/// Proves the seed chain of `seed`, bound to `context`, under `settings`.
///
/// Fails if the Plonky3 prover fails or the proof cannot be encoded.
///
/// # Panics
///
/// If `settings` are below the minimum the verifier accepts: no proof made under them
/// would verify.
pub(crate) fn prove_seed_chain_with_settings(
    seed: Seed,
    context: Context,
    settings: ProofSettings,
) -> Result<Vec<u8>, ProveError> {
    assert!(
        meets_minimum_verifier_policy(settings),
        "proof settings are below the minimum verifier policy"
    );
    let trace = build_seed_chain_trace(seed);
    let config = setup_config(settings, Blinding::Fresh, &context);
    let proof = prove(
        &config,
        &SeedChainAir::seed_chain(),
        trace.main,
        &trace.final_public_values,
    )
    .map_err(|e| ProveError::Prover(e.to_string()))?;
    serialize_seed_chain_proof(&proof).map_err(|e| ProveError::Encoding(e.to_string()))
}

/// Verifies an encoded proof against `statement` under [`ProofSettings::active`].
pub(crate) fn verify_seed_chain(proof: &[u8], statement: &SeedChainStatement) -> bool {
    verify_seed_chain_with_settings(proof, statement, ProofSettings::active())
}

/// Verifies an encoded proof against `statement` under `settings`.
///
/// Returns `false` if `settings` are below the minimum verifier policy, if the proof does
/// not decode, or if the Plonky3 verifier rejects it.  A proof made under other settings
/// or for another context is rejected, because both shape the transcript.
///
/// The verifier needs no key: the AIR, including its periodic columns, is fixed by the
/// protocol and rebuilt locally.
pub(crate) fn verify_seed_chain_with_settings(
    proof: &[u8],
    statement: &SeedChainStatement,
    settings: ProofSettings,
) -> bool {
    if !meets_minimum_verifier_policy(settings) {
        return false;
    }
    let Ok(proof) = deserialize_seed_chain_proof(proof) else {
        return false;
    };
    let config = setup_config(settings, Blinding::Public, &statement.context);

    verify(
        &config,
        &SeedChainAir::seed_chain(),
        &proof,
        &public_values_from_statement(statement),
    )
    .is_ok()
}

/// The public values of the AIR that `statement` stands for.
pub(crate) fn public_values_from_statement(
    statement: &SeedChainStatement,
) -> [KoalaBear; PUBLIC_VALUE_COUNT] {
    // The proof exposes the pre-feed-forward SHA-512 round state at row 80, while the
    // public statement exposes the post-feed-forward digest. Reconstruct the former by
    // subtracting the standard initial chaining value word-by-word modulo 2^64.
    let mut state = [0_u64; 8];
    for (i, chunk) in statement
        .commit_of_seed
        .as_chunks::<8>()
        .0
        .iter()
        .enumerate()
    {
        state[i] = u64::from_be_bytes(*chunk).wrapping_sub(INITIAL_STATE[i]);
    }

    let mut values = [KoalaBear::ZERO; PUBLIC_VALUE_COUNT];
    let (commit_values, key_values) = values.split_at_mut(DIGEST_LIMBS);
    commit_values.copy_from_slice(&state_public_values(state));
    key_values.copy_from_slice(&public_key_values(&statement.public_key));
    values
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::statement_from_seed;
    use p3_field::PrimeField32;
    use p3_uni_stark::StarkGenericConfig;

    const SEED: Seed = [7_u8; 32];
    const CONTEXT: Context = [3_u8; 32];

    fn statement() -> SeedChainStatement {
        statement_from_seed(SEED, CONTEXT)
    }

    #[test]
    fn proof_round_trip_verifies() {
        let proof = prove_seed_chain(SEED, CONTEXT).unwrap();

        assert!(verify_seed_chain(&proof, &statement()));
    }

    #[test]
    #[ignore = "proving under the default settings needs about 6 GB; run with --ignored"]
    fn default_settings_round_trip() {
        let settings = ProofSettings::default();
        let proof = prove_seed_chain_with_settings(SEED, CONTEXT, settings).unwrap();

        assert!(verify_seed_chain_with_settings(
            &proof,
            &statement(),
            settings
        ));
    }

    #[test]
    fn config_is_zero_knowledge() {
        let config = setup_config(ProofSettings::default(), Blinding::Fresh, &CONTEXT);

        assert_eq!(config.is_zk(), 1);
    }

    #[test]
    fn proofs_of_the_same_seed_are_randomized() {
        let first = prove_seed_chain(SEED, CONTEXT).unwrap();
        let second = prove_seed_chain(SEED, CONTEXT).unwrap();

        assert_ne!(first, second);
        assert!(verify_seed_chain(&first, &statement()));
        assert!(verify_seed_chain(&second, &statement()));
    }

    #[test]
    fn rejects_tampered_and_malformed_proofs() {
        let proof = prove_seed_chain(SEED, CONTEXT).unwrap();

        let mut tampered = proof.clone();
        tampered[0] ^= 1;
        assert!(!verify_seed_chain(&tampered, &statement()));

        let mut extended = proof.clone();
        extended.push(0);
        assert!(!verify_seed_chain(&extended, &statement()));

        assert!(!verify_seed_chain(&proof[..proof.len() - 1], &statement()));
        assert!(!verify_seed_chain(&[], &statement()));
    }

    #[test]
    fn rejects_proof_made_under_other_settings() {
        let proof = prove_seed_chain(SEED, CONTEXT).unwrap();
        let mut settings = ProofSettings::active();
        settings.num_queries += 1;
        assert!(!verify_seed_chain_with_settings(
            &proof,
            &statement(),
            settings
        ));

        let mut settings = ProofSettings::active();
        settings.rng_seed += 1;
        assert!(!verify_seed_chain_with_settings(
            &proof,
            &statement(),
            settings
        ));
    }

    #[test]
    fn rejects_wrong_context() {
        let proof = prove_seed_chain(SEED, CONTEXT).unwrap();

        for byte in [0, 31] {
            let mut wrong = statement();
            wrong.context[byte] ^= 1;
            assert!(!verify_seed_chain(&proof, &wrong));
        }
    }

    #[test]
    fn rejects_wrong_commitment() {
        let proof = prove_seed_chain(SEED, CONTEXT).unwrap();
        let mut wrong = statement();
        wrong.commit_of_seed[0] ^= 1;

        assert!(!verify_seed_chain(&proof, &wrong));
    }

    #[test]
    fn rejects_wrong_public_key() {
        let proof = prove_seed_chain(SEED, CONTEXT).unwrap();

        // Any other y, and the other parity of x.
        for (byte, flip) in [(0, 1), (31, 0x80)] {
            let mut wrong = statement();
            wrong.public_key[byte] ^= flip;
            assert!(!verify_seed_chain(&proof, &wrong));
        }
    }

    #[test]
    fn rejects_digest_shifted_by_field_modulus() {
        let proof = prove_seed_chain(SEED, CONTEXT).unwrap();
        let modulus = u64::from(KoalaBear::ORDER_U32);

        // A word that moves by the field modulus keeps its residue, so only a limb-wise
        // binding of the digest tells the two statements apart.
        for word in 0..8 {
            let mut shifted = statement();
            let bytes = &mut shifted.commit_of_seed[word * 8..(word + 1) * 8];
            let value = u64::from_be_bytes((&*bytes).try_into().unwrap());
            bytes.copy_from_slice(&value.wrapping_add(modulus).to_be_bytes());

            assert!(!verify_seed_chain(&proof, &shifted));
        }
    }

    #[test]
    fn statement_public_values_match_the_trace() {
        assert_eq!(
            public_values_from_statement(&statement()),
            build_seed_chain_trace(SEED).final_public_values
        );
    }
}
