use super::{
    INITIAL_STATE, Sha512Circuit, Sha512ProofSettings, Sha512SegmentChainProof,
    air::{
        MessageAirBundle, PUBLIC_VALUE_COUNT, PrivateSeedChainBlocks, Sha512RoundAir,
        state_public_values,
    },
    deserialize_segment_chain_proof,
    proof_api::{
        Blinding, meets_minimum_verifier_policy, setup_config, validate_settings_for_proving,
    },
    serialize_segment_chain_proof,
};
use crate::{
    Seed, derive_secret_key_material,
    private_seed_chain::{PrivateSeedChainWitness, SegmentKind, segment_block},
};
use p3_field::PrimeCharacteristicRing;
use p3_uni_stark::{prove, verify};

pub(crate) use crate::private_seed_chain::PrivateSeedChainPublic;

/// All data needed to run the Plonky3 prover for one seed chain.
///
/// `air_bundle` is always present.  `public` and `blocks` are only available
/// in test builds, where they are used to check AIR trace correctness.
pub(crate) struct PrivateSeedChainBundle {
    #[cfg(test)]
    pub(crate) public: PrivateSeedChainPublic,
    #[cfg(test)]
    pub(crate) blocks: PrivateSeedChainBlocks,
    pub(crate) air_bundle: MessageAirBundle,
}

/// A serialized Plonky3 STARK proof for the private seed chain, ready for transport.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SealedPrivateSeedChainProof {
    pub(crate) sealed_proof: Vec<u8>,
}

/// Constructs the [`PrivateSeedChainBundle`] (AIR traces + public values) for `seed`.
///
/// This builds the witness, the three padded SHA-512 blocks, and the full
/// Plonky3 trace matrix, but does **not** run the prover.
/// Call [`prove_private_seed_chain`] to also produce the STARK proof.
pub(crate) fn build_private_seed_chain_bundle(seed: Seed) -> PrivateSeedChainBundle {
    let witness = witness_from_seed(seed);
    let blocks = blocks_from_witness(witness);
    let air_bundle = Sha512Circuit::build_private_seed_chain_air_bundle(&blocks);

    PrivateSeedChainBundle {
        #[cfg(test)]
        public: crate::private_seed_chain::public_from_witness(witness),
        #[cfg(test)]
        blocks,
        air_bundle,
    }
}

/// Proves the private seed chain for `seed` using [`Sha512ProofSettings::active`].
///
/// Returns a [`SealedPrivateSeedChainProof`] on success, or a string error if
/// the prover fails or the settings fail policy validation.
pub(crate) fn prove_private_seed_chain(seed: Seed) -> Result<SealedPrivateSeedChainProof, String> {
    prove_private_seed_chain_with_settings(seed, Sha512ProofSettings::active())
}

/// Proves the private seed chain for `seed` with explicit `settings`.
///
/// Validates that `settings` meet the minimum verifier policy before running
/// the prover.  Returns an error if validation fails or if the Plonky3 prover
/// encounters an internal error.
///
/// The resulting [`SealedPrivateSeedChainProof`] contains only the Plonky3
/// proof bytes and the settings.
pub(crate) fn prove_private_seed_chain_with_settings(
    seed: Seed,
    settings: Sha512ProofSettings,
) -> Result<SealedPrivateSeedChainProof, String> {
    let bundle = build_private_seed_chain_bundle(seed);
    validate_settings_for_proving(settings)?;
    let config = setup_config(settings, Blinding::Fresh);
    let proof = prove(
        &config,
        &Sha512RoundAir::seed_chain(),
        bundle.air_bundle.main,
        &bundle.air_bundle.final_public_values,
    )
    .map_err(|e| e.to_string())?;
    let sealed_proof = serialize_segment_chain_proof(&Sha512SegmentChainProof { proof, settings })?;
    Ok(SealedPrivateSeedChainProof { sealed_proof })
}

/// Verifies a sealed seed-chain proof against `public` using [`Sha512ProofSettings::active`].
///
/// Returns `true` if and only if:
/// - the proof deserializes successfully,
/// - the proof was produced with [`Sha512ProofSettings::active`], and
/// - the Plonky3 STARK proof is valid for the given public values.
pub(crate) fn verify_private_seed_chain_statement(
    bundle: &SealedPrivateSeedChainProof,
    public: PrivateSeedChainPublic,
) -> bool {
    verify_private_seed_chain_statement_with_settings(bundle, public, Sha512ProofSettings::active())
}

/// Verifies a sealed seed-chain proof against `public` with explicit `settings`.
///
/// Fails fast (returns `false`) if:
/// - `settings` do not meet the minimum verifier policy,
/// - the proof was produced with different settings than supplied here, or
/// - the Plonky3 verifier rejects the proof.
///
/// The verifier needs no key: the AIR, including its periodic columns, is fixed by the
/// protocol and rebuilt locally.
pub(crate) fn verify_private_seed_chain_statement_with_settings(
    bundle: &SealedPrivateSeedChainProof,
    public: PrivateSeedChainPublic,
    settings: Sha512ProofSettings,
) -> bool {
    if !meets_minimum_verifier_policy(settings) {
        return false;
    }
    let Ok(proof) = deserialize_segment_chain_proof(&bundle.sealed_proof) else {
        return false;
    };
    if proof.settings != settings {
        return false;
    }

    let config = setup_config(settings, Blinding::Public);

    verify(
        &config,
        &Sha512RoundAir::seed_chain(),
        &proof.proof,
        &public_values_from_statement(public),
    )
    .is_ok()
}

fn witness_from_seed(seed: Seed) -> PrivateSeedChainWitness {
    PrivateSeedChainWitness {
        seed,
        sk_seed: derive_secret_key_material(seed).sk_seed,
    }
}

pub(crate) fn public_values_from_statement(
    public: PrivateSeedChainPublic,
) -> [p3_koala_bear::KoalaBear; PUBLIC_VALUE_COUNT] {
    let mut values = [p3_koala_bear::KoalaBear::ZERO; PUBLIC_VALUE_COUNT];
    let (commit_values, hash_values) = values.split_at_mut(PUBLIC_VALUE_COUNT / 2);
    for (digest, digest_values) in [
        (public.commit_of_seed, commit_values),
        (public.hash_of_sk, hash_values),
    ] {
        // The proof exposes the pre-feed-forward SHA-512 round state at row 80, while the
        // public statement exposes the post-feed-forward digest. Reconstruct the former by
        // subtracting the standard initial chaining value word-by-word modulo 2^64.
        let mut state = [0_u64; 8];
        for (i, chunk) in digest.as_chunks::<8>().0.iter().enumerate() {
            state[i] = u64::from_be_bytes(*chunk).wrapping_sub(INITIAL_STATE[i]);
        }
        digest_values.copy_from_slice(&state_public_values(state));
    }
    values
}

fn blocks_from_witness(witness: PrivateSeedChainWitness) -> PrivateSeedChainBlocks {
    PrivateSeedChainBlocks {
        commit: segment_block(SegmentKind::Commit, witness.seed),
        derive: segment_block(SegmentKind::Derive, witness.seed),
        hash_sk: segment_block(SegmentKind::HashSk, witness.sk_seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha512::air::{PRIVATE_SEED_LIMB_BASE_FOR_TESTS, PRIVATE_SK_LIMB_BASE_FOR_TESTS};
    use p3_field::PrimeField32;
    use p3_matrix::Matrix;
    use p3_uni_stark::StarkGenericConfig;

    fn sample_seed() -> Seed {
        [7_u8; 32]
    }

    #[test]
    fn sealed_proof_round_trip_verifies() {
        let bundle = build_private_seed_chain_bundle(sample_seed());
        let sealed = prove_private_seed_chain(sample_seed()).unwrap();

        assert!(verify_private_seed_chain_statement(&sealed, bundle.public));
    }

    #[test]
    #[ignore = "proving under the default settings needs about 5 GB; run with --ignored"]
    fn default_settings_round_trip() {
        let settings = Sha512ProofSettings::default();
        let public = build_private_seed_chain_bundle(sample_seed()).public;
        let sealed = prove_private_seed_chain_with_settings(sample_seed(), settings).unwrap();

        assert!(verify_private_seed_chain_statement_with_settings(
            &sealed, public, settings
        ));
    }

    #[test]
    fn config_is_zero_knowledge() {
        let config = setup_config(Sha512ProofSettings::default(), Blinding::Fresh);

        assert_eq!(config.is_zk(), 1);
    }

    #[test]
    fn proofs_of_the_same_seed_are_randomized() {
        let public = build_private_seed_chain_bundle(sample_seed()).public;
        let first = prove_private_seed_chain(sample_seed()).unwrap();
        let second = prove_private_seed_chain(sample_seed()).unwrap();

        assert_ne!(first.sealed_proof, second.sealed_proof);
        assert!(verify_private_seed_chain_statement(&first, public));
        assert!(verify_private_seed_chain_statement(&second, public));
    }

    #[test]
    fn sealed_proof_rejects_tampered_bytes() {
        let mut sealed = prove_private_seed_chain(sample_seed()).unwrap();
        sealed.sealed_proof[0] ^= 1;

        let public = build_private_seed_chain_bundle(sample_seed()).public;
        assert!(!verify_private_seed_chain_statement(&sealed, public));
    }

    #[test]
    fn statement_verifier_accepts_valid_public_statement() {
        let bundle = build_private_seed_chain_bundle(sample_seed());
        let sealed = prove_private_seed_chain(sample_seed()).unwrap();

        assert!(verify_private_seed_chain_statement(&sealed, bundle.public));
    }

    #[test]
    fn statement_verifier_rejects_wrong_commitment() {
        let mut public = build_private_seed_chain_bundle(sample_seed()).public;
        let sealed = prove_private_seed_chain(sample_seed()).unwrap();
        public.commit_of_seed[0] ^= 1;

        assert!(!verify_private_seed_chain_statement(&sealed, public));
    }

    #[test]
    fn statement_verifier_rejects_wrong_hash_of_sk() {
        let mut public = build_private_seed_chain_bundle(sample_seed()).public;
        let sealed = prove_private_seed_chain(sample_seed()).unwrap();
        public.hash_of_sk[0] ^= 1;

        assert!(!verify_private_seed_chain_statement(&sealed, public));
    }

    #[test]
    fn statement_verifier_rejects_digest_shifted_by_field_modulus() {
        let public = build_private_seed_chain_bundle(sample_seed()).public;
        let sealed = prove_private_seed_chain(sample_seed()).unwrap();
        let modulus = u64::from(p3_koala_bear::KoalaBear::ORDER_U32);

        // A word that moves by the field modulus keeps its residue, so only a limb-wise
        // binding of the digest tells the two statements apart.
        for word in 0..8 {
            let mut shifted = public;
            let bytes = &mut shifted.commit_of_seed[word * 8..(word + 1) * 8];
            let value = u64::from_be_bytes((&*bytes).try_into().unwrap());
            bytes.copy_from_slice(&value.wrapping_add(modulus).to_be_bytes());

            assert!(!verify_private_seed_chain_statement(&sealed, shifted));
        }
    }

    #[test]
    fn air_bundle_final_digest_matches_public_hash() {
        let bundle = build_private_seed_chain_bundle(sample_seed());
        let trace = Sha512Circuit::compress_block(&INITIAL_STATE, &bundle.blocks.hash_sk);
        let mut digest = [0_u8; 64];
        for (i, chunk) in digest.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            *chunk = INITIAL_STATE[i]
                .wrapping_add(trace.round_states[80][i])
                .to_be_bytes();
        }

        assert_eq!(digest, bundle.public.hash_of_sk);
    }

    #[test]
    fn main_trace_carries_private_seed_and_sk_words() {
        let bundle = build_private_seed_chain_bundle(sample_seed());
        let main = &bundle.air_bundle.main;
        let row = main.row_slice(0).unwrap();

        let seed = sample_seed();
        for (word_idx, bytes) in seed.as_chunks::<8>().0.iter().enumerate() {
            let expected_seed = u64::from_be_bytes(*bytes);
            let expected_sk = u64::from_be_bytes(
                bundle.blocks.hash_sk[32 + word_idx * 8..40 + word_idx * 8]
                    .try_into()
                    .unwrap(),
            );
            let mut actual_seed = 0_u64;
            let mut actual_sk = 0_u64;
            for limb in 0..4 {
                actual_seed |= u64::from(
                    row[PRIVATE_SEED_LIMB_BASE_FOR_TESTS + word_idx * 4 + limb].as_canonical_u32(),
                ) << (16 * limb);
                actual_sk |= u64::from(
                    row[PRIVATE_SK_LIMB_BASE_FOR_TESTS + word_idx * 4 + limb].as_canonical_u32(),
                ) << (16 * limb);
            }
            assert_eq!(actual_seed, expected_seed);
            assert_eq!(actual_sk, expected_sk);
        }
    }

    #[test]
    fn statement_public_values_match_air_bundle() {
        let bundle = build_private_seed_chain_bundle(sample_seed());

        assert_eq!(
            public_values_from_statement(bundle.public),
            bundle.air_bundle.final_public_values
        );
    }
}
