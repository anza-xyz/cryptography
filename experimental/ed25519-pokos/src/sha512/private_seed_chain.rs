use super::{
    INITIAL_STATE, Sha512Circuit, Sha512ProofSettings, Sha512SegmentChainProof, Sha512StarkConfig,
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
use p3_air::BaseAir;
use p3_field::PrimeCharacteristicRing;
use p3_symmetric::MerkleCap;
use p3_uni_stark::{
    PreprocessedProverData, PreprocessedVerifierKey, prove_with_preprocessed, setup_preprocessed,
    verify_with_preprocessed,
};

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
/// main + preprocessed Plonky3 trace matrices, but does **not** run the prover.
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
/// proof bytes and the settings.  The preprocessed commitment is embedded
/// inside the Plonky3 proof structure and is validated implicitly during
/// verification: the verifier takes the expected VK from `expected_preprocessed_vk`
/// and passes it to `verify_with_preprocessed`.
pub(crate) fn prove_private_seed_chain_with_settings(
    seed: Seed,
    settings: Sha512ProofSettings,
) -> Result<SealedPrivateSeedChainProof, String> {
    let bundle = build_private_seed_chain_bundle(seed);
    validate_settings_for_proving(settings)?;
    let air = Sha512RoundAir::new(bundle.air_bundle.preprocessed.clone());
    let (preprocessed_prover_data, _) =
        setup_public_preprocessed(settings, &air, bundle.air_bundle.degree_bits)?;
    let config = setup_config(settings, Blinding::Fresh);
    let proof = prove_with_preprocessed(
        &config,
        &air,
        bundle.air_bundle.main,
        &bundle.air_bundle.final_public_values,
        Some(&preprocessed_prover_data),
    )
    .map_err(|e| e.to_string())?;
    let sealed_proof = serialize_segment_chain_proof(&Sha512SegmentChainProof { proof, settings })?;
    Ok(SealedPrivateSeedChainProof { sealed_proof })
}

/// Verifies a sealed seed-chain proof against `public` using [`Sha512ProofSettings::active`].
///
/// Returns `true` if and only if:
/// - the proof deserializes successfully,
/// - the proof was produced with [`Sha512ProofSettings::active`],
/// - the verifier's expected preprocessed VK (pinned, or rebuilt from
///   zero-payload template blocks) matches the commitment in the proof, and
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
/// The preprocessed commitment check is performed inside Plonky3: the verifier
/// takes the expected VK from `expected_preprocessed_vk` (the pinned root for the
/// default settings, otherwise a commitment to `verifier_template_blocks()`) and passes it to
/// `verify_with_preprocessed`, which enforces that the prover's committed
/// preprocessed trace matches.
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

    let air_bundle =
        Sha512Circuit::build_private_seed_chain_air_bundle(&verifier_template_blocks());
    let air = Sha512RoundAir::new(air_bundle.preprocessed.clone());
    let Ok(expected_vk) = expected_preprocessed_vk(settings, &air, air_bundle.degree_bits) else {
        return false;
    };
    let config = setup_config(settings, Blinding::Public);

    let public_values = public_values_from_statement(public);
    verify_with_preprocessed(
        &config,
        &air,
        &proof.proof,
        &public_values,
        Some(&expected_vk),
    )
    .is_ok()
}

/// Merkle root of the preprocessed trace committed under the default [`Sha512ProofSettings`].
///
/// Committing it takes gigabytes at the default blowup, so the verifier uses this pinned value
/// instead.  `pinned_preprocessed_root_matches_commitment` recomputes it; run it whenever
/// `pinned_root_inputs_are_unchanged` fails, or after a change to the commitment scheme.
const DEFAULT_PREPROCESSED_ROOT: [u8; 32] = [
    0xa7, 0x4d, 0xbb, 0x4e, 0x0f, 0x88, 0xfc, 0x44, 0xc2, 0x73, 0x4d, 0x62, 0x8a, 0xf3, 0x00, 0x1e,
    0x90, 0x53, 0x27, 0x47, 0x8c, 0xae, 0x0a, 0x24, 0x90, 0xb6, 0xec, 0xca, 0xde, 0x9b, 0x1f, 0xdd,
];

/// The verifying key for the public preprocessed trace of `air` under `settings`.
fn expected_preprocessed_vk(
    settings: Sha512ProofSettings,
    air: &Sha512RoundAir,
    degree_bits: usize,
) -> Result<PreprocessedVerifierKey<Sha512StarkConfig>, String> {
    if settings != Sha512ProofSettings::default() {
        return setup_public_preprocessed(settings, air, degree_bits).map(|(_, vk)| vk);
    }
    Ok(PreprocessedVerifierKey {
        width: air.preprocessed_width(),
        // Zero-knowledge mode commits the trace over a domain twice its height.
        degree_bits: degree_bits + 1,
        commitment: MerkleCap::new(vec![DEFAULT_PREPROCESSED_ROOT]),
    })
}

/// Commits the public preprocessed trace of `air`.
///
/// The commitment is salted like every other, but with [`Blinding::Public`]: the trace holds
/// nothing secret, and the prover and the verifier must arrive at the same commitment.
fn setup_public_preprocessed(
    settings: Sha512ProofSettings,
    air: &Sha512RoundAir,
    degree_bits: usize,
) -> Result<
    (
        PreprocessedProverData<Sha512StarkConfig>,
        PreprocessedVerifierKey<Sha512StarkConfig>,
    ),
    String,
> {
    let config = setup_config(settings, Blinding::Public);
    setup_preprocessed::<Sha512StarkConfig, _>(&config, air, degree_bits)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "failed to setup preprocessed data for private seed-chain proof".to_string())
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

pub(super) fn verifier_template_blocks() -> PrivateSeedChainBlocks {
    let zero = [0_u8; 32];
    PrivateSeedChainBlocks {
        commit: segment_block(SegmentKind::Commit, zero),
        derive: segment_block(SegmentKind::Derive, zero),
        hash_sk: segment_block(SegmentKind::HashSk, zero),
    }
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
    use crate::sha512::air::{
        PREP_COMMIT_FINAL_SELECTOR_COL_FOR_TESTS, PREP_DERIVE_FINAL_SELECTOR_COL_FOR_TESTS,
        PREP_FIXED_INIT_W_SELECTOR_COL_FOR_TESTS, PREP_HASH_FINAL_SELECTOR_COL_FOR_TESTS,
        PREP_PAYLOAD_WORD_SELECTOR_COL_FOR_TESTS, PREP_SEGMENT_COMMIT_SELECTOR_COL_FOR_TESTS,
        PREP_SEGMENT_DERIVE_SELECTOR_COL_FOR_TESTS, PREP_SEGMENT_HASH_SELECTOR_COL_FOR_TESTS,
        PRIVATE_SEED_LIMB_BASE_FOR_TESTS, PRIVATE_SK_LIMB_BASE_FOR_TESTS,
    };
    use p3_field::PrimeCharacteristicRing;
    use p3_field::PrimeField32;
    use p3_matrix::Matrix;
    use p3_uni_stark::StarkGenericConfig;
    use sha2::Digest;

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
    #[ignore = "proving under the default settings needs about 11 GB; run with --ignored"]
    fn default_settings_round_trip() {
        let settings = Sha512ProofSettings::default();
        let public = build_private_seed_chain_bundle(sample_seed()).public;
        let sealed = prove_private_seed_chain_with_settings(sample_seed(), settings).unwrap();

        assert!(verify_private_seed_chain_statement_with_settings(
            &sealed, public, settings
        ));
    }

    #[test]
    #[ignore = "committing under the default settings needs about 5 GB; run with --ignored"]
    fn pinned_preprocessed_root_matches_commitment() {
        let settings = Sha512ProofSettings::default();
        let bundle =
            Sha512Circuit::build_private_seed_chain_air_bundle(&verifier_template_blocks());
        let air = Sha512RoundAir::new(bundle.preprocessed);
        let (_, computed) = setup_public_preprocessed(settings, &air, bundle.degree_bits).unwrap();
        let pinned = expected_preprocessed_vk(settings, &air, bundle.degree_bits).unwrap();

        assert_eq!(computed.width, pinned.width);
        assert_eq!(computed.degree_bits, pinned.degree_bits);
        assert_eq!(
            computed.commitment,
            pinned.commitment,
            "update DEFAULT_PREPROCESSED_ROOT to {:?}",
            computed.commitment.roots()
        );
    }

    /// SHA-512 prefix of the inputs `DEFAULT_PREPROCESSED_ROOT` was computed from.
    const PINNED_ROOT_INPUTS_DIGEST: [u8; 16] = [
        0x85, 0x46, 0x54, 0xa8, 0xa0, 0x09, 0x77, 0x64, 0x5d, 0x88, 0x15, 0x1b, 0x9c, 0x97, 0xcf,
        0x50,
    ];

    #[test]
    fn pinned_root_inputs_are_unchanged() {
        let preprocessed =
            Sha512Circuit::build_private_seed_chain_air_bundle(&verifier_template_blocks())
                .preprocessed;
        let mut hasher = sha2::Sha512::new();
        for value in &preprocessed.values {
            hasher.update(value.as_canonical_u32().to_le_bytes());
        }
        hasher.update(bincode::serialize(&Sha512ProofSettings::default()).unwrap());
        let digest = hasher.finalize();

        assert_eq!(
            digest[..16],
            PINNED_ROOT_INPUTS_DIGEST,
            "the AIR or the default settings changed: run \
             pinned_preprocessed_root_matches_commitment and update both pinned values \
             (new digest prefix {:02x?})",
            &digest[..16]
        );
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
    fn prover_and_verifier_preprocessed_commitments_match() {
        let bundle = build_private_seed_chain_bundle(sample_seed());
        let settings = Sha512ProofSettings::default();
        let prover_air = Sha512RoundAir::new(bundle.air_bundle.preprocessed.clone());
        let (_, prover_vk) =
            setup_public_preprocessed(settings, &prover_air, bundle.air_bundle.degree_bits)
                .unwrap();

        let verifier_bundle =
            Sha512Circuit::build_private_seed_chain_air_bundle(&verifier_template_blocks());
        let verifier_air = Sha512RoundAir::new(verifier_bundle.preprocessed);
        let (_, verifier_vk) =
            setup_public_preprocessed(settings, &verifier_air, verifier_bundle.degree_bits)
                .unwrap();

        assert_eq!(prover_vk.commitment, verifier_vk.commitment);
    }

    #[test]
    fn air_bundle_marks_seed_chain_roles() {
        let bundle = build_private_seed_chain_bundle(sample_seed());
        let prep = &bundle.air_bundle.preprocessed;

        let row = |r: usize| prep.row_slice(r).unwrap();
        let commit_row0 = row(0);
        let derive_row0 = row(128);
        let hash_row0 = row(256);

        assert_eq!(
            commit_row0[PREP_SEGMENT_COMMIT_SELECTOR_COL_FOR_TESTS],
            p3_koala_bear::KoalaBear::ONE
        );
        assert_eq!(
            derive_row0[PREP_SEGMENT_DERIVE_SELECTOR_COL_FOR_TESTS],
            p3_koala_bear::KoalaBear::ONE
        );
        assert_eq!(
            hash_row0[PREP_SEGMENT_HASH_SELECTOR_COL_FOR_TESTS],
            p3_koala_bear::KoalaBear::ONE
        );

        assert_eq!(
            row(80)[PREP_COMMIT_FINAL_SELECTOR_COL_FOR_TESTS],
            p3_koala_bear::KoalaBear::ONE
        );
        assert_eq!(
            row(208)[PREP_DERIVE_FINAL_SELECTOR_COL_FOR_TESTS],
            p3_koala_bear::KoalaBear::ONE
        );
        assert_eq!(
            row(336)[PREP_HASH_FINAL_SELECTOR_COL_FOR_TESTS],
            p3_koala_bear::KoalaBear::ONE
        );

        assert_eq!(
            row(4)[PREP_PAYLOAD_WORD_SELECTOR_COL_FOR_TESTS],
            p3_koala_bear::KoalaBear::ONE
        );
        assert_eq!(
            row(0)[PREP_FIXED_INIT_W_SELECTOR_COL_FOR_TESTS],
            p3_koala_bear::KoalaBear::ONE
        );
    }

    #[test]
    fn preprocessed_trace_hides_payload_w_words() {
        let bundle = build_private_seed_chain_bundle(sample_seed());
        let prep = &bundle.air_bundle.preprocessed;

        for absolute_row in [4_usize, 5, 6, 7, 132, 133, 134, 135, 260, 261, 262, 263] {
            let row = prep.row_slice(absolute_row).unwrap();
            for limb in 0..4 {
                assert_eq!(
                    row[crate::sha512::air::LIMB_BASE_FOR_TESTS
                        + crate::sha512::air::WORD_W_FOR_TESTS
                            * crate::sha512::air::LIMBS_PER_WORD_FOR_TESTS
                        + limb],
                    p3_koala_bear::KoalaBear::ZERO
                );
            }
        }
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
