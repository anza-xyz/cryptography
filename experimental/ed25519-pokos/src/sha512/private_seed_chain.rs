use super::{
    INITIAL_STATE, ProofSettings, SeedChainProof, Sha512Circuit,
    air::{
        DIGEST_LIMBS, MessageAirBundle, PUBLIC_VALUE_COUNT, PrivateSeedChainBlocks, SeedChainAir,
        public_key_values, state_public_values,
    },
    deserialize_seed_chain_proof,
    proof_api::{
        Blinding, meets_minimum_verifier_policy, setup_config, validate_settings_for_proving,
    },
    serialize_seed_chain_proof,
};
use crate::{
    Context, Seed,
    private_seed_chain::{SegmentKind, segment_block},
};
use p3_field::PrimeCharacteristicRing;
use p3_uni_stark::{prove, verify};

pub(crate) use crate::private_seed_chain::PrivateSeedChainPublic;

/// All data needed to run the Plonky3 prover for one seed chain.
///
/// `air_bundle` is always present.  `public` is only available in test builds,
/// where it is used to check AIR trace correctness.
pub(crate) struct PrivateSeedChainBundle {
    #[cfg(test)]
    pub(crate) public: PrivateSeedChainPublic,
    pub(crate) air_bundle: MessageAirBundle,
}

/// A serialized Plonky3 STARK proof for the private seed chain, ready for transport.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SealedPrivateSeedChainProof {
    pub(crate) sealed_proof: Vec<u8>,
}

/// Constructs the [`PrivateSeedChainBundle`] (AIR traces + public values) for `seed`.
///
/// This builds the two padded SHA-512 blocks and the full
/// Plonky3 trace matrix, scalar multiplication included, but does **not** run the prover.
/// Call [`prove_private_seed_chain`] to also produce the STARK proof.
pub(crate) fn build_private_seed_chain_bundle(
    seed: Seed,
    #[cfg_attr(not(test), allow(unused_variables))] context: Context,
) -> PrivateSeedChainBundle {
    let blocks = PrivateSeedChainBlocks {
        commit: segment_block(SegmentKind::Commit, seed),
        expand: segment_block(SegmentKind::Expand, seed),
    };
    let air_bundle = Sha512Circuit::build_private_seed_chain_air_bundle(&blocks);

    PrivateSeedChainBundle {
        #[cfg(test)]
        public: PrivateSeedChainPublic {
            commit_of_seed: crate::commit_of_seed(seed),
            public_key: crate::public_key(seed),
            context,
        },
        air_bundle,
    }
}

/// Proves the private seed chain for `seed`, bound to `context`, using
/// [`ProofSettings::active`].
///
/// Returns a [`SealedPrivateSeedChainProof`] on success, or a string error if
/// the prover fails or the settings fail policy validation.
pub(crate) fn prove_private_seed_chain(
    seed: Seed,
    context: Context,
) -> Result<SealedPrivateSeedChainProof, String> {
    prove_private_seed_chain_with_settings(seed, context, ProofSettings::active())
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
    context: Context,
    settings: ProofSettings,
) -> Result<SealedPrivateSeedChainProof, String> {
    let bundle = build_private_seed_chain_bundle(seed, context);
    validate_settings_for_proving(settings)?;
    let config = setup_config(settings, Blinding::Fresh, &context);
    let proof = prove(
        &config,
        &SeedChainAir::seed_chain(),
        bundle.air_bundle.main,
        &bundle.air_bundle.final_public_values,
    )
    .map_err(|e| e.to_string())?;
    let sealed_proof = serialize_seed_chain_proof(&SeedChainProof { proof, settings })?;
    Ok(SealedPrivateSeedChainProof { sealed_proof })
}

/// Verifies a sealed seed-chain proof against `public` using [`ProofSettings::active`].
///
/// Returns `true` if and only if:
/// - the proof deserializes successfully,
/// - the proof was produced with [`ProofSettings::active`], and
/// - the Plonky3 STARK proof is valid for the given public values.
pub(crate) fn verify_private_seed_chain_statement(
    bundle: &SealedPrivateSeedChainProof,
    public: PrivateSeedChainPublic,
) -> bool {
    verify_private_seed_chain_statement_with_settings(bundle, public, ProofSettings::active())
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
    settings: ProofSettings,
) -> bool {
    if !meets_minimum_verifier_policy(settings) {
        return false;
    }
    let Ok(proof) = deserialize_seed_chain_proof(&bundle.sealed_proof) else {
        return false;
    };
    if proof.settings != settings {
        return false;
    }

    let config = setup_config(settings, Blinding::Public, &public.context);

    verify(
        &config,
        &SeedChainAir::seed_chain(),
        &proof.proof,
        &public_values_from_statement(public),
    )
    .is_ok()
}

pub(crate) fn public_values_from_statement(
    public: PrivateSeedChainPublic,
) -> [p3_koala_bear::KoalaBear; PUBLIC_VALUE_COUNT] {
    // The proof exposes the pre-feed-forward SHA-512 round state at row 80, while the
    // public statement exposes the post-feed-forward digest. Reconstruct the former by
    // subtracting the standard initial chaining value word-by-word modulo 2^64.
    let mut state = [0_u64; 8];
    for (i, chunk) in public.commit_of_seed.as_chunks::<8>().0.iter().enumerate() {
        state[i] = u64::from_be_bytes(*chunk).wrapping_sub(INITIAL_STATE[i]);
    }

    let mut values = [p3_koala_bear::KoalaBear::ZERO; PUBLIC_VALUE_COUNT];
    let (commit_values, key_values) = values.split_at_mut(DIGEST_LIMBS);
    commit_values.copy_from_slice(&state_public_values(state));
    key_values.copy_from_slice(&public_key_values(&public.public_key));
    values
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_field::PrimeField32;
    use p3_uni_stark::StarkGenericConfig;

    fn sample_seed() -> Seed {
        [7_u8; 32]
    }

    const CONTEXT: Context = [3_u8; 32];

    #[test]
    fn statement_verifier_rejects_wrong_context() {
        let public = build_private_seed_chain_bundle(sample_seed(), CONTEXT).public;
        let sealed = prove_private_seed_chain(sample_seed(), CONTEXT).unwrap();

        for byte in [0, 31] {
            let mut wrong = public;
            wrong.context[byte] ^= 1;
            assert!(!verify_private_seed_chain_statement(&sealed, wrong));
        }
    }

    #[test]
    fn sealed_proof_round_trip_verifies() {
        let bundle = build_private_seed_chain_bundle(sample_seed(), CONTEXT);
        let sealed = prove_private_seed_chain(sample_seed(), CONTEXT).unwrap();

        assert!(verify_private_seed_chain_statement(&sealed, bundle.public));
    }

    #[test]
    #[ignore = "proving under the default settings needs about 6 GB; run with --ignored"]
    fn default_settings_round_trip() {
        let settings = ProofSettings::default();
        let public = build_private_seed_chain_bundle(sample_seed(), CONTEXT).public;
        let sealed =
            prove_private_seed_chain_with_settings(sample_seed(), CONTEXT, settings).unwrap();

        assert!(verify_private_seed_chain_statement_with_settings(
            &sealed, public, settings
        ));
    }

    #[test]
    fn config_is_zero_knowledge() {
        let config = setup_config(ProofSettings::default(), Blinding::Fresh, &CONTEXT);

        assert_eq!(config.is_zk(), 1);
    }

    #[test]
    fn proofs_of_the_same_seed_are_randomized() {
        let public = build_private_seed_chain_bundle(sample_seed(), CONTEXT).public;
        let first = prove_private_seed_chain(sample_seed(), CONTEXT).unwrap();
        let second = prove_private_seed_chain(sample_seed(), CONTEXT).unwrap();

        assert_ne!(first.sealed_proof, second.sealed_proof);
        assert!(verify_private_seed_chain_statement(&first, public));
        assert!(verify_private_seed_chain_statement(&second, public));
    }

    #[test]
    fn sealed_proof_rejects_tampered_bytes() {
        let mut sealed = prove_private_seed_chain(sample_seed(), CONTEXT).unwrap();
        sealed.sealed_proof[0] ^= 1;

        let public = build_private_seed_chain_bundle(sample_seed(), CONTEXT).public;
        assert!(!verify_private_seed_chain_statement(&sealed, public));
    }

    #[test]
    fn statement_verifier_accepts_valid_public_statement() {
        let bundle = build_private_seed_chain_bundle(sample_seed(), CONTEXT);
        let sealed = prove_private_seed_chain(sample_seed(), CONTEXT).unwrap();

        assert!(verify_private_seed_chain_statement(&sealed, bundle.public));
    }

    #[test]
    fn statement_verifier_rejects_wrong_commitment() {
        let mut public = build_private_seed_chain_bundle(sample_seed(), CONTEXT).public;
        let sealed = prove_private_seed_chain(sample_seed(), CONTEXT).unwrap();
        public.commit_of_seed[0] ^= 1;

        assert!(!verify_private_seed_chain_statement(&sealed, public));
    }

    #[test]
    fn statement_verifier_rejects_wrong_public_key() {
        let public = build_private_seed_chain_bundle(sample_seed(), CONTEXT).public;
        let sealed = prove_private_seed_chain(sample_seed(), CONTEXT).unwrap();

        // Any other y, the other parity of x, and the same y left unreduced.
        for (byte, flip) in [(0, 1), (31, 0x80)] {
            let mut wrong = public;
            wrong.public_key[byte] ^= flip;
            assert!(!verify_private_seed_chain_statement(&sealed, wrong));
        }
    }

    #[test]
    fn statement_verifier_rejects_digest_shifted_by_field_modulus() {
        let public = build_private_seed_chain_bundle(sample_seed(), CONTEXT).public;
        let sealed = prove_private_seed_chain(sample_seed(), CONTEXT).unwrap();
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
    fn statement_public_values_match_air_bundle() {
        let bundle = build_private_seed_chain_bundle(sample_seed(), CONTEXT);

        assert_eq!(
            public_values_from_statement(bundle.public),
            bundle.air_bundle.final_public_values
        );
    }
}
