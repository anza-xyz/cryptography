//! Plonky3's security estimate for the seed-chain proof, checked against the default settings.

use p3_field::PrimeCharacteristicRing;
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_uni_stark::{AirLayout, ConjecturedSecurity, OpeningShape, StarkSecurityParams};

use super::{NUM_RANDOM_CODEWORDS, Sha512ProofSettings, Val, fri_parameters};
use crate::private_seed_chain::ACTIVE_AIR_TRACE_ROWS;
use crate::sha512::air::Sha512RoundAir;

/// log2 of the challenge field's size: four KoalaBear coordinates.
const CHALLENGE_FIELD_BITS: usize = 124;
/// Collision resistance of Keccak-256, the Merkle hash.
const HASH_COLLISION_BITS: usize = 128;
/// The conjectured security level the default settings must reach.
const TARGET_CONJECTURED_BITS: usize = 100;

/// Conjectured security, in bits, of a seed-chain proof made with `settings`.
fn conjectured_security_bits(settings: Sha512ProofSettings) -> usize {
    let degree_bits = ACTIVE_AIR_TRACE_ROWS.trailing_zeros() as usize;
    let air = Sha512RoundAir::seed_chain();
    let fri = fri_parameters(settings, ());
    let params = StarkSecurityParams::from_air::<Val, super::Challenge, _>(
        fri.security_regime(),
        &air,
        AirLayout::from_air::<Val>(&air),
        TwoAdicMultiplicativeCoset::new(Val::ONE, degree_bits).unwrap(),
        CHALLENGE_FIELD_BITS,
        HASH_COLLISION_BITS,
        // The AIR reads the current and the next row.
        2,
        OpeningShape::hiding(NUM_RANDOM_CODEWORDS),
        fri.grinding_sites(),
    );
    ConjecturedSecurity::compute_from_params(&params, degree_bits).security_bits
}

#[test]
fn default_settings_reach_target_security() {
    let bits = conjectured_security_bits(Sha512ProofSettings::default());

    assert!(
        bits >= TARGET_CONJECTURED_BITS,
        "default settings give {bits} conjectured bits, below {TARGET_CONJECTURED_BITS}"
    );
}

#[test]
fn default_settings_have_no_query_to_spare() {
    let mut settings = Sha512ProofSettings::default();
    settings.num_queries -= 1;

    assert!(conjectured_security_bits(settings) < TARGET_CONJECTURED_BITS);
}
