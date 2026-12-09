//! Plonky3 AIR definition for the SHA-512 compression circuit.
//!
//! This module stitches together the column layout ([`columns`]), constraint logic
//! ([`constraints`]), and trace-building utilities ([`trace_builder`]) into a single
//! [`Sha512RoundAir`] that Plonky3 can prove and verify.
//!
//! ## Trace layout (`SEGMENT_ROWS` rows per segment × `AIR_WIDTH` columns)
//!
//! | Row of a segment | Role |
//! |------------------|------|
//! | 0 – 79           | One SHA-512 compression round per row |
//! | 80               | Post-round-80 working state (before feed-forward); public values are bound here |
//!
//! The three segments follow one another without gaps; the rest of the power-of-two trace
//! is padding, where no selector is set and nothing is computed.
//!
//! ## Soundness of the additions
//!
//! Words are added limb by limb with explicit carries.  Each such constraint has the form
//! `out + 2¹⁶·carry = terms + carry_in` over the field.  Every term and `out` is a 16-bit
//! value — a limb packed from bit columns, a limb copied from one, or a public constant —
//! and the carry is packed from bit columns wide enough for the largest possible sum.  Both
//! sides therefore stay far below the field modulus, the equation holds over the integers,
//! and `out` and `carry` are the unique quotient and remainder of the sum by 2¹⁶.
//!
//! ## Public values
//!
//! The active PoKOS seed-chain statement exposes [`PUBLIC_VALUE_COUNT`] public values:
//! the 8 pre-feed-forward words for the commit segment followed by the 8
//! pre-feed-forward words for the hash-of-sk segment, each as four 16-bit limbs.
//! A whole 64-bit word does not fit in a field element, so binding the limbs is what
//! pins every bit of both digests. The verifier reconstructs each SHA-512 digest
//! externally by adding the standard initial state word-wise modulo 2⁶⁴, so the AIR
//! does **not** constrain the feed-forward addition.
//!
//! ## Periodic columns
//!
//! Everything public that varies by row is a periodic column rather than a committed
//! trace, so it costs nothing in the proof: the prover and the verifier each evaluate it
//! from the AIR.  The periodic columns carry:
//! * The round constant K[i] for each round row.
//! * W[0..15] for the initial 16 rows, except the four private payload words.
//! * Selector columns controlling which constraint groups and seed-chain roles are active.
//!
//! Their period is the whole trace, because the fixed message words differ per segment.
//! The initial working state is the same in every segment and enters the constraints as
//! plain constants.
//!
//! The active seed-chain-specific trace assembly is split into `air/seed_chain.rs` so this file
//! can stay focused on the generic SHA-512 round AIR and base trace layout.

#[path = "air/columns.rs"]
mod columns;
#[path = "air/constraints.rs"]
mod constraints;
#[path = "air/seed_chain.rs"]
mod seed_chain;
#[path = "air/trace_builder.rs"]
mod trace_builder;

use std::borrow::Cow;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::KoalaBear;
use p3_matrix::dense::RowMajorMatrix;

use super::circuit::Sha512Circuit;
use super::constants::{INITIAL_STATE, K};
use super::ops::{ch, maj};
use columns::*;
use constraints::*;
use trace_builder::*;

/// Limbs in one pre-feed-forward SHA-512 state: 8 words of [`LIMBS_PER_WORD`] limbs.
const DIGEST_LIMBS: usize = 8 * LIMBS_PER_WORD;

/// Public values of the seed-chain statement: the commit state, then the hash-of-sk state.
pub(crate) const PUBLIC_VALUE_COUNT: usize = 2 * DIGEST_LIMBS;

/// The public values that bind one pre-feed-forward SHA-512 state.
pub(crate) fn state_public_values(state: [u64; 8]) -> [KoalaBear; DIGEST_LIMBS] {
    let mut values = [KoalaBear::ZERO; DIGEST_LIMBS];
    for (limbs, word) in values
        .as_chunks_mut::<LIMBS_PER_WORD>()
        .0
        .iter_mut()
        .zip(state)
    {
        *limbs = word_limbs(word);
    }
    values
}

/// The Plonky3 AIR for the three-segment SHA-512 seed chain.
///
/// `Sha512RoundAir` implements the [`Air`] trait and holds the periodic columns: the 80
/// round constants, the fixed block words of each segment, and selector metadata.  All of
/// it is public and fixed by the protocol, so the prover and the verifier build the same
/// AIR without exchanging anything.
#[derive(Clone, Debug)]
pub struct Sha512RoundAir {
    periodic: Vec<Vec<KoalaBear>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PrivateSeedChainBlocks {
    pub(crate) commit: [u8; 128],
    pub(crate) derive: [u8; 128],
    pub(crate) hash_sk: [u8; 128],
}

impl Sha512RoundAir {
    /// The AIR that proves the seed chain.
    pub(crate) fn seed_chain() -> Self {
        Self {
            periodic: seed_chain::build_periodic_columns(),
        }
    }
}

impl BaseAir<KoalaBear> for Sha512RoundAir {
    fn width(&self) -> usize {
        AIR_WIDTH
    }

    fn num_periodic_columns(&self) -> usize {
        PERIODIC_WIDTH
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<KoalaBear>]> {
        Cow::Borrowed(&self.periodic)
    }

    fn num_public_values(&self) -> usize {
        PUBLIC_VALUE_COUNT
    }
}

impl<AB> Air<AB> for Sha512RoundAir
where
    AB: AirBuilder<F = KoalaBear>,
{
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let periodic: [AB::Expr; PERIODIC_WIDTH] =
            core::array::from_fn(|i| builder.periodic_values()[i].into());
        let sel = |col: usize| periodic[col].clone();
        let local = main.current_slice();
        let next = main.next_slice();
        let two16 = limb_modulus();

        // Every bit column holds a bit, on every row.
        for &bit in local[BIT_A_BASE..LIMB_BASE]
            .iter()
            .chain(&local[CARRY_BIT_BASE..PAYLOAD_BASE])
        {
            builder.assert_bool(bit);
        }

        // A segment starts from the SHA-512 initial state.
        let mut block_start = builder.when(sel(PERIODIC_BLOCK_START_SELECTOR));
        let [a, b, c, _, e, f, g, _] = INITIAL_STATE;
        for limb in 0..LIMBS_PER_WORD {
            for (word, initial) in INITIAL_STATE.into_iter().enumerate() {
                block_start.assert_eq(
                    state_limb::<AB>(local, word, limb),
                    word_limbs(initial)[limb],
                );
            }
            block_start.assert_eq(
                local[limb_col(LIMB_MAJ, limb)],
                word_limbs(maj(a, b, c))[limb],
            );
            block_start.assert_eq(
                local[limb_col(LIMB_CH, limb)],
                word_limbs(ch(e, f, g))[limb],
            );
        }

        // The final state of the commit and hash-of-sk segments is public.
        let public: [AB::PublicVar; PUBLIC_VALUE_COUNT] =
            core::array::from_fn(|i| builder.public_values()[i]);
        let (commit_public, hash_public) = public.split_at(DIGEST_LIMBS);
        for (final_sel, digest_public) in [
            (sel(PERIODIC_COMMIT_FINAL_SELECTOR), commit_public),
            (sel(PERIODIC_HASH_FINAL_SELECTOR), hash_public),
        ] {
            let mut final_row = builder.when(final_sel);
            for (i, &value) in digest_public.iter().enumerate() {
                let (word, limb) = (i / LIMBS_PER_WORD, i % LIMBS_PER_WORD);
                final_row.assert_eq(value, state_limb::<AB>(local, word, limb));
            }
        }

        // The first 16 message words come from the block: public constants, except the
        // four payload words, which come from the payload register.
        for limb in 0..LIMBS_PER_WORD {
            let word_limb = limb_from_bits::<AB>(local, BIT_W_BASE, limb);
            builder
                .when(sel(PERIODIC_FIXED_INIT_W_SELECTOR))
                .assert_eq(word_limb.clone(), sel(PERIODIC_W_BASE + limb));
            for word in 0..PAYLOAD_WORDS {
                builder
                    .when(sel(PERIODIC_PAYLOAD_WORD0_SELECTOR + word))
                    .assert_eq(word_limb.clone(), local[payload_col(word, limb)]);
            }
        }

        // One round: the next row holds the state after this row's round.
        let mut round = builder.when(sel(PERIODIC_ROUND_SELECTOR));
        let mut carry_in_a = AB::Expr::ZERO;
        let mut carry_in_e = AB::Expr::ZERO;
        for limb in 0..LIMBS_PER_WORD {
            let word_limb = limb_from_bits::<AB>(local, BIT_W_BASE, limb);
            // T1 = h + Σ1(e) + Ch(e, f, g) + K[i] + W[i], unreduced.
            let t1 = local[limb_col(LIMB_H, limb)]
                + sigma_limb::<AB>(local, BIT_E_BASE, BIG_SIGMA1, limb)
                + local[limb_col(LIMB_CH, limb)]
                + sel(PERIODIC_K_BASE + limb)
                + word_limb.clone();

            // e' = d + T1 and a' = T1 + Σ0(a) + Maj(a, b, c), both modulo 2⁶⁴.
            let carry_e = carry::<AB>(local, CARRY_E_BIT_BASE, ROUND_CARRY_BITS, limb);
            round.assert_eq(
                limb_from_bits::<AB>(next, BIT_E_BASE, limb) + carry_e.clone() * two16,
                local[limb_col(LIMB_D, limb)] + t1.clone() + carry_in_e,
            );
            carry_in_e = carry_e;

            let carry_a = carry::<AB>(local, CARRY_A_BIT_BASE, ROUND_CARRY_BITS, limb);
            round.assert_eq(
                limb_from_bits::<AB>(next, BIT_A_BASE, limb) + carry_a.clone() * two16,
                t1 + sigma_limb::<AB>(local, BIT_A_BASE, BIG_SIGMA0, limb)
                    + local[limb_col(LIMB_MAJ, limb)]
                    + carry_in_a,
            );
            carry_in_a = carry_a;

            // The other working variables shift: c' = b, d' = c, g' = f, h' = g.
            round.assert_eq(
                next[limb_col(LIMB_C, limb)],
                limb_from_bits::<AB>(local, BIT_B_BASE, limb),
            );
            round.assert_eq(next[limb_col(LIMB_D, limb)], local[limb_col(LIMB_C, limb)]);
            round.assert_eq(
                next[limb_col(LIMB_G, limb)],
                limb_from_bits::<AB>(local, BIT_F_BASE, limb),
            );
            round.assert_eq(next[limb_col(LIMB_H, limb)], local[limb_col(LIMB_G, limb)]);

            // The next row's Maj and Ch read its (a, b, c) = (a', a, b) and (e, f, g) =
            // (e', e, f), all of which this window holds as bits.
            round.assert_eq(
                next[limb_col(LIMB_MAJ, limb)],
                maj_limb::<AB>(
                    [(next, BIT_A_BASE), (local, BIT_A_BASE), (local, BIT_B_BASE)],
                    limb,
                ),
            );
            round.assert_eq(
                next[limb_col(LIMB_CH, limb)],
                ch_limb::<AB>(
                    [(next, BIT_E_BASE), (local, BIT_E_BASE), (local, BIT_F_BASE)],
                    limb,
                ),
            );

            // The schedule pipeline moves one stage, taking in this row's W where due.
            round.assert_eq(next[sched_col(0, limb)], word_limb.clone());
            for stage in 1..SCHED_STAGES {
                let carried: AB::Expr = local[sched_col(stage - 1, limb)].into();
                let taken_in = match stage {
                    SCHED_STAGE_SMALL_SIGMA0 => {
                        sigma_limb::<AB>(local, BIT_W_BASE, SMALL_SIGMA0, limb)
                    }
                    SCHED_STAGE_WORD => word_limb.clone(),
                    SCHED_STAGE_SMALL_SIGMA1 => {
                        sigma_limb::<AB>(local, BIT_W_BASE, SMALL_SIGMA1, limb)
                    }
                    _ => AB::Expr::ZERO,
                };
                round.assert_eq(next[sched_col(stage, limb)], carried + taken_in);
            }
        }
        // b' = a and f' = e, bit by bit.
        for bit in 0..WORD_BITS {
            round.assert_eq(next[BIT_B_BASE + bit], local[BIT_A_BASE + bit]);
            round.assert_eq(next[BIT_F_BASE + bit], local[BIT_E_BASE + bit]);
        }

        // Past the block words, the next row's W is the last pipeline stage modulo 2⁶⁴.
        let mut carry_in = AB::Expr::ZERO;
        for limb in 0..LIMBS_PER_WORD {
            let carry_out = carry::<AB>(local, CARRY_SCHED_BIT_BASE, SCHED_CARRY_BITS, limb);
            builder.when(sel(PERIODIC_SCHEDULE_SELECTOR)).assert_eq(
                limb_from_bits::<AB>(next, BIT_W_BASE, limb) + carry_out.clone() * two16,
                local[sched_col(SCHED_STAGES - 1, limb)] + carry_in,
            );
            carry_in = carry_out;
        }
        // Elsewhere the schedule carries have nothing to carry.
        for &bit in &local[CARRY_SCHED_BIT_BASE..PAYLOAD_BASE] {
            builder
                .when(AB::Expr::ONE - sel(PERIODIC_SCHEDULE_SELECTOR))
                .assert_zero(bit);
        }

        // The payload register keeps its value from row to row, except after the derive
        // segment's final row, where it is reloaded with sk_seed: the first four words of
        // that segment's digest, i.e. its final state plus the initial state modulo 2⁶⁴.
        // The register is 16-bit limbs wherever it matters, because the hash-of-sk
        // segment's payload rows equate it with limbs packed from bits.
        let derive_final = sel(PERIODIC_DERIVE_FINAL_SELECTOR);
        for word in 0..PAYLOAD_WORDS {
            let mut carry_in = AB::Expr::ZERO;
            for (limb, initial) in word_limbs(INITIAL_STATE[word]).into_iter().enumerate() {
                builder
                    .when_transition()
                    .when(AB::Expr::ONE - derive_final.clone())
                    .assert_eq(
                        next[payload_col(word, limb)],
                        local[payload_col(word, limb)],
                    );

                let carry_out: AB::Expr = local[feed_forward_carry_col(word, limb)].into();
                builder.when(derive_final.clone()).assert_eq(
                    next[payload_col(word, limb)] + carry_out.clone() * two16,
                    state_limb::<AB>(local, word, limb) + initial + carry_in,
                );
                carry_in = carry_out;
            }
        }
    }
}

impl Sha512Circuit {
    pub(crate) fn build_private_seed_chain_air_bundle(
        blocks: &PrivateSeedChainBlocks,
    ) -> MessageAirBundle {
        seed_chain::build_private_seed_chain_air_bundle(blocks)
    }
}

pub(crate) struct MessageAirBundle {
    pub(crate) main: RowMajorMatrix<KoalaBear>,
    pub(crate) final_public_values: [KoalaBear; PUBLIC_VALUE_COUNT],
}

pub(crate) use columns::{AIR_WIDTH, SEGMENT_ROWS};
