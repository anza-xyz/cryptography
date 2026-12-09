//! The AIR of the seed chain: two SHA-512 compressions, then the scalar multiplication
//! that turns the last digest into the public key.
//!
//! This `no_std` crate holds everything a verifier needs of the AIR: the column layout
//! ([`columns`], [`scalar_mul`]), the constraints ([`eval`]), and the public values of a
//! statement.  The prover crate builds the trace and the periodic columns on top of it.
//!
//! ## Trace layout (`AIR_WIDTH` columns)
//!
//! Each SHA-512 segment takes `SEGMENT_ROWS` rows:
//!
//! | Row of a segment | Role |
//! |------------------|------|
//! | 0 – 79           | One SHA-512 compression round per row |
//! | 80               | Post-round-80 working state (before feed-forward) |
//!
//! The two segments follow one another without gaps.  The scalar multiplication comes
//! next; the `scalar_mul` module describes its rows.  The rest of the power-of-two trace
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
//! The seed-chain statement exposes [`PUBLIC_VALUE_COUNT`] public values: the 8
//! pre-feed-forward words of the commit segment, each as four 16-bit limbs, then the
//! public key as the limbs of its `y` coordinate and the parity of its `x`.
//! A whole 64-bit word does not fit in a field element, so binding the limbs is what
//! pins every bit of the digest. The verifier reconstructs the SHA-512 digest
//! externally by adding the standard initial state word-wise modulo 2⁶⁴, so the AIR
//! does **not** constrain the feed-forward addition of the commit segment.
//!
//! ## Periodic columns
//!
//! Everything public that varies by row is a periodic column rather than a committed
//! trace, so it costs nothing in the proof: the prover and the verifier each evaluate it
//! from the AIR.  The periodic columns carry:
//! * The round constant `K[i]` for each round row.
//! * `W[0..15]` for the initial 16 rows, except the four private payload words.
//! * Selector columns controlling which constraint groups and seed-chain roles are active.
//! * The table of base-point multiples that the scalar multiplication adds from.
//!
//! Their period is the whole trace, because the fixed message words differ per segment.
//! The initial working state is the same in every segment and enters the constraints as
//! plain constants.
//!
//! The seed-chain-specific trace assembly is split into `air/seed_chain.rs` so this file
//! can stay focused on the SHA-512 round constraints and base trace layout.

#![no_std]

extern crate alloc;

pub mod columns;
pub mod constraints;
pub mod scalar_mul;
pub mod scalar_mul_constraints;
pub mod sha512;

use alloc::borrow::Cow;
use alloc::vec::Vec;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::KoalaBear;

use columns::*;
use constraints::*;
use scalar_mul::PERIODIC_WIDTH;
use scalar_mul_constraints::{PUBLIC_KEY_VALUES, eval_scalar_mul_section};
use sha512::constants::INITIAL_STATE;
use sha512::ops::{ch, maj};

// ─── Protocol constants ──────────────────────────────────────────────────────

/// Number of SHA-512 segments in the seed chain (commit, expand).
pub const SEGMENT_COUNT: usize = 2;

/// Number of 64-bit words in one SHA-512 block.
pub const BLOCK_WORDS: usize = 16;

/// Number of 64-bit words of the 32-byte seed, the private payload of a block.
pub const PAYLOAD_WORDS: usize = 4;

/// Number of bits of a field element of Curve25519.
pub const FIELD_BITS: usize = 255;

/// Number of scalar bits that one window of the scalar multiplication reads.
pub const WINDOW_BITS: usize = 4;

/// Number of windows of the scalar multiplication.
pub const WINDOW_COUNT: usize = 256 / WINDOW_BITS;

/// Number of table points of one window.
pub const WINDOW_ENTRIES: usize = 1 << WINDOW_BITS;

/// Limbs in one pre-feed-forward SHA-512 state: 8 words of [`LIMBS_PER_WORD`] limbs.
pub const DIGEST_LIMBS: usize = 8 * LIMBS_PER_WORD;

/// Public values of the seed-chain statement: the commit state, then the public key.
pub const PUBLIC_VALUE_COUNT: usize = DIGEST_LIMBS + PUBLIC_KEY_VALUES;

/// Number of rows of the trace: the SHA-512 segments, then the scalar multiplication,
/// padded to a power of two.
pub const TRACE_ROWS: usize =
    (scalar_mul::FIRST_ROW + scalar_mul::SCALAR_MUL_ROWS).next_power_of_two();

/// Number of columns of the trace.
pub const TRACE_COLS: usize = columns::AIR_WIDTH;

/// Number of periodic columns.
pub const PERIODIC_COLS: usize = PERIODIC_WIDTH;

// ─── Public values ───────────────────────────────────────────────────────────

/// The 16-bit limbs of `value`, least significant first.
pub fn limbs(value: u64) -> [u32; LIMBS_PER_WORD] {
    core::array::from_fn(|limb| ((value >> (LIMB_BITS * limb)) & 0xffff) as u32)
}

/// The 16-bit limbs of `value` as field elements, least significant first.
pub fn word_limbs(value: u64) -> [KoalaBear; LIMBS_PER_WORD] {
    limbs(value).map(KoalaBear::from_u32)
}

/// The public values that bind one pre-feed-forward SHA-512 state.
pub fn state_public_values(state: [u64; 8]) -> [KoalaBear; DIGEST_LIMBS] {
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

/// The public values that bind `public_key`: the limbs of its `y` coordinate, then the
/// parity of its `x`.
///
/// A key whose `y` is not below the field modulus yields values no proof can match.
pub fn public_key_values(public_key: &[u8; 32]) -> [KoalaBear; PUBLIC_KEY_VALUES] {
    let mut public = [KoalaBear::ZERO; PUBLIC_KEY_VALUES];
    let bit = |position: usize| -> u32 {
        // The `y` coordinate is the key without its top bit, little-endian.
        if position >= FIELD_BITS {
            return 0;
        }
        u32::from((public_key[position / 8] >> (position % 8)) & 1)
    };
    for (limb, value) in public[..scalar_mul::BUS_LIMBS].iter_mut().enumerate() {
        let packed = (0..scalar_mul::BUS_LIMB_BITS).fold(0, |acc, i| {
            acc | bit(limb * scalar_mul::BUS_LIMB_BITS + i) << i
        });
        *value = KoalaBear::from_u32(packed);
    }
    public[scalar_mul::BUS_LIMBS] = KoalaBear::from_bool(public_key[31] >> 7 == 1);
    public
}

/// The public values of the AIR that the statement `(commit_of_seed, public_key)` stands for.
///
/// The proof exposes the pre-feed-forward SHA-512 round state of the commit segment, while
/// the statement exposes the post-feed-forward digest.  This reconstructs the former by
/// subtracting the standard initial chaining value word by word modulo 2⁶⁴.
pub fn public_values_from_statement(
    commit_of_seed: &[u8; 64],
    public_key: &[u8; 32],
) -> [KoalaBear; PUBLIC_VALUE_COUNT] {
    let mut state = [0_u64; 8];
    for (i, chunk) in commit_of_seed.as_chunks::<8>().0.iter().enumerate() {
        state[i] = u64::from_be_bytes(*chunk).wrapping_sub(INITIAL_STATE[i]);
    }

    let mut values = [KoalaBear::ZERO; PUBLIC_VALUE_COUNT];
    let (commit_values, key_values) = values.split_at_mut(DIGEST_LIMBS);
    commit_values.copy_from_slice(&state_public_values(state));
    key_values.copy_from_slice(&public_key_values(public_key));
    values
}

// ─── Constraints ─────────────────────────────────────────────────────────────

/// The constraints of the seed-chain AIR, without its periodic columns.
///
/// The prover crate wraps it with the periodic data it proves with.  A verifier that
/// evaluates the periodic columns at its own out-of-domain point does not need the data
/// at all, and uses this type as is.
#[derive(Clone, Copy, Debug, Default)]
pub struct SeedChainConstraints;

impl BaseAir<KoalaBear> for SeedChainConstraints {
    fn width(&self) -> usize {
        AIR_WIDTH
    }

    fn num_periodic_columns(&self) -> usize {
        PERIODIC_WIDTH
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<KoalaBear>]> {
        panic!("the periodic columns are not materialized here")
    }

    fn num_public_values(&self) -> usize {
        PUBLIC_VALUE_COUNT
    }
}

impl<AB: AirBuilder<F = KoalaBear>> Air<AB> for SeedChainConstraints {
    fn eval(&self, builder: &mut AB) {
        eval(builder);
    }
}

/// The sections the constraints are evaluated in, in the order they are folded.
///
/// A section is a group of constraints that [`eval_section`] adds on its own.  Every section
/// reads only the cells and selectors it needs, so the evaluation takes little stack and
/// little memory, and a verifier can spread it over several runs: evaluating the sections
/// one after the other adds exactly the constraints of [`eval`], in the same order.
pub const EVAL_SECTIONS: usize = 9 + scalar_mul_constraints::SCALAR_MUL_SECTIONS;

/// Adds every constraint of the seed-chain AIR to `builder`.
pub fn eval<AB: AirBuilder<F = KoalaBear>>(builder: &mut AB) {
    for section in 0..EVAL_SECTIONS {
        eval_section(builder, section);
    }
}

/// Adds the constraints of one section, `section < EVAL_SECTIONS`, to `builder`.
///
/// # Panics
///
/// If `section` is out of range.
pub fn eval_section<AB: AirBuilder<F = KoalaBear>>(builder: &mut AB, section: usize) {
    match section {
        0 => eval_bits(builder),
        1 => eval_block_start(builder),
        2 => eval_commit_final(builder),
        3 => eval_block_words(builder),
        4 => eval_round(builder),
        5 => eval_round_shifts(builder),
        6 => eval_schedule(builder),
        7 => eval_schedule_carries(builder),
        8 => eval_payload(builder),
        _ => {
            let public_key: [AB::PublicVar; PUBLIC_KEY_VALUES] =
                core::array::from_fn(|i| builder.public_values()[DIGEST_LIMBS + i]);
            eval_scalar_mul_section(builder, section - 9, &public_key);
        }
    }
}

/// Periodic column `col` of the row, as an expression.
fn sel<AB: AirBuilder<F = KoalaBear>>(builder: &AB, col: usize) -> AB::Expr {
    builder.periodic_values()[col].into()
}

/// Every bit column holds a bit, on every row.  The carry-bit columns do so on the
/// SHA-512 rows only: the scalar multiplication keeps registers there.
#[inline(never)]
fn eval_bits<AB: AirBuilder<F = KoalaBear>>(builder: &mut AB) {
    let main = builder.main();
    let local = main.current_slice();
    for &bit in &local[BIT_A_BASE..LIMB_BASE] {
        builder.assert_bool(bit);
    }
    for &bit in &local[CARRY_BIT_BASE..PAYLOAD_BASE] {
        builder
            .when(sel(builder, PERIODIC_SHA_ROW_SELECTOR))
            .assert_bool(bit);
    }
}

/// A segment starts from the SHA-512 initial state.
#[inline(never)]
fn eval_block_start<AB: AirBuilder<F = KoalaBear>>(builder: &mut AB) {
    let main = builder.main();
    let local = main.current_slice();
    let mut block_start = builder.when(sel(builder, PERIODIC_BLOCK_START_SELECTOR));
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
}

/// The final state of the commit segment is public.
#[inline(never)]
fn eval_commit_final<AB: AirBuilder<F = KoalaBear>>(builder: &mut AB) {
    let main = builder.main();
    let local = main.current_slice();
    let public: [AB::PublicVar; DIGEST_LIMBS] =
        core::array::from_fn(|i| builder.public_values()[i]);
    let mut commit_final = builder.when(sel(builder, PERIODIC_COMMIT_FINAL_SELECTOR));
    for (i, &value) in public.iter().enumerate() {
        let (word, limb) = (i / LIMBS_PER_WORD, i % LIMBS_PER_WORD);
        commit_final.assert_eq(value, state_limb::<AB>(local, word, limb));
    }
}

/// The first 16 message words come from the block: public constants, except the
/// four payload words, which come from the payload register.
#[inline(never)]
fn eval_block_words<AB: AirBuilder<F = KoalaBear>>(builder: &mut AB) {
    let main = builder.main();
    let local = main.current_slice();
    for limb in 0..LIMBS_PER_WORD {
        let word_limb = limb_from_bits::<AB>(local, BIT_W_BASE, limb);
        let fixed_word = sel(builder, PERIODIC_W_BASE + limb);
        builder
            .when(sel(builder, PERIODIC_FIXED_INIT_W_SELECTOR))
            .assert_eq(word_limb.clone(), fixed_word);
        for word in 0..PAYLOAD_WORDS {
            builder
                .when(sel(builder, PERIODIC_PAYLOAD_WORD0_SELECTOR + word))
                .assert_eq(word_limb.clone(), local[payload_col(word, limb)]);
        }
    }
}

/// One round: the next row holds the state after this row's round.
#[inline(never)]
fn eval_round<AB: AirBuilder<F = KoalaBear>>(builder: &mut AB) {
    let main = builder.main();
    let local = main.current_slice();
    let next = main.next_slice();
    let two16 = limb_modulus();
    let k: [AB::Expr; LIMBS_PER_WORD] =
        core::array::from_fn(|limb| sel(builder, PERIODIC_K_BASE + limb));
    let mut round = builder.when(sel(builder, PERIODIC_ROUND_SELECTOR));
    let mut carry_in_a = AB::Expr::ZERO;
    let mut carry_in_e = AB::Expr::ZERO;
    for limb in 0..LIMBS_PER_WORD {
        let word_limb = limb_from_bits::<AB>(local, BIT_W_BASE, limb);
        // T1 = h + Σ1(e) + Ch(e, f, g) + K[i] + W[i], unreduced.
        let t1 = local[limb_col(LIMB_H, limb)]
            + sigma_limb::<AB>(local, BIT_E_BASE, BIG_SIGMA1, limb)
            + local[limb_col(LIMB_CH, limb)]
            + k[limb].clone()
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
                SCHED_STAGE_SMALL_SIGMA0 => sigma_limb::<AB>(local, BIT_W_BASE, SMALL_SIGMA0, limb),
                SCHED_STAGE_WORD => word_limb.clone(),
                SCHED_STAGE_SMALL_SIGMA1 => sigma_limb::<AB>(local, BIT_W_BASE, SMALL_SIGMA1, limb),
                _ => AB::Expr::ZERO,
            };
            round.assert_eq(next[sched_col(stage, limb)], carried + taken_in);
        }
    }
}

/// On a round row, `b' = a` and `f' = e`, bit by bit.
///
/// This is the tail of the round constraints, folded after [`eval_round`].
#[inline(never)]
fn eval_round_shifts<AB: AirBuilder<F = KoalaBear>>(builder: &mut AB) {
    let main = builder.main();
    let local = main.current_slice();
    let next = main.next_slice();
    let mut round = builder.when(sel(builder, PERIODIC_ROUND_SELECTOR));
    for bit in 0..WORD_BITS {
        round.assert_eq(next[BIT_B_BASE + bit], local[BIT_A_BASE + bit]);
        round.assert_eq(next[BIT_F_BASE + bit], local[BIT_E_BASE + bit]);
    }
}

/// Past the block words, the next row's W is the last pipeline stage modulo 2⁶⁴.
#[inline(never)]
fn eval_schedule<AB: AirBuilder<F = KoalaBear>>(builder: &mut AB) {
    let main = builder.main();
    let local = main.current_slice();
    let next = main.next_slice();
    let two16 = limb_modulus();
    let mut carry_in = AB::Expr::ZERO;
    for limb in 0..LIMBS_PER_WORD {
        let carry_out = carry::<AB>(local, CARRY_SCHED_BIT_BASE, SCHED_CARRY_BITS, limb);
        builder
            .when(sel(builder, PERIODIC_SCHEDULE_SELECTOR))
            .assert_eq(
                limb_from_bits::<AB>(next, BIT_W_BASE, limb) + carry_out.clone() * two16,
                local[sched_col(SCHED_STAGES - 1, limb)] + carry_in,
            );
        carry_in = carry_out;
    }
}

/// On the other SHA-512 rows the schedule carries have nothing to carry.
#[inline(never)]
fn eval_schedule_carries<AB: AirBuilder<F = KoalaBear>>(builder: &mut AB) {
    let main = builder.main();
    let local = main.current_slice();
    for &bit in &local[CARRY_SCHED_BIT_BASE..PAYLOAD_BASE] {
        builder
            .when(
                sel(builder, PERIODIC_SHA_ROW_SELECTOR) - sel(builder, PERIODIC_SCHEDULE_SELECTOR),
            )
            .assert_zero(bit);
    }
}

/// The payload register keeps its value from row to row, except after the final
/// row of the key-expansion segment, where it is reloaded with the scalar: the first
/// four words of that segment's digest, i.e. its final state plus the initial state
/// modulo 2⁶⁴.  The register is 16-bit limbs wherever it matters: the payload rows
/// equate the seed with limbs packed from bits, and the scalar multiplication
/// assembles each limb of the scalar from four windows.
#[inline(never)]
fn eval_payload<AB: AirBuilder<F = KoalaBear>>(builder: &mut AB) {
    let main = builder.main();
    let local = main.current_slice();
    let next = main.next_slice();
    let two16 = limb_modulus();
    let reload = sel(builder, PERIODIC_EXPAND_FINAL_SELECTOR);
    for word in 0..PAYLOAD_WORDS {
        let mut carry_in = AB::Expr::ZERO;
        for (limb, initial) in word_limbs(INITIAL_STATE[word]).into_iter().enumerate() {
            builder
                .when_transition()
                .when(AB::Expr::ONE - reload.clone())
                .assert_eq(
                    next[payload_col(word, limb)],
                    local[payload_col(word, limb)],
                );

            let carry_out: AB::Expr = local[feed_forward_carry_col(word, limb)].into();
            builder.when(reload.clone()).assert_eq(
                next[payload_col(word, limb)] + carry_out.clone() * two16,
                state_limb::<AB>(local, word, limb) + initial + carry_in,
            );
            carry_in = carry_out;
        }
    }
}
