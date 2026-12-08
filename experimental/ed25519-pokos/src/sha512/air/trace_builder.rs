//! Fills the trace columns of one SHA-512 compression from its [`BlockTrace`].

use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::KoalaBear;

use super::columns::{
    AIR_WIDTH, BIT_A_BASE, BIT_B_BASE, BIT_E_BASE, BIT_F_BASE, BIT_W_BASE, CARRY_A_BIT_BASE,
    CARRY_E_BIT_BASE, CARRY_SCHED_BIT_BASE, LIMB_BITS, LIMB_C, LIMB_CH, LIMB_D, LIMB_G, LIMB_H,
    LIMB_MAJ, LIMBS_PER_WORD, PAYLOAD_WORDS, ROUND_CARRY_BITS, SCHED_CARRY_BITS,
    SCHED_STAGE_SMALL_SIGMA0, SCHED_STAGE_SMALL_SIGMA1, SCHED_STAGE_WORD, SCHED_STAGES, WORD_BITS,
    feed_forward_carry_col, limb_col, payload_col, sched_col,
};
use crate::FIXED_BLOCK_WORDS;
use crate::sha512::constants::{INITIAL_STATE, K};
use crate::sha512::ops::{big_sigma0, big_sigma1, ch, maj, small_sigma0, small_sigma1};
use crate::sha512::trace::BlockTrace;

/// One trace row.
pub(super) type Row = [KoalaBear; AIR_WIDTH];

/// The limbs of a word, or of an unreduced limb-wise sum of words.
type Limbs = [u32; LIMBS_PER_WORD];

/// Number of SHA-512 rounds; also the row of a segment that holds the final state.
pub(super) const ROUNDS: usize = K.len();

/// The 16-bit limbs of `value` as field elements, least significant first.
pub(crate) fn word_limbs(value: u64) -> [KoalaBear; LIMBS_PER_WORD] {
    limbs(value).map(KoalaBear::from_u32)
}

/// Writes one compression into `rows`: a row per round, then the row of the final state.
///
/// Row `i` holds the working state before round `i`, and for a round row also `W[i]`, the
/// carries of the round's two additions and the carries of the schedule reduction that
/// yields `W[i + 1]`.  Every row holds the schedule pipeline as it stands before the round.
pub(super) fn write_compression(rows: &mut [Row], trace: &BlockTrace) {
    // The pipeline holds nothing meaningful before the first round, and nothing reads it
    // until sixteen rows have flushed it.
    let mut pipeline = [Limbs::default(); SCHED_STAGES];

    for (i, row) in rows.iter_mut().enumerate().take(ROUNDS + 1) {
        let [a, b, c, d, e, f, g, h] = trace.round_states[i];
        let majority = maj(a, b, c);
        let choose = ch(e, f, g);

        set_bits(row, BIT_A_BASE, a);
        set_bits(row, BIT_B_BASE, b);
        set_bits(row, BIT_E_BASE, e);
        set_bits(row, BIT_F_BASE, f);
        for (word, value) in [
            (LIMB_C, c),
            (LIMB_D, d),
            (LIMB_G, g),
            (LIMB_H, h),
            (LIMB_MAJ, majority),
            (LIMB_CH, choose),
        ] {
            set_limbs(row, limb_col(word, 0), limbs(value));
        }
        for (stage, sum) in pipeline.into_iter().enumerate() {
            set_limbs(row, sched_col(stage, 0), sum);
        }
        if i == ROUNDS {
            break;
        }

        let word = trace.words[i];
        set_bits(row, BIT_W_BASE, word);

        let t1 = sum([h, big_sigma1(e), choose, K[i], word].map(limbs));
        let next_e = sum([limbs(d), t1]);
        let next_a = sum([t1, limbs(big_sigma0(a)), limbs(majority)]);
        set_carry_bits(row, CARRY_A_BIT_BASE, ROUND_CARRY_BITS, carries(next_a));
        set_carry_bits(row, CARRY_E_BIT_BASE, ROUND_CARRY_BITS, carries(next_e));

        // The next row takes its `W` from the recurrence once the block words run out.
        if (FIXED_BLOCK_WORDS..ROUNDS).contains(&(i + 1)) {
            let next_word = pipeline[SCHED_STAGES - 1];
            set_carry_bits(
                row,
                CARRY_SCHED_BIT_BASE,
                SCHED_CARRY_BITS,
                carries(next_word),
            );
        }

        pipeline = advance_pipeline(pipeline, word);
    }
}

/// Writes `words` into the payload register of `row`.
pub(super) fn write_payload(row: &mut Row, words: [u64; PAYLOAD_WORDS]) {
    for (word, value) in words.into_iter().enumerate() {
        set_limbs(row, payload_col(word, 0), limbs(value));
    }
}

/// Writes the carries of the feed-forward addition `state + initial state` into `row`, the
/// final row of the derive segment.  The sum's first [`PAYLOAD_WORDS`] words are `sk_seed`.
pub(super) fn write_feed_forward_carries(row: &mut Row, state: [u64; 8]) {
    for word in 0..PAYLOAD_WORDS {
        let carries = carries(sum([state[word], INITIAL_STATE[word]].map(limbs)));
        for (limb, carry) in carries.into_iter().enumerate() {
            row[feed_forward_carry_col(word, limb)] = KoalaBear::from_u32(carry);
        }
    }
}

/// The schedule pipeline one row later, after a row whose message word is `word`.
fn advance_pipeline(pipeline: [Limbs; SCHED_STAGES], word: u64) -> [Limbs; SCHED_STAGES] {
    core::array::from_fn(|stage| {
        if stage == 0 {
            return limbs(word);
        }
        let carried = pipeline[stage - 1];
        match stage {
            SCHED_STAGE_SMALL_SIGMA0 => sum([carried, limbs(small_sigma0(word))]),
            SCHED_STAGE_WORD => sum([carried, limbs(word)]),
            SCHED_STAGE_SMALL_SIGMA1 => sum([carried, limbs(small_sigma1(word))]),
            _ => carried,
        }
    })
}

fn set_bits(row: &mut Row, bit_base: usize, value: u64) {
    for bit in 0..WORD_BITS {
        row[bit_base + bit] = KoalaBear::from_bool((value >> bit) & 1 == 1);
    }
}

fn set_limbs(row: &mut Row, first_col: usize, limbs: Limbs) {
    for (limb, value) in limbs.into_iter().enumerate() {
        row[first_col + limb] = KoalaBear::from_u32(value);
    }
}

fn set_carry_bits(row: &mut Row, carry_bit_base: usize, width: usize, carries: Limbs) {
    for (limb, carry) in carries.into_iter().enumerate() {
        debug_assert!(carry < 1 << width, "carry does not fit its bit columns");
        for bit in 0..width {
            row[carry_bit_base + limb * width + bit] =
                KoalaBear::from_bool((carry >> bit) & 1 == 1);
        }
    }
}

fn limbs(value: u64) -> Limbs {
    core::array::from_fn(|limb| ((value >> (LIMB_BITS * limb)) & 0xffff) as u32)
}

/// Adds words limb by limb, without carrying between limbs.
fn sum<const N: usize>(operands: [Limbs; N]) -> Limbs {
    core::array::from_fn(|limb| operands.iter().map(|operand| operand[limb]).sum())
}

/// The carry out of each limb when the unreduced `sums` are reduced to 16-bit limbs.
fn carries(sums: Limbs) -> Limbs {
    let mut carry = 0;
    sums.map(|limb_sum| {
        carry = (limb_sum + carry) >> LIMB_BITS;
        carry
    })
}
