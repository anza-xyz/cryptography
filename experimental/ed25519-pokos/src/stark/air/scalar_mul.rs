//! Layout and arithmetic of the rows that prove `pk = scalar · B`.
//!
//! The scalar multiplication follows the two SHA-512 segments and reuses their columns.
//! It is a fixed-base window method: the scalar is read four bits at a time, and each of
//! the [`WINDOW_COUNT`] steps adds one point of a public table to an affine accumulator
//! `(x, y)`, with the complete twisted Edwards addition law.  Writing `(X, Y)` for the
//! table point, `D = d·X·Y` for its table constant and `t = x·y`, one step proves four
//! identities modulo `q = 2²⁵⁵ − 19`:
//!
//! ```text
//! w          = D·t
//! x'·(1 + w) = x·Y + y·X
//! y'·(1 − w) = y·Y + x·X
//! t'         = x'·y'
//! ```
//!
//! ## Rows
//!
//! A row holds one 255-bit value as bits, or the carries of one identity.  A step takes
//! [`STEP_ROWS`] rows, one per phase:
//!
//! | Phase | Bits | Work |
//! |---|---|---|
//! | [`PHASE_T`] | `t` | closes `t = x·y`, starts `w = D·t` |
//! | [`PHASE_CHECK_T`] | carries | checks `t = x·y` |
//! | [`PHASE_W`] | `w` | closes `w = D·t` |
//! | [`PHASE_CHECK_W`] | carries | checks `w = D·t` |
//! | [`PHASE_X_IN`] | `x` | starts both right-hand sides |
//! | [`PHASE_Y_IN`] | `y` | completes both right-hand sides |
//! | [`PHASE_X_OUT`] | `x'` | closes the identity for `x'` |
//! | [`PHASE_CHECK_X`] | carries | checks the identity for `x'` |
//! | [`PHASE_Y_OUT`] | `y'` | closes the identity for `y'` |
//! | [`PHASE_CHECK_Y`] | carries | checks the identity for `y'` |
//! | [`PHASE_XY`] | `x'` | starts `t' = x'·y'` |
//!
//! The last step has no [`PHASE_XY`] row.  Two final rows take its place: they show that
//! the accumulator is reduced modulo `q` and bind it to the public key.
//!
//! ## Checking an identity
//!
//! An identity is checked as an integer equation `terms = quotient · q`.  Its terms are
//! collected in an accumulator of [`ACC_GROUPS`] registers, one per group of
//! [`GROUP_BITS`] bits of the result: the bit at position `j` of a term goes to group
//! `j / GROUP_BITS` with weight `2^(j % GROUP_BITS)`, and a position past bit 254 folds
//! back to the bottom with weight 19, because `2²⁵⁵ ≡ 19`.  A product of two values takes
//! one of them as bits and the other as [`NIBBLES`] four-bit digits, so every coefficient
//! stays small enough for a group to fit a field element.  The check row then holds the
//! quotient and the carry out of every group as bits, and requires each group to carry
//! exactly into the next.  See [`CarryShape`] for the bounds that make this sound.
//!
//! ## Registers
//!
//! Values that outlive their row travel in registers, which are ordinary columns copied
//! from row to row:
//!
//! * the nibble register: the digits of `w`, then of `y'`, taken from their bit rows;
//! * two accumulators, each shared by two identities that are never open together;
//! * two buses, which tie the rows that hold `x` and `y` as bits to one another;
//! * the digit register, which ties the window digits to the scalar.
//!
//! The scalar is the first half of the key-expansion digest.  It sits in the payload
//! register as sixteen 16-bit limbs; four consecutive steps consume one limb.

use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::KoalaBear;

use super::columns::{
    LIMB_BASE, PAYLOAD_BASE, PERIODIC_SHA_WIDTH, SCALAR_MUL_EXTRA_BASE, SCALAR_MUL_EXTRA_COLS,
    SEGMENT_ROWS,
};
use crate::curve::{FIELD_BITS, WINDOW_COUNT, WINDOW_ENTRIES, base_table};
use crate::segments::SEGMENT_COUNT;

// ─── Rows ────────────────────────────────────────────────────────────────────

/// Number of rows a step takes.
pub(super) const STEP_ROWS: usize = 11;

/// Number of rows of the scalar multiplication: every step, with the last step's
/// [`PHASE_XY`] row replaced by the two final rows.
pub(crate) const SCALAR_MUL_ROWS: usize = WINDOW_COUNT * STEP_ROWS + 1;

/// First row of the scalar multiplication.
pub(super) const FIRST_ROW: usize = SEGMENT_COUNT * SEGMENT_ROWS;

/// Row that shows the final `x` is reduced and binds its parity.
pub(super) const FINAL_X_ROW: usize = FIRST_ROW + WINDOW_COUNT * STEP_ROWS - 1;

/// Row that shows the final `y` is reduced and binds it.
pub(super) const FINAL_Y_ROW: usize = FINAL_X_ROW + 1;

/// Row holding `t = x·y` of the accumulator, as bits.
pub(super) const PHASE_T: usize = 0;
/// Carry row of `t = x·y`.
pub(super) const PHASE_CHECK_T: usize = 1;
/// Row holding `w = D·t`, as bits.
pub(super) const PHASE_W: usize = 2;
/// Carry row of `w = D·t`.
pub(super) const PHASE_CHECK_W: usize = 3;
/// Row holding the accumulator's `x`, as bits.
pub(super) const PHASE_X_IN: usize = 4;
/// Row holding the accumulator's `y`, as bits.
pub(super) const PHASE_Y_IN: usize = 5;
/// Row holding the sum's `x'`, as bits.
pub(super) const PHASE_X_OUT: usize = 6;
/// Carry row of the identity for `x'`.
pub(super) const PHASE_CHECK_X: usize = 7;
/// Row holding the sum's `y'`, as bits.
pub(super) const PHASE_Y_OUT: usize = 8;
/// Carry row of the identity for `y'`.
pub(super) const PHASE_CHECK_Y: usize = 9;
/// Row holding `x'` as bits again, beside the nibbles of `y'`.
pub(super) const PHASE_XY: usize = 10;

// ─── Columns ─────────────────────────────────────────────────────────────────

/// A value row holds its value in the first [`FIELD_BITS`] columns, least significant first.
pub(super) const VALUE_BITS: usize = FIELD_BITS;

/// First of the carry bits of the addition `value + 19` that a final row performs.
pub(super) const CANONICAL_CARRY_BASE: usize = VALUE_BITS;

/// First of the [`WINDOW_ENTRIES`] one-hot bits that select the step's table point.
///
/// They sit past the bits of the widest check row, so the rows from [`PHASE_T`] to
/// [`PHASE_Y_IN`] can all carry them.
pub(super) const HOT_BASE: usize = LIMB_BASE - WINDOW_ENTRIES;

/// Number of four-bit digits of a field element.
pub(super) const NIBBLES: usize = FIELD_BITS.div_ceil(4);

/// First column of the nibble register.
pub(super) const NIBBLE_BASE: usize = LIMB_BASE;

/// Number of bits of an identity that one accumulator register collects.
pub(super) const GROUP_BITS: usize = 14;

/// Number of registers of an accumulator.
pub(super) const ACC_GROUPS: usize = FIELD_BITS.div_ceil(GROUP_BITS);

/// First column of each accumulator.
///
/// The first serves `t = x·y` and the identity for `x'`; the second serves `w = D·t` and
/// the identity for `y'`.
pub(super) const ACC_BASE: [usize; 2] = [NIBBLE_BASE + NIBBLES, NIBBLE_BASE + NIBBLES + ACC_GROUPS];

/// Number of bits in a bus limb.  The canonical-form check adds a carry bit on top of a limb
/// (`limb + carry · 2^width`), and that sum must stay below the field modulus, or the check
/// wraps and accepts a second decomposition of the same value.
pub(super) const BUS_LIMB_BITS: usize = 29;

/// Number of limbs of a bus.
pub(super) const BUS_LIMBS: usize = FIELD_BITS.div_ceil(BUS_LIMB_BITS);

/// First column of the bus that holds the accumulator's `x`.
pub(super) const BUS_X_BASE: usize = ACC_BASE[1] + ACC_GROUPS;

/// Column of the digit register.
pub(super) const DIGITS_COL: usize = BUS_X_BASE + BUS_LIMBS;

/// Columns of the bus that holds the accumulator's `y`: what is left before the payload
/// register, then the columns the scalar multiplication adds to the trace.
pub(super) const BUS_Y_COLS: [usize; BUS_LIMBS] = {
    let mut cols = [0; BUS_LIMBS];
    let mut i = 0;
    while i < BUS_LIMBS {
        let before_payload = PAYLOAD_BASE - (DIGITS_COL + 1);
        cols[i] = if i < before_payload {
            DIGITS_COL + 1 + i
        } else {
            SCALAR_MUL_EXTRA_BASE + i - before_payload
        };
        i += 1;
    }
    cols
};

const _: () = {
    assert!(PAYLOAD_BASE - (DIGITS_COL + 1) + SCALAR_MUL_EXTRA_COLS == BUS_LIMBS);
    assert!(CANONICAL_CARRY_BASE + BUS_LIMBS <= HOT_BASE);
    // The canonical-form check sums below `2^(BUS_LIMB_BITS + 1)`, which must not reach p.
    assert!(1_u64 << (BUS_LIMB_BITS + 1) < 2_130_706_433);
    assert!(X_SHAPE.bits() <= HOT_BASE && Y_SHAPE.bits() <= HOT_BASE);
};

// ─── Periodic columns ────────────────────────────────────────────────────────

/// 1 on the first row of the scalar multiplication, 0 elsewhere.
pub(super) const PERIODIC_START: usize = PERIODIC_SHA_WIDTH;

/// First of [`STEP_ROWS`] selectors: selector `i` is 1 on the rows of phase `i`.
pub(super) const PERIODIC_PHASE_BASE: usize = PERIODIC_START + 1;

/// 1 on [`FINAL_X_ROW`], 0 elsewhere.
pub(super) const PERIODIC_FINAL_X: usize = PERIODIC_PHASE_BASE + STEP_ROWS;

/// 1 on [`FINAL_Y_ROW`], 0 elsewhere.
pub(super) const PERIODIC_FINAL_Y: usize = PERIODIC_FINAL_X + 1;

/// 1 on the [`PHASE_T`] row of a step that starts a scalar limb, 0 elsewhere.
pub(super) const PERIODIC_LIMB_START: usize = PERIODIC_FINAL_Y + 1;

/// First of [`SCALAR_LIMBS`] selectors: selector `i` is 1 on the [`PHASE_CHECK_T`] row of
/// the step that completes scalar limb `i`.
pub(super) const PERIODIC_LIMB_CHECK_BASE: usize = PERIODIC_LIMB_START + 1;

/// First column of the first table slot; see [`table_col`].
///
/// A slot holds one constant of every table point of the row's step, as nibbles:
/// `D` on [`PHASE_T`], `Y` on [`PHASE_X_IN`] and `X` on [`PHASE_Y_IN`].
pub(super) const PERIODIC_TABLE_P_BASE: usize = PERIODIC_LIMB_CHECK_BASE + SCALAR_LIMBS;

/// First column of the second table slot: `X` on [`PHASE_X_IN`] and `Y` on [`PHASE_Y_IN`].
pub(super) const PERIODIC_TABLE_Q_BASE: usize = PERIODIC_TABLE_P_BASE + WINDOW_ENTRIES * NIBBLES;

/// Total number of periodic columns.
pub(super) const PERIODIC_WIDTH: usize = PERIODIC_TABLE_Q_BASE + WINDOW_ENTRIES * NIBBLES;

/// The periodic column of `nibble` of table point `entry`, in the slot starting at `base`.
pub(super) fn table_col(base: usize, entry: usize, nibble: usize) -> usize {
    base + entry * NIBBLES + nibble
}

// ─── Scalar windows ──────────────────────────────────────────────────────────

/// Number of 16-bit limbs of the scalar in the payload register.
pub(super) const SCALAR_LIMBS: usize = 16;

/// Number of steps that consume one scalar limb, most significant window first.
pub(super) const STEPS_PER_LIMB: usize = WINDOW_COUNT / SCALAR_LIMBS;

/// The scalar window that step `step` adds, counted from the least significant.
///
/// Steps follow the payload register, whose limbs hold the digest as big-endian words,
/// while the scalar reads the same bytes little-endian.
pub(super) fn step_window(step: usize) -> usize {
    let (limb_index, position) = (step / STEPS_PER_LIMB, step % STEPS_PER_LIMB);
    let (word, limb) = (limb_index / 4, limb_index % 4);
    // The digest byte that holds the upper half of this limb.
    let byte = 8 * word + 6 - 2 * limb;
    [2 * byte + 1, 2 * byte, 2 * byte + 3, 2 * byte + 2][position]
}

// ─── Carry rows ──────────────────────────────────────────────────────────────

/// How a check row stores the quotient and the carries of its identity.
///
/// Each is a field of `width` bits holding its value plus `offset`, so it ranges over
/// `[−offset, 2^width − offset)`.  The fields follow one another from column 0: the carry
/// out of each group but the last, then the quotient.
///
/// Soundness needs the two sides of every carry equation to differ by less than the field
/// modulus over these ranges, so that an equation holding in the field holds over the
/// integers.  A unit test checks that against the coefficient bounds of each identity.
#[derive(Clone, Copy, Debug)]
pub(super) struct CarryShape {
    pub(super) width: usize,
    pub(super) offset: u32,
}

impl CarryShape {
    /// Number of bit columns the shape takes.
    pub(super) const fn bits(self) -> usize {
        ACC_GROUPS * self.width
    }
}

/// Number of carries of an identity: one out of every group but the last.
pub(super) const CARRIES: usize = ACC_GROUPS - 1;

/// Largest coefficient a product of bits and nibbles puts on one bit position, after folding.
pub(super) const PRODUCT_BOUND: u32 = 15 * 19 * NIBBLES as u32;

/// Slack the offsets leave below the smallest coefficient, for the quotient's own terms.
const SHAPE_SLACK: u32 = 512;

/// Shape for `t = x·y` and `w = D·t`: one product, minus a value.
pub(super) const PRODUCT_SHAPE: CarryShape = CarryShape {
    width: 15,
    offset: SHAPE_SLACK,
};

/// Shape for `x' + x'·w − x·Y − y·X`.
pub(super) const X_SHAPE: CarryShape = CarryShape {
    width: 16,
    offset: 2 * PRODUCT_BOUND + SHAPE_SLACK,
};

/// Shape for `y' − y'·w − y·Y − x·X`.
pub(super) const Y_SHAPE: CarryShape = CarryShape {
    width: 16,
    offset: 3 * PRODUCT_BOUND + SHAPE_SLACK,
};

/// Group that takes the `−quotient · 2²⁵⁵` term of `quotient · q`.
pub(super) const QUOTIENT_GROUP: usize = FIELD_BITS / GROUP_BITS;

/// Weight of the quotient within [`QUOTIENT_GROUP`].
pub(super) const QUOTIENT_WEIGHT: u32 = 1 << (FIELD_BITS % GROUP_BITS);

// ─── Arithmetic shared by the constraints and the trace builder ──────────────

/// One accumulator's worth of values.
pub(super) type Groups<R> = [R; ACC_GROUPS];

/// `Σ bits[i] · 2^i`.
pub(super) fn pack<R: PrimeCharacteristicRing>(bits: &[R]) -> R {
    let mut value = R::ZERO;
    for (i, bit) in bits.iter().enumerate() {
        value += bit.clone() * R::from_u32(1 << i);
    }
    value
}

/// The `width`-bit digits of a value given as bits, least significant first.
pub(super) fn digits<R: PrimeCharacteristicRing>(bits: &[R], width: usize) -> Vec<R> {
    bits.chunks(width).map(pack).collect()
}

/// The accumulator terms of a value given as bits.
pub(super) fn value_groups<R: PrimeCharacteristicRing>(bits: &[R]) -> Groups<R> {
    let groups = digits(bits, GROUP_BITS);
    core::array::from_fn(|group| groups[group].clone())
}

/// The accumulator terms of the product of a value given as bits and a value given as nibbles.
pub(super) fn product_groups<R: PrimeCharacteristicRing>(bits: &[R], nibbles: &[R]) -> Groups<R> {
    // nibble · weight, for every weight a position can have within its group, and the
    // same times 19 for the positions that fold.
    let scaled = |factor: u32| -> Vec<[R; GROUP_BITS]> {
        nibbles
            .iter()
            .map(|nibble| {
                core::array::from_fn(|shift| nibble.clone() * R::from_u32(factor << shift))
            })
            .collect()
    };
    let (direct, folded) = (scaled(1), scaled(19));

    let mut groups: Groups<R> = core::array::from_fn(|_| R::ZERO);
    for (i, bit) in bits.iter().enumerate() {
        let mut partial: Groups<R> = core::array::from_fn(|_| R::ZERO);
        for nibble in 0..nibbles.len() {
            let position = i + 4 * nibble;
            let (position, terms) = if position < FIELD_BITS {
                (position, &direct)
            } else {
                (position - FIELD_BITS, &folded)
            };
            partial[position / GROUP_BITS] += terms[nibble][position % GROUP_BITS].clone();
        }
        for (group, partial) in groups.iter_mut().zip(partial) {
            *group += bit.clone() * partial;
        }
    }
    groups
}

// ─── Periodic columns ────────────────────────────────────────────────────────

/// The nibbles of a field element as field elements, least significant first.
pub(super) fn nibbles_of(value: &num_bigint::BigUint) -> [KoalaBear; NIBBLES] {
    core::array::from_fn(|nibble| {
        let digit = (0..4).fold(0, |digit, bit| {
            digit | u32::from(value.bit((4 * nibble + bit) as u64)) << bit
        });
        KoalaBear::from_u32(digit)
    })
}

/// Fills the periodic columns of the scalar multiplication.
pub(super) fn fill_periodic_columns(columns: &mut [Vec<KoalaBear>]) {
    columns[PERIODIC_START][FIRST_ROW] = KoalaBear::ONE;
    columns[PERIODIC_FINAL_X][FINAL_X_ROW] = KoalaBear::ONE;
    columns[PERIODIC_FINAL_Y][FINAL_Y_ROW] = KoalaBear::ONE;

    for step in 0..WINDOW_COUNT {
        let first_row = FIRST_ROW + step * STEP_ROWS;
        for phase in 0..STEP_ROWS {
            if first_row + phase != FINAL_X_ROW {
                columns[PERIODIC_PHASE_BASE + phase][first_row + phase] = KoalaBear::ONE;
            }
        }

        let (limb, position) = (step / STEPS_PER_LIMB, step % STEPS_PER_LIMB);
        if position == 0 {
            columns[PERIODIC_LIMB_START][first_row + PHASE_T] = KoalaBear::ONE;
        }
        if position == STEPS_PER_LIMB - 1 {
            columns[PERIODIC_LIMB_CHECK_BASE + limb][first_row + PHASE_CHECK_T] = KoalaBear::ONE;
        }

        for (entry, point) in base_table()[step_window(step)].iter().enumerate() {
            let (x, y) = (nibbles_of(&point.point.x), nibbles_of(&point.point.y));
            for (phase, slot, constant) in [
                (PHASE_T, PERIODIC_TABLE_P_BASE, nibbles_of(&point.dxy)),
                (PHASE_X_IN, PERIODIC_TABLE_P_BASE, y),
                (PHASE_X_IN, PERIODIC_TABLE_Q_BASE, x),
                (PHASE_Y_IN, PERIODIC_TABLE_P_BASE, x),
                (PHASE_Y_IN, PERIODIC_TABLE_Q_BASE, y),
            ] {
                for (nibble, value) in constant.into_iter().enumerate() {
                    columns[table_col(slot, entry, nibble)][first_row + phase] = value;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_field::PrimeField32;

    /// The canonical-form check of a bus limb reads
    /// `limb + carry · 2^width = column + addend + carry_in`.  Both sides must stay below the
    /// field modulus, or the equation holds modulo p for a decomposition that is not the
    /// value's own.
    #[test]
    fn canonical_check_cannot_wrap() {
        let modulus = u64::from(KoalaBear::ORDER_U32);
        for limb in 0..BUS_LIMBS {
            let width = BUS_LIMB_BITS.min(VALUE_BITS - limb * BUS_LIMB_BITS);
            let left = (1_u64 << width) - 1 + (1_u64 << width);
            let right = (1_u64 << BUS_LIMB_BITS) - 1 + 19 + 1;
            assert!(left < modulus && right < modulus, "limb {limb} can wrap");
        }
        // 30-bit limbs, the former choice, would wrap.
        assert!((1_u64 << 30) - 1 + (1_u64 << 30) >= modulus);
    }

    #[test]
    fn steps_cover_every_window_once() {
        let mut seen = [false; WINDOW_COUNT];
        for step in 0..WINDOW_COUNT {
            seen[step_window(step)] = true;
        }

        assert!(seen.iter().all(|&window| window));
    }

    /// Every carry equation reads `group + carry_in = 2^GROUP_BITS · carry_out`.  Over the
    /// ranges the bit columns allow, the two sides must differ by less than the field
    /// modulus, and the honest carries and quotient must fit their fields.
    #[test]
    fn carry_shapes_are_sound_and_complete() {
        let product = i64::from(PRODUCT_BOUND);
        // Per bit position: the smallest and largest coefficient of each identity.
        for (shape, lowest, highest) in [
            (PRODUCT_SHAPE, -1, product),
            (X_SHAPE, -2 * product, product + 1),
            (Y_SHAPE, -3 * product, 1),
        ] {
            let offset = i64::from(shape.offset);
            let (field_min, field_max) = (-offset, (1_i64 << shape.width) - 1 - offset);
            // The quotient's own terms: 19 times it in the lowest group, and its weight
            // in the group that holds bit 255.
            let quotient_terms = 19 * field_min.abs().max(field_max);
            let weight = (1_i64 << GROUP_BITS) - 1;
            let (group_min, group_max) = (
                lowest * weight - quotient_terms,
                highest * weight + quotient_terms,
            );

            let most_negative = group_min + field_min - (field_max << GROUP_BITS);
            let most_positive = group_max + field_max - (field_min << GROUP_BITS);
            let modulus = i64::from(KoalaBear::ORDER_U32);
            assert!(most_positive < modulus && -most_negative < modulus);

            // An honest carry or quotient is at most one coefficient, plus a little for
            // the quotient's terms.
            let slack = i64::from(SHAPE_SLACK) / 2;
            assert!(lowest - slack >= field_min && highest + slack <= field_max);
        }
    }
}
