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

use alloc::vec::Vec;

use p3_field::{Algebra, PrimeCharacteristicRing};
use p3_koala_bear::KoalaBear;

use crate::columns::{
    LIMB_BASE, PAYLOAD_BASE, PERIODIC_SHA_WIDTH, SCALAR_MUL_EXTRA_BASE, SCALAR_MUL_EXTRA_COLS,
    SEGMENT_ROWS,
};
use crate::{FIELD_BITS, SEGMENT_COUNT, WINDOW_COUNT, WINDOW_ENTRIES};

// ─── Rows ────────────────────────────────────────────────────────────────────

/// Number of rows a step takes.
pub const STEP_ROWS: usize = 11;

/// Number of rows of the scalar multiplication: every step, with the last step's
/// [`PHASE_XY`] row replaced by the two final rows.
pub const SCALAR_MUL_ROWS: usize = WINDOW_COUNT * STEP_ROWS + 1;

/// First row of the scalar multiplication.
pub const FIRST_ROW: usize = SEGMENT_COUNT * SEGMENT_ROWS;

/// Row that shows the final `x` is reduced and binds its parity.
pub const FINAL_X_ROW: usize = FIRST_ROW + WINDOW_COUNT * STEP_ROWS - 1;

/// Row that shows the final `y` is reduced and binds it.
pub const FINAL_Y_ROW: usize = FINAL_X_ROW + 1;

/// Row holding `t = x·y` of the accumulator, as bits.
pub const PHASE_T: usize = 0;
/// Carry row of `t = x·y`.
pub const PHASE_CHECK_T: usize = 1;
/// Row holding `w = D·t`, as bits.
pub const PHASE_W: usize = 2;
/// Carry row of `w = D·t`.
pub const PHASE_CHECK_W: usize = 3;
/// Row holding the accumulator's `x`, as bits.
pub const PHASE_X_IN: usize = 4;
/// Row holding the accumulator's `y`, as bits.
pub const PHASE_Y_IN: usize = 5;
/// Row holding the sum's `x'`, as bits.
pub const PHASE_X_OUT: usize = 6;
/// Carry row of the identity for `x'`.
pub const PHASE_CHECK_X: usize = 7;
/// Row holding the sum's `y'`, as bits.
pub const PHASE_Y_OUT: usize = 8;
/// Carry row of the identity for `y'`.
pub const PHASE_CHECK_Y: usize = 9;
/// Row holding `x'` as bits again, beside the nibbles of `y'`.
pub const PHASE_XY: usize = 10;

// ─── Columns ─────────────────────────────────────────────────────────────────

/// A value row holds its value in the first [`FIELD_BITS`] columns, least significant first.
pub const VALUE_BITS: usize = FIELD_BITS;

/// First of the carry bits of the addition `value + 19` that a final row performs.
pub const CANONICAL_CARRY_BASE: usize = VALUE_BITS;

/// First of the [`WINDOW_ENTRIES`] one-hot bits that select the step's table point.
///
/// They sit past the bits of the widest check row, so the rows from [`PHASE_T`] to
/// [`PHASE_Y_IN`] can all carry them.
pub const HOT_BASE: usize = LIMB_BASE - WINDOW_ENTRIES;

/// Number of four-bit digits of a field element.
pub const NIBBLES: usize = FIELD_BITS.div_ceil(4);

/// First column of the nibble register.
pub const NIBBLE_BASE: usize = LIMB_BASE;

/// Number of bits of an identity that one accumulator register collects.
pub const GROUP_BITS: usize = 14;

/// Number of registers of an accumulator.
pub const ACC_GROUPS: usize = FIELD_BITS.div_ceil(GROUP_BITS);

/// First column of each accumulator.
///
/// The first serves `t = x·y` and the identity for `x'`; the second serves `w = D·t` and
/// the identity for `y'`.
pub const ACC_BASE: [usize; 2] = [NIBBLE_BASE + NIBBLES, NIBBLE_BASE + NIBBLES + ACC_GROUPS];

/// Number of bits in a bus limb.  A limb must stay below the field modulus.
pub const BUS_LIMB_BITS: usize = 30;

/// Number of limbs of a bus.
pub const BUS_LIMBS: usize = FIELD_BITS.div_ceil(BUS_LIMB_BITS);

/// First column of the bus that holds the accumulator's `x`.
pub const BUS_X_BASE: usize = ACC_BASE[1] + ACC_GROUPS;

/// Column of the digit register.
pub const DIGITS_COL: usize = BUS_X_BASE + BUS_LIMBS;

/// Columns of the bus that holds the accumulator's `y`: what is left before the payload
/// register, then the columns the scalar multiplication adds to the trace.
pub const BUS_Y_COLS: [usize; BUS_LIMBS] = {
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
    assert!(X_SHAPE.bits() <= HOT_BASE && Y_SHAPE.bits() <= HOT_BASE);
};

// ─── Periodic columns ────────────────────────────────────────────────────────

/// 1 on the first row of the scalar multiplication, 0 elsewhere.
pub const PERIODIC_START: usize = PERIODIC_SHA_WIDTH;

/// First of [`STEP_ROWS`] selectors: selector `i` is 1 on the rows of phase `i`.
pub const PERIODIC_PHASE_BASE: usize = PERIODIC_START + 1;

/// 1 on [`FINAL_X_ROW`], 0 elsewhere.
pub const PERIODIC_FINAL_X: usize = PERIODIC_PHASE_BASE + STEP_ROWS;

/// 1 on [`FINAL_Y_ROW`], 0 elsewhere.
pub const PERIODIC_FINAL_Y: usize = PERIODIC_FINAL_X + 1;

/// 1 on the [`PHASE_T`] row of a step that starts a scalar limb, 0 elsewhere.
pub const PERIODIC_LIMB_START: usize = PERIODIC_FINAL_Y + 1;

/// First of [`SCALAR_LIMBS`] selectors: selector `i` is 1 on the [`PHASE_CHECK_T`] row of
/// the step that completes scalar limb `i`.
pub const PERIODIC_LIMB_CHECK_BASE: usize = PERIODIC_LIMB_START + 1;

/// First column of the first table slot; see [`table_col`].
///
/// A slot holds one constant of every table point of the row's step, as nibbles:
/// `D` on [`PHASE_T`], `Y` on [`PHASE_X_IN`] and `X` on [`PHASE_Y_IN`].
pub const PERIODIC_TABLE_P_BASE: usize = PERIODIC_LIMB_CHECK_BASE + SCALAR_LIMBS;

/// First column of the second table slot: `X` on [`PHASE_X_IN`] and `Y` on [`PHASE_Y_IN`].
pub const PERIODIC_TABLE_Q_BASE: usize = PERIODIC_TABLE_P_BASE + WINDOW_ENTRIES * NIBBLES;

/// Total number of periodic columns.
pub const PERIODIC_WIDTH: usize = PERIODIC_TABLE_Q_BASE + WINDOW_ENTRIES * NIBBLES;

/// The periodic column of `nibble` of table point `entry`, in the slot starting at `base`.
pub fn table_col(base: usize, entry: usize, nibble: usize) -> usize {
    base + entry * NIBBLES + nibble
}

// ─── Scalar windows ──────────────────────────────────────────────────────────

/// Number of 16-bit limbs of the scalar in the payload register.
pub const SCALAR_LIMBS: usize = 16;

/// Number of steps that consume one scalar limb, most significant window first.
pub const STEPS_PER_LIMB: usize = WINDOW_COUNT / SCALAR_LIMBS;

/// The scalar window that step `step` adds, counted from the least significant.
///
/// Steps follow the payload register, whose limbs hold the digest as big-endian words,
/// while the scalar reads the same bytes little-endian.
pub fn step_window(step: usize) -> usize {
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
pub struct CarryShape {
    pub width: usize,
    pub offset: u32,
}

impl CarryShape {
    /// Number of bit columns the shape takes.
    pub const fn bits(self) -> usize {
        ACC_GROUPS * self.width
    }
}

/// Number of carries of an identity: one out of every group but the last.
pub const CARRIES: usize = ACC_GROUPS - 1;

/// Largest coefficient a product of bits and nibbles puts on one bit position, after folding.
pub const PRODUCT_BOUND: u32 = 15 * 19 * NIBBLES as u32;

/// Slack the offsets leave below the smallest coefficient, for the quotient's own terms.
const SHAPE_SLACK: u32 = 512;

/// Shape for `t = x·y` and `w = D·t`: one product, minus a value.
pub const PRODUCT_SHAPE: CarryShape = CarryShape {
    width: 15,
    offset: SHAPE_SLACK,
};

/// Shape for `x' + x'·w − x·Y − y·X`.
pub const X_SHAPE: CarryShape = CarryShape {
    width: 16,
    offset: 2 * PRODUCT_BOUND + SHAPE_SLACK,
};

/// Shape for `y' − y'·w − y·Y − x·X`.
pub const Y_SHAPE: CarryShape = CarryShape {
    width: 16,
    offset: 3 * PRODUCT_BOUND + SHAPE_SLACK,
};

/// Group that takes the `−quotient · 2²⁵⁵` term of `quotient · q`.
pub const QUOTIENT_GROUP: usize = FIELD_BITS / GROUP_BITS;

/// Weight of the quotient within [`QUOTIENT_GROUP`].
pub const QUOTIENT_WEIGHT: u32 = 1 << (FIELD_BITS % GROUP_BITS);

// ─── Arithmetic shared by the constraints and the trace builder ──────────────

/// One accumulator's worth of values.
pub type Groups<R> = [R; ACC_GROUPS];

/// `Σ bits[i] · 2^i`.
pub fn pack<R: PrimeCharacteristicRing>(bits: &[R]) -> R {
    let mut value = R::ZERO;
    for (i, bit) in bits.iter().enumerate() {
        value += bit.clone() * R::from_u32(1 << i);
    }
    value
}

/// The `width`-bit digits of a value given as bits, least significant first.
pub fn digits<R: PrimeCharacteristicRing>(bits: &[R], width: usize) -> Vec<R> {
    bits.chunks(width).map(pack).collect()
}

/// The accumulator terms of a value given as bits.
pub fn value_groups<R: PrimeCharacteristicRing>(bits: &[R]) -> Groups<R> {
    let groups = digits(bits, GROUP_BITS);
    core::array::from_fn(|group| groups[group].clone())
}

/// The accumulator terms of the product of a value given as bits and a value given as nibbles.
pub fn product_groups<R: Algebra<KoalaBear>>(bits: &[R], nibbles: &[R]) -> Groups<R> {
    product_groups_in(bits, nibbles, 0..ACC_GROUPS)
}

/// [`product_groups`] for the groups in `wanted` only: the others are zero.
///
/// Each group costs about the same, so a verifier with little room can take the groups in
/// turn.
///
/// The product's term for group `g` is `sum_n nibbles[n] * S(n, g)`, where `S(n, g)` adds
/// the bits whose product with nibble `n` lands in group `g`, each with its weight.  The
/// weights are consecutive powers of two, so `S(n, g)` is a window of 14 consecutive bits
/// read as a number, and the bits that fold past bit 254 form a second window that comes
/// in times 19.  Every window is a difference of two suffix sums of the bits, which are
/// computed once, so the products of two field elements are the 64 of each group instead of
/// one for every bit.
pub fn product_groups_in<R: Algebra<KoalaBear>>(
    bits: &[R],
    nibbles: &[R],
    wanted: core::ops::Range<usize>,
) -> Groups<R> {
    let len = bits.len();
    // `suffix[j] = sum_{i >= j} 2^(i - j) bits[i]`, so that `suffix[len]` is zero.
    let mut suffix = alloc::vec![R::ZERO; len + 1];
    for j in (0..len).rev() {
        suffix[j] = bits[j].clone() + suffix[j + 1].double();
    }
    // The powers of two the windows scale by: up to the number of bits, and the shifts of the
    // windows that start before the first bit.
    let mut powers = Vec::with_capacity(len + 4 * NIBBLES);
    let mut power = KoalaBear::ONE;
    for _ in 0..len + 4 * NIBBLES {
        powers.push(power);
        power = power.double();
    }
    let two_to = |power: usize| powers[power];
    // `sum_{k < length} 2^k bits[start + k]`, for the bits that exist.
    let window = |start: isize, length: usize| -> R {
        let first = start.max(0) as usize;
        let end = (start + length as isize).clamp(0, len as isize) as usize;
        if first >= end {
            return R::ZERO;
        }
        let sum = suffix[first].clone() - suffix[end].clone() * two_to(end - first);
        if start < 0 {
            sum * two_to((-start) as usize)
        } else {
            sum
        }
    };

    let mut groups: Groups<R> = core::array::from_fn(|_| R::ZERO);
    for group in wanted {
        // Group `g` holds positions `14 g ..` of the sum, fewer in the last group.
        let direct_length = GROUP_BITS.min(FIELD_BITS - group * GROUP_BITS);
        for (n, nibble) in nibbles.iter().enumerate() {
            let start = (group * GROUP_BITS) as isize - 4 * n as isize;
            let mut terms = window(start, direct_length);
            // The folded bits sit 255 further on, and a position past bit 254 is worth 19
            // times its place; the last group has none.
            if group * GROUP_BITS + GROUP_BITS <= 252 + 4 {
                terms += window(start + FIELD_BITS as isize, GROUP_BITS) * KoalaBear::new(19);
            }
            groups[group] += nibble.clone() * terms;
        }
    }
    groups
}

/// The straightforward form of [`product_groups_in`], for the tests to compare it with.
#[cfg(test)]
fn product_groups_reference<R: PrimeCharacteristicRing>(bits: &[R], nibbles: &[R]) -> Groups<R> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use p3_field::PrimeField32;

    #[test]
    fn product_groups_match_the_straightforward_form() {
        // Arbitrary field elements stand in for bits and nibbles: the identity is
        // polynomial, so it holds for any values.
        let mut state = 0x9e37_79b9_u32;
        let mut next = || {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            KoalaBear::from_u32(state >> 1)
        };
        let bits: Vec<KoalaBear> = (0..VALUE_BITS).map(|_| next()).collect();
        let nibbles: Vec<KoalaBear> = (0..NIBBLES).map(|_| next()).collect();
        let reference = product_groups_reference(&bits, &nibbles);
        assert_eq!(product_groups(&bits, &nibbles), reference);
        // Taking the groups in turn gives the same terms.
        for wanted in [0..5, 5..10, 10..15, 15..ACC_GROUPS] {
            let part = product_groups_in(&bits, &nibbles, wanted.clone());
            for group in 0..ACC_GROUPS {
                let expected = if wanted.contains(&group) {
                    reference[group]
                } else {
                    KoalaBear::ZERO
                };
                assert_eq!(part[group], expected, "group {group} of {wanted:?}");
            }
        }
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
