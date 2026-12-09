//! Constraints of the scalar-multiplication rows.  The `scalar_mul` module describes the
//! rows, the registers and the identities these constraints enforce.

use alloc::vec::Vec;

use p3_air::{AirBuilder, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::KoalaBear;

use crate::WINDOW_ENTRIES;
use crate::columns::PAYLOAD_BASE;
use crate::scalar_mul::{
    ACC_BASE, ACC_GROUPS, BUS_LIMB_BITS, BUS_LIMBS, BUS_X_BASE, BUS_Y_COLS, CANONICAL_CARRY_BASE,
    CARRIES, CarryShape, DIGITS_COL, GROUP_BITS, Groups, HOT_BASE, NIBBLE_BASE, NIBBLES,
    PERIODIC_FINAL_X, PERIODIC_FINAL_Y, PERIODIC_LIMB_CHECK_BASE, PERIODIC_LIMB_START,
    PERIODIC_PHASE_BASE, PERIODIC_START, PERIODIC_TABLE_P_BASE, PERIODIC_TABLE_Q_BASE,
    PHASE_CHECK_T, PHASE_CHECK_W, PHASE_CHECK_X, PHASE_CHECK_Y, PHASE_T, PHASE_W, PHASE_X_IN,
    PHASE_X_OUT, PHASE_XY, PHASE_Y_IN, PHASE_Y_OUT, PRODUCT_SHAPE, QUOTIENT_GROUP, QUOTIENT_WEIGHT,
    SCALAR_LIMBS, STEP_ROWS, VALUE_BITS, X_SHAPE, Y_SHAPE, digits, pack, product_groups_in,
    table_col, value_groups,
};

/// Number of public values that bind the public key: the limbs of `y`, then the parity of `x`.
pub const PUBLIC_KEY_VALUES: usize = BUS_LIMBS + 1;

/// Number of sections [`eval_scalar_mul_section`] splits the constraints into: the pieces of
/// the next-accumulator constraints, then four more.
pub const SCALAR_MUL_SECTIONS: usize = ACCUMULATOR_PIECES + 4;

/// A group of accumulator terms that a next-accumulator constraint adds.
#[derive(Clone, Copy)]
enum Term {
    /// The current value of accumulator `slot`.
    Acc(usize),
    /// The row's value, as accumulator groups.
    Value,
    /// The product of the row's value and the nibble register.
    ByNibbles,
    /// The product of the row's value and the selected constant of the first table slot.
    ByP,
    /// The product of the row's value and the selected constant of the second table slot.
    ByQ,
}

/// A constraint that gives an accumulator its value on the row after a phase: `(phase, slot,
/// signed terms)`.
type NextAccumulator = (usize, usize, &'static [(i32, Term)]);

/// The next-accumulator constraints, in the order they are folded.
const NEXT_ACCUMULATORS: [NextAccumulator; 13] = [
    // t = x·y closes; w = D·t opens.
    (PHASE_T, 0, &[(1, Term::Acc(0)), (-1, Term::Value)]),
    (PHASE_T, 1, &[(1, Term::ByP)]),
    (PHASE_CHECK_T, 1, &[(1, Term::Acc(1))]),
    (PHASE_W, 1, &[(1, Term::Acc(1)), (-1, Term::Value)]),
    // Both right-hand sides: −(x·Y + y·X) and −(x·X + y·Y).
    (PHASE_X_IN, 0, &[(-1, Term::ByP)]),
    (PHASE_X_IN, 1, &[(-1, Term::ByQ)]),
    (PHASE_Y_IN, 0, &[(1, Term::Acc(0)), (-1, Term::ByP)]),
    (PHASE_Y_IN, 1, &[(1, Term::Acc(1)), (-1, Term::ByQ)]),
    // x' + x'·w and y' − y'·w join them.
    (
        PHASE_X_OUT,
        0,
        &[(1, Term::Acc(0)), (1, Term::Value), (1, Term::ByNibbles)],
    ),
    (PHASE_X_OUT, 1, &[(1, Term::Acc(1))]),
    (PHASE_CHECK_X, 1, &[(1, Term::Acc(1))]),
    (
        PHASE_Y_OUT,
        1,
        &[(1, Term::Acc(1)), (1, Term::Value), (-1, Term::ByNibbles)],
    ),
    // t' = x'·y' opens.
    (PHASE_XY, 0, &[(1, Term::ByNibbles)]),
];

/// How the entries of [`NEXT_ACCUMULATORS`] are cut into pieces, in order: the first entry,
/// the number of entries, and whether the piece is cut by groups.
///
/// An entry with a product is the costly one, so it is cut into [`GROUP_CHUNKS`] pieces of
/// groups, and the entries between them are cheap and each run stays whole.  Cutting by
/// groups keeps the order the constraints are folded in: an entry's groups follow one
/// another.
const PIECE_PLAN: [(usize, usize, bool); 11] = [
    (0, 1, false),
    (1, 1, true),
    (2, 2, false),
    (4, 1, true),
    (5, 1, true),
    (6, 1, true),
    (7, 1, true),
    (8, 1, true),
    (9, 2, false),
    (11, 1, true),
    (12, 1, true),
];

/// The groups of one chunk of a product entry.
const GROUP_CHUNK: usize = ACC_GROUPS.div_ceil(GROUP_CHUNKS);
/// The pieces a product entry is cut into.
const GROUP_CHUNKS: usize = 2;

/// The number of pieces of the next-accumulator constraints.
const ACCUMULATOR_PIECES: usize = {
    let mut pieces = 0;
    let mut i = 0;
    while i < PIECE_PLAN.len() {
        pieces += if PIECE_PLAN[i].2 { GROUP_CHUNKS } else { 1 };
        i += 1;
    }
    pieces
};

/// The entries and the groups that piece `piece` of the next-accumulator constraints adds.
fn accumulator_piece(piece: usize) -> (core::ops::Range<usize>, core::ops::Range<usize>) {
    let mut first_piece = 0;
    for &(first, count, chunked) in &PIECE_PLAN {
        let pieces = if chunked { GROUP_CHUNKS } else { 1 };
        if piece < first_piece + pieces {
            let chunk = piece - first_piece;
            let groups = if chunked {
                chunk * GROUP_CHUNK..((chunk + 1) * GROUP_CHUNK).min(ACC_GROUPS)
            } else {
                0..ACC_GROUPS
            };
            return (first..first + count, groups);
        }
        first_piece += pieces;
    }
    panic!("there is no such piece of the next-accumulator constraints");
}

fn phase<AB: AirBuilder<F = KoalaBear>>(builder: &AB, phase: usize) -> AB::Expr {
    builder.periodic_values()[PERIODIC_PHASE_BASE + phase].into()
}

fn phases<AB: AirBuilder<F = KoalaBear>>(builder: &AB, phases: &[usize]) -> AB::Expr {
    phases.iter().map(|&p| phase(builder, p)).sum()
}

fn all_phases_but<AB: AirBuilder<F = KoalaBear>>(builder: &AB, skipped: usize) -> AB::Expr {
    (0..STEP_ROWS)
        .filter(|&p| p != skipped)
        .map(|p| phase(builder, p))
        .sum()
}

fn periodic<AB: AirBuilder<F = KoalaBear>>(builder: &AB, col: usize) -> AB::Expr {
    builder.periodic_values()[col].into()
}

/// The cells `cols` of `row`, as expressions.
fn exprs<AB: AirBuilder<F = KoalaBear>>(
    row: &[AB::Var],
    cols: core::ops::Range<usize>,
) -> Vec<AB::Expr> {
    cols.map(|col| row[col].into()).collect()
}

/// The selected table point's constant in a slot, as nibbles.
fn selected<AB: AirBuilder<F = KoalaBear>>(
    builder: &AB,
    hot: &[AB::Expr],
    slot: usize,
) -> Vec<AB::Expr> {
    (0..NIBBLES)
        .map(|nibble| {
            hot.iter()
                .enumerate()
                .map(|(entry, hot)| hot.clone() * periodic(builder, table_col(slot, entry, nibble)))
                .sum()
        })
        .collect()
}

/// Accumulator `slot` of the row, as groups.
fn acc<AB: AirBuilder<F = KoalaBear>>(local: &[AB::Var], slot: usize) -> Groups<AB::Expr> {
    core::array::from_fn(|group| local[ACC_BASE[slot] + group].into())
}

/// Adds the constraints of one section of the scalar multiplication, in the order of the
/// whole: the next-accumulator constraints in pieces, the carry chains, the
/// registers, the table selection with the scalar, and the first and final rows.
///
/// `public_key` holds the [`PUBLIC_KEY_VALUES`] public values of the key.
///
/// # Panics
///
/// If `section` is not below [`SCALAR_MUL_SECTIONS`].
pub fn eval_scalar_mul_section<AB: AirBuilder<F = KoalaBear>>(
    builder: &mut AB,
    section: usize,
    public_key: &[AB::PublicVar],
) {
    match section {
        s if s < ACCUMULATOR_PIECES => {
            let (entries, groups) = accumulator_piece(s);
            eval_accumulators(builder, entries, groups);
        }
        s => match s - ACCUMULATOR_PIECES {
            0 => eval_carry_chains(builder),
            1 => eval_registers(builder),
            2 => eval_table_selection(builder),
            3 => eval_first_and_final_rows(builder, public_key),
            _ => panic!("there is no such section of the scalar multiplication"),
        },
    }
}

/// The groups that `terms` stand for, and that are cached in `cache`.
struct Products<AB: AirBuilder<F = KoalaBear>> {
    value: Option<Groups<AB::Expr>>,
    by_nibbles: Option<Groups<AB::Expr>>,
    by_slot_p: Option<Groups<AB::Expr>>,
    by_slot_q: Option<Groups<AB::Expr>>,
}

#[inline(never)]
fn eval_accumulators<AB: AirBuilder<F = KoalaBear>>(
    builder: &mut AB,
    entries: core::ops::Range<usize>,
    groups: core::ops::Range<usize>,
) {
    let main = builder.main();
    let (local, next) = (main.current_slice(), main.next_slice());
    let bits = exprs::<AB>(local, 0..VALUE_BITS);
    let hot = exprs::<AB>(local, HOT_BASE..HOT_BASE + WINDOW_ENTRIES);

    let mut products = Products::<AB> {
        value: None,
        by_nibbles: None,
        by_slot_p: None,
        by_slot_q: None,
    };
    for &(on, slot, terms) in &NEXT_ACCUMULATORS[entries] {
        for &(_, term) in terms {
            match term {
                Term::Value if products.value.is_none() => {
                    products.value = Some(value_groups(&bits));
                }
                Term::ByNibbles if products.by_nibbles.is_none() => {
                    let nibbles = exprs::<AB>(local, NIBBLE_BASE..NIBBLE_BASE + NIBBLES);
                    products.by_nibbles = Some(product_groups_in(&bits, &nibbles, groups.clone()));
                }
                Term::ByP if products.by_slot_p.is_none() => {
                    let slot = selected(builder, &hot, PERIODIC_TABLE_P_BASE);
                    products.by_slot_p = Some(product_groups_in(&bits, &slot, groups.clone()));
                }
                Term::ByQ if products.by_slot_q.is_none() => {
                    let slot = selected(builder, &hot, PERIODIC_TABLE_Q_BASE);
                    products.by_slot_q = Some(product_groups_in(&bits, &slot, groups.clone()));
                }
                _ => {}
            }
        }

        let on = phase(builder, on);
        let mut rows = builder.when(on);
        for group in groups.clone() {
            let expected: AB::Expr = terms
                .iter()
                .map(|&(sign, term)| {
                    let value: AB::Expr = match term {
                        Term::Acc(slot) => local[ACC_BASE[slot] + group].into(),
                        Term::Value => products.value.as_ref().unwrap()[group].clone(),
                        Term::ByNibbles => products.by_nibbles.as_ref().unwrap()[group].clone(),
                        Term::ByP => products.by_slot_p.as_ref().unwrap()[group].clone(),
                        Term::ByQ => products.by_slot_q.as_ref().unwrap()[group].clone(),
                    };
                    value * KoalaBear::from_i32(sign)
                })
                .sum();
            rows.assert_eq(next[ACC_BASE[slot] + group], expected);
        }
    }
}

/// An identity is a multiple of the field modulus on its check row.
#[inline(never)]
fn eval_carry_chains<AB: AirBuilder<F = KoalaBear>>(builder: &mut AB) {
    let main = builder.main();
    let local = main.current_slice();
    for (on, slot, shape) in [
        (PHASE_CHECK_T, 0, PRODUCT_SHAPE),
        (PHASE_CHECK_W, 1, PRODUCT_SHAPE),
        (PHASE_CHECK_X, 0, X_SHAPE),
        (PHASE_CHECK_Y, 1, Y_SHAPE),
    ] {
        let on = phase(builder, on);
        assert_carry_chain(builder, on, local, acc::<AB>(local, slot), shape);
    }
}

/// The nibble register and the buses.
#[inline(never)]
fn eval_registers<AB: AirBuilder<F = KoalaBear>>(builder: &mut AB) {
    let main = builder.main();
    let (local, next) = (main.current_slice(), main.next_slice());
    let bits = exprs::<AB>(local, 0..VALUE_BITS);

    // The nibble register takes the digits of `w` and of `y'` from their bit rows, and
    // keeps them until the last row that multiplies by them.
    let value_nibbles = digits(&bits, 4);
    let load_nibbles = phases(builder, &[PHASE_W, PHASE_Y_OUT]);
    let keep_nibbles = phases(
        builder,
        &[
            PHASE_CHECK_W,
            PHASE_X_IN,
            PHASE_Y_IN,
            PHASE_X_OUT,
            PHASE_CHECK_X,
            PHASE_CHECK_Y,
        ],
    );
    for (nibble, digit) in value_nibbles.into_iter().enumerate() {
        let col = NIBBLE_BASE + nibble;
        builder
            .when(load_nibbles.clone())
            .assert_eq(next[col], digit);
        builder
            .when(keep_nibbles.clone())
            .assert_eq(next[col], local[col]);
    }

    // A bus takes the limbs of the sum, keeps them, and every later row that holds the
    // same coordinate as bits must agree with it.
    let bus_x_cols: [usize; BUS_LIMBS] = core::array::from_fn(|limb| BUS_X_BASE + limb);
    let value_limbs = digits(&bits, BUS_LIMB_BITS);
    let final_x: AB::Expr = periodic(builder, PERIODIC_FINAL_X);
    for (cols, load, keep, read) in [
        (
            &bus_x_cols[..],
            phase(builder, PHASE_X_OUT),
            all_phases_but(builder, PHASE_X_OUT),
            phases(builder, &[PHASE_X_IN, PHASE_XY]),
        ),
        (
            &BUS_Y_COLS[..],
            phase(builder, PHASE_Y_OUT),
            all_phases_but(builder, PHASE_Y_OUT) + final_x,
            phase(builder, PHASE_Y_IN),
        ),
    ] {
        for (&col, limb) in cols.iter().zip(&value_limbs) {
            builder
                .when(load.clone())
                .assert_eq(next[col], limb.clone());
            builder.when(keep.clone()).assert_eq(next[col], local[col]);
            builder
                .when(read.clone())
                .assert_eq(local[col], limb.clone());
        }
    }
}

/// One table point is selected per step, and the digit register assembles the scalar.
#[inline(never)]
fn eval_table_selection<AB: AirBuilder<F = KoalaBear>>(builder: &mut AB) {
    let main = builder.main();
    let (local, next) = (main.current_slice(), main.next_slice());
    let hot = exprs::<AB>(local, HOT_BASE..HOT_BASE + WINDOW_ENTRIES);

    // One table point is selected per step, and stays selected while its constants are read.
    let on = phase(builder, PHASE_T);
    builder
        .when(on)
        .assert_one(hot.iter().cloned().sum::<AB::Expr>());
    let keep_hot = phases(
        builder,
        &[PHASE_T, PHASE_CHECK_T, PHASE_W, PHASE_CHECK_W, PHASE_X_IN],
    );
    for entry in 0..WINDOW_ENTRIES {
        builder
            .when(keep_hot.clone())
            .assert_eq(next[HOT_BASE + entry], local[HOT_BASE + entry]);
    }

    // The digit register assembles the selected entries of consecutive steps into one
    // scalar limb, most significant window first, and the limb must be the payload's.
    let digit: AB::Expr = hot
        .iter()
        .enumerate()
        .map(|(entry, hot)| hot.clone() * KoalaBear::from_usize(entry))
        .sum();
    let continues = AB::Expr::ONE - periodic(builder, PERIODIC_LIMB_START);
    let on = phase(builder, PHASE_T);
    builder.when(on).assert_eq(
        next[DIGITS_COL],
        continues * local[DIGITS_COL] * KoalaBear::from_usize(WINDOW_ENTRIES) + digit,
    );
    let on = all_phases_but(builder, PHASE_T);
    builder
        .when(on)
        .assert_eq(next[DIGITS_COL], local[DIGITS_COL]);
    let limb_checks: AB::Expr = (0..SCALAR_LIMBS)
        .map(|limb| {
            periodic(builder, PERIODIC_LIMB_CHECK_BASE + limb)
                * (local[DIGITS_COL] - local[PAYLOAD_BASE + limb])
        })
        .sum();
    builder.assert_zero(limb_checks);
}

/// The first row, the final rows and the public key.
#[inline(never)]
fn eval_first_and_final_rows<AB: AirBuilder<F = KoalaBear>>(
    builder: &mut AB,
    public_key: &[AB::PublicVar],
) {
    let main = builder.main();
    let local = main.current_slice();
    let bits = exprs::<AB>(local, 0..VALUE_BITS);
    let bus_x_cols: [usize; BUS_LIMBS] = core::array::from_fn(|limb| BUS_X_BASE + limb);
    let value_limbs = digits(&bits, BUS_LIMB_BITS);

    // The accumulator starts at the neutral element (0, 1), whose `t` is 0.
    let on = periodic(builder, PERIODIC_START);
    let mut start = builder.when(on);
    for group in 0..ACC_GROUPS {
        start.assert_zero(local[ACC_BASE[0] + group]);
    }
    for limb in 0..BUS_LIMBS {
        start.assert_zero(local[bus_x_cols[limb]]);
        start.assert_eq(local[BUS_Y_COLS[limb]], KoalaBear::from_bool(limb == 0));
    }

    // A final row holds `coordinate + 19` as 255 bits, which only a coordinate below the
    // modulus allows.  That pins the encoding the public key is compared with.
    for (on, cols) in [
        (periodic(builder, PERIODIC_FINAL_X), &bus_x_cols[..]),
        (periodic(builder, PERIODIC_FINAL_Y), &BUS_Y_COLS[..]),
    ] {
        let mut row = builder.when(on);
        let mut carry_in = AB::Expr::ZERO;
        for (limb, (&col, sum)) in cols.iter().zip(&value_limbs).enumerate() {
            let width = BUS_LIMB_BITS.min(VALUE_BITS - limb * BUS_LIMB_BITS);
            let carry_out: AB::Expr = local[CANONICAL_CARRY_BASE + limb].into();
            let addend = KoalaBear::from_u32(if limb == 0 { 19 } else { 0 });
            row.assert_eq(
                sum.clone() + carry_out.clone() * KoalaBear::from_u32(1 << width),
                local[col] + addend + carry_in,
            );
            carry_in = carry_out;
        }
        row.assert_zero(carry_in);
    }

    // The public key is `y` with the parity of `x` on top.  The row for `x` holds `x + 19`,
    // whose lowest bit is the opposite of the parity.
    let on = periodic(builder, PERIODIC_FINAL_X);
    builder
        .when(on)
        .assert_eq(public_key[BUS_LIMBS], AB::Expr::ONE - bits[0].clone());
    let on = periodic(builder, PERIODIC_FINAL_Y);
    let mut y_row = builder.when(on);
    for limb in 0..BUS_LIMBS {
        y_row.assert_eq(public_key[limb], local[BUS_Y_COLS[limb]]);
    }
}

/// Requires the accumulator `acc` to be a multiple of the field modulus, on the rows `on`
/// selects.
///
/// The row holds the quotient and the carry out of each group, as [`CarryShape`] lays them
/// out.  With `q = 2²⁵⁵ − 19`, subtracting `quotient · q` adds `19 · quotient` to the lowest
/// group and takes `quotient` away at bit 255; what remains must carry out to nothing.
fn assert_carry_chain<AB: AirBuilder<F = KoalaBear>>(
    builder: &mut AB,
    on: AB::Expr,
    local: &[AB::Var],
    acc: Groups<AB::Expr>,
    shape: CarryShape,
) {
    let field = |index: usize| -> AB::Expr {
        let bits: Vec<AB::Expr> = (0..shape.width)
            .map(|bit| local[index * shape.width + bit].into())
            .collect();
        pack(&bits) - KoalaBear::from_u32(shape.offset)
    };
    let quotient = field(CARRIES);

    let mut rows = builder.when(on);
    let mut carry_in = AB::Expr::ZERO;
    for (group, terms) in acc.into_iter().enumerate() {
        let mut sum = terms + carry_in;
        if group == 0 {
            sum += quotient.clone() * KoalaBear::from_u32(19);
        }
        if group == QUOTIENT_GROUP {
            sum -= quotient.clone() * KoalaBear::from_u32(QUOTIENT_WEIGHT);
        }
        let carry_out = if group < CARRIES {
            field(group)
        } else {
            AB::Expr::ZERO
        };
        rows.assert_eq(
            sum,
            carry_out.clone() * KoalaBear::from_u32(1 << GROUP_BITS),
        );
        carry_in = carry_out;
    }
}
