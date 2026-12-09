//! Constraints of the scalar-multiplication rows.  The `scalar_mul` module describes the
//! rows, the registers and the identities these constraints enforce.

use alloc::vec::Vec;

use p3_air::AirBuilder;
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
    SCALAR_LIMBS, STEP_ROWS, VALUE_BITS, X_SHAPE, Y_SHAPE, digits, pack, product_groups, table_col,
    value_groups,
};

/// Number of public values that bind the public key: the limbs of `y`, then the parity of `x`.
pub const PUBLIC_KEY_VALUES: usize = BUS_LIMBS + 1;

/// Adds the constraints of the scalar multiplication.
///
/// `periodic` holds every periodic column of the row, and `public_key` the
/// [`PUBLIC_KEY_VALUES`] public values of the key.
pub fn eval_scalar_mul<AB: AirBuilder<F = KoalaBear>>(
    builder: &mut AB,
    local: &[AB::Var],
    next: &[AB::Var],
    periodic: &[AB::Expr],
    public_key: &[AB::PublicVar],
) {
    let phase = |phase: usize| periodic[PERIODIC_PHASE_BASE + phase].clone();
    let phases = |phases: &[usize]| phases.iter().map(|&p| phase(p)).sum::<AB::Expr>();
    let all_phases_but = |skipped: usize| {
        (0..STEP_ROWS)
            .filter(|&p| p != skipped)
            .map(phase)
            .sum::<AB::Expr>()
    };
    let exprs = |row: &[AB::Var], cols: &[usize]| -> Vec<AB::Expr> {
        cols.iter().map(|&col| row[col].into()).collect()
    };
    let range = |base: usize, len: usize| (base..base + len).collect::<Vec<_>>();

    let bits = exprs(local, &range(0, VALUE_BITS));
    let nibbles = exprs(local, &range(NIBBLE_BASE, NIBBLES));
    let hot = exprs(local, &range(HOT_BASE, WINDOW_ENTRIES));
    let bus_x_cols = range(BUS_X_BASE, BUS_LIMBS);

    // The selected table point's constant in a slot, as nibbles.
    let selected = |slot: usize| -> Vec<AB::Expr> {
        (0..NIBBLES)
            .map(|nibble| {
                hot.iter()
                    .enumerate()
                    .map(|(entry, hot)| {
                        hot.clone() * periodic[table_col(slot, entry, nibble)].clone()
                    })
                    .sum()
            })
            .collect()
    };

    let value = value_groups(&bits);
    let by_nibbles = product_groups(&bits, &nibbles);
    let by_slot_p = product_groups(&bits, &selected(PERIODIC_TABLE_P_BASE));
    let by_slot_q = product_groups(&bits, &selected(PERIODIC_TABLE_Q_BASE));

    // ── Accumulators ────────────────────────────────────────────────────────
    let acc = |slot: usize| -> Groups<AB::Expr> {
        core::array::from_fn(|group| local[ACC_BASE[slot] + group].into())
    };
    let combine = |terms: &[(i32, &Groups<AB::Expr>)]| -> Groups<AB::Expr> {
        core::array::from_fn(|group| {
            terms
                .iter()
                .map(|(sign, groups)| groups[group].clone() * KoalaBear::from_i32(*sign))
                .sum()
        })
    };
    let (acc0, acc1) = (acc(0), acc(1));
    let next_accumulators: [(usize, usize, Groups<AB::Expr>); 13] = [
        // t = x·y closes; w = D·t opens.
        (PHASE_T, 0, combine(&[(1, &acc0), (-1, &value)])),
        (PHASE_T, 1, combine(&[(1, &by_slot_p)])),
        (PHASE_CHECK_T, 1, combine(&[(1, &acc1)])),
        (PHASE_W, 1, combine(&[(1, &acc1), (-1, &value)])),
        // Both right-hand sides: −(x·Y + y·X) and −(x·X + y·Y).
        (PHASE_X_IN, 0, combine(&[(-1, &by_slot_p)])),
        (PHASE_X_IN, 1, combine(&[(-1, &by_slot_q)])),
        (PHASE_Y_IN, 0, combine(&[(1, &acc0), (-1, &by_slot_p)])),
        (PHASE_Y_IN, 1, combine(&[(1, &acc1), (-1, &by_slot_q)])),
        // x' + x'·w and y' − y'·w join them.
        (
            PHASE_X_OUT,
            0,
            combine(&[(1, &acc0), (1, &value), (1, &by_nibbles)]),
        ),
        (PHASE_X_OUT, 1, combine(&[(1, &acc1)])),
        (PHASE_CHECK_X, 1, combine(&[(1, &acc1)])),
        (
            PHASE_Y_OUT,
            1,
            combine(&[(1, &acc1), (1, &value), (-1, &by_nibbles)]),
        ),
        // t' = x'·y' opens.
        (PHASE_XY, 0, combine(&[(1, &by_nibbles)])),
    ];
    for (on, slot, groups) in next_accumulators {
        let mut rows = builder.when(phase(on));
        for (group, expected) in groups.into_iter().enumerate() {
            rows.assert_eq(next[ACC_BASE[slot] + group], expected);
        }
    }

    for (on, slot, shape) in [
        (PHASE_CHECK_T, 0, PRODUCT_SHAPE),
        (PHASE_CHECK_W, 1, PRODUCT_SHAPE),
        (PHASE_CHECK_X, 0, X_SHAPE),
        (PHASE_CHECK_Y, 1, Y_SHAPE),
    ] {
        assert_carry_chain(builder, phase(on), local, acc(slot), shape);
    }

    // ── Registers ───────────────────────────────────────────────────────────
    // The nibble register takes the digits of `w` and of `y'` from their bit rows, and
    // keeps them until the last row that multiplies by them.
    let value_nibbles = digits(&bits, 4);
    let load_nibbles = phases(&[PHASE_W, PHASE_Y_OUT]);
    let keep_nibbles = phases(&[
        PHASE_CHECK_W,
        PHASE_X_IN,
        PHASE_Y_IN,
        PHASE_X_OUT,
        PHASE_CHECK_X,
        PHASE_CHECK_Y,
    ]);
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
    let value_limbs = digits(&bits, BUS_LIMB_BITS);
    let final_x: AB::Expr = periodic[PERIODIC_FINAL_X].clone();
    let final_y: AB::Expr = periodic[PERIODIC_FINAL_Y].clone();
    for (cols, load, keep, read) in [
        (
            &bus_x_cols[..],
            phase(PHASE_X_OUT),
            all_phases_but(PHASE_X_OUT),
            phases(&[PHASE_X_IN, PHASE_XY]),
        ),
        (
            &BUS_Y_COLS[..],
            phase(PHASE_Y_OUT),
            all_phases_but(PHASE_Y_OUT) + final_x.clone(),
            phase(PHASE_Y_IN),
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

    // ── Table selection and the scalar ──────────────────────────────────────
    // One table point is selected per step, and stays selected while its constants are read.
    builder
        .when(phase(PHASE_T))
        .assert_one(hot.iter().cloned().sum::<AB::Expr>());
    let keep_hot = phases(&[PHASE_T, PHASE_CHECK_T, PHASE_W, PHASE_CHECK_W, PHASE_X_IN]);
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
    let continues = AB::Expr::ONE - periodic[PERIODIC_LIMB_START].clone();
    builder.when(phase(PHASE_T)).assert_eq(
        next[DIGITS_COL],
        continues * local[DIGITS_COL] * KoalaBear::from_usize(WINDOW_ENTRIES) + digit,
    );
    builder
        .when(all_phases_but(PHASE_T))
        .assert_eq(next[DIGITS_COL], local[DIGITS_COL]);
    builder.assert_zero(
        (0..SCALAR_LIMBS)
            .map(|limb| {
                periodic[PERIODIC_LIMB_CHECK_BASE + limb].clone()
                    * (local[DIGITS_COL] - local[PAYLOAD_BASE + limb])
            })
            .sum::<AB::Expr>(),
    );

    // ── First and final rows ────────────────────────────────────────────────
    // The accumulator starts at the neutral element (0, 1), whose `t` is 0.
    let mut start = builder.when(periodic[PERIODIC_START].clone());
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
        (final_x.clone(), &bus_x_cols[..]),
        (final_y.clone(), &BUS_Y_COLS[..]),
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
    builder
        .when(final_x)
        .assert_eq(public_key[BUS_LIMBS], AB::Expr::ONE - bits[0].clone());
    let mut y_row = builder.when(final_y);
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
