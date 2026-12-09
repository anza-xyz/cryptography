//! The periodic columns of the scalar multiplication, which need the base-point table.
//!
//! The layout they follow is in [`ed25519_pokos_air::scalar_mul`].

use ed25519_pokos_air::scalar_mul::{
    FINAL_X_ROW, FINAL_Y_ROW, FIRST_ROW, NIBBLES, PERIODIC_FINAL_X, PERIODIC_FINAL_Y,
    PERIODIC_LIMB_CHECK_BASE, PERIODIC_LIMB_START, PERIODIC_PHASE_BASE, PERIODIC_START,
    PERIODIC_TABLE_P_BASE, PERIODIC_TABLE_Q_BASE, PHASE_CHECK_T, PHASE_T, PHASE_X_IN, PHASE_Y_IN,
    STEP_ROWS, STEPS_PER_LIMB, step_window, table_col,
};
use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::KoalaBear;

use crate::curve::{WINDOW_COUNT, base_table};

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
