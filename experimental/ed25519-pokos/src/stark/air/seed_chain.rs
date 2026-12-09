use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::KoalaBear;
use p3_matrix::dense::RowMajorMatrix;

use ed25519_pokos_air::columns::{
    AIR_WIDTH, PAYLOAD_WORDS, PERIODIC_BLOCK_START_SELECTOR, PERIODIC_COMMIT_FINAL_SELECTOR,
    PERIODIC_EXPAND_FINAL_SELECTOR, PERIODIC_FIXED_INIT_W_SELECTOR, PERIODIC_K_BASE,
    PERIODIC_PAYLOAD_WORD0_SELECTOR, PERIODIC_ROUND_SELECTOR, PERIODIC_SCHEDULE_SELECTOR,
    PERIODIC_SHA_ROW_SELECTOR, PERIODIC_W_BASE, ROUNDS, SEGMENT_ROWS,
};
use ed25519_pokos_air::scalar_mul::{FIRST_ROW, PERIODIC_WIDTH, SCALAR_MUL_ROWS};
use ed25519_pokos_air::sha512::constants::{INITIAL_STATE, K};
use ed25519_pokos_air::{
    DIGEST_LIMBS, PUBLIC_VALUE_COUNT, TRACE_ROWS, state_public_values, word_limbs,
};

use super::SeedChainTrace;
use super::scalar_mul_periodic::fill_periodic_columns;
use super::scalar_mul_trace::write_scalar_mul;
use super::trace_builder::{write_compression, write_feed_forward_carries, write_payload};
use zeroize::Zeroizing;

use crate::Seed;
use crate::segments::{
    BLOCK_WORDS, SEGMENT_COUNT, SegmentKind, block_words, payload_words, segment_block,
};
use crate::stark::sha512::compress_block;

/// Row of a segment that holds the working state after the last round.
const FINAL_ROW: usize = ROUNDS;

/// The segments in trace order.
const SEGMENTS: [SegmentKind; SEGMENT_COUNT] = [SegmentKind::Commit, SegmentKind::Expand];

/// Builds the periodic columns of the seed-chain AIR.
///
/// They depend only on protocol constants: the SHA-512 round constants, the domain and
/// padding words of each segment, the base-point table and the row roles.  Rows past the
/// scalar multiplication are all zero, which switches every selected constraint off there.
pub(super) fn build_periodic_columns() -> Vec<Vec<KoalaBear>> {
    let mut columns = vec![vec![KoalaBear::ZERO; TRACE_ROWS]; PERIODIC_WIDTH];

    for (seg, kind) in SEGMENTS.into_iter().enumerate() {
        // The payload words are private and never read from here, so any payload will do.
        let block_words = block_words(&segment_block(kind, &[0; 32]));
        let payload_start = kind.payload_word_start();
        let payload_rows = payload_start..payload_start + PAYLOAD_WORDS;

        for row in 0..SEGMENT_ROWS {
            let mut set =
                |col: usize, value: KoalaBear| columns[col][seg * SEGMENT_ROWS + row] = value;
            let is_fixed_w = row < BLOCK_WORDS && !payload_rows.contains(&row);

            if row < ROUNDS {
                for (limb, value) in word_limbs(K[row]).into_iter().enumerate() {
                    set(PERIODIC_K_BASE + limb, value);
                }
            }
            if is_fixed_w {
                for (limb, value) in word_limbs(block_words[row]).into_iter().enumerate() {
                    set(PERIODIC_W_BASE + limb, value);
                }
            }

            set(PERIODIC_SHA_ROW_SELECTOR, KoalaBear::ONE);
            set(
                PERIODIC_BLOCK_START_SELECTOR,
                KoalaBear::from_bool(row == 0),
            );
            set(PERIODIC_ROUND_SELECTOR, KoalaBear::from_bool(row < ROUNDS));
            set(
                PERIODIC_FIXED_INIT_W_SELECTOR,
                KoalaBear::from_bool(is_fixed_w),
            );
            set(
                PERIODIC_SCHEDULE_SELECTOR,
                KoalaBear::from_bool((BLOCK_WORDS..ROUNDS).contains(&(row + 1))),
            );
            for word in 0..PAYLOAD_WORDS {
                set(
                    PERIODIC_PAYLOAD_WORD0_SELECTOR + word,
                    KoalaBear::from_bool(row == payload_start + word),
                );
            }

            let is_final = row == FINAL_ROW;
            set(
                PERIODIC_COMMIT_FINAL_SELECTOR,
                KoalaBear::from_bool(is_final && kind == SegmentKind::Commit),
            );
            set(
                PERIODIC_EXPAND_FINAL_SELECTOR,
                KoalaBear::from_bool(is_final && kind == SegmentKind::Expand),
            );
        }
    }

    fill_periodic_columns(&mut columns);
    columns
}

/// Builds the trace of the seed chain of `seed`, and the public values it leads to.
///
/// This lays out the two padded SHA-512 blocks and the scalar multiplication.  It does
/// not run the prover.
pub(crate) fn build_seed_chain_trace(seed: &Seed) -> SeedChainTrace {
    let mut main_values = vec![KoalaBear::ZERO; TRACE_ROWS * AIR_WIDTH];
    let rows = main_values.as_chunks_mut::<AIR_WIDTH>().0;
    let mut public_values = [KoalaBear::ZERO; PUBLIC_VALUE_COUNT];
    let (commit_public, public_key) = public_values.split_at_mut(DIGEST_LIMBS);

    // The payload register holds the seed through both segments.  The key-expansion
    // segment reloads it with the first half of its digest, so the rows after it hold
    // the scalar.
    let mut payload = payload_words(seed);
    for (seg, kind) in SEGMENTS.into_iter().enumerate() {
        let trace = compress_block(&INITIAL_STATE, &segment_block(kind, seed));
        let final_state = Zeroizing::new(trace.round_states[FINAL_ROW]);
        let segment_rows = &mut rows[seg * SEGMENT_ROWS..(seg + 1) * SEGMENT_ROWS];
        write_compression(segment_rows, &trace);
        for row in segment_rows.iter_mut() {
            write_payload(row, &payload);
        }

        match kind {
            SegmentKind::Commit => {
                commit_public.copy_from_slice(&state_public_values(*final_state))
            }
            SegmentKind::Expand => {
                write_feed_forward_carries(&mut segment_rows[FINAL_ROW], *final_state);
                for (word, (initial, state)) in payload
                    .iter_mut()
                    .zip(INITIAL_STATE.iter().zip(&*final_state))
                {
                    *word = initial.wrapping_add(*state);
                }
            }
        }
    }
    for row in &mut rows[FIRST_ROW..] {
        write_payload(row, &payload);
    }

    // The scalar is the payload the key-expansion segment left: its digest's first half.
    let mut scalar_digest = Zeroizing::new([0_u8; 32]);
    for (bytes, word) in scalar_digest
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(*payload)
    {
        *bytes = word.to_be_bytes();
    }
    public_key.copy_from_slice(&write_scalar_mul(
        &mut rows[FIRST_ROW..FIRST_ROW + SCALAR_MUL_ROWS],
        &scalar_digest,
    ));

    SeedChainTrace {
        trace: RowMajorMatrix::new(main_values, AIR_WIDTH),
        public_values,
    }
}

#[cfg(test)]
mod tests {
    use p3_air::{Air, BaseAir, DebugConstraintBuilder};
    use p3_matrix::dense::RowMajorMatrixView;
    use p3_matrix::stack::ViewPair;

    use super::super::SeedChainAir;
    use super::*;
    use crate::curve::WINDOW_ENTRIES;
    use ed25519_pokos_air::columns::{PAYLOAD_BASE, SCALAR_MUL_EXTRA_BASE};
    use ed25519_pokos_air::scalar_mul::{
        ACC_BASE, ACC_GROUPS, BUS_LIMBS, BUS_X_BASE, BUS_Y_COLS, DIGITS_COL, FINAL_X_ROW,
        FINAL_Y_ROW, HOT_BASE, NIBBLE_BASE, NIBBLES, PHASE_CHECK_T, PHASE_CHECK_W, PHASE_CHECK_X,
        PHASE_CHECK_Y, PHASE_T, PHASE_W, PHASE_X_IN, PHASE_X_OUT, PHASE_XY, PHASE_Y_IN,
        PHASE_Y_OUT, PRODUCT_SHAPE, STEP_ROWS, VALUE_BITS, X_SHAPE, Y_SHAPE,
    };

    #[test]
    fn periodic_columns_mark_seed_chain_roles() {
        let columns = build_periodic_columns();
        let at = |col: usize, seg: usize, row: usize| columns[col][seg * SEGMENT_ROWS + row];

        assert_eq!(columns.len(), PERIODIC_WIDTH);
        assert_eq!(
            at(PERIODIC_COMMIT_FINAL_SELECTOR, 0, FINAL_ROW),
            KoalaBear::ONE
        );
        assert_eq!(
            at(PERIODIC_EXPAND_FINAL_SELECTOR, 1, FINAL_ROW),
            KoalaBear::ONE
        );
        assert_eq!(
            at(PERIODIC_COMMIT_FINAL_SELECTOR, 1, FINAL_ROW),
            KoalaBear::ZERO
        );
        assert_eq!(at(PERIODIC_FIXED_INIT_W_SELECTOR, 0, 0), KoalaBear::ONE);
    }

    #[test]
    fn periodic_columns_leave_payload_rows_to_the_witness() {
        let columns = build_periodic_columns();

        for (seg, kind) in SEGMENTS.into_iter().enumerate() {
            for word in 0..PAYLOAD_WORDS {
                let row = seg * SEGMENT_ROWS + kind.payload_word_start() + word;
                assert_eq!(columns[PERIODIC_SCHEDULE_SELECTOR][row], KoalaBear::ZERO);
                assert_eq!(
                    columns[PERIODIC_PAYLOAD_WORD0_SELECTOR + word][row],
                    KoalaBear::ONE
                );
                assert_eq!(
                    columns[PERIODIC_FIXED_INIT_W_SELECTOR][row],
                    KoalaBear::ZERO
                );
                for limb in 0..4 {
                    assert_eq!(columns[PERIODIC_W_BASE + limb][row], KoalaBear::ZERO);
                }
            }
        }
    }

    #[test]
    fn periodic_columns_switch_off_the_padding_rows() {
        let columns = build_periodic_columns();

        for column in &columns {
            assert!(
                column[FIRST_ROW + SCALAR_MUL_ROWS..]
                    .iter()
                    .all(|v| *v == KoalaBear::ZERO)
            );
        }
    }

    /// The trace and public values of an honest seed chain.
    fn honest_trace() -> SeedChainTrace {
        build_seed_chain_trace(&[7_u8; 32])
    }

    /// Whether the constraints hold on the given rows of the trace.
    fn rows_satisfy_constraints(
        main: &RowMajorMatrix<KoalaBear>,
        public_values: &[KoalaBear],
        rows: impl IntoIterator<Item = usize>,
    ) -> bool {
        let air = SeedChainAir::seed_chain();
        let trace = main.values.as_chunks::<AIR_WIDTH>().0;
        let height = trace.len();
        rows.into_iter().all(|row| {
            let periodic = air.periodic_values(row);
            let mut builder = DebugConstraintBuilder::new(
                row,
                ViewPair::new(
                    RowMajorMatrixView::new_row(&trace[row]),
                    RowMajorMatrixView::new_row(&trace[(row + 1) % height]),
                ),
                ViewPair::new(
                    RowMajorMatrixView::new(&[], 0),
                    RowMajorMatrixView::new(&[], 0),
                ),
                public_values,
                KoalaBear::from_bool(row == 0),
                KoalaBear::from_bool(row == height - 1),
                KoalaBear::from_bool(row != height - 1),
                &periodic,
            );
            air.eval(&mut builder);
            builder.failures().is_empty()
        })
    }

    /// The columns of `row` that can change by one without breaking a constraint.
    ///
    /// A cell is read only by the constraints of its own row and of the row before.
    fn free_columns(honest: &SeedChainTrace, row: usize) -> Vec<usize> {
        let mut main = honest.trace.clone();
        (0..AIR_WIDTH)
            .filter(|col| {
                let cell = row * AIR_WIDTH + col;
                main.values[cell] += KoalaBear::ONE;
                let free = rows_satisfy_constraints(&main, &honest.public_values, [row - 1, row]);
                main.values[cell] -= KoalaBear::ONE;
                free
            })
            .collect()
    }

    #[test]
    fn honest_trace_satisfies_constraints() {
        let honest = honest_trace();

        assert!(rows_satisfy_constraints(
            &honest.trace,
            &honest.public_values,
            0..TRACE_ROWS
        ));
    }

    /// Changing any single cell of a round row must break a constraint: a column that can
    /// move freely there is a column the proof says nothing about.  Only the columns that
    /// the scalar multiplication adds are free on a SHA-512 row.
    ///
    /// This catches an unconstrained column, not every unsound layout: cells that move
    /// together can still slip through.
    #[test]
    fn every_cell_of_a_round_row_is_constrained() {
        let honest = honest_trace();

        // A payload row of each segment, a schedule row and the last round.
        for (seg, row) in [(0, 5), (1, 2), (0, 20), (1, K.len() - 1)] {
            assert_eq!(
                free_columns(&honest, seg * SEGMENT_ROWS + row),
                (SCALAR_MUL_EXTRA_BASE..AIR_WIDTH).collect::<Vec<_>>(),
                "row {row} of segment {seg}"
            );
        }
    }

    /// On a scalar-multiplication row, the cells that can move freely must be exactly the
    /// ones the row's phase does not use.
    #[test]
    fn every_used_cell_of_a_scalar_mul_step_is_constrained() {
        let honest = honest_trace();
        let range = |base: usize, len: usize| base..base + len;
        // What a row leaves unused among its first LIMB_BASE columns, which hold bits.
        let value_row = |hot: bool| {
            let unused = if hot {
                HOT_BASE
            } else {
                HOT_BASE + WINDOW_ENTRIES
            };
            (VALUE_BITS..unused).collect::<Vec<_>>()
        };
        let check_row = |bits: usize, hot: bool| {
            let unused = if hot {
                HOT_BASE
            } else {
                HOT_BASE + WINDOW_ENTRIES
            };
            (bits..unused).collect::<Vec<_>>()
        };
        let nibbles = range(NIBBLE_BASE, NIBBLES);
        let acc = |slot: usize| range(ACC_BASE[slot], ACC_GROUPS);

        // A step in the middle of a scalar limb, so the digit register is read throughout.
        let step = 5;
        for (phase, bits, registers) in [
            (PHASE_T, value_row(true), vec![nibbles.clone(), acc(1)]),
            (
                PHASE_CHECK_T,
                check_row(PRODUCT_SHAPE.bits(), true),
                vec![nibbles.clone()],
            ),
            (PHASE_W, value_row(true), vec![nibbles.clone(), acc(0)]),
            (
                PHASE_CHECK_W,
                check_row(PRODUCT_SHAPE.bits(), true),
                vec![acc(0)],
            ),
            (PHASE_X_IN, value_row(true), vec![acc(0), acc(1)]),
            (PHASE_Y_IN, value_row(true), vec![]),
            (PHASE_X_OUT, value_row(false), vec![]),
            (PHASE_CHECK_X, check_row(X_SHAPE.bits(), false), vec![]),
            (PHASE_Y_OUT, value_row(false), vec![acc(0)]),
            (
                PHASE_CHECK_Y,
                check_row(Y_SHAPE.bits(), false),
                vec![acc(0)],
            ),
            (PHASE_XY, value_row(false), vec![acc(0), acc(1)]),
        ] {
            let mut expected = bits;
            expected.extend(registers.into_iter().flatten());
            expected.sort_unstable();

            assert_eq!(
                free_columns(&honest, FIRST_ROW + step * STEP_ROWS + phase),
                expected,
                "phase {phase}"
            );
        }

        // The final rows use the value, the carries of its addition and their bus.  The
        // row before the first of them still pins its nibble and digit registers.
        let unused_bits = VALUE_BITS + BUS_LIMBS..HOT_BASE + WINDOW_ENTRIES;
        let mut expected: Vec<usize> = unused_bits.chain(acc(0)).chain(acc(1)).collect();
        assert_eq!(free_columns(&honest, FINAL_X_ROW), expected, "final x row");
        expected.extend(
            nibbles
                .chain(range(BUS_X_BASE, BUS_LIMBS))
                .chain([DIGITS_COL]),
        );
        expected.sort_unstable();
        assert_eq!(free_columns(&honest, FINAL_Y_ROW), expected, "final y row");
    }

    #[test]
    fn scalar_mul_registers_do_not_overlap() {
        let mut columns: Vec<usize> = (NIBBLE_BASE..NIBBLE_BASE + NIBBLES)
            .chain(
                ACC_BASE
                    .into_iter()
                    .flat_map(|base| base..base + ACC_GROUPS),
            )
            .chain(BUS_X_BASE..BUS_X_BASE + BUS_LIMBS)
            .chain(BUS_Y_COLS)
            .chain([DIGITS_COL])
            .chain(PAYLOAD_BASE..SCALAR_MUL_EXTRA_BASE)
            .collect();
        columns.sort_unstable();

        assert_eq!(columns, (NIBBLE_BASE..AIR_WIDTH).collect::<Vec<_>>());
    }

    #[test]
    fn payload_register_holds_the_seed_then_the_scalar() {
        use sha2::{Digest, Sha512};

        let honest = honest_trace();
        let rows = honest.trace.values.as_chunks::<AIR_WIDTH>().0;
        let scalar: [u8; 32] = Sha512::digest([7_u8; 32])[..32].try_into().unwrap();
        let payload_row = |payload: [u8; 32]| {
            let mut row = [KoalaBear::ZERO; AIR_WIDTH];
            write_payload(&mut row, &payload_words(&payload));
            row
        };

        for (row, payload) in [
            (0, [7; 32]),
            (FIRST_ROW - 1, [7; 32]),
            (FIRST_ROW, scalar),
            (TRACE_ROWS - 1, scalar),
        ] {
            assert_eq!(
                rows[row][PAYLOAD_BASE..SCALAR_MUL_EXTRA_BASE],
                payload_row(payload)[PAYLOAD_BASE..SCALAR_MUL_EXTRA_BASE]
            );
        }
    }

    #[test]
    fn public_key_values_match_the_ed25519_public_key() {
        let honest = honest_trace();
        let public_key = crate::public_key(&[7; 32]);

        assert_eq!(
            honest.public_values[DIGEST_LIMBS..],
            ed25519_pokos_air::public_key_values(&public_key)
        );
    }
}
