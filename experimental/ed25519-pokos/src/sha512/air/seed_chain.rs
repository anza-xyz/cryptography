use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::KoalaBear;
use p3_matrix::dense::RowMajorMatrix;

use super::{
    AIR_WIDTH, INITIAL_STATE, K, MessageAirBundle, PAYLOAD_WORDS, PERIODIC_BLOCK_START_SELECTOR,
    PERIODIC_COMMIT_FINAL_SELECTOR, PERIODIC_DERIVE_FINAL_SELECTOR, PERIODIC_FIXED_INIT_W_SELECTOR,
    PERIODIC_HASH_FINAL_SELECTOR, PERIODIC_K_BASE, PERIODIC_PAYLOAD_WORD0_SELECTOR,
    PERIODIC_ROUND_SELECTOR, PERIODIC_SCHEDULE_SELECTOR, PERIODIC_W_BASE, PERIODIC_WIDTH,
    PUBLIC_VALUE_COUNT, PrivateSeedChainBlocks, ROUNDS, SEGMENT_ROWS, Sha512Circuit,
    state_public_values, word_limbs, write_compression, write_feed_forward_carries, write_payload,
};
use crate::private_seed_chain::{
    ACTIVE_AIR_TRACE_ROWS, ACTIVE_SEGMENT_COUNT, SegmentKind, segment_layout,
};
use crate::{FIXED_BLOCK_WORDS, PAYLOAD_WORD_START};

/// Row of a segment that holds the working state after the last round.
const FINAL_ROW: usize = ROUNDS;

/// The segments in trace order.
const SEGMENTS: [SegmentKind; ACTIVE_SEGMENT_COUNT] = [
    SegmentKind::Commit,
    SegmentKind::Derive,
    SegmentKind::HashSk,
];

/// Builds the periodic columns of the seed-chain AIR.
///
/// They depend only on protocol constants: the SHA-512 round constants, the domain and
/// padding words of each segment, and the row roles.  Rows past the last real segment are
/// all zero, which switches every selected constraint off there.
pub(super) fn build_periodic_columns() -> Vec<Vec<KoalaBear>> {
    let mut columns = vec![vec![KoalaBear::ZERO; ACTIVE_AIR_TRACE_ROWS]; PERIODIC_WIDTH];
    let payload_rows = PAYLOAD_WORD_START..PAYLOAD_WORD_START + PAYLOAD_WORDS;

    for (seg, kind) in SEGMENTS.into_iter().enumerate() {
        // The payload words are private and never read from here, so any payload will do.
        let block_words = segment_layout(kind, [0; 32]).block_words;

        for row in 0..SEGMENT_ROWS {
            let mut set =
                |col: usize, value: KoalaBear| columns[col][seg * SEGMENT_ROWS + row] = value;
            let is_fixed_w = row < FIXED_BLOCK_WORDS && !payload_rows.contains(&row);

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
                KoalaBear::from_bool((FIXED_BLOCK_WORDS..ROUNDS).contains(&(row + 1))),
            );
            for word in 0..PAYLOAD_WORDS {
                set(
                    PERIODIC_PAYLOAD_WORD0_SELECTOR + word,
                    KoalaBear::from_bool(row == PAYLOAD_WORD_START + word),
                );
            }

            let is_final = row == FINAL_ROW;
            set(
                PERIODIC_COMMIT_FINAL_SELECTOR,
                KoalaBear::from_bool(is_final && kind == SegmentKind::Commit),
            );
            set(
                PERIODIC_DERIVE_FINAL_SELECTOR,
                KoalaBear::from_bool(is_final && kind == SegmentKind::Derive),
            );
            set(
                PERIODIC_HASH_FINAL_SELECTOR,
                KoalaBear::from_bool(is_final && kind == SegmentKind::HashSk),
            );
        }
    }

    columns
}

pub(super) fn build_private_seed_chain_air_bundle(
    blocks: &PrivateSeedChainBlocks,
) -> MessageAirBundle {
    let seed_words = payload_words(blocks.commit);
    let derive_seed_words = payload_words(blocks.derive);
    let sk_words = payload_words(blocks.hash_sk);
    debug_assert_eq!(
        seed_words, derive_seed_words,
        "commit and derive blocks must carry the same seed payload"
    );
    let segments = [
        (SegmentKind::Commit, blocks.commit),
        (SegmentKind::Derive, blocks.derive),
        (SegmentKind::HashSk, blocks.hash_sk),
    ];

    let mut main_values = vec![KoalaBear::ZERO; ACTIVE_AIR_TRACE_ROWS * AIR_WIDTH];
    let rows = main_values.as_chunks_mut::<AIR_WIDTH>().0;
    let mut final_public_values = [KoalaBear::ZERO; PUBLIC_VALUE_COUNT];
    let (commit_public, hash_public) = final_public_values.split_at_mut(PUBLIC_VALUE_COUNT / 2);

    for (seg, (kind, block)) in segments.into_iter().enumerate() {
        let trace = Sha512Circuit::compress_block(&INITIAL_STATE, &block);
        let final_state = trace.round_states[FINAL_ROW];
        let segment_rows = &mut rows[seg * SEGMENT_ROWS..(seg + 1) * SEGMENT_ROWS];
        write_compression(segment_rows, &trace);

        match kind {
            SegmentKind::Commit => commit_public.copy_from_slice(&state_public_values(final_state)),
            SegmentKind::Derive => {
                write_feed_forward_carries(&mut segment_rows[FINAL_ROW], final_state)
            }
            SegmentKind::HashSk => hash_public.copy_from_slice(&state_public_values(final_state)),
        }
    }

    // The register is reloaded on the row after the derive segment's final row.
    let (seed_rows, sk_rows) = rows.split_at_mut(payload_reload_row());
    for row in seed_rows {
        write_payload(row, seed_words);
    }
    for row in sk_rows {
        write_payload(row, sk_words);
    }

    MessageAirBundle {
        main: RowMajorMatrix::new(main_values, AIR_WIDTH),
        final_public_values,
    }
}

/// First row whose payload register holds `sk_seed` instead of the seed.
fn payload_reload_row() -> usize {
    let derive = SEGMENTS
        .iter()
        .position(|kind| *kind == SegmentKind::Derive)
        .expect("the seed chain has a derive segment");
    derive * SEGMENT_ROWS + FINAL_ROW + 1
}

fn payload_words(block: [u8; 128]) -> [u64; PAYLOAD_WORDS] {
    core::array::from_fn(|i| {
        let start = 32 + i * 8;
        u64::from_be_bytes(block[start..start + 8].try_into().expect("payload word"))
    })
}

#[cfg(test)]
mod tests {
    use super::super::{PAYLOAD_BASE, Sha512RoundAir};
    use super::*;
    use crate::private_seed_chain::segment_block;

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
            at(PERIODIC_DERIVE_FINAL_SELECTOR, 1, FINAL_ROW),
            KoalaBear::ONE
        );
        assert_eq!(
            at(PERIODIC_HASH_FINAL_SELECTOR, 2, FINAL_ROW),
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

        for seg in 0..ACTIVE_SEGMENT_COUNT {
            for word in 0..PAYLOAD_WORDS {
                let row = seg * SEGMENT_ROWS + PAYLOAD_WORD_START + word;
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
                column[ACTIVE_SEGMENT_COUNT * SEGMENT_ROWS..]
                    .iter()
                    .all(|v| *v == KoalaBear::ZERO)
            );
        }
    }

    /// The main trace and public values of an honest seed chain.
    fn honest_bundle() -> MessageAirBundle {
        let seed = [7_u8; 32];
        let sk_seed = crate::derive_secret_key_material(seed).sk_seed;
        build_private_seed_chain_air_bundle(&PrivateSeedChainBlocks {
            commit: segment_block(SegmentKind::Commit, seed),
            derive: segment_block(SegmentKind::Derive, seed),
            hash_sk: segment_block(SegmentKind::HashSk, sk_seed),
        })
    }

    fn satisfies_constraints(
        main: &RowMajorMatrix<KoalaBear>,
        public_values: &[KoalaBear],
    ) -> bool {
        let air = Sha512RoundAir::seed_chain();
        p3_air::check_all_constraints(&air, main, public_values, Some(1))
            .failures
            .is_empty()
    }

    #[test]
    fn honest_trace_satisfies_constraints() {
        let bundle = honest_bundle();

        assert!(satisfies_constraints(
            &bundle.main,
            &bundle.final_public_values
        ));
    }

    /// Changing any single cell of a round row must break a constraint: a column that can
    /// move freely there is a column the proof says nothing about.
    ///
    /// This catches an unconstrained column, not every unsound layout: cells that move
    /// together can still slip through.
    #[test]
    fn every_cell_of_a_round_row_is_constrained() {
        let bundle = honest_bundle();

        // A payload row, a schedule row and the last round, one in each segment.
        for (seg, row) in [(0, PAYLOAD_WORD_START + 1), (1, 20), (2, K.len() - 1)] {
            for col in 0..AIR_WIDTH {
                let mut main = bundle.main.clone();
                main.values[(seg * SEGMENT_ROWS + row) * AIR_WIDTH + col] += KoalaBear::ONE;

                assert!(
                    !satisfies_constraints(&main, &bundle.final_public_values),
                    "column {col} is unconstrained on row {row} of segment {seg}"
                );
            }
        }
    }

    #[test]
    fn payload_register_holds_the_seed_then_sk_seed() {
        let bundle = honest_bundle();
        let rows = bundle.main.values.as_chunks::<AIR_WIDTH>().0;
        let mut seed_row = [KoalaBear::ZERO; AIR_WIDTH];
        let mut sk_row = [KoalaBear::ZERO; AIR_WIDTH];
        write_payload(&mut seed_row, [0x0707_0707_0707_0707; PAYLOAD_WORDS]);
        write_payload(
            &mut sk_row,
            crate::private_seed_chain::payload_words(
                crate::derive_secret_key_material([7; 32]).sk_seed,
            ),
        );

        let reload = payload_reload_row();
        for (row, expected) in [
            (0, seed_row),
            (reload - 1, seed_row),
            (reload, sk_row),
            (ACTIVE_AIR_TRACE_ROWS - 1, sk_row),
        ] {
            assert_eq!(rows[row][PAYLOAD_BASE..], expected[PAYLOAD_BASE..]);
        }
    }
}
