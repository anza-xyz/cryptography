//! The periodic columns in a compact form, for a verifier that cannot rebuild the table.
//!
//! The table columns hold the nibbles of every point of the base-point table, which are
//! far larger than the table itself.  So the export keeps the columns that do not hold the
//! table as sparse entries and the table as bytes; the function below gives the layout.

use ed25519_pokos_air::scalar_mul::PERIODIC_TABLE_P_BASE;
use p3_field::PrimeField32;

use crate::curve::base_table;
use crate::stark::seed_chain_periodic_columns;

/// Bytes of one field element of the table.
const FIELD_BYTES: usize = 32;

/// Appends `value` as `FIELD_BYTES` little-endian bytes.
fn push_field(out: &mut Vec<u8>, value: &num_bigint::BigUint) {
    let bytes = value.to_bytes_le();
    out.extend_from_slice(&bytes);
    out.extend(core::iter::repeat_n(0, FIELD_BYTES - bytes.len()));
}

/// Encodes the periodic columns of the seed-chain AIR.
///
/// Layout, all integers little-endian:
/// - `u32` number of sparse entries, then each as `u16` column, `u16` row, `u32` value, in
///   column-major order.  They cover the columns before the table and no zero value.
/// - `WINDOW_COUNT` × `WINDOW_ENTRIES` table points in window-major order, each as
///   the bytes of `x`, `y` and `d·x·y`.
pub fn export_periodic_columns() -> Vec<u8> {
    let columns = seed_chain_periodic_columns();
    let mut sparse = Vec::new();
    for (col, column) in columns[..PERIODIC_TABLE_P_BASE].iter().enumerate() {
        for (row, value) in column.iter().enumerate() {
            let value = value.as_canonical_u32();
            if value != 0 {
                sparse.push((col as u16, row as u16, value));
            }
        }
    }

    let mut out = Vec::new();
    out.extend_from_slice(&(sparse.len() as u32).to_le_bytes());
    for (col, row, value) in sparse {
        out.extend_from_slice(&col.to_le_bytes());
        out.extend_from_slice(&row.to_le_bytes());
        out.extend_from_slice(&value.to_le_bytes());
    }
    for window in base_table() {
        for entry in window {
            push_field(&mut out, &entry.point.x);
            push_field(&mut out, &entry.point.y);
            push_field(&mut out, &entry.dxy);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use ed25519_pokos_air::scalar_mul::{
        FIRST_ROW, NIBBLES, PERIODIC_TABLE_Q_BASE, PERIODIC_WIDTH, PHASE_T, PHASE_X_IN, PHASE_Y_IN,
        STEP_ROWS, step_window, table_col,
    };
    use ed25519_pokos_air::{TRACE_ROWS, WINDOW_COUNT, WINDOW_ENTRIES};
    use p3_field::PrimeCharacteristicRing;
    use p3_koala_bear::KoalaBear;

    use super::*;

    /// Bytes of one table point in the export: `x`, `y` and `d·x·y`.
    const POINT_LEN: usize = 3 * FIELD_BYTES;

    /// Rebuilds the periodic columns from the export, the way a verifier lays them out.
    fn decode(bytes: &[u8]) -> Vec<Vec<KoalaBear>> {
        let mut columns = vec![vec![KoalaBear::ZERO; TRACE_ROWS]; PERIODIC_WIDTH];
        let count = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize;
        let (sparse, table) = bytes[4..].split_at(count * 8);
        for entry in sparse.as_chunks::<8>().0 {
            let col = u16::from_le_bytes([entry[0], entry[1]]) as usize;
            let row = u16::from_le_bytes([entry[2], entry[3]]) as usize;
            let value = u32::from_le_bytes(entry[4..8].try_into().unwrap());
            columns[col][row] = KoalaBear::new(value);
        }
        for step in 0..WINDOW_COUNT {
            let first_row = FIRST_ROW + step * STEP_ROWS;
            for entry in 0..WINDOW_ENTRIES {
                let at = (step_window(step) * WINDOW_ENTRIES + entry) * POINT_LEN;
                let nibbles = |field: usize| -> Vec<KoalaBear> {
                    let from = at + FIELD_BYTES * field;
                    let field_bytes = &table[from..from + FIELD_BYTES];
                    (0..NIBBLES)
                        .map(|k| {
                            KoalaBear::from_u32(u32::from(
                                (field_bytes[k / 2] >> (4 * (k % 2))) & 0xf,
                            ))
                        })
                        .collect()
                };
                let (x, y, dxy) = (nibbles(0), nibbles(1), nibbles(2));
                for (phase, base, constant) in [
                    (PHASE_T, PERIODIC_TABLE_P_BASE, &dxy),
                    (PHASE_X_IN, PERIODIC_TABLE_P_BASE, &y),
                    (PHASE_X_IN, PERIODIC_TABLE_Q_BASE, &x),
                    (PHASE_Y_IN, PERIODIC_TABLE_P_BASE, &x),
                    (PHASE_Y_IN, PERIODIC_TABLE_Q_BASE, &y),
                ] {
                    for (k, &value) in constant.iter().enumerate() {
                        columns[table_col(base, entry, k)][first_row + phase] = value;
                    }
                }
            }
        }
        columns
    }

    #[test]
    fn the_export_rebuilds_the_periodic_columns_of_the_prover() {
        let rebuilt = decode(&export_periodic_columns());
        let real = seed_chain_periodic_columns();
        assert_eq!(rebuilt.len(), real.len());
        for (col, (a, b)) in rebuilt.iter().zip(real).enumerate() {
            assert_eq!(a, b, "periodic column {col} differs");
        }
    }
}
