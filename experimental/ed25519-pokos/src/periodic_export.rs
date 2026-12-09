//! The periodic columns in a compact form, for a verifier that cannot rebuild the table.
//!
//! The table columns hold the nibbles of every point of the base-point table, which are
//! far larger than the table itself.  So the export keeps the columns that do not hold the
//! table as sparse entries and the table as bytes; [`PeriodicExport`] says how to read it.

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
