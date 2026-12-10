//! Constant-time modular reduction.
//!
//! Every function runs the same instructions for every input: no data-dependent branches,
//! no division instructions and no table lookups. They replace `%` and `rem_euclid`
//! wherever an operand can depend on secret key material or signing randomness.

use crate::params::Q;

const QL: i64 = Q as i64;
/// `floor(2^64 / q)`, the Barrett constant.
const BARRETT: i128 = (1i128 << 64) / QL as i128;

/// Multiple of `q` added to make the input non-negative (`q * 2^31`, about `2^54`).
const OFFSET: i64 = QL << 31;

/// `x mod q` in `[0, q)` for any `|x| < 2^53`.
#[inline]
pub fn reduce(x: i64) -> i32 {
    let x = x + OFFSET;
    // The quotient estimate is floor(x/q) or one less, so the remainder lies in [0, 2q).
    let t = ((i128::from(x) * BARRETT) >> 64) as i64;
    let r = x - t * QL;
    // Subtract q exactly when r >= q, without branching.
    let ge = (QL - 1 - r) >> 63;
    (r - (QL & ge)) as i32
}

/// Centered representative of a residue `r` in `[0, q)`, in `(-q/2, q/2]`.
#[inline]
pub fn center_residue(r: i32) -> i32 {
    let above = (Q / 2 - r) >> 31;
    r - (Q & above)
}

/// `x mod q` centered in `(-q/2, q/2]`.
#[inline]
pub fn center(x: i64) -> i32 {
    center_residue(reduce(x))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reduce_matches_rem_euclid() {
        let edges = [
            0,
            1,
            -1,
            QL - 1,
            QL,
            QL + 1,
            -QL,
            -QL - 1,
            QL * QL,
            -(QL * QL),
            (1 << 53) - 1,
            -(1 << 53) + 1,
            i64::from(i32::MAX),
            i64::from(i32::MIN),
        ];
        for x in edges {
            assert_eq!(i64::from(reduce(x)), x.rem_euclid(QL), "x = {x}");
        }
        let mut s = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..200_000 {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            for x in [s as i64 >> 11, (s >> 20) as i64, -((s >> 33) as i64)] {
                assert_eq!(i64::from(reduce(x)), x.rem_euclid(QL), "x = {x}");
            }
        }
    }

    #[test]
    fn center_matches_reference() {
        for x in [0i64, 1, QL / 2, QL / 2 + 1, QL - 1, -1, -QL / 2, 5 * QL + 7] {
            let r = x.rem_euclid(QL);
            let expect = if r > QL / 2 { r - QL } else { r };
            assert_eq!(i64::from(center(x)), expect, "x = {x}");
        }
    }
}
