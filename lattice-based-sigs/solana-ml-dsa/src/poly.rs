//! Polynomials of `Z_Q[X] / (X^256 + 1)` and the coefficient-wise operations of FIPS 204.
//!
//! Every function here runs in time independent of the coefficient values.

use {
    crate::field::{caddq, freeze, reduce32, D, Q},
    zeroize::DefaultIsZeroes,
};

/// Number of coefficients.
pub const N: usize = 256;

/// A polynomial, or its transform.
#[derive(Clone, Copy)]
#[repr(C, align(64))]
pub struct Poly(pub [i32; N]);

impl Poly {
    pub const ZERO: Self = Self([0; N]);
}

impl Default for Poly {
    fn default() -> Self {
        Self::ZERO
    }
}

impl DefaultIsZeroes for Poly {}

/// A fixed-length array of polynomials: a vector, or a matrix in row-major order.
pub trait PolyArray: Clone + AsRef<[Poly]> + AsMut<[Poly]> {
    fn zeroed() -> Self;
}

impl<const LEN: usize> PolyArray for [Poly; LEN] {
    fn zeroed() -> Self {
        [Poly::ZERO; LEN]
    }
}

pub fn add_assign(a: &mut Poly, b: &Poly) {
    vectorized!({
        a.0.iter_mut().zip(&b.0).for_each(|(x, y)| *x += y);
    })
}

pub fn sub_assign(a: &mut Poly, b: &Poly) {
    vectorized!({
        a.0.iter_mut().zip(&b.0).for_each(|(x, y)| *x -= y);
    })
}

/// Brings every coefficient into `[-6283008, 6283008]`; see [`reduce32`].
pub fn reduce(a: &mut Poly) {
    vectorized!({
        a.0.iter_mut().for_each(|x| *x = reduce32(*x));
    })
}

/// Brings every coefficient into `[0, Q)`.
pub fn freeze_all(a: &mut Poly) {
    vectorized!({
        a.0.iter_mut().for_each(|x| *x = freeze(*x));
    })
}

/// Multiplies by `-2^D`. Coefficients must be below `2^10`.
pub fn neg_shift_left_d(a: &mut Poly) {
    vectorized!({
        a.0.iter_mut().for_each(|x| *x = -(*x << D));
    })
}

/// `Power2Round` (Algorithm 35) of coefficients in `[0, Q)`: `a` becomes the high part and `low`
/// the low part in `(-2^(D-1), 2^(D-1)]`.
pub fn power2round(a: &mut Poly, low: &mut Poly) {
    vectorized!({
        for (x, l) in a.0.iter_mut().zip(&mut low.0) {
            let high = (*x + (1 << (D - 1)) - 1) >> D;
            *l = *x - (high << D);
            *x = high;
        }
    })
}

/// `Decompose` (Algorithm 36) of one coefficient in `[0, Q)` into `(high, low)`.
#[inline(always)]
fn decompose_coeff(a: i32, gamma2: i32) -> (i32, i32) {
    let mut high = (a + 127) >> 7;
    if gamma2 == (Q - 1) / 32 {
        high = (high * 1025 + (1 << 21)) >> 22;
        high &= 15;
    } else {
        debug_assert!(gamma2 == (Q - 1) / 88);
        high = (high * 11275 + (1 << 23)) >> 24;
        high ^= ((43 - high) >> 31) & high;
    }
    let mut low = a - high * 2 * gamma2;
    low -= (((Q - 1) / 2 - low) >> 31) & Q;
    (high, low)
}

/// `Decompose` of coefficients in `(-Q, Q)`, as the inverse transform leaves them: `a` becomes
/// the high part and `low` the low part.
#[inline]
pub fn decompose(a: &mut Poly, low: &mut Poly, gamma2: i32) {
    vectorized!({
        for (x, l) in a.0.iter_mut().zip(&mut low.0) {
            (*x, *l) = decompose_coeff(caddq(*x), gamma2);
        }
    })
}

/// Whether some coefficient is at least `bound` in absolute value. Coefficients must be reduced
/// with [`reduce`]. Scans every coefficient, so the running time reveals nothing.
#[inline]
pub fn exceeds(a: &Poly, bound: i32) -> bool {
    vectorized!({
        debug_assert!(bound <= (Q - 1) / 8);
        let mut over = 0;
        for &x in &a.0 {
            let abs = x - ((x >> 31) & (2 * x));
            over |= (bound - 1 - abs) >> 31;
        }
        over != 0
    })
}

/// `MakeHint` for every coefficient, in the form used by the reference implementation: `low` is
/// the low part of `w - c*s2 + c*t0` and `high` the high part of `w`. The hint replaces `low`;
/// returns the number of ones.
#[inline]
pub fn make_hint(low: &mut Poly, high: &Poly, gamma2: i32) -> usize {
    vectorized!({
        let mut ones = 0;
        for (l, &h) in low.0.iter_mut().zip(&high.0) {
            // 1 iff low > gamma2, or low < -gamma2, or (low == -gamma2 and high != 0).
            let above = (gamma2 - *l) >> 31;
            let below = (*l + gamma2) >> 31;
            let edge = !((*l + gamma2) | -(*l + gamma2)) >> 31 & ((h | -h) >> 31);
            *l = (above | below | edge) & 1;
            ones += *l as usize;
        }
        ones
    })
}

/// `UseHint` (Algorithm 40) for every coefficient of `a` in `(-Q, Q)`, with the hint one at the
/// coefficients listed in `positions` and zero elsewhere; `a` becomes the corrected high part.
/// Not constant time: verification only.
#[inline]
pub fn use_hint(a: &mut Poly, positions: &[u8], gamma2: i32) {
    // A hint has few ones. Each of those coefficients is replaced by a value whose high part is
    // the corrected one, a multiple of 2 gamma2, and then one loop that the compiler vectorizes
    // takes the high part of everything.
    let m = (Q - 1) / (2 * gamma2);
    for &position in positions {
        let x = &mut a.0[position as usize];
        let (high, low) = decompose_coeff(caddq(*x), gamma2);
        let moved = if low > 0 { high + 1 } else { high - 1 };
        *x = moved.rem_euclid(m) * 2 * gamma2;
    }
    vectorized!({
        for x in &mut a.0 {
            *x = decompose_coeff(caddq(*x), gamma2).0;
        }
    })
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    /// `Decompose` as written in FIPS 204, with `mod+-`.
    fn decompose_spec(r: i32, gamma2: i32) -> (i32, i32) {
        let mut r0 = r % (2 * gamma2);
        if r0 > gamma2 {
            r0 -= 2 * gamma2;
        }
        if r - r0 == Q - 1 {
            (0, r0 - 1)
        } else {
            ((r - r0) / (2 * gamma2), r0)
        }
    }

    #[test]
    fn decompose_matches_spec() {
        for gamma2 in [(Q - 1) / 32, (Q - 1) / 88] {
            for r in (0..Q).step_by(7).chain(Q - 600_000..Q).chain(0..600_000) {
                assert_eq!(decompose_coeff(r, gamma2), decompose_spec(r, gamma2), "{r} {gamma2}");
            }
        }
    }

    /// `UseHint` as written in FIPS 204 (Algorithm 40).
    #[test]
    fn use_hint_matches_spec() {
        for gamma2 in [(Q - 1) / 88, (Q - 1) / 32] {
            let m = (Q - 1) / (2 * gamma2);
            // A stride coprime to everything in sight, and both ends of the range.
            let values = (0..Q).step_by(977).chain([Q - 1, Q - 2, gamma2, gamma2 + 1, Q - gamma2]);
            for chunk in values.collect::<std::vec::Vec<_>>().chunks(N) {
                for hint_bit in [0, 1] {
                    let mut a = Poly::ZERO;
                    a.0[..chunk.len()].copy_from_slice(chunk);
                    let positions: std::vec::Vec<u8> = (0..=255).filter(|_| hint_bit == 1).collect();
                    let input = a;
                    use_hint(&mut a, &positions, gamma2);
                    for (&r, &got) in input.0.iter().zip(&a.0) {
                        let (r1, r0) = decompose_spec(r, gamma2);
                        let want = match (hint_bit, r0 > 0) {
                            (0, _) => r1,
                            (_, true) => (r1 + 1) % m,
                            (_, false) => (r1 - 1).rem_euclid(m),
                        };
                        assert_eq!(got, want, "r = {r}, hint {hint_bit}, gamma2 {gamma2}");
                    }
                }
            }
        }
    }

    #[test]
    fn make_hint_cases() {
        let g = (Q - 1) / 32;
        let mut low = Poly::ZERO;
        let mut high = Poly::ZERO;
        low.0[..8].copy_from_slice(&[0, g, g + 1, -g, -g, -g - 1, 5, -5]);
        high.0[..8].copy_from_slice(&[1, 1, 1, 0, 3, 0, 0, 2]);
        assert_eq!(make_hint(&mut low, &high, g), 3);
        assert_eq!(low.0[..8], [0, 0, 1, 0, 1, 1, 0, 0]);
    }

    #[test]
    fn exceeds_is_exact() {
        let mut a = Poly::ZERO;
        a.0[200] = -99;
        assert!(exceeds(&a, 99) && !exceeds(&a, 100));
        a.0[200] = 99;
        assert!(exceeds(&a, 99) && !exceeds(&a, 100));
    }
}
