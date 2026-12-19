//! Products of a secret polynomial with the challenge, computed without a transform.
//!
//! The challenge has only `TAU` nonzero coefficients, each 1 or -1, and the secret polynomials
//! have coefficients in `[-ETA, ETA]`. Their product is therefore a sum of `TAU` rotations of the
//! secret, small enough to accumulate in bytes: cheaper than a multiplication in the transform
//! domain followed by an inverse transform, and the result needs no reduction.
//!
//! Where the nonzero coefficients of the challenge are is public, so the table offsets below are
//! not secret; the entries that are read are.

use {
    crate::{
        params::ParameterSet,
        poly::{Poly, N},
    },
    zeroize::DefaultIsZeroes,
};

/// A secret polynomial `s` prepared for multiplication: the coefficients of `-s | s | -s`, each
/// with `ETA` added to make it a byte.
///
/// The `N` entries from `N - i` on are `x^i s`, and those from `2 N - i` on are `-x^i s`.
#[derive(Clone, Copy)]
#[repr(C, align(64))]
pub struct Table([u8; 3 * N]);

impl Default for Table {
    fn default() -> Self {
        Self([0; 3 * N])
    }
}

impl DefaultIsZeroes for Table {}

impl Table {
    /// Prepares `s`, whose coefficients are in `[-ETA, ETA]`.
    pub fn set<P: ParameterSet>(&mut self, s: &Poly) {
        vectorized!({
            let (first, rest) = self.0.split_at_mut(N);
            let (second, third) = rest.split_at_mut(N);
            for (((minus, plus), again), &coeff) in first.iter_mut().zip(second).zip(third).zip(&s.0) {
                *minus = (P::ETA - coeff) as u8;
                *plus = (P::ETA + coeff) as u8;
                *again = *minus;
            }
        })
    }
}

/// A fixed-length array of tables.
pub trait TableArray: AsRef<[Table]> + AsMut<[Table]> {
    fn zeroed() -> Self;
}

impl<const LEN: usize> TableArray for [Table; LEN] {
    fn zeroed() -> Self {
        [Table::default(); LEN]
    }
}

/// Room for the table offsets of the nonzero coefficients of a challenge: `TAU` is at most 60.
pub type Offsets = [u16; 64];

/// The table offset for a challenge coefficient of 1, or -1 if `negative`, at `index`.
pub fn offset(index: usize, negative: bool) -> u16 {
    ((1 + negative as usize) * N - index) as u16
}

/// Sets `c` to the challenge whose nonzero coefficients have the table offsets `offsets`.
pub fn challenge(c: &mut Poly, offsets: &[u16]) {
    *c = Poly::ZERO;
    for &offset in offsets {
        let offset = offset as usize;
        if offset <= N {
            c.0[N - offset] = 1;
        } else {
            c.0[2 * N - offset] = -1;
        }
    }
}

/// Sets `out` to the product of the challenge with offsets `offsets` and the polynomial of
/// `table`. The coefficients are exact: at most `BETA` in absolute value.
pub fn mul<P: ParameterSet>(out: &mut Poly, table: &Table, offsets: &[u16]) {
    vectorized!({
        // Table entries are at most 2 ETA, so this many of them can be summed in a byte.
        let group = 255 / (2 * P::ETA as usize);
        let mut bias = offsets.len() as i32 * P::ETA;
        for offsets in offsets.chunks(group) {
            let mut sum = [0u8; N];
            for &offset in offsets {
                let window: &[u8; N] = table.0[offset as usize..][..N].try_into().unwrap();
                for (sum, entry) in sum.iter_mut().zip(window) {
                    *sum += entry;
                }
            }
            // The first group overwrites `out` and removes what was added to the table entries.
            if bias != 0 {
                for (out, sum) in out.0.iter_mut().zip(sum) {
                    *out = sum as i32 - bias;
                }
                bias = 0;
            } else {
                for (out, sum) in out.0.iter_mut().zip(sum) {
                    *out += sum as i32;
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{ntt, poly, sample, MlDsa44, MlDsa65, MlDsa87},
    };

    fn matches_transform<P: ParameterSet>() {
        let mut secret = [Poly::ZERO; 2];
        sample::expand_s::<P>(&mut secret, &[P::TAU as u8; 64], 0);
        for seed in 0..50u8 {
            let mut c = Poly::ZERO;
            sample::sample_in_ball::<P>(&mut c, &[seed; 32]);
            let mut offsets = [0; 64];
            sample::sample_in_ball_offsets::<P>(&mut offsets, &[seed; 32]);
            let mut expanded = Poly::ZERO;
            challenge(&mut expanded, &offsets[..P::TAU]);
            assert_eq!(expanded.0, c.0);
            let mut table = Table::default();
            table.set::<P>(&secret[1]);
            let mut product = Poly::ZERO;
            mul::<P>(&mut product, &table, &offsets[..P::TAU]);

            let (mut c_hat, mut s_hat, mut expected) = (c, secret[1], Poly::ZERO);
            ntt::forward(&mut c_hat);
            ntt::forward(&mut s_hat);
            ntt::dot(&mut expected, &[c_hat], &[s_hat]);
            ntt::inverse_to_montgomery(&mut expected);
            poly::reduce(&mut expected);
            assert_eq!(product.0, expected.0);
        }
    }

    #[test]
    fn mul_matches_transform() {
        matches_transform::<MlDsa44>();
        matches_transform::<MlDsa65>();
        matches_transform::<MlDsa87>();
    }
}
