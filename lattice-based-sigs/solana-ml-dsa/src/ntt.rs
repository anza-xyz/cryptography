//! The number-theoretic transform of FIPS 204 section 7.5.
//!
//! Transformed polynomials are not kept reduced: [`forward`] accepts coefficients below `Q` in
//! absolute value and returns coefficients below `9 * Q`.

use crate::{
    field::{centered, pow},
    poly::{Poly, N},
};

/// A primitive 512th root of unity modulo `Q`.
const ZETA: i64 = 1753;

/// `ZETA^brv(k)` for `k` in `0..256`, where `brv` reverses the low 8 bits.
pub const ZETAS: [i32; N] = {
    let mut z = [0; N];
    let mut k = 0;
    while k < N {
        z[k] = centered(pow(ZETA, (k as u8).reverse_bits() as u32));
        k += 1;
    }
    z
};

#[cfg_attr(all(target_arch = "aarch64", not(feature = "portable"), not(test)), allow(dead_code))]
pub mod portable {
    use {
        super::*,
        crate::field::{montgomery_reduce, Q},
    };

    const fn to_montgomery(a: i32) -> i32 {
        centered(((a as i64) << 32) % Q as i64)
    }

    /// [`ZETAS`] in Montgomery form.
    const ZETAS_MONT: [i32; N] = {
        let mut z = ZETAS;
        let mut k = 0;
        while k < N {
            z[k] = to_montgomery(z[k]);
            k += 1;
        }
        z
    };

    /// `2^64 / 256 mod Q`: removes the factor 256 of the inverse and multiplies by `2^32`.
    const INVERSE_SCALE: i32 = centered(pow(2, 64) * pow(256, Q as u32 - 2));

    pub fn forward(a: &mut Poly) {
        let a = &mut a.0;
        let (mut k, mut len) = (0, N / 2);
        while len > 0 {
            for start in (0..N).step_by(2 * len) {
                k += 1;
                let zeta = ZETAS_MONT[k] as i64;
                let (lo, hi) = a[start..start + 2 * len].split_at_mut(len);
                for (x, y) in lo.iter_mut().zip(hi) {
                    let t = montgomery_reduce(zeta * *y as i64);
                    *y = *x - t;
                    *x += t;
                }
            }
            len /= 2;
        }
    }

    pub fn inverse_to_montgomery(a: &mut Poly) {
        let a = &mut a.0;
        let (mut k, mut len) = (N, 1);
        while len < N {
            for start in (0..N).step_by(2 * len) {
                k -= 1;
                let zeta = -ZETAS_MONT[k] as i64;
                let (lo, hi) = a[start..start + 2 * len].split_at_mut(len);
                for (x, y) in lo.iter_mut().zip(hi) {
                    let t = *x;
                    *x = t + *y;
                    *y = montgomery_reduce(zeta * (t - *y) as i64);
                }
            }
            len *= 2;
        }
        for x in a.iter_mut() {
            *x = montgomery_reduce(INVERSE_SCALE as i64 * *x as i64);
        }
    }

    pub fn dot(out: &mut Poly, a: &[Poly], b: &[Poly]) {
        for (j, o) in out.0.iter_mut().enumerate() {
            let acc: i64 = a.iter().zip(b).map(|(x, y)| x.0[j] as i64 * y.0[j] as i64).sum();
            *o = montgomery_reduce(acc);
        }
    }
}

#[cfg(all(target_arch = "aarch64", not(feature = "portable")))]
use crate::aarch64 as backend;
#[cfg(not(all(target_arch = "aarch64", not(feature = "portable"))))]
use portable as backend;

/// In-place forward transform. Input coefficients must be below `Q` in absolute value; output
/// coefficients are below `9 * Q`.
#[inline]
pub fn forward(a: &mut Poly) {
    backend::forward(a);
}

/// In-place inverse transform times `2^32`. Input coefficients must be below `Q` in absolute
/// value, and so are the output coefficients.
#[inline]
pub fn inverse_to_montgomery(a: &mut Poly) {
    backend::inverse_to_montgomery(a);
}

/// `out = 2^-32 * sum(a[i] * b[i])`, coefficient by coefficient, below `Q` in absolute value.
///
/// The sum of the absolute products must stay below `2^31 * Q` (about `256 * Q^2`). That covers a
/// matrix row (entries below `Q`) times a transformed vector (below `9 * Q`), and one product of
/// two transformed polynomials.
#[inline]
pub fn dot(out: &mut Poly, a: &[Poly], b: &[Poly]) {
    debug_assert!(a.len() == b.len() && a.len() <= 8);
    backend::dot(out, a, b);
}
