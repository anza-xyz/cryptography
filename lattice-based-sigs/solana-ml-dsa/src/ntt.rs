//! The number-theoretic transform of FIPS 204 section 7.5.
//!
//! Transformed polynomials are not kept reduced: [`forward`] accepts coefficients below `Q` in
//! absolute value and returns coefficients below `9 * Q`.
//!
//! Multiplication by the constant twiddles uses whichever reduction measured fastest: Plantard in
//! the portable code here, Barrett in the NEON assembly. The alternatives that lost are kept as
//! test-only code so the comparison can be repeated (`cargo test --release -- --ignored micro`).

use crate::{
    field::{centered, pow, Q},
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

/// `1 / ZETAS[k]`: the inverse transform undoes a butterfly with twiddle `z` by one with `1 / z`.
pub const INVERSE_ZETAS: [i32; N] = {
    let mut z = [0; N];
    let mut k = 0;
    while k < N {
        z[k] = centered(pow(ZETAS[k] as i64, Q as u32 - 2));
        k += 1;
    }
    z
};

/// `2^32 / 256 mod Q`: the scaling of the inverse transform, times the Montgomery factor that
/// [`dot`] removes.
pub const INVERSE_SCALE: i32 = centered(pow(2, 32) * pow(256, Q as u32 - 2));

#[cfg_attr(all(target_arch = "aarch64", not(feature = "portable"), not(test)), allow(dead_code))]
pub mod portable {
    use {super::*, crate::field::montgomery_reduce};

    /// `Q^-1 mod 2^64`, by Newton iteration.
    const QINV64: u64 = {
        let mut x = 1u64;
        let mut i = 0;
        while i < 6 {
            x = x.wrapping_mul(2u64.wrapping_sub((Q as u64).wrapping_mul(x)));
            i += 1;
        }
        x
    };

    /// Slack exponent of the signed Plantard reduction; it needs `Q < 2^(32 - ALPHA - 1)`.
    const ALPHA: u32 = 8;

    /// The Plantard form of the constant `z`: `z * (-2^64) * Q^-1 mod 2^64`.
    pub(crate) const fn plantard(z: i32) -> i64 {
        let scaled = (Q as i64 - (z as i64).rem_euclid(Q as i64) * pow(2, 64) % Q as i64) % Q as i64;
        (scaled as u64).wrapping_mul(QINV64) as i64
    }

    const fn plantard_all(z: &[i32; N]) -> [i64; N] {
        let mut out = [0; N];
        let mut k = 0;
        while k < N {
            out[k] = plantard(z[k]);
            k += 1;
        }
        out
    }

    const FORWARD: [i64; N] = plantard_all(&ZETAS);
    const INVERSE: [i64; N] = plantard_all(&INVERSE_ZETAS);
    const SCALE: i64 = plantard(INVERSE_SCALE);
    /// The twiddle of the last inverse layer with the scaling folded in.
    const LAST: i64 = plantard(centered(INVERSE_ZETAS[1] as i64 * INVERSE_SCALE as i64));

    /// `a * z mod Q` for `constant = plantard(z)` and any `a`, at most `Q / 2` in absolute value
    /// (Plantard 2021, in the signed form of Huang et al. 2022): one 64-bit and one 32-bit
    /// multiplication, against three 32-bit ones for Montgomery.
    #[inline(always)]
    pub(crate) fn mul(a: i32, constant: i64) -> i32 {
        let high = ((a as i64).wrapping_mul(constant) >> 32) as i32;
        (((high as i64 + (1 << ALPHA)) * Q as i64) >> 32) as i32
    }

    pub fn forward(a: &mut Poly) {
        let mut len = N / 2;
        while len > 0 {
            // The blocks of this layer use the twiddles `N / (2 * len)..N / len` in order.
            for (block, &zeta) in a.0.chunks_exact_mut(2 * len).zip(&FORWARD[N / (2 * len)..]) {
                let (lo, hi) = block.split_at_mut(len);
                for (x, y) in lo.iter_mut().zip(hi) {
                    let t = mul(*y, zeta);
                    *y = *x - t;
                    *x += t;
                }
            }
            len /= 2;
        }
    }

    pub fn inverse_to_montgomery(a: &mut Poly) {
        let mut len = 1;
        while len < N / 2 {
            for (block, &zeta) in a.0.chunks_exact_mut(2 * len).zip(&INVERSE[N / (2 * len)..]) {
                let (lo, hi) = block.split_at_mut(len);
                for (x, y) in lo.iter_mut().zip(hi) {
                    let t = *x;
                    *x = t + *y;
                    *y = mul(t - *y, zeta);
                }
            }
            len *= 2;
        }
        // The last layer also scales: both outputs are multiplied.
        let (lo, hi) = a.0.split_at_mut(N / 2);
        for (x, y) in lo.iter_mut().zip(hi) {
            let t = *x;
            *x = mul(t + *y, SCALE);
            *y = mul(t - *y, LAST);
        }
    }

    pub fn dot(out: &mut Poly, a: &[Poly], b: &[Poly]) {
        for (j, o) in out.0.iter_mut().enumerate() {
            let acc: i64 = a.iter().zip(b).map(|(x, y)| x.0[j] as i64 * y.0[j] as i64).sum();
            *o = montgomery_reduce(acc);
        }
    }

    pub fn dot_plus(out: &mut Poly, a: &[Poly], b: &[Poly], a2: &Poly, b2: &Poly) {
        for (j, o) in out.0.iter_mut().enumerate() {
            let acc: i64 = a.iter().zip(b).map(|(x, y)| x.0[j] as i64 * y.0[j] as i64).sum();
            *o = montgomery_reduce(acc + a2.0[j] as i64 * b2.0[j] as i64);
        }
    }

    /// The forward transform with Montgomery multiplication, for the timing comparison.
    #[cfg(test)]
    pub fn forward_montgomery(a: &mut Poly) {
        const ZETAS_MONTGOMERY: [i32; N] = {
            let mut z = ZETAS;
            let mut k = 0;
            while k < N {
                z[k] = centered(((z[k] as i64) << 32) % Q as i64);
                k += 1;
            }
            z
        };
        let mut len = N / 2;
        while len > 0 {
            for (block, &zeta) in a.0.chunks_exact_mut(2 * len).zip(&ZETAS_MONTGOMERY[N / (2 * len)..]) {
                let (lo, hi) = block.split_at_mut(len);
                for (x, y) in lo.iter_mut().zip(hi) {
                    let t = montgomery_reduce(zeta as i64 * *y as i64);
                    *y = *x - t;
                    *x += t;
                }
            }
            len /= 2;
        }
    }
}

#[cfg(all(target_arch = "aarch64", not(feature = "portable")))]
use crate::aarch64 as backend;
#[cfg(all(target_arch = "x86_64", not(feature = "portable")))]
use crate::x86 as backend;
#[cfg(not(all(any(target_arch = "aarch64", target_arch = "x86_64"), not(feature = "portable"))))]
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

/// [`dot`] with one more term, `a2 * b2`, which need not lie next to the others. The bound on the
/// sum is the same, and a matrix row times a transformed vector plus one product of two
/// transformed polynomials stays within it: at most `7 * 9 + 81` times `Q^2`.
#[inline]
pub fn dot_plus(out: &mut Poly, a: &[Poly], b: &[Poly], a2: &Poly, b2: &Poly) {
    debug_assert!(a.len() == b.len() && a.len() <= 7);
    backend::dot_plus(out, a, b, a2, b2);
}

#[cfg(test)]
pub(crate) mod tests {
    extern crate std;
    use {super::*, std::vec::Vec};

    /// Deterministic pseudorandom coefficients with absolute value at most `bound`.
    pub fn random_poly(seed: u64, bound: i32) -> Poly {
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let mut p = Poly::ZERO;
        for x in &mut p.0 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *x = (state % (2 * bound as u64 + 1)) as i32 - bound;
        }
        p
    }

    /// Inputs for the transforms: random ones and, every few seeds, ones at the bound.
    pub fn transform_input(seed: u64) -> Poly {
        let mut input = random_poly(seed, Q - 1);
        if seed.is_multiple_of(5) {
            input.0.iter_mut().for_each(|x| *x = if *x < 0 { -(Q - 1) } else { Q - 1 });
        }
        input
    }

    pub fn canonical(p: &Poly) -> Vec<i32> {
        p.0.iter().map(|&x| x.rem_euclid(Q)).collect()
    }

    pub fn max_abs(p: &Poly) -> i32 {
        p.0.iter().map(|x| x.abs()).max().unwrap()
    }

    /// The transform by its definition: `a_hat[k] = a(ZETA^(2 brv(k) + 1))`.
    fn forward_by_definition(a: &Poly) -> Vec<i32> {
        (0..N)
            .map(|k| {
                let root = pow(ZETA, 2 * (k as u8).reverse_bits() as u32 + 1);
                let value = a.0.iter().rev().fold(0i64, |acc, &c| (acc * root + c as i64).rem_euclid(Q as i64));
                value as i32
            })
            .collect()
    }

    #[test]
    fn plantard_multiplies() {
        for (a, z) in [(1, 1), (-1, 5), (Q - 1, Q - 1), (i32::MAX, 1753), (i32::MIN, -1753), (9 * Q, 4190208)] {
            let r = portable::mul(a, portable::plantard(z));
            assert_eq!(r.rem_euclid(Q) as i64, (a as i64 * z as i64).rem_euclid(Q as i64));
            assert!(r.abs() <= Q / 2 + 1);
        }
    }

    #[test]
    fn portable_forward_matches_definition() {
        for seed in 0..5 {
            let input = transform_input(seed);
            let (mut plantard, mut montgomery) = (input, input);
            portable::forward(&mut plantard);
            portable::forward_montgomery(&mut montgomery);
            let want = forward_by_definition(&input);
            assert_eq!(canonical(&plantard), want);
            assert_eq!(canonical(&montgomery), want);
            assert!(max_abs(&plantard) < 9 * Q && max_abs(&montgomery) < 9 * Q);
        }
    }

    #[test]
    fn portable_inverse_inverts() {
        for seed in 0..20 {
            let input = transform_input(seed);
            let mut a = input;
            portable::forward(&mut a);
            crate::poly::reduce(&mut a);
            portable::inverse_to_montgomery(&mut a);
            assert!(max_abs(&a) < Q);
            // The result carries the factor 2^32.
            let want: Vec<i32> = input.0.iter().map(|&x| ((x as i64) << 32).rem_euclid(Q as i64) as i32).collect();
            assert_eq!(canonical(&a), want);
        }
    }

    #[test]
    fn portable_dot_multiplies() {
        let (a, b) = (random_poly(1, Q - 1), random_poly(2, 9 * Q - 1));
        let mut out = Poly::ZERO;
        portable::dot(&mut out, &[a, b], &[b, a]);
        for j in 0..N {
            let want = 2 * a.0[j] as i64 * b.0[j] as i64;
            assert_eq!(((out.0[j] as i64) << 32).rem_euclid(Q as i64), want.rem_euclid(Q as i64));
        }
    }
}
