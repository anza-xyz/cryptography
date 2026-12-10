//! Number-theoretic transform over `Z_q[X]/(X^256 + 1)` (FIPS 204, Algs. 41/42).
//!
//! Coefficients are kept as canonical residues in `[0, q)`. All reductions are constant time
//! ([`crate::ct::reduce`]), so the transform is safe to run on secret data. Speed is not the goal.

use crate::ct::reduce;
use crate::params::{N, Q};

const QL: i64 = Q as i64;
const ZETA: i64 = 1753;
/// `256^{-1} mod q`.
const N_INV: i64 = 8_347_681;

const fn pow_mod(mut b: i64, mut e: u32) -> i64 {
    let mut r = 1;
    b %= QL;
    while e > 0 {
        if e & 1 == 1 {
            r = r * b % QL;
        }
        b = b * b % QL;
        e >>= 1;
    }
    r
}

const fn brv8(x: usize) -> usize {
    let mut r = 0;
    let mut i = 0;
    while i < 8 {
        r |= ((x >> i) & 1) << (7 - i);
        i += 1;
    }
    r
}

const fn zetas() -> [i64; N] {
    let mut t = [0; N];
    let mut i = 0;
    while i < N {
        t[i] = pow_mod(ZETA, brv8(i) as u32);
        i += 1;
    }
    t
}

static ZETAS: [i64; N] = zetas();

/// In-place forward NTT. Input and output are residues in `[0, q)`.
pub fn ntt(a: &mut [i32; N]) {
    let mut m = 0;
    let mut len = 128;
    while len >= 1 {
        let mut start = 0;
        while start < N {
            m += 1;
            let z = ZETAS[m];
            for j in start..start + len {
                let t = i64::from(reduce(z * i64::from(a[j + len])));
                a[j + len] = reduce(i64::from(a[j]) - t);
                a[j] = reduce(i64::from(a[j]) + t);
            }
            start += 2 * len;
        }
        len >>= 1;
    }
}

/// In-place inverse NTT. Input and output are residues in `[0, q)`.
pub fn inv_ntt(a: &mut [i32; N]) {
    let mut m = N;
    let mut len = 1;
    while len < N {
        let mut start = 0;
        while start < N {
            m -= 1;
            let z = QL - ZETAS[m];
            for j in start..start + len {
                let (lo, hi) = (i64::from(a[j]), i64::from(a[j + len]));
                a[j] = reduce(lo + hi);
                a[j + len] = reduce(z * i64::from(reduce(lo - hi)));
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    for x in a.iter_mut() {
        *x = reduce(i64::from(*x) * N_INV);
    }
}

/// Coefficient-wise product of two NTT-domain polynomials.
pub fn pointwise(a: &[i32; N], b: &[i32; N]) -> [i32; N] {
    let mut out = [0; N];
    for i in 0..N {
        out[i] = reduce(i64::from(a[i]) * i64::from(b[i]));
    }
    out
}
