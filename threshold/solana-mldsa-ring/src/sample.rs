//! Deterministic samplers from FIPS 204 (Algs. 29-34).

use crate::params::{MlDsaParams, N, Q};
use crate::poly::{Matrix, Poly, PolyVec};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Shake128, Shake256};

/// `ExpandA`: the matrix `A` in the NTT domain.
pub fn expand_a(rho: &[u8; 32], k: usize, l: usize) -> Matrix {
    let rows = (0..k)
        .map(|r| {
            (0..l)
                .map(|s| rej_ntt_poly(rho, s as u8, r as u8))
                .collect()
        })
        .collect();
    Matrix::from_ntt_rows(rows)
}

fn rej_ntt_poly(rho: &[u8; 32], s: u8, r: u8) -> [i32; N] {
    let mut h = Shake128::default();
    h.update(rho);
    h.update(&[s, r]);
    let mut xof = h.finalize_xof();
    let mut out = [0i32; N];
    let mut j = 0;
    while j < N {
        let mut b = [0u8; 3];
        xof.read(&mut b);
        let z = (((b[2] & 0x7f) as i32) << 16) | ((b[1] as i32) << 8) | b[0] as i32;
        if z < Q {
            out[j] = z;
            j += 1;
        }
    }
    out
}

fn coeff_from_half_byte(b: u8, eta: i32) -> Option<i32> {
    match eta {
        2 if b < 15 => Some(2 - (b % 5) as i32),
        4 if b < 9 => Some(4 - b as i32),
        2 | 4 => None,
        _ => panic!("unsupported eta {eta}: FIPS 204 defines only 2 and 4"),
    }
}

/// `RejBoundedPoly`: a polynomial with coefficients uniform in `[-eta, eta]`.
pub fn rej_bounded_poly(seed: &[u8], eta: i32) -> Poly {
    let mut h = Shake256::default();
    h.update(seed);
    let mut xof = h.finalize_xof();
    let mut out = [0i32; N];
    let mut j = 0;
    while j < N {
        let mut z = [0u8; 1];
        xof.read(&mut z);
        for half in [z[0] & 0x0f, z[0] >> 4] {
            if j < N
                && let Some(c) = coeff_from_half_byte(half, eta)
            {
                out[j] = c;
                j += 1;
            }
        }
    }
    Poly(out)
}

/// `ExpandS`: the short secret vectors `(s1, s2)` derived from a 64-byte seed.
pub fn expand_s(rho_prime: &[u8; 64], p: &MlDsaParams) -> (PolyVec, PolyVec) {
    let sample = |idx: usize| {
        let mut seed = rho_prime.to_vec();
        seed.extend_from_slice(&(idx as u16).to_le_bytes());
        rej_bounded_poly(&seed, p.eta)
    };
    let s1 = PolyVec((0..p.l).map(sample).collect());
    let s2 = PolyVec((0..p.k).map(|r| sample(p.l + r)).collect());
    (s1, s2)
}

/// `SampleInBall`: the ternary challenge polynomial with `tau` nonzero coefficients.
pub fn sample_in_ball(c_tilde: &[u8], tau: usize) -> Poly {
    let mut h = Shake256::default();
    h.update(c_tilde);
    let mut xof = h.finalize_xof();
    let mut signs = [0u8; 8];
    xof.read(&mut signs);
    let mut c = [0i32; N];
    for i in N - tau..N {
        let j = loop {
            let mut b = [0u8; 1];
            xof.read(&mut b);
            if (b[0] as usize) <= i {
                break b[0] as usize;
            }
        };
        c[i] = c[j];
        let bit = i + tau - N;
        c[j] = if (signs[bit / 8] >> (bit % 8)) & 1 == 1 {
            -1
        } else {
            1
        };
    }
    Poly(c)
}
