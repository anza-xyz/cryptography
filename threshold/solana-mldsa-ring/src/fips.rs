//! Single-party ML-DSA key derivation and message hashing.
//!
//! Used to cross-check this crate against `ml-dsa` and to derive `mu` for signing.

use crate::encode::encode_vk;
use crate::params::MlDsaParams;
use crate::poly::PolyVec;
use crate::rounding::power2round;
use crate::sample::{expand_a, expand_s};
use sha3::Shake256;
use sha3::digest::{ExtendableOutput, Update, XofReader};

/// SHAKE256 of the concatenated inputs, squeezed to `out_len` bytes.
pub fn shake256(parts: &[&[u8]], out_len: usize) -> Vec<u8> {
    let mut h = Shake256::default();
    for p in parts {
        h.update(p);
    }
    let mut out = vec![0u8; out_len];
    h.finalize_xof().read(&mut out);
    out
}

/// Output of `ML-DSA.KeyGen_internal` (the pieces a signer needs).
pub struct KeyMaterial {
    /// Public matrix seed.
    pub rho: [u8; 32],
    /// Secret vector of length `l`, coefficients in `[-eta, eta]`.
    pub s1: PolyVec,
    /// Secret vector of length `k`, coefficients in `[-eta, eta]`.
    pub s2: PolyVec,
    /// High part of `t = A*s1 + s2`.
    pub t1: PolyVec,
    /// Low part of `t`, centered.
    pub t0: PolyVec,
}

/// `ML-DSA.KeyGen_internal(xi)` (FIPS 204, Alg. 6).
pub fn keygen_internal(xi: &[u8; 32], p: &MlDsaParams) -> KeyMaterial {
    let expanded = shake256(&[xi, &[p.k as u8, p.l as u8]], 128);
    let rho: [u8; 32] = expanded[..32].try_into().unwrap();
    let rho_prime: [u8; 64] = expanded[32..96].try_into().unwrap();
    let a = expand_a(&rho, p.k, p.l);
    let (s1, s2) = expand_s(&rho_prime, p);
    let t = a.mul_vec(&s1).add(&s2).reduced();
    let (t1, t0) = split_power2round(&t);
    KeyMaterial {
        rho,
        s1,
        s2,
        t1,
        t0,
    }
}

/// Apply `Power2Round` to every coefficient, returning `(t1, t0)`.
pub fn split_power2round(t: &PolyVec) -> (PolyVec, PolyVec) {
    let mut t1 = t.clone();
    let mut t0 = t.clone();
    for (i, poly) in t.0.iter().enumerate() {
        for (j, &c) in poly.0.iter().enumerate() {
            let (hi, lo) = power2round(c);
            t1.0[i].0[j] = hi;
            t0.0[i].0[j] = lo;
        }
    }
    (t1, t0)
}

/// `tr = H(pk, 64)`.
pub fn compute_tr(rho: &[u8; 32], t1: &PolyVec) -> [u8; 64] {
    shake256(&[&encode_vk(rho, t1)], 64).try_into().unwrap()
}

/// `mu = H(tr || 0 || |ctx| || ctx || msg, 64)` for pure ML-DSA signatures.
pub fn compute_mu(tr: &[u8; 64], ctx: &[u8], msg: &[u8]) -> [u8; 64] {
    assert!(ctx.len() <= 255, "context longer than 255 bytes");
    shake256(&[tr, &[0, ctx.len() as u8], ctx, msg], 64)
        .try_into()
        .unwrap()
}
