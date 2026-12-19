//! Pseudorandom sampling (FIPS 204 section 7.3).

use {
    crate::{
        encode::{packed_len, unpack_z, z_bits},
        field::Q,
        params::ParameterSet,
        poly::{Poly, N},
    },
    solana_keccak::{Sponge, SpongeBatch, RATE_SHAKE128, RATE_SHAKE256},
    zeroize::Zeroize,
};

/// Polynomials of `A` sampled together: every Keccak backend permutes a divisor of 8 states.
const BATCH_A: usize = 8;
/// Secret polynomials sampled together. Smaller, so that the short vectors waste no permutation.
const BATCH_S: usize = 4;

/// Appends coefficients below `Q` taken from 3-byte chunks of `bytes` until `a` is full; returns
/// the new count.
pub fn reject_uniform_scalar(a: &mut [i32; N], mut count: usize, bytes: &[u8]) -> usize {
    for chunk in bytes.as_chunks::<3>().0 {
        if count == N {
            break;
        }
        let t = i32::from_le_bytes([chunk[0], chunk[1], chunk[2] & 0x7f, 0]);
        a[count] = t;
        count += usize::from(t < Q);
    }
    count
}

#[cfg(all(target_arch = "aarch64", not(feature = "portable")))]
use crate::aarch64::reject_uniform;
#[cfg(not(all(target_arch = "aarch64", not(feature = "portable"))))]
use reject_uniform_scalar as reject_uniform;

/// `ExpandA` (Algorithm 32): the matrix in row-major order, already in the transform domain.
pub fn expand_a<P: ParameterSet>(matrix: &mut [Poly], rho: &[u8; 32]) {
    // 280 candidates, each accepted with probability 0.999: one more block is almost never needed.
    const FIRST: usize = 5 * RATE_SHAKE128;
    let mut seeds = [[0u8; 34]; BATCH_A];
    let mut bufs = [[0u8; FIRST]; BATCH_A];
    for (chunk_index, chunk) in matrix.chunks_mut(BATCH_A).enumerate() {
        let n = chunk.len();
        for (i, seed) in seeds[..n].iter_mut().enumerate() {
            let index = chunk_index * BATCH_A + i;
            seed[..32].copy_from_slice(rho);
            seed[32] = (index % P::L) as u8;
            seed[33] = (index / P::L) as u8;
        }
        let mut xof = SpongeBatch::<BATCH_A>::shake128(&seeds.each_ref().map(|s| &s[..])[..n]);
        let mut counts = [0; BATCH_A];
        let mut len = FIRST;
        while counts[..n].iter().any(|&c| c < N) {
            xof.squeeze_blocks(&mut bufs.each_mut().map(|b| &mut b[..len])[..n]);
            for ((poly, count), buf) in chunk.iter_mut().zip(&mut counts).zip(&bufs) {
                *count = reject_uniform(&mut poly.0, *count, &buf[..len]);
            }
            len = RATE_SHAKE128;
        }
    }
}

/// Appends coefficients in `[-eta, eta]` taken from the half-bytes of `bytes` until `a` is full;
/// returns the new count.
fn reject_bounded(a: &mut [i32; N], mut count: usize, bytes: &[u8], eta: i32) -> usize {
    for &byte in bytes {
        for t in [(byte & 15) as i32, (byte >> 4) as i32] {
            if count == N {
                return count;
            }
            // Written unconditionally and kept only if accepted, so that no branch depends on `t`.
            let (value, accepted) = if eta == 2 {
                // t mod 5 without a division.
                (2 - (t - ((205 * t) >> 10) * 5), t < 15)
            } else {
                (4 - t, t < 9)
            };
            a[count] = value;
            count += usize::from(accepted);
        }
    }
    count
}

/// One vector of `ExpandS` (Algorithm 33): `s[r]` is derived from `rho_prime` and the counter
/// `first + r`, so `s1` has `first = 0` and `s2` has `first = L`.
///
/// The rejection loop reveals how many half-bytes were rejected, as in every implementation of
/// the standard, but nothing about the accepted coefficients.
pub fn expand_s<P: ParameterSet>(s: &mut [Poly], rho_prime: &[u8; 64], first: usize) {
    const FIRST: usize = 2 * RATE_SHAKE256;
    let mut seeds = [[0u8; 66]; BATCH_S];
    let mut bufs = [[0u8; FIRST]; BATCH_S];
    for (chunk_index, chunk) in s.chunks_mut(BATCH_S).enumerate() {
        let n = chunk.len();
        for (i, seed) in seeds[..n].iter_mut().enumerate() {
            seed[..64].copy_from_slice(rho_prime);
            seed[64..].copy_from_slice(&((first + chunk_index * BATCH_S + i) as u16).to_le_bytes());
        }
        let mut xof = SpongeBatch::<BATCH_S>::shake256(&seeds.each_ref().map(|s| &s[..])[..n]);
        let mut counts = [0; BATCH_S];
        let mut len = FIRST;
        while counts[..n].iter().any(|&c| c < N) {
            xof.squeeze_blocks(&mut bufs.each_mut().map(|b| &mut b[..len])[..n]);
            for ((poly, count), buf) in chunk.iter_mut().zip(&mut counts).zip(&bufs) {
                *count = reject_bounded(&mut poly.0, *count, &buf[..len], P::ETA);
            }
            len = RATE_SHAKE256;
        }
    }
    seeds.as_flattened_mut().zeroize();
    bufs.as_flattened_mut().zeroize();
}

/// `ExpandMask` (Algorithm 34): `y[r]` is derived from `rho_second` and the counter `kappa + r`.
pub fn expand_mask<P: ParameterSet>(y: &mut [Poly], rho_second: &[u8; 64], kappa: u16) {
    // Enough blocks for 20 bits per coefficient.
    const LEN: usize = 5 * RATE_SHAKE256;
    let packed = packed_len(z_bits::<P>());
    let mut seeds = [[0u8; 66]; BATCH_S];
    let mut bufs = [[0u8; LEN]; BATCH_S];
    for (chunk_index, chunk) in y.chunks_mut(BATCH_S).enumerate() {
        let n = chunk.len();
        for (i, seed) in seeds[..n].iter_mut().enumerate() {
            seed[..64].copy_from_slice(rho_second);
            let counter = kappa.wrapping_add((chunk_index * BATCH_S + i) as u16);
            seed[64..].copy_from_slice(&counter.to_le_bytes());
        }
        let mut xof = SpongeBatch::<BATCH_S>::shake256(&seeds.each_ref().map(|s| &s[..])[..n]);
        xof.squeeze_blocks(&mut bufs.each_mut().map(|b| &mut b[..])[..n]);
        for (poly, buf) in chunk.iter_mut().zip(&bufs) {
            unpack_z::<P>(poly, &buf[..packed]);
        }
    }
    seeds.as_flattened_mut().zeroize();
    bufs.as_flattened_mut().zeroize();
}

/// `SampleInBall` (Algorithm 29): a polynomial with `TAU` coefficients in `{-1, 1}` and the rest
/// zero. Not constant time: the challenge is public.
pub fn sample_in_ball<P: ParameterSet>(c: &mut Poly, c_tilde: &[u8]) {
    let mut xof = Sponge::shake256();
    xof.update(c_tilde);
    let mut buf = [0u8; RATE_SHAKE256];
    xof.squeeze(&mut buf);
    let mut signs = u64::from_le_bytes(buf[..8].try_into().unwrap());
    let mut pos = 8;
    *c = Poly::ZERO;
    for i in N - P::TAU..N {
        let j = loop {
            if pos == buf.len() {
                xof.squeeze(&mut buf);
                pos = 0;
            }
            let byte = buf[pos] as usize;
            pos += 1;
            if byte <= i {
                break byte;
            }
        };
        c.0[i] = c.0[j];
        c.0[j] = 1 - 2 * (signs & 1) as i32;
        signs >>= 1;
    }
}
