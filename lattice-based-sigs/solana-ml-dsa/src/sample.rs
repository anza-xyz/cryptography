//! Pseudorandom sampling (FIPS 204 section 7.3).

use {
    crate::{
        encode::{packed_len, unpack_z, z_bits},
        field::Q,
        params::ParameterSet,
        poly::{Poly, N},
        sparse::{self, Offsets},
    },
    solana_keccak::{Sponge, SpongeBatch, RATE_SHAKE256},
    zeroize::Zeroize,
};

/// Polynomials sampled together: a whole vector of any parameter set, and as many states as the
/// widest Keccak backend permutes at once.
const BATCH: usize = 8;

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

/// A SHAKE256 hash computed alongside `ExpandA`.
///
/// Hashing there is cheaper than doing it separately: the hash cannot be batched, but each of
/// its permutations can share a Keccak call with those of the matrix. The message may depend on
/// the matrix, as the public key does during key generation, if it can be completed in step
/// with it.
pub struct Hashed<'a> {
    pub message: &'a mut [u8],
    /// Set to the SHAKE256 of `message`.
    pub digest: &'a mut [u8],
    /// Called with the entries of the matrix that are complete, a growing prefix of it and at the
    /// end all of it, and with `message`: completes what it can of the message and returns the
    /// length of the part that is final. That must be all of it once the matrix is complete.
    pub complete: &'a mut dyn FnMut(&[Poly], &mut [u8]) -> usize,
}

/// `ExpandA` (Algorithm 32): the matrix in row-major order, already in the transform domain.
pub fn expand_a<P: ParameterSet>(matrix: &mut [Poly], rho: &[u8; 32], mut hashed: Option<Hashed<'_>>) {
    let mut hash = Sponge::shake256();
    // How much of the message the hash has absorbed, and how much of it is final.
    let (mut absorbed, mut ready) = (0, 0);
    let mut seeds = [[0u8; 34]; BATCH];
    for start in (0..matrix.len()).step_by(BATCH) {
        if let Some(hashed) = &mut hashed {
            ready = (hashed.complete)(&matrix[..start], hashed.message);
        }
        let chunk = &mut matrix[start..];
        let n = chunk.len().min(BATCH);
        for (i, seed) in seeds[..n].iter_mut().enumerate() {
            seed[..32].copy_from_slice(rho);
            seed[32] = ((start + i) % P::L) as u8;
            seed[33] = ((start + i) / P::L) as u8;
        }
        let mut xof = SpongeBatch::<BATCH>::shake128(&seeds.each_ref().map(|s| &s[..])[..n]);
        // A block holds 56 candidates, each accepted with probability 0.999: five blocks are
        // almost always enough.
        let mut counts = [0; BATCH];
        while counts[..n].iter().any(|&c| c < N) {
            // The hash absorbs at most one block per call, to be permuted in that call.
            if let Some(hashed) = &hashed {
                let rest = &hashed.message[absorbed..ready];
                if rest.len() >= RATE_SHAKE256 {
                    hash.update(&rest[..RATE_SHAKE256]);
                    absorbed += RATE_SHAKE256;
                } else if ready == hashed.message.len() {
                    hash.update(rest);
                    hash.pad();
                    absorbed = ready;
                }
            }
            xof.squeeze_block_with(Some(&mut hash), |i, block| {
                counts[i] = reject_uniform(&mut chunk[i].0, counts[i], block);
            });
        }
    }
    if let Some(hashed) = hashed {
        // Whatever could not be absorbed alongside the matrix.
        ready = (hashed.complete)(matrix, hashed.message);
        debug_assert_eq!(ready, hashed.message.len());
        hash.update(&hashed.message[absorbed..]);
        hash.squeeze(hashed.digest);
    }
}

#[cfg(all(target_arch = "aarch64", not(feature = "portable")))]
use crate::aarch64::reject_bounded;
#[cfg(not(all(target_arch = "aarch64", not(feature = "portable"))))]
use reject_bounded_scalar as reject_bounded;

/// Appends coefficients in `[-eta, eta]` taken from the half-bytes of `bytes` until `a` is full;
/// returns the new count.
pub fn reject_bounded_scalar(a: &mut [i32; N], mut count: usize, bytes: &[u8], eta: i32) -> usize {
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
/// The rejection loop reveals which half-bytes were rejected, as in every implementation of the
/// standard, but nothing about the accepted coefficients.
pub fn expand_s<P: ParameterSet>(s: &mut [Poly], rho_prime: &[u8; 64], first: usize) {
    let mut seeds = [[0u8; 66]; BATCH];
    for (chunk_index, chunk) in s.chunks_mut(BATCH).enumerate() {
        let n = chunk.len();
        for (i, seed) in seeds[..n].iter_mut().enumerate() {
            seed[..64].copy_from_slice(rho_prime);
            seed[64..].copy_from_slice(&((first + chunk_index * BATCH + i) as u16).to_le_bytes());
        }
        let mut xof = SpongeBatch::<BATCH>::shake256(&seeds.each_ref().map(|s| &s[..])[..n]);
        let mut counts = [0; BATCH];
        while counts[..n].iter().any(|&c| c < N) {
            xof.squeeze_block_with(None, |i, block| {
                counts[i] = reject_bounded(&mut chunk[i].0, counts[i], block, P::ETA);
            });
        }
    }
    seeds.as_flattened_mut().zeroize();
}

/// The sponge output [`expand_mask`] unpacks: enough blocks for 20 bits per coefficient of every
/// polynomial of a batch. The caller keeps it across calls, so that it is cleared and wiped once
/// per signature instead of once per attempt.
pub struct MaskBytes([[u8; 5 * RATE_SHAKE256]; BATCH]);

impl MaskBytes {
    pub fn new() -> Self {
        Self([[0; 5 * RATE_SHAKE256]; BATCH])
    }
}

impl Drop for MaskBytes {
    fn drop(&mut self) {
        self.0.as_flattened_mut().zeroize();
    }
}

/// `ExpandMask` (Algorithm 34): `y[r]` is derived from `rho_second` and the counter `kappa + r`.
pub fn expand_mask<P: ParameterSet>(y: &mut [Poly], bytes: &mut MaskBytes, rho_second: &[u8; 64], kappa: u16) {
    let packed = packed_len(z_bits::<P>());
    let mut seeds = [[0u8; 66]; BATCH];
    let bufs = &mut bytes.0;
    for (chunk_index, chunk) in y.chunks_mut(BATCH).enumerate() {
        let n = chunk.len();
        for (i, seed) in seeds[..n].iter_mut().enumerate() {
            seed[..64].copy_from_slice(rho_second);
            let counter = kappa.wrapping_add((chunk_index * BATCH + i) as u16);
            seed[64..].copy_from_slice(&counter.to_le_bytes());
        }
        let mut xof = SpongeBatch::<BATCH>::shake256(&seeds.each_ref().map(|s| &s[..])[..n]);
        xof.squeeze_blocks(&mut bufs.each_mut().map(|b| &mut b[..])[..n]);
        for (poly, buf) in chunk.iter_mut().zip(bufs.iter()) {
            unpack_z::<P>(poly, &buf[..packed]);
        }
    }
    seeds.as_flattened_mut().zeroize();
}

/// `SampleInBall` (Algorithm 29): a polynomial with `TAU` coefficients in `{-1, 1}` and the rest
/// zero. Not constant time: the challenge is public.
#[cfg(test)]
pub fn sample_in_ball<P: ParameterSet>(c: &mut Poly, c_tilde: &[u8]) {
    sample_in_ball_from::<P>(c, challenge_sponge(c_tilde));
}

/// The sponge [`sample_in_ball_from`] reads, with its first permutation due.
pub fn challenge_sponge(c_tilde: &[u8]) -> Sponge {
    let mut xof = Sponge::shake256();
    xof.update(c_tilde);
    xof.pad();
    xof
}

/// [`sample_in_ball`] from the sponge of the challenge, for a caller that has that sponge's first
/// permutation done together with another one.
pub fn sample_in_ball_from<P: ParameterSet>(c: &mut Poly, xof: Sponge) {
    *c = Poly::ZERO;
    ball_steps::<P>(xof, |i, j, negative| {
        c.0[i] = c.0[j];
        c.0[j] = 1 - 2 * negative as i32;
    });
}

/// [`sample_in_ball`] in the form the sparse products take: sets the first `TAU` entries of
/// `offsets` to the table offsets of the nonzero coefficients of the challenge.
pub fn sample_in_ball_offsets<P: ParameterSet>(offsets: &mut Offsets, c_tilde: &[u8]) {
    // Instead of shuffling 256 coefficients, follow the nonzero ones: where each is, and which
    // one is at each index. Indices without one point at a spare entry, so that no step has to
    // ask whether the coefficient it moves is zero.
    const SPARE: u8 = 63;
    let mut at = [SPARE; N];
    let mut index = [0u8; 64];
    let mut negative = [false; 64];
    let mut count = 0;
    ball_steps::<P>(challenge_sponge(c_tilde), |i, j, sign| {
        let moved = at[j];
        index[moved as usize] = i as u8;
        at[i] = moved;
        index[count] = j as u8;
        negative[count] = sign;
        at[j] = count as u8;
        count += 1;
    });
    for ((offset, &index), &negative) in offsets.iter_mut().zip(&index).zip(&negative).take(P::TAU) {
        *offset = sparse::offset(index as usize, negative);
    }
}

/// The steps of `SampleInBall`: calls `step(i, j, negative)` for each of its `TAU` iterations,
/// which is to move coefficient `j` to `i` and set coefficient `j` to -1 or 1.
fn ball_steps<P: ParameterSet>(mut xof: Sponge, mut step: impl FnMut(usize, usize, bool)) {
    let mut buf = [0u8; RATE_SHAKE256];
    xof.squeeze(&mut buf);
    let mut signs = u64::from_le_bytes(buf[..8].try_into().unwrap());
    let mut pos = 8;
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
        step(i, j, signs & 1 == 1);
        signs >>= 1;
    }
}
