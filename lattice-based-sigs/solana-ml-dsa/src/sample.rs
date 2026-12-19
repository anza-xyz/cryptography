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
#[cfg(all(target_arch = "x86_64", not(feature = "portable")))]
use crate::x86::reject_uniform;
#[cfg(not(all(any(target_arch = "aarch64", target_arch = "x86_64"), not(feature = "portable"))))]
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
    // A full batch fills whole Keccak calls where the batch width divides it, and the hash would
    // then need calls of its own: one polynomial fewer leaves it room. Without batching there is
    // no room to leave.
    let width = solana_keccak::batch_width();
    let batch = if hashed.is_some() && width > 1 && BATCH.is_multiple_of(width) { BATCH - 1 } else { BATCH };
    for start in (0..matrix.len()).step_by(batch) {
        if let Some(hashed) = &mut hashed {
            ready = (hashed.complete)(&matrix[..start], hashed.message);
        }
        let chunk = &mut matrix[start..];
        let n = chunk.len().min(batch);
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
#[cfg(all(target_arch = "x86_64", not(feature = "portable")))]
use crate::x86::reject_bounded;
#[cfg(not(all(any(target_arch = "aarch64", target_arch = "x86_64"), not(feature = "portable"))))]
use reject_bounded_scalar as reject_bounded;

/// For each set of accepted positions among eight, the table lookup that moves the accepted
/// bytes to the front, in order. The other lanes get index 255, which yields zero.
#[cfg(all(any(target_arch = "aarch64", target_arch = "x86_64"), not(feature = "portable")))]
pub static COMPACT: [[u8; 8]; 256] = {
    let mut table = [[0xff; 8]; 256];
    let mut mask = 0;
    while mask < 256 {
        let (mut from, mut to) = (0, 0);
        while from < 8 {
            if mask >> from & 1 == 1 {
                table[mask][to] = from as u8;
                to += 1;
            }
            from += 1;
        }
        mask += 1;
    }
    table
};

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
    crate::ct::wipe(seeds.as_flattened_mut());
}

/// The sponge output of `ExpandMask`: enough blocks for 20 bits per coefficient of every
/// polynomial of a vector. The caller keeps it across calls, so that it is cleared and wiped once
/// per signature instead of once per attempt.
pub struct MaskBytes([[u8; MASK_BLOCKS * RATE_SHAKE256]; BATCH]);

const MASK_BLOCKS: usize = 5;

impl MaskBytes {
    pub fn new() -> Self {
        Self([[0; MASK_BLOCKS * RATE_SHAKE256]; BATCH])
    }
}

impl Drop for MaskBytes {
    fn drop(&mut self) {
        crate::ct::wipe(self.0.as_flattened_mut());
    }
}

/// The first half of `ExpandMask` (Algorithm 34): squeezes the bytes of the vector derived from
/// `rho_second` and the counters from `kappa` on.
///
/// The permutations of `alongside`, as many as there is room for, are done in the same Keccak
/// calls. That is how the signing loop pays for its challenge hash, which cannot be batched:
/// it squeezes the mask of the next attempt, needed more often than not, while hashing.
pub fn squeeze_mask<P: ParameterSet>(
    bytes: &mut MaskBytes,
    rho_second: &[u8; 64],
    kappa: u16,
    mut alongside: Option<&mut ChallengeHash>,
) {
    let mut seeds = [[0u8; 66]; MASK_GROUP];
    let width = solana_keccak::batch_width();
    let mut first = 0;
    while first < P::L {
        let n = mask_group(P::L - first, width, alongside.is_some());
        for (i, seed) in seeds[..n].iter_mut().enumerate() {
            seed[..64].copy_from_slice(rho_second);
            seed[64..].copy_from_slice(&kappa.wrapping_add((first + i) as u16).to_le_bytes());
        }
        let mut xof = SpongeBatch::<MASK_GROUP>::shake256(&seeds.each_ref().map(|s| &s[..])[..n]);
        for block_index in 0..MASK_BLOCKS {
            // The challenge hash rides along where the Keccak call has room for it.
            let rider = alongside.as_deref_mut().filter(|_| n < width).map(ChallengeHash::advance);
            xof.squeeze_block_with(rider, |i, block| {
                bytes.0[first + i][block_index * RATE_SHAKE256..][..RATE_SHAKE256].copy_from_slice(block);
            });
        }
        first += n;
    }
    crate::ct::wipe(seeds.as_flattened_mut());
}

/// The most polynomials of the mask squeezed together.
const MASK_GROUP: usize = 4;

/// How many polynomials of the mask to squeeze together, of the `rest` still to do, when the
/// batched Keccak permutation takes `width` states at once and `rider` says whether a state of
/// the challenge hash goes along.
fn mask_group(rest: usize, width: usize, rider: bool) -> usize {
    if width >= 4 {
        // Groups as even as possible, that leave room for the challenge hash if it comes along.
        let room = if rider { width - 1 } else { width };
        let groups = rest.div_ceil(room.min(MASK_GROUP));
        rest.div_ceil(groups)
    } else if rest % 2 == 1 {
        // A three if the rest is odd, then pairs: the backends that permute three states at
        // once have room for a state of the challenge hash next to a pair. Without batching, the
        // grouping makes no difference.
        3
    } else {
        2
    }
}

/// The second half of `ExpandMask`: the vector `y` of the bytes of [`squeeze_mask`].
pub fn unpack_mask<P: ParameterSet>(y: &mut [Poly], bytes: &MaskBytes) {
    for (poly, buf) in y.iter_mut().zip(&bytes.0) {
        unpack_z::<P>(poly, &buf[..packed_len(z_bits::<P>())]);
    }
}

/// `ExpandMask` (Algorithm 34): `y[r]` is derived from `rho_second` and the counter `kappa + r`.
#[cfg(test)]
pub fn expand_mask<P: ParameterSet>(y: &mut [Poly], bytes: &mut MaskBytes, rho_second: &[u8; 64], kappa: u16) {
    squeeze_mask::<P>(bytes, rho_second, kappa, None);
    unpack_mask::<P>(y, bytes);
}

/// The chain of hashes that turns a message into a challenge: the commitment hash `c_tilde` of
/// the message, then the sponge `SampleInBall` reads. One permutation depends on the one before,
/// so they can only be batched with permutations of something else: see [`squeeze_mask`].
pub struct ChallengeHash<'a> {
    message: &'a [u8],
    c_tilde: &'a mut [u8],
    hash: Sponge,
    padded: bool,
    ball: Option<Sponge>,
}

impl<'a> ChallengeHash<'a> {
    pub fn new(message: &'a [u8], c_tilde: &'a mut [u8]) -> Self {
        Self { message, c_tilde, hash: Sponge::shake256(), padded: false, ball: None }
    }

    /// Takes the chain one step further, to its next permutation, and returns the sponge in
    /// which that permutation is due. At the end of the chain that sponge needs none.
    fn advance(&mut self) -> &mut Sponge {
        if !self.padded {
            let (block, rest) = self.message.split_at(self.message.len().min(RATE_SHAKE256));
            self.hash.update(block);
            self.message = rest;
            if block.len() < RATE_SHAKE256 {
                self.hash.pad();
                self.padded = true;
            }
            return &mut self.hash;
        }
        self.ball.get_or_insert_with(|| {
            self.hash.squeeze(self.c_tilde);
            // The challenge is public if the attempt succeeds, and a rejected one reveals nothing
            // useful: it is a hash of values that are discarded.
            crate::ct::declassify(self.c_tilde);
            challenge_sponge(self.c_tilde)
        })
    }

    /// Completes the chain: `c_tilde` is set, and the first `TAU` entries of `offsets` are the
    /// table offsets of the nonzero coefficients of the challenge, as the sparse products take
    /// them.
    pub fn finish<P: ParameterSet>(mut self, offsets: &mut Offsets) {
        while self.ball.is_none() {
            self.advance();
        }
        sample_in_ball_offsets_from::<P>(offsets, self.ball.take().unwrap());
    }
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
#[cfg(test)]
pub fn sample_in_ball_offsets<P: ParameterSet>(offsets: &mut Offsets, c_tilde: &[u8]) {
    sample_in_ball_offsets_from::<P>(offsets, challenge_sponge(c_tilde));
}

/// [`sample_in_ball_offsets`] from the sponge of the challenge.
pub fn sample_in_ball_offsets_from<P: ParameterSet>(offsets: &mut Offsets, xof: Sponge) {
    // Instead of shuffling 256 coefficients, follow the nonzero ones: where each is, and which
    // one is at each index. Indices without one point at a spare entry, so that no step has to
    // ask whether the coefficient it moves is zero.
    const SPARE: u8 = 63;
    let mut at = [SPARE; N];
    let mut index = [0u8; 64];
    let mut negative = [false; 64];
    let mut count = 0;
    ball_steps::<P>(xof, |i, j, sign| {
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
