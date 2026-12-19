//! Keccak-f[1600], SHAKE and SHA-3.
//!
//! The permutation comes in two forms: [`permute`] for one state and [`permute_batch`] for many
//! independent states, which uses the widest SIMD backend the CPU offers (three states per call with
//! the AArch64 SHA-3 extension, four with AVX2, eight with AVX-512). [`Sponge`] is a streaming
//! sponge over one state and [`SpongeBatch`] runs `N` sponges with equally long inputs in lockstep.
//!
//! All code is constant time: no branch or memory index depends on absorbed or squeezed data.

#![no_std]

#[cfg(all(target_arch = "aarch64", not(feature = "portable")))]
mod aarch64;
mod portable;
#[cfg(all(target_arch = "x86_64", not(feature = "portable")))]
mod x86;

use zeroize::Zeroize;

/// Rate of SHAKE256 in bytes.
pub const RATE_SHAKE256: usize = 136;
/// Rate of SHAKE128 in bytes.
pub const RATE_SHAKE128: usize = 168;

const SUFFIX_SHAKE: u8 = 0x1f;
const SUFFIX_SHA3: u8 = 0x06;

/// A Keccak-f[1600] state: 25 little-endian lanes.
pub type State = [u64; 25];

/// Permutes one state.
#[inline]
pub fn permute(state: &mut State) {
    portable::keccak_f1600(state);
}

/// Permutes every state in `states`, several at a time where the CPU allows.
pub fn permute_batch(states: &mut [State]) {
    #[cfg(all(target_arch = "aarch64", not(feature = "portable")))]
    if aarch64::available() {
        // SAFETY: the SHA-3 extension is available.
        return unsafe { aarch64::permute_batch(states) };
    }
    #[cfg(all(target_arch = "x86_64", not(feature = "portable")))]
    {
        if x86::avx512_available() {
            // SAFETY: AVX-512F is available.
            return unsafe { x86::permute_batch_avx512(states) };
        }
        if x86::avx2_available() {
            // SAFETY: AVX2 is available.
            return unsafe { x86::permute_batch_avx2(states) };
        }
    }
    states.iter_mut().for_each(portable::keccak_f1600);
}

#[inline(always)]
fn xor_byte(state: &mut State, i: usize, b: u8) {
    state[i / 8] ^= (b as u64) << (8 * (i % 8));
}

/// XORs `data` into the state bytes starting at byte `pos`.
#[inline(always)]
fn xor_bytes(state: &mut State, mut pos: usize, mut data: &[u8]) {
    while !pos.is_multiple_of(8) && !data.is_empty() {
        xor_byte(state, pos, data[0]);
        pos += 1;
        data = &data[1..];
    }
    let (lanes, tail) = data.as_chunks::<8>();
    for (lane, bytes) in state[pos / 8..].iter_mut().zip(lanes) {
        *lane ^= u64::from_le_bytes(*bytes);
    }
    pos += 8 * lanes.len();
    for (i, &b) in tail.iter().enumerate() {
        xor_byte(state, pos + i, b);
    }
}

/// Copies state bytes `pos..pos + out.len()` into `out`.
#[inline(always)]
fn read_bytes(state: &State, mut pos: usize, mut out: &mut [u8]) {
    while !pos.is_multiple_of(8) && !out.is_empty() {
        out[0] = (state[pos / 8] >> (8 * (pos % 8))) as u8;
        pos += 1;
        out = &mut out[1..];
    }
    let (lanes, tail) = out.as_chunks_mut::<8>();
    for (bytes, lane) in lanes.iter_mut().zip(&state[pos / 8..]) {
        *bytes = lane.to_le_bytes();
    }
    pos += 8 * lanes.len();
    for (i, b) in tail.iter_mut().enumerate() {
        *b = (state[(pos + i) / 8] >> (8 * ((pos + i) % 8))) as u8;
    }
}

/// Streaming sponge with a fixed rate and domain-separation suffix.
///
/// Absorb with [`update`](Self::update), then squeeze any number of times with
/// [`squeeze`](Self::squeeze). The state is wiped on drop because it may hold secret input.
#[derive(Clone)]
pub struct Sponge {
    state: State,
    rate: usize,
    pos: usize,
    suffix: u8,
    squeezing: bool,
}

impl Drop for Sponge {
    fn drop(&mut self) {
        self.state.zeroize();
    }
}

impl Sponge {
    pub fn shake256() -> Self {
        Self::new(RATE_SHAKE256, SUFFIX_SHAKE)
    }

    pub fn shake128() -> Self {
        Self::new(RATE_SHAKE128, SUFFIX_SHAKE)
    }

    /// SHA3-`bits` for bits in {224, 256, 384, 512}.
    pub fn sha3(bits: usize) -> Self {
        Self::new(200 - bits / 4, SUFFIX_SHA3)
    }

    fn new(rate: usize, suffix: u8) -> Self {
        Self { state: [0; 25], rate, pos: 0, suffix, squeezing: false }
    }

    /// Absorbs `data`. Must not be called after squeezing has started.
    pub fn update(&mut self, mut data: &[u8]) {
        debug_assert!(!self.squeezing, "update after squeeze");
        while !data.is_empty() {
            let take = data.len().min(self.rate - self.pos);
            xor_bytes(&mut self.state, self.pos, &data[..take]);
            self.pos += take;
            data = &data[take..];
            if self.pos == self.rate {
                permute(&mut self.state);
                self.pos = 0;
            }
        }
    }

    /// Squeezes the next `out.len()` bytes; the first call pads the input.
    pub fn squeeze(&mut self, mut out: &mut [u8]) {
        if !self.squeezing {
            xor_byte(&mut self.state, self.pos, self.suffix);
            xor_byte(&mut self.state, self.rate - 1, 0x80);
            self.pos = self.rate;
            self.squeezing = true;
        }
        while !out.is_empty() {
            if self.pos == self.rate {
                permute(&mut self.state);
                self.pos = 0;
            }
            let take = out.len().min(self.rate - self.pos);
            let (head, rest) = out.split_at_mut(take);
            read_bytes(&self.state, self.pos, head);
            self.pos += take;
            out = rest;
        }
    }

    /// Pads and squeezes `out.len()` bytes.
    pub fn finalize_into(mut self, out: &mut [u8]) {
        self.squeeze(out);
    }
}

/// Up to `N` sponges with equally long inputs, permuted together with [`permute_batch`].
///
/// Output is produced one rate-sized block per sponge at a time. The states are wiped on drop.
#[derive(Clone)]
pub struct SpongeBatch<const N: usize> {
    states: [State; N],
    /// Number of sponges in use.
    len: usize,
    rate: usize,
}

impl<const N: usize> Drop for SpongeBatch<N> {
    fn drop(&mut self) {
        self.states.as_flattened_mut().zeroize();
    }
}

impl<const N: usize> SpongeBatch<N> {
    /// SHAKE128 of each of the at most `N` inputs, which must all have the same length.
    pub fn shake128(inputs: &[&[u8]]) -> Self {
        Self::absorb(RATE_SHAKE128, SUFFIX_SHAKE, inputs)
    }

    /// SHAKE256 of each of the at most `N` inputs, which must all have the same length.
    pub fn shake256(inputs: &[&[u8]]) -> Self {
        Self::absorb(RATE_SHAKE256, SUFFIX_SHAKE, inputs)
    }

    fn absorb(rate: usize, suffix: u8, inputs: &[&[u8]]) -> Self {
        assert!(inputs.len() <= N, "too many inputs");
        let mut this = Self { states: [[0; 25]; N], len: inputs.len(), rate };
        let len = inputs.first().map_or(0, |i| i.len());
        assert!(inputs.iter().all(|i| i.len() == len), "inputs differ in length");
        let states = &mut this.states[..inputs.len()];
        let mut off = 0;
        while len - off >= rate {
            for (state, input) in states.iter_mut().zip(inputs) {
                xor_bytes(state, 0, &input[off..off + rate]);
            }
            permute_batch(states);
            off += rate;
        }
        for (state, input) in states.iter_mut().zip(inputs) {
            xor_bytes(state, 0, &input[off..]);
            xor_byte(state, len - off, suffix);
            xor_byte(state, rate - 1, 0x80);
        }
        this
    }

    /// The rate in bytes, which is the block length of [`squeeze_blocks`](Self::squeeze_blocks).
    pub fn rate(&self) -> usize {
        self.rate
    }

    /// Squeezes the next `out[i].len() / rate` blocks of sponge `i` into `out[i]`.
    ///
    /// There must be one output per input, all of the same length, a multiple of the rate.
    pub fn squeeze_blocks(&mut self, out: &mut [&mut [u8]]) {
        assert!(out.len() == self.len, "one output per input");
        let len = out.first().map_or(0, |o| o.len());
        assert!(len.is_multiple_of(self.rate) && out.iter().all(|o| o.len() == len), "bad output lengths");
        let states = &mut self.states[..self.len];
        for off in (0..len).step_by(self.rate) {
            permute_batch(states);
            for (state, o) in states.iter().zip(out.iter_mut()) {
                read_bytes(state, 0, &mut o[off..off + self.rate]);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use {super::*, std::vec::Vec};

    #[test]
    fn batch_matches_portable() {
        for count in 1..12usize {
            let mut states: Vec<State> = (0..count)
                .map(|c| core::array::from_fn(|i| (i as u64 + 1 + c as u64).wrapping_mul(0x9e3779b97f4a7c15)))
                .collect();
            let mut want = states.clone();
            want.iter_mut().for_each(portable::keccak_f1600);
            permute_batch(&mut states);
            assert_eq!(states, want, "batch of {count}");
        }
    }

    #[test]
    fn shake_and_sha3_vectors() {
        let mut out = [0u8; 16];
        Sponge::shake256().finalize_into(&mut out);
        assert_eq!(hex::encode(out), "46b9dd2b0ba88d13233b3feb743eeb24");
        let mut out = [0u8; 16];
        Sponge::shake128().finalize_into(&mut out);
        assert_eq!(hex::encode(out), "7f9c2ba4e88f827d616045507605853e");
        let mut out = [0u8; 32];
        let mut s = Sponge::sha3(256);
        s.update(b"abc");
        s.finalize_into(&mut out);
        assert_eq!(hex::encode(out), "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
    }

    /// Any split of the input and of the output gives the same stream.
    #[test]
    fn streaming_is_split_independent() {
        let input: Vec<u8> = (0..1000u32).map(|i| (i * 7 + 3) as u8).collect();
        let mut want = [0u8; 700];
        let mut s = Sponge::shake128();
        s.update(&input);
        s.squeeze(&mut want);
        for step in [1, 7, 8, 13, 167, 168, 169, 500] {
            let mut s = Sponge::shake128();
            input.chunks(step).for_each(|c| s.update(c));
            let mut got = [0u8; 700];
            got.chunks_mut(step).for_each(|c| s.squeeze(c));
            assert_eq!(got, want, "step {step}");
        }
    }

    #[test]
    fn batch_sponge_matches_single() {
        for len in [0, 1, 34, 66, 135, 136, 137, 167, 168, 169, 400] {
            let inputs: [Vec<u8>; 5] = core::array::from_fn(|k| (0..len).map(|i| (i * 31 + k * 17) as u8).collect());
            let refs: [&[u8]; 5] = core::array::from_fn(|k| inputs[k].as_slice());
            for (shake128, used) in [(true, 5), (false, 5), (true, 3), (false, 1), (true, 0)] {
                let refs = &refs[..used];
                let mut batch =
                    if shake128 { SpongeBatch::<5>::shake128(refs) } else { SpongeBatch::<5>::shake256(refs) };
                let n = 3 * batch.rate();
                let mut got = [[0u8; 3 * 168]; 5];
                batch.squeeze_blocks(&mut got.each_mut().map(|g| &mut g[..n])[..used]);
                for (k, input) in inputs[..used].iter().enumerate() {
                    let mut single = if shake128 { Sponge::shake128() } else { Sponge::shake256() };
                    single.update(input);
                    let mut want = [0u8; 3 * 168];
                    single.squeeze(&mut want[..n]);
                    assert_eq!(got[k][..n], want[..n], "len {len} sponge {k}");
                }
            }
        }
    }
}
