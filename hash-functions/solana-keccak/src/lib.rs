//! Keccak-f[1600], SHAKE and SHA-3.
//!
//! The permutation comes in two forms: [`permute`] for one state and [`permute_batch`] for many
//! independent states, which uses the widest SIMD backend the CPU offers (three states per call
//! with the AArch64 SHA-3 extension, four with AVX2, eight with AVX-512; see [`batch_width`]).
//! [`Sponge`] is a streaming sponge over one state and [`SpongeBatch`] runs `N` sponges with
//! equally long inputs in lockstep.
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
    #[cfg(all(target_arch = "x86_64", not(feature = "portable")))]
    if let Some(kernels) = x86::kernels().filter(|k| k.four_beats_one) {
        // SAFETY: the kernels are those of this CPU.
        return unsafe { x86::permute(core::slice::from_mut(state), None, kernels) };
    }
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
    if let Some(kernels) = x86::kernels() {
        // SAFETY: the kernels are those of this CPU.
        return unsafe { x86::permute(states, None, kernels) };
    }
    states.iter_mut().for_each(portable::keccak_f1600);
}

/// How many states [`permute_batch`] permutes for about the cost of one on this CPU: 3 on
/// AArch64 with the SHA-3 extension, 4 on x86-64 with AVX2 or AVX-512, and 1 otherwise. A caller
/// can size its batches by it, and leave room for the rider of
/// [`SpongeBatch::squeeze_block_with`].
pub fn batch_width() -> usize {
    #[cfg(all(target_arch = "aarch64", not(feature = "portable")))]
    if aarch64::available() {
        return 3;
    }
    // Four even with AVX-512: the eight-state kernel costs about as much as two calls of the
    // four-state one (on Zen 4 exactly that), so it is no cheaper per state.
    #[cfg(all(target_arch = "x86_64", not(feature = "portable")))]
    if x86::kernels().is_some() {
        return 4;
    }
    1
}

/// Permutes two states that need not lie next to each other.
fn permute_pair(a: &mut State, b: &mut State) {
    #[cfg(all(target_arch = "aarch64", not(feature = "portable")))]
    if aarch64::available() {
        // SAFETY: the SHA-3 extension is available.
        return unsafe { aarch64::permute_pair(a, b) };
    }
    #[cfg(all(target_arch = "x86_64", not(feature = "portable")))]
    if let Some(kernels) = x86::kernels() {
        // SAFETY: the kernels are those of this CPU.
        return unsafe { x86::permute(core::slice::from_mut(a), Some(b), kernels) };
    }
    permute(a);
    permute(b);
}

/// Permutes every state in `states` and `rider`, which need not lie next to them.
fn permute_batch_and(states: &mut [State], rider: &mut State) {
    #[cfg(all(target_arch = "aarch64", not(feature = "portable")))]
    if aarch64::available() {
        // SAFETY: the SHA-3 extension is available.
        return unsafe { aarch64::permute_batch_and(states, rider) };
    }
    #[cfg(all(target_arch = "x86_64", not(feature = "portable")))]
    if let Some(kernels) = x86::kernels() {
        // SAFETY: the kernels are those of this CPU.
        return unsafe { x86::permute(states, Some(rider), kernels) };
    }
    permute_batch(states);
    permute(rider);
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

/// The first `rate` bytes of the state, which are the block a sponge outputs, passed to `f`.
#[inline(always)]
fn with_block<R>(state: &State, rate: usize, f: impl FnOnce(&[u8]) -> R) -> R {
    #[cfg(target_endian = "little")]
    {
        // SAFETY: a state is 200 initialized bytes, and on a little-endian target they are the
        // lanes in output order.
        let bytes = unsafe { core::slice::from_raw_parts(state.as_ptr().cast::<u8>(), 200) };
        f(&bytes[..rate])
    }
    #[cfg(not(target_endian = "little"))]
    {
        let mut block = [0u8; 200];
        read_bytes(state, 0, &mut block[..rate]);
        let result = f(&block[..rate]);
        block.zeroize();
        result
    }
}

/// Streaming sponge with a fixed rate and domain-separation suffix.
///
/// Absorb with [`update`](Self::update), then squeeze any number of times with
/// [`squeeze`](Self::squeeze). The state is wiped on drop because it may hold secret input; what
/// the permutation leaves on the stack is not (see "Secrets" in the README).
///
/// The permutation is applied as late as possible: a sponge that has absorbed a whole block, or
/// been padded, or had a whole block squeezed out, permutes when it is next used. Until then
/// [`SpongeBatch::squeeze_block_with`] can do it more cheaply, together with its own.
#[derive(Clone)]
pub struct Sponge {
    state: State,
    rate: usize,
    /// Position in the current block; `rate` if the permutation is due.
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

    /// SHA3-`bits` for bits in {224, 256, 384, 512}. Panics for any other value.
    ///
    /// The digest is the first `bits / 8` bytes squeezed. The sponge does not stop there, and
    /// what follows is not an output of SHA-3.
    pub fn sha3(bits: usize) -> Self {
        assert!(matches!(bits, 224 | 256 | 384 | 512), "no such SHA-3 variant");
        Self::new(200 - bits / 4, SUFFIX_SHA3)
    }

    fn new(rate: usize, suffix: u8) -> Self {
        Self { state: [0; 25], rate, pos: 0, suffix, squeezing: false }
    }

    /// Absorbs `data`. Panics if there is any once the input has been padded: the output would
    /// be the hash of nothing meaningful.
    pub fn update(&mut self, mut data: &[u8]) {
        assert!(data.is_empty() || !self.squeezing, "update after padding");
        while !data.is_empty() {
            self.permute_if_due();
            let take = data.len().min(self.rate - self.pos);
            xor_bytes(&mut self.state, self.pos, &data[..take]);
            self.pos += take;
            data = &data[take..];
        }
    }

    fn permute_if_due(&mut self) {
        if self.pos == self.rate {
            permute(&mut self.state);
            self.pos = 0;
        }
    }

    /// Performs the permutations that are due in `self` and in `other`, together if both are:
    /// two unrelated hashes then share one call of the batched permutation.
    pub fn permute_with(&mut self, other: &mut Sponge) {
        if self.pos == self.rate && other.pos == other.rate {
            permute_pair(&mut self.state, &mut other.state);
            (self.pos, other.pos) = (0, 0);
        } else {
            self.permute_if_due();
            other.permute_if_due();
        }
    }

    /// Pads the input, which ends absorbing. [`squeeze`](Self::squeeze) does this itself; calling
    /// it earlier, any number of times, only makes the permutation due earlier.
    pub fn pad(&mut self) {
        if !self.squeezing {
            self.permute_if_due();
            xor_byte(&mut self.state, self.pos, self.suffix);
            xor_byte(&mut self.state, self.rate - 1, 0x80);
            self.pos = self.rate;
            self.squeezing = true;
        }
    }

    /// Squeezes the next `out.len()` bytes; the first call pads the input.
    pub fn squeeze(&mut self, mut out: &mut [u8]) {
        self.pad();
        while !out.is_empty() {
            self.permute_if_due();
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

    /// Squeezes the next block of every sponge and passes each to `f` with the index of its
    /// sponge, without copying it out of the state.
    ///
    /// If the permutation of `rider` is due, it is done here as well, alongside the others: on
    /// AArch64 that costs a quarter of doing it alone, and on x86-64 nothing if there are fewer
    /// sponges than [`batch_width`] in use. This is how to speed up a hash that cannot be batched
    /// itself, by feeding it one block before each call.
    pub fn squeeze_block_with(&mut self, rider: Option<&mut Sponge>, mut f: impl FnMut(usize, &[u8])) {
        let states = &mut self.states[..self.len];
        match rider {
            Some(rider) if rider.pos == rider.rate => {
                permute_batch_and(states, &mut rider.state);
                rider.pos = 0;
            }
            _ => permute_batch(states),
        }
        for (i, state) in states.iter().enumerate() {
            with_block(state, self.rate, |block| f(i, block));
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

    /// A sponge whose permutations are done by a batch gives the same output as one left alone,
    /// whether the batch does all of them, some or none.
    #[test]
    fn rider_matches_single() {
        for len in [0, 1, 135, 136, 137, 272, 500, 1312] {
            let input: Vec<u8> = (0..len).map(|i| (i * 29 + 5) as u8).collect();
            let mut want = [0u8; 300];
            let mut single = Sponge::shake256();
            single.update(&input);
            single.squeeze(&mut want);
            for (hosts, rounds) in [(8, 12), (6, 12), (2, 12), (1, 12), (0, 12), (8, 2), (8, 0)] {
                let seeds: [&[u8]; 8] = [b"host"; 8];
                let mut batch = SpongeBatch::<8>::shake128(&seeds[..hosts]);
                let mut alone = batch.clone();
                let mut rider = Sponge::shake256();
                let mut rest = input.as_slice();
                for _ in 0..rounds {
                    let take = rest.len().min(RATE_SHAKE256);
                    if take > 0 {
                        rider.update(&rest[..take]);
                        rest = &rest[take..];
                    }
                    if take < RATE_SHAKE256 {
                        rider.pad();
                    }
                    // The hosts are not disturbed.
                    let mut blocks = Vec::new();
                    batch.squeeze_block_with(Some(&mut rider), |_, block| blocks.push(block.to_vec()));
                    let mut expected = Vec::new();
                    alone.squeeze_block_with(None, |_, block| expected.push(block.to_vec()));
                    assert_eq!(blocks, expected);
                }
                rider.update(rest);
                let mut got = [0u8; 300];
                got.chunks_mut(77).for_each(|c| rider.squeeze(c));
                assert_eq!(got, want, "len {len}, {hosts} hosts, {rounds} rounds");
            }
        }
    }

    /// Two sponges permuted together give the same output as each alone, whichever are due.
    #[test]
    fn pair_matches_single() {
        for (len_a, len_b) in [(0, 0), (64, 32), (136, 5), (5, 136), (300, 272)] {
            let input: Vec<u8> = (0..300).map(|i| (i * 13 + 1) as u8).collect();
            let mut want = [[0u8; 200]; 2];
            let (mut a, mut b) = (Sponge::shake256(), Sponge::shake128());
            a.update(&input[..len_a]);
            b.update(&input[..len_b]);
            a.clone().squeeze(&mut want[0]);
            b.clone().squeeze(&mut want[1]);
            for (pad_a, pad_b) in [(true, true), (true, false), (false, true), (false, false)] {
                let (mut a, mut b) = (a.clone(), b.clone());
                if pad_a {
                    a.pad();
                }
                if pad_b {
                    b.pad();
                }
                a.permute_with(&mut b);
                let mut got = [[0u8; 200]; 2];
                a.squeeze(&mut got[0]);
                b.squeeze(&mut got[1]);
                assert_eq!(got, want, "lengths {len_a} and {len_b}");
            }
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
                // One block handed out in place, the other two copied.
                let rate = batch.rate();
                batch.squeeze_block_with(None, |k, block| got[k][..rate].copy_from_slice(block));
                batch.squeeze_blocks(&mut got.each_mut().map(|g| &mut g[rate..n])[..used]);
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
