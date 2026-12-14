//! Keccak-f[1600], SHAKE and SHA-3.

#[cfg(target_arch = "aarch64")]
mod aarch64;
mod portable;
#[cfg(target_arch = "x86_64")]
mod x86;

use std::sync::OnceLock;

pub const RATE_SHAKE256: usize = 136;
pub const RATE_SHAKE128: usize = 168;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Backend {
    Portable,
    #[cfg(target_arch = "aarch64")]
    Neon,
    #[cfg(target_arch = "x86_64")]
    Avx2,
    #[cfg(target_arch = "x86_64")]
    Avx512,
}

impl Backend {
    fn supported(self) -> bool {
        match self {
            Backend::Portable => true,
            #[cfg(target_arch = "aarch64")]
            Backend::Neon => aarch64::available(),
            #[cfg(target_arch = "x86_64")]
            Backend::Avx2 => x86::avx2_available(),
            #[cfg(target_arch = "x86_64")]
            Backend::Avx512 => x86::avx512_available(),
        }
    }

    fn permute_batch(self, states: &mut [[u64; 25]]) {
        // SAFETY (all arms): `supported()` was checked before this backend was selected.
        match self {
            Backend::Portable => states.iter_mut().for_each(portable::keccak_f1600),
            #[cfg(target_arch = "aarch64")]
            Backend::Neon => unsafe { aarch64::permute_batch(states) },
            #[cfg(target_arch = "x86_64")]
            Backend::Avx2 => unsafe { x86::permute_batch_avx2(states) },
            #[cfg(target_arch = "x86_64")]
            Backend::Avx512 => unsafe { x86::permute_batch_avx512(states) },
        }
    }

    /// Cross-checks the backend against the portable implementation on odd-sized batches.
    fn self_test(self) -> bool {
        let got: Vec<[u64; 25]> = (0..11u64)
            .map(|c| core::array::from_fn(|i| (i as u64 + 1 + c).wrapping_mul(0x9e37_79b9_7f4a_7c15)))
            .collect();
        let mut want = got.clone();
        want.iter_mut().for_each(portable::keccak_f1600);
        // Every batch size up to 11 (every tail length of every backend).
        let mut ok = true;
        for n in 1..=got.len() {
            let mut b = got[..n].to_vec();
            self.permute_batch(&mut b);
            ok &= b == want[..n];
        }
        ok
    }
}

/// The fastest backend that is supported by this CPU and passes its self-test.
pub fn backend() -> Backend {
    static BACKEND: OnceLock<Backend> = OnceLock::new();
    *BACKEND.get_or_init(|| {
        let candidates = [
            #[cfg(target_arch = "aarch64")]
            (Backend::Neon, "neon"),
            #[cfg(target_arch = "x86_64")]
            (Backend::Avx512, "avx512"),
            #[cfg(target_arch = "x86_64")]
            (Backend::Avx2, "avx2"),
            (Backend::Portable, "portable"),
        ];
        crate::backend::select(&candidates, Backend::supported, Backend::self_test)
    })
}

/// Permutes every state in `states`.
pub fn permute_batch(states: &mut [[u64; 25]]) {
    crate::hash::tally(states.len());
    backend().permute_batch(states);
}

pub fn permute(state: &mut [u64; 25]) {
    crate::hash::tally(1);
    portable::keccak_f1600(state);
}

/// Streaming sponge with a fixed rate and domain-separation suffix.
#[derive(Clone)]
pub struct Sponge {
    state: [u64; 25],
    rate: usize,
    pos: usize,
    suffix: u8,
}

impl Drop for Sponge {
    fn drop(&mut self) {
        // The state may hold secret input (e.g. `SK.prf`).
        crate::secret::wipe(&mut self.state);
    }
}

impl Sponge {
    pub fn shake256() -> Self {
        Self::new(RATE_SHAKE256, 0x1f)
    }
    pub fn shake128() -> Self {
        Self::new(RATE_SHAKE128, 0x1f)
    }
    /// SHA3-`bits` for bits in {224, 256, 384, 512}.
    pub fn sha3(bits: usize) -> Self {
        Self::new(200 - bits / 4, 0x06)
    }

    fn new(rate: usize, suffix: u8) -> Self {
        Self { state: [0; 25], rate, pos: 0, suffix }
    }

    fn xor_byte(&mut self, i: usize, b: u8) {
        self.state[i / 8] ^= (b as u64) << (8 * (i % 8));
    }

    pub fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.pos.is_multiple_of(8) && data.len() >= 8 && self.pos + 8 <= self.rate {
                let lane = u64::from_le_bytes(data[..8].try_into().unwrap());
                self.state[self.pos / 8] ^= lane;
                self.pos += 8;
                data = &data[8..];
            } else {
                self.xor_byte(self.pos, data[0]);
                self.pos += 1;
                data = &data[1..];
            }
            if self.pos == self.rate {
                permute(&mut self.state);
                self.pos = 0;
            }
        }
    }

    /// Pads and squeezes `out.len()` bytes.
    pub fn finalize_into(mut self, out: &mut [u8]) {
        self.xor_byte(self.pos, self.suffix);
        self.xor_byte(self.rate - 1, 0x80);
        permute(&mut self.state);
        let mut off = 0;
        loop {
            let take = (out.len() - off).min(self.rate);
            for i in 0..take {
                out[off + i] = (self.state[i / 8] >> (8 * (i % 8))) as u8;
            }
            off += take;
            if off == out.len() {
                return;
            }
            permute(&mut self.state);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_matches_portable() {
        for count in 1..8usize {
            let mut states: Vec<[u64; 25]> = (0..count)
                .map(|c| core::array::from_fn(|i| (i as u64 + 1 + c as u64).wrapping_mul(0x9e3779b97f4a7c15)))
                .collect();
            let mut want = states.clone();
            for s in want.iter_mut() {
                portable::keccak_f1600(s);
            }
            permute_batch(&mut states);
            assert_eq!(states, want, "batch of {count}");
        }
    }

    #[test]
    fn shake_and_sha3_vectors() {
        let mut out = [0u8; 16];
        let mut s = Sponge::shake256();
        s.update(b"");
        s.finalize_into(&mut out);
        assert_eq!(hex::encode(out), "46b9dd2b0ba88d13233b3feb743eeb24");
        let mut out = [0u8; 32];
        let mut s = Sponge::sha3(256);
        s.update(b"abc");
        s.finalize_into(&mut out);
        assert_eq!(hex::encode(out), "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
    }
}
