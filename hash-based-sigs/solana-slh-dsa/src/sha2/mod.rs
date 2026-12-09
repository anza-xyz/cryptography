//! SHA-2 (FIPS 180-4): streaming hashers plus a batched "same midstate" compression API used by
//! the SLH-DSA tweakable hash functions.

#[cfg(target_arch = "aarch64")]
mod aarch64;
mod consts;
mod portable;
#[cfg(target_arch = "x86_64")]
mod x86;

use std::sync::OnceLock;

use consts::*;

/// Minimal digest interface shared by [`Sha256`] and [`Sha512`] (used by HMAC and MGF1).
pub trait Digest: Clone {
    const BLOCK: usize;
    const OUT: usize;
    fn new() -> Self;
    fn update(&mut self, data: &[u8]);
    /// Writes the first `out.len()` bytes of the digest.
    fn finalize_into(self, out: &mut [u8]);
}

/// SHA-256 compression implementation, chosen once per process.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Backend256 {
    Portable,
    #[cfg(target_arch = "aarch64")]
    ArmSha2,
    #[cfg(target_arch = "x86_64")]
    ShaNi,
}

impl Backend256 {
    fn supported(self) -> bool {
        match self {
            Backend256::Portable => true,
            #[cfg(target_arch = "aarch64")]
            Backend256::ArmSha2 => aarch64::available(),
            #[cfg(target_arch = "x86_64")]
            Backend256::ShaNi => x86::available(),
        }
    }

    fn compress(self, state: &mut [u32; 8], blocks: &[u8]) {
        // SAFETY (all arms): `supported()` was checked before this backend was selected.
        match self {
            Backend256::Portable => portable::compress256(state, blocks),
            #[cfg(target_arch = "aarch64")]
            Backend256::ArmSha2 => unsafe { aarch64::compress256(state, blocks) },
            #[cfg(target_arch = "x86_64")]
            Backend256::ShaNi => unsafe { x86::compress256(state, blocks) },
        }
    }

    fn compress_batch(self, init: &[u32; 8], blocks: &[[u8; 64]], out: &mut [[u32; 8]]) {
        // SAFETY (all arms): `supported()` was checked before this backend was selected.
        match self {
            Backend256::Portable => {
                for (b, o) in blocks.iter().zip(out.iter_mut()) {
                    *o = *init;
                    portable::compress256(o, b);
                }
            }
            #[cfg(target_arch = "aarch64")]
            Backend256::ArmSha2 => unsafe { aarch64::compress256_batch(init, blocks, out) },
            #[cfg(target_arch = "x86_64")]
            Backend256::ShaNi => unsafe { x86::compress256_batch(init, blocks, out) },
        }
    }

    /// Cross-checks the backend against the portable implementation (odd batch sizes included).
    fn self_test(self) -> bool {
        let init: [u32; 8] = core::array::from_fn(|i| 0x9e37_79b9u32.wrapping_mul(i as u32 + 1));
        let blocks: Vec<[u8; 64]> =
            (0..7u8).map(|c| core::array::from_fn(|i| (i as u8).wrapping_mul(31).wrapping_add(c))).collect();
        let mut got = vec![[0u32; 8]; blocks.len()];
        self.compress_batch(&init, &blocks, &mut got);
        let mut multi = init;
        self.compress(&mut multi, blocks.concat().as_slice());
        let mut want_multi = init;
        portable::compress256(&mut want_multi, blocks.concat().as_slice());
        let ok = blocks.iter().zip(&got).all(|(b, g)| {
            let mut want = init;
            portable::compress256(&mut want, b);
            want == *g
        });
        ok && multi == want_multi
    }
}

pub fn backend256() -> Backend256 {
    static BACKEND: OnceLock<Backend256> = OnceLock::new();
    *BACKEND.get_or_init(|| {
        let candidates = [
            #[cfg(target_arch = "aarch64")]
            (Backend256::ArmSha2, "arm-sha2"),
            #[cfg(target_arch = "x86_64")]
            (Backend256::ShaNi, "sha-ni"),
            (Backend256::Portable, "portable"),
        ];
        crate::backend::select(&candidates, Backend256::supported, Backend256::self_test)
    })
}

/// Compresses `blocks` (a multiple of 64 bytes) into `state`.
pub fn compress256(state: &mut [u32; 8], blocks: &[u8]) {
    crate::hash::tally(blocks.len() / 64);
    backend256().compress(state, blocks);
}

/// SHA-512 compression implementation, chosen once per process.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Backend512 {
    Portable,
    #[cfg(target_arch = "aarch64")]
    ArmSha512,
}

impl Backend512 {
    fn supported(self) -> bool {
        match self {
            Backend512::Portable => true,
            #[cfg(target_arch = "aarch64")]
            Backend512::ArmSha512 => aarch64::available512(),
        }
    }

    fn compress(self, state: &mut [u64; 8], blocks: &[u8]) {
        // SAFETY: `supported()` was checked before this backend was selected.
        match self {
            Backend512::Portable => portable::compress512(state, blocks),
            #[cfg(target_arch = "aarch64")]
            Backend512::ArmSha512 => unsafe { aarch64::compress512(state, blocks) },
        }
    }

    fn compress_batch(self, init: &[u64; 8], blocks: &[[u8; 128]], out: &mut [[u64; 8]]) {
        // SAFETY: `supported()` was checked before this backend was selected.
        match self {
            Backend512::Portable => {
                for (b, o) in blocks.iter().zip(out.iter_mut()) {
                    *o = *init;
                    portable::compress512(o, b);
                }
            }
            #[cfg(target_arch = "aarch64")]
            Backend512::ArmSha512 => unsafe { aarch64::compress512_batch(init, blocks, out) },
        }
    }

    /// Cross-checks the backend against the portable implementation.
    fn self_test(self) -> bool {
        let init: [u64; 8] = core::array::from_fn(|i| 0x9e37_79b9_7f4a_7c15u64.wrapping_mul(i as u64 + 1));
        let data: Vec<u8> = (0..128 * 3).map(|i| (i as u8).wrapping_mul(37).wrapping_add(11)).collect();
        let (mut got, mut want) = (init, init);
        self.compress(&mut got, &data);
        portable::compress512(&mut want, &data);
        let blocks: Vec<[u8; 128]> =
            (0..7u8).map(|c| core::array::from_fn(|i| (i as u8).wrapping_mul(29).wrapping_add(c))).collect();
        let mut batch = vec![[0u64; 8]; blocks.len()];
        self.compress_batch(&init, &blocks, &mut batch);
        let batch_ok = blocks.iter().zip(&batch).all(|(b, g)| {
            let mut want = init;
            portable::compress512(&mut want, b);
            want == *g
        });
        got == want && batch_ok
    }
}

pub fn backend512() -> Backend512 {
    static BACKEND: OnceLock<Backend512> = OnceLock::new();
    *BACKEND.get_or_init(|| {
        let candidates = [
            #[cfg(target_arch = "aarch64")]
            (Backend512::ArmSha512, "arm-sha512"),
            (Backend512::Portable, "portable"),
        ];
        crate::backend::select(&candidates, Backend512::supported, Backend512::self_test)
    })
}

/// Compresses `blocks` (a multiple of 128 bytes) into `state`.
pub fn compress512(state: &mut [u64; 8], blocks: &[u8]) {
    crate::hash::tally(blocks.len() / 128);
    backend512().compress(state, blocks);
}

/// Applies one SHA-256 compression to every block, each starting from the same `init` state.
pub fn compress256_batch(init: &[u32; 8], blocks: &[[u8; 64]], out: &mut [[u32; 8]]) {
    debug_assert_eq!(blocks.len(), out.len());
    crate::hash::tally(blocks.len());
    backend256().compress_batch(init, blocks, out);
}

/// Applies one SHA-512 compression to every block, each starting from the same `init` state.
pub fn compress512_batch(init: &[u64; 8], blocks: &[[u8; 128]], out: &mut [[u64; 8]]) {
    debug_assert_eq!(blocks.len(), out.len());
    crate::hash::tally(blocks.len());
    backend512().compress_batch(init, blocks, out);
}

macro_rules! sha_impl {
    ($name:ident, $word:ty, $block:expr, $iv:ident, $out:expr, $lenbytes:expr, $compress:ident) => {
        #[derive(Clone)]
        pub struct $name {
            state: [$word; 8],
            buf: [u8; $block],
            buf_len: usize,
            total: u128,
        }

        impl $name {
            pub fn with_iv(iv: [$word; 8]) -> Self {
                Self { state: iv, buf: [0; $block], buf_len: 0, total: 0 }
            }

            /// Resumes from a midstate after `processed` bytes (a multiple of the block size).
            pub fn from_state(state: [$word; 8], processed: u128) -> Self {
                debug_assert_eq!(processed % $block as u128, 0);
                Self { state, buf: [0; $block], buf_len: 0, total: processed }
            }
        }

        impl Drop for $name {
            fn drop(&mut self) {
                // HMAC absorbs `key ^ ipad/opad`, so the state and buffer can depend on `SK.prf`.
                crate::secret::wipe(&mut self.state);
                crate::secret::wipe(&mut self.buf);
            }
        }

        impl Digest for $name {
            const BLOCK: usize = $block;
            const OUT: usize = $out;

            fn new() -> Self {
                Self::with_iv($iv)
            }

            fn update(&mut self, mut data: &[u8]) {
                self.total += data.len() as u128;
                if self.buf_len > 0 {
                    let take = (data.len()).min($block - self.buf_len);
                    self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
                    self.buf_len += take;
                    data = &data[take..];
                    if self.buf_len < $block {
                        return;
                    }
                    let blk = self.buf;
                    $compress(&mut self.state, &blk);
                    self.buf_len = 0;
                }
                let full = data.len() / $block * $block;
                if full > 0 {
                    $compress(&mut self.state, &data[..full]);
                }
                let rest = &data[full..];
                self.buf[..rest.len()].copy_from_slice(rest);
                self.buf_len = rest.len();
            }

            fn finalize_into(mut self, out: &mut [u8]) {
                let bits = self.total * 8;
                let mut pad = [0u8; 2 * $block];
                pad[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
                pad[self.buf_len] = 0x80;
                let end = if self.buf_len + 1 + $lenbytes <= $block { $block } else { 2 * $block };
                pad[end - $lenbytes..end].copy_from_slice(&bits.to_be_bytes()[16 - $lenbytes..]);
                $compress(&mut self.state, &pad[..end]);
                let mut full = [0u8; 64];
                for (i, w) in self.state.iter().enumerate() {
                    let b = w.to_be_bytes();
                    full[i * b.len()..(i + 1) * b.len()].copy_from_slice(&b);
                }
                out.copy_from_slice(&full[..out.len()]);
            }
        }
    };
}

sha_impl!(Sha256, u32, 64, IV256, 32, 8, compress256);
sha_impl!(Sha512, u64, 128, IV512, 64, 16, compress512);

impl Sha256 {
    pub fn new_224() -> Self {
        Self::with_iv(IV224)
    }
    pub const IV: [u32; 8] = IV256;
}

impl Sha512 {
    pub fn new_384() -> Self {
        Self::with_iv(IV384)
    }
    pub fn new_512_224() -> Self {
        Self::with_iv(IV512_224)
    }
    pub fn new_512_256() -> Self {
        Self::with_iv(IV512_256)
    }
    pub const IV: [u64; 8] = IV512;
}

/// HMAC with a key no longer than the digest block size, output truncated to `out.len()`.
pub fn hmac<D: Digest>(key: &[u8], parts: &[&[u8]], out: &mut [u8]) {
    assert!(key.len() <= D::BLOCK);
    let mut ipad = [0x36u8; 128];
    let mut opad = [0x5cu8; 128];
    for (i, k) in key.iter().enumerate() {
        ipad[i] ^= k;
        opad[i] ^= k;
    }
    let mut inner = D::new();
    inner.update(&ipad[..D::BLOCK]);
    for p in parts {
        inner.update(p);
    }
    let mut digest = [0u8; 64];
    inner.finalize_into(&mut digest[..D::OUT]);
    let mut outer = D::new();
    outer.update(&opad[..D::BLOCK]);
    outer.update(&digest[..D::OUT]);
    let mut tag = [0u8; 64];
    outer.finalize_into(&mut tag[..D::OUT]);
    out.copy_from_slice(&tag[..out.len()]);
    // The pads are the secret key XORed with constants.
    crate::secret::wipe(&mut ipad);
    crate::secret::wipe(&mut opad);
}

/// MGF1 (RFC 8017 B.2.1) over `seed`, filling `out`.
pub fn mgf1<D: Digest>(seed_parts: &[&[u8]], out: &mut [u8]) {
    let mut base = D::new();
    for p in seed_parts {
        base.update(p);
    }
    for (counter, chunk) in out.chunks_mut(D::OUT).enumerate() {
        let mut h = base.clone();
        h.update(&(counter as u32).to_be_bytes());
        let mut d = [0u8; 64];
        h.finalize_into(&mut d[..D::OUT]);
        chunk.copy_from_slice(&d[..chunk.len()]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pseudo(len: usize, seed: u64) -> Vec<u8> {
        let mut x = seed;
        (0..len)
            .map(|_| {
                x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                (x >> 33) as u8
            })
            .collect()
    }

    #[test]
    fn known_digests() {
        let mut out = [0u8; 32];
        let mut h = Sha256::new();
        h.update(b"abc");
        h.finalize_into(&mut out);
        assert_eq!(hex::encode(out), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        let mut out = [0u8; 64];
        let mut h = Sha512::new();
        h.update(b"abc");
        h.finalize_into(&mut out);
        assert_eq!(&hex::encode(out)[..32], "ddaf35a193617abacc417349ae204131");
    }

    #[test]
    fn batch512_matches_portable() {
        for count in 1..9u64 {
            let blocks: Vec<[u8; 128]> = (0..count).map(|i| pseudo(128, i).try_into().unwrap()).collect();
            let init: [u64; 8] = core::array::from_fn(|i| 0x9e3779b97f4a7c15u64.wrapping_mul(i as u64 + 1));
            let mut got = vec![[0u64; 8]; blocks.len()];
            compress512_batch(&init, &blocks, &mut got);
            for (b, g) in blocks.iter().zip(&got) {
                let mut want = init;
                portable::compress512(&mut want, b);
                assert_eq!(&want, g, "batch of {count}");
            }
        }
    }

    #[test]
    fn batch_matches_portable() {
        let blocks: Vec<[u8; 64]> = (0..11).map(|i| pseudo(64, i).try_into().unwrap()).collect();
        let init: [u32; 8] = core::array::from_fn(|i| 0x9e3779b9u32.wrapping_mul(i as u32 + 1));
        let mut got = vec![[0u32; 8]; blocks.len()];
        compress256_batch(&init, &blocks, &mut got);
        for (b, g) in blocks.iter().zip(&got) {
            let mut want = init;
            portable::compress256(&mut want, b);
            assert_eq!(&want, g);
            let mut single = init;
            compress256(&mut single, b);
            assert_eq!(&want, &single);
        }
    }
}
