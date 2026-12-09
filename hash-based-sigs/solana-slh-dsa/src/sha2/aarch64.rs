//! SHA-256 on AArch64 using the SHA-2 crypto extension, with independent blocks interleaved to
//! hide instruction latency.

use super::consts::{K256, K512};
use core::arch::aarch64::*;

pub fn available() -> bool {
    std::arch::is_aarch64_feature_detected!("sha2")
}

/// Compresses `L` independent blocks, all starting from `init`.
#[inline(always)]
unsafe fn compress_lanes<const L: usize>(init: &[u32; 8], blocks: [*const u8; L], out: [*mut u32; L]) {
    let i0 = vld1q_u32(init.as_ptr());
    let i1 = vld1q_u32(init.as_ptr().add(4));
    let mut s0 = [i0; L];
    let mut s1 = [i1; L];
    let mut w = [[vdupq_n_u32(0); 4]; L];
    for l in 0..L {
        for j in 0..4 {
            w[l][j] = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(blocks[l].add(16 * j))));
        }
    }
    for i in 0..16 {
        let k = vld1q_u32(K256.as_ptr().add(4 * i));
        for l in 0..L {
            let wk = vaddq_u32(w[l][0], k);
            let next =
                if i < 12 { vsha256su1q_u32(vsha256su0q_u32(w[l][0], w[l][1]), w[l][2], w[l][3]) } else { w[l][0] };
            let tmp = s0[l];
            s0[l] = vsha256hq_u32(s0[l], s1[l], wk);
            s1[l] = vsha256h2q_u32(s1[l], tmp, wk);
            w[l] = [w[l][1], w[l][2], w[l][3], next];
        }
    }
    for l in 0..L {
        vst1q_u32(out[l], vaddq_u32(s0[l], i0));
        vst1q_u32(out[l].add(4), vaddq_u32(s1[l], i1));
    }
}

/// Safety: caller must have checked [`available`].
#[target_feature(enable = "sha2,neon")]
pub unsafe fn compress256(state: &mut [u32; 8], blocks: &[u8]) {
    for block in blocks.chunks_exact(64) {
        let init = *state;
        compress_lanes::<1>(&init, [block.as_ptr()], [state.as_mut_ptr()]);
    }
}

/// Safety: caller must have checked [`available`].
#[target_feature(enable = "sha2,neon")]
pub unsafe fn compress256_batch(init: &[u32; 8], blocks: &[[u8; 64]], out: &mut [[u32; 8]]) {
    let mut b4 = blocks.chunks_exact(4);
    let mut o4 = out.chunks_exact_mut(4);
    for (b, o) in (&mut b4).zip(&mut o4) {
        compress_lanes::<4>(
            init,
            [b[0].as_ptr(), b[1].as_ptr(), b[2].as_ptr(), b[3].as_ptr()],
            [o[0].as_mut_ptr(), o[1].as_mut_ptr(), o[2].as_mut_ptr(), o[3].as_mut_ptr()],
        );
    }
    for (b, o) in b4.remainder().iter().zip(o4.into_remainder()) {
        compress_lanes::<1>(init, [b.as_ptr()], [o.as_mut_ptr()]);
    }
}

pub fn available512() -> bool {
    std::arch::is_aarch64_feature_detected!("sha3")
}

/// One double round on the state quartet (`ab`, `cd`, `ef`, `gh` as register pairs); the four
/// register arguments rotate by one position every double round.
macro_rules! double_round {
    ($w:expr, $k:expr, $a:ident, $b:ident, $c:ident, $d:ident) => {{
        let wk = vaddq_u64($w, vld1q_u64(K512.as_ptr().add($k)));
        let sum = vaddq_u64(vextq_u64(wk, wk, 1), $d);
        let im = vsha512hq_u64(sum, vextq_u64($c, $d, 1), vextq_u64($b, $c, 1));
        $d = vsha512h2q_u64(im, $b, $a);
        $b = vaddq_u64($b, im);
    }};
}

/// Safety: caller must have checked [`available512`].
#[target_feature(enable = "sha3,neon")]
pub unsafe fn compress512(state: &mut [u64; 8], blocks: &[u8]) {
    let mut ab = vld1q_u64(state.as_ptr());
    let mut cd = vld1q_u64(state.as_ptr().add(2));
    let mut ef = vld1q_u64(state.as_ptr().add(4));
    let mut gh = vld1q_u64(state.as_ptr().add(6));
    for block in blocks.chunks_exact(128) {
        let (ab0, cd0, ef0, gh0) = (ab, cd, ef, gh);
        let mut s = [vdupq_n_u64(0); 8];
        for (j, w) in s.iter_mut().enumerate() {
            *w = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(block.as_ptr().add(16 * j))));
        }
        for t in 0..5 {
            for j in 0..8 {
                if t > 0 {
                    // W[16t + 2j ..] from the previous 16 words, in place.
                    s[j] = vsha512su1q_u64(
                        vsha512su0q_u64(s[j], s[(j + 1) % 8]),
                        s[(j + 7) % 8],
                        vextq_u64(s[(j + 4) % 8], s[(j + 5) % 8], 1),
                    );
                }
                let k = 16 * t + 2 * j;
                match j % 4 {
                    0 => double_round!(s[j], k, ab, cd, ef, gh),
                    1 => double_round!(s[j], k, gh, ab, cd, ef),
                    2 => double_round!(s[j], k, ef, gh, ab, cd),
                    _ => double_round!(s[j], k, cd, ef, gh, ab),
                }
            }
        }
        ab = vaddq_u64(ab, ab0);
        cd = vaddq_u64(cd, cd0);
        ef = vaddq_u64(ef, ef0);
        gh = vaddq_u64(gh, gh0);
    }
    vst1q_u64(state.as_mut_ptr(), ab);
    vst1q_u64(state.as_mut_ptr().add(2), cd);
    vst1q_u64(state.as_mut_ptr().add(4), ef);
    vst1q_u64(state.as_mut_ptr().add(6), gh);
}
