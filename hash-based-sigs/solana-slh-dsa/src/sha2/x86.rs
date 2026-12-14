//! SHA-256 on x86-64 using the SHA extensions (SHA-NI), with independent blocks interleaved.

use super::consts::K256;
use core::arch::x86_64::*;

pub fn available() -> bool {
    is_x86_feature_detected!("sha")
        && is_x86_feature_detected!("sse2")
        && is_x86_feature_detected!("ssse3")
        && is_x86_feature_detected!("sse4.1")
}

/// Converts `[a..d, e..h]` into the (ABEF, CDGH) register layout the SHA instructions use.
#[inline(always)]
unsafe fn to_abef_cdgh(s: &[u32; 8]) -> (__m128i, __m128i) {
    let abcd = _mm_loadu_si128(s.as_ptr() as *const __m128i);
    let efgh = _mm_loadu_si128(s.as_ptr().add(4) as *const __m128i);
    let cdab = _mm_shuffle_epi32::<0xB1>(abcd);
    let hgfe = _mm_shuffle_epi32::<0x1B>(efgh);
    (_mm_alignr_epi8::<8>(cdab, hgfe), _mm_blend_epi16::<0xF0>(hgfe, cdab))
}

#[inline(always)]
unsafe fn from_abef_cdgh(abef: __m128i, cdgh: __m128i, out: *mut u32) {
    let feba = _mm_shuffle_epi32::<0x1B>(abef);
    let dchg = _mm_shuffle_epi32::<0xB1>(cdgh);
    _mm_storeu_si128(out as *mut __m128i, _mm_blend_epi16::<0xF0>(feba, dchg));
    _mm_storeu_si128(out.add(4) as *mut __m128i, _mm_alignr_epi8::<8>(dchg, feba));
}

/// Compresses `L` independent blocks, block `l` starting from the (ABEF, CDGH) state `init[l]`.
#[inline(always)]
unsafe fn compress_lanes<const L: usize>(
    init: [(__m128i, __m128i); L],
    blocks: [*const u8; L],
) -> [(__m128i, __m128i); L] {
    let mask = _mm_set_epi64x(0x0c0d_0e0f_0809_0a0b, 0x0405_0607_0001_0203);
    let mut s0: [__m128i; L] = core::array::from_fn(|l| init[l].0);
    let mut s1: [__m128i; L] = core::array::from_fn(|l| init[l].1);
    let mut w = [[_mm_setzero_si128(); 4]; L];
    for l in 0..L {
        for j in 0..4 {
            w[l][j] = _mm_shuffle_epi8(_mm_loadu_si128(blocks[l].add(16 * j) as *const __m128i), mask);
        }
    }
    for i in 0..16 {
        let k = _mm_loadu_si128(K256.as_ptr().add(4 * i) as *const __m128i);
        for l in 0..L {
            let wk = _mm_add_epi32(w[l][0], k);
            let next = if i < 12 {
                let t = _mm_sha256msg1_epu32(w[l][0], w[l][1]);
                let t = _mm_add_epi32(t, _mm_alignr_epi8::<4>(w[l][3], w[l][2]));
                _mm_sha256msg2_epu32(t, w[l][3])
            } else {
                w[l][0]
            };
            s1[l] = _mm_sha256rnds2_epu32(s1[l], s0[l], wk);
            s0[l] = _mm_sha256rnds2_epu32(s0[l], s1[l], _mm_shuffle_epi32::<0x0E>(wk));
            w[l] = [w[l][1], w[l][2], w[l][3], next];
        }
    }
    core::array::from_fn(|l| (_mm_add_epi32(s0[l], init[l].0), _mm_add_epi32(s1[l], init[l].1)))
}

/// Safety: caller must have checked [`available`].
#[target_feature(enable = "sha,sse2,ssse3,sse4.1")]
pub unsafe fn compress256(state: &mut [u32; 8], blocks: &[u8]) {
    for block in blocks.chunks_exact(64) {
        let [(abef, cdgh)] = compress_lanes::<1>([to_abef_cdgh(state)], [block.as_ptr()]);
        from_abef_cdgh(abef, cdgh, state.as_mut_ptr());
    }
}

/// Safety: caller must have checked [`available`].
#[target_feature(enable = "sha,sse2,ssse3,sse4.1")]
pub unsafe fn compress256_batch(init: &[u32; 8], blocks: &[[u8; 64]], out: &mut [[u32; 8]]) {
    let init = to_abef_cdgh(init);
    let mut b2 = blocks.chunks_exact(2);
    let mut o2 = out.chunks_exact_mut(2);
    for (b, o) in (&mut b2).zip(&mut o2) {
        let r = compress_lanes::<2>([init; 2], [b[0].as_ptr(), b[1].as_ptr()]);
        for (res, o) in r.iter().zip(o.iter_mut()) {
            from_abef_cdgh(res.0, res.1, o.as_mut_ptr());
        }
    }
    for (b, o) in b2.remainder().iter().zip(o2.into_remainder()) {
        let [(abef, cdgh)] = compress_lanes::<1>([init], [b.as_ptr()]);
        from_abef_cdgh(abef, cdgh, o.as_mut_ptr());
    }
}

/// Compresses block `i` into `states[i]` for every `i`, two chains interleaved.
///
/// Safety: caller must have checked [`available`].
#[target_feature(enable = "sha,sse2,ssse3,sse4.1")]
pub unsafe fn compress256_each(states: &mut [[u32; 8]], blocks: &[[u8; 64]]) {
    let mut b2 = blocks.chunks_exact(2);
    let mut s2 = states.chunks_exact_mut(2);
    for (b, s) in (&mut b2).zip(&mut s2) {
        let r = compress_lanes::<2>([to_abef_cdgh(&s[0]), to_abef_cdgh(&s[1])], [b[0].as_ptr(), b[1].as_ptr()]);
        for (res, o) in r.iter().zip(s.iter_mut()) {
            from_abef_cdgh(res.0, res.1, o.as_mut_ptr());
        }
    }
    for (b, s) in b2.remainder().iter().zip(s2.into_remainder()) {
        compress256(s, b);
    }
}
