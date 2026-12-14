//! Keccak-f[1600] on x86-64 with AVX2 (4 states) or AVX-512 (8 states) per call.
//!
//! States are moved between memory (one state after another) and registers (one lane of every
//! state per vector) with in-register transposes rather than per-lane inserts and extracts.

use core::arch::x86_64::*;

include!("x86_round.rs");

use super::portable::RC;

pub fn avx2_available() -> bool {
    is_x86_feature_detected!("avx2")
}

pub fn avx512_available() -> bool {
    is_x86_feature_detected!("avx512f")
}

/// 4x4 transpose of 64-bit words.
#[inline(always)]
unsafe fn transpose4x64(r: [__m256i; 4]) -> [__m256i; 4] {
    let t0 = _mm256_unpacklo_epi64(r[0], r[1]);
    let t1 = _mm256_unpackhi_epi64(r[0], r[1]);
    let t2 = _mm256_unpacklo_epi64(r[2], r[3]);
    let t3 = _mm256_unpackhi_epi64(r[2], r[3]);
    [
        _mm256_permute2x128_si256::<0x20>(t0, t2),
        _mm256_permute2x128_si256::<0x20>(t1, t3),
        _mm256_permute2x128_si256::<0x31>(t0, t2),
        _mm256_permute2x128_si256::<0x31>(t1, t3),
    ]
}

/// Permutes the four consecutive states at `s`.
#[target_feature(enable = "avx2")]
unsafe fn permute4(s: *mut [u64; 25]) {
    let p = s as *mut u64;
    let mut a = [_mm256_setzero_si256(); 25];
    for q in 0..6 {
        let t = transpose4x64(core::array::from_fn(|i| _mm256_loadu_si256(p.add(25 * i + 4 * q) as *const _)));
        a[4 * q..4 * q + 4].copy_from_slice(&t);
    }
    a[24] = _mm256_set_epi64x(*p.add(99) as i64, *p.add(74) as i64, *p.add(49) as i64, *p.add(24) as i64);
    for r in (0..24).step_by(2) {
        keccak_round_avx2!(a, _mm256_set1_epi64x(RC[r] as i64));
        keccak_round_avx2!(a, _mm256_set1_epi64x(RC[r + 1] as i64));
    }
    for q in 0..6 {
        let t = transpose4x64([a[4 * q], a[4 * q + 1], a[4 * q + 2], a[4 * q + 3]]);
        for (i, v) in t.iter().enumerate() {
            _mm256_storeu_si256(p.add(25 * i + 4 * q) as *mut _, *v);
        }
    }
    let mut last = [0u64; 4];
    _mm256_storeu_si256(last.as_mut_ptr() as *mut _, a[24]);
    for (i, v) in last.iter().enumerate() {
        *p.add(25 * i + 24) = *v;
    }
}

/// 8x8 transpose of 64-bit words: `out[j]` lane `i` is `r[i]` lane `j`.
#[inline(always)]
unsafe fn transpose8x64(r: [__m512i; 8]) -> [__m512i; 8] {
    // t[2i + k] 128-bit chunk c = column 2c + k, rows 2i and 2i + 1.
    let mut t = [_mm512_setzero_si512(); 8];
    for i in 0..4 {
        t[2 * i] = _mm512_unpacklo_epi64(r[2 * i], r[2 * i + 1]);
        t[2 * i + 1] = _mm512_unpackhi_epi64(r[2 * i], r[2 * i + 1]);
    }
    let mut out = [_mm512_setzero_si512(); 8];
    for k in 0..2 {
        let x_lo = _mm512_shuffle_i64x2::<0x88>(t[k], t[2 + k]);
        let x_hi = _mm512_shuffle_i64x2::<0xDD>(t[k], t[2 + k]);
        let y_lo = _mm512_shuffle_i64x2::<0x88>(t[4 + k], t[6 + k]);
        let y_hi = _mm512_shuffle_i64x2::<0xDD>(t[4 + k], t[6 + k]);
        out[k] = _mm512_shuffle_i64x2::<0x88>(x_lo, y_lo);
        out[2 + k] = _mm512_shuffle_i64x2::<0x88>(x_hi, y_hi);
        out[4 + k] = _mm512_shuffle_i64x2::<0xDD>(x_lo, y_lo);
        out[6 + k] = _mm512_shuffle_i64x2::<0xDD>(x_hi, y_hi);
    }
    out
}

/// Permutes the eight consecutive states at `s`.
#[target_feature(enable = "avx512f")]
unsafe fn permute8(s: *mut [u64; 25]) {
    let p = s as *mut u64;
    let mut a = [_mm512_setzero_si512(); 25];
    for q in 0..3 {
        let t = transpose8x64(core::array::from_fn(|i| _mm512_loadu_si512(p.add(25 * i + 8 * q) as *const _)));
        a[8 * q..8 * q + 8].copy_from_slice(&t);
    }
    let idx = _mm512_set_epi64(175, 150, 125, 100, 75, 50, 25, 0);
    a[24] = _mm512_i64gather_epi64::<8>(idx, p.add(24) as *const _);
    for r in (0..24).step_by(2) {
        keccak_round_avx512!(a, _mm512_set1_epi64(RC[r] as i64));
        keccak_round_avx512!(a, _mm512_set1_epi64(RC[r + 1] as i64));
    }
    for q in 0..3 {
        let t = transpose8x64(core::array::from_fn(|i| a[8 * q + i]));
        for (i, v) in t.iter().enumerate() {
            _mm512_storeu_si512(p.add(25 * i + 8 * q) as *mut _, *v);
        }
    }
    let mut last = [0u64; 8];
    _mm512_storeu_si512(last.as_mut_ptr() as *mut _, a[24]);
    for (i, v) in last.iter().enumerate() {
        *p.add(25 * i + 24) = *v;
    }
}

/// Permutes all states, `L` at a time; a short last group goes through a padded scratch copy.
///
/// Safety: caller must have checked the relevant `*_available` function.
#[inline(always)]
unsafe fn run<const L: usize>(states: &mut [[u64; 25]], kernel: unsafe fn(*mut [u64; 25])) {
    let mut groups = states.chunks_exact_mut(L);
    for group in &mut groups {
        kernel(group.as_mut_ptr());
    }
    let tail = groups.into_remainder();
    if !tail.is_empty() {
        let mut scratch = [[0u64; 25]; L];
        scratch[..tail.len()].copy_from_slice(tail);
        kernel(scratch.as_mut_ptr());
        tail.copy_from_slice(&scratch[..tail.len()]);
        // The states may hold secret input (`PRF` seeds, chain values).
        crate::secret::wipe_nodes(&mut scratch);
    }
}

/// Safety: caller must have checked [`avx2_available`].
pub unsafe fn permute_batch_avx2(states: &mut [[u64; 25]]) {
    run::<4>(states, permute4);
}

/// Safety: caller must have checked [`avx512_available`].
pub unsafe fn permute_batch_avx512(states: &mut [[u64; 25]]) {
    run::<8>(states, permute8);
}
