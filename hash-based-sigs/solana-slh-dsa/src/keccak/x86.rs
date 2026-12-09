//! Keccak-f[1600] on x86-64 with AVX2 (4 states) or AVX-512 (8 states) per call.

use core::arch::x86_64::*;

include!("x86_round.rs");

use super::portable::RC;

pub fn avx2_available() -> bool {
    is_x86_feature_detected!("avx2")
}

pub fn avx512_available() -> bool {
    is_x86_feature_detected!("avx512f")
}

#[target_feature(enable = "avx2")]
unsafe fn permute4(mut s: [&mut [u64; 25]; 4]) {
    let mut a = [_mm256_setzero_si256(); 25];
    for i in 0..25 {
        a[i] = _mm256_set_epi64x(s[3][i] as i64, s[2][i] as i64, s[1][i] as i64, s[0][i] as i64);
    }
    for rc in RC {
        let rc = _mm256_set1_epi64x(rc as i64);
        keccak_round_avx2!(a, rc);
    }
    for i in 0..25 {
        let mut lanes = [0u64; 4];
        _mm256_storeu_si256(lanes.as_mut_ptr() as *mut __m256i, a[i]);
        for (st, v) in s.iter_mut().zip(lanes) {
            st[i] = v;
        }
    }
}

#[target_feature(enable = "avx512f")]
unsafe fn permute8(mut s: [&mut [u64; 25]; 8]) {
    let mut a = [_mm512_setzero_si512(); 25];
    for i in 0..25 {
        a[i] = _mm512_set_epi64(
            s[7][i] as i64,
            s[6][i] as i64,
            s[5][i] as i64,
            s[4][i] as i64,
            s[3][i] as i64,
            s[2][i] as i64,
            s[1][i] as i64,
            s[0][i] as i64,
        );
    }
    for rc in RC {
        let rc = _mm512_set1_epi64(rc as i64);
        keccak_round_avx512!(a, rc);
    }
    for i in 0..25 {
        let mut lanes = [0u64; 8];
        _mm512_storeu_si512(lanes.as_mut_ptr() as *mut _, a[i]);
        for (st, v) in s.iter_mut().zip(lanes) {
            st[i] = v;
        }
    }
}

/// Permutes all states, padding the last group with scratch copies.
///
/// Safety: caller must have checked the relevant `*_available` function.
unsafe fn run<const L: usize>(states: &mut [[u64; 25]], kernel: unsafe fn([&mut [u64; 25]; L])) {
    for group in states.chunks_mut(L) {
        let mut scratch = [[0u64; 25]; L];
        let n = group.len();
        scratch[..n].copy_from_slice(group);
        let mut it = scratch.iter_mut();
        let refs: [&mut [u64; 25]; L] = core::array::from_fn(|_| it.next().unwrap());
        kernel(refs);
        group.copy_from_slice(&scratch[..n]);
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
