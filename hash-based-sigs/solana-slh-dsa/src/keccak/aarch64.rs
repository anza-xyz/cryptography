//! Keccak-f[1600] on AArch64 using the SHA-3 extension, two states per call.

use core::arch::aarch64::*;

include!("neon_round.rs");

const RC: [u64; 24] = super::portable::RC;

/// Permutes two states at once.
#[target_feature(enable = "sha3,neon")]
unsafe fn permute2_impl(s0: &mut [u64; 25], s1: &mut [u64; 25]) {
    let mut a = [vdupq_n_u64(0); 25];
    for i in 0..12 {
        let x = vld1q_u64(s0.as_ptr().add(2 * i));
        let y = vld1q_u64(s1.as_ptr().add(2 * i));
        a[2 * i] = vzip1q_u64(x, y);
        a[2 * i + 1] = vzip2q_u64(x, y);
    }
    a[24] = vcombine_u64(vcreate_u64(s0[24]), vcreate_u64(s1[24]));
    // Four rounds per iteration lets the compiler rename registers instead of shuffling state.
    for r in 0..6 {
        for k in 0..4 {
            let rc = vdupq_n_u64(RC[4 * r + k]);
            keccak_round!(a, rc);
        }
    }
    for i in 0..12 {
        let x = vzip1q_u64(a[2 * i], a[2 * i + 1]);
        let y = vzip2q_u64(a[2 * i], a[2 * i + 1]);
        vst1q_u64(s0.as_mut_ptr().add(2 * i), x);
        vst1q_u64(s1.as_mut_ptr().add(2 * i), y);
    }
    s0[24] = vgetq_lane_u64::<0>(a[24]);
    s1[24] = vgetq_lane_u64::<1>(a[24]);
}

pub fn available() -> bool {
    std::arch::is_aarch64_feature_detected!("sha3")
}

/// Safety: caller must have checked [`available`].
pub unsafe fn permute_batch(states: &mut [[u64; 25]]) {
    let (pairs, rest) = states.as_chunks_mut::<2>();
    for [a, b] in pairs {
        permute2_impl(a, b);
    }
    if let [last] = rest {
        let mut dup = *last;
        permute2_impl(last, &mut dup);
    }
}
