//! Keccak-f[1600] on AArch64 using the SHA-3 extension: two states per vector, and a third in
//! general-purpose registers alongside them.

use core::arch::aarch64::*;

include!("neon_round.rs");

use super::{
    portable::{self, RC},
    State,
};

type Pair = [uint64x2_t; 25];

/// Lane `i` of the result holds lane `i` of both states.
#[target_feature(enable = "neon")]
unsafe fn load(s0: &State, s1: &State) -> Pair {
    let mut a = [vdupq_n_u64(0); 25];
    for i in 0..12 {
        let x = vld1q_u64(s0.as_ptr().add(2 * i));
        let y = vld1q_u64(s1.as_ptr().add(2 * i));
        a[2 * i] = vzip1q_u64(x, y);
        a[2 * i + 1] = vzip2q_u64(x, y);
    }
    a[24] = vcombine_u64(vcreate_u64(s0[24]), vcreate_u64(s1[24]));
    a
}

#[target_feature(enable = "neon")]
unsafe fn store(a: &Pair, s0: &mut State, s1: &mut State) {
    for i in 0..12 {
        let x = vzip1q_u64(a[2 * i], a[2 * i + 1]);
        let y = vzip2q_u64(a[2 * i], a[2 * i + 1]);
        vst1q_u64(s0.as_mut_ptr().add(2 * i), x);
        vst1q_u64(s1.as_mut_ptr().add(2 * i), y);
    }
    s0[24] = vgetq_lane_u64::<0>(a[24]);
    s1[24] = vgetq_lane_u64::<1>(a[24]);
}

/// Safety: caller must have checked [`available`].
pub unsafe fn permute_pair(s0: &mut State, s1: &mut State) {
    permute2(s0, s1);
}

/// Permutes two states at once.
#[target_feature(enable = "sha3,neon")]
unsafe fn permute2(s0: &mut State, s1: &mut State) {
    let mut a = load(s0, s1);
    // Four rounds per iteration lets the compiler rename registers instead of shuffling state.
    for rc in RC.as_chunks::<4>().0 {
        for &rc in rc {
            keccak_round!(a, vdupq_n_u64(rc));
        }
    }
    store(&a, s0, s1);
}

/// Permutes three states at once: the vector rounds of two and the scalar rounds of the third
/// use different execution units, so a core wide enough runs them side by side. On Apple silicon
/// this takes a quarter longer than two states.
#[target_feature(enable = "sha3,neon")]
unsafe fn permute3(s0: &mut State, s1: &mut State, s2: &mut State) {
    let mut a = load(s0, s1);
    // The third state is permuted where it lies and not in a copy, which would have to be wiped.
    for rc in RC {
        keccak_round!(a, vdupq_n_u64(rc));
        portable::round(s2, rc);
    }
    store(&a, s0, s1);
}

cpufeatures::new!(sha3, "sha3");

pub fn available() -> bool {
    sha3::get()
}

/// Safety: caller must have checked [`available`].
pub unsafe fn permute_batch(mut states: &mut [State]) {
    // Threes as long as that leaves no single state behind: four states are better served as two
    // pairs than as three and one.
    while states.len() == 3 || states.len() >= 5 {
        let ([s0, s1, s2], rest) = states.split_first_chunk_mut().unwrap();
        permute3(s0, s1, s2);
        states = rest;
    }
    let (pairs, rest) = states.as_chunks_mut::<2>();
    for [s0, s1] in pairs {
        permute2(s0, s1);
    }
    rest.iter_mut().for_each(portable::keccak_f1600);
}

/// Safety: caller must have checked [`available`].
pub unsafe fn permute_batch_and(states: &mut [State], rider: &mut State) {
    // The rider takes the scalar place next to the last pair.
    match states.len().checked_sub(2) {
        Some(rest) => {
            let (states, [s0, s1]) = states.split_at_mut(rest) else { unreachable!() };
            permute3(s0, s1, rider);
            permute_batch(states);
        }
        None => {
            permute_batch(states);
            portable::keccak_f1600(rider);
        }
    }
}
