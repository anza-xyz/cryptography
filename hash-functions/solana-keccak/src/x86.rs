//! Keccak-f[1600] on x86-64 with AVX2 (4 states) or AVX-512 (8 states) per call. Four states or
//! fewer go through a four-state kernel, which with AVX-512VL uses the AVX-512 rotations and
//! three-input logic on 256-bit registers.
//!
//! States are moved between memory (one state after another) and registers (one lane of every
//! state per vector) with in-register transposes rather than per-lane inserts and extracts.

use core::arch::x86_64::*;

include!("x86_round.rs");

use super::portable::RC;

cpufeatures::new!(avx2, "avx2");
cpufeatures::new!(avx512f, "avx512f");
cpufeatures::new!(avx512vl, "avx512f", "avx512vl");

/// A kernel permutes the states at the given addresses, which may repeat only for a state whose
/// result is thrown away.
type Four = unsafe fn([*mut u64; 4]);
type Eight = unsafe fn([*mut u64; 8]);

/// The kernels this CPU can run: one for four states, and one for eight if it has AVX-512.
#[derive(Clone, Copy)]
pub struct Kernels {
    four: Four,
    eight: Option<Eight>,
    /// Whether the four-state kernel permutes even one state faster than the portable code: true
    /// with AVX-512VL.
    pub four_beats_one: bool,
}

/// The kernels of this CPU, or `None` without AVX2.
pub fn kernels() -> Option<Kernels> {
    if !avx2::get() {
        return None;
    }
    let vl = avx512vl::get();
    let four: Four = if vl { permute4_vl } else { permute4 };
    let eight: Option<Eight> = if avx512f::get() { Some(permute8) } else { None };
    Some(Kernels { four, eight, four_beats_one: vl })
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

/// The body of a four-state kernel, with `$round` as the round. All loads come before all stores.
macro_rules! permute4 {
    ($s:ident, $round:ident) => {{
        let mut a = [_mm256_setzero_si256(); 25];
        for q in 0..6 {
            let t = transpose4x64(core::array::from_fn(|i| _mm256_loadu_si256($s[i].add(4 * q) as *const _)));
            a[4 * q..4 * q + 4].copy_from_slice(&t);
        }
        a[24] = _mm256_set_epi64x(
            *$s[3].add(24) as i64,
            *$s[2].add(24) as i64,
            *$s[1].add(24) as i64,
            *$s[0].add(24) as i64,
        );
        for r in (0..24).step_by(2) {
            $round!(a, _mm256_set1_epi64x(RC[r] as i64));
            $round!(a, _mm256_set1_epi64x(RC[r + 1] as i64));
        }
        for q in 0..6 {
            let t = transpose4x64([a[4 * q], a[4 * q + 1], a[4 * q + 2], a[4 * q + 3]]);
            for (i, v) in t.iter().enumerate() {
                _mm256_storeu_si256($s[i].add(4 * q) as *mut _, *v);
            }
        }
        let mut last = [0u64; 4];
        _mm256_storeu_si256(last.as_mut_ptr() as *mut _, a[24]);
        for (i, v) in last.iter().enumerate() {
            *$s[i].add(24) = *v;
        }
        // The one copy of lanes this code makes itself. The compiler makes more that cannot be
        // wiped from here: see "Secrets" in the README.
        zeroize::Zeroize::zeroize(&mut last);
    }};
}

/// Permutes the four states at `s`.
#[target_feature(enable = "avx2")]
unsafe fn permute4(s: [*mut u64; 4]) {
    permute4!(s, keccak_round_avx2);
}

/// [`permute4`] with AVX-512VL.
#[target_feature(enable = "avx2,avx512f,avx512vl")]
unsafe fn permute4_vl(s: [*mut u64; 4]) {
    permute4!(s, keccak_round_avx512vl);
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

/// Permutes the eight states at `s`. All loads come before all stores.
#[target_feature(enable = "avx512f")]
unsafe fn permute8(s: [*mut u64; 8]) {
    let mut a = [_mm512_setzero_si512(); 25];
    for q in 0..3 {
        let t = transpose8x64(core::array::from_fn(|i| _mm512_loadu_si512(s[i].add(8 * q) as *const _)));
        a[8 * q..8 * q + 8].copy_from_slice(&t);
    }
    let mut last: [u64; 8] = core::array::from_fn(|i| *s[i].add(24));
    a[24] = _mm512_loadu_si512(last.as_ptr() as *const _);
    for r in (0..24).step_by(2) {
        keccak_round_avx512!(a, _mm512_set1_epi64(RC[r] as i64));
        keccak_round_avx512!(a, _mm512_set1_epi64(RC[r + 1] as i64));
    }
    for q in 0..3 {
        let t = transpose8x64(core::array::from_fn(|i| a[8 * q + i]));
        for (i, v) in t.iter().enumerate() {
            _mm512_storeu_si512(s[i].add(8 * q) as *mut _, *v);
        }
    }
    _mm512_storeu_si512(last.as_mut_ptr() as *mut _, a[24]);
    for (i, v) in last.iter().enumerate() {
        *s[i].add(24) = *v;
    }
    // As in `permute4!`.
    zeroize::Zeroize::zeroize(&mut last);
}

/// Permutes every state in `states` and `rider`, which need not lie next to them, with the
/// kernels `k`: eight at a time where there is an eight-state kernel and more than four are left,
/// four at a time otherwise. The rider goes with the last group.
///
/// Safety: `k` must come from [`kernels`].
pub unsafe fn permute(states: &mut [[u64; 25]], mut rider: Option<&mut [u64; 25]>, k: Kernels) {
    // Empty places in a kernel's group point here. Their results are thrown away, and are those of
    // the zero state, which nothing secret ever enters.
    let mut spare = [0u64; 25];
    let mut rest = states;
    loop {
        let count = rest.len() + rider.is_some() as usize;
        let take = match k.eight {
            Some(eight) if count > 4 => {
                let addresses = group::<8>(&mut rest, &mut rider, &mut spare);
                eight(addresses);
                count.min(8)
            }
            _ if count > 0 => {
                let addresses = group::<4>(&mut rest, &mut rider, &mut spare);
                (k.four)(addresses);
                count.min(4)
            }
            _ => return,
        };
        if take == count {
            return;
        }
    }
}

/// The addresses of the next `L` states: from the front of `rest`, which loses them, then the
/// rider if there is room, then `spare` for the places left.
#[inline(always)]
fn group<const L: usize>(
    rest: &mut &mut [[u64; 25]],
    rider: &mut Option<&mut [u64; 25]>,
    spare: &mut [u64; 25],
) -> [*mut u64; L] {
    let mut addresses = [spare.as_mut_ptr(); L];
    let n = rest.len().min(L);
    let (now, later) = core::mem::take(rest).split_at_mut(n);
    for (address, state) in addresses.iter_mut().zip(now) {
        *address = state.as_mut_ptr();
    }
    *rest = later;
    if n < L {
        if let Some(rider) = rider.take() {
            addresses[n] = rider.as_mut_ptr();
        }
    }
    addresses
}

#[cfg(test)]
mod tests {
    extern crate std;
    use {super::*, std::vec::Vec};

    type Kernel = unsafe fn(&mut [[u64; 25]]);

    /// Every kernel this CPU can run, on consecutive states, with the number of states it permutes.
    ///
    /// A CPU without AVX-512 leaves the AVX-512 kernels untested. Setting `KECCAK_REQUIRE_AVX512`
    /// makes that a failure, for CI, which runs the tests on an emulated CPU that has it.
    fn available() -> Vec<(&'static str, Kernel, usize)> {
        assert!(
            (avx512f::get() && avx512vl::get()) || std::env::var_os("KECCAK_REQUIRE_AVX512").is_none(),
            "KECCAK_REQUIRE_AVX512 is set, but the CPU lacks AVX-512F or AVX-512VL"
        );
        let mut out: Vec<(&'static str, Kernel, usize)> = Vec::new();
        if avx2::get() {
            out.push(("avx2", |s| unsafe { permute4(core::array::from_fn(|i| s[i].as_mut_ptr())) }, 4));
        }
        if avx512vl::get() {
            out.push(("avx512vl", |s| unsafe { permute4_vl(core::array::from_fn(|i| s[i].as_mut_ptr())) }, 4));
        }
        if avx512f::get() {
            out.push(("avx512", |s| unsafe { permute8(core::array::from_fn(|i| s[i].as_mut_ptr())) }, 8));
        }
        out
    }

    #[test]
    fn kernels_match_portable() {
        for (name, kernel, width) in available() {
            let mut states: Vec<[u64; 25]> = (0..width as u64)
                .map(|s| core::array::from_fn(|i| (s + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ i as u64))
                .collect();
            let mut want = states.clone();
            want.iter_mut().for_each(crate::portable::keccak_f1600);
            // SAFETY: `available` lists only kernels the CPU can run.
            unsafe { kernel(&mut states) };
            assert_eq!(states, want, "{name}");
        }
    }

    /// Times each kernel against the portable permutation of one state:
    /// `cargo test --release -p solana-keccak -- --ignored --nocapture timings`.
    #[test]
    #[ignore = "prints timings"]
    fn timings() {
        let time = |name: &str, f: &mut dyn FnMut()| {
            let mut best = f64::INFINITY;
            for _ in 0..50 {
                let started = std::time::Instant::now();
                for _ in 0..1000 {
                    f();
                }
                best = best.min(started.elapsed().as_nanos() as f64 / 1000.0);
            }
            std::println!("{name:>24}: {best:7.1} ns");
        };
        let mut states = [[7u64; 25]; 8];
        time("portable, 1 state", &mut || crate::portable::keccak_f1600(core::hint::black_box(&mut states[0])));
        for (name, kernel, width) in available() {
            // SAFETY: as above.
            time(&std::format!("{name}, {width} states"), &mut || unsafe {
                kernel(core::hint::black_box(&mut states))
            });
        }
        let k = kernels().unwrap();
        let (batch, rider) = states.split_at_mut(7);
        for n in 1..=7 {
            // SAFETY: the kernels are those of this CPU.
            time(&std::format!("batch of {n}"), &mut || unsafe { permute(&mut batch[..n], None, k) });
            time(&std::format!("batch of {n} and a rider"), &mut || unsafe {
                permute(&mut batch[..n], Some(&mut rider[0]), k)
            });
        }
    }
}
