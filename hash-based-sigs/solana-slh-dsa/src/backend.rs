//! Runtime selection of hardware backends, with an override for testing.
//!
//! `SLH_BACKEND` forces a backend by name: `portable` selects the portable code everywhere, any
//! other value selects the backend of that name wherever one exists (e.g. `avx2` affects Keccak
//! only) and leaves the remaining components on automatic selection. A forced backend that this CPU
//! lacks, or that fails its self-test, is a panic rather than a silent fallback, so that CI cannot
//! pass without actually exercising it.

use std::sync::OnceLock;

fn forced() -> Option<&'static str> {
    static FORCED: OnceLock<Option<String>> = OnceLock::new();
    FORCED.get_or_init(|| std::env::var("SLH_BACKEND").ok().filter(|s| !s.is_empty())).as_deref()
}

/// Picks the first candidate (listed fastest first, the portable one last) that the CPU supports
/// and that passes its self-test, unless `SLH_BACKEND` names one.
pub fn select<B: Copy>(candidates: &[(B, &str)], supported: impl Fn(B) -> bool, self_test: impl Fn(B) -> bool) -> B {
    let want = forced().and_then(|f| candidates.iter().find(|(_, n)| *n == f));
    if let Some(&(b, name)) = want {
        assert!(supported(b), "SLH_BACKEND={name}: not supported by this CPU");
        assert!(self_test(b), "SLH_BACKEND={name}: failed its self-test");
        return b;
    }
    candidates.iter().find(|&&(b, _)| supported(b) && self_test(b)).expect("portable always works").0
}

/// Like [`select`], but when several hardware candidates pass, times each with `bench` (one call
/// of representative work) and picks the fastest. Used where the best choice depends on the
/// microarchitecture rather than on the feature set (e.g. SHA-NI against AVX-512 multi-buffer
/// SHA-256: AVX-512 wins on AMD Zen 5, SHA-NI is expected to win on Intel cores whose SHA unit is
/// faster and whose 512-bit rotates issue on a single port). Every candidate computes identical
/// results, so the choice only affects speed.
pub fn select_fastest<B: Copy>(
    candidates: &[(B, &str)],
    supported: impl Fn(B) -> bool,
    self_test: impl Fn(B) -> bool,
    bench: impl Fn(B),
) -> B {
    if forced().is_some_and(|f| candidates.iter().any(|(_, n)| *n == f)) {
        return select(candidates, supported, self_test);
    }
    let ok: Vec<B> = candidates.iter().map(|&(b, _)| b).filter(|&b| supported(b) && self_test(b)).collect();
    if ok.len() <= 2 {
        // One hardware candidate (or none) plus the portable fallback.
        return ok[0];
    }
    let time = |b: B| {
        (0..7)
            .map(|_| {
                let t = std::time::Instant::now();
                bench(b);
                t.elapsed()
            })
            .min()
            .unwrap()
    };
    // The last candidate is the portable fallback: only rank the hardware ones.
    let hw = &ok[..ok.len() - 1];
    hw.iter().for_each(|&b| bench(b)); // warm-up (clock ramp, page faults)
    *hw.iter().min_by_key(|&&b| time(b)).unwrap()
}
