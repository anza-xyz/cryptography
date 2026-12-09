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
