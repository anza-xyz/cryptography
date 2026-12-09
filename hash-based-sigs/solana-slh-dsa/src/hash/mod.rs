//! Tweakable hash functions (FIPS 205 section 11). Everything is batched so that backends can
//! hash several independent inputs in parallel lanes.

mod sha2;
mod shake;

pub use self::sha2::Sha2;
pub use self::shake::Shake;
use crate::adrs::Adrs;

pub trait Hasher<const N: usize>: Sized + Sync {
    /// Precomputes whatever depends only on `PK.seed`.
    fn new(pk_seed: &[u8; N]) -> Self;

    /// `PRF(PK.seed, SK.seed, ADRS)` for each address.
    fn prf(&self, sk_seed: &[u8; N], adrs: &[Adrs], out: &mut [[u8; N]]);

    /// In-place `F(PK.seed, ADRS, M1)`.
    fn f(&self, adrs: &[Adrs], data: &mut [[u8; N]]);

    /// `H(PK.seed, ADRS, M2)`: `children` holds the left/right pairs back to back.
    fn h(&self, adrs: &[Adrs], children: &[[u8; N]], out: &mut [[u8; N]]);

    /// `T_l(PK.seed, ADRS, M)`.
    fn t(&self, adrs: &Adrs, data: &[[u8; N]]) -> [u8; N];

    /// `PRF_msg(SK.prf, opt_rand, M)` where `M` is the concatenation of `msg`.
    fn prf_msg(sk_prf: &[u8; N], opt_rand: &[u8; N], msg: &[&[u8]]) -> [u8; N];

    /// `H_msg(R, PK.seed, PK.root, M)`, filling `out` (length `m`).
    fn h_msg(r: &[u8; N], pk_seed: &[u8; N], pk_root: &[u8; N], msg: &[&[u8]], out: &mut [u8]);
}

// Counts compression-function / permutation calls on this thread (test builds only), used to
// check that signing does the same amount of hash work for every key and message.
#[cfg(test)]
thread_local! {
    pub(crate) static WORK: core::cell::Cell<u64> = const { core::cell::Cell::new(0) };
}

#[inline(always)]
pub(crate) fn tally(_blocks: usize) {
    #[cfg(test)]
    WORK.with(|w| w.set(w.get() + _blocks as u64));
}

/// Maximum number of inputs a backend hashes per internal chunk.
pub(crate) const CHUNK: usize = 16;
