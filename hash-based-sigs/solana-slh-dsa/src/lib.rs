//! SLH-DSA (FIPS 205), implemented from scratch with batched, SIMD-friendly hashing.

// The code mirrors the index-based pseudocode of FIPS 205 and the SIMD kernels' lane loops.
#![allow(clippy::needless_range_loop, clippy::chunks_exact_to_as_chunks)]

pub mod adrs;
mod backend;
mod hash;
mod keccak;
mod params;
mod pool;
mod prehash;
mod secret;
mod sha2;
mod slh;

use core::marker::PhantomData;
use core::sync::atomic::{AtomicBool, Ordering};

pub use params::*;
pub use prehash::PreHash;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The context string is longer than 255 bytes.
    ContextTooLong,
    /// A key or signature has the wrong length.
    InvalidLength,
    /// The system random number generator failed.
    Rng,
    /// A freshly produced signature did not verify (a fault, or a signing key whose `PK.root`
    /// does not match its seeds).
    SelfCheckFailed,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::ContextTooLong => "context longer than 255 bytes",
            Error::InvalidLength => "invalid length",
            Error::Rng => "random number generator failure",
            Error::SelfCheckFailed => "signature failed its self-check",
        })
    }
}

impl std::error::Error for Error {}

pub struct SigningKey<P: ParamSet> {
    bytes: Vec<u8>,
    _p: PhantomData<P>,
}

impl<P: ParamSet> Clone for SigningKey<P> {
    fn clone(&self) -> Self {
        Self { bytes: self.bytes.clone(), _p: PhantomData }
    }
}

impl<P: ParamSet> Drop for SigningKey<P> {
    fn drop(&mut self) {
        secret::wipe(&mut self.bytes);
    }
}

pub struct VerifyingKey<P: ParamSet> {
    bytes: Vec<u8>,
    _p: PhantomData<P>,
}

impl<P: ParamSet> Clone for VerifyingKey<P> {
    fn clone(&self) -> Self {
        Self { bytes: self.bytes.clone(), _p: PhantomData }
    }
}

fn random(out: &mut [u8]) -> Result<(), Error> {
    getrandom::fill(out).map_err(|_| Error::Rng)
}

/// Generates a fresh key pair from the system RNG.
pub fn generate<P: ParamSet>() -> Result<(SigningKey<P>, VerifyingKey<P>), Error> {
    let mut seeds = vec![0u8; 3 * P::N];
    random(&mut seeds)?;
    let out = keygen_from_seeds(&seeds[..P::N], &seeds[P::N..2 * P::N], &seeds[2 * P::N..]);
    // `seeds` holds `SK.seed` and `SK.prf`.
    secret::wipe(&mut seeds);
    out
}

/// Deterministic key generation from `SK.seed`, `SK.prf` and `PK.seed` (each `n` bytes).
pub fn keygen_from_seeds<P: ParamSet>(
    sk_seed: &[u8],
    sk_prf: &[u8],
    pk_seed: &[u8],
) -> Result<(SigningKey<P>, VerifyingKey<P>), Error> {
    keygen_from_seeds_mt(sk_seed, sk_prf, pk_seed, 1)
}

/// [`keygen_from_seeds`] on `threads` threads (`0` = all cores).
pub fn keygen_from_seeds_mt<P: ParamSet>(
    sk_seed: &[u8],
    sk_prf: &[u8],
    pk_seed: &[u8],
    threads: usize,
) -> Result<(SigningKey<P>, VerifyingKey<P>), Error> {
    if [sk_seed, sk_prf, pk_seed].iter().any(|s| s.len() != P::N) {
        return Err(Error::InvalidLength);
    }
    let (sk, pk) = P::keygen_internal(sk_seed, sk_prf, pk_seed, threads);
    Ok((SigningKey { bytes: sk, _p: PhantomData }, VerifyingKey { bytes: pk, _p: PhantomData }))
}

fn check_opt_rand<P: ParamSet>(opt_rand: Option<&[u8]>) -> Result<(), Error> {
    match opt_rand {
        Some(r) if r.len() != P::N => Err(Error::InvalidLength),
        _ => Ok(()),
    }
}

fn check_ctx(ctx: &[u8]) -> Result<[u8; 2], Error> {
    u8::try_from(ctx.len()).map(|l| [0, l]).map_err(|_| Error::ContextTooLong)
}

impl<P: ParamSet> SigningKey<P> {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != P::SK_LEN {
            return Err(Error::InvalidLength);
        }
        Ok(Self { bytes: bytes.to_vec(), _p: PhantomData })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn verifying_key(&self) -> VerifyingKey<P> {
        VerifyingKey { bytes: self.bytes[2 * P::N..].to_vec(), _p: PhantomData }
    }

    /// Hedged signing (`slh_sign`) with fresh randomness.
    pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, Error> {
        let mut rnd = vec![0u8; P::N];
        random(&mut rnd)?;
        self.sign_with_randomness(msg, ctx, Some(&rnd))
    }

    /// Signs with caller-provided `opt_rand` (`None` selects the deterministic variant).
    pub fn sign_with_randomness(&self, msg: &[u8], ctx: &[u8], opt_rand: Option<&[u8]>) -> Result<Vec<u8>, Error> {
        self.sign_with_randomness_mt(msg, ctx, opt_rand, 1)
    }

    /// [`Self::sign`] on `threads` threads (`0` = all cores). The output is identical for any
    /// thread count.
    pub fn sign_mt(&self, msg: &[u8], ctx: &[u8], threads: usize) -> Result<Vec<u8>, Error> {
        let mut rnd = vec![0u8; P::N];
        random(&mut rnd)?;
        self.sign_with_randomness_mt(msg, ctx, Some(&rnd), threads)
    }

    /// [`Self::sign_with_randomness`] on `threads` threads (`0` = all cores).
    pub fn sign_with_randomness_mt(
        &self,
        msg: &[u8],
        ctx: &[u8],
        opt_rand: Option<&[u8]>,
        threads: usize,
    ) -> Result<Vec<u8>, Error> {
        check_opt_rand::<P>(opt_rand)?;
        let hdr = check_ctx(ctx)?;
        Ok(P::sign_internal(&self.bytes, &[&hdr, ctx, msg], opt_rand, threads))
    }

    /// Like [`Self::sign_with_randomness_mt`] but verifies the signature before returning it.
    ///
    /// Hash-based signatures are vulnerable to fault attacks (one wrong subtree in a signature can
    /// leak enough to forge), so a signer exposed to such faults should use this. Verification costs
    /// a small fraction of signing.
    pub fn sign_checked(
        &self,
        msg: &[u8],
        ctx: &[u8],
        opt_rand: Option<&[u8]>,
        threads: usize,
    ) -> Result<Vec<u8>, Error> {
        let sig = self.sign_with_randomness_mt(msg, ctx, opt_rand, threads)?;
        if self.verifying_key().verify(msg, ctx, &sig) {
            Ok(sig)
        } else {
            Err(Error::SelfCheckFailed)
        }
    }

    /// `hash_slh_sign`.
    pub fn sign_prehash(&self, msg: &[u8], ctx: &[u8], ph: PreHash, opt_rand: Option<&[u8]>) -> Result<Vec<u8>, Error> {
        check_opt_rand::<P>(opt_rand)?;
        let mut hdr = check_ctx(ctx)?;
        hdr[0] = 1;
        let digest = ph.digest(msg);
        Ok(P::sign_internal(&self.bytes, &[&hdr, ctx, &ph.oid(), &digest], opt_rand, 1))
    }

    /// `slh_sign_internal` on a caller-assembled `M'`.
    pub fn sign_internal(&self, m_prime: &[u8], opt_rand: Option<&[u8]>) -> Result<Vec<u8>, Error> {
        check_opt_rand::<P>(opt_rand)?;
        Ok(P::sign_internal(&self.bytes, &[m_prime], opt_rand, 1))
    }
}

impl<P: ParamSet> VerifyingKey<P> {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != P::PK_LEN {
            return Err(Error::InvalidLength);
        }
        Ok(Self { bytes: bytes.to_vec(), _p: PhantomData })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// `slh_verify`.
    pub fn verify(&self, msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
        match check_ctx(ctx) {
            Ok(hdr) => P::verify_internal(&self.bytes, &[&hdr, ctx, msg], sig),
            Err(_) => false,
        }
    }

    /// `hash_slh_verify`.
    pub fn verify_prehash(&self, msg: &[u8], ctx: &[u8], ph: PreHash, sig: &[u8]) -> bool {
        match check_ctx(ctx) {
            Ok(mut hdr) => {
                hdr[0] = 1;
                let digest = ph.digest(msg);
                P::verify_internal(&self.bytes, &[&hdr, ctx, &ph.oid(), &digest], sig)
            }
            Err(_) => false,
        }
    }

    /// `slh_verify_internal` on a caller-assembled `M'`.
    pub fn verify_internal(&self, m_prime: &[u8], sig: &[u8]) -> bool {
        P::verify_internal(&self.bytes, &[m_prime], sig)
    }
}

/// One signature to check in [`verify_batch`].
pub struct VerifyRequest<'a, P: ParamSet> {
    pub key: &'a VerifyingKey<P>,
    pub msg: &'a [u8],
    pub ctx: &'a [u8],
    pub sig: &'a [u8],
}

/// Verifies many signatures on the shared thread pool (`threads == 0` uses all cores).
/// The result has one entry per request, in order.
pub fn verify_batch<P: ParamSet + Sync>(reqs: &[VerifyRequest<'_, P>], threads: usize) -> Vec<bool> {
    let out: Vec<AtomicBool> = reqs.iter().map(|_| AtomicBool::new(false)).collect();
    pool::par_for(threads, reqs.len(), &|i| {
        let r = &reqs[i];
        out[i].store(r.key.verify(r.msg, r.ctx, r.sig), Ordering::Relaxed);
    });
    out.into_iter().map(AtomicBool::into_inner).collect()
}

#[cfg(test)]
mod tests {
    /// Prints the selected hash backends; with `SLH_REQUIRE_HW=1` fails if a portable fallback
    /// was chosen (e.g. because a SIMD kernel failed its self-test on this CPU).
    #[test]
    fn selected_backends() {
        let (k, s, s5) = (crate::keccak::backend(), crate::sha2::backend256(), crate::sha2::backend512());
        eprintln!("keccak backend: {k:?}, sha256 backend: {s:?}, sha512 backend: {s5:?}");
        if std::env::var_os("SLH_REQUIRE_HW").is_some() {
            assert_ne!(k, crate::keccak::Backend::Portable);
            assert_ne!(s, crate::sha2::Backend256::Portable);
            #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
            assert_ne!(s5, crate::sha2::Backend512::Portable);
        }
    }

    #[test]
    fn wrong_lengths_are_errors() {
        use crate::*;
        assert!(keygen_from_seeds::<Sha2_128f>(&[1; 15], &[2; 16], &[3; 16]).err() == Some(Error::InvalidLength));
        let (sk, _) = keygen_from_seeds::<Sha2_128f>(&[1; 16], &[2; 16], &[3; 16]).unwrap();
        assert_eq!(sk.sign_with_randomness(b"m", b"", Some(&[0; 17])), Err(Error::InvalidLength));
        assert_eq!(sk.sign_internal(b"m", Some(&[])), Err(Error::InvalidLength));
    }

    #[test]
    fn sign_checked_detects_mismatched_key() {
        use crate::*;
        let (sk, vk) = keygen_from_seeds::<Sha2_128f>(&[1; 16], &[2; 16], &[3; 16]).unwrap();
        let sig = sk.sign_checked(b"m", b"", None, 2).unwrap();
        assert!(vk.verify(b"m", b"", &sig));
        // A corrupted `PK.root` makes every signature invalid.
        let mut bytes = sk.as_bytes().to_vec();
        bytes[4 * 16 - 1] ^= 1;
        let bad = SigningKey::<Sha2_128f>::from_bytes(&bytes).unwrap();
        assert_eq!(bad.sign_checked(b"m", b"", None, 1), Err(Error::SelfCheckFailed));
    }

    fn tamper_is_rejected<P: crate::ParamSet>() {
        use crate::*;
        let n = P::N;
        let (sk, vk) = keygen_from_seeds::<P>(&vec![1; n], &vec![2; n], &vec![3; n]).unwrap();
        let (_, other) = keygen_from_seeds::<P>(&vec![4; n], &vec![5; n], &vec![6; n]).unwrap();
        let sig = sk.sign_with_randomness(b"msg", b"ctx", None).unwrap();
        assert!(vk.verify(b"msg", b"ctx", &sig));
        assert!(!other.verify(b"msg", b"ctx", &sig), "{}: wrong key", P::NAME);
        assert!(!vk.verify(b"msg", b"cty", &sig), "{}: wrong context", P::NAME);
        assert!(!vk.verify(b"msg", &[0; 256], &sig), "{}: context too long", P::NAME);
        assert!(!vk.verify(b"msg", b"ctx", &sig[..sig.len() - 1]), "{}: truncated", P::NAME);
        assert!(!vk.verify(b"msg", b"ctx", &[&sig[..], &[0]].concat()), "{}: extended", P::NAME);
        // Flip one bit in every region: R, FORS, and each hypertree layer's WOTS+ and auth path.
        let mut positions: Vec<usize> = (0..sig.len()).step_by(41).collect();
        positions.extend([0, n - 1, n, sig.len() - 1]);
        for pos in positions {
            let mut bad = sig.clone();
            bad[pos] ^= 0x80;
            assert!(!vk.verify(b"msg", b"ctx", &bad), "{}: flip at {pos}", P::NAME);
        }
        // The pure and pre-hash domains are separated.
        let ph = sk.sign_prehash(b"msg", b"ctx", PreHash::Sha256, None).unwrap();
        assert!(vk.verify_prehash(b"msg", b"ctx", PreHash::Sha256, &ph));
        assert!(!vk.verify_prehash(b"msg", b"ctx", PreHash::Sha512, &ph), "{}: prehash id", P::NAME);
        assert!(!vk.verify(b"msg", b"ctx", &ph), "{}: prehash as pure", P::NAME);
    }

    #[test]
    fn tampered_signatures_are_rejected() {
        use crate::*;
        tamper_is_rejected::<Sha2_128f>();
        tamper_is_rejected::<Shake_128f>();
        tamper_is_rejected::<Sha2_192f>();
        tamper_is_rejected::<Shake_256f>();
    }

    #[test]
    fn batch_verify_flags_bad_signatures() {
        use crate::*;
        let (sk, vk) = keygen_from_seeds::<Sha2_128f>(&[1; 16], &[2; 16], &[3; 16]).unwrap();
        let good = sk.sign_with_randomness(b"m", b"", None).unwrap();
        let mut bad = good.clone();
        bad[100] ^= 1;
        let (good, bad): (&[u8], &[u8]) = (&good, &bad);
        let reqs: Vec<_> = [(good, &b"m"[..]), (bad, b"m"), (good, b"other"), (good, b"m")]
            .into_iter()
            .map(|(sig, msg)| VerifyRequest { key: &vk, msg, ctx: b"", sig })
            .collect();
        assert_eq!(verify_batch(&reqs, 3), [true, false, false, true]);
    }

    fn threads_agree<P: crate::ParamSet>() {
        use crate::*;
        let n = P::N;
        let (sk, vk) = keygen_from_seeds::<P>(&vec![7; n], &vec![8; n], &vec![9; n]).unwrap();
        let (_, vk_mt) = keygen_from_seeds_mt::<P>(&vec![7; n], &vec![8; n], &vec![9; n], 0).unwrap();
        assert_eq!(vk.as_bytes(), vk_mt.as_bytes(), "{}", P::NAME);
        let rnd = vec![5u8; n];
        let want = sk.sign_with_randomness(b"threads", b"ctx", Some(&rnd)).unwrap();
        assert!(vk.verify(b"threads", b"ctx", &want));
        for t in [0, 2, 3, 7, 64] {
            let got = sk.sign_with_randomness_mt(b"threads", b"ctx", Some(&rnd), t).unwrap();
            assert!(got == want, "{} with {t} threads", P::NAME);
        }
    }

    #[test]
    fn multithreaded_output_is_identical() {
        use crate::*;
        threads_agree::<Sha2_128f>();
        threads_agree::<Shake_128f>();
        threads_agree::<Sha2_192s>();
        threads_agree::<Shake_256f>();
        threads_agree::<Sha2_256s>();
    }

    /// Signing must perform exactly the same amount of hash work for every key, message and
    /// randomness (single-threaded, so the thread-local tally sees all of it).
    fn work_is_constant<P: crate::ParamSet>() {
        use crate::*;
        let n = P::N;
        let work = |seed: u8, msg: &[u8], rnd: Option<&[u8]>| {
            let (sk, _) =
                keygen_from_seeds::<P>(&vec![seed; n], &vec![seed ^ 0x55; n], &vec![seed.wrapping_add(9); n]).unwrap();
            crate::hash::WORK.with(|w| w.set(0));
            sk.sign_with_randomness(msg, b"", rnd).unwrap();
            crate::hash::WORK.with(|w| w.get())
        };
        let base = work(1, b"message-A", None);
        assert!(base > 0);
        for (seed, msg, rnd) in
            [(2u8, b"message-B", None), (77, b"message-C", Some(vec![3u8; n])), (200, b"\0\0\0\0\0\0\0\0\0", None)]
        {
            assert_eq!(work(seed, msg, rnd.as_deref()), base, "{}: hash work depends on key/message", P::NAME);
        }
    }

    #[test]
    fn signing_work_is_independent_of_secrets_and_message() {
        use crate::*;
        work_is_constant::<Sha2_128f>();
        work_is_constant::<Shake_128f>();
        work_is_constant::<Sha2_192f>();
        work_is_constant::<Shake_256f>();
    }
}

/// Internals exposed only for the benchmark crate.
#[doc(hidden)]
pub mod __bench {
    pub use crate::keccak::permute_batch as keccak_batch;
    pub use crate::sha2::compress256_batch as sha256_batch;
    pub use crate::sha2::compress512_batch as sha512_batch;

    /// The hash backends this process selected.
    pub fn backends() -> String {
        format!(
            "sha256={:?} sha512={:?} keccak={:?}",
            crate::sha2::backend256(),
            crate::sha2::backend512(),
            crate::keccak::backend()
        )
    }

    use crate::adrs::{Adrs, WOTS_HASH};
    use crate::hash::{Hasher, Sha2, Shake};

    /// Runs the tweakable hash `F` (`shake` selects the instantiation) on 16 nodes `iters` times.
    pub fn f16<const N: usize>(shake: bool, iters: usize) -> [u8; N] {
        fn run<S: Hasher<N>, const N: usize>(iters: usize) -> [u8; N] {
            let hs = S::new(&[7; N]);
            let mut ad = [Adrs::new(3, 5, WOTS_HASH); 16];
            for (i, a) in ad.iter_mut().enumerate() {
                a.set_chain(i as u32);
            }
            let mut data = [[1u8; N]; 16];
            for j in 0..iters {
                for a in ad.iter_mut() {
                    a.set_hash(j as u32);
                }
                hs.f(&ad, &mut data);
            }
            data[0]
        }
        if shake {
            run::<Shake<N>, N>(iters)
        } else {
            run::<Sha2<N>, N>(iters)
        }
    }

    /// `H` on 16 node pairs, `iters` times.
    pub fn h16<const N: usize>(shake: bool, iters: usize) -> [u8; N] {
        fn run<S: Hasher<N>, const N: usize>(iters: usize) -> [u8; N] {
            let hs = S::new(&[7; N]);
            let ad = [Adrs::new(3, 5, WOTS_HASH); 16];
            let mut data = [[1u8; N]; 32];
            let mut out = [[0u8; N]; 16];
            for _ in 0..iters {
                hs.h(&ad, &data, &mut out);
                data[..16].copy_from_slice(&out);
            }
            out[0]
        }
        if shake {
            run::<Shake<N>, N>(iters)
        } else {
            run::<Sha2<N>, N>(iters)
        }
    }
}
