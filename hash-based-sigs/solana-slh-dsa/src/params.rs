//! The twelve FIPS 205 parameter sets.

#![allow(non_camel_case_types)]

use crate::hash::{Sha2, Shake};
use crate::slh::Slh;

/// Operations on a concrete parameter set, expressed on raw byte slices.
pub trait ParamSet: 'static + Sized {
    const NAME: &'static str;
    /// Security parameter `n` in bytes.
    const N: usize;
    const PK_LEN: usize = 2 * Self::N;
    const SK_LEN: usize = 4 * Self::N;
    const SIG_LEN: usize;

    /// `slh_keygen_internal`; returns `(sk, pk)`.
    fn keygen_internal(sk_seed: &[u8], sk_prf: &[u8], pk_seed: &[u8], threads: usize) -> (Vec<u8>, Vec<u8>);
    /// `slh_sign_internal` with `M'` given as concatenated parts; `opt_rand = None` is deterministic.
    /// `threads` is the number of threads to use (`1` = caller only, `0` = all cores).
    fn sign_internal(sk: &[u8], msg: &[&[u8]], opt_rand: Option<&[u8]>, threads: usize) -> Vec<u8>;
    /// `slh_verify_internal`.
    fn verify_internal(pk: &[u8], msg: &[&[u8]], sig: &[u8]) -> bool;
}

macro_rules! param_set {
    ($name:ident, $label:expr, $hash:ident, $n:expr, $h:expr, $d:expr, $a:expr, $k:expr, $m:expr) => {
        pub struct $name;

        impl ParamSet for $name {
            const NAME: &'static str = $label;
            const N: usize = $n;
            const SIG_LEN: usize = Slh::<$hash<$n>, $n, $h, $d, $a, $k, $m>::SIG_LEN;

            fn keygen_internal(sk_seed: &[u8], sk_prf: &[u8], pk_seed: &[u8], threads: usize) -> (Vec<u8>, Vec<u8>) {
                let (sk, pk) = Slh::<$hash<$n>, $n, $h, $d, $a, $k, $m>::keygen(
                    sk_seed.try_into().unwrap(),
                    sk_prf.try_into().unwrap(),
                    pk_seed.try_into().unwrap(),
                    threads,
                );
                let mut sk = sk;
                let out = (sk[..4 * $n].to_vec(), pk[..2 * $n].to_vec());
                crate::secret::wipe(&mut sk);
                out
            }

            fn sign_internal(sk: &[u8], msg: &[&[u8]], opt_rand: Option<&[u8]>, threads: usize) -> Vec<u8> {
                let mut sig = vec![0u8; Self::SIG_LEN];
                Slh::<$hash<$n>, $n, $h, $d, $a, $k, $m>::sign(sk, msg, opt_rand, &mut sig, threads);
                sig
            }

            fn verify_internal(pk: &[u8], msg: &[&[u8]], sig: &[u8]) -> bool {
                Slh::<$hash<$n>, $n, $h, $d, $a, $k, $m>::verify(pk, msg, sig)
            }
        }
    };
}

param_set!(Sha2_128s, "SLH-DSA-SHA2-128s", Sha2, 16, 63, 7, 12, 14, 30);
param_set!(Sha2_128f, "SLH-DSA-SHA2-128f", Sha2, 16, 66, 22, 6, 33, 34);
param_set!(Sha2_192s, "SLH-DSA-SHA2-192s", Sha2, 24, 63, 7, 14, 17, 39);
param_set!(Sha2_192f, "SLH-DSA-SHA2-192f", Sha2, 24, 66, 22, 8, 33, 42);
param_set!(Sha2_256s, "SLH-DSA-SHA2-256s", Sha2, 32, 64, 8, 14, 22, 47);
param_set!(Sha2_256f, "SLH-DSA-SHA2-256f", Sha2, 32, 68, 17, 9, 35, 49);
param_set!(Shake_128s, "SLH-DSA-SHAKE-128s", Shake, 16, 63, 7, 12, 14, 30);
param_set!(Shake_128f, "SLH-DSA-SHAKE-128f", Shake, 16, 66, 22, 6, 33, 34);
param_set!(Shake_192s, "SLH-DSA-SHAKE-192s", Shake, 24, 63, 7, 14, 17, 39);
param_set!(Shake_192f, "SLH-DSA-SHAKE-192f", Shake, 24, 66, 22, 8, 33, 42);
param_set!(Shake_256s, "SLH-DSA-SHAKE-256s", Shake, 32, 64, 8, 14, 22, 47);
param_set!(Shake_256f, "SLH-DSA-SHAKE-256f", Shake, 32, 68, 17, 9, 35, 49);
