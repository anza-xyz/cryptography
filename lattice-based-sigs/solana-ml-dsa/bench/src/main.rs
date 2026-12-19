//! Times key generation, signing and verification of `solana-ml-dsa` against other ML-DSA
//! implementations, single-threaded, and prints one Markdown table per parameter set.
//!
//! Every implementation works on the same keys and messages. Signing is deterministic where the
//! library allows it, so that all of them make the same number of signing attempts; `aws-lc-rs`
//! only signs hedged, so its attempt count averages to the same value in expectation only.
//!
//! "loaded key" rows use each library's reusable key object; "key bytes" rows include decoding
//! the encoded key. For libraries without a key object the two are the same measurement.

// RustCrypto deprecates the expanded signing key encoding in favour of seeds, but it is the
// encoding of the standard and the one every other library here takes.
#![allow(deprecated)]

use {
    aws_lc_rs::signature::{
        KeyPair as _, PqdsaKeyPair, PqdsaSigningAlgorithm, PqdsaVerificationAlgorithm, UnparsedPublicKey,
    },
    solana_ml_dsa::{ParameterSet, SigningKey, VerifyingKey},
    std::{
        hint::black_box,
        time::{Duration, Instant},
    },
};

/// Messages signed per timing round. Signing attempts are geometrically distributed, so the mean
/// over fewer messages would be noisy.
const MESSAGES: usize = 1000;
const MESSAGE_LEN: usize = 32;
const CONTEXT: &[u8] = b"";
const IMPLEMENTATIONS: [&str; 5] = ["solana-ml-dsa", "mldsa-native", "aws-lc-rs", "libcrux", "RustCrypto"];

/// Mean nanoseconds per call of `f(i)` for `i` in `0..items`: the best of several rounds.
fn time(items: usize, mut f: impl FnMut(usize)) -> f64 {
    let mut best = f64::INFINITY;
    let started = Instant::now();
    let mut rounds = 0;
    // The first round also serves as warm-up.
    while rounds < 3 || (started.elapsed() < Duration::from_millis(1500) && rounds < 200) {
        let t = Instant::now();
        (0..items).for_each(&mut f);
        best = best.min(t.elapsed().as_nanos() as f64 / items as f64);
        rounds += 1;
    }
    best
}

/// The mldsa-native entry points of one parameter set.
struct Native {
    keypair: unsafe extern "C" fn(*mut u8, *mut u8, *const u8) -> i32,
    sign: unsafe extern "C" fn(*mut u8, *const u8, usize, *const u8, usize, *const u8, *const u8, i32) -> i32,
    verify: unsafe extern "C" fn(*const u8, *const u8, usize, *const u8, usize, *const u8, i32) -> i32,
}

macro_rules! native {
    ($keypair:ident, $sign:ident, $verify:ident) => {{
        extern "C" {
            fn $keypair(pk: *mut u8, sk: *mut u8, seed: *const u8) -> i32;
            fn $sign(
                sig: *mut u8,
                m: *const u8,
                mlen: usize,
                pre: *const u8,
                prelen: usize,
                rnd: *const u8,
                sk: *const u8,
                externalmu: i32,
            ) -> i32;
            fn $verify(
                sig: *const u8,
                m: *const u8,
                mlen: usize,
                pre: *const u8,
                prelen: usize,
                pk: *const u8,
                externalmu: i32,
            ) -> i32;
        }
        Native { keypair: $keypair, sign: $sign, verify: $verify }
    }};
}

/// The domain separation prefix of the pure variant with an empty context.
const PREFIX: [u8; 2] = [0, 0];

struct Table {
    name: &'static str,
    rows: Vec<(&'static str, [f64; 5])>,
}

impl Table {
    fn print(&self) {
        println!("\n### {}\n", self.name);
        println!("| operation | {} |", IMPLEMENTATIONS.join(" | "));
        println!("|---|{}", "---:|".repeat(IMPLEMENTATIONS.len()));
        for (op, ns) in &self.rows {
            let best = ns.iter().copied().fold(f64::INFINITY, f64::min);
            let cells: Vec<String> = ns
                .iter()
                .map(|&t| {
                    let text = format!("{:.1} µs", t / 1000.0);
                    if t == best {
                        format!("**{text}**")
                    } else {
                        text
                    }
                })
                .collect();
            println!("| {op} | {} |", cells.join(" | "));
        }
    }
}

macro_rules! bench_set {
    ($name:literal, $P:ty, $rc:ty, $crux:ident, $aws_sign:expr, $aws_verify:expr, $native:expr) => {{
        type P = $P;
        let native: Native = $native;
        let aws_sign: &'static PqdsaSigningAlgorithm = $aws_sign;
        let aws_verify: &'static PqdsaVerificationAlgorithm = $aws_verify;
        let seed = [0x5a; 32];
        let messages: Vec<[u8; MESSAGE_LEN]> = (0..MESSAGES)
            .map(|i| core::array::from_fn(|j| (i.wrapping_mul(2654435761).wrapping_add(j * 40503) >> 7) as u8))
            .collect();

        // Reference keys and signatures from this crate; every other library must reproduce them.
        let (sk, vk_bytes) = SigningKey::<P>::generate(&seed);
        let (sk_bytes, vk) = (sk.to_bytes(), VerifyingKey::<P>::from_bytes(&vk_bytes));
        let signatures: Vec<_> = messages.iter().map(|m| sk.sign_deterministic(m, CONTEXT).unwrap()).collect();
        type Sig = <P as ParameterSet>::Signature;
        let mut sink = [0u8; core::mem::size_of::<Sig>()];

        let rc_sk = ml_dsa::SigningKey::<$rc>::from_seed(&seed.into());
        let rc_expanded = rc_sk.expanded_key();
        let rc_vk = rc_expanded.verifying_key();
        let rc_sk_bytes = rc_expanded.to_expanded();
        assert_eq!(rc_sk_bytes.as_slice(), sk_bytes.as_slice());
        assert_eq!(rc_vk.encode().as_slice(), vk_bytes.as_slice());
        let rc_signatures: Vec<_> =
            signatures.iter().map(|s| ml_dsa::Signature::<$rc>::decode(&(*s).into()).unwrap()).collect();
        assert_eq!(rc_expanded.sign_deterministic(&messages[0], CONTEXT).unwrap().encode().as_slice(), signatures[0]);

        let crux = libcrux_ml_dsa::$crux::generate_key_pair(seed);
        assert_eq!(crux.signing_key.as_ref(), &sk_bytes);
        assert_eq!(crux.verification_key.as_ref(), &vk_bytes);
        let crux_signatures: Vec<_> = signatures.iter().map(|s| libcrux_ml_dsa::MLDSASignature::new(*s)).collect();
        let crux_sig = libcrux_ml_dsa::$crux::sign(&crux.signing_key, &messages[0], CONTEXT, [0; 32]).unwrap();
        assert_eq!(crux_sig.as_ref(), &signatures[0]);

        let aws = PqdsaKeyPair::from_seed(aws_sign, &seed).unwrap();
        assert_eq!(aws.public_key().as_ref(), vk_bytes.as_slice());
        let aws_vk = UnparsedPublicKey::new(aws_verify, vk_bytes.as_slice());

        let (mut pk_out, mut sk_out) = (vk_bytes, sk_bytes);
        // SAFETY (all mldsa-native calls): every pointer is to a buffer of the size the parameter
        // set prescribes, valid for the duration of the call.
        unsafe { (native.keypair)(pk_out.as_mut_ptr(), sk_out.as_mut_ptr(), seed.as_ptr()) };
        assert!(pk_out == vk_bytes && sk_out == sk_bytes);
        let native_sign = |sig: &mut [u8], m: &[u8]| unsafe {
            (native.sign)(
                sig.as_mut_ptr(),
                m.as_ptr(),
                m.len(),
                PREFIX.as_ptr(),
                2,
                [0u8; 32].as_ptr(),
                sk_bytes.as_ptr(),
                0,
            )
        };
        let native_verify = |sig: &[u8], m: &[u8]| unsafe {
            (native.verify)(sig.as_ptr(), m.as_ptr(), m.len(), PREFIX.as_ptr(), 2, vk_bytes.as_ptr(), 0)
        };
        assert_eq!(native_sign(&mut sink, &messages[0]), 0);
        assert_eq!(sink, signatures[0]);

        let keygen = [
            time(200, |_| {
                let (sk, vk_bytes) = SigningKey::<P>::generate(black_box(&seed));
                black_box((sk.to_bytes(), vk_bytes));
            }),
            time(200, |_| unsafe {
                black_box((native.keypair)(pk_out.as_mut_ptr(), sk_out.as_mut_ptr(), black_box(&seed).as_ptr()));
            }),
            time(200, |_| {
                black_box(PqdsaKeyPair::from_seed(aws_sign, black_box(&seed)).unwrap());
            }),
            time(200, |_| {
                black_box(libcrux_ml_dsa::$crux::generate_key_pair(black_box(seed)));
            }),
            time(200, |_| {
                let sk = ml_dsa::SigningKey::<$rc>::from_seed(black_box(&seed.into()));
                black_box((sk.expanded_key().to_expanded(), sk.expanded_key().verifying_key().encode()));
            }),
        ];
        let native_sign_time = time(MESSAGES, |i| {
            black_box(native_sign(&mut sink, &messages[i]));
        });
        let crux_sign_time = time(MESSAGES, |i| {
            black_box(libcrux_ml_dsa::$crux::sign(&crux.signing_key, &messages[i], CONTEXT, [0; 32]).unwrap());
        });
        let sign_loaded = [
            time(MESSAGES, |i| {
                black_box(sk.sign_deterministic(&messages[i], CONTEXT).unwrap());
            }),
            native_sign_time,
            time(MESSAGES, |i| {
                black_box(aws.sign(&messages[i], &mut sink).unwrap());
            }),
            crux_sign_time,
            time(MESSAGES, |i| {
                black_box(rc_expanded.sign_deterministic(&messages[i], CONTEXT).unwrap());
            }),
        ];
        let sign_bytes = [
            time(MESSAGES, |i| {
                // Used where it was built: unwrapping the result itself would move the whole key.
                let sk = SigningKey::<P>::from_bytes(black_box(&sk_bytes));
                black_box(sk.as_ref().unwrap().sign_deterministic(&messages[i], CONTEXT).unwrap());
            }),
            native_sign_time,
            time(MESSAGES, |i| {
                let key = PqdsaKeyPair::from_raw_private_key(aws_sign, black_box(sk_bytes.as_slice())).unwrap();
                black_box(key.sign(&messages[i], &mut sink).unwrap());
            }),
            crux_sign_time,
            time(MESSAGES, |i| {
                let key = ml_dsa::ExpandedSigningKey::<$rc>::from_expanded(black_box(&rc_sk_bytes));
                black_box(key.sign_deterministic(&messages[i], CONTEXT).unwrap());
            }),
        ];
        let native_verify_time = time(MESSAGES, |i| {
            assert_eq!(native_verify(&signatures[i], &messages[i]), 0);
        });
        let crux_verify_time = time(MESSAGES, |i| {
            libcrux_ml_dsa::$crux::verify(&crux.verification_key, &messages[i], CONTEXT, &crux_signatures[i]).unwrap();
        });
        let aws_verify_time = time(MESSAGES, |i| {
            aws_vk.verify(&messages[i], &signatures[i]).unwrap();
        });
        let verify_loaded = [
            time(MESSAGES, |i| {
                vk.verify(&messages[i], CONTEXT, &signatures[i]).unwrap();
            }),
            native_verify_time,
            aws_verify_time,
            crux_verify_time,
            time(MESSAGES, |i| {
                assert!(rc_vk.verify_with_context(&messages[i], CONTEXT, &rc_signatures[i]));
            }),
        ];
        let verify_bytes = [
            time(MESSAGES, |i| {
                let vk = VerifyingKey::<P>::from_bytes(black_box(&vk_bytes));
                vk.verify(&messages[i], CONTEXT, &signatures[i]).unwrap();
            }),
            native_verify_time,
            aws_verify_time,
            crux_verify_time,
            time(MESSAGES, |i| {
                let vk = ml_dsa::VerifyingKey::<$rc>::decode(black_box(&vk_bytes.into()));
                let signature = ml_dsa::Signature::<$rc>::decode(&signatures[i].into()).unwrap();
                assert!(vk.verify_with_context(&messages[i], CONTEXT, &signature));
            }),
        ];
        Table {
            name: $name,
            rows: vec![
                ("keygen", keygen),
                ("sign, loaded key", sign_loaded),
                ("sign, key bytes", sign_bytes),
                ("verify, loaded key", verify_loaded),
                ("verify, key bytes", verify_bytes),
            ],
        }
    }};
}

fn main() {
    use aws_lc_rs::signature as aws;
    let tables = [
        bench_set!(
            "ML-DSA-44",
            solana_ml_dsa::MlDsa44,
            ml_dsa::MlDsa44,
            ml_dsa_44,
            &aws::ML_DSA_44_SIGNING,
            &aws::ML_DSA_44,
            native!(
                PQCP_MLDSA_NATIVE_MLDSA44_keypair_internal,
                PQCP_MLDSA_NATIVE_MLDSA44_signature_internal,
                PQCP_MLDSA_NATIVE_MLDSA44_verify_internal
            )
        ),
        bench_set!(
            "ML-DSA-65",
            solana_ml_dsa::MlDsa65,
            ml_dsa::MlDsa65,
            ml_dsa_65,
            &aws::ML_DSA_65_SIGNING,
            &aws::ML_DSA_65,
            native!(
                PQCP_MLDSA_NATIVE_MLDSA65_keypair_internal,
                PQCP_MLDSA_NATIVE_MLDSA65_signature_internal,
                PQCP_MLDSA_NATIVE_MLDSA65_verify_internal
            )
        ),
        bench_set!(
            "ML-DSA-87",
            solana_ml_dsa::MlDsa87,
            ml_dsa::MlDsa87,
            ml_dsa_87,
            &aws::ML_DSA_87_SIGNING,
            &aws::ML_DSA_87,
            native!(
                PQCP_MLDSA_NATIVE_MLDSA87_keypair_internal,
                PQCP_MLDSA_NATIVE_MLDSA87_signature_internal,
                PQCP_MLDSA_NATIVE_MLDSA87_verify_internal
            )
        ),
    ];
    tables.iter().for_each(Table::print);
}
