//! Single-thread keygen / sign / verify comparison of this crate against other SLH-DSA libraries.
//!
//! Usage: `cargo run --release -p solana-slh-dsa-bench -- [--libs ours,fips205,rustcrypto,pqclean]
//!         [--sets 128s,128f,...] [--hashes sha2,shake] [--ops keygen,sign,verify] [--secs 1.0]`

use std::hint::black_box;
use std::time::{Duration, Instant};

struct Case {
    lib: &'static str,
    set: String,
    keygen: Box<dyn FnMut()>,
    sign: Box<dyn FnMut()>,
    verify: Box<dyn FnMut()>,
}

const MSG: &[u8] = b"Solana SLH-DSA benchmark message, 48 bytes long!";

macro_rules! ours {
    ($cases:ident, $set:expr, $P:ty) => {{
        use solana_slh_dsa::*;
        let n = <$P>::N;
        let (s1, s2, s3) = (vec![1u8; n], vec![2u8; n], vec![3u8; n]);
        for (lib, threads) in [("ours", 1usize), ("ours-mt", 0usize)] {
            let (sk, vk) = keygen_from_seeds::<$P>(&s1, &s2, &s3).unwrap();
            let sig = sk.sign_with_randomness(MSG, b"", None).unwrap();
            assert!(vk.verify(MSG, b"", &sig));
            let (k1, k2, k3) = (s1.clone(), s2.clone(), s3.clone());
            $cases.push(Case {
                lib,
                set: $set.to_string(),
                keygen: Box::new(move || {
                    black_box(keygen_from_seeds_mt::<$P>(&k1, &k2, &k3, threads).unwrap());
                }),
                sign: Box::new(move || {
                    black_box(sk.sign_with_randomness_mt(black_box(MSG), b"", None, threads).unwrap());
                }),
                verify: Box::new(move || {
                    assert!(vk.verify(black_box(MSG), b"", black_box(&sig)));
                }),
            });
        }
    }};
}

macro_rules! fips205_case {
    ($cases:ident, $set:expr, $m:ident) => {{
        use fips205::traits::{Signer, Verifier};
        use fips205::$m;
        let (pk, sk) = $m::try_keygen().unwrap();
        let sig = sk.try_sign(MSG, b"", false).unwrap();
        assert!(pk.verify(MSG, &sig, b""));
        $cases.push(Case {
            lib: "fips205",
            set: $set.to_string(),
            keygen: Box::new(move || {
                black_box($m::try_keygen().unwrap());
            }),
            sign: Box::new(move || {
                black_box(sk.try_sign(black_box(MSG), b"", false).unwrap());
            }),
            verify: Box::new(move || {
                assert!(pk.verify(black_box(MSG), black_box(&sig), b""));
            }),
        });
    }};
}

macro_rules! rustcrypto {
    ($cases:ident, $set:expr, $P:ty) => {{
        use slh_dsa::signature::{Keypair, Signer, Verifier};
        let mut rng = rand::rng();
        let sk = slh_dsa::SigningKey::<$P>::new(&mut rng);
        let vk = sk.verifying_key();
        let sig = sk.sign(MSG);
        assert!(vk.verify(MSG, &sig).is_ok());
        $cases.push(Case {
            lib: "rustcrypto",
            set: $set.to_string(),
            keygen: Box::new(move || {
                black_box(slh_dsa::SigningKey::<$P>::new(&mut rand::rng()));
            }),
            sign: Box::new(move || {
                black_box(sk.sign(black_box(MSG)));
            }),
            verify: Box::new(move || {
                assert!(vk.verify(black_box(MSG), black_box(&sig)).is_ok());
            }),
        });
    }};
}

macro_rules! pqclean {
    ($cases:ident, $set:expr, $m:ident) => {{
        use pqcrypto_sphincsplus::$m::*;
        let (pk, sk) = keypair();
        let sig = detached_sign(MSG, &sk);
        assert!(verify_detached_signature(&sig, MSG, &pk).is_ok());
        $cases.push(Case {
            lib: "pqclean",
            set: $set.to_string(),
            keygen: Box::new(move || {
                black_box(keypair());
            }),
            sign: Box::new(move || {
                black_box(detached_sign(black_box(MSG), &sk));
            }),
            verify: Box::new(move || {
                assert!(verify_detached_signature(black_box(&sig), black_box(MSG), &pk).is_ok());
            }),
        });
    }};
}

fn time(f: &mut dyn FnMut(), secs: f64) -> (Duration, usize) {
    f(); // warm-up
    let mut samples = Vec::new();
    let start = Instant::now();
    while (start.elapsed().as_secs_f64() < secs || samples.len() < 5) && samples.len() < 100_000 {
        let t = Instant::now();
        f();
        samples.push(t.elapsed());
    }
    samples.sort();
    (samples[samples.len() / 2], samples.len())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let opt = |name: &str, default: &str| -> Vec<String> {
        let v = args.iter().position(|a| a == name).map_or(default.to_string(), |i| args[i + 1].clone());
        v.split(',').map(str::to_string).collect()
    };
    let libs = opt("--libs", "ours,ours-mt,fips205,rustcrypto,pqclean");
    let sets = opt("--sets", "128s,128f,192s,192f,256s,256f");
    let hashes = opt("--hashes", "sha2,shake");
    let ops = opt("--ops", "keygen,sign,verify");
    let secs: f64 = opt("--secs", "1.0")[0].parse().unwrap();

    let mut cases: Vec<Case> = Vec::new();
    all_cases(&mut cases);
    cases.retain(|c| {
        let (h, s) = c.set.split_once('-').unwrap();
        libs.iter().any(|l| l == c.lib) && sets.iter().any(|x| x == s) && hashes.iter().any(|x| x == h)
    });
    cases.sort_by(|a, b| a.set.cmp(&b.set));

    println!("{:<12} {:<10} {:>14} {:>14} {:>14}   (median µs/op)", "set", "lib", "keygen", "sign", "verify");
    let mut last = String::new();
    for c in cases.iter_mut() {
        if c.set != last {
            println!();
            last = c.set.clone();
        }
        let mut row = format!("{:<12} {:<10}", c.set, c.lib);
        for (op, f) in [("keygen", &mut c.keygen), ("sign", &mut c.sign), ("verify", &mut c.verify)] {
            if ops.iter().any(|o| o == op) {
                let (med, n) = time(f.as_mut(), secs);
                row += &format!(" {:>10.1} ({:>3})", med.as_secs_f64() * 1e6, n.min(999));
            } else {
                row += &format!(" {:>14}", "-");
            }
        }
        println!("{row}");
    }
}

fn all_cases(cases: &mut Vec<Case>) {
    {
        let label = "sha2-128s";
        ours!(cases, label, solana_slh_dsa::Sha2_128s);
        fips205_case!(cases, label, slh_dsa_sha2_128s);
        rustcrypto!(cases, label, slh_dsa::Sha2_128s);
        pqclean!(cases, label, sphincssha2128ssimple);
    }
    {
        let label = "sha2-128f";
        ours!(cases, label, solana_slh_dsa::Sha2_128f);
        fips205_case!(cases, label, slh_dsa_sha2_128f);
        rustcrypto!(cases, label, slh_dsa::Sha2_128f);
        pqclean!(cases, label, sphincssha2128fsimple);
    }
    {
        let label = "sha2-192s";
        ours!(cases, label, solana_slh_dsa::Sha2_192s);
        fips205_case!(cases, label, slh_dsa_sha2_192s);
        rustcrypto!(cases, label, slh_dsa::Sha2_192s);
        pqclean!(cases, label, sphincssha2192ssimple);
    }
    {
        let label = "sha2-192f";
        ours!(cases, label, solana_slh_dsa::Sha2_192f);
        fips205_case!(cases, label, slh_dsa_sha2_192f);
        rustcrypto!(cases, label, slh_dsa::Sha2_192f);
        pqclean!(cases, label, sphincssha2192fsimple);
    }
    {
        let label = "sha2-256s";
        ours!(cases, label, solana_slh_dsa::Sha2_256s);
        fips205_case!(cases, label, slh_dsa_sha2_256s);
        rustcrypto!(cases, label, slh_dsa::Sha2_256s);
        pqclean!(cases, label, sphincssha2256ssimple);
    }
    {
        let label = "sha2-256f";
        ours!(cases, label, solana_slh_dsa::Sha2_256f);
        fips205_case!(cases, label, slh_dsa_sha2_256f);
        rustcrypto!(cases, label, slh_dsa::Sha2_256f);
        pqclean!(cases, label, sphincssha2256fsimple);
    }
    {
        let label = "shake-128s";
        ours!(cases, label, solana_slh_dsa::Shake_128s);
        fips205_case!(cases, label, slh_dsa_shake_128s);
        rustcrypto!(cases, label, slh_dsa::Shake128s);
        pqclean!(cases, label, sphincsshake128ssimple);
    }
    {
        let label = "shake-128f";
        ours!(cases, label, solana_slh_dsa::Shake_128f);
        fips205_case!(cases, label, slh_dsa_shake_128f);
        rustcrypto!(cases, label, slh_dsa::Shake128f);
        pqclean!(cases, label, sphincsshake128fsimple);
    }
    {
        let label = "shake-192s";
        ours!(cases, label, solana_slh_dsa::Shake_192s);
        fips205_case!(cases, label, slh_dsa_shake_192s);
        rustcrypto!(cases, label, slh_dsa::Shake192s);
        pqclean!(cases, label, sphincsshake192ssimple);
    }
    {
        let label = "shake-192f";
        ours!(cases, label, solana_slh_dsa::Shake_192f);
        fips205_case!(cases, label, slh_dsa_shake_192f);
        rustcrypto!(cases, label, slh_dsa::Shake192f);
        pqclean!(cases, label, sphincsshake192fsimple);
    }
    {
        let label = "shake-256s";
        ours!(cases, label, solana_slh_dsa::Shake_256s);
        fips205_case!(cases, label, slh_dsa_shake_256s);
        rustcrypto!(cases, label, slh_dsa::Shake256s);
        pqclean!(cases, label, sphincsshake256ssimple);
    }
    {
        let label = "shake-256f";
        ours!(cases, label, solana_slh_dsa::Shake_256f);
        fips205_case!(cases, label, slh_dsa_shake_256f);
        rustcrypto!(cases, label, slh_dsa::Shake256f);
        pqclean!(cases, label, sphincsshake256fsimple);
    }
}
