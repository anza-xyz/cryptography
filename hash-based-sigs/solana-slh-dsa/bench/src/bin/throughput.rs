//! Apples-to-apples multi-core comparison: every library signs/verifies independent messages on
//! `T` threads (none of the other libraries can split a single signature across threads), and we
//! report total operations per second. "ours-1t" calls the single-thread API from every thread;
//! "ours-mt" instead runs one signature at a time on the shared pool (lower latency).

use std::hint::black_box;
use std::time::{Duration, Instant};

type Op = Box<dyn Fn(u32) + Sync>;

struct Lib {
    name: &'static str,
    sign: Op,
    verify: Op,
}

fn rate(op: &Op, threads: usize, secs: f64) -> f64 {
    let start = Instant::now();
    let stop = start + Duration::from_secs_f64(secs);
    let total: u64 = std::thread::scope(|s| {
        let hs: Vec<_> = (0..threads)
            .map(|t| {
                let op = &op;
                s.spawn(move || {
                    let (mut n, mut i) = (0u64, t as u32 * 1_000_003);
                    // At least two operations per thread so slow sets are not rounded to zero.
                    while n < 2 || Instant::now() < stop {
                        op(i);
                        i = i.wrapping_add(1);
                        n += 1;
                    }
                    n
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).sum()
    });
    total as f64 / start.elapsed().as_secs_f64()
}

fn msg(i: u32) -> [u8; 32] {
    let mut m = [0u8; 32];
    m[..4].copy_from_slice(&i.to_le_bytes());
    m
}

macro_rules! libs {
    ($v:ident, $ours:ty, $fips:ident, $rc:ty, $pq:ident) => {{
        {
            use solana_slh_dsa::*;
            let n = <$ours>::N;
            let (sk, vk) = keygen_from_seeds::<$ours>(&vec![1; n], &vec![2; n], &vec![3; n]).unwrap();
            let sig = sk.sign_with_randomness(&msg(0), b"", None).unwrap();
            let (sk2, vk2, sig2) = (sk.clone(), vk.clone(), sig.clone());
            $v.push(Lib {
                name: "ours-1t",
                sign: Box::new(move |i| {
                    black_box(sk.sign_with_randomness(&msg(i), b"", None).unwrap());
                }),
                verify: Box::new(move |i| {
                    black_box(vk.verify(&msg(0), b"", &sig));
                    let _ = i;
                }),
            });
            $v.push(Lib {
                name: "ours-mt",
                sign: Box::new(move |i| {
                    black_box(sk2.sign_with_randomness_mt(&msg(i), b"", None, 0).unwrap());
                }),
                verify: Box::new(move |_| {
                    black_box(vk2.verify(&msg(0), b"", &sig2));
                }),
            });
        }
        {
            use slh_dsa::signature::{Keypair, Signer, Verifier};
            let sk = slh_dsa::SigningKey::<$rc>::new(&mut rand::rng());
            let vk = sk.verifying_key();
            let sig = sk.sign(&msg(0));
            $v.push(Lib {
                name: "rustcrypto",
                sign: Box::new(move |i| {
                    black_box(sk.sign(&msg(i)));
                }),
                verify: Box::new(move |_| {
                    assert!(vk.verify(&msg(0), &sig).is_ok());
                }),
            });
        }
        {
            use fips205::traits::{Signer, Verifier};
            let (pk, sk) = fips205::$fips::try_keygen().unwrap();
            let sig = sk.try_sign(&msg(0), b"", false).unwrap();
            $v.push(Lib {
                name: "fips205",
                sign: Box::new(move |i| {
                    black_box(sk.try_sign(&msg(i), b"", false).unwrap());
                }),
                verify: Box::new(move |_| {
                    assert!(pk.verify(&msg(0), &sig, b""));
                }),
            });
        }
        {
            use pqcrypto_sphincsplus::$pq::*;
            let (pk, sk) = keypair();
            let sig = detached_sign(&msg(0), &sk);
            $v.push(Lib {
                name: "pqclean",
                sign: Box::new(move |i| {
                    black_box(detached_sign(&msg(i), &sk));
                }),
                verify: Box::new(move |_| {
                    assert!(verify_detached_signature(&sig, &msg(0), &pk).is_ok());
                }),
            });
        }
    }};
}

fn main() {
    let threads: usize = std::env::args().nth(1).map_or(16, |a| a.parse().unwrap());
    let secs = 3.0;
    println!("{threads} threads, total operations per second\n");
    println!("{:<12} {:<11} {:>12} {:>12}", "set", "lib", "sign/s", "verify/s");
    let sets: Vec<(&str, Vec<Lib>)> = vec![
        ("sha2-128f", {
            let mut v = Vec::new();
            libs!(v, solana_slh_dsa::Sha2_128f, slh_dsa_sha2_128f, slh_dsa::Sha2_128f, sphincssha2128fsimple);
            v
        }),
        ("sha2-128s", {
            let mut v = Vec::new();
            libs!(v, solana_slh_dsa::Sha2_128s, slh_dsa_sha2_128s, slh_dsa::Sha2_128s, sphincssha2128ssimple);
            v
        }),
        ("sha2-256s", {
            let mut v = Vec::new();
            libs!(v, solana_slh_dsa::Sha2_256s, slh_dsa_sha2_256s, slh_dsa::Sha2_256s, sphincssha2256ssimple);
            v
        }),
        ("shake-128f", {
            let mut v = Vec::new();
            libs!(v, solana_slh_dsa::Shake_128f, slh_dsa_shake_128f, slh_dsa::Shake128f, sphincsshake128fsimple);
            v
        }),
        ("shake-256s", {
            let mut v = Vec::new();
            libs!(v, solana_slh_dsa::Shake_256s, slh_dsa_shake_256s, slh_dsa::Shake256s, sphincsshake256ssimple);
            v
        }),
    ];
    for (set, libs) in &sets {
        for l in libs {
            // ours-mt is a latency-oriented mode: one signature at a time using all cores.
            let sign_threads = if l.name == "ours-mt" { 1 } else { threads };
            println!(
                "{:<12} {:<11} {:>12.0} {:>12.0}",
                set,
                l.name,
                rate(&l.sign, sign_threads, secs),
                rate(&l.verify, threads, secs)
            );
        }
        println!();
    }
}
