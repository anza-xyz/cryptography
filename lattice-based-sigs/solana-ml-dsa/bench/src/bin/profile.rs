//! Runs one operation in a loop for a few seconds, for use under a sampling profiler:
//! `cargo run --release --bin profile -- 44 sign & sample profile 3`.
//!
//! Arguments: the parameter set (44, 65 or 87) and the operation (keygen, keygen-encoded, sign, verify,
//! load-signing-key, load-verifying-key, sign-from-bytes or verify-from-bytes).

use {
    solana_ml_dsa::{MlDsa44, MlDsa65, MlDsa87, ParameterSet, SigningKey, VerifyingKey},
    std::{
        hint::black_box,
        time::{Duration, Instant},
    },
};

fn run<P: ParameterSet>(operation: &str) {
    let (sk, vk_bytes) = SigningKey::<P>::generate(&[0x5a; 32]);
    let (sk_bytes, vk) = (sk.to_bytes(), VerifyingKey::<P>::from_bytes(&vk_bytes));
    let signature = sk.sign_deterministic(b"message", b"").unwrap();
    let started = Instant::now();
    let mut count = 0u32;
    while started.elapsed() < Duration::from_secs(6) {
        match operation {
            "keygen-encoded" => drop(black_box(SigningKey::<P>::generate_encoded(black_box(&[0x5a; 32])))),
            "keygen" => drop(black_box(SigningKey::<P>::generate(black_box(&[0x5a; 32])))),
            "sign" => drop(black_box(sk.sign_deterministic(&count.to_le_bytes(), b"").unwrap())),
            "verify" => vk.verify(b"message", b"", black_box(&signature)).unwrap(),
            "load-signing-key" => drop(black_box(SigningKey::<P>::from_bytes(black_box(&sk_bytes)).unwrap())),
            "load-verifying-key" => drop(black_box(VerifyingKey::<P>::from_bytes(black_box(&vk_bytes)))),
            "sign-from-bytes" => {
                let sk = SigningKey::<P>::from_bytes(black_box(&sk_bytes));
                black_box(sk.as_ref().unwrap().sign_deterministic(&count.to_le_bytes(), b"").unwrap());
            }
            "verify-from-bytes" => {
                let vk = VerifyingKey::<P>::from_bytes(black_box(&vk_bytes));
                vk.verify(b"message", b"", black_box(&signature)).unwrap();
            }
            other => panic!("unknown operation {other}"),
        }
        count += 1;
    }
    println!("{count} x {operation}, {:.2} µs each", started.elapsed().as_micros() as f64 / count as f64);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let operation = args.get(2).map_or("sign", String::as_str);
    match args.get(1).map(String::as_str) {
        Some("65") => run::<MlDsa65>(operation),
        Some("87") => run::<MlDsa87>(operation),
        _ => run::<MlDsa44>(operation),
    }
}
