//! Measure the per-execution success rate and signing time of a tabulated parameter set.
//!
//! Usage: `cargo run --release -p solana-mldsa-frost --example rate -- <44|65|87> <T> <N> [runs]`

use std::time::Instant;

use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use solana_mldsa_frost::{KeyShare, Message, MlDsaFrost, ThresholdParams, dealer_keygen};
use solana_mldsa_ring::Level;
use solana_tsig_core::{PartyId, run_local};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let level = match args.first().map(String::as_str) {
        Some("44") => Level::MlDsa44,
        Some("65") => Level::MlDsa65,
        Some("87") => Level::MlDsa87,
        _ => panic!("usage: rate <44|65|87> <T> <N> [runs]"),
    };
    let t: usize = args[1].parse().expect("T");
    let n: usize = args[2].parse().expect("N");
    let runs: usize = args.get(3).map_or(100, |s| s.parse().expect("runs"));

    let mut rng = ChaCha20Rng::seed_from_u64(1);
    let tp = ThresholdParams::preset(level, t, n).expect("no preset");
    let (pk, shares) = dealer_keygen(&tp, &mut rng).expect("keygen");
    let signers: Vec<(PartyId, &KeyShare)> =
        (0..t).map(|i| (PartyId(i as u16), &shares[i])).collect();

    let start = Instant::now();
    let ok = (0..runs)
        .filter(|_| {
            run_local::<MlDsaFrost>(&tp, &pk, &signers, &Message::new(&b"rate"[..]), &mut rng)
                .is_ok()
        })
        .count();
    let per_run = start.elapsed() / runs as u32;
    println!(
        "{level:?} ({t},{n}) K={}: {ok}/{runs} executions succeeded, {per_run:?} per execution (all parties, one thread)",
        tp.k_reps
    );
}
