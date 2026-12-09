//! Signing latency versus thread count.
use solana_slh_dsa::*;
use std::time::Instant;

fn run<P: ParamSet>(label: &str, iters: usize) {
    let n = P::N;
    let (sk, _) = keygen_from_seeds::<P>(&vec![1; n], &vec![2; n], &vec![3; n]).unwrap();
    print!("{label:<12}");
    for threads in [1, 2, 4, 6, 8, 10, 12, 14, 16] {
        let mut v: Vec<f64> = (0..iters + 3)
            .map(|_| {
                let t = Instant::now();
                std::hint::black_box(sk.sign_with_randomness_mt(b"m", b"", None, threads).unwrap());
                t.elapsed().as_secs_f64() * 1e6
            })
            .skip(3)
            .collect();
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        print!(" {:>4}t:{:>8.0}", threads, v[v.len() / 2]);
    }
    println!(" µs");
}

fn main() {
    run::<Sha2_128f>("sha2-128f", 300);
    run::<Sha2_128s>("sha2-128s", 60);
    run::<Sha2_256f>("sha2-256f", 200);
    run::<Shake_128f>("shake-128f", 200);
    run::<Shake_256s>("shake-256s", 30);
}
