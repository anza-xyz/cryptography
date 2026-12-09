//! Batch verification throughput versus thread count.
use solana_slh_dsa::*;
use std::time::Instant;

fn run<P: ParamSet + Sync>(label: &str) {
    let n = P::N;
    let (sk, vk) = keygen_from_seeds::<P>(&vec![1; n], &vec![2; n], &vec![3; n]).unwrap();
    let msgs: Vec<Vec<u8>> = (0..512u32).map(|i| i.to_le_bytes().repeat(8)).collect();
    let sigs: Vec<Vec<u8>> = msgs.iter().map(|m| sk.sign_with_randomness_mt(m, b"", None, 0).unwrap()).collect();
    let reqs: Vec<VerifyRequest<P>> =
        msgs.iter().zip(&sigs).map(|(m, s)| VerifyRequest { key: &vk, msg: m, ctx: b"", sig: s }).collect();
    print!("{label:<12}");
    for threads in [1, 4, 8, 12, 16] {
        verify_batch(&reqs, threads);
        let t = Instant::now();
        let mut done = 0;
        while t.elapsed().as_secs_f64() < 0.5 {
            assert!(verify_batch(&reqs, threads).iter().all(|&b| b));
            done += reqs.len();
        }
        print!(" {:>2}t:{:>9.0}/s", threads, done as f64 / t.elapsed().as_secs_f64());
    }
    println!();
}

fn main() {
    run::<Sha2_128s>("sha2-128s");
    run::<Sha2_128f>("sha2-128f");
    run::<Sha2_256s>("sha2-256s");
    run::<Shake_128s>("shake-128s");
    run::<Shake_256f>("shake-256f");
}
