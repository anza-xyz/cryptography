//! Raw hash-kernel throughput (ns per compression / permutation).
use solana_slh_dsa::__bench::*;
use std::hint::black_box;
use std::time::Instant;

fn main() {
    let init = [0x6a09e667u32; 8];
    for &batch in &[1usize, 4, 16] {
        let blocks = vec![[0x5au8; 64]; batch];
        let mut out = vec![[0u32; 8]; batch];
        let iters = 2_000_000 / batch;
        let t = Instant::now();
        for _ in 0..iters {
            sha256_batch(black_box(&init), black_box(&blocks), &mut out);
            black_box(&out);
        }
        let ns = t.elapsed().as_secs_f64() * 1e9 / (iters * batch) as f64;
        println!("sha256 compress, batch {batch:>2}: {ns:6.2} ns/block");
    }
    for &batch in &[1usize, 2, 16] {
        let mut st = vec![[0x1234u64; 25]; batch];
        let iters = 1_000_000 / batch;
        let t = Instant::now();
        for _ in 0..iters {
            keccak_batch(black_box(&mut st));
        }
        let ns = t.elapsed().as_secs_f64() * 1e9 / (iters * batch) as f64;
        println!("keccak-f1600,    batch {batch:>2}: {ns:6.2} ns/perm");
    }
}
