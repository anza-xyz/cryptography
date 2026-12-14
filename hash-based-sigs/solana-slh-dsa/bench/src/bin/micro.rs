//! Raw hash-kernel throughput (ns per compression / permutation).
use solana_slh_dsa::__bench::*;
use std::hint::black_box;
use std::time::Instant;

fn main() {
    println!("backends: {}", backends());
    let init = [0x6a09e667u32; 8];
    for &batch in &[1usize, 4, 8, 15, 16] {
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
    let init512 = [0x6a09e667f3bcc908u64; 8];
    for &batch in &[1usize, 4, 8, 16] {
        let blocks = vec![[0x5au8; 128]; batch];
        let mut out = vec![[0u64; 8]; batch];
        let iters = 1_000_000 / batch;
        let t = Instant::now();
        for _ in 0..iters {
            sha512_batch(black_box(&init512), black_box(&blocks), &mut out);
            black_box(&out);
        }
        let ns = t.elapsed().as_secs_f64() * 1e9 / (iters * batch) as f64;
        println!("sha512 compress, batch {batch:>2}: {ns:6.2} ns/block");
    }
    for &batch in &[1usize, 2, 4, 8, 16] {
        let mut st = vec![[0x1234u64; 25]; batch];
        let iters = 1_000_000 / batch;
        let t = Instant::now();
        for _ in 0..iters {
            keccak_batch(black_box(&mut st));
        }
        let ns = t.elapsed().as_secs_f64() * 1e9 / (iters * batch) as f64;
        println!("keccak-f1600,    batch {batch:>2}: {ns:6.2} ns/perm");
    }
    macro_rules! tweak {
        ($name:expr, $f:ident, $n:expr, $shake:expr) => {{
            let iters = 200_000;
            let t = Instant::now();
            black_box($f::<$n>(black_box($shake), iters));
            let ns = t.elapsed().as_secs_f64() * 1e9 / (iters * 16) as f64;
            println!("{:<22} {ns:6.2} ns/call", $name);
        }};
    }
    tweak!("sha2 F  n=16", f16, 16, false);
    tweak!("sha2 F  n=32", f16, 32, false);
    tweak!("sha2 H  n=16", h16, 16, false);
    tweak!("sha2 H  n=32", h16, 32, false);
    tweak!("shake F n=16", f16, 16, true);
    tweak!("shake F n=32", f16, 32, true);
    tweak!("shake H n=32", h16, 32, true);
}
