//! Benchmarks against the RustCrypto implementations: the `keccak` crate for the permutation and
//! the `sha3` and `shake` crates, which are built on it, for the hash functions.
//!
//! `cargo bench -p solana-keccak`, or with `--features portable` for the portable permutation.
//! Both sides detect the CPU at run time and use their widest backend.

use {
    criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput},
    hybrid_array::Array,
    keccak::{Backend, BackendClosure, Keccak},
    sha3::digest::Digest,
    shake::digest::{ExtendableOutput, Update, XofReader},
    solana_keccak::{permute, permute_batch, Sponge, SpongeBatch, State, RATE_SHAKE128},
    std::hint::black_box,
};

/// Runs `routine` on the states with the RustCrypto backend of this CPU: its parallel function on
/// as many whole groups as it takes, then one state at a time.
struct RustCrypto<'a, R>(&'a mut [State], R);

impl<R: FnMut(&mut dyn FnMut(&mut [State]))> BackendClosure for RustCrypto<'_, R> {
    fn call_once<B: Backend>(mut self) {
        let (single, parallel) = (B::get_f1600(), B::get_par_f1600());
        (self.1)(&mut |states| {
            let (groups, rest) = Array::slice_as_chunks_mut(states);
            groups.iter_mut().for_each(parallel);
            rest.iter_mut().for_each(single);
        });
        black_box(self.0);
    }
}

/// The permutation of `count` independent states, in time per state.
fn permutation(c: &mut Criterion) {
    let mut group = c.benchmark_group("permutation");
    for count in [1, 2, 3, 4, 8] {
        group.throughput(Throughput::Elements(count as u64));
        let mut states = [[7u64; 25]; 8];
        group.bench_function(BenchmarkId::new("solana-keccak", count), |b| {
            if count == 1 {
                b.iter(|| permute(black_box(&mut states[0])));
            } else {
                b.iter(|| permute_batch(black_box(&mut states[..count])));
            }
        });
        let mut states = [[7u64; 25]; 8];
        group.bench_function(BenchmarkId::new("RustCrypto", count), |b| {
            let mut scratch = [[0u64; 25]; 8];
            Keccak::new().with_backend(RustCrypto(&mut scratch, |run: &mut dyn FnMut(&mut [State])| {
                b.iter(|| run(black_box(&mut states[..count])));
            }));
        });
    }
    group.finish();
}

/// Hashing 1 KiB with SHA3-256, in bytes per second.
fn sha3_256(c: &mut Criterion) {
    let message = [0x5au8; 1024];
    let mut group = c.benchmark_group("sha3-256, 1 KiB");
    group.throughput(Throughput::Bytes(message.len() as u64));
    group.bench_function("solana-keccak", |b| {
        b.iter(|| {
            let mut digest = [0u8; 32];
            let mut sponge = Sponge::sha3(256);
            sponge.update(black_box(&message));
            sponge.finalize_into(&mut digest);
            digest
        });
    });
    group.bench_function("RustCrypto", |b| b.iter(|| sha3::Sha3_256::digest(black_box(&message))));
    group.finish();
}

/// Expanding short seeds with SHAKE128 into five blocks each, which is how ML-DSA samples its
/// matrix: one seed with a single sponge, and eight seeds at once with a batch of sponges. The
/// `shake` crate has no batched interface, so it expands the eight one after the other.
fn shake128(c: &mut Criterion) {
    const LEN: usize = 5 * RATE_SHAKE128;
    let seeds: [[u8; 34]; 8] = core::array::from_fn(|i| [i as u8; 34]);
    let mut out = [[0u8; LEN]; 8];
    let mut group = c.benchmark_group("shake128, 34 bytes in, 840 out");

    group.throughput(Throughput::Bytes(LEN as u64));
    group.bench_function(BenchmarkId::new("solana-keccak", 1), |b| {
        b.iter(|| {
            let mut sponge = Sponge::shake128();
            sponge.update(black_box(&seeds[0]));
            sponge.squeeze(&mut out[0]);
            black_box(&mut out);
        });
    });
    group.bench_function(BenchmarkId::new("RustCrypto", 1), |b| {
        b.iter(|| {
            let mut xof = shake::Shake128::default();
            xof.update(black_box(&seeds[0]));
            xof.finalize_xof().read(&mut out[0]);
            black_box(&mut out);
        });
    });

    group.throughput(Throughput::Bytes(8 * LEN as u64));
    group.bench_function(BenchmarkId::new("solana-keccak", 8), |b| {
        b.iter(|| {
            let mut sponges = SpongeBatch::<8>::shake128(&black_box(&seeds).each_ref().map(|s| &s[..]));
            for block in (0..LEN).step_by(RATE_SHAKE128) {
                sponges.squeeze_block_with(None, |i, bytes| out[i][block..][..RATE_SHAKE128].copy_from_slice(bytes));
            }
            black_box(&mut out);
        });
    });
    group.bench_function(BenchmarkId::new("RustCrypto", 8), |b| {
        b.iter(|| {
            for (seed, out) in black_box(&seeds).iter().zip(&mut out) {
                let mut xof = shake::Shake128::default();
                xof.update(seed);
                xof.finalize_xof().read(out);
            }
            black_box(&mut out);
        });
    });
    group.finish();
}

criterion_group!(benches, permutation, sha3_256, shake128);
criterion_main!(benches);
