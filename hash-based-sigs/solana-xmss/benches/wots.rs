use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use solana_xmss::{ax::Sha256_192, encoding::TargetSum, wots::Wots};

const PARAMETER: [u8; 24] = [1; 24];
const SEED: [u8; 24] = [2; 24];
const MESSAGE: [u8; 40] = [3; 40];

fn bench<const W: usize, const T: usize, const V: usize>(c: &mut Criterion) {
    type Scheme<const W: usize, const T: usize, const V: usize> =
        Wots<Sha256_192, TargetSum<W, T>, 24, V, 16>;

    let mut group = c.benchmark_group(format!("solana_xmss_wots_w{W}_t{T}"));

    group.bench_function("public_key", |b| {
        b.iter(|| Scheme::<W, T, V>::public_key(black_box(&PARAMETER), black_box(&SEED), 0));
    });

    // The number of signing attempts varies a lot from message to message, so
    // every iteration signs a different one.
    let mut message = MESSAGE;
    let mut counter = 0u64;
    group.bench_function("sign", |b| {
        b.iter(|| {
            counter += 1;
            message[..8].copy_from_slice(&counter.to_be_bytes());
            Scheme::<W, T, V>::sign(
                black_box(&PARAMETER),
                black_box(&SEED),
                0,
                black_box(&message),
            )
        });
    });

    let signature = Scheme::<W, T, V>::sign(&PARAMETER, &SEED, 0, &MESSAGE).unwrap();
    group.bench_function("verify", |b| {
        b.iter(|| {
            Scheme::<W, T, V>::public_key_from_signature(
                black_box(&PARAMETER),
                0,
                black_box(&MESSAGE),
                black_box(&signature),
            )
        });
    });

    group.finish();
}

// The parameterizations of Table 13 of the Alpenglow paper.
fn bench_wots(c: &mut Criterion) {
    bench::<16, 360, 48>(c);
    bench::<16, 464, 48>(c);
    bench::<32, 604, 39>(c);
    bench::<32, 781, 39>(c);
    bench::<64, 1008, 32>(c);
    bench::<64, 1308, 32>(c);
    bench::<128, 1778, 28>(c);
    bench::<128, 2295, 28>(c);
    bench::<256, 3060, 24>(c);
    bench::<256, 3931, 24>(c);
}

criterion_group!(benches, bench_wots);
criterion_main!(benches);
