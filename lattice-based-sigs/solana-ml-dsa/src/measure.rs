//! Measurements that are not correctness tests, so they are `#[ignore]`d:
//!
//! * `micro`: timings of the building blocks, including the multiplication variants that were
//!   compared when choosing one (`cargo test --release -- --ignored --nocapture micro`);
//! * `dudect`: a statistical check that the secret-dependent building blocks and signing as a
//!   whole take the same time for a fixed input as for random ones
//!   (`cargo test --release -- --ignored --nocapture dudect`). This is the test that showed the
//!   need for [`crate::dit`]: without it, the key decoding lines fail on Apple silicon.

extern crate std;

use {
    crate::{
        encode, ntt,
        ntt::tests::random_poly,
        poly::{self, Poly, PolyArray},
        sample, MlDsa44, ParameterSet, SigningKey,
    },
    std::{hint::black_box, println, time::Instant, vec::Vec},
};

type P = MlDsa44;

fn time(name: &str, mut f: impl FnMut()) {
    let mut best = f64::INFINITY;
    for _ in 0..20 {
        let t = Instant::now();
        for _ in 0..200 {
            f();
        }
        best = best.min(t.elapsed().as_nanos() as f64 / 200.0);
    }
    println!("{name:>28}: {best:9.1} ns");
}

#[test]
#[ignore = "prints timings"]
fn micro() {
    let mut matrix = <P as ParameterSet>::Matrix::zeroed();
    time("expand_a 44 (16 polys)", || sample::expand_a::<P>(matrix.as_mut(), &[1; 32], None));
    let matrix = matrix.as_ref();
    let mut y = <P as ParameterSet>::VecL::zeroed();
    let mut mask_bytes = sample::MaskBytes::new();
    time("expand_mask 44 (4 polys)", || sample::expand_mask::<P>(y.as_mut(), &mut mask_bytes, &[1; 64], 0));
    time("expand_s 44 (4 polys)", || sample::expand_s::<P>(y.as_mut(), &[1; 64], 0));

    // Each transform is fed reduced input so that its bounds hold on every repetition.
    let mut a = matrix[0];
    let mut transform = |name: &str, f: fn(&mut Poly)| {
        time(name, || {
            poly::reduce(&mut a);
            f(black_box(&mut a))
        })
    };
    transform("reduce (included below)", |_| ());
    transform("ntt", ntt::forward);
    transform("inverse ntt", ntt::inverse_to_montgomery);
    transform("ntt, portable Plantard", ntt::portable::forward);
    transform("ntt, portable Montgomery", ntt::portable::forward_montgomery);
    #[cfg(all(target_arch = "aarch64", not(feature = "portable")))]
    transform("ntt, NEON Montgomery", crate::aarch64::tests::forward_montgomery);
    #[cfg(all(target_arch = "x86_64", not(feature = "portable")))]
    if crate::x86::avx2_available() {
        transform("ntt, AVX2", crate::x86::tests::avx2_forward);
        transform("inverse ntt, AVX2", crate::x86::tests::avx2_inverse);
    }

    let mut out = Poly::ZERO;
    time("dot, 1 term", || ntt::dot(black_box(&mut out), &matrix[..1], &matrix[4..5]));
    time("dot, 4 terms", || ntt::dot(black_box(&mut out), &matrix[..4], &matrix[4..8]));
    #[cfg(all(target_arch = "x86_64", not(feature = "portable")))]
    if crate::x86::avx2_available() {
        time("dot, 4 terms, AVX2", || crate::x86::tests::avx2_dot(black_box(&mut out), &matrix[..4], &matrix[4..8]));
    }
    let mut low = Poly::ZERO;
    time("decompose", || {
        let mut b = a;
        poly::decompose(&mut b, &mut low, P::GAMMA2)
    });
    let hint: [u8; 20] = core::array::from_fn(|i| 12 * i as u8);
    time("use_hint", || {
        let mut b = a;
        poly::use_hint(black_box(&mut b), black_box(&hint), P::GAMMA2)
    });
    time("exceeds", || {
        black_box(poly::exceeds(black_box(&a), 1000));
    });
    let mut buf = [0u8; 576];
    time("pack_z", || encode::pack_z::<P>(&mut buf, black_box(&low)));
    time("unpack_z", || encode::unpack_z::<P>(&mut low, black_box(&buf)));
    time("pack_w1", || encode::pack_w1::<P>(&mut buf[..192], black_box(&low)));
    time("unpack_t1", || encode::unpack_t1(&mut low, black_box(&buf[..320])));
    time("sample_in_ball", || sample::sample_in_ball::<P>(&mut low, &[3; 32]));
    let mut offsets = [0; 64];
    time("sample_in_ball_offsets", || sample::sample_in_ball_offsets::<P>(&mut offsets, &[3; 32]));
    let mut table = crate::sparse::Table::default();
    time("secret table", || table.set::<P>(black_box(&low)));
    time("challenge product", || crate::sparse::mul::<P>(&mut out, black_box(&table), black_box(&offsets[..P::TAU])));
    let mut states = [[7u64; 25]; 2];
    time("keccak, 1 state", || solana_keccak::permute(black_box(&mut states[0])));
    time("keccak, 2 states", || solana_keccak::permute_batch(black_box(&mut states)));
}

/// A xorshift generator: the measurements only need arbitrary inputs.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn bytes<const LEN: usize>(&mut self) -> [u8; LEN] {
        core::array::from_fn(|_| self.next() as u8)
    }
}

/// Welch's t statistic of two samples.
fn welch(a: &[f64], b: &[f64]) -> f64 {
    let stats = |x: &[f64]| {
        let mean = x.iter().sum::<f64>() / x.len() as f64;
        let variance = x.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / (x.len() - 1) as f64;
        (mean, variance / x.len() as f64)
    };
    let ((mean_a, error_a), (mean_b, error_b)) = (stats(a), stats(b));
    (mean_a - mean_b) / (error_a + error_b).sqrt()
}

/// Times `run` on inputs made by `input(class, rng)`, with the two classes interleaved at
/// random, and returns the t statistic of the difference between the classes. Following dudect
/// (Reparaz, Balasch, Verbauwhede 2017), measurements above the pooled 90th percentile are
/// dropped: they are interrupts and the like.
fn dudect<I>(samples: usize, mut input: impl FnMut(bool, &mut Rng) -> I, mut run: impl FnMut(&mut I)) -> f64 {
    let mut rng = Rng(0x243f_6a88_85a3_08d3);
    let mut times: [Vec<f64>; 2] = [Vec::new(), Vec::new()];
    // Inputs are prepared a chunk at a time and timed afterwards, so that what runs just before a
    // timed region is the previous measurement, not the preparation of this one's input.
    const CHUNK: usize = 64;
    for _ in 0..samples.div_ceil(CHUNK) {
        let mut chunk: Vec<(bool, I)> = (0..CHUNK)
            .map(|_| {
                let class = rng.next() >> 63 == 1;
                (class, input(class, &mut rng))
            })
            .collect();
        for (class, x) in &mut chunk {
            let started = Instant::now();
            run(black_box(x));
            times[usize::from(*class)].push(started.elapsed().as_nanos() as f64);
        }
    }
    let mut pooled: Vec<f64> = times.iter().flatten().copied().collect();
    pooled.sort_by(f64::total_cmp);
    let cutoff = pooled[pooled.len() * 9 / 10];
    let [fixed, random] = times.map(|t| t.into_iter().filter(|&v| v <= cutoff).collect::<Vec<_>>());
    welch(&fixed, &random)
}

/// Polynomials timed per measurement, so that one measurement is well above the clock resolution.
const BATCH: usize = 32;

/// A batch of polynomials: all the same fixed one for the fixed class, random ones otherwise.
fn polys(fixed: Poly, bound: i32) -> impl FnMut(bool, &mut Rng) -> [Poly; BATCH] {
    move |random, rng| core::array::from_fn(|_| if random { random_poly(rng.next(), bound) } else { fixed })
}

#[test]
#[ignore = "statistical and slow; meaningful on a quiet machine only"]
fn dudect_building_blocks() {
    use crate::field::Q;
    const SAMPLES: usize = 60_000;
    /// |t| above this is evidence of a timing difference. dudect itself uses 4.5 for a single
    /// test; the margin covers the twelve tests run here and an ordinary desktop's noise.
    const THRESHOLD: f64 = 10.0;

    // The building blocks run in data-independent timing mode, as they do inside the library.
    let _dit = crate::dit::Guard::new();
    let mut results: Vec<(&str, f64)> = Vec::new();
    let mut check = |name: &'static str, t: f64| {
        println!("{name:>36}: t = {t:7.2}");
        results.push((name, t));
    };
    let each = |f: fn(&mut Poly)| move |batch: &mut [Poly; BATCH]| batch.iter_mut().for_each(f);

    let extreme = Poly([Q - 1; 256]);
    check("ntt, zero vs random", dudect(SAMPLES, polys(Poly::ZERO, Q - 1), each(ntt::forward)));
    check("ntt, extreme vs random", dudect(SAMPLES, polys(extreme, Q - 1), each(ntt::forward)));
    check("inverse ntt, zero vs random", dudect(SAMPLES, polys(Poly::ZERO, Q - 1), each(ntt::inverse_to_montgomery)));
    check("inverse ntt, extreme vs random", dudect(SAMPLES, polys(extreme, Q - 1), each(ntt::inverse_to_montgomery)));
    check(
        "dot, zero vs random",
        dudect(SAMPLES, polys(Poly::ZERO, Q - 1), |batch| {
            let mut out = Poly::ZERO;
            for pair in batch.chunks_exact(2) {
                ntt::dot(black_box(&mut out), &pair[..1], &pair[1..]);
            }
        }),
    );
    check(
        "challenge product, zero vs random",
        dudect(SAMPLES, polys(Poly::ZERO, P::ETA), |batch| {
            let mut offsets = [0; 64];
            sample::sample_in_ball_offsets::<P>(&mut offsets, &[5; 32]);
            let (mut table, mut out) = (crate::sparse::Table::default(), Poly::ZERO);
            for secret in batch.iter() {
                table.set::<P>(secret);
                crate::sparse::mul::<P>(black_box(&mut out), &table, &offsets[..P::TAU]);
            }
        }),
    );
    check(
        "reduce + norm check, zero vs random",
        dudect(SAMPLES, polys(Poly::ZERO, 2 * Q), |batch| {
            for p in batch {
                poly::reduce(p);
                black_box(poly::exceeds(p, P::GAMMA1 - P::BETA));
            }
        }),
    );
    check(
        "decompose, zero vs random",
        dudect(SAMPLES, polys(Poly::ZERO, Q - 1), |batch| {
            let mut low = Poly::ZERO;
            for p in batch {
                poly::freeze_all(p);
                poly::decompose(p, black_box(&mut low), P::GAMMA2);
            }
        }),
    );
    check(
        "make_hint, zero vs random",
        dudect(SAMPLES, polys(Poly::ZERO, P::GAMMA2 + 5), |batch| {
            let high = Poly([1; 256]);
            for p in batch {
                black_box(poly::make_hint(p, &high, P::GAMMA2));
            }
        }),
    );
    let key_bytes = |random: bool, rng: &mut Rng| if random { rng.bytes::<{ 32 * 13 }>() } else { [0; 32 * 13] };
    check(
        "unpack_eta, zero vs random",
        dudect(SAMPLES, key_bytes, |bytes| {
            let mut p = Poly::ZERO;
            for _ in 0..BATCH {
                black_box(encode::unpack_eta::<P>(black_box(&mut p), black_box(&bytes[..96])));
            }
        }),
    );
    check(
        "unpack_t0, zero vs random",
        dudect(SAMPLES, key_bytes, |bytes| {
            let mut p = Poly::ZERO;
            for _ in 0..BATCH {
                encode::unpack_t0(black_box(&mut p), black_box(&bytes[..]));
            }
        }),
    );
    check(
        "expand_mask, zero vs random seed",
        dudect(
            SAMPLES / 4,
            |random, rng| if random { rng.bytes::<64>() } else { [0; 64] },
            |seed| {
                let mut y = <P as ParameterSet>::VecL::zeroed();
                let mut mask_bytes = sample::MaskBytes::new();
                sample::expand_mask::<P>(black_box(y.as_mut()), &mut mask_bytes, seed, 0);
            },
        ),
    );
    // A positive control: the same harness must flag code that does leak.
    let control = dudect(SAMPLES, polys(Poly::ZERO, Q - 1), |batch| {
        for p in batch {
            black_box(p.0.iter().position(|&x| x > 1000));
        }
    });
    println!("{:>36}: t = {control:7.2}", "control: early-exit scan");
    assert!(control.abs() > 5.0 * THRESHOLD, "the harness missed a deliberate leak (t = {control:.1})");
    for (name, t) in results {
        assert!(t.abs() < THRESHOLD, "{name}: t = {t:.1}");
    }
}

/// Signing with one fixed key against signing with random keys, on random messages. The number
/// of attempts varies from call to call but has the same distribution for every key, so the mean
/// signing time must not depend on the class.
#[test]
#[ignore = "statistical and slow; meaningful on a quiet machine only"]
fn dudect_sign() {
    let mut rng = Rng(0x1319_8a2e_0370_7344);
    let keys: Vec<SigningKey<P>> = (0..64).map(|_| SigningKey::generate(&rng.bytes()).0).collect();
    let t = dudect(
        200_000,
        |random, rng| (if random { rng.next() as usize % keys.len() } else { 0 }, rng.bytes::<32>()),
        |(key, message)| {
            black_box(keys[*key].sign_internal(message, &[0; 32]));
        },
    );
    println!("sign, fixed key vs random keys: t = {t:.2}");
    assert!(t.abs() < 10.0, "t = {t:.1}");
}
