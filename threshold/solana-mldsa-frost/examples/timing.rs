//! Timing smoke test (dudect style) for the code paths that touch secrets.
//!
//! Each operation is timed on two input classes, one fixed and one random, interleaved in random
//! order, and the classes are compared with Welch's t-test after cropping the slowest 10 percent.
//! `|t|` above about 10 on a quiet machine suggests a data-dependent timing difference. This is
//! statistical evidence, not a proof, and it only covers what the chosen classes exercise.
//!
//! Usage: `cargo run --release -p solana-mldsa-frost --example timing -- [samples]`

use std::hint::black_box;
use std::time::Instant;

use rand_chacha::ChaCha20Rng;
use rand_core::{Infallible, Rng, SeedableRng, TryRng};
use solana_mldsa_frost::ThresholdParams;
use solana_mldsa_frost::hyperball::sample_randomness;
use solana_mldsa_ring::sample::expand_a;
use solana_mldsa_ring::{Level, N, Poly, PolyVec};

/// Replays a prepared list of words, so every class pays the same cost for randomness.
struct Replay {
    words: Vec<u64>,
    at: usize,
}

impl Replay {
    fn new(words: Vec<u64>) -> Self {
        Self { words, at: 0 }
    }
}

impl TryRng for Replay {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(self.try_next_u64()? as u32)
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let w = self.words[self.at % self.words.len()];
        self.at += 1;
        Ok(w)
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
        for b in dest {
            *b = self.try_next_u64()? as u8;
        }
        Ok(())
    }
}

fn welch_t(a: &[f64], b: &[f64]) -> f64 {
    let stat = |v: &[f64]| {
        let m = v.iter().sum::<f64>() / v.len() as f64;
        let var = v.iter().map(|x| (x - m).powi(2)).sum::<f64>() / (v.len() as f64 - 1.0);
        (m, var / v.len() as f64)
    };
    let ((ma, va), (mb, vb)) = (stat(a), stat(b));
    (ma - mb) / (va + vb).sqrt()
}

/// Time `op(class)` for class 0 and 1, interleaved pseudo-randomly, and report the t statistic.
fn measure(name: &str, samples: usize, mut op: impl FnMut(usize)) {
    let mut times: [Vec<f64>; 2] = [Vec::new(), Vec::new()];
    let mut coin = ChaCha20Rng::seed_from_u64(99);
    for _ in 0..samples {
        let class = (coin.next_u32() & 1) as usize;
        let start = Instant::now();
        op(class);
        times[class].push(start.elapsed().as_nanos() as f64);
    }
    for t in &mut times {
        t.sort_by(f64::total_cmp);
        t.truncate(t.len() * 9 / 10);
    }
    println!(
        "{name:<34} |t| = {:6.2}   (median {:.0} ns vs {:.0} ns)",
        welch_t(&times[0], &times[1]).abs(),
        times[0][times[0].len() / 2],
        times[1][times[1].len() / 2],
    );
}

/// Random small secret vector (coefficients in `[-2, 2]`).
fn random_secret(p: &solana_mldsa_ring::MlDsaParams, rng: &mut ChaCha20Rng) -> PolyVec {
    PolyVec(
        (0..p.l + p.k)
            .map(|_| Poly(std::array::from_fn(|_| (rng.next_u32() % 5) as i32 - 2)))
            .collect(),
    )
}

fn main() {
    let samples: usize = std::env::args()
        .nth(1)
        .map_or(20_000, |s| s.parse().expect("samples must be a number"));
    let tp = ThresholdParams::preset(Level::MlDsa44, 2, 3).unwrap();
    let p = tp.mldsa();
    let a = expand_a(&[1; 32], p.k, p.l);
    let mut rng = ChaCha20Rng::seed_from_u64(5);

    let zeros: Vec<PolyVec> = (0..64).map(|_| PolyVec::zero(p.l + p.k)).collect();
    let pool_a: Vec<PolyVec> = (0..64).map(|_| random_secret(&p, &mut rng)).collect();
    let pool_b: Vec<PolyVec> = (0..64).map(|_| random_secret(&p, &mut rng)).collect();
    let c = Poly(std::array::from_fn(|i| if i % 6 == 0 { 1 } else { 0 }));
    // Realistic classes: a pool of vectors whose coefficients are all +-2, versus random ones.
    let extreme: Vec<PolyVec> = (0..64)
        .map(|_| {
            PolyVec(
                (0..p.l + p.k)
                    .map(|_| {
                        Poly(std::array::from_fn(|_| {
                            if rng.next_u32() & 1 == 0 { 2 } else { -2 }
                        }))
                    })
                    .collect(),
            )
        })
        .collect();
    let mut tick = 0usize;
    measure("A*y + e: +-2 only vs random", samples, |class| {
        tick += 1;
        let v = if class == 0 {
            &extreme[tick % 64]
        } else {
            &pool_a[tick % 64]
        };
        black_box(a.mlwe(black_box(v)));
    });
    measure("c * s: +-2 only vs random", samples, |class| {
        tick += 1;
        let v = if class == 0 {
            &extreme[tick % 64]
        } else {
            &pool_a[tick % 64]
        };
        black_box(v.mul_ternary(black_box(&c)));
    });

    // The all-zero vector is a degenerate class that no real key has. Some CPUs (Apple M-series
    // among them) run all-zero operands measurably faster; that is a hardware effect, shown here
    // only so it is not mistaken for a leak of the library.
    // Class 0: a pool of all-zero vectors. Class 1: a pool of random vectors (pools of equal size, so
    // both classes see the same cache behaviour). The "control" rows
    // compare two pools of random vectors and show the noise level of this harness.

    measure("A*y + e: zero vs random", samples, |class| {
        tick += 1;
        let v = if class == 0 {
            &zeros[tick % 64]
        } else {
            &pool_a[tick % 64]
        };
        black_box(a.mlwe(black_box(v)));
    });
    measure("A*y + e: control (random/random)", samples, |class| {
        tick += 1;
        let v = if class == 0 {
            &pool_b[tick % 64]
        } else {
            &pool_a[tick % 64]
        };
        black_box(a.mlwe(black_box(v)));
    });
    measure("c * s: zero vs random", samples, |class| {
        tick += 1;
        let v = if class == 0 {
            &zeros[tick % 64]
        } else {
            &pool_a[tick % 64]
        };
        black_box(v.mul_ternary(black_box(&c)));
    });
    measure("c * s: control (random/random)", samples, |class| {
        tick += 1;
        let v = if class == 0 {
            &pool_b[tick % 64]
        } else {
            &pool_a[tick % 64]
        };
        black_box(v.mul_ternary(black_box(&c)));
    });

    // Hyperball sampling: the randomness itself is the secret. Class 0 replays extreme words.
    let words = 3 * p.rand_dim();
    let random_words =
        |rng: &mut ChaCha20Rng| (0..words).map(|_| rng.next_u64()).collect::<Vec<_>>();
    let mut source = ChaCha20Rng::seed_from_u64(6);
    let mut pools: Vec<Vec<u64>> = (0..16).map(|_| random_words(&mut source)).collect();
    let mut other: Vec<Vec<u64>> = (0..16).map(|_| random_words(&mut source)).collect();
    let samples_ball = samples / 10;
    for (label, extreme) in [("all zero words", 0u64), ("all one words", u64::MAX)] {
        let mut fixed = Replay::new(vec![extreme; words]);
        measure(
            &format!("hyperball: {label} vs random"),
            samples_ball,
            |class| {
                tick += 1;
                if class == 0 {
                    fixed.at = 0;
                    black_box(sample_randomness(&mut fixed, &tp));
                } else {
                    let mut r = Replay::new(std::mem::take(&mut pools[tick % 16]));
                    black_box(sample_randomness(&mut r, &tp));
                    pools[tick % 16] = r.words;
                }
            },
        );
    }
    measure(
        "hyperball: control (random/random)",
        samples_ball,
        |class| {
            tick += 1;
            let list = if class == 0 { &mut other } else { &mut pools };
            let mut r = Replay::new(std::mem::take(&mut list[tick % 16]));
            black_box(sample_randomness(&mut r, &tp));
            list[tick % 16] = r.words;
        },
    );
    let _ = N;
}
