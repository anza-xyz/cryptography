//! Success-probability model for choosing `K` (and checking tabulated parameters).
//!
//! An execution succeeds if, in some repetition, all `T` signers accept locally (probability
//! `(1/M)^T`) and the combined signature passes the ML-DSA bounds (probability `v`). This
//! module estimates `v` by Monte Carlo, modelling each accepted response as uniform in the
//! target ball, and mirrors the authors' parameter scripts (`params/evaluate_proba.sage`).

use rand_core::RngCore;
use solana_mldsa_ring::rounding::make_hint;
use solana_mldsa_ring::sample::sample_in_ball;
use solana_mldsa_ring::{N, Poly, Q};

use crate::hyperball::sample_ball;
use crate::params::ThresholdParams;

/// Estimate `v`: the probability that `T` accepted responses combine into a valid signature.
///
/// Checks `|z1|_inf < gamma1 - beta`, `|z2 - c*t0|_inf <= gamma2` and hint weight `<= omega`,
/// with `t0` uniform and `w` uniform (as in the authors' script).
pub fn global_pass_rate(params: &ThresholdParams, trials: usize, rng: &mut dyn RngCore) -> f64 {
    let mldsa = params.mldsa();
    let split = mldsa.l * N;
    let nu = f64::from(params.nu);
    let passed = (0..trials)
        .filter(|_| {
            let mut sum = vec![0f64; mldsa.rand_dim()];
            for _ in 0..params.t {
                for (acc, x) in sum
                    .iter_mut()
                    .zip(sample_ball(rng, mldsa.rand_dim(), params.r).iter())
                {
                    *acc += x;
                }
            }
            let z1_ok = sum[..split]
                .iter()
                .all(|x| (x * nu).abs() < f64::from(mldsa.gamma1 - mldsa.beta));
            if !z1_ok {
                return false;
            }
            let mut seed = [0u8; 32];
            rng.fill_bytes(&mut seed);
            let c = sample_in_ball(&seed, mldsa.tau);
            let mut hint_weight = 0;
            for row in sum[split..].as_chunks::<N>().0 {
                let t0 = Poly(std::array::from_fn(|_| {
                    (rng.next_u32() % 8192) as i32 - 4095
                }));
                let ct0 = t0.mul_ternary(&c);
                for (x, c0) in row.iter().zip(ct0.0) {
                    let delta = x.round() as i32 - c0;
                    if delta.abs() > mldsa.gamma2 {
                        return false;
                    }
                    let w = (rng.next_u32() % Q as u32) as i32;
                    hint_weight += usize::from(make_hint(delta, w, mldsa.gamma2));
                }
            }
            hint_weight <= mldsa.omega
        })
        .count();
    passed as f64 / trials as f64
}

/// Probability that one repetition yields a signature: all `T` accept locally and the global checks pass.
fn repetition_success(params: &ThresholdParams, global_pass: f64) -> f64 {
    (1.0 / params.rejection_constant()).powi(params.t as i32) * global_pass
}

/// Probability that one execution (`K` repetitions) yields a signature.
pub fn execution_success(params: &ThresholdParams, global_pass: f64) -> f64 {
    1.0 - (1.0 - repetition_success(params, global_pass)).powi(params.k_reps as i32)
}

/// Smallest `K` whose execution success reaches `target`, given the estimated `global_pass`.
pub fn min_repetitions(params: &ThresholdParams, global_pass: f64, target: f64) -> usize {
    let per_rep = repetition_success(params, global_pass);
    ((1.0 - target).ln() / (1.0 - per_rep).ln()).ceil() as usize
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;
    use solana_mldsa_ring::Level;

    #[test]
    fn larger_thresholds_pass_less_often() {
        let mut rng = ChaCha20Rng::seed_from_u64(3);
        let small = ThresholdParams::preset(Level::MlDsa44, 2, 2).unwrap();
        let large = ThresholdParams::preset(Level::MlDsa44, 4, 6).unwrap();
        let (a, b) = (
            global_pass_rate(&small, 300, &mut rng),
            global_pass_rate(&large, 300, &mut rng),
        );
        assert!(a > b && a > 0.7 && b < 0.6, "{a} {b}");
    }

    #[test]
    fn min_repetitions_inverts_execution_success() {
        let params = ThresholdParams::preset(Level::MlDsa44, 3, 5).unwrap();
        let k = min_repetitions(&params, 0.57, 0.5);
        let at = |k| {
            execution_success(
                &ThresholdParams {
                    k_reps: k,
                    ..params.clone()
                },
                0.57,
            )
        };
        assert!(at(k) >= 0.5 && at(k - 1) < 0.5);
    }
}
