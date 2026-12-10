//! Hyperball sampling and the per-party rejection test (`HRej`, Fig. 4 of the paper).
//!
//! Sampling touches secret randomness, so it avoids the system math library: the private `ctmath`
//! module supplies branch-free `ln`, `sqrt`, `sin`, `cos`, `exp` and rounding.
//! Floating point is used only to *sample* the ball. The accept/reject test is
//! evaluated in exact integer arithmetic on the (integer) response, against a
//! bound computed once from the parameters.

use rand_core::RngCore;
use solana_mldsa_ring::{N, Poly, PolyVec};
use zeroize::Zeroizing;

use crate::ctmath::{exp_small, ln_unit, round_to_i32, rsqrt, sin_cos_turns, sqrt};
use crate::params::ThresholdParams;

/// Uniform sample in `(0, 1]` with 53 bits of resolution.
fn unit_open_closed(rng: &mut dyn RngCore) -> f64 {
    ((rng.next_u64() >> 11) + 1) as f64 * (1.0 / (1u64 << 53) as f64)
}

/// Standard normal samples (Box-Muller), `len` of them.
fn gaussians(rng: &mut dyn RngCore, len: usize) -> Zeroizing<Vec<f64>> {
    let mut out = Zeroizing::new(Vec::with_capacity(len + 1));
    while out.len() < len {
        let (u1, u2) = (unit_open_closed(rng), unit_open_closed(rng));
        let rad = sqrt(-2.0 * ln_unit(u1));
        let (sin, cos) = sin_cos_turns(u2);
        out.push(rad * cos);
        out.push(rad * sin);
    }
    out.truncate(len);
    out
}

/// A point uniform in the `dim`-dimensional ball of the given radius.
/// The point is signing randomness, so it is wiped on drop.
pub fn sample_ball(rng: &mut dyn RngCore, dim: usize, radius: f64) -> Zeroizing<Vec<f64>> {
    let mut g = gaussians(rng, dim);
    let norm_sq = g.iter().map(|x| x * x).sum::<f64>();
    // radius * u^(1/dim) / norm, as exp(ln(u) / dim) * rsqrt(norm^2); `dim` is public.
    let radial = exp_small(ln_unit(unit_open_closed(rng)) * (1.0 / dim as f64));
    let scale = radius * radial * rsqrt(norm_sq);
    g.iter_mut().for_each(|x| *x *= scale);
    g
}

/// Sample one signing randomness `r_i = round((nu * x1, x2))` with `x` uniform in the ball of
/// radius `r'`, as a `(l + k)`-vector of integer polynomials (`chi_r` in the paper).
pub fn sample_randomness(rng: &mut dyn RngCore, params: &ThresholdParams) -> PolyVec {
    let mldsa = params.mldsa();
    let x = sample_ball(rng, mldsa.rand_dim(), params.r_prime);
    let mut polys = Vec::with_capacity(mldsa.l + mldsa.k);
    for (i, chunk) in x.as_chunks::<N>().0.iter().enumerate() {
        let scale = if i < mldsa.l {
            f64::from(params.nu)
        } else {
            1.0
        };
        polys.push(Poly(std::array::from_fn(|j| {
            round_to_i32(chunk[j] * scale)
        })));
    }
    PolyVec(polys)
}

/// The rejection test on a response `z = c*s + r_i` (`l + k` polynomials of integers):
/// accept iff `|| (z1 / nu, z2) ||_2 <= r`, evaluated as `|z1|^2 + nu^2 |z2|^2 <= floor(nu^2 r^2)`.
pub fn within_target_ball(z: &PolyVec, params: &ThresholdParams) -> bool {
    let l = params.mldsa().l;
    let nu2 = i128::from(params.nu) * i128::from(params.nu);
    let sq = |p: &Poly| {
        p.0.iter()
            .map(|&c| i128::from(c) * i128::from(c))
            .sum::<i128>()
    };
    let lhs: i128 =
        z.0.iter()
            .enumerate()
            .map(|(i, p)| if i < l { sq(p) } else { nu2 * sq(p) })
            .sum();
    // The left side is an integer, so comparing with the floor of the bound is exact.
    lhs <= (nu2 as f64 * params.r * params.r).floor() as i128
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;
    use solana_mldsa_ring::Level;

    #[test]
    fn ball_samples_stay_inside_and_fill_the_ball() {
        let mut rng = ChaCha20Rng::seed_from_u64(1);
        let dim = 64;
        let norms: Vec<f64> = (0..2000)
            .map(|_| {
                sample_ball(&mut rng, dim, 10.0)
                    .iter()
                    .map(|x| x * x)
                    .sum::<f64>()
                    .sqrt()
            })
            .collect();
        assert!(norms.iter().all(|&n| n <= 10.0 + 1e-9));
        // In dimension d the radius has CDF (x/R)^d, so the mean is R * d / (d + 1).
        let mean = norms.iter().sum::<f64>() / norms.len() as f64;
        assert!((mean - 10.0 * 64.0 / 65.0).abs() < 0.05, "mean {mean}");
    }

    #[test]
    fn randomness_has_expected_shape_and_scale() {
        let params = ThresholdParams::preset(Level::MlDsa44, 2, 2).unwrap();
        let mut rng = ChaCha20Rng::seed_from_u64(2);
        let r = sample_randomness(&mut rng, &params);
        let mldsa = params.mldsa();
        assert_eq!(r.len(), mldsa.l + mldsa.k);
        // The first l polynomials are stretched by nu; the rest are not.
        let rms = |polys: &[Poly]| {
            let s: f64 = polys
                .iter()
                .flat_map(|p| p.0.iter())
                .map(|&c| f64::from(c).powi(2))
                .sum();
            (s / (polys.len() * N) as f64).sqrt()
        };
        let ratio = rms(&r.0[..mldsa.l]) / rms(&r.0[mldsa.l..]);
        assert!((ratio - 3.0).abs() < 0.2, "ratio {ratio}");
    }

    #[test]
    fn rejection_test_is_a_weighted_norm() {
        let params = ThresholdParams::custom(Level::MlDsa44, (2, 2), 1, 3, 100.0, 120.0).unwrap();
        let mldsa = params.mldsa();
        let mut z = PolyVec::zero(mldsa.l + mldsa.k);
        z.0[0].0[0] = 300; // |z1/nu| = 100, exactly on the boundary
        assert!(within_target_ball(&z, &params));
        z.0[0].0[0] = 301;
        assert!(!within_target_ball(&z, &params));
        let mut z = PolyVec::zero(mldsa.l + mldsa.k);
        z.0[mldsa.l].0[0] = 100; // second part is not scaled
        assert!(within_target_ball(&z, &params));
        z.0[mldsa.l].0[0] = 101;
        assert!(!within_target_ball(&z, &params));
    }
}
