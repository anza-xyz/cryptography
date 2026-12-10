//! Threshold parameters: `(T, N)`, the number of parallel repetitions `K`, and the hyperball radii.

use solana_mldsa_ring::{Level, MlDsaParams};
use solana_tsig_core::{Error, Result};

use crate::presets;

/// Largest supported number of parties (shares are tracked as `u32` bitmasks of parties).
pub const MAX_PARTIES: usize = 16;

/// Largest number of parallel repetitions `K` accepted.
pub const MAX_REPETITIONS: usize = 4096;

/// Upper bound on `nu * r'` (the largest possible response coefficient is at most `nu * r'`).
const MAX_RESPONSE_NORM: i32 = 1 << 23;

/// Check `2 <= T <= N <= MAX_PARTIES`.
pub(crate) fn check_threshold(t: usize, n: usize) -> Result<()> {
    if t < 2 || t > n || n > MAX_PARTIES {
        return Err(Error::InvalidParameters("need 2 <= T <= N <= MAX_PARTIES"));
    }
    Ok(())
}

/// Group-wide configuration of the threshold scheme.
///
/// `r` and `r_prime` are the target and randomness hyperball radii and `nu`
/// the expansion factor of the first `l` coordinates (Table 2 of the paper).
/// `k_reps` parallel repetitions are run per signing execution.
#[derive(Clone, Debug, PartialEq)]
pub struct ThresholdParams {
    /// Underlying ML-DSA parameter set.
    pub level: Level,
    /// Number of signers required.
    pub t: usize,
    /// Number of key holders.
    pub n: usize,
    /// Parallel repetitions `K` per signing execution.
    pub k_reps: usize,
    /// Expansion factor of the `s1` coordinates in the hyperball norm.
    pub nu: u32,
    /// Radius of the target hyperball.
    pub r: f64,
    /// Radius of the randomness hyperball (`r_prime > r`).
    pub r_prime: f64,
}

impl ThresholdParams {
    /// Parameters tabulated in Appendix A of the paper (`N <= 6`), unchanged; see [`crate::model`] for their actual success rate.
    pub fn preset(level: Level, t: usize, n: usize) -> Result<Self> {
        presets::lookup(level, t, n).ok_or(Error::InvalidParameters(
            "no tabulated parameters for this (level, T, N)",
        ))
    }

    /// Fully custom parameters, for other `(T, N)` or for experiments.
    pub fn custom(
        level: Level,
        (t, n): (usize, usize),
        k_reps: usize,
        nu: u32,
        r: f64,
        r_prime: f64,
    ) -> Result<Self> {
        let p = Self {
            level,
            t,
            n,
            k_reps,
            nu,
            r,
            r_prime,
        };
        p.validate()?;
        Ok(p)
    }

    /// Check that the parameters are internally consistent and within supported limits.
    pub fn validate(&self) -> Result<()> {
        check_threshold(self.t, self.n)?;
        if self.k_reps == 0 || self.k_reps > MAX_REPETITIONS || self.nu == 0 {
            return Err(Error::InvalidParameters(
                "need 0 < K <= MAX_REPETITIONS and nu > 0",
            ));
        }
        if !(self.r.is_finite()
            && self.r > 0.0
            && self.r_prime.is_finite()
            && self.r_prime > self.r)
        {
            return Err(Error::InvalidParameters("need 0 < r < r'"));
        }
        // Responses must stay below 2^23 so that sums and 24-bit encodings cannot overflow.
        if f64::from(self.nu) * self.r_prime >= f64::from(MAX_RESPONSE_NORM) {
            return Err(Error::InvalidParameters("nu * r' is too large"));
        }
        Ok(())
    }

    /// The underlying ML-DSA parameter set.
    pub fn mldsa(&self) -> MlDsaParams {
        MlDsaParams::new(self.level)
    }

    /// Largest absolute coefficient a signer can legitimately put in a response `z^(1)`:
    /// the accepted `z` satisfies `||z1||_2 <= nu * r`.
    pub(crate) fn response_bound(&self) -> i32 {
        (f64::from(self.nu) * self.r).ceil() as i32
    }

    /// Rejection constant `M = (r'/r)^{n(k+l)}` of one party's rejection sampling.
    pub fn rejection_constant(&self) -> f64 {
        (self.r_prime / self.r).powf(self.mldsa().rand_dim() as f64)
    }
}
