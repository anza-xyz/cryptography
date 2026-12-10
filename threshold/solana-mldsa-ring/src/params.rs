//! ML-DSA parameter sets (FIPS 204, Table 1).

/// Polynomial degree.
pub const N: usize = 256;
/// Prime modulus.
pub const Q: i32 = 8_380_417;
/// Number of low bits dropped from `t`.
pub const D: u32 = 13;

/// The three standardized security levels.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Level {
    /// ML-DSA-44 (NIST category 2).
    MlDsa44,
    /// ML-DSA-65 (NIST category 3).
    MlDsa65,
    /// ML-DSA-87 (NIST category 5).
    MlDsa87,
}

/// Parameters of one ML-DSA parameter set.
///
/// Fields are public so experiments can build non-standard sets; only the
/// presets from [`MlDsaParams::new`] are FIPS 204 compliant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MlDsaParams {
    /// Rows of `A` (length of `t`, `s2`).
    pub k: usize,
    /// Columns of `A` (length of `s1`, `y`, `z`).
    pub l: usize,
    /// Secret coefficient bound.
    pub eta: i32,
    /// Number of nonzero challenge coefficients.
    pub tau: usize,
    /// Coefficient range of the masking vector `y`.
    pub gamma1: i32,
    /// Low-order rounding range.
    pub gamma2: i32,
    /// `tau * eta`, the bound on `c*s`.
    pub beta: i32,
    /// Maximum number of ones in a hint.
    pub omega: usize,
    /// Challenge hash length in bytes (`lambda / 4`).
    pub c_tilde_len: usize,
}

impl MlDsaParams {
    /// The FIPS 204 parameter set for `level`.
    pub const fn new(level: Level) -> Self {
        match level {
            Level::MlDsa44 => Self {
                k: 4,
                l: 4,
                eta: 2,
                tau: 39,
                gamma1: 1 << 17,
                gamma2: (Q - 1) / 88,
                beta: 78,
                omega: 80,
                c_tilde_len: 32,
            },
            Level::MlDsa65 => Self {
                k: 6,
                l: 5,
                eta: 4,
                tau: 49,
                gamma1: 1 << 19,
                gamma2: (Q - 1) / 32,
                beta: 196,
                omega: 55,
                c_tilde_len: 48,
            },
            Level::MlDsa87 => Self {
                k: 8,
                l: 7,
                eta: 2,
                tau: 60,
                gamma1: 1 << 19,
                gamma2: (Q - 1) / 32,
                beta: 120,
                omega: 75,
                c_tilde_len: 64,
            },
        }
    }

    /// Dimension `n * (l + k)` of a signing-randomness vector.
    pub const fn rand_dim(&self) -> usize {
        N * (self.k + self.l)
    }

    /// Bits per coefficient of an encoded `z` (`bitlen(2 * gamma1 - 1)`).
    pub const fn z_bits(&self) -> usize {
        bit_len(2 * self.gamma1 as u32 - 1)
    }

    /// Bits per coefficient of an encoded `w1` (`bitlen((q-1)/(2 gamma2) - 1)`).
    pub const fn w1_bits(&self) -> usize {
        bit_len(((Q - 1) / (2 * self.gamma2) - 1) as u32)
    }

    /// Length of an encoded verifying key in bytes.
    pub const fn vk_len(&self) -> usize {
        32 + self.k * N * 10 / 8
    }

    /// Length of an encoded signature in bytes.
    pub const fn sig_len(&self) -> usize {
        self.c_tilde_len + self.l * N * self.z_bits() / 8 + self.omega + self.k
    }
}

const fn bit_len(mut x: u32) -> usize {
    let mut n = 0;
    while x > 0 {
        n += 1;
        x >>= 1;
    }
    n
}
