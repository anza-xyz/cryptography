//! Branch-free floating-point functions for sampling secret randomness.
//!
//! The system math library (`ln`, `sin`, `cos`, `powf`, `round`, ...) takes data-dependent
//! paths, and its inputs here are the secret signing randomness. These replacements use a fixed
//! sequence of additions, multiplications and bit operations: no branches, no divisions, no
//! square roots and no table lookups. They are accurate to about `1e-14` relative error on the
//! ranges the sampler uses, which is far below the rounding to integers applied afterwards.
//!
//! Caveat: this removes algorithmic timing variation. It cannot rule out hardware effects such
//! as subnormal operands (the sampler's values stay far from the subnormal range).

use std::f64::consts::{FRAC_PI_2, LN_2, SQRT_2};

/// `INV[n] = 1 / n`, so the series below multiply by constants instead of dividing secret-dependent values.
const INV: [f64; 40] = {
    let mut t = [0.0; 40];
    let mut n = 1;
    while n < 40 {
        t[n] = 1.0 / n as f64;
        n += 1;
    }
    t
};

const MANTISSA: u64 = (1 << 52) - 1;
const ONE_BITS: u64 = 1023 << 52;

/// `1 / x` for `x` in `[1.7, 2.5]`, by Newton iteration from a fixed start.
fn recip_near_two(x: f64) -> f64 {
    let mut y = 0.5;
    for _ in 0..5 {
        y *= 2.0 - x * y;
    }
    y
}

/// Natural logarithm of `u` in `(0, 1]` (normal floating-point values only).
pub(crate) fn ln_unit(u: f64) -> f64 {
    let bits = u.to_bits();
    let exp = ((bits >> 52) & 0x7ff) as i64 - 1023;
    let m = f64::from_bits((bits & MANTISSA) | ONE_BITS); // [1, 2)
    // Fold [sqrt(2), 2) down to [sqrt(2)/2, sqrt(2)) so the series argument stays small.
    let high = f64::from(u8::from(m > SQRT_2));
    let m = m * (1.0 - 0.5 * high);
    let exp = exp as f64 + high;
    // ln(m) = 2 * atanh((m - 1) / (m + 1)); the denominator lies in [1.7, 2.42].
    let s = (m - 1.0) * recip_near_two(m + 1.0);
    let s2 = s * s;
    let mut series = 0.0;
    for k in (0..12usize).rev() {
        series = series * s2 + INV[2 * k + 1];
    }
    exp * LN_2 + 2.0 * s * series
}

/// `1 / sqrt(x)` for a positive normal `x`.
pub(crate) fn rsqrt(x: f64) -> f64 {
    let mut y = f64::from_bits(0x5fe6_eb50_c7b5_37a9 - (x.to_bits() >> 1));
    for _ in 0..5 {
        y *= 1.5 - 0.5 * x * y * y;
    }
    y
}

/// `sqrt(x)` for `x >= 0` (returns 0 for 0) built on [`rsqrt`].
pub(crate) fn sqrt(x: f64) -> f64 {
    x * rsqrt(x + 1e-300)
}

/// `exp(y)` for `|y| <= 0.5`.
pub(crate) fn exp_small(y: f64) -> f64 {
    let mut acc = 1.0;
    for k in (1..=16usize).rev() {
        acc = 1.0 + acc * y * INV[k];
    }
    acc
}

/// `(sin(2 pi u), cos(2 pi u))` for `u` in `(0, 1]`.
pub(crate) fn sin_cos_turns(u: f64) -> (f64, f64) {
    let x = 4.0 * u; // quarter turns, in (0, 4]
    let quadrant = x as u32;
    let theta = (x - f64::from(quadrant)) * FRAC_PI_2; // [0, pi/2)
    let t2 = theta * theta;
    let (mut sin, mut cos) = (0.0, 0.0);
    for k in (0..14usize).rev() {
        sin = 1.0 - sin * t2 * INV[2 * k + 2] * INV[2 * k + 3];
        cos = 1.0 - cos * t2 * INV[2 * k + 1] * INV[2 * k + 2];
    }
    let sin = sin * theta;
    // Rotate by the quadrant: 0: (s, c), 1: (c, -s), 2: (-s, -c), 3: (-c, s).
    let swap = f64::from(quadrant & 1);
    let sign_sin = 1.0 - 2.0 * f64::from((quadrant >> 1) & 1);
    let sign_cos = 1.0 - 2.0 * f64::from((quadrant & 1) ^ ((quadrant >> 1) & 1));
    (
        sign_sin * (sin + swap * (cos - sin)),
        sign_cos * (cos + swap * (sin - cos)),
    )
}

/// Round to the nearest integer (ties to even) for `|x| < 2^31`, without a library call.
pub(crate) fn round_to_i32(x: f64) -> i32 {
    const MAGIC: f64 = 6_755_399_441_055_744.0; // 1.5 * 2^52
    ((x + MAGIC) - MAGIC) as i32
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rel(a: f64, b: f64) -> f64 {
        (a - b).abs() / b.abs().max(1e-300)
    }

    /// Deterministic spread of test points in `(0, 1]`.
    fn points() -> impl Iterator<Item = f64> {
        let mut s = 0x2545_f491_4f6c_dd1du64;
        (0..50_000).map(move |i| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            match i {
                0 => 1.0,
                1 => 2f64.powi(-53),
                2 => 0.5,
                3 => std::f64::consts::FRAC_1_SQRT_2,
                4 => 0.7071067811865477,
                _ => ((s >> 11) + 1) as f64 / (1u64 << 53) as f64,
            }
        })
    }

    #[test]
    fn ln_matches_std() {
        for u in points() {
            let (a, b) = (ln_unit(u), u.ln());
            assert!((a - b).abs() <= 1e-13 * b.abs().max(1.0), "u={u} {a} {b}");
        }
    }

    #[test]
    fn sqrt_matches_std() {
        for u in points() {
            let x = u * 80.0;
            assert!(rel(sqrt(x), x.sqrt()) < 1e-14, "x={x}");
            assert!(rel(rsqrt(x), 1.0 / x.sqrt()) < 1e-14, "x={x}");
        }
        assert_eq!(sqrt(0.0), 0.0);
    }

    #[test]
    fn exp_matches_std() {
        for u in points() {
            let y = (u - 0.5) * 0.4;
            assert!(rel(exp_small(y), y.exp()) < 1e-14, "y={y}");
        }
    }

    #[test]
    fn sin_cos_match_std() {
        for u in points() {
            let (s, c) = sin_cos_turns(u);
            let a = std::f64::consts::TAU * u;
            assert!((s - a.sin()).abs() < 1e-14, "u={u}");
            assert!((c - a.cos()).abs() < 1e-14, "u={u}");
        }
    }

    #[test]
    fn rounding_matches_std_up_to_ties() {
        for u in points() {
            let x = (u - 0.5) * 2.0e6;
            let (a, b) = (round_to_i32(x), x.round() as i32);
            assert!((a - b).abs() <= 1, "x={x}");
            if (x - x.trunc()).abs() != 0.5 {
                assert_eq!(a, b, "x={x}");
            }
        }
        assert_eq!(round_to_i32(-2.5), -2);
        assert_eq!(round_to_i32(-0.4), 0);
    }
}
