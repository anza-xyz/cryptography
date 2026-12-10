//! Rounding and hint functions (FIPS 204, Algs. 35-40), on residues of `Z_q`.

use crate::params::{D, Q};

/// `r mod+- m`: the representative of `r` in `(-m/2, m/2]`.
fn mod_pm(r: i32, m: i32) -> i32 {
    let x = r.rem_euclid(m);
    if x > m / 2 { x - m } else { x }
}

/// `Power2Round`: split `r` into `(r1, r0)` with `r = r1 * 2^d + r0`.
pub fn power2round(r: i32) -> (i32, i32) {
    let rp = r.rem_euclid(Q);
    let r0 = mod_pm(rp, 1 << D);
    ((rp - r0) >> D, r0)
}

/// `Decompose`: split `r` into `(r1, r0)` with respect to `alpha = 2 * gamma2`.
pub fn decompose(r: i32, gamma2: i32) -> (i32, i32) {
    let rp = r.rem_euclid(Q);
    let r0 = mod_pm(rp, 2 * gamma2);
    if rp - r0 == Q - 1 {
        (0, r0 - 1)
    } else {
        ((rp - r0) / (2 * gamma2), r0)
    }
}

/// `HighBits`: the high part of `Decompose`.
pub fn high_bits(r: i32, gamma2: i32) -> i32 {
    decompose(r, gamma2).0
}

/// `MakeHint(z, r)`: does adding `z` to `r` change the high bits?
pub fn make_hint(z: i32, r: i32, gamma2: i32) -> bool {
    high_bits(r, gamma2) != high_bits(r + z, gamma2)
}

/// `UseHint(h, r)`: recover the high bits of `r + z` from the hint.
pub fn use_hint(h: bool, r: i32, gamma2: i32) -> i32 {
    let m = (Q - 1) / (2 * gamma2);
    let (r1, r0) = decompose(r, gamma2);
    match (h, r0 > 0) {
        (false, _) => r1,
        (true, true) => (r1 + 1).rem_euclid(m),
        (true, false) => (r1 - 1).rem_euclid(m),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn power2round_reassembles() {
        for r in [0, 1, 4095, 4096, 4097, Q / 2, Q - 1] {
            let (r1, r0) = power2round(r);
            assert_eq!((r1 << D) + r0, r);
            assert!(r0 > -(1 << (D - 1)) - 1 && r0 <= 1 << (D - 1));
        }
    }

    #[test]
    fn hint_recovers_high_bits() {
        // Lemma 2.1: for |z| <= gamma2, UseHint(MakeHint(z, r), r) = HighBits(r + z).
        for gamma2 in [(Q - 1) / 88, (Q - 1) / 32] {
            let mut x = 12345u32;
            for _ in 0..20_000 {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let r = ((x >> 4) % Q as u32) as i32;
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let z = ((x >> 4) % (2 * gamma2 as u32 + 1)) as i32 - gamma2;
                let h = make_hint(z, r, gamma2);
                assert_eq!(
                    use_hint(h, r, gamma2),
                    high_bits(r + z, gamma2),
                    "r={r} z={z}"
                );
            }
        }
    }
}
