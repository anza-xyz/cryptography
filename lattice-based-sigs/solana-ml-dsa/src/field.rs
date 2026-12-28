//! Arithmetic modulo `Q = 2^23 - 2^13 + 1` on signed 32-bit representatives.

/// The modulus.
pub const Q: i32 = 8_380_417;
/// Number of bits dropped from `t` (`Power2Round`).
pub const D: u32 = 13;
/// `Q^-1 mod 2^32`.
pub const QINV: i32 = 58_728_449;

/// `a * 2^-32 mod Q` for `|a| < 2^31 * Q`; the result lies strictly between `-Q` and `Q`.
#[inline(always)]
pub const fn montgomery_reduce(a: i64) -> i32 {
    let t = (a as i32).wrapping_mul(QINV);
    ((a - t as i64 * Q as i64) >> 32) as i32
}

/// A representative of `a` in `[-6283008, 6283008]` for `a <= 2^31 - 2^22 - 1`.
///
/// Values congruent to something small in absolute value come out as exactly that value.
#[inline(always)]
pub const fn reduce32(a: i32) -> i32 {
    let t = (a + (1 << 22)) >> 23;
    a - t * Q
}

/// Adds `Q` if `a` is negative.
#[inline(always)]
pub const fn caddq(a: i32) -> i32 {
    a + ((a >> 31) & Q)
}

/// The representative of `a` in `[0, Q)`.
#[inline(always)]
pub const fn freeze(a: i32) -> i32 {
    caddq(reduce32(a))
}

/// `base^exp mod Q` in `[0, Q)`.
pub const fn pow(base: i64, mut exp: u32) -> i64 {
    let (mut acc, mut b) = (1i64, base.rem_euclid(Q as i64));
    while exp > 0 {
        if exp & 1 == 1 {
            acc = acc * b % Q as i64;
        }
        b = b * b % Q as i64;
        exp >>= 1;
    }
    acc
}

/// The representative of `a` in `(-Q/2, Q/2]`.
pub const fn centered(a: i64) -> i32 {
    let r = a.rem_euclid(Q as i64);
    (if r > Q as i64 / 2 { r - Q as i64 } else { r }) as i32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reductions() {
        assert_eq!(Q.wrapping_mul(QINV), 1);
        for a in [0i32, 1, -1, Q, -Q, Q - 1, 1 << 22, -(1 << 22), i32::MAX - (1 << 22), i32::MIN] {
            let r = reduce32(a);
            assert_eq!((r as i64 - a as i64).rem_euclid(Q as i64), 0);
            assert!((-6283008..=6283008).contains(&r));
            assert!((0..Q).contains(&freeze(a)));
        }
        for a in [0i64, 1, -1, ((Q as i64) << 31) - 1, -((Q as i64) << 31) + 1, 12345678901234] {
            let r = montgomery_reduce(a);
            assert!(r.abs() < Q);
            assert_eq!(((r as i64) << 32).rem_euclid(Q as i64), a.rem_euclid(Q as i64));
        }
    }
}
