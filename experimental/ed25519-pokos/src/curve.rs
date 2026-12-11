//! Reference Ed25519 arithmetic for the scalar multiplication the AIR proves.
//!
//! The AIR computes `pk = scalar · B` with a fixed-base window method: the clamped scalar
//! is read four bits at a time, and each window adds one point of a public table to an
//! accumulator.  This module is the plain-integer model of that computation.  It supplies
//! the table, which becomes periodic columns, and the affine addition the trace builder
//! runs to produce the witness.
//!
//! Nothing here is constant time.  It runs on the prover, which already holds the seed.

use std::sync::LazyLock;
use zeroize::Zeroizing;

use num_bigint::BigUint;

/// Number of bits in an element of the Ed25519 base field.
pub(crate) const FIELD_BITS: usize = 255;

/// Number of scalar bits a window consumes.
pub(crate) const WINDOW_BITS: usize = 4;

/// Number of windows in the 256-bit scalar.
pub(crate) const WINDOW_COUNT: usize = 256 / WINDOW_BITS;

/// Number of table points per window: one per value of the window's bits.
pub(crate) const WINDOW_ENTRIES: usize = 1 << WINDOW_BITS;

/// The base field modulus `2²⁵⁵ − 19`.
pub(crate) fn modulus() -> &'static BigUint {
    static MODULUS: LazyLock<BigUint> =
        LazyLock::new(|| (BigUint::from(1_u8) << FIELD_BITS) - BigUint::from(19_u8));
    &MODULUS
}

/// The curve constant `d = −121665 / 121666`.
fn curve_d() -> &'static BigUint {
    static D: LazyLock<BigUint> = LazyLock::new(|| {
        let numerator = modulus() - BigUint::from(121_665_u32);
        mul(&numerator, &invert(&BigUint::from(121_666_u32)))
    });
    &D
}

/// `a · b` in the base field.
pub(crate) fn mul(a: &BigUint, b: &BigUint) -> BigUint {
    a * b % modulus()
}

/// `a + b` in the base field.
fn add(a: &BigUint, b: &BigUint) -> BigUint {
    (a + b) % modulus()
}

/// `a − b` in the base field, for reduced operands.
fn sub(a: &BigUint, b: &BigUint) -> BigUint {
    (a + modulus() - b) % modulus()
}

/// `1 / a` in the base field.
fn invert(a: &BigUint) -> BigUint {
    a.modpow(&(modulus() - BigUint::from(2_u8)), modulus())
}

/// A point of the twisted Edwards curve `−x² + y² = 1 + d·x²·y²`, in affine coordinates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AffinePoint {
    pub(crate) x: BigUint,
    pub(crate) y: BigUint,
}

impl AffinePoint {
    /// The neutral element `(0, 1)`.
    pub(crate) fn identity() -> Self {
        Self {
            x: BigUint::ZERO,
            y: BigUint::from(1_u8),
        }
    }

    /// The Ed25519 base point: `y = 4/5`, with the even `x`.
    fn base() -> Self {
        let y = mul(&BigUint::from(4_u8), &invert(&BigUint::from(5_u8)));
        let x = BigUint::parse_bytes(
            b"15112221349535400772501151409588531511454012693041857206046113283949847762202",
            10,
        )
        .expect("the base point x coordinate is a decimal literal");
        Self { x, y }
    }

    /// `self + other`, by the complete addition law:
    ///
    /// ```text
    /// w  = d·x1·x2·y1·y2
    /// x3 = (x1·y2 + y1·x2) / (1 + w)
    /// y3 = (y1·y2 + x1·x2) / (1 − w)
    /// ```
    ///
    /// Neither denominator vanishes for points on the curve, so there are no special cases.
    pub(crate) fn add(&self, other: &Self) -> Self {
        let one = BigUint::from(1_u8);
        let w = mul(
            curve_d(),
            &mul(&mul(&self.x, &other.x), &mul(&self.y, &other.y)),
        );
        let x_denominator = add(&one, &w);
        let y_denominator = sub(&one, &w);
        // One inversion serves both denominators.
        let inverse = invert(&mul(&x_denominator, &y_denominator));
        let x_numerator = add(&mul(&self.x, &other.y), &mul(&self.y, &other.x));
        let y_numerator = add(&mul(&self.y, &other.y), &mul(&self.x, &other.x));
        Self {
            x: mul(&x_numerator, &mul(&inverse, &y_denominator)),
            y: mul(&y_numerator, &mul(&inverse, &x_denominator)),
        }
    }

    /// The 32-byte Ed25519 encoding: `y` little-endian, with the parity of `x` in the top bit.
    #[cfg(test)]
    pub(crate) fn compress(&self) -> [u8; 32] {
        let mut bytes = [0_u8; 32];
        let y = self.y.to_bytes_le();
        bytes[..y.len()].copy_from_slice(&y);
        bytes[31] |= u8::from(self.x.bit(0)) << 7;
        bytes
    }
}

/// A table point, with the constant the addition law multiplies by.
#[derive(Clone, Debug)]
pub(crate) struct TableEntry {
    pub(crate) point: AffinePoint,
    /// `d·x·y` of the point: `w = dxy · (x1·y1)` in [`AffinePoint::add`].
    pub(crate) dxy: BigUint,
}

/// The multiple of `16^window · B` that the table holds for a window whose bits are `raw`.
///
/// Ed25519 clamps the scalar before use: it clears the three lowest bits and bit 255, and
/// sets bit 254.  Folding that into the table lets the AIR feed it the hash output as is.
pub(crate) fn clamped_digit(window: usize, raw: usize) -> usize {
    match window {
        0 => raw & 0b1000,
        w if w == WINDOW_COUNT - 1 => (raw & 0b0111) | 0b0100,
        _ => raw,
    }
}

/// The fixed-base table: entry `[window][raw]` is `clamped_digit(window, raw) · 16^window · B`.
pub(crate) fn base_table() -> &'static [Vec<TableEntry>] {
    static TABLE: LazyLock<Vec<Vec<TableEntry>>> = LazyLock::new(|| {
        let mut table = Vec::with_capacity(WINDOW_COUNT);
        let mut window_base = AffinePoint::base();
        for window in 0..WINDOW_COUNT {
            let mut multiples = vec![AffinePoint::identity()];
            for digit in 1..WINDOW_ENTRIES {
                multiples.push(multiples[digit - 1].add(&window_base));
            }
            table.push(
                (0..WINDOW_ENTRIES)
                    .map(|raw| {
                        let point = multiples[clamped_digit(window, raw)].clone();
                        let dxy = mul(curve_d(), &mul(&point.x, &point.y));
                        TableEntry { point, dxy }
                    })
                    .collect(),
            );
            window_base = multiples[WINDOW_ENTRIES - 1].add(&window_base);
        }
        table
    });
    &TABLE
}

/// The scalar windows of a key-expansion digest, least significant first, before clamping.
pub(crate) fn scalar_windows(digest: &[u8; 32]) -> Zeroizing<[usize; WINDOW_COUNT]> {
    let mut windows = Zeroizing::new([0; WINDOW_COUNT]);
    for (window, digit) in windows.iter_mut().enumerate() {
        let byte = digest[window / 2];
        *digit = usize::from(if window % 2 == 0 {
            byte & 0xf
        } else {
            byte >> 4
        });
    }
    windows
}

/// The Ed25519 public key for the first half of a key-expansion digest: the clamped scalar
/// times the base point, computed the way the AIR does.
#[cfg(test)]
pub(crate) fn public_key_from_digest(digest: &[u8; 32]) -> [u8; 32] {
    let mut point = AffinePoint::identity();
    for (window, raw) in scalar_windows(digest).iter().copied().enumerate() {
        point = point.add(&base_table()[window][raw].point);
    }
    point.compress()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha512};
    use solana_ed25519::ed_sigs::{SigningKey, VerificationKeyBytes};

    #[test]
    fn base_point_is_on_the_curve() {
        let base = AffinePoint::base();
        let (xx, yy) = (mul(&base.x, &base.x), mul(&base.y, &base.y));
        let lhs = sub(&yy, &xx);
        let rhs = add(&BigUint::from(1_u8), &mul(curve_d(), &mul(&xx, &yy)));

        assert_eq!(lhs, rhs);
        assert!(!base.x.bit(0));
    }

    #[test]
    fn window_method_matches_the_ed25519_implementation() {
        for seed in [
            [0_u8; 32],
            [7; 32],
            [0xff; 32],
            core::array::from_fn(|i| i as u8),
        ] {
            let digest = Sha512::digest(seed);
            let expected = VerificationKeyBytes::from(&SigningKey::from(seed));

            assert_eq!(
                public_key_from_digest(digest[..32].try_into().unwrap()),
                <[u8; 32]>::from(expected)
            );
        }
    }
}
