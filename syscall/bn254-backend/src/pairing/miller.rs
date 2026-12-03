//! Sparse optimal-Ate Miller loop for BN254's D twist.
//!
//! Line formulas use homogeneous (X/Z, Y/Z) coordinates, distinct from the
//! Jacobian representation used by general G2 arithmetic. See
//! <https://eprint.iacr.org/2013/722> and the Arkworks 0.5 BN implementation:
//! <https://github.com/arkworks-rs/algebra/blob/v0.5.0/ec/src/models/bn/g2.rs>.
//! Moving the doubling line's factor of three to G1 follows Firedancer's
//! pairing loop:
//! <https://github.com/firedancer-io/firedancer/blob/20c3fa1ff2dab737ec075c3e3e302ba778fd98fe/src/ballet/bn254/fd_bn254_pairing.c>.
//! The last correction step updates its point as well, because the loop's
//! final point decides G2 subgroup membership; see `miller_batch`.

use crate::{
    backend::{Backend, Fq, Fq2, Fq6, Fq12, MontgomeryBackend, U256},
    curve::g2::{BN_X, CURVE_B, PSI_X, PSI_Y},
    g1, g2,
};

use super::PairingError;
use core::borrow::Borrow;

type B = Backend<Fq>;

const BATCH_SIZE: usize = 32;
// Signed binary expansion of 6*x+2, least significant digit first.
const ATE_DIGITS: [i8; 65] = [
    0, 0, 0, 1, 0, 1, 0, -1, 0, 0, -1, 0, 0, 0, 1, 0, 0, -1, 0, -1, 0, 0, 0, 1, 0, -1, 0, 0, 0, 0,
    -1, 0, 0, 1, 0, -1, 0, 0, 1, 0, 0, 0, 0, 0, -1, 0, 0, -1, 0, 1, 0, -1, 0, 0, 0, -1, 0, -1, 0,
    0, 0, 1, 0, 1, 1,
];

const _: () = {
    let mut value = 0i128;
    let mut i = ATE_DIGITS.len();
    while i > 0 {
        i -= 1;
        assert!(matches!(ATE_DIGITS[i], -1..=1));
        value = 2 * value + ATE_DIGITS[i] as i128;
    }
    assert!(value == 6 * BN_X as i128 + 2);
    assert!(ATE_DIGITS[ATE_DIGITS.len() - 1] == 1);
    assert!(ATE_DIGITS[ATE_DIGITS.len() - 2] != 0);
};

#[inline]
fn twice(value: Fq2) -> Fq2 {
    value + value
}

#[inline]
fn three(value: Fq2) -> Fq2 {
    twice(value) + value
}

#[inline]
fn mul_by_fq(value: Fq2, scalar: &U256) -> Fq2 {
    Fq2 {
        c0: B::mul(&value.c0, scalar),
        c1: B::mul(&value.c1, scalar),
    }
}

// The D-twist embedding gives y*P.y + x*P.x*w + constant*v*w.
struct Line {
    y: Fq2,
    x: Fq2,
    constant: Fq2,
}

impl Line {
    #[inline]
    fn evaluate(&self, p: &(U256, U256)) -> [Fq2; 3] {
        [
            mul_by_fq(self.y, &p.1),
            mul_by_fq(self.x, &p.0),
            self.constant,
        ]
    }

    #[cfg(test)]
    fn apply(&self, f: Fq12, p: &(U256, U256)) -> Fq12 {
        let c = self.evaluate(p);
        f.mul_by_034(&c[0], &c[1], &c[2])
    }
}

// A tangent line keeps X^2 unscaled so its factor of three can be applied
// to the base-field G1 coordinate instead of both Fq2 coefficients.
struct DoubleLine {
    y: Fq2,
    x_squared: Fq2,
    constant: Fq2,
}

impl DoubleLine {
    #[inline]
    fn evaluate(&self, p: &(U256, U256)) -> [Fq2; 3] {
        let triple_x = B::add(&B::add(&p.0, &p.0), &p.0);
        [
            mul_by_fq(self.y, &p.1),
            mul_by_fq(self.x_squared, &triple_x),
            self.constant,
        ]
    }

    #[cfg(test)]
    fn apply(&self, f: Fq12, p: &(U256, U256)) -> Fq12 {
        let c = self.evaluate(p);
        f.mul_by_034(&c[0], &c[1], &c[2])
    }

    #[cfg(test)]
    fn for_geometry(&self) -> Line {
        Line {
            y: self.y,
            x: three(self.x_squared),
            constant: self.constant,
        }
    }
}

#[derive(Clone, Copy)]
struct Homogeneous {
    x: Fq2,
    y: Fq2,
    z: Fq2,
}

impl Homogeneous {
    fn new(q: (Fq2, Fq2)) -> Self {
        Self {
            x: q.0,
            y: q.1,
            z: Fq2::ONE,
        }
    }

    /// Doubles the point and returns its tangent line. Every point of the
    /// twist has nonzero y because the twist's order is odd, so Z'=2Y^3*Z is
    /// zero only when Z is.
    fn double(&mut self) -> DoubleLine {
        let xy_half = (self.x * self.y).halve();
        let yy = self.y.square();
        let zz = self.z.square();
        let e = CURVE_B * three(zz);
        let e3 = three(e);
        let g = (yy + e3).halve();
        let h = (self.y + self.z).square() - yy - zz;
        let xx = self.x.square();
        self.x = xy_half * (yy - e3);
        self.y = g.square() - three(e.square());
        self.z = yy * h;
        DoubleLine {
            y: -h,
            x_squared: xx,
            constant: e - yy,
        }
    }

    /// Adds a finite affine point distinct from this point and its negative.
    /// The fixed Miller schedule satisfies these conditions for every
    /// nonidentity point of the twist, as checked by
    /// `schedule_and_constants_have_no_exceptional_steps`. If they failed,
    /// Z'=Z*lambda^3 would be zero, and later steps would keep it zero.
    fn add(&mut self, q: (Fq2, Fq2)) -> Line {
        let theta = self.y - q.1 * self.z;
        let lambda = self.x - q.0 * self.z;
        let theta2 = theta.square();
        let lambda2 = lambda.square();
        let lambda3 = lambda * lambda2;
        let f = self.z * theta2;
        let g = self.x * lambda2;
        let h = lambda3 + f - twice(g);
        self.x = lambda * h;
        self.y = theta * (g - h) - lambda3 * self.y;
        self.z = self.z * lambda3;
        Line {
            y: lambda,
            x: -theta,
            constant: theta * q.0 - lambda * q.1,
        }
    }

    /// Whether this is the finite affine point `q`. A zero Z matches nothing.
    fn matches(&self, q: (Fq2, Fq2)) -> bool {
        self.z != Fq2::ZERO && self.x == q.0 * self.z && self.y == q.1 * self.z
    }
}

fn characteristic(q: (Fq2, Fq2)) -> (Fq2, Fq2) {
    (q.0.conjugate() * PSI_X, q.1.conjugate() * PSI_Y)
}

#[derive(Clone, Copy)]
struct Entry {
    // Own the active inputs so a decoder can produce one pair at a time.
    p: g1::Affine,
    q: g2::Affine,
    r: Homogeneous,
}

impl Entry {
    // Unused slots are never evaluated as points.
    const EMPTY: Self = Self {
        p: g1::Affine::IDENTITY,
        q: g2::Affine::IDENTITY,
        r: Homogeneous {
            x: Fq2::ZERO,
            y: Fq2::ZERO,
            z: Fq2::ZERO,
        },
    };

    fn new(p: g1::Affine, q: g2::Affine) -> Self {
        Self {
            p,
            q,
            r: Homogeneous::new(q.to_montgomery()),
        }
    }
}

/// A Miller-loop product; it does not yet establish target-group membership.
pub(super) struct MillerOutput(pub(super) Fq12);

/// Whether the pair enters the Miller loop, which then checks Q. A pair with
/// an identity point contributes nothing to the product. Q skips the loop
/// when P is identity, so it is checked here.
fn enters_loop<E>(p: &g1::Affine, q: &g2::Affine) -> Result<bool, PairingError<E>> {
    if q.is_identity() {
        return Ok(false);
    }
    if p.is_identity() {
        return if q.is_in_correct_subgroup() {
            Ok(false)
        } else {
            Err(PairingError::InvalidG2)
        };
    }
    Ok(true)
}

pub(super) fn multi_miller_loop<P: Borrow<g1::Affine>, Q: Borrow<g2::Affine>, E>(
    pairs: impl IntoIterator<Item = Result<(P, Q), E>>,
) -> Result<MillerOutput, PairingError<E>> {
    let mut pairs = pairs.into_iter().fuse().peekable();
    let Some(pair) = pairs.next() else {
        return Ok(MillerOutput(Fq12::ONE));
    };
    let (p, q) = pair.map_err(PairingError::Input)?;
    // Keep single-pair calls outside the full Miller workspace.
    if pairs.peek().is_none() {
        let (p, q) = (p.borrow(), q.borrow());
        if !enters_loop(p, q)? {
            return Ok(MillerOutput(Fq12::ONE));
        }
        return miller_batch(&mut [Entry::new(*p, *q)])
            .map(MillerOutput)
            .ok_or(PairingError::InvalidG2);
    }
    multi_miller_loop_batched(core::iter::once(Ok((p, q))).chain(pairs))
}

fn multi_miller_loop_batched<P: Borrow<g1::Affine>, Q: Borrow<g2::Affine>, E>(
    pairs: impl Iterator<Item = Result<(P, Q), E>>,
) -> Result<MillerOutput, PairingError<E>> {
    let mut product = None;
    let mut batch = [Entry::EMPTY; BATCH_SIZE];
    let mut len = 0;
    for pair in pairs {
        let (p, q) = match pair {
            Ok(pair) => pair,
            Err(error) => {
                // An earlier G2 point that the loop has not checked yet
                // takes precedence.
                if len != 0 && miller_batch(&mut batch[..len]).is_none() {
                    return Err(PairingError::InvalidG2);
                }
                return Err(PairingError::Input(error));
            }
        };
        let (p, q) = (p.borrow(), q.borrow());
        if !enters_loop(p, q)? {
            continue;
        }
        batch[len] = Entry::new(*p, *q);
        len += 1;
        if len == BATCH_SIZE {
            let next = miller_batch(&mut batch).ok_or(PairingError::InvalidG2)?;
            product = Some(match product {
                Some(previous) => previous * next,
                None => next,
            });
            len = 0;
        }
    }
    if len != 0 {
        let next = miller_batch(&mut batch[..len]).ok_or(PairingError::InvalidG2)?;
        product = Some(match product {
            Some(previous) => previous * next,
            None => next,
        });
    }
    Ok(MillerOutput(product.unwrap_or(Fq12::ONE)))
}

#[inline]
fn apply_line_pair(f: Fq12, a: [Fq2; 3], b: [Fq2; 3]) -> Fq12 {
    f.mul_by_01234(&Fq12::product_034(&a, &b))
}

/// Returns None if any entry's G2 point is outside the prime-order subgroup.
///
/// For Q on the twist, Q is in G2 exactly when
/// [6x+2]Q + psi(Q) - psi^2(Q) + psi^3(Q) = O. G2 satisfies this optimal ate
/// relation (<https://eprint.iacr.org/2008/096>), and a point of E'(Fq2)
/// that satisfies it has order dividing gcd(the endomorphism's norm,
/// #E'(Fq2)) = r, as checked by `fold_criterion_has_no_cofactor_kernel`.
/// The loop computes the first three terms exactly, because no step of the
/// schedule meets an equal or opposite point for a nonidentity point of the
/// twist (`schedule_and_constants_have_no_exceptional_steps`). The result is
/// compared with -psi^3(Q). As a safeguard, a zero Z matches nothing.
fn miller_batch(entries: &mut [Entry]) -> Option<Fq12> {
    let mut f = Fq12::ONE;
    for (step, &digit) in ATE_DIGITS.iter().rev().skip(1).enumerate() {
        if step != 0 {
            f = f.square();
        }
        if digit == 0 {
            // Independent tangent lines commute, so adjacent entries can
            // share a sparse-sparse multiplication.
            for chunk in entries.chunks_mut(2) {
                let first = chunk[0].r.double().evaluate(&chunk[0].p.to_montgomery());
                if chunk.len() == 2 {
                    let second = chunk[1].r.double().evaluate(&chunk[1].p.to_montgomery());
                    f = apply_line_pair(f, first, second);
                } else {
                    f = f.mul_by_034(&first[0], &first[1], &first[2]);
                }
            }
        } else {
            // Point updates remain in their original per-entry order.
            for (entry_index, entry) in entries.iter_mut().enumerate() {
                let p = entry.p.to_montgomery();
                let first = entry.r.double().evaluate(&p);
                let (qx, qy) = entry.q.to_montgomery();
                let q = if digit == 1 { (qx, qy) } else { (qx, -qy) };
                let second = entry.r.add(q).evaluate(&p);
                if step == 0 && entry_index == 0 {
                    // The first digit is nonzero. Assign its two-line product
                    // directly instead of multiplying it by the identity.
                    let c = Fq12::product_034(&first, &second);
                    f = Fq12::new(Fq6::new(c[0], c[1], c[2]), Fq6::new(c[3], c[4], Fq2::ZERO));
                } else {
                    f = apply_line_pair(f, first, second);
                }
            }
        }
    }
    let mut valid = true;
    for entry in entries.iter_mut() {
        let q1 = characteristic(entry.q.to_montgomery());
        let q2 = characteristic(q1);
        let p = entry.p.to_montgomery();
        let first = entry.r.add(q1).evaluate(&p);
        let second = entry.r.add((q2.0, -q2.1)).evaluate(&p);
        f = apply_line_pair(f, first, second);
        let q3 = characteristic(q2);
        valid &= entry.r.matches((q3.0, -q3.1));
    }
    valid.then_some(f)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::oracle::*;
    use ark_bn254::{
        Fq as ArkFq, Fq2 as ArkFq2, Fq6 as ArkFq6, Fq12 as ArkFq12, Fr as ArkFr, G2Affine,
    };
    use ark_ec::{AffineRepr, CurveGroup, models::CurveConfig};
    use ark_ff::{AdditiveGroup, BigInteger, Field as _, PrimeField};
    use num_bigint::{BigInt, BigUint};
    use rand::{RngExt, SeedableRng, rngs::StdRng};
    use std::sync::LazyLock;

    fn ark2(value: Fq2) -> ArkFq2 {
        static INV_RADIX: LazyLock<ArkFq> =
            LazyLock::new(|| ArkFq::from(2).pow([256]).inverse().unwrap());
        let (a, b) = value.to_montgomery();
        ArkFq2::new(
            ArkFq::from_bigint(ark_ff::BigInt(a.0)).unwrap() * *INV_RADIX,
            ArkFq::from_bigint(ark_ff::BigInt(b.0)).unwrap() * *INV_RADIX,
        )
    }

    /// q, r, the trace t and the twist cofactor h, so #E'(Fq2) = h*r.
    fn curve_constants() -> (BigUint, BigUint, BigUint, BigUint) {
        let q = BigUint::from_bytes_le(&ArkFq::MODULUS.to_bytes_le());
        let r = BigUint::from_bytes_le(&ArkFr::MODULUS.to_bytes_le());
        let x = BigUint::from(BN_X);
        let t = &x * &x * 6u8 + 1u8;
        let h = ark_bn254::g2::Config::COFACTOR
            .iter()
            .rev()
            .fold(BigUint::from(0u8), |acc, limb| (acc << 64) + limb);
        assert_eq!(r, &q + 1u8 - &t);
        assert_eq!(h, &q * 2u8 - &r);
        (q, r, t, h)
    }

    fn gcd(mut left: BigUint, mut right: BigUint) -> BigUint {
        while right != BigUint::from(0u8) {
            let remainder = &left % &right;
            left = right;
            right = remainder;
        }
        left
    }

    /// The norm of a+b*psi, where psi^2-t*psi+q=0. Multiplying by the
    /// conjugate a+b*(t-psi) shows that a point killed by a+b*psi is also
    /// killed by the norm.
    fn norm(a: &BigInt, b: &BigInt, t: &BigInt, q: &BigInt) -> BigUint {
        (a * a + a * b * t + b * b * q).to_biguint().unwrap()
    }

    /// The loop runs on a point of the twist before its membership is known,
    /// so no step may be exceptional for any nonidentity point of E'(Fq2).
    #[test]
    fn schedule_and_constants_have_no_exceptional_steps() {
        assert_eq!(core::mem::size_of::<Entry>(), 384);
        assert!(core::mem::size_of::<[Entry; BATCH_SIZE]>() <= 12288);
        let (q, r, t, h) = curve_constants();
        let order = &h * &r;
        let one = BigUint::from(1u8);
        // Odd order: no point has y=0, so doubling is never exceptional and
        // never yields identity from a nonidentity point.
        assert_eq!(&order % 2u8, one);
        let mut scalar = BigUint::from(1u8);
        for &digit in ATE_DIGITS.iter().rev().skip(1) {
            scalar *= 2u8;
            if digit != 0 {
                // Adding Q or -Q to [scalar]Q is exceptional only for a point
                // whose order divides scalar-1 or scalar+1.
                assert_eq!(gcd(&scalar - 1u8, order.clone()), one);
                assert_eq!(gcd(&scalar + 1u8, order.clone()), one);
            }
            match digit {
                1 => scalar += 1u8,
                -1 => scalar -= 1u8,
                0 => {}
                _ => unreachable!(),
            }
        }
        assert_eq!(scalar, BigUint::from(BN_X) * 6u8 + 2u8);
        // The correction steps add psi(Q) to [s]Q, then -psi^2(Q) to
        // [s]Q+psi(Q). They are exceptional only for a point killed by s-psi,
        // s+psi, s+psi+psi^2 or s+psi-psi^2. With psi^2=t*psi-q, the last two
        // are (s-q)+(1+t)*psi and (s+q)+(1-t)*psi.
        let (s, q, t) = (BigInt::from(scalar), BigInt::from(q), BigInt::from(t));
        for (a, b) in [
            (s.clone(), BigInt::from(-1)),
            (s.clone(), BigInt::from(1)),
            (&s - &q, &t + 1),
            (&s + &q, 1 - &t),
        ] {
            assert_eq!(gcd(norm(&a, &b, &t, &q), order.clone()), one);
        }
    }

    #[test]
    fn fold_criterion_has_no_cofactor_kernel() {
        let (q, r, t, h) = curve_constants();
        let s = BigUint::from(BN_X) * 6u8 + 2u8;
        // f(T)=s+T-T^2+T^3 vanishes at T=q modulo r.
        assert_eq!((&s + &q + q.pow(3)) % &r, q.pow(2) % &r);
        // Reduce f modulo T^2-t*T+q, using T^3=(t^2-q)*T-t*q, to a+b*T.
        let (s, q, t) = (BigInt::from(s), BigInt::from(q), BigInt::from(t));
        let a = &s + &q - &t * &q;
        let b = 1 - &t + t.pow(2) - &q;
        // The twist has order h*r; f(psi)Q=0 implies [norm]Q=0.
        assert_eq!(gcd(norm(&a, &b, &t, &q), &h * &r), r);
    }

    /// No on-curve input reaches an exceptional step, but the folded check
    /// must reject if one did: adding an equal or opposite point zeroes Z,
    /// later steps keep it zero, and a zero Z matches nothing.
    #[test]
    fn exceptional_additions_leave_z_zero() {
        let mut rng = StdRng::seed_from_u64(0x7a65_726f_5f7a_7631);
        for _ in 0..16 {
            let q = G2Affine::generator()
                .mul_bigint(rng.random::<[u64; 4]>())
                .into_affine();
            let other = (q + G2Affine::generator()).into_affine();
            let scale = random2(&mut rng);
            assert_ne!(scale, ArkFq2::ZERO);
            for addend in [q, -q] {
                let mut state = Homogeneous {
                    x: ours2(q.x * scale),
                    y: ours2(q.y * scale),
                    z: ours2(scale),
                };
                let addend = (ours2(addend.x), ours2(addend.y));
                state.add(addend);
                assert_eq!(state.z, Fq2::ZERO);
                state.double();
                assert_eq!(state.z, Fq2::ZERO);
                state.add((ours2(other.x), ours2(other.y)));
                assert_eq!(state.z, Fq2::ZERO);
                assert!(!state.matches(addend));
            }
        }
    }

    fn check_state(actual: &Homogeneous, expected: G2Affine) {
        assert!(!expected.infinity);
        let z = ark2(actual.z);
        assert_ne!(z, ArkFq2::ZERO);
        check2(actual.x, expected.x * z);
        check2(actual.y, expected.y * z);
    }

    fn check_line(line: &Line, at: G2Affine, slope: ArkFq2) {
        // Affine line: y - slope*x + (slope*at.x-at.y).
        // Projective formulas may multiply all coefficients by a nonzero scale.
        let scale = ark2(line.y);
        assert_ne!(scale, ArkFq2::ZERO);
        check2(line.x, -slope * scale);
        check2(line.constant, (slope * at.x - at.y) * scale);
    }

    #[test]
    fn homogeneous_steps_and_lines_match_affine_geometry() {
        let mut rng = StdRng::seed_from_u64(0x6d69_6c6c_6572_7631);
        for _ in 0..16 {
            let q = G2Affine::generator()
                .mul_bigint(rng.random::<[u64; 4]>())
                .into_affine();
            let scale = random2(&mut rng);
            assert_ne!(scale, ArkFq2::ZERO);
            let mut state = Homogeneous {
                x: ours2(q.x * scale),
                y: ours2(q.y * scale),
                z: ours2(scale),
            };
            let mut point = q;
            for &digit in ATE_DIGITS.iter().rev().skip(1) {
                let slope =
                    ArkFq2::from(3) * point.x.square() * (point.y + point.y).inverse().unwrap();
                check_line(&state.double().for_geometry(), point, slope);
                point = (point.into_group() + point).into_affine();
                check_state(&state, point);
                if digit != 0 {
                    let addend = if digit == 1 { q } else { -q };
                    let slope = (point.y - addend.y) * (point.x - addend.x).inverse().unwrap();
                    check_line(&state.add((ours2(addend.x), ours2(addend.y))), point, slope);
                    point = (point.into_group() + addend).into_affine();
                    check_state(&state, point);
                }
            }
            let q1 = q.mul_bigint(ArkFq::MODULUS).into_affine();
            let q2 = q1.mul_bigint(ArkFq::MODULUS).into_affine();
            let actual_q1 = characteristic((ours2(q.x), ours2(q.y)));
            let actual_q2 = characteristic(actual_q1);
            check2(actual_q1.0, q1.x);
            check2(actual_q1.1, q1.y);
            check2(actual_q2.0, q2.x);
            check2(actual_q2.1, q2.y);
            for addend in [q1, -q2] {
                let slope = (point.y - addend.y) * (point.x - addend.x).inverse().unwrap();
                check_line(&state.add((ours2(addend.x), ours2(addend.y))), point, slope);
                point = (point.into_group() + addend).into_affine();
                check_state(&state, point);
            }
            let q3 = q2.mul_bigint(ArkFq::MODULUS).into_affine();
            assert_eq!(point, -q3);
            let actual_q3 = characteristic(actual_q2);
            assert!(state.matches((actual_q3.0, -actual_q3.1)));
            assert!(!state.matches(actual_q3));
        }
    }

    #[test]
    fn line_evaluation_matches_dense_product() {
        let mut rng = StdRng::seed_from_u64(0x6c69_6e65_5f65_7631);
        for _ in 0..128 {
            let y = random2(&mut rng);
            let x = random2(&mut rng);
            let c = random2(&mut rng);
            let px = ArkFq::from(rng.random::<u64>());
            let py = ArkFq::from(rng.random::<u64>());
            let accumulator = random12(&mut rng);
            let dense = ArkFq12::new(
                ArkFq6::new(
                    ArkFq2::new(y.c0 * py, y.c1 * py),
                    ArkFq2::ZERO,
                    ArkFq2::ZERO,
                ),
                ArkFq6::new(ArkFq2::new(x.c0 * px, x.c1 * px), c, ArkFq2::ZERO),
            );
            let line = Line {
                y: ours2(y),
                x: ours2(x),
                constant: ours2(c),
            };
            check12(
                line.apply(ours12(accumulator), &(raw(px), raw(py))),
                accumulator * dense,
            );
            let mut tangent = dense;
            tangent.c1.c0 *= ArkFq2::from(3u64);
            let tangent_line = DoubleLine {
                y: ours2(y),
                x_squared: ours2(x),
                constant: ours2(c),
            };
            check12(
                tangent_line.apply(ours12(accumulator), &(raw(px), raw(py))),
                accumulator * tangent,
            );
        }
    }
    #[test]
    fn paired_sparse_products_match_dense_arkworks_multiplication() {
        let dense = |c: [ArkFq2; 3]| {
            ArkFq12::new(
                ArkFq6::new(c[0], ArkFq2::ZERO, ArkFq2::ZERO),
                ArkFq6::new(c[1], c[2], ArkFq2::ZERO),
            )
        };
        let mut rng = StdRng::seed_from_u64(0x7370_6172_7365_5f32);
        for i in 0..128 {
            let mut a = core::array::from_fn(|_| random2(&mut rng));
            let mut b = core::array::from_fn(|_| random2(&mut rng));
            if i < 2 {
                a = [ArkFq2::ZERO; 3];
            }
            if i == 1 {
                a[0] = ArkFq2::ONE;
            }
            if i == 2 {
                b = [ArkFq2::ZERO; 3];
            }
            let expected = dense(a) * dense(b);
            let c = Fq12::product_034(&a.map(ours2), &b.map(ours2));
            let product = Fq12::new(Fq6::new(c[0], c[1], c[2]), Fq6::new(c[3], c[4], Fq2::ZERO));
            check12(product, expected);
            let accumulator = random12(&mut rng);
            check12(ours12(accumulator).mul_by_01234(&c), accumulator * expected);
        }
    }
}
