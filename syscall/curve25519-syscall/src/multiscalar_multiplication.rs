use {
    crate::{
        encoding::{PodEdwardsPoint, PodRistrettoPoint, PodScalar},
        Version,
    },
    solana_ed25519::{
        edwards::EdwardsPoint, ristretto::RistrettoPoint, traits::VartimeMultiscalarMul,
    },
};

/// Performs multiscalar multiplication on the Edwards curve: `s_1 * P_1 + ... + s_n * P_n`.
///
/// Returns `None` if a scalar is not canonical, if a point does not decompress, or if the number
/// of scalars differs from the number of points.
pub fn curve25519_edwards_multiscalar_multiplication(
    _version: Version,
    scalars: &[PodScalar],
    points: &[PodEdwardsPoint],
) -> Option<PodEdwardsPoint> {
    // `optional_multiscalar_mul` panics on inputs of different lengths
    if scalars.len() != points.len() {
        return None;
    }

    let scalars = scalars
        .iter()
        .map(|scalar| scalar.to_scalar())
        .collect::<Option<Vec<_>>>()?;

    EdwardsPoint::optional_multiscalar_mul(scalars, points.iter().map(PodEdwardsPoint::decompress))
        .map(|result| PodEdwardsPoint::compress(&result))
}

/// Performs multiscalar multiplication on the Ristretto group: `s_1 * P_1 + ... + s_n * P_n`.
///
/// Returns `None` if a scalar is not canonical, if a point does not decompress, or if the number
/// of scalars differs from the number of points.
pub fn curve25519_ristretto_multiscalar_multiplication(
    _version: Version,
    scalars: &[PodScalar],
    points: &[PodRistrettoPoint],
) -> Option<PodRistrettoPoint> {
    // `optional_multiscalar_mul` panics on inputs of different lengths
    if scalars.len() != points.len() {
        return None;
    }

    let scalars = scalars
        .iter()
        .map(|scalar| scalar.to_scalar())
        .collect::<Option<Vec<_>>>()?;

    RistrettoPoint::optional_multiscalar_mul(
        scalars,
        points.iter().map(PodRistrettoPoint::decompress),
    )
    .map(|result| PodRistrettoPoint::compress(&result))
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{
            addition::{curve25519_edwards_addition, curve25519_ristretto_addition},
            multiplication::{
                curve25519_edwards_multiplication, curve25519_ristretto_multiplication,
            },
            test_vectors::*,
        },
        solana_ed25519::{
            constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION, RISTRETTO_BASEPOINT_POINT},
            scalar::Scalar,
            traits::Identity,
        },
    };

    fn scalar_from_u64(value: u64) -> PodScalar {
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&value.to_le_bytes());
        PodScalar(bytes)
    }

    /// Scalars that use the full width of the scalar field, built like the ones in
    /// `test_vartime_pippenger` of `solana-ed25519`.
    fn full_width_scalars(count: u64) -> Vec<PodScalar> {
        let x = Scalar::from(2128506u64).invert();
        let y = Scalar::from(4443282u64).invert();
        (0..count)
            .map(|i| PodScalar((x + Scalar::from(i) * y).to_bytes()))
            .collect()
    }

    fn edwards_points(count: u64) -> Vec<PodEdwardsPoint> {
        let base = PodEdwardsPoint::compress(&ED25519_BASEPOINT_POINT);
        (1001..1001 + count)
            .map(|i| {
                curve25519_edwards_multiplication(Version::V0, &scalar_from_u64(i), &base).unwrap()
            })
            .collect()
    }

    fn ristretto_points(count: u64) -> Vec<PodRistrettoPoint> {
        let base = PodRistrettoPoint::compress(&RISTRETTO_BASEPOINT_POINT);
        (1001..1001 + count)
            .map(|i| {
                curve25519_ristretto_multiplication(Version::V0, &scalar_from_u64(i), &base)
                    .unwrap()
            })
            .collect()
    }

    /// The sum of the single multiplications.
    fn edwards_sum(scalars: &[PodScalar], points: &[PodEdwardsPoint]) -> PodEdwardsPoint {
        let mut sum = PodEdwardsPoint::compress(&EdwardsPoint::identity());
        for (scalar, point) in scalars.iter().zip(points) {
            let term = curve25519_edwards_multiplication(Version::V0, scalar, point).unwrap();
            sum = curve25519_edwards_addition(Version::V0, &sum, &term).unwrap();
        }
        sum
    }

    /// The sum of the single multiplications.
    fn ristretto_sum(scalars: &[PodScalar], points: &[PodRistrettoPoint]) -> PodRistrettoPoint {
        let mut sum = PodRistrettoPoint::compress(&RistrettoPoint::identity());
        for (scalar, point) in scalars.iter().zip(points) {
            let term = curve25519_ristretto_multiplication(Version::V0, scalar, point).unwrap();
            sum = curve25519_ristretto_addition(Version::V0, &sum, &term).unwrap();
        }
        sum
    }

    #[test]
    fn test_edwards_multiscalar_multiplication() {
        let scalar = PodScalar([
            205, 73, 127, 173, 83, 80, 190, 66, 202, 3, 237, 77, 52, 223, 238, 70, 80, 242, 24, 87,
            111, 84, 49, 63, 194, 76, 202, 108, 62, 240, 83, 15,
        ]);
        let point = PodEdwardsPoint([
            222, 174, 184, 139, 143, 122, 253, 96, 0, 207, 120, 157, 112, 38, 54, 189, 91, 144, 78,
            111, 111, 122, 140, 183, 65, 250, 191, 133, 6, 42, 212, 93,
        ]);

        let basic_product = curve25519_edwards_multiplication(Version::V0, &scalar, &point);
        let msm_product =
            curve25519_edwards_multiscalar_multiplication(Version::V0, &[scalar], &[point]);

        assert!(basic_product.is_some());
        assert_eq!(basic_product, msm_product);

        let scalar_a = PodScalar([
            246, 154, 34, 110, 31, 185, 50, 1, 252, 194, 163, 56, 211, 18, 101, 192, 57, 225, 207,
            69, 19, 84, 231, 118, 137, 175, 148, 218, 106, 212, 69, 9,
        ]);
        let scalar_b = PodScalar([
            27, 58, 126, 136, 253, 178, 176, 245, 246, 55, 15, 202, 35, 183, 66, 199, 134, 187,
            169, 154, 66, 120, 169, 193, 75, 4, 33, 241, 126, 227, 59, 3,
        ]);
        let point_x = PodEdwardsPoint([
            252, 31, 230, 46, 173, 95, 144, 148, 158, 157, 63, 10, 8, 68, 58, 176, 142, 192, 168,
            53, 61, 105, 194, 166, 43, 56, 246, 236, 28, 146, 114, 133,
        ]);
        let point_y = PodEdwardsPoint([
            10, 111, 8, 236, 97, 189, 124, 69, 89, 176, 222, 39, 199, 253, 111, 11, 248, 186, 128,
            90, 120, 128, 248, 210, 232, 183, 93, 104, 111, 150, 7, 241,
        ]);

        let ax = curve25519_edwards_multiplication(Version::V0, &scalar_a, &point_x).unwrap();
        let by = curve25519_edwards_multiplication(Version::V0, &scalar_b, &point_y).unwrap();
        let basic_product = curve25519_edwards_addition(Version::V0, &ax, &by);
        let msm_product = curve25519_edwards_multiscalar_multiplication(
            Version::V0,
            &[scalar_a, scalar_b],
            &[point_x, point_y],
        );

        assert!(basic_product.is_some());
        assert_eq!(basic_product, msm_product);
    }

    #[test]
    fn test_ristretto_multiscalar_multiplication() {
        let scalar = PodScalar([
            123, 108, 109, 66, 154, 185, 88, 122, 178, 43, 17, 154, 201, 223, 31, 238, 59, 215, 71,
            154, 215, 143, 177, 158, 9, 136, 32, 223, 139, 13, 133, 5,
        ]);
        let point = PodRistrettoPoint([
            158, 2, 130, 90, 148, 36, 172, 155, 86, 196, 74, 139, 30, 98, 44, 225, 155, 207, 135,
            111, 238, 167, 235, 67, 234, 125, 0, 227, 146, 31, 24, 113,
        ]);

        let basic_product = curve25519_ristretto_multiplication(Version::V0, &scalar, &point);
        let msm_product =
            curve25519_ristretto_multiscalar_multiplication(Version::V0, &[scalar], &[point]);

        assert!(basic_product.is_some());
        assert_eq!(basic_product, msm_product);

        let scalar_a = PodScalar([
            8, 161, 219, 155, 192, 137, 153, 26, 27, 40, 30, 17, 124, 194, 26, 41, 32, 7, 161, 45,
            212, 198, 212, 81, 133, 185, 164, 85, 95, 232, 106, 10,
        ]);
        let scalar_b = PodScalar([
            135, 207, 106, 208, 107, 127, 46, 82, 66, 22, 136, 125, 105, 62, 69, 34, 213, 210, 17,
            196, 120, 114, 238, 237, 149, 170, 5, 243, 54, 77, 172, 12,
        ]);
        let point_x = PodRistrettoPoint([
            130, 35, 97, 25, 18, 199, 33, 239, 85, 143, 119, 111, 49, 51, 224, 40, 167, 185, 240,
            179, 25, 194, 213, 41, 14, 155, 104, 18, 181, 197, 15, 112,
        ]);
        let point_y = PodRistrettoPoint([
            152, 156, 155, 197, 152, 232, 92, 206, 219, 159, 193, 134, 121, 128, 139, 36, 56, 191,
            51, 143, 72, 204, 87, 76, 110, 124, 101, 96, 238, 158, 42, 108,
        ]);

        let ax = curve25519_ristretto_multiplication(Version::V0, &scalar_a, &point_x).unwrap();
        let by = curve25519_ristretto_multiplication(Version::V0, &scalar_b, &point_y).unwrap();
        let basic_product = curve25519_ristretto_addition(Version::V0, &ax, &by);
        let msm_product = curve25519_ristretto_multiscalar_multiplication(
            Version::V0,
            &[scalar_a, scalar_b],
            &[point_x, point_y],
        );

        assert!(basic_product.is_some());
        assert_eq!(basic_product, msm_product);
    }

    #[test]
    fn test_edwards_multiscalar_multiplication_mismatched_lengths() {
        let scalar = scalar_from_u64(2);
        let point = PodEdwardsPoint::compress(&ED25519_BASEPOINT_POINT);

        for (scalars, points) in [
            (&[scalar; 2][..], &[point; 1][..]),
            (&[scalar; 1][..], &[point; 2][..]),
            (&[scalar; 1][..], &[][..]),
            (&[][..], &[point; 1][..]),
        ] {
            assert_eq!(
                curve25519_edwards_multiscalar_multiplication(Version::V0, scalars, points),
                None,
            );
        }
    }

    #[test]
    fn test_ristretto_multiscalar_multiplication_mismatched_lengths() {
        let scalar = scalar_from_u64(2);
        let point = PodRistrettoPoint::compress(&RISTRETTO_BASEPOINT_POINT);

        for (scalars, points) in [
            (&[scalar; 2][..], &[point; 1][..]),
            (&[scalar; 1][..], &[point; 2][..]),
            (&[scalar; 1][..], &[][..]),
            (&[][..], &[point; 1][..]),
        ] {
            assert_eq!(
                curve25519_ristretto_multiscalar_multiplication(Version::V0, scalars, points),
                None,
            );
        }
    }

    // `optional_multiscalar_mul` switches from the Straus to the Pippenger algorithm at 190
    // terms, and Agave accepts up to 512.
    #[test]
    fn test_edwards_multiscalar_multiplication_sizes() {
        let scalars = full_width_scalars(512);
        let points = edwards_points(512);

        for size in [3, 189, 190, 191, 512] {
            let (scalars, points) = (&scalars[..size], &points[..size]);
            assert_eq!(
                curve25519_edwards_multiscalar_multiplication(Version::V0, scalars, points),
                Some(edwards_sum(scalars, points)),
                "Edwards multiscalar multiplication of {size} terms",
            );
        }
    }

    #[test]
    fn test_ristretto_multiscalar_multiplication_sizes() {
        let scalars = full_width_scalars(512);
        let points = ristretto_points(512);

        for size in [3, 189, 190, 191, 512] {
            let (scalars, points) = (&scalars[..size], &points[..size]);
            assert_eq!(
                curve25519_ristretto_multiscalar_multiplication(Version::V0, scalars, points),
                Some(ristretto_sum(scalars, points)),
                "Ristretto multiscalar multiplication of {size} terms",
            );
        }
    }

    // The Pippenger algorithm decodes the points in its own code, and the test vectors only
    // reach the Straus algorithm.
    #[test]
    fn test_edwards_multiscalar_multiplication_pippenger_points() {
        let scalars = full_width_scalars(190);
        let mut points = edwards_points(190);
        points[7] = PodEdwardsPoint::compress(&EIGHT_TORSION[1]);
        points[100] = PodEdwardsPoint::compress(&(ED25519_BASEPOINT_POINT + EIGHT_TORSION[1]));

        assert_eq!(
            curve25519_edwards_multiscalar_multiplication(Version::V0, &scalars, &points),
            Some(edwards_sum(&scalars, &points)),
        );

        // y = 2 is not on the curve
        let mut not_on_curve = [0u8; 32];
        not_on_curve[0] = 2;
        points[189] = PodEdwardsPoint(not_on_curve);

        assert!(points[189].decompress().is_none());
        assert_eq!(
            curve25519_edwards_multiscalar_multiplication(Version::V0, &scalars, &points),
            None,
        );
    }

    #[test]
    fn test_ristretto_multiscalar_multiplication_pippenger_points() {
        let scalars = full_width_scalars(190);
        let mut points = ristretto_points(190);

        // s = 1 is a negative field element
        let mut negative = [0u8; 32];
        negative[0] = 1;
        points[189] = PodRistrettoPoint(negative);

        assert!(points[189].decompress().is_none());
        assert_eq!(
            curve25519_ristretto_multiscalar_multiplication(Version::V0, &scalars, &points),
            None,
        );
    }

    #[test]
    fn test_edwards_multiscalar_multiplication_vectors() {
        for case in EDWARDS_MULTISCALAR_MULTIPLICATION_CASES {
            let scalars: Vec<_> = case.scalars.iter().copied().map(PodScalar).collect();
            let points: Vec<_> = case.points.iter().copied().map(PodEdwardsPoint).collect();
            let result =
                curve25519_edwards_multiscalar_multiplication(Version::V0, &scalars, &points);
            assert_eq!(
                result,
                case.expected.map(PodEdwardsPoint),
                "Edwards multiscalar multiplication: {}",
                case.name,
            );
        }
    }

    #[test]
    fn test_ristretto_multiscalar_multiplication_vectors() {
        for case in RISTRETTO_MULTISCALAR_MULTIPLICATION_CASES {
            let scalars: Vec<_> = case.scalars.iter().copied().map(PodScalar).collect();
            let points: Vec<_> = case.points.iter().copied().map(PodRistrettoPoint).collect();
            let result =
                curve25519_ristretto_multiscalar_multiplication(Version::V0, &scalars, &points);
            assert_eq!(
                result,
                case.expected.map(PodRistrettoPoint),
                "Ristretto multiscalar multiplication: {}",
                case.name,
            );
        }
    }
}
