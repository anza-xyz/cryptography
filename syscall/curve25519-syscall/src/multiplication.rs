use crate::{
    encoding::{PodEdwardsPoint, PodRistrettoPoint, PodScalar},
    Version,
};

/// Performs scalar multiplication on the Edwards curve: `s * P`.
///
/// Returns `None` if the scalar is not canonical or the point does not decompress.
pub fn curve25519_edwards_multiplication(
    _version: Version,
    scalar: &PodScalar,
    point: &PodEdwardsPoint,
) -> Option<PodEdwardsPoint> {
    let scalar = scalar.to_scalar()?;
    let point = point.decompress()?;

    let result = scalar * point;
    Some(PodEdwardsPoint::compress(&result))
}

/// Performs scalar multiplication on the Ristretto group: `s * P`.
///
/// Returns `None` if the scalar is not canonical or the point does not decompress.
pub fn curve25519_ristretto_multiplication(
    _version: Version,
    scalar: &PodScalar,
    point: &PodRistrettoPoint,
) -> Option<PodRistrettoPoint> {
    let scalar = scalar.to_scalar()?;
    let point = point.decompress()?;

    let result = scalar * point;
    Some(PodRistrettoPoint::compress(&result))
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{
            addition::{curve25519_edwards_addition, curve25519_ristretto_addition},
            test_vectors::*,
        },
    };

    fn multiply_edwards(scalar: &PodScalar, point: &PodEdwardsPoint) -> Option<PodEdwardsPoint> {
        curve25519_edwards_multiplication(Version::V0, scalar, point)
    }

    fn multiply_ristretto(
        scalar: &PodScalar,
        point: &PodRistrettoPoint,
    ) -> Option<PodRistrettoPoint> {
        curve25519_ristretto_multiplication(Version::V0, scalar, point)
    }

    #[test]
    fn test_edwards_multiplication() {
        let scalar_a = PodScalar([
            72, 191, 131, 55, 85, 86, 54, 60, 116, 10, 39, 130, 180, 3, 90, 227, 47, 228, 252, 99,
            151, 71, 118, 29, 34, 102, 117, 114, 120, 50, 57, 8,
        ]);
        let point_x = PodEdwardsPoint([
            176, 121, 6, 191, 108, 161, 206, 141, 73, 14, 235, 97, 49, 68, 48, 112, 98, 215, 145,
            208, 44, 188, 70, 10, 180, 124, 230, 15, 98, 165, 104, 85,
        ]);
        let point_y = PodEdwardsPoint([
            174, 86, 89, 208, 236, 123, 223, 128, 75, 54, 228, 232, 220, 100, 205, 108, 237, 97,
            105, 79, 74, 192, 67, 224, 185, 23, 157, 116, 216, 151, 223, 81,
        ]);

        let ax = multiply_edwards(&scalar_a, &point_x).unwrap();
        let ay = multiply_edwards(&scalar_a, &point_y).unwrap();

        assert_eq!(
            curve25519_edwards_addition(Version::V0, &ax, &ay),
            multiply_edwards(
                &scalar_a,
                &curve25519_edwards_addition(Version::V0, &point_x, &point_y).unwrap()
            ),
        );
    }

    #[test]
    fn test_ristretto_multiplication() {
        let scalar_x = PodScalar([
            254, 198, 23, 138, 67, 243, 184, 110, 236, 115, 236, 205, 205, 215, 79, 114, 45, 250,
            78, 137, 3, 107, 136, 237, 49, 126, 117, 223, 37, 191, 88, 6,
        ]);
        let point_a = PodRistrettoPoint([
            68, 80, 232, 181, 241, 77, 60, 81, 154, 51, 173, 35, 98, 234, 149, 37, 1, 39, 191, 201,
            193, 48, 88, 189, 97, 126, 63, 35, 144, 145, 203, 31,
        ]);
        let point_b = PodRistrettoPoint([
            200, 236, 1, 12, 244, 130, 226, 214, 28, 125, 43, 163, 222, 234, 81, 213, 201, 156, 31,
            4, 167, 132, 240, 76, 164, 18, 45, 20, 48, 85, 206, 121,
        ]);

        let ax = multiply_ristretto(&scalar_x, &point_a).unwrap();
        let bx = multiply_ristretto(&scalar_x, &point_b).unwrap();

        assert_eq!(
            curve25519_ristretto_addition(Version::V0, &ax, &bx),
            multiply_ristretto(
                &scalar_x,
                &curve25519_ristretto_addition(Version::V0, &point_a, &point_b).unwrap()
            ),
        );
    }

    #[test]
    fn test_edwards_multiplication_vectors() {
        for case in EDWARDS_MULTIPLICATION_CASES {
            let result = multiply_edwards(&PodScalar(case.scalar), &PodEdwardsPoint(case.point));
            assert_eq!(
                result,
                case.expected.map(PodEdwardsPoint),
                "Edwards multiplication: {}",
                case.name,
            );
        }
    }

    #[test]
    fn test_ristretto_multiplication_vectors() {
        for case in RISTRETTO_MULTIPLICATION_CASES {
            let result =
                multiply_ristretto(&PodScalar(case.scalar), &PodRistrettoPoint(case.point));
            assert_eq!(
                result,
                case.expected.map(PodRistrettoPoint),
                "Ristretto multiplication: {}",
                case.name,
            );
        }
    }
}
