use crate::{
    encoding::{PodEdwardsPoint, PodRistrettoPoint},
    Version,
};

/// Performs point subtraction on the Edwards curve: `P1 - P2`.
///
/// Returns `None` if either point does not decompress.
pub fn curve25519_edwards_subtraction(
    _version: Version,
    left_point: &PodEdwardsPoint,
    right_point: &PodEdwardsPoint,
) -> Option<PodEdwardsPoint> {
    let left_point = left_point.decompress()?;
    let right_point = right_point.decompress()?;

    let result = left_point - right_point;
    Some(PodEdwardsPoint::compress(&result))
}

/// Performs point subtraction on the Ristretto group: `P1 - P2`.
///
/// Returns `None` if either point does not decompress.
pub fn curve25519_ristretto_subtraction(
    _version: Version,
    left_point: &PodRistrettoPoint,
    right_point: &PodRistrettoPoint,
) -> Option<PodRistrettoPoint> {
    let left_point = left_point.decompress()?;
    let right_point = right_point.decompress()?;

    let result = left_point - right_point;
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
        solana_ed25519::{
            constants::{ED25519_BASEPOINT_POINT, RISTRETTO_BASEPOINT_POINT},
            edwards::EdwardsPoint,
            ristretto::RistrettoPoint,
            traits::Identity,
        },
    };

    fn subtract_edwards(
        left: &PodEdwardsPoint,
        right: &PodEdwardsPoint,
    ) -> Option<PodEdwardsPoint> {
        curve25519_edwards_subtraction(Version::V0, left, right)
    }

    fn subtract_ristretto(
        left: &PodRistrettoPoint,
        right: &PodRistrettoPoint,
    ) -> Option<PodRistrettoPoint> {
        curve25519_ristretto_subtraction(Version::V0, left, right)
    }

    #[test]
    fn test_edwards_subtraction() {
        // identity
        let identity = PodEdwardsPoint::compress(&EdwardsPoint::identity());
        let point = PodEdwardsPoint([
            201, 179, 241, 122, 180, 185, 239, 50, 183, 52, 221, 0, 153, 195, 43, 18, 22, 38, 187,
            206, 179, 192, 210, 58, 53, 45, 150, 98, 89, 17, 158, 11,
        ]);

        assert_eq!(subtract_edwards(&point, &identity).unwrap(), point);

        // associativity
        let point_a = PodEdwardsPoint([
            33, 124, 71, 170, 117, 69, 151, 247, 59, 12, 95, 125, 133, 166, 64, 5, 2, 27, 90, 27,
            200, 167, 59, 164, 52, 54, 52, 200, 29, 13, 34, 213,
        ]);
        let point_b = PodEdwardsPoint([
            70, 222, 137, 221, 253, 204, 71, 51, 78, 8, 124, 1, 67, 200, 102, 225, 122, 228, 111,
            183, 129, 14, 131, 210, 212, 95, 109, 246, 55, 10, 159, 91,
        ]);
        let point_c = PodEdwardsPoint([
            72, 60, 66, 143, 59, 197, 111, 36, 181, 137, 25, 97, 157, 201, 247, 215, 123, 83, 220,
            250, 154, 150, 180, 192, 196, 28, 215, 137, 34, 247, 39, 129,
        ]);

        assert_eq!(
            subtract_edwards(&subtract_edwards(&point_a, &point_b).unwrap(), &point_c),
            subtract_edwards(
                &point_a,
                &curve25519_edwards_addition(Version::V0, &point_b, &point_c).unwrap()
            ),
        );

        // negation
        let point = PodEdwardsPoint::compress(&ED25519_BASEPOINT_POINT);
        let point_negated = PodEdwardsPoint::compress(&-ED25519_BASEPOINT_POINT);

        assert_eq!(point_negated, subtract_edwards(&identity, &point).unwrap());
    }

    #[test]
    fn test_ristretto_subtraction() {
        // identity
        let identity = PodRistrettoPoint::compress(&RistrettoPoint::identity());
        let point = PodRistrettoPoint([
            210, 174, 124, 127, 67, 77, 11, 114, 71, 63, 168, 136, 113, 20, 141, 228, 195, 254,
            232, 229, 220, 249, 213, 232, 61, 238, 152, 249, 83, 225, 206, 16,
        ]);

        assert_eq!(subtract_ristretto(&point, &identity).unwrap(), point);

        // associativity
        let point_a = PodRistrettoPoint([
            208, 165, 125, 204, 2, 100, 218, 17, 170, 194, 23, 9, 102, 156, 134, 136, 217, 190, 98,
            34, 183, 194, 228, 153, 92, 11, 108, 103, 28, 57, 88, 15,
        ]);
        let point_b = PodRistrettoPoint([
            208, 241, 72, 163, 73, 53, 32, 174, 54, 194, 71, 8, 70, 181, 244, 199, 93, 147, 99,
            231, 162, 127, 25, 40, 39, 19, 140, 132, 112, 212, 145, 108,
        ]);
        let point_c = PodRistrettoPoint([
            250, 61, 200, 25, 195, 15, 144, 179, 24, 17, 252, 167, 247, 44, 47, 41, 104, 237, 49,
            137, 231, 173, 86, 106, 121, 249, 245, 247, 70, 188, 31, 49,
        ]);

        assert_eq!(
            subtract_ristretto(&subtract_ristretto(&point_a, &point_b).unwrap(), &point_c),
            subtract_ristretto(
                &point_a,
                &curve25519_ristretto_addition(Version::V0, &point_b, &point_c).unwrap()
            ),
        );

        // negation
        let point = PodRistrettoPoint::compress(&RISTRETTO_BASEPOINT_POINT);
        let point_negated = PodRistrettoPoint::compress(&-RISTRETTO_BASEPOINT_POINT);

        assert_eq!(
            point_negated,
            subtract_ristretto(&identity, &point).unwrap()
        );
    }

    #[test]
    fn test_edwards_subtraction_vectors() {
        for case in EDWARDS_SUBTRACTION_CASES {
            let result =
                subtract_edwards(&PodEdwardsPoint(case.left), &PodEdwardsPoint(case.right));
            assert_eq!(
                result,
                case.expected.map(PodEdwardsPoint),
                "Edwards subtraction: {}",
                case.name,
            );
        }
    }

    #[test]
    fn test_ristretto_subtraction_vectors() {
        for case in RISTRETTO_SUBTRACTION_CASES {
            let result = subtract_ristretto(
                &PodRistrettoPoint(case.left),
                &PodRistrettoPoint(case.right),
            );
            assert_eq!(
                result,
                case.expected.map(PodRistrettoPoint),
                "Ristretto subtraction: {}",
                case.name,
            );
        }
    }
}
