use crate::{
    encoding::{PodEdwardsPoint, PodRistrettoPoint},
    Version,
};

/// Validates that an encoding decompresses to a point on the Edwards curve.
pub fn curve25519_edwards_point_validation(_version: Version, point: &PodEdwardsPoint) -> bool {
    point.decompress().is_some()
}

/// Validates that an encoding decompresses to a Ristretto point.
pub fn curve25519_ristretto_point_validation(_version: Version, point: &PodRistrettoPoint) -> bool {
    point.decompress().is_some()
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::test_vectors::*,
        solana_ed25519::constants::{ED25519_BASEPOINT_POINT, RISTRETTO_BASEPOINT_POINT},
    };

    #[test]
    fn test_edwards_validation() {
        let pod = PodEdwardsPoint::compress(&ED25519_BASEPOINT_POINT);
        assert!(curve25519_edwards_point_validation(Version::V0, &pod));

        let invalid_bytes = [
            120, 140, 152, 233, 41, 227, 203, 27, 87, 115, 25, 251, 219, 5, 84, 148, 117, 38, 84,
            60, 87, 144, 161, 146, 42, 34, 91, 155, 158, 189, 121, 79,
        ];

        assert!(!curve25519_edwards_point_validation(
            Version::V0,
            &PodEdwardsPoint(invalid_bytes)
        ));
    }

    #[test]
    fn test_ristretto_validation() {
        let pod = PodRistrettoPoint::compress(&RISTRETTO_BASEPOINT_POINT);
        assert!(curve25519_ristretto_point_validation(Version::V0, &pod));

        let invalid_bytes = [
            120, 140, 152, 233, 41, 227, 203, 27, 87, 115, 25, 251, 219, 5, 84, 148, 117, 38, 84,
            60, 87, 144, 161, 146, 42, 34, 91, 155, 158, 189, 121, 79,
        ];

        assert!(!curve25519_ristretto_point_validation(
            Version::V0,
            &PodRistrettoPoint(invalid_bytes)
        ));
    }

    #[test]
    fn test_edwards_validation_vectors() {
        for case in EDWARDS_VALIDATION_CASES {
            let result =
                curve25519_edwards_point_validation(Version::V0, &PodEdwardsPoint(case.point));
            assert_eq!(result, case.expected, "Edwards validation: {}", case.name);
        }
    }

    #[test]
    fn test_ristretto_validation_vectors() {
        for case in RISTRETTO_VALIDATION_CASES {
            let result =
                curve25519_ristretto_point_validation(Version::V0, &PodRistrettoPoint(case.point));
            assert_eq!(result, case.expected, "Ristretto validation: {}", case.name);
        }
    }
}
