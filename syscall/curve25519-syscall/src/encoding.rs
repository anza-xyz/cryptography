use {
    bytemuck_derive::{Pod, Zeroable},
    solana_ed25519::{
        edwards::{CompressedEdwardsY, EdwardsPoint},
        ristretto::{CompressedRistretto, RistrettoPoint},
        scalar::Scalar,
    },
};

/// Compressed Edwards point (32 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Pod, Zeroable)]
#[repr(transparent)]
pub struct PodEdwardsPoint(pub [u8; 32]);

impl PodEdwardsPoint {
    pub(crate) fn decompress(&self) -> Option<EdwardsPoint> {
        CompressedEdwardsY(self.0).decompress()
    }

    pub(crate) fn compress(point: &EdwardsPoint) -> Self {
        Self(point.compress().to_bytes())
    }
}

/// Compressed Ristretto point (32 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Pod, Zeroable)]
#[repr(transparent)]
pub struct PodRistrettoPoint(pub [u8; 32]);

impl PodRistrettoPoint {
    pub(crate) fn decompress(&self) -> Option<RistrettoPoint> {
        CompressedRistretto(self.0).decompress()
    }

    pub(crate) fn compress(point: &RistrettoPoint) -> Self {
        Self(point.compress().to_bytes())
    }
}

/// Scalar (32 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Pod, Zeroable)]
#[repr(transparent)]
pub struct PodScalar(pub [u8; 32]);

impl PodScalar {
    /// Rejects encodings that are not reduced modulo the group order.
    pub(crate) fn to_scalar(self) -> Option<Scalar> {
        Scalar::from_canonical_bytes(self.0).into()
    }
}
