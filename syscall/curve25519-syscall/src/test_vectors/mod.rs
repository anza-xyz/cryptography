//! Test vectors for the edge cases of each operation.
//!
//! The expected values were generated with `solana-curve25519` 4.0.1 on `curve25519-dalek` 4.1.3,
//! the implementation that this crate replaces in the Agave validator.

pub use {
    addition::*, multiplication::*, multiscalar_multiplication::*, subtraction::*, validation::*,
};

pub mod addition;
pub mod multiplication;
pub mod multiscalar_multiplication;
pub mod subtraction;
pub mod validation;

pub struct ValidationCase {
    pub name: &'static str,
    pub point: [u8; 32],
    pub expected: bool,
}

/// An addition or a subtraction.
pub struct GroupOperationCase {
    pub name: &'static str,
    pub left: [u8; 32],
    pub right: [u8; 32],
    pub expected: Option<[u8; 32]>,
}

pub struct MultiplicationCase {
    pub name: &'static str,
    pub scalar: [u8; 32],
    pub point: [u8; 32],
    pub expected: Option<[u8; 32]>,
}

pub struct MultiscalarMultiplicationCase {
    pub name: &'static str,
    pub scalars: &'static [[u8; 32]],
    pub points: &'static [[u8; 32]],
    pub expected: Option<[u8; 32]>,
}
