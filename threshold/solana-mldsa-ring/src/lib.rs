//! Ring arithmetic, sampling and FIPS 204 encodings for threshold ML-DSA.
//!
//! RustCrypto's `ml-dsa` keeps its algebra private, so the pieces a threshold
//! protocol needs (`A*y`, `HighBits`, `MakeHint`, `ExpandA`, ...) live here.
//! The crate is checked against `ml-dsa` in its integration tests.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod ct;
pub mod encode;
pub mod fips;
pub mod ntt;
pub mod params;
pub mod poly;
pub mod rounding;
pub mod sample;

pub use params::{Level, MlDsaParams, N, Q};
pub use poly::{Matrix, Poly, PolyVec};
