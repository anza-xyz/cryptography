//! Plonky3 AIR definition for the seed chain: two SHA-512 compressions, then the
//! scalar multiplication that turns the last digest into the public key.
//!
//! The layout and the constraints live in the `no_std` crate [`ed25519_pokos_air`], which
//! the on-chain verifier shares.  This module adds what only the prover needs: the periodic
//! columns and the trace builders.  The documentation of the layout is in that crate.
//!
//! ## Trace layout (`AIR_WIDTH` columns)
//!
//! Each SHA-512 segment takes `SEGMENT_ROWS` rows:
//!
//! | Row of a segment | Role |
//! |------------------|------|
//! | 0 – 79           | One SHA-512 compression round per row |
//! | 80               | Post-round-80 working state (before feed-forward) |
//!
//! The two segments follow one another without gaps.  The scalar multiplication comes
//! next; the `scalar_mul` module describes its rows.  The rest of the power-of-two trace
//! is padding, where no selector is set and nothing is computed.
//!
//! ## Soundness of the additions
//!
//! Words are added limb by limb with explicit carries.  Each such constraint has the form
//! `out + 2¹⁶·carry = terms + carry_in` over the field.  Every term and `out` is a 16-bit
//! value — a limb packed from bit columns, a limb copied from one, or a public constant —
//! and the carry is packed from bit columns wide enough for the largest possible sum.  Both
//! sides therefore stay far below the field modulus, the equation holds over the integers,
//! and `out` and `carry` are the unique quotient and remainder of the sum by 2¹⁶.
//!
//! ## Public values
//!
//! The seed-chain statement exposes [`PUBLIC_VALUE_COUNT`] public values: the 8
//! pre-feed-forward words of the commit segment, each as four 16-bit limbs, then the
//! public key as the limbs of its `y` coordinate and the parity of its `x`.
//! A whole 64-bit word does not fit in a field element, so binding the limbs is what
//! pins every bit of the digest. The verifier reconstructs the SHA-512 digest
//! externally by adding the standard initial state word-wise modulo 2⁶⁴, so the AIR
//! does **not** constrain the feed-forward addition of the commit segment.
//!
//! ## Periodic columns
//!
//! Everything public that varies by row is a periodic column rather than a committed
//! trace, so it costs nothing in the proof: the prover and the verifier each evaluate it
//! from the AIR.  The periodic columns carry:
//! * The round constant `K[i]` for each round row.
//! * `W[0..15]` for the initial 16 rows, except the four private payload words.
//! * Selector columns controlling which constraint groups and seed-chain roles are active.
//! * The table of base-point multiples that the scalar multiplication adds from.
//!
//! Their period is the whole trace, because the fixed message words differ per segment.
//! The initial working state is the same in every segment and enters the constraints as
//! plain constants.
//!
//! The seed-chain-specific trace assembly is split into `air/seed_chain.rs` so this file
//! can stay focused on the SHA-512 round constraints and base trace layout.

mod scalar_mul_periodic;
mod scalar_mul_trace;
mod seed_chain;
mod trace_builder;

use std::borrow::Cow;
use std::sync::LazyLock;

use ed25519_pokos_air::SeedChainConstraints;
use ed25519_pokos_air::columns::AIR_WIDTH;
use ed25519_pokos_air::scalar_mul::PERIODIC_WIDTH;
use p3_air::{Air, AirBuilder, BaseAir};
use p3_koala_bear::KoalaBear;
use p3_matrix::dense::RowMajorMatrix;

pub(crate) use ed25519_pokos_air::PUBLIC_VALUE_COUNT;
pub use ed25519_pokos_air::{TRACE_COLS, TRACE_ROWS};

/// The Plonky3 AIR for the seed chain.
///
/// `SeedChainAir` implements the [`Air`] trait and holds the periodic columns: the 80
/// round constants, the fixed block words of each segment, the base-point table and
/// selector metadata.  All of it is public and fixed by the protocol, so the prover and
/// the verifier build the same AIR without exchanging anything.
#[derive(Clone, Debug)]
pub(crate) struct SeedChainAir {
    periodic: &'static [Vec<KoalaBear>],
}

impl SeedChainAir {
    /// The AIR that proves the seed chain.
    ///
    /// The periodic columns are built once per process: the base-point table makes them
    /// too costly to rebuild for every proof.
    pub(crate) fn seed_chain() -> Self {
        static PERIODIC: LazyLock<Vec<Vec<KoalaBear>>> =
            LazyLock::new(seed_chain::build_periodic_columns);
        Self {
            periodic: &PERIODIC,
        }
    }
}

impl BaseAir<KoalaBear> for SeedChainAir {
    fn width(&self) -> usize {
        AIR_WIDTH
    }

    fn num_periodic_columns(&self) -> usize {
        PERIODIC_WIDTH
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<KoalaBear>]> {
        Cow::Borrowed(self.periodic)
    }

    fn num_public_values(&self) -> usize {
        PUBLIC_VALUE_COUNT
    }
}

impl<AB> Air<AB> for SeedChainAir
where
    AB: AirBuilder<F = KoalaBear>,
{
    fn eval(&self, builder: &mut AB) {
        SeedChainConstraints.eval(builder);
    }
}

/// The trace of one seed chain, and the public values it leads to.
pub(crate) struct SeedChainTrace {
    pub(crate) trace: RowMajorMatrix<KoalaBear>,
    pub(crate) public_values: [KoalaBear; PUBLIC_VALUE_COUNT],
}

pub(crate) use seed_chain::build_seed_chain_trace;

/// The periodic columns of the seed-chain AIR.
pub(crate) fn seed_chain_periodic_columns() -> &'static [Vec<KoalaBear>] {
    SeedChainAir::seed_chain().periodic
}
