//! Scheme-agnostic interface for round-based threshold signatures.
//!
//! A [`ThresholdScheme`] describes the *messages and state transitions* of a
//! signing protocol and performs no I/O. Per-party session state is moved
//! (not borrowed) from one round to the next, so a nonce committed in round 1
//! can be consumed at most once. Transport, persistence and signer selection
//! are the caller's job.
//!
//! The shape is commit, reveal, respond, then a public combine. Schemes with
//! fewer rounds (such as FROST) use `()` for the messages they do not need.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::BTreeMap;

use rand_core::CryptoRngCore;

/// Index of a party, `0..n`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PartyId(pub u16);

impl PartyId {
    /// The id as a `usize` index.
    pub fn index(self) -> usize {
        usize::from(self.0)
    }
}

/// One message per signer, keyed by sender.
pub type Broadcast<M> = BTreeMap<PartyId, M>;

/// Errors shared by all threshold schemes. Variants carrying a [`PartyId`] name the misbehaving party.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    /// The configuration or an input does not describe a valid instance.
    #[error("invalid parameters: {0}")]
    InvalidParameters(&'static str),
    /// The signer set is the wrong size, unsorted, repeated or out of range.
    #[error("invalid signer set: {0}")]
    InvalidSigners(&'static str),
    /// A required message from this party is absent.
    #[error("missing message from party {0:?}")]
    MissingMessage(PartyId),
    /// This party opened a commitment to a different value.
    #[error("party {0:?} opened a commitment that does not match")]
    CommitmentMismatch(PartyId),
    /// This party sent a message of the wrong shape or with out-of-range values.
    #[error("malformed message from party {0:?}")]
    MalformedMessage(PartyId),
    /// Bytes could not be parsed as the expected value.
    #[error("malformed encoding: {0}")]
    MalformedEncoding(&'static str),
    /// This party contributed something inconsistent with what honest parties derived.
    #[error("party {0:?} sent an inconsistent or dishonest contribution")]
    InvalidContribution(PartyId),
    /// This party's transcript signature is missing, invalid or over a different transcript.
    #[error("party {0:?} signed a different transcript or sent an invalid signature")]
    InvalidTranscriptSignature(PartyId),
    /// No repetition of this execution produced a valid signature; run again with fresh sessions.
    #[error("no signing attempt succeeded; retry with a fresh session")]
    NoValidAttempt,
    /// The signature or verifying key is malformed, or verification failed.
    #[error("signature verification failed")]
    InvalidSignature,
}

/// Result alias with this crate's [`Error`].
pub type Result<T> = core::result::Result<T, Error>;

/// Check that `signers` is a strictly increasing list of `threshold` valid ids below `n`.
pub fn validate_signers(signers: &[PartyId], threshold: usize, n: usize) -> Result<()> {
    if signers.len() != threshold {
        return Err(Error::InvalidSigners("wrong number of signers"));
    }
    if !signers.windows(2).all(|w| w[0] < w[1]) {
        return Err(Error::InvalidSigners("signers must be sorted and distinct"));
    }
    if signers.last().is_some_and(|p| p.index() >= n) {
        return Err(Error::InvalidSigners("signer id out of range"));
    }
    Ok(())
}

/// A round-based threshold signature scheme.
pub trait ThresholdScheme {
    /// Public, group-wide configuration.
    type Params;
    /// The group verifying key.
    type PublicKey;
    /// One party's secret key material.
    type KeyShare;
    /// A finished signature.
    type Signature;
    /// What is signed (for example `[u8]`, or a struct that also carries a context string).
    type Message: ?Sized;

    /// Round 1 broadcast (a binding commitment; may be sent ahead of time).
    type Commit;
    /// Round 2 broadcast (opens the commitment).
    type Reveal;
    /// Round 3 message from each signer to the combiner.
    type Response;

    /// State held after round 1. Consumed by [`Self::round2`].
    type State1;
    /// State held after round 2. Consumed by [`Self::round3`].
    type State2;

    /// Sample nonces and produce the round-1 commitment.
    fn round1(
        params: &Self::Params,
        share: &Self::KeyShare,
        rng: &mut dyn CryptoRngCore,
    ) -> Result<(Self::State1, Self::Commit)>;

    /// Fix the signer set and message, check the commitments and reveal this party's nonce commitments.
    fn round2(
        state: Self::State1,
        signers: &[PartyId],
        msg: &Self::Message,
        commits: &Broadcast<Self::Commit>,
    ) -> Result<(Self::State2, Self::Reveal)>;

    /// Compute this party's response from everyone's revealed commitments.
    fn round3(state: Self::State2, reveals: &Broadcast<Self::Reveal>) -> Result<Self::Response>;

    /// Public aggregation; anyone holding the transcript can run it.
    fn combine(
        params: &Self::Params,
        pk: &Self::PublicKey,
        signers: &[PartyId],
        msg: &Self::Message,
        reveals: &Broadcast<Self::Reveal>,
        responses: &Broadcast<Self::Response>,
    ) -> Result<Self::Signature>;

    /// Verify a signature the way any other verifier would.
    fn verify(pk: &Self::PublicKey, msg: &Self::Message, sig: &Self::Signature) -> Result<()>;
}

/// Run one signing execution with every signer in-process, for tests, examples and benchmarks.
///
/// `signers` pairs each participating party with its key share, sorted by id.
/// Returns [`Error::NoValidAttempt`] if a probabilistic scheme aborts; call again with fresh sessions.
pub fn run_local<S: ThresholdScheme>(
    params: &S::Params,
    pk: &S::PublicKey,
    signers: &[(PartyId, &S::KeyShare)],
    msg: &S::Message,
    rng: &mut dyn CryptoRngCore,
) -> Result<S::Signature> {
    let ids: Vec<PartyId> = signers.iter().map(|(id, _)| *id).collect();

    let mut states1 = Vec::new();
    let mut commits = Broadcast::new();
    for (id, share) in signers {
        let (state, commit) = S::round1(params, share, rng)?;
        states1.push((*id, state));
        commits.insert(*id, commit);
    }

    let mut states2 = Vec::new();
    let mut reveals = Broadcast::new();
    for (id, state) in states1 {
        let (state, reveal) = S::round2(state, &ids, msg, &commits)?;
        states2.push((id, state));
        reveals.insert(id, reveal);
    }

    let mut responses = Broadcast::new();
    for (id, state) in states2 {
        responses.insert(id, S::round3(state, &reveals)?);
    }
    S::combine(params, pk, &ids, msg, &reveals, &responses)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signer_validation() {
        let ids = |v: &[u16]| v.iter().map(|&i| PartyId(i)).collect::<Vec<_>>();
        assert!(validate_signers(&ids(&[0, 2, 3]), 3, 4).is_ok());
        assert!(validate_signers(&ids(&[0, 2]), 3, 4).is_err());
        assert!(validate_signers(&ids(&[2, 0, 3]), 3, 4).is_err());
        assert!(validate_signers(&ids(&[0, 0, 3]), 3, 4).is_err());
        assert!(validate_signers(&ids(&[0, 2, 4]), 3, 4).is_err());
    }
}
