//! Signing the way a deployment does it: independent signers and a coordinator that only exchange bytes.
//!
//! Each signer is a separate value that sees nothing but the encoded messages it is handed. The
//! coordinator relays broadcasts and runs the public `combine`; it holds no secrets. Compare with
//! `run_local`, which does the same in one call.
//!
//! Run with `cargo run --release -p solana-mldsa-frost --example networked_signing`.

use rand_core::OsRng;
use solana_mldsa_frost::{
    Commit, KeyShare, Message, MlDsaFrost, PublicKey, Response, Reveal, ThresholdParams,
    dealer_keygen,
};
use solana_mldsa_ring::Level;
use solana_tsig_core::{Broadcast, Error, PartyId, ThresholdScheme};

/// One signer's side of a session. The state of each round is moved into the next call, so a
/// session cannot be run twice.
enum Session {
    Idle,
    AfterRound1(<MlDsaFrost as ThresholdScheme>::State1),
    AfterRound2(<MlDsaFrost as ThresholdScheme>::State2),
}

struct Signer {
    params: ThresholdParams,
    share: KeyShare,
    session: Session,
}

impl Signer {
    /// Reload a key share from storage, as a real signer would after a restart.
    fn from_storage(params: &ThresholdParams, stored: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            params: params.clone(),
            share: KeyShare::from_bytes(stored)?,
            session: Session::Idle,
        })
    }

    fn id(&self) -> PartyId {
        self.share.id()
    }

    /// Round 1: returns the commitment to broadcast.
    fn round1(&mut self) -> Result<Vec<u8>, Error> {
        let (state, commit) = MlDsaFrost::round1(&self.params, &self.share, &mut OsRng)?;
        self.session = Session::AfterRound1(state);
        Ok(commit.to_bytes())
    }

    /// Round 2: takes everyone's commitments, returns the reveal to broadcast.
    fn round2(
        &mut self,
        signers: &[PartyId],
        message: &Message,
        commits: &[(PartyId, Vec<u8>)],
    ) -> Result<Vec<u8>, Error> {
        let Session::AfterRound1(state) = std::mem::replace(&mut self.session, Session::Idle)
        else {
            return Err(Error::InvalidParameters("round 1 has not run"));
        };
        let commits = commits
            .iter()
            .map(|(id, bytes)| Ok((*id, Commit::from_bytes(&self.params, bytes)?)))
            .collect::<Result<Broadcast<_>, Error>>()?;
        let (state, reveal) = MlDsaFrost::round2(state, signers, message, &commits)?;
        self.session = Session::AfterRound2(state);
        Ok(reveal.to_bytes())
    }

    /// Round 3: takes everyone's reveals, returns the response for the coordinator.
    fn round3(&mut self, reveals: &[(PartyId, Vec<u8>)]) -> Result<Vec<u8>, Error> {
        let Session::AfterRound2(state) = std::mem::replace(&mut self.session, Session::Idle)
        else {
            return Err(Error::InvalidParameters("round 2 has not run"));
        };
        let reveals = reveals
            .iter()
            .map(|(id, bytes)| Ok((*id, Reveal::from_bytes(&self.params, bytes)?)))
            .collect::<Result<Broadcast<_>, Error>>()?;
        Ok(MlDsaFrost::round3(state, &reveals)?.to_bytes())
    }
}

/// The coordinator: relays broadcasts and combines. One call is one execution.
fn execute(
    params: &ThresholdParams,
    pk: &PublicKey,
    signers: &mut [Signer],
    message: &Message,
) -> Result<Vec<u8>, Error> {
    let ids: Vec<PartyId> = signers.iter().map(Signer::id).collect();

    let commits: Vec<_> = signers
        .iter_mut()
        .map(|s| Ok((s.id(), s.round1()?)))
        .collect::<Result<_, Error>>()?;
    let reveals: Vec<_> = signers
        .iter_mut()
        .map(|s| Ok((s.id(), s.round2(&ids, message, &commits)?)))
        .collect::<Result<_, Error>>()?;
    let responses: Vec<_> = signers
        .iter_mut()
        .map(|s| Ok((s.id(), s.round3(&reveals)?)))
        .collect::<Result<_, Error>>()?;

    // The coordinator needs no secrets: it decodes what it received and combines.
    let reveals = reveals
        .iter()
        .map(|(id, bytes)| Ok((*id, Reveal::from_bytes(params, bytes)?)))
        .collect::<Result<Broadcast<_>, Error>>()?;
    let responses = responses
        .iter()
        .map(|(id, bytes)| Ok((*id, Response::from_bytes(params, bytes)?)))
        .collect::<Result<Broadcast<_>, Error>>()?;
    Ok(MlDsaFrost::combine(params, pk, &ids, message, &reveals, &responses)?.0)
}

fn main() -> Result<(), Error> {
    let params = ThresholdParams::preset(Level::MlDsa44, 2, 3)?;
    let (pk, shares) = dealer_keygen(&params, &mut OsRng)?;

    // Each signer starts from its stored key share (encrypt this at rest in a real system).
    let stored: Vec<_> = shares.iter().map(|s| s.to_bytes()).collect();
    let mut signers = vec![
        Signer::from_storage(&params, &stored[0])?,
        Signer::from_storage(&params, &stored[2])?,
    ];

    let message = Message::with_context(&b"example-app"[..], &b"hello threshold world"[..])?;
    let mut attempts = 0;
    let signature = loop {
        attempts += 1;
        match execute(&params, &pk, &mut signers, &message) {
            Ok(sig) => break sig,
            // About half of the executions end here; nothing is wrong, start a fresh one.
            Err(Error::NoValidAttempt) => continue,
            Err(e) => return Err(e),
        }
    };

    // Any FIPS 204 verifier accepts the result; here we use the crate's own wrapper around `ml-dsa`.
    MlDsaFrost::verify(
        &pk,
        &message,
        &solana_mldsa_frost::Signature(signature.clone()),
    )?;
    println!(
        "signed after {attempts} execution(s): {} bytes, public key {} bytes",
        signature.len(),
        pk.as_bytes().len()
    );
    Ok(())
}
