//! Helpers shared by the integration tests.
#![allow(dead_code)]

use ml_dsa::{EncodedVerifyingKey, MlDsa44, Signature as RcSignature, VerifyingKey};
use rand_chacha::ChaCha20Rng;
use solana_mldsa_frost::{
    Commit, KeyShare, Message, MlDsaFrost, PublicKey, Response, Reveal, Signature, ThresholdParams,
};
use solana_tsig_core::{Broadcast, Error, PartyId, ThresholdScheme, run_local};

const MAX_EXECUTIONS: usize = 60;

pub fn subsets(n: usize, k: usize) -> Vec<Vec<u16>> {
    (0..1u32 << n)
        .filter(|m| m.count_ones() as usize == k)
        .map(|m| (0..n as u16).filter(|i| m >> i & 1 == 1).collect())
        .collect()
}

/// Sign with the given parties, retrying fresh executions until one succeeds.
/// Returns the signature and the number of executions used.
pub fn sign(
    tp: &ThresholdParams,
    pk: &PublicKey,
    shares: &[KeyShare],
    parties: &[u16],
    msg: &Message,
    rng: &mut ChaCha20Rng,
) -> (Signature, usize) {
    let signers: Vec<(PartyId, &KeyShare)> = parties
        .iter()
        .map(|&i| (PartyId(i), &shares[usize::from(i)]))
        .collect();
    for attempt in 1..=MAX_EXECUTIONS {
        match run_local::<MlDsaFrost>(tp, pk, &signers, msg, rng) {
            Ok(sig) => return (sig, attempt),
            Err(Error::NoValidAttempt) => continue,
            Err(e) => panic!("unexpected error: {e}"),
        }
    }
    panic!("no success in {MAX_EXECUTIONS} executions");
}

/// Independent check through the `ml-dsa` API (not through this crate's verifier).
pub fn verify_with_ml_dsa_44(pk: &PublicKey, msg: &Message, sig: &Signature) {
    let vk = EncodedVerifyingKey::<MlDsa44>::try_from(pk.as_bytes()).unwrap();
    let vk = VerifyingKey::<MlDsa44>::decode(&vk);
    let sig = RcSignature::<MlDsa44>::try_from(sig.0.as_slice()).unwrap();
    assert!(vk.verify_with_context(msg.data(), msg.context(), &sig));
}

/// Every message of one signing execution, as exchanged between the signers and the combiner.
pub struct Transcript {
    pub signers: Vec<PartyId>,
    pub commits: Broadcast<Commit>,
    pub reveals: Broadcast<Reveal>,
    pub responses: Broadcast<Response>,
}

/// Run rounds 1 to 3 for `parties` and keep all messages, so a test can tamper with them before combining.
pub fn run_rounds(
    tp: &ThresholdParams,
    shares: &[KeyShare],
    parties: &[u16],
    msg: &Message,
    rng: &mut ChaCha20Rng,
) -> Transcript {
    let signers: Vec<PartyId> = parties.iter().map(|&i| PartyId(i)).collect();
    let mut states = Vec::new();
    let mut commits = Broadcast::new();
    for &id in &signers {
        let (state, commit) = MlDsaFrost::round1(tp, &shares[id.index()], rng).unwrap();
        states.push((id, state));
        commits.insert(id, commit);
    }
    let mut states = states
        .into_iter()
        .map(|(id, state)| {
            (
                id,
                MlDsaFrost::round2(state, &signers, msg, &commits).unwrap(),
            )
        })
        .collect::<Vec<_>>();
    let reveals: Broadcast<Reveal> = states.iter().map(|(id, (_, r))| (*id, r.clone())).collect();
    let responses = states
        .drain(..)
        .map(|(id, (state, _))| (id, MlDsaFrost::round3(state, &reveals).unwrap()))
        .collect();
    Transcript {
        signers,
        commits,
        reveals,
        responses,
    }
}
