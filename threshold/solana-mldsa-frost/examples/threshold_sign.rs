//! End to end: dealer-free key generation, a 2-of-3 signature, and verification as plain ML-DSA.
//!
//! Run with `cargo run --release -p solana-mldsa-frost --example threshold_sign`.

use rand_core::OsRng;
use solana_mldsa_frost::auth::{Authenticator, MlDsaAuth, generate_identity};
use solana_mldsa_frost::{Message, MlDsaFrost, ThresholdParams, dkg};
use solana_mldsa_ring::Level;
use solana_tsig_core::{Error, PartyId, ThresholdScheme, run_local};

fn main() -> Result<(), Error> {
    let params = ThresholdParams::preset(Level::MlDsa44, 2, 3)?;
    let mut rng = OsRng;

    // Each party has a long-term identity key whose public half every other party knows.
    let identities: Vec<_> = (0..params.n).map(|_| generate_identity(&mut rng)).collect();
    let public: Vec<Vec<u8>> = identities.iter().map(|(_, vk)| vk.clone()).collect();
    let auths = identities
        .iter()
        .map(|(seed, _)| MlDsaAuth::new(**seed, &public))
        .collect::<Result<Vec<_>, _>>()?;
    let auth_refs: Vec<&dyn Authenticator> =
        auths.iter().map(|a| a as &dyn Authenticator).collect();

    // `run_local` plays all parties in one process; real deployments drive `dkg::start` and the
    // round methods over a network instead.
    let (pk, shares) = dkg::run_local(&params, &auth_refs, &mut rng)?;

    let message = Message::with_context(&b"example-app"[..], &b"pay 10 coins to alice"[..])?;
    let signers = [(PartyId(0), &shares[0]), (PartyId(2), &shares[2])];
    let signature = loop {
        // An execution succeeds about half of the time; retry with fresh sessions otherwise.
        match run_local::<MlDsaFrost>(&params, &pk, &signers, &message, &mut rng) {
            Ok(sig) => break sig,
            Err(Error::NoValidAttempt) => continue,
            Err(e) => return Err(e),
        }
    };

    MlDsaFrost::verify(&pk, &message, &signature)?;
    println!(
        "verified: {}-byte ML-DSA-44 signature under a {}-byte public key",
        signature.0.len(),
        pk.as_bytes().len()
    );
    Ok(())
}
