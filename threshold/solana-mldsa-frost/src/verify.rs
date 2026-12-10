//! Verification of threshold signatures with RustCrypto's `ml-dsa`.
//!
//! This is the compatibility oracle: a signature is only handed out if an
//! unmodified FIPS 204 verifier accepts it.

use ml_dsa::{
    EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signature, VerifyingKey,
};
use solana_mldsa_ring::Level;
use solana_tsig_core::{Error, Result};

use crate::message::Message;

fn verify_as<P: MlDsaParams>(vk: &[u8], msg: &Message, sig: &[u8]) -> Result<()> {
    let vk = EncodedVerifyingKey::<P>::try_from(vk).map_err(|_| Error::InvalidSignature)?;
    let vk = VerifyingKey::<P>::decode(&vk);
    let sig = Signature::<P>::try_from(sig).map_err(|_| Error::InvalidSignature)?;
    vk.verify_with_context(msg.data(), msg.context(), &sig)
        .then_some(())
        .ok_or(Error::InvalidSignature)
}

/// Verify `sig` on `msg` (including its context) under the encoded verifying key `vk`.
pub fn verify_fips204(level: Level, vk: &[u8], msg: &Message, sig: &[u8]) -> Result<()> {
    match level {
        Level::MlDsa44 => verify_as::<MlDsa44>(vk, msg, sig),
        Level::MlDsa65 => verify_as::<MlDsa65>(vk, msg, sig),
        Level::MlDsa87 => verify_as::<MlDsa87>(vk, msg, sig),
    }
}
