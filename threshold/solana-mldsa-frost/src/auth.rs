//! Long-term party identities used to authenticate the DKG transcript.

use ml_dsa::{EncodedVerifyingKey, KeyInit, Keypair, MlDsa65, Signature, SigningKey, VerifyingKey};
use rand_core::CryptoRngCore;
use solana_tsig_core::{Error, PartyId, Result};
use zeroize::Zeroizing;

/// Domain separator for transcript signatures (the FIPS 204 context string).
const CONTEXT: &[u8] = b"solana-mldsa-frost/dkg-transcript/v1";

/// Signs the DKG transcript as this party and verifies the other parties' signatures.
///
/// The DKG only guarantees that all parties saw the same transcript if every party's
/// signature is checked against that party's *pre-distributed* long-term key.
pub trait Authenticator {
    /// Sign `msg` with this party's long-term key.
    fn sign(&self, msg: &[u8]) -> Vec<u8>;
    /// Check `sig` on `msg` against `signer`'s long-term key.
    fn verify(&self, signer: PartyId, msg: &[u8], sig: &[u8]) -> bool;
}

/// Authenticator built on ML-DSA-65 identities (via RustCrypto's `ml-dsa`).
pub struct MlDsaAuth {
    me: SigningKey<MlDsa65>,
    peers: Vec<VerifyingKey<MlDsa65>>,
}

/// Generate a fresh identity: a 32-byte seed (keep secret) and the encoded verifying key (publish).
pub fn generate_identity(rng: &mut dyn CryptoRngCore) -> (Zeroizing<[u8; 32]>, Vec<u8>) {
    let mut seed = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut *seed);
    let vk = SigningKey::<MlDsa65>::new(&(*seed).into())
        .verifying_key()
        .encode()
        .to_vec();
    (seed, vk)
}

impl MlDsaAuth {
    /// `seed` is this party's identity seed; `peer_keys[i]` is party `i`'s encoded verifying key.
    ///
    /// Fails if a key is malformed or two parties share a key.
    pub fn new(seed: [u8; 32], peer_keys: &[Vec<u8>]) -> Result<Self> {
        let unique: std::collections::BTreeSet<&Vec<u8>> = peer_keys.iter().collect();
        if unique.len() != peer_keys.len() {
            return Err(Error::InvalidParameters("duplicate identity verifying key"));
        }
        let peers = peer_keys
            .iter()
            .map(|bytes| {
                let enc = EncodedVerifyingKey::<MlDsa65>::try_from(bytes.as_slice())
                    .map_err(|_| Error::InvalidParameters("malformed identity verifying key"))?;
                Ok(VerifyingKey::<MlDsa65>::decode(&enc))
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            me: SigningKey::<MlDsa65>::new(&seed.into()),
            peers,
        })
    }
}

impl Authenticator for MlDsaAuth {
    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let sig = self
            .me
            .expanded_key()
            .sign_deterministic(msg, CONTEXT)
            .expect("context is short");
        sig.encode().to_vec()
    }

    fn verify(&self, signer: PartyId, msg: &[u8], sig: &[u8]) -> bool {
        let (Some(vk), Ok(sig)) = (
            self.peers.get(signer.index()),
            Signature::<MlDsa65>::try_from(sig),
        ) else {
            return false;
        };
        vk.verify_with_context(msg, CONTEXT, &sig)
    }
}
