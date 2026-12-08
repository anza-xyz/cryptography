//! The byte encoding of a seed-chain STARK proof.

use bincode::Options;

use super::SeedChainStarkProof;

/// Largest encoded proof the verifier decodes, about fifteen times a default proof.
///
/// Decoding allocates what the bytes ask for, so the limit keeps untrusted input from
/// asking for much.
const MAX_PROOF_BYTES: u64 = 1 << 20;

/// The encoding of a proof: fixed-width integers, a size limit, and no trailing bytes.
fn codec() -> impl Options {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .reject_trailing_bytes()
        .with_limit(MAX_PROOF_BYTES)
}

/// Encodes a proof.  Fails if the proof is larger than the verifier would decode.
pub(crate) fn serialize_seed_chain_proof(proof: &SeedChainStarkProof) -> Result<Vec<u8>, String> {
    codec().serialize(proof).map_err(|e| e.to_string())
}

/// Decodes a proof from untrusted bytes.
pub(crate) fn deserialize_seed_chain_proof(bytes: &[u8]) -> Result<SeedChainStarkProof, String> {
    codec().deserialize(bytes).map_err(|e| e.to_string())
}
