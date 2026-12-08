//! Verifier-side entry points for the POKOS proof envelope.
//!
//! Verification is a single STARK check: [`verify_pokos`] checks the Plonky3 proof
//! against the public statement `(commit_of_seed, public_key, context)`.  A valid
//! proof guarantees that the prover knew a seed that `commit_of_seed` commits to and
//! from which `public_key` derives, and that it made the proof for `context`.

use crate::sha512::{
    PrivateSeedChainPublic, SealedPrivateSeedChainProof, verify_private_seed_chain_statement,
};
use crate::{
    DeserializeError, PROOF_FORMAT_MAGIC, SeedChainProofBundle, SeedChainProofEnvelope,
    SeedChainStatement, VerifyError,
};

/// Verifies a [`SeedChainProofEnvelope`].
///
/// The statement, context included, comes from the envelope.  The caller must check that
/// it holds the public key and the context it expects.
///
/// # Errors
///
/// [`VerifyError::InvalidProof`] if the STARK proof is invalid or does not match
/// `proof.statement`.
pub fn verify_pokos(proof: &SeedChainProofEnvelope) -> Result<(), VerifyError> {
    let verified = verify_private_seed_chain_statement(
        &SealedPrivateSeedChainProof {
            sealed_proof: proof.proof.sealed_proof.clone(),
        },
        PrivateSeedChainPublic {
            commit_of_seed: proof.statement.commit_of_seed,
            public_key: proof.statement.public_key,
            context: proof.statement.context,
        },
    );
    if verified {
        Ok(())
    } else {
        Err(VerifyError::InvalidProof)
    }
}

/// Serializes a [`SeedChainProofEnvelope`] to bytes.
///
/// Wire format (big-endian lengths):
/// ```text
/// [magic: 8]
/// [commit_of_seed: 64]
/// [public_key: 32]
/// [context: 32]
/// [proof_len: 8] [proof: N]
/// ```
///
/// The serialized form is self-describing: the magic bytes identify the
/// format version, and the variable-length proof is prefixed with its
/// 64-bit big-endian byte count.
pub fn serialize_proof(proof: &SeedChainProofEnvelope) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(PROOF_FORMAT_MAGIC);
    bytes.extend_from_slice(&proof.statement.commit_of_seed);
    bytes.extend_from_slice(&proof.statement.public_key);
    bytes.extend_from_slice(&proof.statement.context);
    bytes.extend_from_slice(&(proof.proof.sealed_proof.len() as u64).to_be_bytes());
    bytes.extend_from_slice(&proof.proof.sealed_proof);
    bytes
}

/// Deserializes a [`SeedChainProofEnvelope`] from bytes produced by [`serialize_proof`].
///
/// # Errors
///
/// - [`DeserializeError::InvalidMagic`] if the leading bytes are not
///   `EPKOS003`.
/// - [`DeserializeError::Truncated`] if the byte slice ends before all fields
///   have been read, or if a length prefix points past the end of the slice.
/// - [`DeserializeError::TrailingBytes`] if there are extra bytes after the
///   last expected field.
pub fn deserialize_proof(bytes: &[u8]) -> Result<SeedChainProofEnvelope, DeserializeError> {
    let mut cursor = Cursor::new(bytes);
    if cursor.read_exact(PROOF_FORMAT_MAGIC.len())? != *PROOF_FORMAT_MAGIC {
        return Err(DeserializeError::InvalidMagic);
    }

    let statement = SeedChainStatement {
        commit_of_seed: cursor.read_array()?,
        public_key: cursor.read_array()?,
        context: cursor.read_array()?,
    };
    let proof = SeedChainProofBundle {
        sealed_proof: cursor.read_vec()?,
    };

    if !cursor.is_at_end() {
        return Err(DeserializeError::TrailingBytes);
    }

    Ok(SeedChainProofEnvelope { statement, proof })
}

/// Minimal forward-only byte reader used during deserialization.
struct Cursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn read_exact(&mut self, len: usize) -> Result<Vec<u8>, DeserializeError> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or(DeserializeError::Truncated)?;
        if end > self.bytes.len() {
            return Err(DeserializeError::Truncated);
        }
        let slice = self.bytes[self.offset..end].to_vec();
        self.offset = end;
        Ok(slice)
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], DeserializeError> {
        if self.offset + N > self.bytes.len() {
            return Err(DeserializeError::Truncated);
        }
        let mut out = [0_u8; N];
        out.copy_from_slice(&self.bytes[self.offset..self.offset + N]);
        self.offset += N;
        Ok(out)
    }

    fn read_u64(&mut self) -> Result<u64, DeserializeError> {
        Ok(u64::from_be_bytes(self.read_array()?))
    }

    fn read_vec(&mut self) -> Result<Vec<u8>, DeserializeError> {
        let len = self.read_u64()? as usize;
        self.read_exact(len)
    }

    fn is_at_end(&self) -> bool {
        self.offset == self.bytes.len()
    }
}
