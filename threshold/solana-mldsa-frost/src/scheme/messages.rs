//! Messages exchanged during signing, with their wire encodings.
//!
//! Every message has a strict decoder (`from_bytes`) that needs the [`ThresholdParams`] the
//! message was produced under, and an encoder (`to_bytes`).

use solana_mldsa_ring::PolyVec;
use solana_tsig_core::{Error, Result};

use crate::codec::{Reader, polyvec_len, put_residues, put_signed};
use crate::params::ThresholdParams;

/// Round 1 broadcast: a hash binding the party to its `K` commitments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Commit(pub Vec<u8>);

impl Commit {
    /// Parse a commitment, checking its length against the parameter set.
    pub fn from_bytes(params: &ThresholdParams, bytes: &[u8]) -> Result<Self> {
        if bytes.len() != params.mldsa().c_tilde_len {
            return Err(Error::MalformedEncoding("wrong commitment length"));
        }
        Ok(Self(bytes.to_vec()))
    }

    /// The wire encoding (the hash itself).
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.clone()
    }
}

/// Round 2 broadcast: the `K` commitment vectors `w_{i,j}` (canonical residues).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reveal(pub Vec<PolyVec>);

/// Round 3 message: the `z^(1)` part of each repetition, `None` where this signer rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response(pub Vec<Option<PolyVec>>);

impl Reveal {
    /// Parse a reveal: exactly `K` vectors of `k` polynomials of canonical residues.
    pub fn from_bytes(params: &ThresholdParams, bytes: &[u8]) -> Result<Self> {
        let k = params.mldsa().k;
        let mut r = Reader::new(bytes);
        let ws = (0..params.k_reps)
            .map(|_| r.residues(k))
            .collect::<Result<_>>()?;
        r.finish()?;
        Ok(Self(ws))
    }

    /// The wire encoding: 3 bytes per coefficient, repetition by repetition.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.0.iter().for_each(|w| put_residues(&mut out, w));
        out
    }
}

impl Response {
    /// Parse a response; every present `z^(1)` must respect the per-signer norm bound of `params`.
    pub fn from_bytes(params: &ThresholdParams, bytes: &[u8]) -> Result<Self> {
        let l = params.mldsa().l;
        let mut r = Reader::new(bytes);
        let zs = (0..params.k_reps)
            .map(|_| match r.u8()? {
                0 => Ok(None),
                1 => {
                    let z = r.signed(l)?;
                    if z.inf_norm() > params.response_bound() {
                        return Err(Error::MalformedEncoding("response coefficient too large"));
                    }
                    Ok(Some(z))
                }
                _ => Err(Error::MalformedEncoding("invalid presence flag")),
            })
            .collect::<Result<_>>()?;
        r.finish()?;
        Ok(Self(zs))
    }

    /// The wire encoding: a presence byte per repetition, followed by `z^(1)` when present.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for z in &self.0 {
            match z {
                None => out.push(0),
                Some(z) => {
                    out.push(1);
                    put_signed(&mut out, z);
                }
            }
        }
        out
    }

    /// Size in bytes of the encoding when every repetition is present.
    pub fn max_encoded_len(params: &ThresholdParams) -> usize {
        params.k_reps * (1 + polyvec_len(params.mldsa().l))
    }
}

/// A FIPS 204 signature in its standard encoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature(pub Vec<u8>);
