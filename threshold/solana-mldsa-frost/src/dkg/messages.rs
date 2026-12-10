//! Messages of the DKG with their wire encodings. See the module docs of [`super`] for the protocol.

use std::collections::BTreeMap;

use solana_mldsa_ring::PolyVec;
use solana_tsig_core::{Error, PartyId, Result};
use zeroize::{Zeroize, Zeroizing};

use crate::codec::{Reader, put_residues};
use crate::params::ThresholdParams;
use crate::rss::{self, ShareId};

/// Round 1 broadcast: a commitment to this party's contribution `r_i` to the common randomness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Round1Broadcast {
    /// Hash commitment to `r_i`.
    pub commit: Vec<u8>,
}

/// Round 1 private message to one recipient: the seeds `K_S` of the sets the sender leads that contain the recipient.
///
/// Secret: send it over a confidential channel only. `Debug` does not print the seeds.
#[derive(Clone, PartialEq, Eq)]
pub struct Round1Private {
    /// Seed `K_S` per share set.
    pub keys: BTreeMap<ShareId, [u8; 32]>,
}

impl std::fmt::Debug for Round1Private {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Round1Private({} seeds, <redacted>)", self.keys.len())
    }
}

impl Drop for Round1Private {
    fn drop(&mut self) {
        self.keys.values_mut().for_each(Zeroize::zeroize);
    }
}

/// Everything a party emits in round 1.
pub struct Round1Output {
    /// Message for every party.
    pub broadcast: Round1Broadcast,
    /// Send `private[j]` to party `j` only.
    pub private: BTreeMap<PartyId, Round1Private>,
}

/// Round 2 broadcast: the opening of the round-1 commitment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Round2Msg {
    /// The committed value `r_i`.
    pub r: [u8; 32],
}

/// Round 3 broadcast: commitments to the partial public keys `t_S` of the sets this party leads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Round3Msg {
    /// Commitment to `t_S` per set led by the sender.
    pub commits: BTreeMap<ShareId, Vec<u8>>,
}

/// Round 4 broadcast: the partial public keys and a signature over the transcript and them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Round4Msg {
    /// The partial public keys `t_S` of the sets led by the sender.
    pub reveals: BTreeMap<ShareId, PolyVec>,
    /// The sender's signature over the transcript digest.
    pub signature: Vec<u8>,
}

/// Read `count` followed by that many entries `(share id, value)`; ids must be valid, strictly increasing share sets.
fn read_entries<'a, V>(
    params: &ThresholdParams,
    r: &mut Reader<'a>,
    mut value: impl FnMut(&mut Reader<'a>) -> Result<V>,
) -> Result<BTreeMap<ShareId, V>> {
    let count = usize::from(r.u16()?);
    let mut out = BTreeMap::new();
    let mut previous = None;
    for _ in 0..count {
        let id = r.u32()?;
        if !rss::is_share(params.t, params.n, id) || previous.is_some_and(|p| p >= id) {
            return Err(Error::MalformedEncoding("invalid or unordered share set"));
        }
        previous = Some(id);
        out.insert(id, value(r)?);
    }
    Ok(out)
}

impl Round1Broadcast {
    /// Parse a round-1 broadcast.
    pub fn from_bytes(params: &ThresholdParams, bytes: &[u8]) -> Result<Self> {
        if bytes.len() != commit_len(params) {
            return Err(Error::MalformedEncoding("wrong commitment length"));
        }
        Ok(Self {
            commit: bytes.to_vec(),
        })
    }

    /// The wire encoding (the commitment itself).
    pub fn to_bytes(&self) -> Vec<u8> {
        self.commit.clone()
    }
}

impl Round1Private {
    /// Parse a private round-1 message.
    pub fn from_bytes(params: &ThresholdParams, bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let keys = read_entries(params, &mut r, |r| r.array::<32>())?;
        r.finish()?;
        Ok(Self { keys })
    }

    /// The wire encoding; contains secrets and must only travel over a confidential channel.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new((self.keys.len() as u16).to_le_bytes().to_vec());
        for (id, key) in &self.keys {
            out.extend_from_slice(&id.to_le_bytes());
            out.extend_from_slice(key);
        }
        out
    }
}

impl Round2Msg {
    /// Parse a round-2 broadcast.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let r_val = r.array::<32>()?;
        r.finish()?;
        Ok(Self { r: r_val })
    }

    /// The wire encoding (the 32-byte opening).
    pub fn to_bytes(&self) -> Vec<u8> {
        self.r.to_vec()
    }
}

impl Round3Msg {
    /// Parse a round-3 broadcast.
    pub fn from_bytes(params: &ThresholdParams, bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let commits = read_entries(params, &mut r, |r| Ok(r.take(commit_len(params))?.to_vec()))?;
        r.finish()?;
        Ok(Self { commits })
    }

    /// The wire encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = (self.commits.len() as u16).to_le_bytes().to_vec();
        for (id, commit) in &self.commits {
            out.extend_from_slice(&id.to_le_bytes());
            out.extend_from_slice(commit);
        }
        out
    }
}

/// Longest transcript signature accepted from the wire.
const MAX_SIGNATURE_LEN: usize = 1 << 16;

impl Round4Msg {
    /// Parse a round-4 broadcast.
    pub fn from_bytes(params: &ThresholdParams, bytes: &[u8]) -> Result<Self> {
        let k = params.mldsa().k;
        let mut r = Reader::new(bytes);
        let reveals = read_entries(params, &mut r, |r| r.residues(k))?;
        let len = r.u32()? as usize;
        if len > MAX_SIGNATURE_LEN {
            return Err(Error::MalformedEncoding("signature too long"));
        }
        let signature = r.take(len)?.to_vec();
        r.finish()?;
        Ok(Self { reveals, signature })
    }

    /// The wire encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = (self.reveals.len() as u16).to_le_bytes().to_vec();
        for (id, t) in &self.reveals {
            out.extend_from_slice(&id.to_le_bytes());
            put_residues(&mut out, t);
        }
        out.extend_from_slice(&(self.signature.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.signature);
        out
    }
}

/// Length in bytes of the hash commitments of this parameter set.
pub(super) fn commit_len(params: &ThresholdParams) -> usize {
    params.mldsa().c_tilde_len
}
