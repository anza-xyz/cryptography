//! The DKG state machine: one type per round, each consuming the previous one.

use std::collections::BTreeMap;

use rand_core::CryptoRngCore;
use solana_mldsa_ring::fips::{shake256, split_power2round};
use solana_mldsa_ring::sample::expand_a;
use solana_mldsa_ring::{Matrix, PolyVec};
use solana_tsig_core::{Broadcast, Error, PartyId, Result};
use zeroize::Zeroize;

use super::messages::{
    Round1Broadcast, Round1Output, Round1Private, Round2Msg, Round3Msg, Round4Msg, commit_len,
};
use crate::auth::Authenticator;
use crate::codec::{is_canonical, level_byte, residue_bytes};
use crate::keys::{KeyShare, PublicKey, SecretShares, short_secret_from_seed};
use crate::params::ThresholdParams;
use crate::rss::{self, ShareId};

/// Seeds `K_S` of the sets a party belongs to, wiped on drop.
struct Seeds(BTreeMap<ShareId, [u8; 32]>);

impl Drop for Seeds {
    fn drop(&mut self) {
        self.0.values_mut().for_each(Zeroize::zeroize);
    }
}

fn hash(tag: &str, parts: &[&[u8]], len: usize) -> Vec<u8> {
    let tag_len = [tag.len() as u8];
    let mut all: Vec<&[u8]> = vec![b"solana-mldsa-frost/dkg/v1/", &tag_len, tag.as_bytes()];
    all.extend_from_slice(parts);
    shake256(&all, len)
}

/// Sets led by `party`, in ascending order.
fn led_by(params: &ThresholdParams, party: PartyId) -> Vec<ShareId> {
    rss::all_shares(params.t, params.n)
        .into_iter()
        .filter(|&s| rss::leader(s) == party)
        .collect()
}

fn r_commit(params: &ThresholdParams, id: PartyId, r: &[u8; 32]) -> Vec<u8> {
    hash("r-commit", &[&id.0.to_le_bytes(), r], commit_len(params))
}

fn t_commit(params: &ThresholdParams, share: ShareId, t: &PolyVec) -> Vec<u8> {
    hash(
        "t-commit",
        &[&share.to_le_bytes(), &residue_bytes([t])],
        commit_len(params),
    )
}

/// All parties must contribute: `msgs` holds exactly one message from each of the `n` parties.
fn require_all<M>(params: &ThresholdParams, msgs: &Broadcast<M>) -> Result<()> {
    (0..params.n as u16).map(PartyId).try_for_each(|id| {
        if msgs.contains_key(&id) {
            Ok(())
        } else {
            Err(Error::MissingMessage(id))
        }
    })?;
    if msgs.len() != params.n {
        return Err(Error::InvalidParameters(
            "message from a party outside 0..N",
        ));
    }
    Ok(())
}

/// The state after round 1.
pub struct Dkg1 {
    params: ThresholdParams,
    me: PartyId,
    r: [u8; 32],
    commit: Vec<u8>,
    led: Seeds,
}

/// Begin the DKG as party `me`.
pub fn start(
    params: &ThresholdParams,
    me: PartyId,
    rng: &mut dyn CryptoRngCore,
) -> Result<(Dkg1, Round1Output)> {
    params.validate()?;
    if me.index() >= params.n {
        return Err(Error::InvalidParameters("party id out of range"));
    }
    let mut r = [0u8; 32];
    rng.fill_bytes(&mut r);
    let commit = r_commit(params, me, &r);

    let mut led = BTreeMap::new();
    for share in led_by(params, me) {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        led.insert(share, seed);
    }
    let private = (0..params.n as u16)
        .map(PartyId)
        .filter(|&j| j != me)
        .filter_map(|j| {
            let keys: BTreeMap<_, _> = led
                .iter()
                .filter(|(s, _)| rss::is_held_by(**s, j))
                .map(|(&s, &k)| (s, k))
                .collect();
            (!keys.is_empty()).then_some((j, Round1Private { keys }))
        })
        .collect();
    let out = Round1Output {
        broadcast: Round1Broadcast {
            commit: commit.clone(),
        },
        private,
    };
    Ok((
        Dkg1 {
            params: params.clone(),
            me,
            r,
            commit,
            led: Seeds(led),
        },
        out,
    ))
}

/// The state after round 2.
pub struct Dkg2 {
    params: ThresholdParams,
    me: PartyId,
    r: [u8; 32],
    keys: Seeds,
    round1: Broadcast<Round1Broadcast>,
}

impl Dkg1 {
    /// Collect every party's round-1 broadcast and the private seeds addressed to this party.
    pub fn round2(
        self,
        broadcasts: &Broadcast<Round1Broadcast>,
        private: &Broadcast<Round1Private>,
    ) -> Result<(Dkg2, Round2Msg)> {
        let params = &self.params;
        require_all(params, broadcasts)?;
        if let Some((&j, _)) = broadcasts
            .iter()
            .find(|(_, b)| b.commit.len() != commit_len(params))
        {
            return Err(Error::MalformedMessage(j));
        }
        if broadcasts[&self.me].commit != self.commit {
            return Err(Error::CommitmentMismatch(self.me));
        }
        if let Some(&stray) = private
            .keys()
            .find(|&&j| j == self.me || j.index() >= params.n)
        {
            return Err(Error::InvalidContribution(stray));
        }
        let mut keys = BTreeMap::from_iter(self.led.0.iter().map(|(&s, &k)| (s, k)));
        for j in (0..params.n as u16).map(PartyId).filter(|&j| j != self.me) {
            let expected: Vec<ShareId> = led_by(params, j)
                .into_iter()
                .filter(|&s| rss::is_held_by(s, self.me))
                .collect();
            if expected.is_empty() {
                if private.contains_key(&j) {
                    return Err(Error::InvalidContribution(j));
                }
                continue;
            }
            let msg = private.get(&j).ok_or(Error::MissingMessage(j))?;
            if msg.keys.keys().copied().ne(expected.iter().copied()) {
                return Err(Error::InvalidContribution(j));
            }
            keys.extend(msg.keys.iter().map(|(&s, &k)| (s, k)));
        }
        let state = Dkg2 {
            params: self.params.clone(),
            me: self.me,
            r: self.r,
            keys: Seeds(keys.clone()),
            round1: broadcasts.clone(),
        };
        keys.values_mut().for_each(Zeroize::zeroize);
        Ok((state, Round2Msg { r: self.r }))
    }
}

/// The state after round 3.
pub struct Dkg3 {
    params: ThresholdParams,
    me: PartyId,
    secrets: SecretShares,
    t_led: BTreeMap<ShareId, PolyVec>,
    rho: [u8; 32],
    a: Matrix,
    round1: Broadcast<Round1Broadcast>,
    round2: Broadcast<Round2Msg>,
    round3: Round3Msg,
}

impl Dkg2 {
    /// Open the commitments, fix the common randomness `R`, derive every secret this party shares
    /// and commit to the partial public keys of the sets it leads.
    pub fn round3(self, reveals: &Broadcast<Round2Msg>) -> Result<(Dkg3, Round3Msg)> {
        let params = &self.params;
        require_all(params, reveals)?;
        if reveals[&self.me].r != self.r {
            return Err(Error::CommitmentMismatch(self.me));
        }
        let mut big_r = Vec::with_capacity(32 * params.n);
        for (&j, msg) in reveals {
            if r_commit(params, j, &msg.r) != self.round1[&j].commit {
                return Err(Error::CommitmentMismatch(j));
            }
            big_r.extend_from_slice(&msg.r);
        }
        let rho: [u8; 32] = hash("rho", &[&big_r], 32).try_into().expect("32 bytes");
        let mldsa = params.mldsa();
        let a = expand_a(&rho, mldsa.k, mldsa.l);

        let secrets: BTreeMap<ShareId, PolyVec> = self
            .keys
            .0
            .iter()
            .map(|(&share, key)| {
                let mut seed: [u8; 64] = hash("keygen", &[&share.to_le_bytes(), key, &big_r], 64)
                    .try_into()
                    .expect("64 bytes");
                let secret = short_secret_from_seed(&seed, &mldsa);
                seed.zeroize();
                (share, secret)
            })
            .collect();
        let t_led: BTreeMap<ShareId, PolyVec> = led_by(params, self.me)
            .into_iter()
            .map(|s| (s, a.mlwe(&secrets[&s])))
            .collect();
        let round3 = Round3Msg {
            commits: t_led
                .iter()
                .map(|(&s, t)| (s, t_commit(params, s, t)))
                .collect(),
        };
        let state = Dkg3 {
            params: self.params.clone(),
            me: self.me,
            secrets: SecretShares(secrets),
            t_led,
            rho,
            a,
            round1: self.round1.clone(),
            round2: reveals.clone(),
            round3: round3.clone(),
        };
        Ok((state, round3))
    }
}

/// The state after round 4.
pub struct Dkg4 {
    params: ThresholdParams,
    me: PartyId,
    secrets: SecretShares,
    rho: [u8; 32],
    transcript: Vec<u8>,
    round3: Broadcast<Round3Msg>,
}

/// Append `bytes` with a 4-byte length prefix so concatenated fields are unambiguous.
fn put_field(body: &mut Vec<u8>, bytes: &[u8]) {
    body.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    body.extend_from_slice(bytes);
}

/// Digest of rounds 1 to 3 (and the parameters), identical for every honest party.
fn transcript_digest(
    params: &ThresholdParams,
    round1: &Broadcast<Round1Broadcast>,
    round2: &Broadcast<Round2Msg>,
    round3: &Broadcast<Round3Msg>,
) -> Vec<u8> {
    let mut body = vec![level_byte(params.level)];
    body.extend_from_slice(&(params.t as u16).to_le_bytes());
    body.extend_from_slice(&(params.n as u16).to_le_bytes());
    for (id, c) in round1 {
        body.extend_from_slice(&id.0.to_le_bytes());
        put_field(&mut body, &c.commit);
        put_field(&mut body, &round2[id].r);
        body.extend_from_slice(&(round3[id].commits.len() as u32).to_le_bytes());
        for (share, commit) in &round3[id].commits {
            body.extend_from_slice(&share.to_le_bytes());
            put_field(&mut body, commit);
        }
    }
    hash("transcript", &[&body], 64)
}

/// What `signer` signs in round 4: the transcript together with its own partial public keys.
fn signed_digest(
    signer: PartyId,
    transcript: &[u8],
    reveals: &BTreeMap<ShareId, PolyVec>,
) -> Vec<u8> {
    let mut body = Vec::new();
    for (share, t) in reveals {
        body.extend_from_slice(&share.to_le_bytes());
        body.extend_from_slice(&residue_bytes([t]));
    }
    hash("signed", &[&signer.0.to_le_bytes(), transcript, &body], 64)
}

impl Dkg3 {
    /// Check the other leaders' commitments against the sets this party shares, reveal its own
    /// partial public keys and sign the transcript.
    pub fn round4(
        self,
        commits: &Broadcast<Round3Msg>,
        auth: &dyn Authenticator,
    ) -> Result<(Dkg4, Round4Msg)> {
        let params = &self.params;
        require_all(params, commits)?;
        for (&j, msg) in commits {
            if msg.commits.keys().copied().ne(led_by(params, j)) {
                return Err(Error::InvalidContribution(j));
            }
            if msg.commits.values().any(|c| c.len() != commit_len(params)) {
                return Err(Error::MalformedMessage(j));
            }
        }
        if commits[&self.me] != self.round3 {
            return Err(Error::CommitmentMismatch(self.me));
        }
        // Members of a set re-derive its partial key and check the leader committed to the right value.
        for (&share, secret) in &self.secrets.0 {
            let leader = rss::leader(share);
            if leader != self.me
                && commits[&leader].commits[&share] != t_commit(params, share, &self.a.mlwe(secret))
            {
                return Err(Error::InvalidContribution(leader));
            }
        }
        let transcript = transcript_digest(params, &self.round1, &self.round2, commits);
        let signature = auth.sign(&signed_digest(self.me, &transcript, &self.t_led));
        let msg = Round4Msg {
            reveals: self.t_led.clone(),
            signature,
        };
        let state = Dkg4 {
            params: self.params.clone(),
            me: self.me,
            secrets: self.secrets.clone(),
            rho: self.rho,
            transcript,
            round3: commits.clone(),
        };
        Ok((state, msg))
    }
}

impl Dkg4 {
    /// Verify every party's reveal and transcript signature and assemble the public key and this party's share.
    pub fn finish(
        self,
        msgs: &Broadcast<Round4Msg>,
        auth: &dyn Authenticator,
    ) -> Result<(PublicKey, KeyShare)> {
        let params = &self.params;
        let mldsa = params.mldsa();
        require_all(params, msgs)?;
        let mut total = PolyVec::zero(mldsa.k);
        for (&j, msg) in msgs {
            if msg.reveals.keys().copied().ne(led_by(params, j)) {
                return Err(Error::InvalidContribution(j));
            }
            for (&share, t) in &msg.reveals {
                if !is_canonical(t, mldsa.k) {
                    return Err(Error::MalformedMessage(j));
                }
                if t_commit(params, share, t) != self.round3[&j].commits[&share] {
                    return Err(Error::InvalidContribution(j));
                }
                total = total.add(t);
            }
            if !auth.verify(
                j,
                &signed_digest(j, &self.transcript, &msg.reveals),
                &msg.signature,
            ) {
                return Err(Error::InvalidTranscriptSignature(j));
            }
        }
        let (t1, _t0) = split_power2round(&total.reduced());
        let pk = PublicKey::new(params.level, self.rho, t1);
        let share = KeyShare::new(params, self.me, pk.clone(), self.secrets.0.clone());
        Ok((pk, share))
    }
}
