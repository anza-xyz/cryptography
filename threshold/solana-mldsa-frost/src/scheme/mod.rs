//! The three-round signing protocol and the public combiner (Figs. 6 and 7 of the paper).
//!
//! Per execution each signer samples `K` independent randomness vectors `r_{i,j}`, commits to the
//! `K` commitments `w_{i,j} = [A | I] r_{i,j}`, reveals them, and answers repetition `j` with
//! `z_{i,j} = c_j * s_i + r_{i,j}` unless its own hyperball rejection sampling rejects it. The combiner
//! outputs the first repetition in which every signer answered and the aggregate passes the ML-DSA checks.
//!
//! | Step | Function | Input | Output |
//! |---|---|---|---|
//! | Round 1 | [`MlDsaFrost::round1`] | key share | [`Commit`] (broadcast) |
//! | Round 2 | [`MlDsaFrost::round2`] | everyone's commits, signer set, message | [`Reveal`] (broadcast) |
//! | Round 3 | [`MlDsaFrost::round3`] | everyone's reveals | [`Response`] (to the combiner) |
//! | Combine | [`MlDsaFrost::combine`] | reveals and responses | [`Signature`] |

mod messages;

use rand_core::CryptoRngCore;
use solana_mldsa_ring::encode::{encode_sig, encode_w1};
use solana_mldsa_ring::fips::{compute_mu, shake256};
use solana_mldsa_ring::params::D;
use solana_mldsa_ring::rounding::{decompose, make_hint};
use solana_mldsa_ring::sample::sample_in_ball;
use solana_mldsa_ring::{N, Poly, PolyVec};
use solana_tsig_core::{Broadcast, Error, PartyId, Result, ThresholdScheme, validate_signers};
use zeroize::Zeroize;

pub use messages::{Commit, Response, Reveal, Signature};

use crate::codec::{is_canonical, level_byte, residue_bytes};
use crate::hyperball::{sample_randomness, within_target_ball};
use crate::keys::{KeyShare, PublicKey};
use crate::message::Message;
use crate::params::ThresholdParams;
use crate::rss;
use crate::verify::verify_fips204;

/// Marker type implementing [`ThresholdScheme`] for threshold ML-DSA.
pub struct MlDsaFrost;

/// Signing randomness `r_{i,j}` for all repetitions, wiped on drop.
struct Nonces(Vec<PolyVec>);

impl Drop for Nonces {
    fn drop(&mut self) {
        self.0.iter_mut().for_each(Zeroize::zeroize);
    }
}

/// Signer state after round 1; consumed by `round2`, so a nonce set is used at most once.
pub struct State1 {
    params: ThresholdParams,
    share: KeyShare,
    nonces: Nonces,
    /// The commitments `w_{i,j}` matching `nonces`.
    ws: Vec<PolyVec>,
    commit: Commit,
}

/// Signer state after round 2; consumed by `round3`.
pub struct State2 {
    params: ThresholdParams,
    share: KeyShare,
    nonces: Nonces,
    ws: Vec<PolyVec>,
    signers: Vec<PartyId>,
    /// The message digest `mu` this session signs.
    mu: [u8; 64],
    /// The round-1 commitments of the signers, to check their reveals against.
    commits: Broadcast<Commit>,
}

// ---------------------------------------------------------------------------------------------
// Helpers shared by the rounds and the combiner
// ---------------------------------------------------------------------------------------------

/// Binding commitment to a party's `K` commitment vectors.
///
/// The hash covers the public key, the full parameter set, the party and the commitments, so a
/// commitment made for one configuration cannot be replayed in another.
fn commit_hash(params: &ThresholdParams, pk: &PublicKey, id: PartyId, ws: &[PolyVec]) -> Commit {
    let config = [
        &[level_byte(params.level)][..],
        &(params.t as u16).to_le_bytes(),
        &(params.n as u16).to_le_bytes(),
        &(params.k_reps as u32).to_le_bytes(),
        &params.nu.to_le_bytes(),
        &params.r.to_le_bytes(),
        &params.r_prime.to_le_bytes(),
    ]
    .concat();
    Commit(shake256(
        &[
            b"solana-mldsa-frost/commit/v2",
            pk.tr(),
            &config,
            &id.0.to_le_bytes(),
            &residue_bytes(ws),
        ],
        params.mldsa().c_tilde_len,
    ))
}

/// `c_tilde = H(mu || w1Encode(HighBits(w)))` and the challenge polynomial it seeds.
fn challenge(mu: &[u8; 64], w: &PolyVec, params: &ThresholdParams) -> (Vec<u8>, Poly) {
    let mldsa = params.mldsa();
    let high_bits = PolyVec(
        w.0.iter()
            .map(|poly| Poly(poly.0.map(|c| decompose(c, mldsa.gamma2).0)))
            .collect(),
    );
    let c_tilde = shake256(&[mu, &encode_w1(&high_bits, &mldsa)], mldsa.c_tilde_len);
    let c = sample_in_ball(&c_tilde, mldsa.tau);
    (c_tilde, c)
}

/// The aggregate commitment `w_j = sum_i w_{i,j} mod q` of repetition `j`.
fn aggregate_commitment(
    signers: &[PartyId],
    reveals: &Broadcast<Reveal>,
    j: usize,
    k: usize,
) -> PolyVec {
    signers
        .iter()
        .fold(PolyVec::zero(k), |acc, id| acc.add(&reveals[id].0[j]))
        .reduced()
}

/// Whether a reveal has `K` vectors of `k` polynomials with canonical coefficients.
fn reveal_is_well_formed(reveal: &Reveal, params: &ThresholdParams) -> bool {
    let k = params.mldsa().k;
    reveal.0.len() == params.k_reps && reveal.0.iter().all(|w| is_canonical(w, k))
}

/// Whether a response has one entry per repetition and every present `z^(1)` has the right length
/// and a coefficient bound an honest signer cannot exceed.
fn response_is_well_formed(response: &Response, params: &ThresholdParams) -> bool {
    let l = params.mldsa().l;
    let bound = params.response_bound();
    response.0.len() == params.k_reps
        && response
            .0
            .iter()
            .flatten()
            .all(|z| z.len() == l && z.inf_norm() <= bound)
}

/// Round 3 check: every signer's reveal is well formed and opens its round-1 commitment.
fn check_reveals(state: &State2, reveals: &Broadcast<Reveal>) -> Result<()> {
    let pk = state.share.public_key();
    for &id in &state.signers {
        let reveal = reveals.get(&id).ok_or(Error::MissingMessage(id))?;
        if !reveal_is_well_formed(reveal, &state.params) {
            return Err(Error::MalformedMessage(id));
        }
        if commit_hash(&state.params, pk, id, &reveal.0) != state.commits[&id] {
            return Err(Error::CommitmentMismatch(id));
        }
    }
    // Our own reveal must be exactly what we committed to.
    if reveals[&state.share.id()].0 != state.ws {
        return Err(Error::CommitmentMismatch(state.share.id()));
    }
    Ok(())
}

/// The sum of the share secrets that the balanced assignment gives this signer.
fn partial_secret(state: &State2) -> PolyVec {
    let params = &state.params;
    let mldsa = params.mldsa();
    let assignment = rss::assign(params.t, params.n, &state.signers);
    let secrets = state.share.secrets();
    assignment[&state.share.id()]
        .iter()
        .fold(PolyVec::zero(mldsa.l + mldsa.k), |acc, share| {
            acc.add(&secrets[share])
        })
}

/// Everything the combiner knows about one signing execution.
struct Execution<'a> {
    params: &'a ThresholdParams,
    pk: &'a PublicKey,
    signers: &'a [PartyId],
    msg: &'a Message,
    mu: [u8; 64],
    reveals: &'a Broadcast<Reveal>,
    responses: &'a Broadcast<Response>,
}

impl Execution<'_> {
    /// The combiner's checks for repetition `j`: returns the encoded signature if every signer
    /// answered, the aggregate passes the ML-DSA bounds, and an unmodified FIPS 204 verifier accepts it.
    fn signature_from_repetition(&self, j: usize) -> Option<Vec<u8>> {
        let (params, pk) = (self.params, self.pk);
        let mldsa = params.mldsa();

        // Every signer must have answered this repetition.
        let parts: Option<Vec<&PolyVec>> = self
            .signers
            .iter()
            .map(|id| self.responses[id].0[j].as_ref())
            .collect();
        let z = parts?
            .into_iter()
            .fold(PolyVec::zero(mldsa.l), |acc, part| acc.add(part));
        if z.inf_norm() >= mldsa.gamma1 - mldsa.beta {
            return None;
        }

        // The verifier recomputes w' = A z - c t1 2^d and uses the hint to recover HighBits(w).
        let w = aggregate_commitment(self.signers, self.reveals, j, mldsa.k);
        let (c_tilde, c) = challenge(&self.mu, &w, params);
        let t1_scaled = pk.t1().scale(1 << D);
        let w_approx = pk
            .matrix()
            .mul_vec(&z)
            .sub(&t1_scaled.mul_ternary(&c))
            .reduced();
        let delta = w.sub(&w_approx).centered();
        if delta.inf_norm() > mldsa.gamma2 {
            return None;
        }

        let hint: Vec<[bool; N]> = delta
            .0
            .iter()
            .zip(&w_approx.0)
            .map(|(d, r)| std::array::from_fn(|i| make_hint(d.0[i], r.0[i], mldsa.gamma2)))
            .collect();
        if hint.iter().flatten().filter(|&&bit| bit).count() > mldsa.omega {
            return None;
        }

        let sig = encode_sig(&c_tilde, &z, &hint, &mldsa);
        // Fail closed: never hand out something an unmodified verifier rejects. A candidate that
        // fails here can only come from a malformed response, so move on to the next repetition.
        verify_fips204(params.level, pk.as_bytes(), self.msg, &sig)
            .is_ok()
            .then_some(sig)
    }
}

// ---------------------------------------------------------------------------------------------
// The protocol
// ---------------------------------------------------------------------------------------------

impl ThresholdScheme for MlDsaFrost {
    type Params = ThresholdParams;
    type PublicKey = PublicKey;
    type KeyShare = KeyShare;
    type Signature = Signature;
    type Message = Message;
    type Commit = Commit;
    type Reveal = Reveal;
    type Response = Response;
    type State1 = State1;
    type State2 = State2;

    fn round1(
        params: &ThresholdParams,
        share: &KeyShare,
        rng: &mut dyn CryptoRngCore,
    ) -> Result<(State1, Commit)> {
        params.validate()?;
        if !share.matches(params) {
            return Err(Error::InvalidParameters(
                "key share was generated for different parameters",
            ));
        }
        let pk = share.public_key();
        let nonces = Nonces(
            (0..params.k_reps)
                .map(|_| sample_randomness(rng, params))
                .collect(),
        );
        let ws: Vec<PolyVec> = nonces.0.iter().map(|r| pk.matrix().mlwe(r)).collect();
        let commit = commit_hash(params, pk, share.id(), &ws);
        let state = State1 {
            params: params.clone(),
            share: share.clone(),
            nonces,
            ws,
            commit: commit.clone(),
        };
        Ok((state, commit))
    }

    fn round2(
        state: State1,
        signers: &[PartyId],
        msg: &Message,
        commits: &Broadcast<Commit>,
    ) -> Result<(State2, Reveal)> {
        validate_signers(signers, state.params.t, state.params.n)?;
        let me = state.share.id();
        if !signers.contains(&me) {
            return Err(Error::InvalidSigners("this party is not in the signer set"));
        }
        if let Some(&missing) = signers.iter().find(|id| !commits.contains_key(id)) {
            return Err(Error::MissingMessage(missing));
        }
        if commits[&me] != state.commit {
            return Err(Error::CommitmentMismatch(me));
        }
        let mu = compute_mu(state.share.public_key().tr(), msg.context(), msg.data());
        let reveal = Reveal(state.ws.clone());
        let next = State2 {
            params: state.params,
            share: state.share,
            nonces: state.nonces,
            ws: state.ws,
            signers: signers.to_vec(),
            mu,
            commits: signers
                .iter()
                .map(|id| (*id, commits[id].clone()))
                .collect(),
        };
        Ok((next, reveal))
    }

    fn round3(state: State2, reveals: &Broadcast<Reveal>) -> Result<Response> {
        check_reveals(&state, reveals)?;

        let params = &state.params;
        let mldsa = params.mldsa();
        let mut s_part = partial_secret(&state);
        let responses = (0..params.k_reps)
            .map(|j| {
                let w = aggregate_commitment(&state.signers, reveals, j, mldsa.k);
                let (_, c) = challenge(&state.mu, &w, params);
                // z = c * s_i + r_{i,j}; answer only if it lies in the target hyperball.
                let mut z = s_part.mul_ternary(&c).add(&state.nonces.0[j]);
                let accepted = within_target_ball(&z, params).then(|| z.split(mldsa.l).0);
                z.zeroize();
                accepted
            })
            .collect();
        s_part.zeroize();
        Ok(Response(responses))
    }

    fn combine(
        params: &ThresholdParams,
        pk: &PublicKey,
        signers: &[PartyId],
        msg: &Message,
        reveals: &Broadcast<Reveal>,
        responses: &Broadcast<Response>,
    ) -> Result<Signature> {
        params.validate()?;
        validate_signers(signers, params.t, params.n)?;
        for &id in signers {
            let reveal = reveals.get(&id).ok_or(Error::MissingMessage(id))?;
            let response = responses.get(&id).ok_or(Error::MissingMessage(id))?;
            if !reveal_is_well_formed(reveal, params) || !response_is_well_formed(response, params)
            {
                return Err(Error::MalformedMessage(id));
            }
        }

        let execution = Execution {
            params,
            pk,
            signers,
            msg,
            mu: compute_mu(pk.tr(), msg.context(), msg.data()),
            reveals,
            responses,
        };
        (0..params.k_reps)
            .find_map(|j| execution.signature_from_repetition(j))
            .map(Signature)
            .ok_or(Error::NoValidAttempt)
    }

    fn verify(pk: &PublicKey, msg: &Message, sig: &Signature) -> Result<()> {
        verify_fips204(pk.level(), pk.as_bytes(), msg, &sig.0)
    }
}
